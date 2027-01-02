// SPDX-License-Identifier: MIT OR Apache-2.0

//! C# sources: types, methods and the calls between them.
//!
//! C# is read by its own walk rather than through the per-language queries.
//! What a call means depends on the members of the types around it: `Log()`
//! is a method of an enclosing type or a delegate held in a field, and
//! `store.Save()` needs the declared type of `store`, which is as often a
//! field or a property as a local. So a file is read in two steps: what its
//! types declare, then what its bodies do.
//!
//! What is written down is what the file states. A receiver whose type the
//! file does not say (`var x = Get(); x.Run();`) files a dispatch site with
//! no receiver type, and a method the file cannot place (inherited, or in
//! another part of a partial type) is a call on the enclosing type; nothing
//! is matched by name alone.
//!
//! Owners are joined with `::` (`App.Core.Box` is `App::Core::Box`), the
//! separator the owner rules of the lookup code split on, and carry no type
//! parameters: a method of `Box<T>` is owned by `Box`.

use anyhow::Result;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tree_sitter::{Node, Parser, Tree};

use crate::treesitter_analyzer::{FileAnalysis, LeadingComments};
use crate::types::{
    BaseClass, CallEdge, DispatchKind, DispatchSite, EdgeLocation, FieldInfo, FunctionInfo,
    ParameterInfo, ReceiverForm, TypeInfo, UnresolvedEdge,
};

/// Read one C# file.
pub(crate) fn analyze(
    parser: &mut Parser,
    source: &str,
    relative_path: &str,
    git_hash: &str,
) -> Result<FileAnalysis> {
    let conditionals = Conditionals::scan(source);
    let mut readings: Vec<(Cow<str>, Tree)> = Vec::new();
    for text in conditionals.readings(source) {
        let tree = parser
            .parse(text.as_bytes(), None)
            .ok_or_else(|| anyhow::anyhow!("Failed to parse source code for: {relative_path}"))?;
        readings.push((text, tree));
    }
    if readings.len() == MAX_READINGS {
        tracing::warn!(
            "{relative_path}: a conditional has {MAX_READINGS} arms or more; \
             the code in arms beyond that is not indexed"
        );
    }

    // Two passes over the declarations: a field's type may name a type
    // declared further down.
    let mut facts = Facts::default();
    for (text, tree) in &readings {
        facts.declare_types(tree.root_node(), text);
    }
    for (text, tree) in &readings {
        facts.declare_members(tree.root_node(), text);
    }

    let mut out = Rows {
        source,
        conditionals: &conditionals,
        comments: comments_of(source, &readings),
        relative_path,
        git_hash,
        functions: BTreeMap::new(),
        types: BTreeMap::new(),
        sites: BTreeMap::new(),
        unresolved: Vec::new(),
        bases: BTreeMap::new(),
    };
    for (text, tree) in &readings {
        read_definitions(tree.root_node(), text, &facts, &mut out);
    }
    Ok(out.finish())
}

fn comments_of<'s>(source: &'s str, readings: &[(Cow<str>, Tree)]) -> LeadingComments<'s> {
    let mut found: BTreeMap<usize, (u32, u32, &'s str)> = BTreeMap::new();
    for (_, tree) in readings {
        preorder(tree.root_node(), &mut |node| {
            if matches!(node.kind(), "comment" | "documentation_comment") {
                // The text is the file's own: a reading only blanks code. A
                // `///` comment holds the end of its line, which would put
                // its end on the line it documents.
                let comment = source[node.byte_range()].trim_end();
                let start = line_of(node);
                let end = start + comment.matches('\n').count() as u32;
                found
                    .entry(node.start_byte())
                    .or_insert((start, end, comment));
                return false;
            }
            true
        });
    }
    LeadingComments::new(source, found.into_values().collect())
}

/// Visit a tree in document order; the visitor says whether to descend.
fn preorder<'t>(root: Node<'t>, visit: &mut impl FnMut(Node<'t>) -> bool) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !visit(node) {
            continue;
        }
        cursor.reset(node);
        let first = stack.len();
        stack.extend(node.children(&mut cursor));
        stack[first..].reverse();
    }
}

fn named_children<'t>(node: Node<'t>) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn text<'s>(node: Node, source: &'s str) -> &'s str {
    &source[node.byte_range()]
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn line_of(node: Node) -> u32 {
    node.start_position().row as u32 + 1
}

// ---------------------------------------------------------------------------
// Conditional compilation
// ---------------------------------------------------------------------------

/// The `#if` groups of a file.
///
/// The grammar reads the first arm of a conditional as code and everything
/// from `#elif` or `#else` to `#endif` as one token, so a method defined in
/// the second arm would be missing from the index without a trace. Each arm
/// is read instead from a copy of the file with the arms beside it blanked,
/// byte for byte, so that offsets and lines stay those of the file.
#[derive(Debug, Default)]
struct Conditionals {
    groups: Vec<ConditionalGroup>,
}

#[derive(Debug)]
struct ConditionalGroup {
    /// The group and arm this one sits in.
    parent: Option<(usize, usize)>,
    arms: Vec<ConditionalArm>,
    /// Byte ranges of its own directives.
    directives: Vec<(usize, usize)>,
}

#[derive(Debug)]
struct ConditionalArm {
    /// `None` for `#else`.
    condition: Option<String>,
    start: usize,
    end: usize,
}

/// How many readings one file may take. A reading covers one more arm of
/// every group, so this is reached only by a conditional with more arms.
const MAX_READINGS: usize = 16;

impl Conditionals {
    fn scan(source: &str) -> Self {
        let mut found = Conditionals::default();
        if !source.contains("#if") && !source.contains("# if") {
            return found;
        }
        let mut open: Vec<usize> = Vec::new();
        for (start, end) in directive_lines(source) {
            let directive = source[start..end].trim_start().trim_start_matches('#');
            let directive = directive.trim_start();
            let word_end = directive
                .find(|c: char| !c.is_ascii_alphabetic())
                .unwrap_or(directive.len());
            let (word, rest) = directive.split_at(word_end);
            let condition = one_line(rest.split("//").next().unwrap_or(rest));
            match word {
                "if" => {
                    let parent = open
                        .last()
                        .map(|&group| (group, found.groups[group].arms.len() - 1));
                    open.push(found.groups.len());
                    found.groups.push(ConditionalGroup {
                        parent,
                        arms: vec![ConditionalArm {
                            condition: Some(condition),
                            start: end,
                            end: source.len(),
                        }],
                        directives: vec![(start, end)],
                    });
                }
                "elif" | "else" => {
                    let Some(&group) = open.last() else { continue };
                    let group = &mut found.groups[group];
                    if let Some(arm) = group.arms.last_mut() {
                        arm.end = start;
                    }
                    group.directives.push((start, end));
                    group.arms.push(ConditionalArm {
                        condition: (word == "elif").then_some(condition),
                        start: end,
                        end: source.len(),
                    });
                }
                "endif" => {
                    let Some(group) = open.pop() else { continue };
                    let group = &mut found.groups[group];
                    if let Some(arm) = group.arms.last_mut() {
                        arm.end = start;
                    }
                    group.directives.push((start, end));
                }
                _ => {}
            }
        }
        found
    }

    /// The configuration code at `at` is compiled under, spelled as the C
    /// guards are: the arm's condition after the negation of each arm above.
    fn guard_at(&self, at: usize) -> Option<String> {
        let mut terms = Vec::new();
        for group in &self.groups {
            let Some(arm) = group
                .arms
                .iter()
                .position(|arm| arm.start <= at && at < arm.end)
            else {
                continue;
            };
            for above in &group.arms[..arm] {
                if let Some(condition) = &above.condition {
                    terms.push(crate::guard::negate_term(&crate::guard::as_conjunct(
                        condition,
                    )));
                }
            }
            if let Some(condition) = &group.arms[arm].condition {
                terms.push(crate::guard::as_conjunct(condition));
            }
        }
        (!terms.is_empty()).then(|| terms.join(" && "))
    }

    /// The texts to parse, which between them hold every arm. A file whose
    /// conditionals have one arm each is read as it is.
    fn readings<'s>(&self, source: &'s str) -> Vec<Cow<'s, str>> {
        if self.groups.iter().all(|group| group.arms.len() == 1) {
            return vec![Cow::Borrowed(source)];
        }
        let mut read: HashSet<(usize, usize)> = HashSet::new();
        let mut readings = Vec::new();
        while readings.len() < MAX_READINGS {
            let mut chosen: Vec<Option<usize>> = Vec::with_capacity(self.groups.len());
            let mut fresh = false;
            for (index, group) in self.groups.iter().enumerate() {
                let compiled = group
                    .parent
                    .is_none_or(|(parent, arm)| chosen[parent] == Some(arm));
                let arm = compiled.then(|| {
                    (0..group.arms.len())
                        .find(|&arm| self.has_unread(index, arm, &read))
                        .unwrap_or(0)
                });
                if let Some(arm) = arm {
                    fresh |= read.insert((index, arm));
                }
                chosen.push(arm);
            }
            if !fresh {
                break;
            }
            let mut bytes = source.as_bytes().to_vec();
            for (group, chosen) in self.groups.iter().zip(&chosen) {
                for &(start, end) in &group.directives {
                    blank(&mut bytes[start..end]);
                }
                for (index, arm) in group.arms.iter().enumerate() {
                    if *chosen != Some(index) {
                        blank(&mut bytes[arm.start..arm.end]);
                    }
                }
            }
            match String::from_utf8(bytes) {
                Ok(text) => readings.push(Cow::Owned(text)),
                // Unreachable: whole lines are blanked. Read the file as is
                // rather than not at all.
                Err(_) => return vec![Cow::Borrowed(source)],
            }
        }
        readings
    }

    /// Whether an arm, or an arm nested in it, is in no reading yet.
    fn has_unread(&self, group: usize, arm: usize, read: &HashSet<(usize, usize)>) -> bool {
        !read.contains(&(group, arm))
            || self.groups.iter().enumerate().any(|(index, nested)| {
                nested.parent == Some((group, arm))
                    && (0..nested.arms.len()).any(|arm| self.has_unread(index, arm, read))
            })
    }
}

fn blank(bytes: &mut [u8]) {
    for byte in bytes {
        if !matches!(byte, b'\n' | b'\r') {
            *byte = b' ';
        }
    }
}

/// The byte ranges of the lines that start a directive, outside comments and
/// strings.
fn directive_lines(source: &str) -> Vec<(usize, usize)> {
    let bytes = source.as_bytes();
    let end_of_line = |from: usize| {
        bytes[from..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(bytes.len(), |at| from + at)
    };
    let find = |from: usize, wanted: &[u8]| {
        bytes[from.min(bytes.len())..]
            .windows(wanted.len())
            .position(|window| window == wanted)
            .map_or(bytes.len(), |at| from + at + wanted.len())
    };
    let mut lines = Vec::new();
    let mut line_start = true;
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'\n' => {
                line_start = true;
                at += 1;
                continue;
            }
            byte if byte.is_ascii_whitespace() => {
                at += 1;
                continue;
            }
            // A byte order mark is not the start of the line's text.
            0xEF if at == 0 && bytes.starts_with(b"\xEF\xBB\xBF") => {
                at += 3;
                continue;
            }
            b'#' if line_start => {
                let end = end_of_line(at);
                lines.push((at, end));
                at = end;
                continue;
            }
            b'/' if bytes.get(at + 1) == Some(&b'/') => at = end_of_line(at),
            b'/' if bytes.get(at + 1) == Some(&b'*') => at = find(at + 2, b"*/"),
            b'"' => {
                let quotes = bytes[at..].iter().take_while(|&&byte| byte == b'"').count();
                let before = &bytes[..at];
                if quotes >= 3 {
                    at = find(at + quotes, &vec![b'"'; quotes]);
                } else if before.ends_with(b"@") || before.ends_with(b"@$") {
                    at += 1;
                    while at < bytes.len() {
                        if bytes[at] != b'"' {
                            at += 1;
                        } else if bytes.get(at + 1) == Some(&b'"') {
                            at += 2;
                        } else {
                            at += 1;
                            break;
                        }
                    }
                } else {
                    at = end_of_quoted(bytes, at);
                }
            }
            b'\'' => at = end_of_quoted(bytes, at),
            _ => at += 1,
        }
        line_start = false;
    }
    lines
}

/// Past the literal opening at `at`, which ends on its own line.
fn end_of_quoted(bytes: &[u8], at: usize) -> usize {
    let quote = bytes[at];
    let mut at = at + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'\n' => return at,
            b'\\' => at += 2,
            byte if byte == quote => return at + 1,
            _ => at += 1,
        }
    }
    bytes.len()
}

// ---------------------------------------------------------------------------
// What the file declares
// ---------------------------------------------------------------------------

/// A type as far as the file states it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ty {
    Named {
        /// The path without type arguments, resolved to its full spelling
        /// where this file declares the type.
        path: String,
        args: Vec<Ty>,
    },
    Array(Box<Ty>),
    Unknown,
}

impl Ty {
    fn named(path: impl Into<String>) -> Self {
        Ty::Named {
            path: path.into(),
            args: Vec::new(),
        }
    }
}

/// How a step from one value to the next is spelled among the members of a
/// `receiver_field` path: `Orders.Load().[].Buyer`. A name ending in the
/// call mark is a method, and what it returns is meant.
pub(crate) const CALL_MARK: &str = "()";
/// An element of a sequence, as `foreach` sees it.
const ELEMENT_STEP: &str = "[]";
/// What an indexer yields: of a map, the value and not the pair.
const INDEX_STEP: &str = "[i]";
const AWAIT_STEP: &str = "await";

impl Ty {
    /// The type one step away: see [`ELEMENT_STEP`]. `declared` tells a type
    /// of the tree, whose elements its name does not give, from the standard
    /// collection it may be named after.
    fn step(self, step: &str, declared: impl Fn(&str) -> bool) -> Ty {
        let (path, mut args) = match self {
            Ty::Array(element) if step != AWAIT_STEP => return *element,
            Ty::Named { path, args } if !declared(&path) => (path, args),
            _ => return Ty::Unknown,
        };
        let name = leaf(&path);
        let taken = match (step, args.len()) {
            (ELEMENT_STEP | INDEX_STEP, 1) if COLLECTIONS.contains(&name) => true,
            (INDEX_STEP, 2) if MAPS.contains(&name) => true,
            (AWAIT_STEP, 1) => matches!(name, "Task" | "ValueTask"),
            _ => false,
        };
        match args.pop() {
            Some(last) if taken => last,
            _ => Ty::Unknown,
        }
    }

    /// Read a declared type back from the text of a row: `event Handler`,
    /// `IDictionary<string, Shop.Order[]>?`.
    fn parse(text: &str) -> Ty {
        let text = text.trim();
        let text = text.strip_prefix("event ").unwrap_or(text);
        let text = ["ref readonly ", "ref "]
            .iter()
            .find_map(|word| text.strip_prefix(word))
            .unwrap_or(text);
        let text = text.trim().trim_end_matches('?').trim_end();
        if let Some(element) = text
            .strip_suffix(']')
            .and_then(|text| text.trim_end_matches([',', ' ']).strip_suffix('['))
        {
            return Ty::Array(Box::new(Ty::parse(element)));
        }
        let (path, args) = match text.split_once('<') {
            None => (text, Vec::new()),
            Some((path, rest)) => match rest.strip_suffix('>') {
                Some(args) => (path, split_arguments(args)),
                // `Pool<Order>.Lease`
                None => return Ty::Unknown,
            },
        };
        let is_path = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '@' | ' ');
        if path.is_empty() || !path.chars().all(is_path) || matches!(path, "var" | "dynamic") {
            return Ty::Unknown;
        }
        Ty::Named {
            path: scoped_path(path),
            args: args.into_iter().map(Ty::parse).collect(),
        }
    }
}

/// The path of the type this text names, `IList<Order>?` as `IList`, or
/// `None` where it is an array, a tuple or `dynamic`.
pub(crate) fn declared_path(text: &str) -> Option<String> {
    match Ty::parse(text) {
        Ty::Named { path, .. } => Some(path),
        _ => None,
    }
}

/// Whether a step of a path can be part of a type's name.
pub(crate) fn is_plain_name(step: &str) -> bool {
    Walk::is_member(step) && !step.ends_with(CALL_MARK)
}

/// The arguments of a type argument list, without those of the types in it.
fn split_arguments(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (at, c) in text.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                found.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    found.push(&text[start..]);
    found
}

/// Standard collections whose elements are their only type argument.
const COLLECTIONS: [&str; 16] = [
    "List",
    "IList",
    "IEnumerable",
    "ICollection",
    "IReadOnlyList",
    "IReadOnlyCollection",
    "Collection",
    "ObservableCollection",
    "BindingList",
    "HashSet",
    "ISet",
    "SortedSet",
    "LinkedList",
    "Queue",
    "Stack",
    "ConcurrentQueue",
];

/// Standard maps whose indexer yields their second type argument.
const MAPS: [&str; 6] = [
    "Dictionary",
    "IDictionary",
    "IReadOnlyDictionary",
    "SortedDictionary",
    "SortedList",
    "ConcurrentDictionary",
];

/// What one type declares in this file, all its parts here together.
#[derive(Debug, Default)]
struct TypeFacts {
    /// Fields, properties, events and primary-constructor parameters.
    values: HashMap<String, Ty>,
    /// Methods, with what they return where every overload agrees.
    methods: HashMap<String, Ty>,
    /// Type parameters, with the first type they are constrained to.
    parameters: HashMap<String, Ty>,
    base: Option<Ty>,
    /// Members this file does not show may exist: the type is partial or
    /// names a base.
    open: bool,
}

#[derive(Debug, Default)]
struct Facts {
    /// Types this file declares, by full path.
    types: HashMap<String, TypeFacts>,
    /// `using Name = Some.Type;`
    aliases: HashMap<String, String>,
    /// First segments of the namespaces the file declares or uses.
    namespace_roots: HashSet<String>,
}

/// Where a declaration sits.
#[derive(Debug, Default, Clone)]
struct Place {
    namespace: Option<String>,
    /// Full paths of the enclosing types, outermost first.
    owners: Vec<String>,
}

impl Place {
    fn qualifier(&self) -> Option<String> {
        self.owners.last().or(self.namespace.as_ref()).cloned()
    }

    fn path_of(&self, name: &str) -> String {
        crate::types::qualified_name(name, self.qualifier().as_deref())
    }
}

/// `App.Core` as `App::Core`, whatever space or alias prefix it is written with.
fn scoped_path(dotted: &str) -> String {
    let squeezed: String = dotted.chars().filter(|c| !c.is_whitespace()).collect();
    let bare = squeezed.strip_prefix("global::").unwrap_or(&squeezed);
    bare.replace('.', "::")
}

/// A `receiver_field` path followed through the rows of the index, one step
/// at a time.
///
/// The file that wrote the path could not read the types it goes through;
/// the caller of this looks each one up. `step` names the member to look
/// up, if the next step is one.
#[derive(Debug, Clone)]
pub(crate) struct Walk {
    at: Ty,
}

impl Walk {
    pub(crate) fn from_type(path: &str) -> Self {
        Walk {
            at: Ty::named(path),
        }
    }

    /// The type reached, where it is one a method can be called on.
    pub(crate) fn path(&self) -> Option<&str> {
        match &self.at {
            Ty::Named { path, .. } => Some(path),
            _ => None,
        }
    }

    /// Whether a step is a lookup of a member, not a step within a type.
    pub(crate) fn is_member(step: &str) -> bool {
        !matches!(step, ELEMENT_STEP | INDEX_STEP | AWAIT_STEP)
    }

    /// Take a step within the type reached.
    pub(crate) fn within(&mut self, step: &str) {
        self.at = std::mem::replace(&mut self.at, Ty::Unknown).step(step, |_| false);
    }

    /// Go to a member, given what each of its declarations says its type is.
    /// Declarations that disagree lead nowhere.
    pub(crate) fn follow<'t>(&mut self, declared: impl IntoIterator<Item = &'t str>) {
        let mut declared = declared.into_iter().map(Ty::parse);
        self.at = match declared.next() {
            Some(first) if declared.all(|other| other == first) => first,
            _ => Ty::Unknown,
        };
    }
}

/// Opens a `receiver_field` path whose first name the file does not explain:
/// a member that another file declares, or else a type.
pub(crate) const UNPLACED: char = '?';

/// Opens a `receiver_field` path that no member of the enclosing type can
/// begin: `Context.Current` is a type, or a type and a member of it.
pub(crate) const TYPE_PATH: char = ':';

/// The type or member an owner path ends in.
fn leaf(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

/// Hand every declaration in the tree to `visit` with the place it is in.
/// Bodies are not entered. The parts of a construct the parser gave up on are
/// searched like a declaration list, so an unreadable member does not hide
/// the ones beside it.
fn declarations<'t>(
    node: Node<'t>,
    source: &str,
    place: &Place,
    visit: &mut dyn FnMut(Node<'t>, &Place),
) {
    let mut place = place.clone();
    for child in named_children(node) {
        match child.kind() {
            "namespace_declaration" | "file_scoped_namespace_declaration" => {
                let mut inner = place.clone();
                if let Some(name) = child.child_by_field_name("name") {
                    inner.namespace = Some(crate::types::qualified_name(
                        &scoped_path(text(name, source)),
                        place.namespace.as_deref(),
                    ));
                }
                visit(child, &place);
                declarations(
                    child.child_by_field_name("body").unwrap_or(child),
                    source,
                    &inner,
                    visit,
                );
                // A file-scoped namespace holds everything after it.
                if child.kind() == "file_scoped_namespace_declaration" {
                    place = inner;
                }
            }
            kind if is_type_with_members(kind) => {
                visit(child, &place);
                let (Some(name), Some(body)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("body"),
                ) else {
                    continue;
                };
                let mut inner = place.clone();
                inner.owners.push(place.path_of(text(name, source)));
                declarations(body, source, &inner, visit);
            }
            "ERROR" | "extension_declaration" | "extension_body" => {
                declarations(child, source, &place, visit);
            }
            _ => visit(child, &place),
        }
    }
}

fn is_type_with_members(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration"
            | "struct_declaration"
            | "record_declaration"
            | "interface_declaration"
            | "union_declaration"
    )
}

fn child_of_kind<'t>(node: Node<'t>, kind: &str) -> Option<Node<'t>> {
    named_children(node)
        .into_iter()
        .find(|child| child.kind() == kind)
}

fn has_modifier(node: Node, source: &str, modifier: &str) -> bool {
    named_children(node)
        .into_iter()
        .any(|child| child.kind() == "modifier" && text(child, source) == modifier)
}

/// The names and initializers a `variable_declaration` declares.
fn declarators<'t>(declaration: Node<'t>) -> Vec<(Node<'t>, Option<Node<'t>>)> {
    named_children(declaration)
        .into_iter()
        .filter(|child| child.kind() == "variable_declarator")
        .filter_map(|declarator| {
            let name = declarator.child_by_field_name("name")?;
            let value = named_children(declarator)
                .into_iter()
                .rfind(|child| child.id() != name.id() && !is_trivia(*child))
                .filter(|child| child.kind() != "bracketed_argument_list");
            Some((name, value))
        })
        .collect()
}

fn is_trivia(node: Node) -> bool {
    matches!(node.kind(), "comment" | "documentation_comment") || node.kind().starts_with("preproc")
}

/// A `parameter_list` as rows: the modifier stays with the type, since `ref`
/// and `this` are part of what the parameter is.
fn parameters_of(list: Option<Node>, source: &str) -> Vec<(String, String)> {
    let Some(list) = list else { return Vec::new() };
    let mut found = Vec::new();
    // `params T[] rest` has no node of its own: its type and name are
    // fields of the list.
    if let (Some(ty), Some(name)) = (
        list.child_by_field_name("type"),
        list.child_by_field_name("name"),
    ) {
        found.push((
            name.start_byte(),
            text(name, source).to_string(),
            format!("params {}", one_line(text(ty, source))),
        ));
    }
    for parameter in named_children(list) {
        if parameter.kind() != "parameter" {
            continue;
        }
        let Some(name) = parameter.child_by_field_name("name") else {
            continue;
        };
        let mut words: Vec<String> = named_children(parameter)
            .into_iter()
            .filter(|child| child.kind() == "modifier")
            .map(|child| text(child, source).to_string())
            .collect();
        if let Some(ty) = parameter.child_by_field_name("type") {
            words.push(one_line(text(ty, source)));
        }
        // `int page = 0`: a call may leave it out, so the row has to say so.
        let default = source[name.end_byte()..parameter.end_byte()].trim_start();
        if default.starts_with('=') {
            words.push(one_line(default));
        }
        found.push((
            name.start_byte(),
            text(name, source).to_string(),
            words.join(" "),
        ));
    }
    found.sort_by_key(|(start, _, _)| *start);
    found.into_iter().map(|(_, name, ty)| (name, ty)).collect()
}

/// The name and type nodes a parameter list declares.
fn parameter_nodes<'t>(list: Node<'t>) -> Vec<(Node<'t>, Option<Node<'t>>)> {
    std::iter::once(list)
        .chain(
            named_children(list)
                .into_iter()
                .filter(|child| child.kind() == "parameter"),
        )
        .filter_map(|holder| {
            Some((
                holder.child_by_field_name("name")?,
                holder.child_by_field_name("type"),
            ))
        })
        .collect()
}

impl Facts {
    fn declare_types(&mut self, root: Node, source: &str) {
        for directive in named_children(root) {
            self.declare_using(directive, source);
        }
        let mut found: Vec<(String, bool)> = Vec::new();
        let mut namespaces: Vec<Node> = Vec::new();
        declarations(root, source, &Place::default(), &mut |node, place| {
            if node.kind().ends_with("namespace_declaration") {
                namespaces.push(node);
            }
            if is_type_with_members(node.kind())
                || matches!(node.kind(), "enum_declaration" | "delegate_declaration")
            {
                if let Some(name) = node.child_by_field_name("name") {
                    let open = has_modifier(node, source, "partial")
                        || child_of_kind(node, "base_list").is_some();
                    found.push((place.path_of(text(name, source)), open));
                }
            }
        });
        for (path, open) in found {
            self.types.entry(path).or_default().open |= open;
        }
        for namespace in namespaces {
            if let Some(name) = namespace.child_by_field_name("name") {
                self.add_namespace(text(name, source));
            }
            for directive in
                named_children(namespace.child_by_field_name("body").unwrap_or(namespace))
            {
                self.declare_using(directive, source);
            }
        }
    }

    fn add_namespace(&mut self, dotted: &str) {
        let path = scoped_path(dotted);
        let root = path.split("::").next().unwrap_or_default();
        self.namespace_roots.insert(root.to_string());
    }

    fn declare_using(&mut self, node: Node, source: &str) {
        if node.kind() != "using_directive" {
            return;
        }
        let alias = node.child_by_field_name("name");
        let Some(target) = named_children(node)
            .into_iter()
            .rfind(|child| Some(child.id()) != alias.map(|alias| alias.id()) && !is_trivia(*child))
        else {
            return;
        };
        match alias {
            Some(alias) => {
                if let Ty::Named { path, .. } = self.ty(target, source, &Scope::default()) {
                    self.aliases.insert(text(alias, source).to_string(), path);
                }
            }
            None => self.add_namespace(text(target, source)),
        }
    }

    fn declare_members(&mut self, root: Node, source: &str) {
        let mut found: Vec<(String, Declared)> = Vec::new();
        let facts = &*self;
        declarations(root, source, &Place::default(), &mut |node, place| {
            facts.members_in(node, source, place, &mut found);
        });
        for (owner, declared) in found {
            let Some(facts) = self.types.get_mut(&owner) else {
                continue;
            };
            match declared {
                Declared::Value(name, ty) => agree(&mut facts.values, name, ty),
                Declared::Method(name, ty) => agree(&mut facts.methods, name, ty),
                Declared::Parameter(name, ty) => agree(&mut facts.parameters, name, ty),
                Declared::Base(ty) => {
                    facts.base.get_or_insert(ty);
                }
            }
        }
    }

    fn members_in(
        &self,
        node: Node,
        source: &str,
        place: &Place,
        found: &mut Vec<(String, Declared)>,
    ) {
        if is_type_with_members(node.kind()) || node.kind() == "delegate_declaration" {
            let Some(name) = node.child_by_field_name("name") else {
                return;
            };
            let path = place.path_of(text(name, source));
            let mut inner = place.clone();
            inner.owners.push(path.clone());
            let parameters = self.type_parameters(node, source, &inner);
            let scope = Scope {
                place: inner,
                parameters: parameters.clone(),
            };
            for (name, ty) in parameters {
                found.push((path.clone(), Declared::Parameter(name, ty)));
            }
            if node.kind() == "delegate_declaration" {
                return;
            }
            if let Some(list) = child_of_kind(node, "parameter_list") {
                for (name, ty) in parameter_nodes(list) {
                    let ty = ty.map_or(Ty::Unknown, |ty| self.ty(ty, source, &scope));
                    let name = text(name, source).to_string();
                    found.push((path.clone(), Declared::Value(name, ty)));
                }
            }
            let base = child_of_kind(node, "base_list")
                .and_then(|list| {
                    named_children(list)
                        .into_iter()
                        .find(|child| !is_trivia(*child))
                })
                .map(|base| base.child_by_field_name("type").unwrap_or(base));
            if let Some(base) = base.filter(|_| node.kind() != "interface_declaration") {
                found.push((path, Declared::Base(self.ty(base, source, &scope))));
            }
            return;
        }

        let Some(owner) = place.owners.last().cloned() else {
            return;
        };
        let mut scope = Scope {
            place: place.clone(),
            parameters: HashMap::new(),
        };
        match node.kind() {
            "field_declaration" | "event_field_declaration" => {
                let Some(declaration) = child_of_kind(node, "variable_declaration") else {
                    return;
                };
                let ty = declaration
                    .child_by_field_name("type")
                    .map_or(Ty::Unknown, |ty| self.ty(ty, source, &scope));
                for (name, _) in declarators(declaration) {
                    let name = text(name, source).to_string();
                    found.push((owner.clone(), Declared::Value(name, ty.clone())));
                }
            }
            "property_declaration" | "event_declaration" => {
                // An explicitly implemented member is not reached by its
                // bare name.
                if child_of_kind(node, "explicit_interface_specifier").is_some() {
                    return;
                }
                if let (Some(name), Some(ty)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("type"),
                ) {
                    let name = text(name, source).to_string();
                    let ty = self.ty(ty, source, &scope);
                    found.push((owner, Declared::Value(name, ty)));
                }
            }
            "method_declaration" => {
                if child_of_kind(node, "explicit_interface_specifier").is_some() {
                    return;
                }
                let Some(name) = node.child_by_field_name("name") else {
                    return;
                };
                scope.parameters = self.type_parameters(node, source, place);
                let returns = node
                    .child_by_field_name("returns")
                    .map_or(Ty::Unknown, |ty| self.ty(ty, source, &scope));
                let name = text(name, source).to_string();
                found.push((owner, Declared::Method(name, returns)));
            }
            _ => {}
        }
    }

    /// The type parameters a declaration introduces, each with the first
    /// type its `where` clause names: a call on a `T` is a call on that.
    fn type_parameters(&self, node: Node, source: &str, place: &Place) -> HashMap<String, Ty> {
        let mut parameters = HashMap::new();
        for child in named_children(node) {
            if child.kind() == "type_parameter_list" {
                for parameter in named_children(child) {
                    if let Some(name) = parameter.child_by_field_name("name") {
                        parameters.insert(text(name, source).to_string(), Ty::Unknown);
                    }
                }
            }
        }
        if parameters.is_empty() {
            return parameters;
        }
        for clause in named_children(node) {
            if clause.kind() != "type_parameter_constraints_clause" {
                continue;
            }
            let scope = Scope {
                place: place.clone(),
                parameters: parameters.clone(),
            };
            let mut children = named_children(clause).into_iter();
            let Some(name) = children.next() else {
                continue;
            };
            let constraint = children
                .filter_map(|constraint| constraint.child_by_field_name("type"))
                .map(|ty| self.ty(ty, source, &scope))
                .find(|ty| matches!(ty, Ty::Named { path, .. } if !is_constraint_word(path)));
            if let Some(ty) = constraint {
                parameters.insert(text(name, source).to_string(), ty);
            }
        }
        parameters
    }

    /// The type a type node names.
    fn ty(&self, node: Node, source: &str, scope: &Scope) -> Ty {
        match node.kind() {
            "identifier" => self.named(text(node, source), scope),
            "predefined_type" => Ty::named(text(node, source)),
            "generic_name" => {
                let children = named_children(node);
                let Some(name) = children.iter().find(|child| child.kind() == "identifier") else {
                    return Ty::Unknown;
                };
                let args = children
                    .iter()
                    .find(|child| child.kind() == "type_argument_list")
                    .map(|list| {
                        named_children(*list)
                            .into_iter()
                            .map(|arg| self.ty(arg, source, scope))
                            .collect()
                    })
                    .unwrap_or_default();
                match self.named(text(*name, source), scope) {
                    Ty::Named { path, .. } => Ty::Named { path, args },
                    other => other,
                }
            }
            "qualified_name" => {
                let (Some(qualifier), Some(name)) = (
                    node.child_by_field_name("qualifier"),
                    node.child_by_field_name("name"),
                ) else {
                    return Ty::Unknown;
                };
                let Ty::Named { path: owner, .. } = self.ty(qualifier, source, scope) else {
                    return Ty::Unknown;
                };
                // The last name is read on its own: it is a member of what
                // stands before it, not something this scope could supply.
                match self.ty(name, source, &Scope::default()) {
                    Ty::Named { path, args } => Ty::Named {
                        path: format!("{owner}::{}", leaf(&path)),
                        args,
                    },
                    other => other,
                }
            }
            "alias_qualified_name" => {
                let Some(name) = node.child_by_field_name("name") else {
                    return Ty::Unknown;
                };
                self.ty(name, source, &Scope::default())
            }
            "nullable_type" | "ref_type" | "scoped_type" => node
                .child_by_field_name("type")
                .map_or(Ty::Unknown, |inner| self.ty(inner, source, scope)),
            "array_type" => node
                .child_by_field_name("type")
                .map_or(Ty::Unknown, |inner| {
                    Ty::Array(Box::new(self.ty(inner, source, scope)))
                }),
            _ => Ty::Unknown,
        }
    }

    fn named(&self, name: &str, scope: &Scope) -> Ty {
        if matches!(name, "var" | "dynamic") {
            return Ty::Unknown;
        }
        if let Some(constraint) = scope.parameter(name, self) {
            return constraint;
        }
        if let Some(path) = self.type_in_scope(name, &scope.place) {
            return Ty::named(path);
        }
        Ty::named(
            self.aliases
                .get(name)
                .cloned()
                .unwrap_or_else(|| name.to_string()),
        )
    }

    /// The full path of a type this file declares, seen from `place`: nested
    /// in an enclosing type first, then in an enclosing namespace.
    fn type_in_scope(&self, name: &str, place: &Place) -> Option<String> {
        let mut scope = place.qualifier();
        while let Some(owner) = scope {
            let path = format!("{owner}::{name}");
            if self.types.contains_key(&path) {
                return Some(path);
            }
            scope = owner.rsplit_once("::").map(|(outer, _)| outer.to_string());
        }
        self.types.contains_key(name).then(|| name.to_string())
    }
}

/// `where T : class` parses like a constraint to a type of that name.
fn is_constraint_word(path: &str) -> bool {
    matches!(path, "class" | "struct" | "notnull" | "unmanaged")
}

/// One name, one type: two declarations that differ leave it unknown.
fn agree(map: &mut HashMap<String, Ty>, name: String, ty: Ty) {
    map.entry(name)
        .and_modify(|known| {
            if *known != ty {
                *known = Ty::Unknown;
            }
        })
        .or_insert(ty);
}

enum Declared {
    Value(String, Ty),
    Method(String, Ty),
    Parameter(String, Ty),
    Base(Ty),
}

/// What names mean at one place in the file.
#[derive(Debug, Default, Clone)]
struct Scope {
    place: Place,
    /// Type parameters of the enclosing methods.
    parameters: HashMap<String, Ty>,
}

impl Scope {
    /// What a type parameter in scope is constrained to; `None` where the
    /// name is not one.
    fn parameter(&self, name: &str, facts: &Facts) -> Option<Ty> {
        if let Some(ty) = self.parameters.get(name) {
            return Some(ty.clone());
        }
        self.place
            .owners
            .iter()
            .rev()
            .filter_map(|owner| facts.types.get(owner))
            .find_map(|owner| owner.parameters.get(name).cloned())
    }
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

struct Rows<'s> {
    source: &'s str,
    conditionals: &'s Conditionals,
    comments: LeadingComments<'s>,
    relative_path: &'s str,
    git_hash: &'s str,
    /// By where the definition starts: a definition outside every
    /// conditional is met in each reading, and is one row.
    functions: BTreeMap<usize, FunctionInfo>,
    types: BTreeMap<(Option<String>, String, String), TypeRow>,
    sites: BTreeMap<usize, DispatchSite>,
    unresolved: Vec<UnresolvedEdge>,
    /// By child and by where the base is written.
    bases: BTreeMap<(String, usize), BaseClass>,
}

struct TypeRow {
    info: TypeInfo,
    starts: BTreeSet<usize>,
}

/// One function-like declaration, ready to be read.
struct Callable<'t> {
    name: String,
    qualifier: Option<String>,
    returns: String,
    /// Whether a subclass can stand in for it.
    is_virtual: bool,
    /// What a `new()` returned from it creates.
    returned: Ty,
    parameters: Option<Node<'t>>,
    start: Node<'t>,
    end: usize,
    end_line: u32,
    /// The parts holding code: the body, a constructor's `: base(...)`.
    code: Vec<Node<'t>>,
    scope: Scope,
}

impl<'s> Rows<'s> {
    fn add_function(&mut self, callable: &Callable, source: &str, calls: BTreeSet<CallEdge>) {
        let start = callable.start.start_byte();
        if let Some(known) = self.functions.get_mut(&start) {
            // Another reading of the same definition: an arm inside its body
            // may add calls.
            let mut all: BTreeSet<CallEdge> =
                known.calls.take().unwrap_or_default().into_iter().collect();
            all.extend(calls);
            known.calls = (!all.is_empty()).then(|| all.into_iter().collect());
            return;
        }
        let line_start = line_of(callable.start);
        let parameters = parameters_of(callable.parameters, source)
            .into_iter()
            .map(|(name, type_name)| ParameterInfo {
                name,
                type_name,
                type_file_path: None,
                type_git_file_hash: None,
            })
            .collect();
        let mut types = BTreeSet::new();
        if let Some(returns) = callable.start.child_by_field_name("returns") {
            type_names(returns, source, &mut types);
        }
        if let Some(returns) = callable.start.child_by_field_name("type") {
            type_names(returns, source, &mut types);
        }
        if let Some(list) = callable.parameters {
            for (_, ty) in parameter_nodes(list) {
                if let Some(ty) = ty {
                    type_names(ty, source, &mut types);
                }
            }
        }
        types.retain(|name| !callable.scope.parameters.contains_key(name));
        self.functions.insert(
            start,
            FunctionInfo {
                name: callable.name.clone(),
                file_path: self.relative_path.to_string(),
                git_file_hash: self.git_hash.to_string(),
                line_start,
                line_end: callable.end_line,
                return_type: callable.returns.clone(),
                parameters,
                body: self
                    .comments
                    .with_definition(self.source[start..callable.end].trim_end(), line_start),
                calls: (!calls.is_empty()).then(|| calls.into_iter().collect()),
                types: (!types.is_empty()).then(|| types.into_iter().collect()),
                guard: self.conditionals.guard_at(start),
                qualifier: callable.qualifier.clone(),
                is_static: false,
                is_virtual: callable.is_virtual,
                // C# has no `const` methods: nothing trails a signature.
                method_qualifiers: Some(String::new()),
            },
        );
    }

    /// One row per type: the parts of a partial type in one file, and
    /// `Result` beside `Result<T>`, share their key in the store, so they
    /// share the row, with the members and the text of each.
    fn add_type(&mut self, node: Node, name: Node, source: &str, place: &Place) {
        let kind = node.kind().trim_end_matches("_declaration").to_string();
        let mut members = Vec::new();
        let mut names = BTreeSet::new();
        type_members(node, source, &mut members, &mut names);
        let start = node.start_byte();
        let definition = self
            .comments
            .with_definition(&outline(node, self.source), line_of(node));
        let own = text(name, source).to_string();
        for parameter in named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "type_parameter_list")
            .flat_map(named_children)
            .filter_map(|parameter| parameter.child_by_field_name("name"))
        {
            names.remove(text(parameter, source));
        }
        let key = (place.qualifier(), own.clone(), kind.clone());
        if let Some(row) = self.types.get_mut(&key) {
            for member in members {
                if !row
                    .info
                    .members
                    .iter()
                    .any(|known| known.name == member.name && known.type_name == member.type_name)
                {
                    row.info.members.push(member);
                }
            }
            names.extend(row.info.types.take().unwrap_or_default());
            row.info.types = (!names.is_empty()).then(|| names.into_iter().collect());
            if row.starts.insert(start) {
                row.info.definition = format!("{}\n\n{definition}", row.info.definition);
            }
            return;
        }
        self.types.insert(
            key,
            TypeRow {
                info: TypeInfo {
                    name: own,
                    file_path: self.relative_path.to_string(),
                    git_file_hash: self.git_hash.to_string(),
                    line_start: line_of(name),
                    kind,
                    size: None,
                    members,
                    definition,
                    types: (!names.is_empty()).then(|| names.into_iter().collect()),
                    qualifier: place.qualifier(),
                },
                starts: BTreeSet::from([start]),
            },
        );
    }

    /// The bases a type names, in the order it names them: the class it
    /// extends, if it extends one, comes before the interfaces.
    fn add_bases(&mut self, node: Node, name: Node, source: &str, place: &Place, facts: &Facts) {
        let Some(list) = child_of_kind(node, "base_list") else {
            return;
        };
        let child = place.path_of(text(name, source));
        let mut inner = place.clone();
        inner.owners.push(child.clone());
        let scope = Scope {
            parameters: facts.type_parameters(node, source, &inner),
            place: inner,
        };
        let bases = named_children(list)
            .into_iter()
            .filter(|base| base.kind() != "argument_list" && !is_trivia(*base));
        for (ordinal, base) in bases.enumerate() {
            let named = base.child_by_field_name("type").unwrap_or(base);
            let Ty::Named { path, .. } = facts.ty(named, source, &scope) else {
                continue;
            };
            // `enum Mode : byte` is stored as a byte and is not one.
            if node.kind() == "enum_declaration" || named.kind() == "predefined_type" {
                continue;
            }
            self.bases.insert(
                (child.clone(), base.start_byte()),
                BaseClass {
                    child: child.clone(),
                    base: path,
                    ordinal: Some(ordinal as i64),
                    file_path: self.relative_path.to_string(),
                    git_file_hash: self.git_hash.to_string(),
                },
            );
        }
    }

    fn finish(self) -> FileAnalysis {
        // The store keys a function by its line, so two definitions of one
        // name on one line are one row there.
        let mut by_key = HashMap::new();
        let mut functions: Vec<FunctionInfo> = Vec::new();
        for (_, function) in self.functions {
            match by_key.entry(function.within_file_key()) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(functions.len());
                    functions.push(function);
                }
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let kept = &mut functions[*entry.get()];
                    let mut calls: BTreeSet<CallEdge> =
                        kept.calls.take().unwrap_or_default().into_iter().collect();
                    calls.extend(function.calls.unwrap_or_default());
                    kept.calls = (!calls.is_empty()).then(|| calls.into_iter().collect());
                }
            }
        }
        let mut unresolved_edges = self.unresolved;
        unresolved_edges.sort_by(|a, b| (a.line, &a.name).cmp(&(b.line, &b.name)));
        unresolved_edges.dedup_by(|a, b| (a.line, &a.name) == (b.line, &b.name));
        FileAnalysis {
            functions,
            types: self.types.into_values().map(|row| row.info).collect(),
            dispatch_sites: self.sites.into_values().collect(),
            unresolved_edges,
            base_classes: self.bases.into_values().collect(),
            ..FileAnalysis::default()
        }
    }
}

/// The names a type node mentions, for the file survey.
pub(crate) fn names_in_type(node: Node, source: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    type_names(node, source, &mut names);
    names
}

/// The names a type node mentions, without what C# itself defines.
fn type_names(node: Node, source: &str, names: &mut BTreeSet<String>) {
    preorder(node, &mut |node| {
        match node.kind() {
            // `App.Core.Box` names `Box`; its arguments name their own.
            "qualified_name" => {
                if let Some(name) = node.child_by_field_name("name") {
                    type_names(name, source, names);
                }
                return false;
            }
            // `(int Id, Order Order)`: the second name of each is not a type.
            "tuple_element" => {
                if let Some(ty) = node.child_by_field_name("type") {
                    type_names(ty, source, names);
                }
                return false;
            }
            "identifier" => {
                let name = text(node, source);
                if !matches!(name, "var" | "dynamic") {
                    names.insert(name.to_string());
                }
            }
            _ => {}
        }
        true
    });
}

/// What a type holds, for its row: fields, properties, events, the values of
/// an enum, and the parameters of a record or a delegate.
fn type_members(
    node: Node,
    source: &str,
    members: &mut Vec<FieldInfo>,
    names: &mut BTreeSet<String>,
) {
    let mut add = |name: String, ty: Option<Node>, prefix: &str| {
        if let Some(ty) = ty {
            type_names(ty, source, names);
        }
        members.push(FieldInfo {
            name,
            type_name: format!(
                "{prefix}{}",
                ty.map(|ty| one_line(text(ty, source))).unwrap_or_default()
            ),
            offset: None,
        });
    };
    if let Some(list) = node
        .child_by_field_name("parameters")
        .or_else(|| child_of_kind(node, "parameter_list"))
    {
        for (name, ty) in parameter_nodes(list) {
            add(text(name, source).to_string(), ty, "");
        }
    }
    let body = node.child_by_field_name("body");
    for member in body.map(named_children).unwrap_or_default() {
        match member.kind() {
            "enum_member_declaration" => {
                if let Some(name) = member.child_by_field_name("name") {
                    add(text(name, source).to_string(), None, "");
                }
            }
            "field_declaration" | "event_field_declaration" => {
                let Some(declaration) = child_of_kind(member, "variable_declaration") else {
                    continue;
                };
                let prefix = match member.kind() {
                    "event_field_declaration" => "event ",
                    _ => "",
                };
                for (name, _) in declarators(declaration) {
                    add(
                        text(name, source).to_string(),
                        declaration.child_by_field_name("type"),
                        prefix,
                    );
                }
            }
            "property_declaration" | "event_declaration" => {
                let prefix = match member.kind() {
                    "event_declaration" => "event ",
                    _ => "",
                };
                if let Some(name) = member.child_by_field_name("name") {
                    add(
                        text(name, source).to_string(),
                        member.child_by_field_name("type"),
                        prefix,
                    );
                }
            }
            _ => {}
        }
    }
    if let Some(returns) = node.child_by_field_name("type") {
        type_names(returns, source, names);
    }
    if let Some(bases) = child_of_kind(node, "base_list") {
        for base in named_children(bases) {
            if base.kind() != "argument_list" {
                type_names(
                    base.child_by_field_name("type").unwrap_or(base),
                    source,
                    names,
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Definitions
// ---------------------------------------------------------------------------

/// The text of a type with `{ ... }` for the body of each member. A body is
/// a row of its own, and with them the text of a class is that of its file.
fn outline(node: Node, source: &str) -> String {
    fn bodies(node: Node, found: &mut Vec<std::ops::Range<usize>>) {
        for child in named_children(node) {
            match child.kind() {
                "block" if child.start_position().row != child.end_position().row => {
                    found.push(child.byte_range());
                }
                // The value of a field is in no other row.
                "block" | "variable_declaration" | "equals_value_clause" => {}
                _ => bodies(child, found),
            }
        }
    }
    let mut found = Vec::new();
    bodies(node, &mut found);
    let mut text = String::new();
    let mut at = node.start_byte();
    for body in found {
        text.push_str(&source[at..body.start]);
        text.push_str("{ ... }");
        at = body.end;
    }
    text.push_str(&source[at..node.end_byte()]);
    text
}

fn read_definitions(root: Node, source: &str, facts: &Facts, out: &mut Rows) {
    let mut found: Vec<(Node, Place)> = Vec::new();
    declarations(root, source, &Place::default(), &mut |node, place| {
        found.push((node, place.clone()));
    });

    let mut program: Vec<Node> = Vec::new();
    for (node, place) in found {
        match node.kind() {
            "global_statement" => program.push(node),
            _ => read_definition(node, source, place, facts, out),
        }
    }

    // Top-level statements are the body of the entry point, `Main`, which the
    // compiler writes. In a file that did not parse they are more likely what
    // is left of a broken type, so they keep their calls and gain no function.
    let (Some(first), Some(last)) = (program.first(), program.last()) else {
        return;
    };
    let callable = Callable {
        name: "Main".to_string(),
        qualifier: None,
        returns: "void".to_string(),
        is_virtual: false,
        returned: Ty::Unknown,
        parameters: None,
        start: *first,
        end: last.end_byte(),
        end_line: last.end_position().row as u32 + 1,
        code: program.clone(),
        scope: Scope::default(),
    };
    read_callable(&callable, !root.has_error(), &[], source, facts, out);
}

fn read_definition(node: Node, source: &str, place: Place, facts: &Facts, out: &mut Rows) {
    if is_type_with_members(node.kind())
        || matches!(node.kind(), "enum_declaration" | "delegate_declaration")
    {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        out.add_type(node, name, source, &place);
        out.add_bases(node, name, source, &place, facts);
        // `record Point(int X, int Y) : Shape(X)` is a constructor too; its
        // definition is the header, up to the body of the type.
        let list = child_of_kind(node, "parameter_list");
        if let Some(list) = list.filter(|_| node.kind() != "delegate_declaration") {
            let bases = child_of_kind(node, "base_list");
            let end = bases.unwrap_or(list);
            let own = place.path_of(text(name, source));
            let mut inner = place;
            inner.owners.push(own.clone());
            let callable = Callable {
                name: text(name, source).to_string(),
                qualifier: Some(own),
                returns: "void".to_string(),
                is_virtual: false,
                returned: Ty::Unknown,
                parameters: Some(list),
                start: node,
                end: end.end_byte(),
                end_line: end.end_position().row as u32 + 1,
                code: bases.into_iter().collect(),
                scope: Scope {
                    place: inner,
                    parameters: HashMap::new(),
                },
            };
            read_callable(&callable, true, &[], source, facts, out);
        }
        return;
    }

    let mut scope = Scope {
        place,
        parameters: HashMap::new(),
    };
    let body = node.child_by_field_name("body");
    let (name, returns) = match node.kind() {
        "method_declaration" => {
            scope.parameters = facts.type_parameters(node, source, &scope.place);
            let Some(name) = node.child_by_field_name("name") else {
                return;
            };
            (
                Some(text(name, source).to_string()),
                node.child_by_field_name("returns"),
            )
        }
        "constructor_declaration" => (
            node.child_by_field_name("name")
                .map(|name| text(name, source).to_string()),
            None,
        ),
        "destructor_declaration" => (
            node.child_by_field_name("name")
                .map(|name| format!("~{}", text(name, source))),
            None,
        ),
        // A property is a function where it holds code; `{ get; set; }` is a
        // member of its type and nothing more.
        "property_declaration" | "event_declaration" => (
            node.child_by_field_name("name")
                .filter(|_| has_accessor_code(node))
                .map(|name| text(name, source).to_string()),
            node.child_by_field_name("type"),
        ),
        "indexer_declaration" => (
            has_accessor_code(node).then(|| "this[]".to_string()),
            node.child_by_field_name("type"),
        ),
        "operator_declaration" => (
            node.child_by_field_name("operator")
                .map(|operator| format!("operator{}", text(operator, source))),
            node.child_by_field_name("type"),
        ),
        "conversion_operator_declaration" => {
            let to = node.child_by_field_name("type");
            (
                to.map(|to| format!("operator {}", one_line(text(to, source)))),
                to,
            )
        }
        // An initializer belongs to no function.
        "field_declaration" | "event_field_declaration" => (None, node.child_by_field_name("type")),
        _ => return,
    };
    let is_function = name.is_some();
    let code = match body {
        Some(body) if is_function => child_of_kind(node, "constructor_initializer")
            .into_iter()
            .chain([body])
            .collect(),
        _ => vec![node],
    };
    let callable = Callable {
        name: name.unwrap_or_default(),
        qualifier: scope.place.qualifier(),
        returns: match returns {
            Some(returns) if is_function => one_line(text(returns, source)),
            _ => "void".to_string(),
        },
        is_virtual: is_virtual(node, source),
        returned: returns.map_or(Ty::Unknown, |returns| facts.ty(returns, source, &scope)),
        parameters: node.child_by_field_name("parameters"),
        start: node,
        end: node.end_byte(),
        end_line: node.end_position().row as u32 + 1,
        code,
        scope,
    };
    read_callable(&callable, is_function, &[], source, facts, out);
}

/// Whether a call of this method may run another type's: it says so, or it
/// is a member of an interface.
fn is_virtual(node: Node, source: &str) -> bool {
    if ["virtual", "abstract", "override"]
        .iter()
        .any(|word| has_modifier(node, source, word))
    {
        return true;
    }
    let owner = node.parent().and_then(|body| body.parent());
    owner.is_some_and(|owner| owner.kind() == "interface_declaration")
        && !has_modifier(node, source, "static")
}

/// Whether a property, an indexer or an event has code of its own.
fn has_accessor_code(node: Node) -> bool {
    if let Some(accessors) = node.child_by_field_name("accessors") {
        return named_children(accessors)
            .into_iter()
            .any(|accessor| accessor.child_by_field_name("body").is_some());
    }
    node.child_by_field_name("value")
        .is_some_and(|value| value.kind() == "arrow_expression_clause")
}

/// Read what a definition does, then the local functions it holds, which see
/// its locals.
fn read_callable(
    callable: &Callable,
    is_function: bool,
    captured: &[Local],
    source: &str,
    facts: &Facts,
    out: &mut Rows,
) {
    let mut body = Body {
        facts,
        source,
        callable,
        is_function,
        locals: captured.to_vec(),
        local_functions: Vec::new(),
        bindings: HashMap::new(),
        types: HashMap::new(),
        calls: BTreeSet::new(),
        out,
    };
    body.read();
    let Body {
        locals,
        local_functions,
        calls,
        ..
    } = body;
    if is_function {
        out.add_function(callable, source, calls);
    }

    let owner = match is_function {
        true => Some(crate::types::qualified_name(
            &callable.name,
            callable.qualifier.as_deref(),
        )),
        false => callable.qualifier.clone(),
    };
    for (node, _) in local_functions {
        let (Some(name), Some(body)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("body"),
        ) else {
            continue;
        };
        let mut scope = callable.scope.clone();
        scope
            .parameters
            .extend(facts.type_parameters(node, source, &callable.scope.place));
        let returns = node.child_by_field_name("type");
        let inner = Callable {
            name: text(name, source).to_string(),
            qualifier: owner.clone(),
            returns: returns.map_or_else(
                || "void".to_string(),
                |returns| one_line(text(returns, source)),
            ),
            is_virtual: false,
            returned: returns.map_or(Ty::Unknown, |returns| facts.ty(returns, source, &scope)),
            parameters: node.child_by_field_name("parameters"),
            start: node,
            end: node.end_byte(),
            end_line: node.end_position().row as u32 + 1,
            code: vec![body],
            scope,
        };
        read_callable(&inner, true, &locals, source, facts, out);
    }
}

// ---------------------------------------------------------------------------
// Bodies
// ---------------------------------------------------------------------------

/// A name bound to a value inside a body.
#[derive(Debug, Clone)]
struct Local {
    name: String,
    meaning: Meaning,
    is_parameter: bool,
    /// Where it is declared, and the block it holds in.
    declared: usize,
    start: usize,
    end: usize,
}

/// What an expression stands for, as far as the file says.
#[derive(Debug, Clone)]
enum Meaning {
    This,
    Base,
    Value(Ty),
    /// A type this file declares, or a path only a type can have.
    Type(String),
    /// Fields read from a value of a type declared elsewhere.
    Chain {
        base: String,
        fields: Vec<String>,
    },
    /// Names nothing in this file declares: a type, a namespace, or a member
    /// that a base or another part of the enclosing type declares.
    Unbound(Vec<String>),
    Unknown,
}

/// The longest receiver text kept: a fluent chain repeats itself in each of
/// its calls.
const MAX_RECEIVER_TEXT: usize = 120;

/// How deep an expression is followed for its type.
const MAX_DEPTH: usize = 64;

struct Body<'a, 't, 's, 'o> {
    facts: &'a Facts,
    source: &'a str,
    callable: &'a Callable<'t>,
    is_function: bool,
    locals: Vec<Local>,
    /// Local functions, with the block each can be called in.
    local_functions: Vec<(Node<'t>, (usize, usize))>,
    /// For `a?.B()`, what each `.B` binds to.
    bindings: HashMap<usize, Node<'t>>,
    types: HashMap<usize, Meaning>,
    calls: BTreeSet<CallEdge>,
    out: &'o mut Rows<'s>,
}

struct Site<'n> {
    at: Node<'n>,
    member: String,
    receiver: Option<String>,
    receiver_type: Option<String>,
    base_and_field: Option<(String, String)>,
    form: Option<ReceiverForm>,
    arity: Option<u32>,
    kind: DispatchKind,
}

impl<'t> Body<'_, 't, '_, '_> {
    fn read(&mut self) {
        let whole = self
            .callable
            .code
            .iter()
            .fold((usize::MAX, 0), |(start, end), node| {
                (start.min(node.start_byte()), end.max(node.end_byte()))
            });
        if let Some(list) = self.callable.parameters {
            self.declare_parameters(list, (list.start_byte(), whole.1.max(list.end_byte())));
        }
        for &root in &self.callable.code {
            self.find_local_functions(root, whole);
        }
        for root in self.callable.code.clone() {
            self.walk(root, whole);
        }
    }

    /// A local function can be called above where it is written.
    fn find_local_functions(&mut self, root: Node<'t>, whole: (usize, usize)) {
        let mut stack = vec![(root, whole)];
        while let Some((node, scope)) = stack.pop() {
            if node.kind() == "local_function_statement" && node.id() != root.id() {
                self.local_functions.push((node, scope));
                continue;
            }
            let scope = match node.kind() {
                "block" => (node.start_byte(), node.end_byte()),
                _ => scope,
            };
            for child in named_children(node).into_iter().rev() {
                stack.push((child, scope));
            }
        }
    }

    fn walk(&mut self, root: Node<'t>, whole: (usize, usize)) {
        let mut stack = vec![(root, whole)];
        while let Some((node, scope)) = stack.pop() {
            if is_trivia(node) || node.kind() == "attribute_list" {
                continue;
            }
            if node.kind() == "local_function_statement" {
                continue;
            }
            let scope = match node.kind() {
                "block"
                | "lambda_expression"
                | "anonymous_method_expression"
                | "for_statement"
                | "foreach_statement"
                | "using_statement"
                | "fixed_statement"
                | "catch_clause"
                | "switch_expression_arm"
                | "query_expression"
                | "accessor_declaration" => (node.start_byte(), node.end_byte()),
                _ => scope,
            };
            self.declare(node, scope);
            self.record(node);
            for child in named_children(node).into_iter().rev() {
                stack.push((child, scope));
            }
        }
    }

    // --- names ---

    fn add_local(&mut self, name: Node, ty: Ty, scope: (usize, usize), is_parameter: bool) {
        self.bind_local(name, Meaning::Value(ty), scope, is_parameter);
    }

    fn bind_local(
        &mut self,
        name: Node,
        meaning: Meaning,
        scope: (usize, usize),
        is_parameter: bool,
    ) {
        self.locals.push(Local {
            name: text(name, self.source).to_string(),
            meaning,
            is_parameter,
            declared: name.start_byte(),
            start: scope.0,
            end: scope.1,
        });
    }

    fn declare_parameters(&mut self, list: Node<'t>, scope: (usize, usize)) {
        for (name, ty) in parameter_nodes(list) {
            let ty = self.ty(ty);
            self.add_local(name, ty, scope, true);
        }
    }

    fn ty(&self, node: Option<Node>) -> Ty {
        node.map_or(Ty::Unknown, |node| {
            self.facts.ty(node, self.source, &self.callable.scope)
        })
    }

    fn declare(&mut self, node: Node<'t>, scope: (usize, usize)) {
        let field = |name: &str| node.child_by_field_name(name);
        match node.kind() {
            "variable_declaration" => {
                // Not a field's: that is a member, not a local.
                if node
                    .parent()
                    .is_some_and(|parent| parent.kind().ends_with("field_declaration"))
                {
                    return;
                }
                let declared = self.ty(field("type"));
                for (name, value) in declarators(node) {
                    let meaning = match (&declared, value) {
                        (Ty::Unknown, Some(value)) => self.value_meaning(value),
                        _ => Meaning::Value(declared.clone()),
                    };
                    self.bind_local(name, meaning, scope, false);
                }
            }
            "foreach_statement" => {
                let Some(name) = field("left").filter(|left| left.kind() == "identifier") else {
                    return;
                };
                let meaning = match self.ty(field("type")) {
                    Ty::Unknown => self.element_of(field("right")),
                    stated => Meaning::Value(stated),
                };
                self.bind_local(name, meaning, scope, false);
            }
            "from_clause" => {
                let Some(name) = field("name") else { return };
                let meaning = match self.ty(field("type")) {
                    Ty::Unknown => {
                        let from = named_children(node)
                            .into_iter()
                            .rfind(|child| child.id() != name.id());
                        self.element_of(from)
                    }
                    stated => Meaning::Value(stated),
                };
                self.bind_local(name, meaning, scope, false);
            }
            "declaration_expression"
            | "declaration_pattern"
            | "recursive_pattern"
            | "catch_declaration"
            | "join_clause" => {
                if let Some(name) = field("name") {
                    let ty = self.ty(field("type"));
                    self.add_local(name, ty, scope, false);
                }
            }
            "var_pattern"
            | "list_pattern"
            | "let_clause"
            | "join_into_clause"
            | "query_expression"
            | "parenthesized_variable_designation" => {
                let mut cursor = node.walk();
                let names: Vec<Node> = node.children_by_field_name("name", &mut cursor).collect();
                for name in names {
                    self.add_local(name, Ty::Unknown, scope, false);
                }
            }
            "lambda_expression" | "anonymous_method_expression" => {
                let Some(parameters) = field("parameters") else {
                    return;
                };
                if parameters.kind() == "parameter_list" {
                    self.declare_parameters(parameters, scope);
                }
            }
            "implicit_parameter" => self.add_local(node, Ty::Unknown, scope, true),
            // `value`, which a setter is handed.
            "accessor_declaration" => {
                self.locals.push(Local {
                    name: "value".to_string(),
                    meaning: Meaning::Value(self.callable.returned.clone()),
                    is_parameter: true,
                    declared: node.start_byte(),
                    start: scope.0,
                    end: scope.1,
                });
            }
            _ => {}
        }
    }

    /// What enumerating a value yields.
    fn element_of(&mut self, of: Option<Node<'t>>) -> Meaning {
        match of.map(|of| self.value_meaning(of)) {
            Some(of) => self.step(of, ELEMENT_STEP),
            None => Meaning::Unknown,
        }
    }

    /// The local a name means at a place: the innermost block that binds it,
    /// and in that block the binding above the use (two `is T x` patterns of
    /// one block may share a name).
    fn local(&self, name: &str, at: usize) -> Option<&Local> {
        self.locals
            .iter()
            .filter(|local| local.name == name && local.start <= at && at <= local.end)
            .min_by_key(|local| {
                let above = local.declared <= at;
                (
                    local.end - local.start,
                    !above,
                    if above {
                        at - local.declared
                    } else {
                        local.declared - at
                    },
                )
            })
    }

    fn local_function(&self, name: &str, at: usize) -> Option<Node<'t>> {
        self.local_functions
            .iter()
            .find(|(node, (start, end))| {
                *start <= at
                    && at <= *end
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|own| text(own, self.source) == name)
            })
            .map(|(node, _)| *node)
    }

    fn owners(&self) -> impl Iterator<Item = (&String, &TypeFacts)> {
        self.callable
            .scope
            .place
            .owners
            .iter()
            .rev()
            .filter_map(|owner| Some((owner, self.facts.types.get(owner)?)))
    }

    /// The innermost enclosing type that may have members this file does
    /// not show.
    fn open_owner(&self) -> Option<&String> {
        self.owners()
            .find(|(_, facts)| facts.open)
            .map(|(owner, _)| owner)
    }

    // --- types of expressions ---

    fn value_type(&mut self, node: Node<'t>) -> Ty {
        match self.value_meaning(node) {
            Meaning::Value(ty) => ty,
            _ => Ty::Unknown,
        }
    }

    /// What a variable initialized with this expression holds. A type or a
    /// namespace is no value, and `var x = Name;` in a type that is not all
    /// here reads a member another file declares.
    fn value_meaning(&mut self, node: Node<'t>) -> Meaning {
        match self.meaning(node, 0) {
            Meaning::This => Meaning::Value(
                self.callable
                    .scope
                    .place
                    .owners
                    .last()
                    .map_or(Ty::Unknown, Ty::named),
            ),
            Meaning::Unbound(names) => match self.placed(names) {
                Some(chain @ Meaning::Chain { .. }) => chain,
                _ => Meaning::Unknown,
            },
            known @ (Meaning::Value(_) | Meaning::Chain { .. }) => known,
            Meaning::Base | Meaning::Type(_) | Meaning::Unknown => Meaning::Unknown,
        }
    }

    /// Where a path that opens with a name this file does not declare leads:
    /// from the enclosing type, if that type may have a member of that name,
    /// else from a type.
    fn placed(&self, mut names: Vec<String>) -> Option<Meaning> {
        if !is_plain_name(&names[0]) {
            return None;
        }
        let from_namespace = names.len() > 1 && self.facts.namespace_roots.contains(&names[0]);
        let open = self.open_owner().filter(|_| !from_namespace);
        if open.is_none() && names.len() == 1 {
            return names.pop().map(Meaning::Type);
        }
        let (base, mark) = match open {
            Some(owner) => (owner.clone(), UNPLACED),
            None => {
                let owner = self.callable.scope.place.owners.last();
                (owner.cloned().unwrap_or_default(), TYPE_PATH)
            }
        };
        names[0].insert(0, mark);
        Some(Meaning::Chain {
            base,
            fields: names,
        })
    }

    /// One step from a value that is not a member of it: its element, or
    /// what awaiting it yields. Read here where the file has the type, else
    /// left to the query with the members before it.
    fn step(&self, of: Meaning, step: &str) -> Meaning {
        match of {
            Meaning::Value(ty) => {
                Meaning::Value(ty.step(step, |path| self.facts.types.contains_key(path)))
            }
            Meaning::Chain { base, mut fields } => {
                fields.push(step.to_string());
                Meaning::Chain { base, fields }
            }
            Meaning::Unbound(mut names) => {
                names.push(step.to_string());
                Meaning::Unbound(names)
            }
            _ => Meaning::Unknown,
        }
    }

    fn meaning(&mut self, node: Node<'t>, depth: usize) -> Meaning {
        if depth > MAX_DEPTH {
            return Meaning::Unknown;
        }
        if let Some(known) = self.types.get(&node.id()) {
            return known.clone();
        }
        let meaning = self.read_meaning(node, depth + 1);
        self.types.insert(node.id(), meaning.clone());
        meaning
    }

    fn read_meaning(&mut self, node: Node<'t>, depth: usize) -> Meaning {
        let field = |name: &str| node.child_by_field_name(name);
        match node.kind() {
            "this" => Meaning::This,
            "base" => Meaning::Base,
            "identifier" => self.name_meaning(text(node, self.source), node.start_byte()),
            "generic_name" => match self.ty(Some(node)) {
                Ty::Named { path, .. } => Meaning::Type(path),
                _ => Meaning::Unknown,
            },
            "predefined_type" => Meaning::Type(text(node, self.source).to_string()),
            "alias_qualified_name" => match self.ty(Some(node)) {
                Ty::Named { path, .. } => Meaning::Type(path),
                _ => Meaning::Unknown,
            },
            "qualified_name" => {
                let path = scoped_path(text(node, self.source));
                Meaning::Unbound(path.split("::").map(str::to_string).collect())
            }
            "member_access_expression" => {
                let (Some(of), Some(name)) = (field("expression"), field("name")) else {
                    return Meaning::Unknown;
                };
                // `global::App.Log`: a path from the root is a type.
                let from_root = of.kind() == "alias_qualified_name";
                let of = self.meaning(of, depth);
                let name = member_name(name, self.source);
                match (of, from_root) {
                    (Meaning::Type(path), true) => Meaning::Type(format!("{path}::{name}")),
                    (of, _) => self.member_meaning(of, name),
                }
            }
            "member_binding_expression" => {
                let (Some(of), Some(name)) = (self.bindings.get(&node.id()), field("name")) else {
                    return Meaning::Unknown;
                };
                let of = self.meaning(*of, depth);
                self.member_meaning(of, member_name(name, self.source))
            }
            "conditional_access_expression" => {
                self.bind(node);
                conditional_rest(node).map_or(Meaning::Unknown, |rest| self.meaning(rest, depth))
            }
            "parenthesized_expression" | "postfix_unary_expression" => {
                // `x!` states nothing new; `x++` is not a receiver.
                named_children(node)
                    .into_iter()
                    .find(|child| !is_trivia(*child))
                    .map_or(Meaning::Unknown, |inner| self.meaning(inner, depth))
            }
            "object_creation_expression"
            | "cast_expression"
            | "array_creation_expression"
            | "default_expression" => Meaning::Value(self.ty(field("type"))),
            "as_expression" => Meaning::Value(self.ty(field("right"))),
            "string_literal"
            | "verbatim_string_literal"
            | "raw_string_literal"
            | "interpolated_string_expression" => Meaning::Value(Ty::named("string")),
            "element_access_expression" => {
                let of = field("expression").map_or(Meaning::Unknown, |of| self.meaning(of, depth));
                self.step(of, INDEX_STEP)
            }
            "await_expression" => {
                let of = named_children(node)
                    .into_iter()
                    .find(|child| !is_trivia(*child))
                    .map_or(Meaning::Unknown, |of| self.meaning(of, depth));
                self.step(of, AWAIT_STEP)
            }
            "conditional_expression" => {
                let arms = [field("consequence"), field("alternative")];
                let mut types = arms
                    .into_iter()
                    .flatten()
                    .filter(|arm| arm.kind() != "null_literal")
                    .map(|arm| self.meaning(arm, depth))
                    .collect::<Vec<_>>()
                    .into_iter();
                match (types.next(), types.next()) {
                    (Some(Meaning::Value(one)), Some(Meaning::Value(other))) if one == other => {
                        Meaning::Value(one)
                    }
                    (Some(Meaning::Value(only)), None) => Meaning::Value(only),
                    _ => Meaning::Unknown,
                }
            }
            "invocation_expression" => field("function").map_or(Meaning::Unknown, |function| {
                self.returned_by(function, depth)
            }),
            _ => Meaning::Unknown,
        }
    }

    /// What a call yields, where the method called is declared in this file.
    fn returned_by(&mut self, function: Node<'t>, depth: usize) -> Meaning {
        let of = match function.kind() {
            "identifier" => {
                let name = text(function, self.source);
                if self.local(name, function.start_byte()).is_some() {
                    return Meaning::Unknown;
                }
                if let Some(local) = self.local_function(name, function.start_byte()) {
                    return Meaning::Value(self.ty(local.child_by_field_name("type")));
                }
                if let Some(ty) = self.owners().find_map(|(_, facts)| facts.methods.get(name)) {
                    return Meaning::Value(ty.clone());
                }
                // A delegate's own type is not followed to what it returns.
                if self
                    .owners()
                    .any(|(_, facts)| facts.values.contains_key(name))
                {
                    return Meaning::Unknown;
                }
                return match self.open_owner() {
                    Some(owner) => Meaning::Chain {
                        base: owner.clone(),
                        fields: vec![format!("{name}{CALL_MARK}")],
                    },
                    None => Meaning::Unknown,
                };
            }
            "member_access_expression" => function.child_by_field_name("expression"),
            "member_binding_expression" => self.bindings.get(&function.id()).copied(),
            _ => None,
        };
        let (Some(of), Some(name)) = (of, function.child_by_field_name("name")) else {
            return Meaning::Unknown;
        };
        // `Make<T>()` returns what its caller asks for.
        if name.kind() != "identifier" {
            return Meaning::Unknown;
        }
        let name = text(name, self.source);
        let of = match self.meaning(of, depth) {
            Meaning::Value(Ty::Named { path, .. }) | Meaning::Type(path) => path,
            Meaning::This => match self.callable.scope.place.owners.last() {
                Some(owner) => owner.clone(),
                None => return Meaning::Unknown,
            },
            Meaning::Base => match self.base_type() {
                Some(base) => base,
                None => return Meaning::Unknown,
            },
            Meaning::Chain { base, mut fields } => {
                fields.push(format!("{name}{CALL_MARK}"));
                return Meaning::Chain { base, fields };
            }
            Meaning::Unbound(mut names) => {
                names.push(format!("{name}{CALL_MARK}"));
                return Meaning::Unbound(names);
            }
            Meaning::Value(_) | Meaning::Unknown => return Meaning::Unknown,
        };
        match self
            .facts
            .types
            .get(&of)
            .and_then(|facts| facts.methods.get(name))
        {
            Some(ty) => Meaning::Value(ty.clone()),
            None => Meaning::Chain {
                base: of,
                fields: vec![format!("{name}{CALL_MARK}")],
            },
        }
    }

    fn name_meaning(&self, name: &str, at: usize) -> Meaning {
        if let Some(local) = self.local(name, at) {
            return local.meaning.clone();
        }
        if let Some(ty) = self.owners().find_map(|(_, facts)| facts.values.get(name)) {
            return Meaning::Value(ty.clone());
        }
        if self.callable.scope.parameter(name, self.facts).is_some() {
            return Meaning::Unknown;
        }
        if let Some(path) = self.facts.type_in_scope(name, &self.callable.scope.place) {
            return Meaning::Type(path);
        }
        if let Some(path) = self.facts.aliases.get(name) {
            return Meaning::Type(path.clone());
        }
        Meaning::Unbound(vec![name.to_string()])
    }

    fn member_meaning(&self, of: Meaning, name: &str) -> Meaning {
        let chain = |base: String| Meaning::Chain {
            base,
            fields: vec![name.to_string()],
        };
        let path = match of {
            Meaning::This => match self.callable.scope.place.owners.last() {
                Some(owner) => owner.clone(),
                None => return Meaning::Unknown,
            },
            Meaning::Base => match self.base_type() {
                Some(base) => base,
                None => return Meaning::Unknown,
            },
            Meaning::Value(Ty::Named { path, .. }) => path,
            Meaning::Type(path) => {
                let nested = format!("{path}::{name}");
                if self.facts.types.contains_key(&nested) {
                    return Meaning::Type(nested);
                }
                path
            }
            Meaning::Chain { base, mut fields } => {
                fields.push(name.to_string());
                return Meaning::Chain { base, fields };
            }
            Meaning::Unbound(mut names) => {
                names.push(name.to_string());
                return Meaning::Unbound(names);
            }
            Meaning::Value(_) | Meaning::Unknown => return Meaning::Unknown,
        };
        match self
            .facts
            .types
            .get(&path)
            .and_then(|facts| facts.values.get(name))
        {
            Some(ty) => Meaning::Value(ty.clone()),
            None => chain(path),
        }
    }

    fn base_type(&self) -> Option<String> {
        let owner = self.callable.scope.place.owners.last()?;
        match self.facts.types.get(owner)?.base.as_ref()? {
            Ty::Named { path, .. } => Some(path.clone()),
            _ => None,
        }
    }

    // --- facts ---

    /// Note what the member bindings of `a?.B().C()` bind to.
    fn bind(&mut self, node: Node<'t>) {
        let (Some(of), Some(rest)) = (
            node.child_by_field_name("condition"),
            conditional_rest(node),
        ) else {
            return;
        };
        let mut at = rest;
        loop {
            let next = match at.kind() {
                "member_binding_expression" | "element_binding_expression" => {
                    self.bindings.insert(at.id(), of);
                    return;
                }
                "invocation_expression" => at.child_by_field_name("function"),
                "member_access_expression" | "element_access_expression" => {
                    at.child_by_field_name("expression")
                }
                "conditional_access_expression" => at.child_by_field_name("condition"),
                "postfix_unary_expression" => at.named_child(0),
                _ => None,
            };
            match next {
                Some(next) => at = next,
                None => return,
            }
        }
    }

    fn record(&mut self, node: Node<'t>) {
        match node.kind() {
            "conditional_access_expression" => self.bind(node),
            "invocation_expression" => self.record_call(node),
            "identifier" | "member_access_expression" => self.record_method_group(node),
            "object_creation_expression" => {
                let created = self.ty(node.child_by_field_name("type"));
                self.record_creation(node, &created, "new ");
            }
            "implicit_object_creation_expression" => {
                let created = self.target_type(node);
                if created == Ty::Unknown {
                    self.record_untyped_creation(node);
                } else {
                    self.record_creation(node, &created, "new ");
                }
            }
            "constructor_initializer" => {
                let mut cursor = node.walk();
                let word = node
                    .children(&mut cursor)
                    .find_map(|child| match child.kind() {
                        "this" => Some(true),
                        "base" => Some(false),
                        _ => None,
                    });
                let owner = self.callable.scope.place.owners.last().cloned();
                let created = match word {
                    Some(true) => owner,
                    Some(false) => self.base_type(),
                    None => None,
                };
                if let Some(created) = created {
                    self.record_creation(node, &Ty::named(created), ": ");
                }
            }
            "primary_constructor_base_type" => {
                let created = self.ty(node.child_by_field_name("type"));
                self.record_creation(node, &created, ": ");
            }
            _ => {}
        }
    }

    /// What `new()` creates: the type of what it is assigned to.
    fn target_type(&mut self, node: Node<'t>) -> Ty {
        let Some(parent) = node.parent() else {
            return Ty::Unknown;
        };
        match parent.kind() {
            "variable_declarator" => self.ty(parent
                .parent()
                .and_then(|declaration| declaration.child_by_field_name("type"))),
            "property_declaration" => self.ty(parent.child_by_field_name("type")),
            "return_statement" => {
                // In a lambda it returns from the lambda.
                let mut at = parent;
                while let Some(outer) = at.parent() {
                    if matches!(
                        outer.kind(),
                        "lambda_expression" | "anonymous_method_expression"
                    ) {
                        return Ty::Unknown;
                    }
                    if self
                        .callable
                        .code
                        .iter()
                        .any(|code| code.id() == outer.id())
                    {
                        break;
                    }
                    at = outer;
                }
                self.callable.returned.clone()
            }
            "arrow_expression_clause" => self.callable.returned.clone(),
            "assignment_expression" => parent
                .child_by_field_name("left")
                .map_or(Ty::Unknown, |left| self.value_type(left)),
            _ => Ty::Unknown,
        }
    }

    fn record_creation(&mut self, node: Node<'t>, created: &Ty, word: &str) {
        let Ty::Named { path, .. } = created else {
            return;
        };
        let arguments = node
            .child_by_field_name("arguments")
            .or_else(|| child_of_kind(node, "argument_list"));
        let member = leaf(path).to_string();
        self.push(Site {
            at: node,
            receiver: Some(format!("{word}{member}")),
            member,
            receiver_type: Some(path.clone()),
            base_and_field: None,
            form: None,
            arity: Some(arguments.map_or(0, arity)),
            kind: DispatchKind::MemberDot,
        });
    }

    /// `Use(new(1))` creates what `Use` takes, which the file may not say.
    fn record_untyped_creation(&mut self, node: Node<'t>) {
        if !self.is_function {
            return;
        }
        let location = EdgeLocation {
            role: "invocation".to_string(),
            file_path: self.out.relative_path.to_string(),
            line: line_of(node),
        };
        self.out.unresolved.push(UnresolvedEdge {
            name: self.callable.name.clone(),
            direction: "out".to_string(),
            kind: "csharp:target_typed_new".to_string(),
            evidence: short(&one_line(text(node, self.source))),
            file_path: location.file_path.clone(),
            git_file_hash: self.out.git_hash.to_string(),
            line: location.line,
            locations: vec![location],
        });
    }

    /// A method named without being called: `items.ForEach(Print)`,
    /// `button.Click += OnClick`. Whoever is handed it calls it, so it is
    /// filed like a call on the same receiver, with a kind of its own.
    ///
    /// The name of a method another file declares looks like any other name.
    /// It is taken for one where only a method fits, after `+=` and as the
    /// argument of `new Handler(...)`, and for a name of this type.
    fn record_method_group(&mut self, node: Node<'t>) {
        let Some(parent) = node.parent() else { return };
        let is_value = match parent.kind() {
            "argument"
            | "return_statement"
            | "arrow_expression_clause"
            | "conditional_expression"
            | "initializer_expression"
            | "parenthesized_expression"
            | "cast_expression" => true,
            "variable_declarator" => {
                parent.child_by_field_name("name").map(|name| name.id()) != Some(node.id())
            }
            "assignment_expression" => {
                parent.child_by_field_name("right").map(|right| right.id()) == Some(node.id())
            }
            _ => false,
        };
        if !is_value || parent.child_by_field_name("type").map(|ty| ty.id()) == Some(node.id()) {
            return;
        }
        // `F(name: value)`
        if parent.kind() == "argument"
            && parent.child_by_field_name("name").map(|name| name.id()) == Some(node.id())
        {
            return;
        }
        let only_a_method_fits = match parent.kind() {
            "assignment_expression" => {
                let mut cursor = parent.walk();
                let operator = parent
                    .children(&mut cursor)
                    .find(|child| matches!(child.kind(), "+=" | "-="));
                operator.is_some()
            }
            "argument" => parent.parent().is_some_and(|list| {
                named_children(list).len() == 1
                    && list.parent().is_some_and(|call| {
                        call.kind() == "object_creation_expression"
                            && call.child_by_field_name("type").is_some_and(|ty| {
                                text(ty, self.source).ends_with("Handler")
                                    || text(ty, self.source).ends_with("ThreadStart")
                                    || text(ty, self.source).ends_with("Callback")
                            })
                    })
            }),
            _ => false,
        };
        let (of, name) = match node.kind() {
            "identifier" => (None, node),
            _ => {
                let (Some(of), Some(name)) = (
                    node.child_by_field_name("expression"),
                    node.child_by_field_name("name").and_then(name_leaf),
                ) else {
                    return;
                };
                (Some(of), name)
            }
        };
        let member = text(name, self.source);
        // `nameof(OnClick)` is text.
        let named = parent
            .parent()
            .and_then(|list| list.parent())
            .and_then(|call| call.child_by_field_name("function"))
            .is_some_and(|function| text(function, self.source) == "nameof");
        if named {
            return;
        }
        let first = self.out.sites.len();
        match of {
            None => {
                if self.local(member, name.start_byte()).is_some() {
                    return;
                }
                let in_function = self.local_function(member, name.start_byte()).is_some();
                let declared = self.owners().find_map(|(_, facts)| {
                    if facts.values.contains_key(member) {
                        Some(false)
                    } else {
                        facts.methods.contains_key(member).then_some(true)
                    }
                });
                if in_function
                    || declared == Some(true)
                    || (declared.is_none() && only_a_method_fits)
                {
                    self.record_bare_call(name, None);
                }
            }
            Some(of) => {
                let owner = match self.meaning(of, 0) {
                    Meaning::This => self.callable.scope.place.owners.last().cloned(),
                    Meaning::Type(path) | Meaning::Value(Ty::Named { path, .. }) => Some(path),
                    _ => None,
                };
                let facts = owner.and_then(|owner| self.facts.types.get(&owner));
                let is_method = facts.is_some_and(|facts| facts.methods.contains_key(member));
                let is_value = facts.is_some_and(|facts| facts.values.contains_key(member));
                if is_method || (only_a_method_fits && !is_value) {
                    self.record_member_call(of, name, None);
                }
            }
        }
        if self.out.sites.len() > first {
            if let Some(site) = self.out.sites.get_mut(&name.start_byte()) {
                site.kind = DispatchKind::MethodGroup;
            }
        }
    }

    fn record_call(&mut self, node: Node<'t>) {
        let Some(function) = node.child_by_field_name("function") else {
            return;
        };
        let arity = node.child_by_field_name("arguments").map(arity);
        match function.kind() {
            "identifier" | "generic_name" => {
                let Some(name) = name_leaf(function) else {
                    return;
                };
                self.record_bare_call(name, arity);
            }
            "member_access_expression" | "member_binding_expression" => {
                let of = match function.kind() {
                    "member_access_expression" => function.child_by_field_name("expression"),
                    _ => self.bindings.get(&function.id()).copied(),
                };
                let (Some(of), Some(name)) =
                    (of, function.child_by_field_name("name").and_then(name_leaf))
                else {
                    return;
                };
                self.record_member_call(of, name, arity);
            }
            // `(f ?? g)()`, `handlers[i]()`: a delegate no name leads to.
            _ => self.push(Site {
                at: function,
                member: String::new(),
                receiver: Some(short(&one_line(text(function, self.source)))),
                receiver_type: None,
                base_and_field: None,
                form: None,
                arity,
                kind: DispatchKind::PointerDeref,
            }),
        }
    }

    fn record_bare_call(&mut self, name: Node<'t>, arity: Option<u32>) {
        let at = name.start_byte();
        let member = text(name, self.source);
        if member == "nameof" {
            return;
        }
        if let Some(local) = self.local(member, at) {
            let kind = match local.is_parameter {
                true => DispatchKind::PointerParam,
                false => DispatchKind::PointerLocal,
            };
            self.push(Site {
                at: name,
                member: String::new(),
                receiver: Some(member.to_string()),
                receiver_type: None,
                base_and_field: None,
                form: None,
                arity,
                kind,
            });
            return;
        }
        if self.local_function(member, at).is_some() {
            let owner = crate::types::qualified_name(
                &self.callable.name,
                self.callable.qualifier.as_deref(),
            );
            self.push_own_call(name, owner, arity);
            return;
        }
        // A local function calling itself, or one beside it.
        if let Some(owner) = self.enclosing_function(name) {
            self.push_own_call(name, owner, arity);
            return;
        }
        let declared = self.owners().find_map(|(owner, facts)| {
            if facts.methods.contains_key(member) {
                Some((owner.clone(), true))
            } else if facts.values.contains_key(member) {
                Some((owner.clone(), false))
            } else {
                None
            }
        });
        match declared {
            Some((owner, true)) => self.push_own_call(name, owner, arity),
            // A delegate held in a member of the type.
            Some((owner, false)) => self.push_on_this(name, owner, None, arity),
            None => match self.open_owner().cloned() {
                // Inherited, or in another part of the type.
                Some(owner) => self.push_on_this(name, owner, Some(ReceiverForm::Indirect), arity),
                // `using static`, or not a name this file explains.
                None => {
                    if self.is_function {
                        self.calls.insert(CallEdge::Plain(member.to_string()));
                    }
                }
            },
        }
    }

    /// The function whose local function `name` is, where the call sits in a
    /// local function beside or inside it.
    fn enclosing_function(&self, name: Node<'t>) -> Option<String> {
        let wanted = text(name, self.source);
        let mut depth = self.callable.qualifier.clone();
        let mut at = self.callable.start;
        while at.kind() == "local_function_statement" {
            let mut outer = at.parent();
            while let Some(node) = outer {
                let holds = named_children(node).into_iter().any(|child| {
                    let child = match child.kind() {
                        "global_statement" => child.named_child(0).unwrap_or(child),
                        _ => child,
                    };
                    child.kind() == "local_function_statement"
                        && child
                            .child_by_field_name("name")
                            .is_some_and(|own| text(own, self.source) == wanted)
                });
                if holds {
                    return depth;
                }
                if node.kind() == "local_function_statement" {
                    break;
                }
                outer = node.parent();
            }
            at = outer?;
            depth = depth.and_then(|path| Some(path.rsplit_once("::")?.0.to_string()));
        }
        None
    }

    fn record_member_call(&mut self, of: Node<'t>, name: Node<'t>, arity: Option<u32>) {
        let member = text(name, self.source);
        let meaning = self.meaning(of, 0);
        let mut receiver_type = None;
        let mut base_and_field = None;
        let mut form = None;
        match meaning {
            Meaning::This => {
                let Some(owner) = self.callable.scope.place.owners.last().cloned() else {
                    return;
                };
                let declared = self
                    .facts
                    .types
                    .get(&owner)
                    .is_some_and(|facts| facts.methods.contains_key(member));
                if declared {
                    self.push_own_call(name, owner, arity);
                    return;
                }
                receiver_type = Some(owner);
                form = Some(ReceiverForm::Indirect);
            }
            // Never virtual: `base.F()` runs the base's own `F`.
            Meaning::Base => receiver_type = self.base_type(),
            Meaning::Type(path) => receiver_type = Some(path),
            Meaning::Value(Ty::Named { path, .. }) => {
                receiver_type = Some(path);
                form = Some(ReceiverForm::Indirect);
            }
            Meaning::Value(Ty::Array(_)) => receiver_type = Some("Array".to_string()),
            Meaning::Chain { base, fields } => base_and_field = Some((base, fields.join("."))),
            Meaning::Unbound(names) => match self.placed(names) {
                Some(Meaning::Type(path)) => receiver_type = Some(path),
                Some(Meaning::Chain { base, fields }) => {
                    base_and_field = Some((base, fields.join(".")));
                }
                _ => {}
            },
            Meaning::Value(Ty::Unknown) | Meaning::Unknown => {}
        }
        self.push(Site {
            at: name,
            member: member.to_string(),
            receiver: Some(short(&one_line(text(of, self.source)))),
            receiver_type,
            base_and_field,
            form,
            arity,
            kind: DispatchKind::MemberDot,
        });
    }

    /// A call to a method the file shows its owner has.
    ///
    /// Filed as a site, not as an edge between two names. The callers of an
    /// edge are answered by name, and in C# many types have a `Load` that
    /// calls their own `Refresh`: a site says which file and line it is.
    fn push_own_call(&mut self, name: Node<'t>, owner: String, arity: Option<u32>) {
        let own_type = self.callable.scope.place.owners.last() == Some(&owner);
        self.push(Site {
            at: name,
            member: text(name, self.source).to_string(),
            receiver: Some(match self.facts.types.contains_key(&owner) {
                true => "this".to_string(),
                // The function around a local function.
                false => leaf(&owner).to_string(),
            }),
            receiver_type: Some(owner),
            base_and_field: None,
            form: own_type.then_some(ReceiverForm::Indirect),
            arity,
            kind: DispatchKind::MemberDot,
        });
    }

    fn push_on_this(
        &mut self,
        name: Node<'t>,
        owner: String,
        form: Option<ReceiverForm>,
        arity: Option<u32>,
    ) {
        self.push(Site {
            at: name,
            member: text(name, self.source).to_string(),
            receiver: Some("this".to_string()),
            receiver_type: Some(owner),
            base_and_field: None,
            form,
            arity,
            kind: DispatchKind::MemberDot,
        });
    }

    fn push(&mut self, site: Site) {
        let byte_start = site.at.start_byte();
        let (receiver_base_type, receiver_field) = site.base_and_field.unzip();
        self.out
            .sites
            .entry(byte_start)
            .or_insert_with(|| DispatchSite {
                caller_name: match self.is_function {
                    true => self.callable.name.clone(),
                    false => String::new(),
                },
                file_path: self.out.relative_path.to_string(),
                git_file_hash: self.out.git_hash.to_string(),
                byte_start: byte_start as u64,
                line: line_of(site.at),
                member: site.member,
                receiver_expr: site.receiver,
                receiver_type: site.receiver_type,
                receiver_base_type,
                receiver_field,
                receiver_bound: None,
                arity: site.arity,
                arg_types: None,
                receiver_form: site.form,
                kind: site.kind,
                target: None,
            });
    }
}

fn arity(arguments: Node) -> u32 {
    named_children(arguments)
        .into_iter()
        .filter(|argument| argument.kind() == "argument")
        .count() as u32
}

/// The identifier of a name, without its type arguments.
fn name_leaf(name: Node) -> Option<Node> {
    match name.kind() {
        "identifier" => Some(name),
        _ => child_of_kind(name, "identifier"),
    }
}

fn member_name<'s>(name: Node, source: &'s str) -> &'s str {
    text(name_leaf(name).unwrap_or(name), source)
}

/// What follows the `?` of `a?.B()`.
fn conditional_rest(node: Node) -> Option<Node> {
    let of = node.child_by_field_name("condition")?;
    named_children(node)
        .into_iter()
        .rfind(|child| child.id() != of.id() && !is_trivia(*child))
}

fn short(text: &str) -> String {
    match text.char_indices().nth(MAX_RECEIVER_TEXT) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(source: &str) -> FileAnalysis {
        crate::TreeSitterAnalyzer::new()
            .unwrap()
            .analyze_source_with_metadata(
                source,
                std::path::Path::new("src/Sample.cs"),
                "hash",
                None,
            )
            .unwrap()
    }

    fn function<'a>(analysis: &'a FileAnalysis, qualified: &str) -> &'a FunctionInfo {
        let mut found = analysis.functions.iter().filter(|function| {
            crate::types::qualified_name(&function.name, function.qualifier.as_deref()) == qualified
        });
        match (found.next(), found.next()) {
            (Some(only), None) => only,
            (first, _) => panic!(
                "{} rows for {qualified} in {:?}",
                if first.is_some() { "several" } else { "no" },
                names(analysis)
            ),
        }
    }

    fn names(analysis: &FileAnalysis) -> Vec<String> {
        let mut names: Vec<(u32, String)> = analysis
            .functions
            .iter()
            .map(|function| {
                (
                    function.line_start,
                    crate::types::qualified_name(&function.name, function.qualifier.as_deref()),
                )
            })
            .collect();
        names.sort();
        names.into_iter().map(|(_, name)| name).collect()
    }

    fn own_calls(analysis: &FileAnalysis, qualified: &str) -> Vec<String> {
        function(analysis, qualified)
            .calls
            .iter()
            .flatten()
            .map(|call| match call {
                CallEdge::Plain(name) => name.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    /// Each site as `caller: receiver.member -> type`.
    fn sites(analysis: &FileAnalysis) -> Vec<String> {
        analysis
            .dispatch_sites
            .iter()
            .map(|site| {
                let receiver = site.receiver_expr.as_deref().unwrap_or("?");
                let ty = match (
                    &site.receiver_type,
                    &site.receiver_base_type,
                    &site.receiver_field,
                ) {
                    (Some(ty), _, _) => ty.clone(),
                    (None, Some(base), Some(field)) => format!("{base}.({field})"),
                    _ => "?".to_string(),
                };
                format!(
                    "{}: {receiver}.{}/{} -> {ty}",
                    site.caller_name,
                    site.member,
                    site.arity.unwrap_or(99)
                )
            })
            .collect()
    }

    #[test]
    fn definitions_carry_their_namespace_and_types() {
        let analysis = read(
            "using System;\n\
             namespace App.Core\n\
             {\n\
                 public class Box<T> where T : class\n\
                 {\n\
                     public Box(int size) { }\n\
                     ~Box() { }\n\
                     /// <summary>What it holds.</summary>\n\
                     [Obsolete]\n\
                     public T Get(int at)\n\
                     {\n\
                         return null;\n\
                     }\n\
                     public T Get() => null;\n\
                     internal struct Cell { public void Clear() { } }\n\
                 }\n\
                 public interface IStore { void Save(string name); }\n\
                 public enum Mode { Fast, Safe = 2 }\n\
                 public delegate int Reader(string name);\n\
                 public record Point(int X, int Y);\n\
             }\n",
        );
        assert_eq!(
            names(&analysis),
            [
                "App::Core::Box::Box",
                "App::Core::Box::~Box",
                "App::Core::Box::Get",
                "App::Core::Box::Get",
                "App::Core::Box::Cell::Clear",
                "App::Core::IStore::Save",
                "App::Core::Point::Point",
            ]
        );
        let get = &analysis
            .functions
            .iter()
            .find(|function| function.name == "Get" && function.parameters.len() == 1)
            .unwrap();
        assert_eq!((get.line_start, get.line_end), (9, 13));
        assert!(
            get.body.starts_with("/// <summary>What it holds."),
            "{}",
            get.body
        );
        assert_eq!(get.return_type, "T");
        assert_eq!(get.parameters[0].type_name, "int");

        let mut types: Vec<(String, String, u32)> = analysis
            .types
            .iter()
            .map(|ty| {
                (
                    crate::types::qualified_name(&ty.name, ty.qualifier.as_deref()),
                    ty.kind.clone(),
                    ty.line_start,
                )
            })
            .collect();
        types.sort_by_key(|(_, _, line)| *line);
        let types: Vec<String> = types
            .into_iter()
            .map(|(name, kind, line)| format!("{kind} {name} {line}"))
            .collect();
        assert_eq!(
            types,
            [
                "class App::Core::Box 4",
                "struct App::Core::Box::Cell 15",
                "interface App::Core::IStore 17",
                "enum App::Core::Mode 18",
                "delegate App::Core::Reader 19",
                "record App::Core::Point 20",
            ]
        );
        let members = |name: &str| -> Vec<String> {
            let ty = analysis.types.iter().find(|ty| ty.name == name).unwrap();
            ty.members.iter().map(|m| m.name.clone()).collect()
        };
        assert_eq!(members("Mode"), ["Fast", "Safe"]);
        assert_eq!(members("Point"), ["X", "Y"]);
    }

    #[test]
    fn a_file_scoped_namespace_holds_the_rest_of_the_file() {
        let analysis = read(
            "namespace App.Core;\n\
             class Box { void Open() { } }\n\
             class Lid { void Open() { } }\n",
        );
        assert_eq!(
            names(&analysis),
            ["App::Core::Box::Open", "App::Core::Lid::Open"]
        );
    }

    #[test]
    fn a_body_given_as_an_expression_is_a_definition() {
        let analysis = read(
            "abstract class Box {\n\
                 int Size() => 1;\n\
                 public abstract int Weight();\n\
             }\n",
        );
        for (name, defines) in [("Box::Size", true), ("Box::Weight", false)] {
            let row = function(&analysis, name);
            assert_eq!(
                crate::types::row_defines_the_function(&row.return_type, &row.body),
                defines,
                "{name}"
            );
        }
    }

    #[test]
    fn overloads_without_a_body_keep_their_rows() {
        let analysis = read(
            "interface IStore {\n\
                 void Save(string name);\n\
                 void Save(string name, int at);\n\
             }\n",
        );
        assert_eq!(names(&analysis), ["IStore::Save", "IStore::Save"]);
    }

    #[test]
    fn a_call_on_the_type_itself_names_its_owner() {
        let analysis = read(
            "namespace App;\n\
             class Box {\n\
                 void Open() { Check(1); this.Check(2); Inner.Go(); int Twice(int n) => Twice(n - 1); Twice(4); }\n\
                 void Check(int n) { }\n\
                 class Inner { public static void Go() { Shut(); } }\n\
                 static void Shut() { }\n\
             }\n",
        );
        assert_eq!(
            sites(&analysis),
            [
                "Open: this.Check/1 -> App::Box",
                "Open: this.Check/1 -> App::Box",
                "Open: Inner.Go/0 -> App::Box::Inner",
                "Twice: Open.Twice/1 -> App::Box::Open",
                "Open: Open.Twice/1 -> App::Box::Open",
                // A nested type calls the static methods of the type around it.
                "Go: this.Shut/0 -> App::Box",
            ]
        );
    }

    #[test]
    fn a_method_the_file_does_not_show_is_a_call_on_the_type() {
        let analysis = read(
            "class Plain { void Run() { Print(1); } }\n\
             partial class Part { void Run() { Print(1); } }\n\
             class Child : Base { void Run() { Print(1); base.Run(); this.Stop(); } }\n",
        );
        assert_eq!(own_calls(&analysis, "Plain::Run"), ["Print"]);
        assert_eq!(
            sites(&analysis),
            [
                "Run: this.Print/1 -> Part",
                "Run: this.Print/1 -> Child",
                "Run: base.Run/0 -> Base",
                "Run: this.Stop/0 -> Child",
            ]
        );
    }

    #[test]
    fn a_receiver_has_the_type_the_file_states() {
        let analysis = read(
            "namespace App;\n\
             class Box {\n\
                 private readonly IStore _store;\n\
                 public Log Out { get; set; }\n\
                 Lid Make() => null;\n\
                 void Run(Reader reader, string name, IList<Page> pages) {\n\
                     _store.Save();\n\
                     this._store.Load();\n\
                     Out?.Write(name);\n\
                     reader.Read(1, 2);\n\
                     var lid = new Lid();\n\
                     lid.Shut();\n\
                     var made = Make();\n\
                     made.Open();\n\
                     foreach (var page in pages) page.Turn();\n\
                     pages[0].Tear();\n\
                     if (name is Pen pen) pen.Dip();\n\
                     ((Ink)name).Dry();\n\
                     (name as Ink).Spill();\n\
                     var got = Fetch.It();\n\
                     got.Use();\n\
                     reader.Source.Close();\n\
                 }\n\
             }\n",
        );
        assert_eq!(
            sites(&analysis),
            [
                "Run: _store.Save/0 -> IStore",
                "Run: this._store.Load/0 -> IStore",
                "Run: Out.Write/1 -> Log",
                "Run: reader.Read/2 -> Reader",
                "Run: new Lid.Lid/0 -> Lid",
                "Run: lid.Shut/0 -> Lid",
                "Run: this.Make/0 -> App::Box",
                "Run: made.Open/0 -> Lid",
                "Run: page.Turn/0 -> Page",
                "Run: pages[0].Tear/0 -> Page",
                "Run: pen.Dip/0 -> Pen",
                "Run: ((Ink)name).Dry/0 -> Ink",
                "Run: (name as Ink).Spill/0 -> Ink",
                "Run: Fetch.It/0 -> Fetch",
                "Run: got.Use/0 -> App::Box.(:Fetch.It())",
                "Run: reader.Source.Close/0 -> Reader.(Source)",
            ]
        );
    }

    #[test]
    fn a_name_that_may_be_inherited_is_not_taken_for_a_type() {
        let analysis = read(
            "using App.Data;\n\
             class Plain { void Run() { Store.Save(); App.Data.Store.Save(); } }\n\
             class Child : Base { void Run() { Store.Save(); App.Data.Store.Save(); } }\n",
        );
        assert_eq!(
            sites(&analysis),
            [
                "Run: Store.Save/0 -> Store",
                "Run: App.Data.Store.Save/0 -> Plain.(:App.Data.Store)",
                "Run: Store.Save/0 -> Child.(?Store)",
                "Run: App.Data.Store.Save/0 -> Child.(:App.Data.Store)",
            ]
        );
    }

    #[test]
    fn creations_are_calls_of_the_constructor() {
        let analysis = read(
            "namespace App;\n\
             class Lid { public Lid(int size) { } public Lid() : this(1) { } }\n\
             class Tin : Lid {\n\
                 Lid _spare = new(3);\n\
                 public Tin() : base(2) { }\n\
                 Lid Run() { Lid a = new Lid { }; var b = new App.Lid(4); Use(new(5)); return new(6); }\n\
                 void Use(Lid lid) { }\n\
             }\n\
             record Pin(int At) : Mark(At);\n",
        );
        assert_eq!(
            sites(&analysis),
            [
                "Lid: : Lid.Lid/1 -> App::Lid",
                ": new Lid.Lid/1 -> App::Lid",
                "Tin: : Lid.Lid/1 -> App::Lid",
                "Run: new Lid.Lid/0 -> App::Lid",
                "Run: new Lid.Lid/1 -> App::Lid",
                "Run: this.Use/1 -> App::Tin",
                "Run: new Lid.Lid/1 -> App::Lid",
                "Pin: : Mark.Mark/1 -> Mark",
            ]
        );
        assert_eq!(analysis.unresolved_edges.len(), 1);
        assert_eq!(analysis.unresolved_edges[0].kind, "csharp:target_typed_new");
    }

    #[test]
    fn calling_a_delegate_is_a_call_through_a_value() {
        let analysis = read(
            "class Box {\n\
                 Action _done;\n\
                 void Run(Action given) { Action local = null; given(); local(); _done(); nameof(given); }\n\
             }\n",
        );
        let kinds: Vec<(DispatchKind, String)> = analysis
            .dispatch_sites
            .iter()
            .map(|site| (site.kind, site.member.clone()))
            .collect();
        assert_eq!(
            kinds,
            [
                (DispatchKind::PointerParam, String::new()),
                (DispatchKind::PointerLocal, String::new()),
                (DispatchKind::MemberDot, "_done".to_string()),
            ]
        );
        assert!(own_calls(&analysis, "Box::Run").is_empty());
    }

    #[test]
    fn a_name_means_what_its_block_binds() {
        let analysis = read(
            "class Box {\n\
                 Pen item;\n\
                 void Run(object x) {\n\
                     { Lid item = null; item.Shut(); }\n\
                     item.Dip();\n\
                     if (x is Cap a) a.Turn(); else if (x is Nib b) b.Turn();\n\
                     Go(item => item.Any());\n\
                 }\n\
                 void Go(Action<int> f) { }\n\
             }\n",
        );
        assert_eq!(
            sites(&analysis),
            [
                "Run: item.Shut/0 -> Lid",
                "Run: item.Dip/0 -> Pen",
                "Run: a.Turn/0 -> Cap",
                "Run: b.Turn/0 -> Nib",
                "Run: this.Go/1 -> Box",
                "Run: item.Any/0 -> ?",
            ]
        );
    }

    #[test]
    fn a_type_parameter_is_what_it_is_constrained_to() {
        let analysis = read(
            "class Box<T> where T : class, IStore {\n\
                 void Run<U>(T kept, U given) where U : Lid { kept.Save(); given.Shut(); }\n\
             }\n",
        );
        assert_eq!(
            sites(&analysis),
            ["Run: kept.Save/0 -> IStore", "Run: given.Shut/0 -> Lid",]
        );
    }

    #[test]
    fn every_arm_of_a_conditional_is_read() {
        let source = "\
class Box {
#if NET48 // the old one
    void Open() { Old(); }
#elif NET8
    void Open() { New(); }
#else
    void Open() { Other(); }
#endif
    void Run()
    {
#if DEBUG
        Trace();
#else
        Count();
#endif
        Always();
    }
#region Tail
#if !MONO && X
    void Tail() { }
#endif
#endregion
}
";
        let analysis = read(source);
        let mut opens: Vec<(u32, Option<String>, Vec<CallEdge>)> = analysis
            .functions
            .iter()
            .filter(|function| function.name == "Open")
            .map(|function| {
                (
                    function.line_start,
                    function.guard.clone(),
                    function.calls.clone().unwrap(),
                )
            })
            .collect();
        opens.sort_by_key(|(line, _, _)| *line);
        let plain = |name: &str| vec![CallEdge::Plain(name.to_string())];
        assert_eq!(
            opens,
            [
                (3, Some("NET48".to_string()), plain("Old")),
                (5, Some("!NET48 && NET8".to_string()), plain("New")),
                (7, Some("!NET48 && !NET8".to_string()), plain("Other")),
            ]
        );
        let run = function(&analysis, "Box::Run");
        assert_eq!((run.line_start, run.line_end, &run.guard), (9, 17, &None));
        assert_eq!(
            own_calls(&analysis, "Box::Run"),
            ["Always", "Count", "Trace"]
        );
        // The text is the file's, not a reading's.
        assert!(run.body.contains("#if DEBUG"));
        assert_eq!(
            function(&analysis, "Box::Tail").guard.as_deref(),
            Some("(!MONO && X)")
        );
    }

    #[test]
    fn a_directive_in_a_string_or_a_comment_is_text() {
        let source = "class Box {\n\
             string a = @\"\n#if A\n\"\"\n#else\n\";\n\
             /*\n#if B\n*/\n\
             char c = '\"';\n\
             string d = \"\\\"\";\n\
             string e = \"\"\"\n#if C\n\"\"\";\n\
             void Run() { }\n\
             }\n";
        assert!(directive_lines(source).is_empty());
        assert_eq!(names(&read(source)), ["Box::Run"]);
    }

    #[test]
    fn top_level_statements_are_main() {
        let analysis = read(
            "using System;\n\
             var box = new Box();\n\
             box.Open();\n\
             Help();\n\
             void Help() { }\n\
             class Box { public void Open() { } }\n",
        );
        assert_eq!(names(&analysis), ["Main", "Main::Help", "Box::Open"]);
        assert_eq!(
            sites(&analysis),
            [
                "Main: new Box.Box/0 -> Box",
                "Main: box.Open/0 -> Box",
                "Main: Main.Help/0 -> Main"
            ]
        );
    }

    #[test]
    fn calls_outside_methods_are_kept_without_a_caller() {
        let analysis = read(
            "class Box {\n\
                 int _size = Measure(1);\n\
                 int Size => _store.Count();\n\
                 Store _store;\n\
                 static int Measure(int n) => n;\n\
             }\n",
        );
        assert_eq!(
            sites(&analysis),
            [": this.Measure/1 -> Box", "Size: _store.Count/0 -> Store"]
        );
    }

    #[test]
    fn two_types_of_one_name_share_a_row_with_the_text_of_both() {
        let analysis = read(
            "class Result { public int Code; }\n\
             class Result<T> { public T Value; }\n",
        );
        assert_eq!(analysis.types.len(), 1);
        let result = &analysis.types[0];
        let members: Vec<&str> = result.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(members, ["Code", "Value"]);
        assert!(result.definition.contains("Code") && result.definition.contains("Value"));
    }

    #[test]
    fn an_unreadable_member_does_not_hide_the_others() {
        let analysis = read(
            "class Box {\n\
                 void Open() { }\n\
                 public int ??? ;\n\
                 void Shut() { }\n\
             }\n",
        );
        let names = names(&analysis);
        assert!(names.contains(&"Box::Open".to_string()), "{names:?}");
        assert!(names.contains(&"Box::Shut".to_string()), "{names:?}");
    }

    #[test]
    fn the_text_of_a_type_leaves_out_the_bodies() {
        let analysis = read(
            "class Box {\n\
                 // How full.\n\
                 int _level = 3;\n\
                 Action _go = () => {\n    Run();\n    };\n\
                 public int Level { get { return _level; } set {\n    _level = value;\n    } }\n\
                 public void Fill(int by)\n\
                 {\n    if (by > 0) {\n        _level += by;\n    }\n}\n\
                 class Lid {\n    void Shut()\n    {\n        Log();\n    }\n}\n\
             }\n",
        );
        let text = &analysis.types.iter().find(|ty| ty.name == "Box").unwrap();
        assert_eq!(
            text.definition,
            "class Box {\n\
                 // How full.\n\
                 int _level = 3;\n\
                 Action _go = () => {\n    Run();\n    };\n\
                 public int Level { get { return _level; } set { ... } }\n\
                 public void Fill(int by)\n\
                 { ... }\n\
                 class Lid {\n    void Shut()\n    { ... }\n}\n\
             }"
        );
    }

    #[test]
    fn a_member_with_code_is_a_function() {
        let analysis = read(
            "class Box {\n\
                 int _size;\n\
                 Lid _lid;\n\
                 public int Plain { get; set; }\n\
                 public int Size\n\
                 {\n\
                     get { return _size; }\n\
                     set { Check(value); _lid.Shut(); }\n\
                 }\n\
                 public int Twice => Size * 2;\n\
                 public string this[int at] { get { return _lid.Name(at); } }\n\
                 public event Action Done { add { Check(1); } remove { } }\n\
                 public static Box operator +(Box a, Box b) { a.Check(1); return a; }\n\
                 public static implicit operator string(Box a) => a.ToText();\n\
                 void Check(int n) { }\n\
             }\n",
        );
        assert_eq!(
            names(&analysis),
            [
                "Box::Size",
                "Box::Twice",
                "Box::this[]",
                "Box::Done",
                "Box::operator+",
                "Box::operator string",
                "Box::Check",
            ]
        );
        let size = function(&analysis, "Box::Size");
        assert_eq!((size.line_start, size.line_end), (5, 9));
        assert_eq!(size.return_type, "int");
        assert_eq!(
            sites(&analysis),
            [
                "Size: this.Check/1 -> Box",
                "Size: _lid.Shut/0 -> Lid",
                "this[]: _lid.Name/1 -> Lid",
                "Done: this.Check/1 -> Box",
                "operator+: a.Check/1 -> Box",
                "operator string: a.ToText/0 -> Box",
            ]
        );
    }

    #[test]
    fn a_method_handed_over_is_a_site_of_its_own_kind() {
        let analysis = read(
            "partial class Window : Form {\n\
                 void Init(List<int> items) {\n\
                     this.open.Click += new System.EventHandler(this.open_Click);\n\
                     shut.Click += shut_Click;\n\
                     items.ForEach(Print);\n\
                     Action<int> later = Print;\n\
                     Use(items, nameof(Print), other);\n\
                     void Local() { }\n\
                     Run(Local);\n\
                 }\n\
                 void Print(int n) { }\n\
             }\n",
        );
        let handed: Vec<String> = analysis
            .dispatch_sites
            .iter()
            .filter(|site| site.kind == DispatchKind::MethodGroup)
            .map(|site| {
                format!(
                    "{} {} {}",
                    site.line,
                    site.member,
                    site.receiver_type.as_deref().unwrap_or("?")
                )
            })
            .collect();
        assert_eq!(
            handed,
            [
                "3 open_Click Window",
                "4 shut_Click Window",
                "5 Print Window",
                "6 Print Window",
                "9 Local Window::Init",
            ]
        );
    }

    #[test]
    fn a_receiver_other_files_type_keeps_the_way_there() {
        let analysis = read(
            "using App;\n\
             class Plain {\n\
                 async Task Run(Store store) {\n\
                     var one = store.Load(1);\n\
                     one.Save();\n\
                     foreach (var each in store.All()) each.Buyer.Save();\n\
                     var kept = await Cache.Open().Get(2);\n\
                     kept[0].Save();\n\
                 }\n\
             }\n\
             partial class Part {\n\
                 void Run() { var one = Find(); one.Save(); var two = Current; two.Save(); }\n\
             }\n",
        );
        let saves: Vec<String> = sites(&analysis)
            .into_iter()
            .filter(|site| site.contains(".Save"))
            .collect();
        assert_eq!(
            saves,
            [
                "Run: one.Save/0 -> Store.(Load())",
                "Run: each.Buyer.Save/0 -> Store.(All().[].Buyer)",
                "Run: kept[0].Save/0 -> Plain.(:Cache.Open().Get().await.[i])",
                "Run: one.Save/0 -> Part.(Find())",
                "Run: two.Save/0 -> Part.(?Current)",
            ]
        );
    }

    #[test]
    fn a_path_is_walked_through_the_types_rows_give() {
        let mut walk = Walk::from_type("Store");
        walk.follow(["Task<IDictionary<string, Shop.Order[]>?>"]);
        for step in ["await", "[i]", "[]"] {
            assert!(!Walk::is_member(step));
            walk.within(step);
        }
        assert_eq!(walk.path(), Some("Shop::Order"));
        // Two declarations that disagree say nothing.
        walk.follow(["Order", "Customer"]);
        assert_eq!(walk.path(), None);
    }

    #[test]
    fn a_type_names_its_bases_and_a_method_whether_it_can_be_replaced() {
        let analysis = read(
            "namespace App;\n\
             interface IStore<T> : IDisposable { void Save(T item); static void Make() { } }\n\
             abstract class Base { public virtual void Load() { } protected abstract void Fill(); void Own() { } }\n\
             class FileStore : Base, IStore<Order> {\n\
                 public override void Load() { }\n\
                 public void Save(Order item) { }\n\
                 protected override void Fill() { }\n\
             }\n\
             record Pin(int At) : Mark(At), IEquatable<Pin>;\n\
             enum Mode : byte { A }\n",
        );
        let bases: Vec<String> = analysis
            .base_classes
            .iter()
            .map(|row| format!("{} {:?} {}", row.child, row.ordinal.unwrap(), row.base))
            .collect();
        assert_eq!(
            bases,
            [
                "App::FileStore 0 App::Base",
                "App::FileStore 1 App::IStore",
                "App::IStore 0 IDisposable",
                "App::Pin 0 Mark",
                "App::Pin 1 IEquatable",
            ]
        );
        let mut replaceable: Vec<String> = analysis
            .functions
            .iter()
            .filter(|function| function.is_virtual)
            .map(|function| format!("{}:{}", function.line_start, function.name))
            .collect();
        replaceable.sort();
        assert_eq!(
            replaceable,
            ["2:Save", "3:Fill", "3:Load", "5:Load", "7:Fill"]
        );
    }
}
