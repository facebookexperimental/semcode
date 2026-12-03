// SPDX-License-Identifier: MIT OR Apache-2.0
use anyhow::Result;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Parser, Query, QueryCursor, Tree};

use crate::types::{
    bare_use_site_target, AccessKind, ArgumentFunction, BaseClass, CallEdge, DataAccess,
    DispatchKind, DispatchSite, FieldInfo, FileInclude, FunctionInfo, GlobalTypeRegistry,
    GlobalVariable, MacroParams, ParameterInfo, ReceiverForm, Registration, RegistrationKind,
    TypeInfo, ARRAY_ELEMENT_MEMBER, STATIC_CALL_MEMBER,
};
// TemporaryCallRelationship import removed - call relationships are now embedded in function JSON columns
use crate::hash::compute_file_hash;

// One cursor for a whole-tree walk, visiting nodes in stack-pop DFS
// order (siblings reversed) exactly like the hand-rolled `stack` +
// `node.walk()` loops this replaces, so emission order — and whichever
// row `keep_innermost` keeps — does not change. The visitor returns
// whether to descend: `false` prunes the subtree, matching a `continue`
// placed before the children push; a `continue` after it maps to `true`
// with the body skipped.
fn preorder_prune<'t>(
    root: tree_sitter::Node<'t>,
    visit: &mut impl FnMut(tree_sitter::Node<'t>) -> bool,
) {
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !visit(node) {
            continue;
        }
        cursor.reset(node);
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    C,
    Cpp,
    Rust,
    Python,
    Zig,
}

/// Shared extraction logic: queries, tag encoding, qualifier and guard
/// rules. A bump re-reads every language, so this rides along in each
/// version below. A tree-sitter core bump changes what every grammar
/// parses through, so it bumps this too.
pub const EXTRACTOR_VERSION: u32 = 15;

/// Grammar versions, pinned to Cargo.lock by `grammar_versions_match_the_lockfile`.
/// A bump re-reads only its language: each file records the version of
/// the language that read it, and staleness is per file, not per index.
pub const TREE_SITTER_C_VERSION: &str = "0.24.2";
pub const TREE_SITTER_CPP_VERSION: &str = "0.23.4";
pub const TREE_SITTER_PYTHON_VERSION: &str = "0.25.0";
pub const TREE_SITTER_RUST_VERSION: &str = "0.24.2";
pub const TREE_SITTER_ZIG_VERSION: &str = "1.1.2";

/// Whole-file extraction revision per language: widening capture in one
/// language re-reads only files a grammar reads, and each language's
/// revision moves on its own, so a change in one never re-reads
/// another's files. `.S` and unknown extensions record no grammar,
/// so no revision here moves them.
///
/// The revision versions calls and data accesses together: a file's rows
/// are one extraction, so a call-side change (receiver typing, import
/// resolution) bumps the same number a data-access change would. The
/// recorded token keeps the historical `da.N` spelling: renaming the
/// token would re-read every indexed file in every language, so only
/// the constant names moved.
pub const EXTRACTION_REVISION_C: u32 = 0;
pub const EXTRACTION_REVISION_CPP: u32 = 1;
pub const EXTRACTION_REVISION_RUST: u32 = 1;
pub const EXTRACTION_REVISION_PYTHON: u32 = 2;
pub const EXTRACTION_REVISION_ZIG: u32 = 1;

/// Revision of the rule that reads a `.h` file as C or C++ by its text
/// (`header_language`). A bump re-reads headers and nothing else.
pub const HEADER_RULE_REVISION: u32 = 2;

/// The grammar a language parses through, and its data-access revision.
fn grammar_version(language: Language) -> String {
    let grammar = match language {
        Language::C => format!("tree-sitter-c-{TREE_SITTER_C_VERSION}"),
        Language::Cpp => format!("tree-sitter-cpp-{TREE_SITTER_CPP_VERSION}"),
        Language::Python => format!("tree-sitter-python-{TREE_SITTER_PYTHON_VERSION}"),
        Language::Rust => format!("tree-sitter-rust-{TREE_SITTER_RUST_VERSION}"),
        Language::Zig => format!("tree-sitter-zig-{TREE_SITTER_ZIG_VERSION}"),
    };
    let extraction = match language {
        Language::C => EXTRACTION_REVISION_C,
        Language::Cpp => EXTRACTION_REVISION_CPP,
        Language::Python => EXTRACTION_REVISION_PYTHON,
        Language::Rust => EXTRACTION_REVISION_RUST,
        Language::Zig => EXTRACTION_REVISION_ZIG,
    };
    format!("{grammar}+da.{extraction}")
}

/// The extractor version that reads a language: shared logic plus the
/// grammar that language parses through, plus that language's
/// data-access revision.
pub fn extractor_version(language: Language) -> String {
    format!("{EXTRACTOR_VERSION}+{}", grammar_version(language))
}

/// The version a `.h` file records while its text picks its language: both
/// grammars that may read it, and the rule that picks. The staleness checks
/// know a file by its path, not its text, so a header records the pair
/// rather than the one that read it, and a bump to either grammar, or to
/// the rule, re-reads every header.
pub fn header_extractor_version() -> String {
    format!(
        "{EXTRACTOR_VERSION}+{}+{}+h.{HEADER_RULE_REVISION}",
        grammar_version(Language::C),
        grammar_version(Language::Cpp)
    )
}

/// Every language's version, so a tree-sitter bump re-reads only its
/// language: each language parses and queries only its own grammar, and
/// versions move independently. The shared part moves them all together.
pub fn extractor_versions() -> std::collections::HashMap<Language, String> {
    [
        Language::C,
        Language::Cpp,
        Language::Rust,
        Language::Python,
        Language::Zig,
    ]
    .into_iter()
    .map(|language| (language, extractor_version(language)))
    .collect()
}

/// The version a file records: the version of the language that reads it.
/// A `.h` file records [`header_extractor_version`] while its text picks its
/// language, and C++'s when the index reads every header as C++, so
/// switching between the two makes every header stale on its own account.
/// An extension no language reads records the shared version alone: no
/// grammar is involved, so a grammar bump must not re-read it while a shared
/// bump must.
pub fn extractor_version_for_file(path: &std::path::Path, headers_as_cpp: bool) -> String {
    if crate::asm::is_asm_path(path) {
        // The scanner versions alone: a scanner fix re-reads only `.S`
        // (which records `N+asm-M`), never the grammars' rows.
        return format!("{EXTRACTOR_VERSION}+asm-{}", crate::asm::ASM_VERSION);
    }
    if !headers_as_cpp && is_h_path(path) {
        return header_extractor_version();
    }
    match Language::from_path_with_headers(path, headers_as_cpp) {
        Some(language) => extractor_version(language),
        None => EXTRACTOR_VERSION.to_string(),
    }
}

/// A `.h` file: a header of either language.
fn is_h_path(path: &Path) -> bool {
    path.extension().and_then(|ext| ext.to_str()) == Some("h")
}

impl Language {
    /// Detect language from file extension. A `.h` file is C by its path
    /// alone: [`Self::from_source`] reads its text to choose, and the
    /// per-index decision to read every header as C++ lives in
    /// [`Self::from_path_with_headers`] and is recorded in `schema_meta`.
    pub fn from_path(path: &Path) -> Option<Self> {
        Self::from_path_with_headers(path, false)
    }

    /// The language a file is read as, given its text: by extension, and a
    /// `.h` file as C++ when its code uses C++ (see `header_language`),
    /// unless the index reads every header as C++.
    pub fn from_source(path: &Path, source: &str, headers_as_cpp: bool) -> Option<Self> {
        match Self::from_path_with_headers(path, headers_as_cpp) {
            Some(Language::C)
                if is_h_path(path) && crate::header_language::reads_as_cpp(source) =>
            {
                Some(Language::Cpp)
            }
            language => language,
        }
    }

    /// Detect language from file extension, reading `.h` as C++ when the
    /// index was built that way.
    pub fn from_path_with_headers(path: &Path, headers_as_cpp: bool) -> Option<Self> {
        path.extension()
            .and_then(|ext| ext.to_str())
            .and_then(|ext| match ext {
                "c" => Some(Language::C),
                "h" if !headers_as_cpp => Some(Language::C),
                "cpp" | "cc" | "cxx" | "c++" | "hh" | "hpp" | "hxx" | "h++" | "hip" | "cu"
                | "cuh" => Some(Language::Cpp),
                "h" => Some(Language::Cpp),
                "rs" => Some(Language::Rust),
                "py" => Some(Language::Python),
                "zig" => Some(Language::Zig),
                _ => None,
            })
    }
}

/// One step of a C++ qualified-id's scope: a plain name, or a template
/// with its arguments as written, for the primary-template strip.
enum CppScopeSegment {
    Plain(String),
    Template {
        name: String,
        arguments: Vec<String>,
    },
}

/// Context for extracting code elements from a parsed tree
pub struct ExtractionContext<'a> {
    pub tree: &'a Tree,
    pub source: &'a str,
    pub file_path: &'a Path,
    pub git_hash: &'a str,
    pub source_root: Option<&'a Path>,
    pub language: Language,
}

/// The typedefs C and C++ write alike: a name for a type, and a name for a
/// pointer to a function. Compiled once per grammar: a query belongs to the
/// grammar it was built for.
const TYPEDEF_PATTERNS: &str = r#"
            (type_definition
                type: (_) @underlying_type
                declarator: (type_identifier) @typedef_name
            ) @typedef

            (type_definition
                type: (_) @underlying_type
                declarator: (function_declarator
                    declarator: (parenthesized_declarator
                        (pointer_declarator declarator: (type_identifier) @typedef_name)
                    )
                    parameters: (parameter_list) @pointer_params
                )
            ) @typedef
        "#;

struct LanguageQueries {
    function_query: Query,
    comment_query: Query,
    type_query: Query,
    typedef_query: Option<Query>, // Not needed for Rust
    macro_query: Query,
    call_query: Query,
}

/// What macro extraction yields: the macros themselves and the facts their
/// bodies hold, which belong to the same tables as any other code's.
type ExtractedMacros = (
    Vec<FunctionInfo>,
    Vec<DispatchSite>,
    Vec<Registration>,
    Vec<ArgumentFunction>,
    Vec<crate::types::UnresolvedEdge>,
);

/// What a healed parse adds to a file's macros: the definitions the original
/// parse could not see, and what their bodies do.
#[derive(Debug, Default)]
struct GraftedMacros {
    macros: Vec<FunctionInfo>,
    dispatch_sites: Vec<DispatchSite>,
    registrations: Vec<Registration>,
    argument_functions: Vec<ArgumentFunction>,
    unresolved_edges: Vec<crate::types::UnresolvedEdge>,
}

impl GraftedMacros {
    /// A graft that was refused: the original macros, and nothing from the
    /// healed tree.
    fn keeping(macros: Vec<FunctionInfo>) -> Self {
        Self {
            macros,
            ..Default::default()
        }
    }
}

/// What one file yields.
#[derive(Debug, Default)]
pub struct FileAnalysis {
    pub functions: Vec<FunctionInfo>,
    pub types: Vec<TypeInfo>,
    pub macros: Vec<FunctionInfo>,
    /// Calls that dispatch through a value; their targets are resolved later.
    pub dispatch_sites: Vec<DispatchSite>,
    /// Data accesses on structs (`s->tag`): the struct each
    /// selects from resolves later.
    pub data_accesses: Vec<DataAccess>,
    /// Functions installed in struct members: what those sites can reach.
    pub registrations: Vec<Registration>,
    /// Functions named as call arguments: what a callee was handed.
    pub argument_functions: Vec<ArgumentFunction>,
    /// Edges that cannot be recorded, with where to look for the other side.
    pub unresolved_edges: Vec<crate::types::UnresolvedEdge>,
    /// File-scope variables of aggregate type.
    pub globals: Vec<GlobalVariable>,
    /// `#include` and `#include_next` directives from C/C++ files.
    pub includes: Vec<FileInclude>,
    /// Direct base classes each class names, as written.
    pub base_classes: Vec<BaseClass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RawInclude {
    line: u32,
    target: String,
    is_system: bool,
    is_next: bool,
    is_computed: bool,
    is_guarded: bool,
    byte_start: usize,
}

/// What one `use` names for the head rewrite: the bound name, the
/// resolved path, and where it holds. The rewrite reads only aliases
/// holding at the call site, innermost first.
struct UseAlias {
    name: String,
    path: String,
    scope: Vec<usize>,
    func: Option<usize>,
}

/// Calls found in one file: resolved edges, and dispatch sites whose targets
/// are not known until query time.
#[derive(Debug, Default)]
struct CallExtraction {
    /// Sorted by call start so each function can find its slice by byte range.
    calls: Vec<(String, usize, usize)>,
    member_sites: Vec<RawDispatchSite>,
    /// Call heads outside the query shapes, with where they sit. The
    /// index stores each as an unresolved edge naming the shape, so an
    /// unusual shape stays findable.
    fallback_calls: Vec<(String, usize, u32)>,
    /// Function-pointer variables declared in this file, so that a call
    /// naming one of them is recognised as dispatch rather than a call to a
    /// function of that name.
    pointer_vars: Vec<PointerVar>,
    registrations: Vec<RawRegistration>,
    argument_functions: Vec<RawArgumentFunction>,
    globals: Vec<RawGlobal>,
    includes: Vec<RawInclude>,
    /// Python call-receiver facts (scopes, globals, classes, attribute
    /// types), built once per file so attribution can tag typed receivers
    /// and constructor calls without rewalking the tree per function.
    python_scopes: Option<PythonCallScopes>,
}

/// What one fused preorder over a file yields: every fact the four
/// whole-tree consumer walks used to collect separately. One traversal
/// feeds four vecs; each vec sees its nodes in the same preorder the
/// dedicated walk produced, so emission order does not change.
#[derive(Debug, Default)]
struct WalkBFacts {
    registrations: Vec<RawRegistration>,
    argument_functions: Vec<RawArgumentFunction>,
    pointer_vars: Vec<PointerVar>,
    globals: Vec<RawGlobal>,
    includes: Vec<RawInclude>,
}

/// What a macro body yields once parsed.
#[derive(Debug, Default)]
struct MacroBodyFacts {
    calls: Vec<String>,
    types: Vec<String>,
    sites: Vec<RawDispatchSite>,
    registrations: Vec<RawRegistration>,
    argument_functions: Vec<RawArgumentFunction>,
}

/// One function match with everything the attribution half needs, owned
/// so matches can be ordered smallest-range first before any site is
/// claimed. A range that contains another then claims nothing: the
/// innermost holder always runs first.
struct ParsedFunction<'a> {
    name: String,
    return_type: Option<String>,
    parameters: Vec<ParameterInfo>,
    line_start: u32,
    line_end: u32,
    function_start_byte: usize,
    function_end_byte: usize,
    body_start_byte: usize,
    function_node: Option<tree_sitter::Node<'a>>,
    declaration_node: Option<tree_sitter::Node<'a>>,
    has_body: bool,
}

/// A designated initializer before it is attributed to a function.
#[derive(Debug, Clone)]
struct RawRegistration {
    container_type: String,
    /// For `base->field->member = f`: what the file proves about the base,
    /// and the path of fields read from it. Set only when `container_type`
    /// could not be read from the file directly.
    container_base_type: Option<String>,
    container_field: Option<String>,
    member: String,
    target: String,
    byte_start: usize,
    line: u32,
    kind: RegistrationKind,
}

impl RawRegistration {
    fn attribute(&self, enclosing: &str, file_path: &str, git_hash: &str) -> Registration {
        Registration {
            container_type: self.container_type.clone(),
            container_base_type: self.container_base_type.clone(),
            container_field: self.container_field.clone(),
            member: self.member.clone(),
            target: self.target.clone(),
            file_path: file_path.to_string(),
            git_file_hash: git_hash.to_string(),
            byte_start: self.byte_start as u64,
            line: self.line,
            enclosing_function: enclosing.to_string(),
            kind: self.kind,
        }
    }
}

/// What a function does with a parameter it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParameterFate {
    /// Written into a struct member, which is where a dispatch site finds it.
    StoredIn {
        /// Empty where the body alone does not say what the container is.
        container_type: String,
        member: String,
    },
    /// Passed to another call, which is how a wrapper registers.
    HandedOn { callee: String, argument_index: u32 },
    /// Called directly.
    Invoked,
}

/// What one pass over a file's functions yields.
#[derive(Debug, Default)]
struct ExtractedFunctions {
    functions: Vec<FunctionInfo>,
    dispatch_sites: Vec<DispatchSite>,
    registrations: Vec<Registration>,
    argument_functions: Vec<ArgumentFunction>,
    unresolved_edges: Vec<crate::types::UnresolvedEdge>,
}

/// A function whose definition a macro opens.
#[derive(Debug, Clone)]
struct MacroDefinedFunction {
    name: String,
    start_byte: usize,
    end_byte: usize,
    line_start: u32,
    line_end: u32,
    guard: Option<String>,
}

/// A file-scope variable, before its file is known.
#[derive(Debug, Clone)]
struct RawGlobal {
    name: String,
    type_name: String,
    line: u32,
}

/// A call argument naming an identifier, before it is attributed to the
/// function containing the call.
#[derive(Debug, Clone)]
struct RawArgumentFunction {
    callee: String,
    target: String,
    argument_index: u32,
    taken_address: bool,
    subject_type: Option<String>,
    subject_member: Option<String>,
    byte_start: usize,
    line: u32,
}

impl RawArgumentFunction {
    fn attribute(&self, enclosing: &str, file_path: &str, git_hash: &str) -> ArgumentFunction {
        ArgumentFunction {
            target: self.target.clone(),
            callee: self.callee.clone(),
            argument_index: self.argument_index,
            taken_address: self.taken_address,
            subject_type: self.subject_type.clone(),
            subject_member: self.subject_member.clone(),
            file_path: file_path.to_string(),
            git_file_hash: git_hash.to_string(),
            byte_start: self.byte_start as u64,
            line: self.line,
            enclosing_function: enclosing.to_string(),
        }
    }
}

/// Names bound to values, by scope, used to tell an argument that names a
/// function from one that names a variable.
struct ValueNames {
    file_scope: HashSet<String>,
    per_function: Vec<(usize, usize, HashSet<String>)>,
}

impl ValueNames {
    fn contains(&self, name: &str, at: usize) -> bool {
        self.file_scope.contains(name)
            || self
                .per_function
                .iter()
                .any(|(start, end, names)| at >= *start && at < *end && names.contains(name))
    }
}

/// A declared function-pointer variable or parameter.
#[derive(Debug, Clone)]
struct PointerVar {
    name: String,
    /// Where the declaration sits, used to scope it to its function.
    byte_start: usize,
    /// The function it is initialised with, when the declaration says.
    target: Option<String>,
    is_parameter: bool,
}

/// A dispatch site before it is attributed to the function containing it.
#[derive(Debug, Clone)]
struct RawDispatchSite {
    member: String,
    receiver_expr: Option<String>,
    /// The struct or union the receiver was declared as, when the file says
    /// so. Filled in after extraction, once the declarations are in scope.
    receiver_type: Option<String>,
    /// For `base->field->member()`, what the file proves about `base` and
    /// which field the receiver reads from it.
    receiver_base_type: Option<String>,
    receiver_field: Option<String>,
    receiver_bound: Option<String>,
    /// How many arguments the call passes. Counted where the member block
    /// runs; the other constructions name no call, so they carry none.
    arity: Option<u32>,
    /// The call's argument texts, in order, where the member block runs.
    /// Read in the typing pass below: literals classify on their own, and
    /// bare identifiers resolve through the declarations of the function
    /// that holds the call.
    /// Naming no call carries none, like the count.
    arg_texts: Option<Vec<String>>,
    /// The type of each argument, in order, filled in by the typing pass.
    /// `None` where any argument stays unproven, so those sites keep the
    /// count-only answer.
    arg_types: Option<Vec<String>>,
    /// How the receiver variable is declared, filled in by the typing
    /// pass beside the type: `object` for a value, `indirect` for a
    /// pointer or a reference. `None` where the declaration says nothing
    /// usable, so the site keeps the static answer.
    receiver_form: Option<ReceiverForm>,
    kind: DispatchKind,
    byte_start: usize,
    line: u32,
    target: Option<String>,
}

impl RawDispatchSite {
    fn attribute(&self, caller_name: &str, file_path: &str, git_hash: &str) -> DispatchSite {
        DispatchSite {
            caller_name: caller_name.to_string(),
            file_path: file_path.to_string(),
            git_file_hash: git_hash.to_string(),
            byte_start: self.byte_start as u64,
            line: self.line,
            member: self.member.clone(),
            receiver_expr: self.receiver_expr.clone(),
            receiver_type: self.receiver_type.clone(),
            receiver_base_type: self.receiver_base_type.clone(),
            receiver_field: self.receiver_field.clone(),
            receiver_bound: self.receiver_bound.clone(),
            arity: self.arity,
            arg_types: self.arg_types.clone(),
            receiver_form: self.receiver_form,
            kind: self.kind,
            target: self.target.clone(),
        }
    }
}

/// What a Rust function body proves about its names: the byte range, the
/// declared types in scope, and the trait bounds on its generic parameters.
type RustScope = (
    usize,
    usize,
    HashMap<String, String>,
    HashMap<String, String>,
);

/// A data access on a struct before it is attributed to the
/// function containing it.
#[derive(Debug, Clone)]
struct RawDataAccess {
    name: String,
    access: AccessKind,
    receiver_expr: Option<String>,
    /// The receiver's declared type, when the file says so. Filled in
    /// after extraction, once the declarations are in scope.
    container_type: Option<String>,
    /// For `dev->priv->tag`, what the file proves about `dev` and which
    /// name the receiver reads from it.
    container_base_type: Option<String>,
    container_field: Option<String>,
    /// Byte offset of the accessed name, not the expression: two
    /// accesses of one name on one line still differ here.
    byte_start: usize,
    line: u32,
}

impl RawDataAccess {
    fn attribute(&self, caller_name: &str, file_path: &str, git_hash: &str) -> DataAccess {
        DataAccess {
            caller_name: caller_name.to_string(),
            file_path: file_path.to_string(),
            git_file_hash: git_hash.to_string(),
            byte_start: self.byte_start as u64,
            line: self.line,
            name: self.name.clone(),
            container_type: self.container_type.clone(),
            container_base_type: self.container_base_type.clone(),
            container_field: self.container_field.clone(),
            access: self.access,
            receiver_expr: self.receiver_expr.clone(),
        }
    }
}

/// One function body's byte span, the types its parameters and locals
/// declare, and the enclosing class qualifier that types `this`.
/// (The qualifier stays `None` for Python: `self` types through the
/// declared map instead, spelled the way call edges spell it.)
type AccessScope = (
    usize,
    usize,
    HashMap<String, Option<String>>,
    Option<String>,
);

/// Flow facts for one Python file: timestamped bindings per
/// function scope (byte, name, type) in source order, textual
/// rebinding events per scope (byte offset, name; `None` is a star
/// import and kills every name), loop head events beside their loop
/// (a loop that can rebind anything pushes a star), and the
/// attribute deletions with their deleter's function span and byte.
#[derive(Debug, Default, Clone)]
pub(crate) struct PythonFlow {
    bindings: Vec<Vec<(usize, String, Option<String>)>>,
    events: Vec<Vec<(usize, Option<String>)>>,
    attr_dels: Vec<(String, String, usize, usize, usize)>,
}

/// Where one rebinding sits: straight-line code runs once in order,
/// conditionals may never run, and loop bodies run back over their
/// own reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PythonRebindCtx {
    Straight,
    Conditional,
    Loop,
}

/// The per-scope facts one overlay walk reads: what the scope
/// declares, what it skips, and the class table for constructions.
struct PythonScopeRead<'a> {
    declared: &'a HashMap<String, Option<String>>,
    skip: &'a std::collections::HashSet<String>,
    class_scopes: PythonClassScopes<'a>,
}

/// The per-scope timeline one overlay walk fills: timestamped bindings
/// beside their killing events.
struct PythonScopeWrite<'a> {
    bindings: &'a mut Vec<(usize, String, Option<String>)>,
    events: &'a mut Vec<(usize, Option<String>)>,
}

/// The finished timelines one class-body pass reads: every function
/// scope's span beside its stamped bindings and events. Three slices,
/// one bundle, so the class pass takes seven arguments, not nine.
struct PythonTimelines<'a> {
    scopes: &'a [AccessScope],
    bindings: &'a [Vec<(usize, String, Option<String>)>],
    events: &'a [Vec<(usize, Option<String>)>],
}

/// Classes nested in one class body: each name, its qualified spelling,
/// and its definition byte for order checks.
type PythonBodyClasses = Vec<(String, String, usize)>;

/// One enclosing scope's finished timeline: its span rank beside its
/// stamped bindings and killing events.
type PythonEnclosingTimeline = (
    usize,
    Vec<(usize, String, Option<String>)>,
    Vec<(usize, Option<String>)>,
);

/// The class definitions one class lookup reads: classes by defining
/// scope (module or one function body each) beside the class bodies
/// holding nested definitions, plus the finished module bindings for
/// the passes that run after the module level. The module pass reads
/// its own live map instead, and the overlay resolves modules through
/// its own closure, so those two bundles carry no snapshot.
struct PythonClassScopes<'a> {
    scopes: &'a [AccessScope],
    scope_classes: &'a HashMap<Option<usize>, HashMap<String, String>>,
    body_classes: &'a [(usize, usize, PythonBodyClasses)],
    globals: Option<&'a HashMap<String, Option<String>>>,
}

/// What one Python file proves about its call receivers: the
/// per-function declared types the data-access scopes already build
/// (parameters, annotated locals, `self` and `cls`), the module-level
/// bindings, the classes the file defines by defining scope (module
/// or one function body each, with their qualified spellings), the
/// classes nested in class bodies for reads positioned inside them,
/// and the attribute types constructors prove. A name the
/// file rebinds to something else — or to nothing provable — maps to
/// `None`, so a use never reads a stale type.
#[derive(Debug, Default, Clone)]
pub(crate) struct PythonCallScopes {
    pub(crate) scopes: Vec<AccessScope>,
    pub(crate) globals: HashMap<String, Option<String>>,
    pub(crate) scope_classes: HashMap<Option<usize>, HashMap<String, String>>,
    pub(crate) body_classes: Vec<(usize, usize, PythonBodyClasses)>,
    pub(crate) attrs: HashMap<String, HashMap<String, Option<String>>>,
    pub(crate) flow: PythonFlow,
}

/// An identifier and nothing else: `ops`, but not `ops->fn` or `get()`.
fn is_plain_name(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with(|c: char| c.is_numeric())
        && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// A plain or dotted name and nothing else: `Bar` or `mod.Foo`, but
/// not `list[mod.Foo]` or an empty segment.
fn is_dotted_path(text: &str) -> bool {
    !text.is_empty() && text.split('.').all(is_plain_name)
}

/// Whether a resolved annotation names no class: `Any`, `object`, and
/// a bare `Optional`, qualified by `typing` or not. A module's own
/// member of the same spelling (`mod.Any`) still names its class.
fn is_python_synonym(name: &str) -> bool {
    matches!(
        name,
        "Any" | "object" | "Optional" | "typing.Any" | "typing.object" | "typing.Optional"
    )
}

/// `base->field`, `base.field`, or a longer chain of them: the base and the
/// fields read from it, in order.
///
/// `display->parent->dsb` gives `display` and `parent.dsb`. Every part has to
/// be a plain name — an index, a call or a cast in the middle needs more than
/// a field lookup, and the whole receiver is left untyped rather than
/// half-read.
fn field_path(text: &str) -> Option<(&str, String)> {
    let mut parts = text.split("->").flat_map(|part| part.split('.'));

    let base = parts.next()?;
    if !is_plain_name(base) {
        return None;
    }

    let fields: Vec<&str> = parts.collect();
    if fields.is_empty() || !fields.iter().all(|field| is_plain_name(field)) {
        return None;
    }

    Some((base, fields.join(".")))
}

/// Collapse runs of whitespace (including newlines) into single spaces.
fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub struct TreeSitterAnalyzer {
    c_parser: Parser,
    cpp_parser: Parser,
    rust_parser: Parser,
    python_parser: Parser,
    zig_parser: Parser,
    c_queries: &'static LanguageQueries,
    cpp_queries: &'static LanguageQueries,
    rust_queries: &'static LanguageQueries,
    python_queries: &'static LanguageQueries,
    zig_queries: &'static LanguageQueries,
    /// Read every `.h` file as C++, rather than choosing by its text.
    /// Per-index state, recorded in `schema_meta` when the index is built;
    /// off everywhere else, including every test.
    headers_as_cpp: bool,
}

/// A table of function pointers, and the typedef that hid that fact when the
/// declaration did not spell it out.
struct Table {
    name: String,
    /// The element type, when it is a name defined elsewhere. `None` means
    /// the declarator itself said the elements are functions.
    element_type: Option<String>,
}

/// Rounds of blanking a file gets before recovery gives up on it.
///
/// Measured over Linux 28a2bc7211da, where 1,639 files enter recovery: a cap
/// of one reads 572 recovered names in 110 files, two reads 673 in 136, and
/// four reads 681 in 139 and is where it stops improving. The last two rounds
/// buy 8 names for 317 of the 2,003 second parses, which is a rounding error
/// against the cost of indexing the tree at all -- so this is set where
/// recovery stops finding rather than where the returns thin out.
const HEAL_ROUND_CAP: usize = 4;

impl TreeSitterAnalyzer {
    pub fn new() -> Result<Self> {
        // Initialize C parser and queries
        let c_language = tree_sitter_c::LANGUAGE.into();
        let mut c_parser = Parser::new();
        c_parser.set_language(&c_language)?;

        // Initialize C++ parser and queries
        let cpp_language = tree_sitter_cpp::LANGUAGE.into();
        let mut cpp_parser = Parser::new();
        cpp_parser.set_language(&cpp_language)?;

        // Initialize Rust parser and queries
        let rust_language = tree_sitter_rust::LANGUAGE.into();
        let mut rust_parser = Parser::new();
        rust_parser.set_language(&rust_language)?;

        // Initialize Python parser and queries
        let python_language = tree_sitter_python::LANGUAGE.into();
        let mut python_parser = Parser::new();
        python_parser.set_language(&python_language)?;

        // Initialize Zig parser and queries (Zig 0.16 syntax)
        let zig_language = tree_sitter_zig::LANGUAGE.into();
        let mut zig_parser = Parser::new();
        zig_parser.set_language(&zig_language)?;

        // Compiled once for the process, not once per analyzer: see
        // c_queries() below.
        let c_queries = Self::c_queries()?;
        let cpp_queries = Self::cpp_queries()?;
        let rust_queries = Self::rust_queries()?;
        let python_queries = Self::python_queries()?;
        let zig_queries = Self::zig_queries()?;

        Ok(TreeSitterAnalyzer {
            c_parser,
            cpp_parser,
            rust_parser,
            python_parser,
            zig_parser,
            c_queries,
            cpp_queries,
            rust_queries,
            python_queries,
            zig_queries,
            headers_as_cpp: false,
        })
    }

    /// Read every `.h` file as C++ for this analyzer. The index records the
    /// choice in `schema_meta` when it is built; the default chooses by text.
    pub fn set_headers_as_cpp(&mut self, headers_as_cpp: bool) {
        self.headers_as_cpp = headers_as_cpp;
    }

    /// Whether this analyzer reads every `.h` header as C++, recorded per
    /// index.
    pub fn headers_as_cpp(&self) -> bool {
        self.headers_as_cpp
    }

    /// The language a file is read as by this analyzer.
    fn language_for(&self, file_path: &Path, source: &str) -> Option<Language> {
        Language::from_source(file_path, source, self.headers_as_cpp)
    }

    /// Compiled queries for one language, built on first use and shared by
    /// every analyzer after that.
    ///
    /// Every file is analyzed with the same queries, and compiling them is
    /// what building an analyzer costs, so they are built once rather than
    /// once per file. A `Query` is immutable and `Send + Sync`, so one copy
    /// serves every thread; a `Parser` is neither, and stays per-analyzer.
    ///
    /// `OnceLock` takes no fallible initialiser, so a compile failure is kept
    /// as its message and returned to each caller.
    fn c_queries() -> Result<&'static LanguageQueries> {
        static QUERIES: std::sync::OnceLock<std::result::Result<LanguageQueries, String>> =
            std::sync::OnceLock::new();
        QUERIES
            .get_or_init(|| {
                Self::create_c_queries(&tree_sitter_c::LANGUAGE.into()).map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| anyhow::anyhow!("C queries: {e}"))
    }

    fn cpp_queries() -> Result<&'static LanguageQueries> {
        static QUERIES: std::sync::OnceLock<std::result::Result<LanguageQueries, String>> =
            std::sync::OnceLock::new();
        QUERIES
            .get_or_init(|| {
                Self::create_cpp_queries(&tree_sitter_cpp::LANGUAGE.into())
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| anyhow::anyhow!("C++ queries: {e}"))
    }

    fn rust_queries() -> Result<&'static LanguageQueries> {
        static QUERIES: std::sync::OnceLock<std::result::Result<LanguageQueries, String>> =
            std::sync::OnceLock::new();
        QUERIES
            .get_or_init(|| {
                Self::create_rust_queries(&tree_sitter_rust::LANGUAGE.into())
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| anyhow::anyhow!("Rust queries: {e}"))
    }

    fn python_queries() -> Result<&'static LanguageQueries> {
        static QUERIES: std::sync::OnceLock<std::result::Result<LanguageQueries, String>> =
            std::sync::OnceLock::new();
        QUERIES
            .get_or_init(|| {
                Self::create_python_queries(&tree_sitter_python::LANGUAGE.into())
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| anyhow::anyhow!("Python queries: {e}"))
    }

    fn zig_queries() -> Result<&'static LanguageQueries> {
        static QUERIES: std::sync::OnceLock<std::result::Result<LanguageQueries, String>> =
            std::sync::OnceLock::new();
        QUERIES
            .get_or_init(|| {
                Self::create_zig_queries(&tree_sitter_zig::LANGUAGE.into())
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| anyhow::anyhow!("Zig queries: {e}"))
    }

    fn create_c_queries(language: &tree_sitter::Language) -> Result<LanguageQueries> {
        // Query for function definitions - handles both regular and inline functions
        let function_query = Query::new(
            language,
            r#"
            ; Standard function definitions with bodies
            (function_definition
                type: (_) @return_type
                declarator: (function_declarator
                    declarator: (identifier) @function_name
                    parameters: (parameter_list) @parameters
                )
                body: (compound_statement) @body
            ) @function

            ; Function pointers with bodies (single level)
            (function_definition
                type: (_) @return_type
                declarator: (pointer_declarator
                    declarator: (function_declarator
                        declarator: (identifier) @function_name
                        parameters: (parameter_list) @parameters
                    )
                )
                body: (compound_statement) @body
            ) @function_ptr

            ; Function pointers with bodies (double level, e.g. struct fsverity_info **)
            (function_definition
                type: (_) @return_type
                declarator: (pointer_declarator
                    declarator: (pointer_declarator
                        declarator: (function_declarator
                            declarator: (identifier) @function_name
                            parameters: (parameter_list) @parameters
                        )
                    )
                )
                body: (compound_statement) @body
            ) @function_ptr2

            ; Function declarations without bodies (prototypes only)
            (declaration
                type: (_) @return_type
                declarator: (function_declarator
                    declarator: (identifier) @function_name
                    parameters: (parameter_list) @parameters
                )
            ) @declaration
        "#,
        )?;

        // Query for comments
        let comment_query = Query::new(
            language,
            r#"
            (comment) @comment
        "#,
        )?;

        // Query for struct/union/enum definitions
        let type_query = Query::new(
            language,
            r#"
            (struct_specifier
                name: (type_identifier) @type_name
                body: (field_declaration_list) @body
            ) @struct

            (union_specifier
                name: (type_identifier) @type_name
                body: (field_declaration_list) @body
            ) @union

            (enum_specifier
                name: (type_identifier) @type_name
                body: (enumerator_list) @body
            ) @enum
        "#,
        )?;

        // Query for typedef definitions
        let typedef_query = Query::new(language, TYPEDEF_PATTERNS)?;

        // Query for macro definitions
        let macro_query = Query::new(
            language,
            r#"
            (preproc_def
                name: (identifier) @macro_name
                value: (_)? @value
            ) @macro

            (preproc_function_def
                name: (identifier) @macro_name
                parameters: (preproc_params) @parameters
                value: (_)? @value
            ) @function_macro
        "#,
        )?;

        // Query for function calls
        let call_query = Query::new(
            language,
            r#"
            (call_expression
                function: (identifier) @function_name
            ) @call

            (call_expression
                function: (field_expression
                    argument: (_) @receiver
                    field: (field_identifier) @member_name
                )
            ) @method_call

            (call_expression
                function: (parenthesized_expression
                    (pointer_expression argument: (_) @pointer_expr)
                )
            ) @deref_call


            (call_expression
                function: (identifier) @macro_name
                arguments: (argument_list) @macro_args
            ) @macro_call

            (call_expression
                function: (subscript_expression
                    argument: (_) @array_name
                    index: (_) @array_index
                )
            ) @array_call

            (call_expression
                function: (call_expression
                    function: (identifier) @static_call_name
                    arguments: (argument_list (identifier) @static_call_key)
                )
            ) @static_call_site
        "#,
        )?;

        Ok(LanguageQueries {
            function_query,
            comment_query,
            type_query,
            typedef_query: Some(typedef_query),
            macro_query,
            call_query,
        })
    }

    /// Queries for C++. The node kinds mirror the C ones wherever the two
    /// grammars agree (preprocessor, calls, parameters), and add the shapes
    /// only C++ has: qualified declarators for out-of-line definitions,
    /// in-class declarations, and explicitly defaulted or deleted functions.
    fn create_cpp_queries(language: &tree_sitter::Language) -> Result<LanguageQueries> {
        // Function definitions with bodies, in and out of line. The name
        // capture is the declarator as written, qualified or not; the name
        // and the qualifier are split from it where the row is built.
        let function_query = Query::new(
            language,
            r#"
            ; Out-of-line and file-scope definitions with bodies. A declarator
            ; returning a pointer or a reference wraps the function one or
            ; two levels deep (`char *name()`, `char **dup()`, `S &self()`,
            ; `int *&slot()`), so each arm repeats its declarator in all
            ; five shapes: bare, single and double pointer, reference, and
            ; reference-to-pointer. The name and the parameters are captured
            ; the same way in each, so the row builder cannot tell the
            ; shapes apart. A deeper tangle (`***`, `*&*`) has no arm and
            ; stays unextracted, as does a parenthesized declarator
            ; (`int (f())`); both are rare enough to name here rather than
            ; to enumerate. A function-try-block body (`S::S() try {} catch
            ; (...) {}`) is a `try_statement` child rather than a
            ; `compound_statement`, so both arms below accept either; the
            ; grammar also files the try under no `body:` field when the
            ; definition has no return type, which the bare-child
            ; alternation covers. Conversion operators (`operator bool`)
            ; have no `operator_name`: their own arms below capture the
            ; `operator_cast` itself.
            (function_definition
                type: (_)? @return_type
                declarator: [
                    (function_declarator
                        declarator: [
                            (identifier) @function_name
                            (qualified_identifier) @function_name
                            (destructor_name) @function_name
                            (operator_name) @function_name
                            (template_function name: (identifier) @function_name)
                        ]
                        parameters: (parameter_list) @parameters
                    )
                    (pointer_declarator
                        declarator: (function_declarator
                            declarator: [
                                (identifier) @function_name
                                (qualified_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                                (template_function name: (identifier) @function_name)
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (pointer_declarator
                            declarator: (function_declarator
                                declarator: [
                                    (identifier) @function_name
                                    (qualified_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                    (template_function name: (identifier) @function_name)
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                    (reference_declarator
                        (function_declarator
                            declarator: [
                                (identifier) @function_name
                                (qualified_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                                (template_function name: (identifier) @function_name)
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (reference_declarator
                            (function_declarator
                                declarator: [
                                    (identifier) @function_name
                                    (qualified_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                    (template_function name: (identifier) @function_name)
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                ]
                [
                    (compound_statement) @body
                    (try_statement) @body
                ]
            ) @function

            ; In-class definitions: the body sits beside the declarator
            (function_definition
                type: (_)? @return_type
                declarator: [
                    (function_declarator
                        declarator: [
                            (field_identifier) @function_name
                            (destructor_name) @function_name
                            (operator_name) @function_name
                        ]
                        parameters: (parameter_list) @parameters
                    )
                    (pointer_declarator
                        declarator: (function_declarator
                            declarator: [
                                (field_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (pointer_declarator
                            declarator: (function_declarator
                                declarator: [
                                    (field_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                    (reference_declarator
                        (function_declarator
                            declarator: [
                                (field_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (reference_declarator
                            (function_declarator
                                declarator: [
                                    (field_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                ]
                [
                    (compound_statement) @body
                    (try_statement) @body
                ]
            ) @function

            ; Explicitly defaulted and deleted functions define the name
            ; without a body
            (function_definition
                type: (_)? @return_type
                declarator: [
                    (function_declarator
                        declarator: [
                            (identifier) @function_name
                            (field_identifier) @function_name
                            (qualified_identifier) @function_name
                            (destructor_name) @function_name
                            (operator_name) @function_name
                        ]
                        parameters: (parameter_list) @parameters
                    )
                    (pointer_declarator
                        declarator: (function_declarator
                            declarator: [
                                (identifier) @function_name
                                (field_identifier) @function_name
                                (qualified_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (pointer_declarator
                            declarator: (function_declarator
                                declarator: [
                                    (identifier) @function_name
                                    (field_identifier) @function_name
                                    (qualified_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                    (reference_declarator
                        (function_declarator
                            declarator: [
                                (identifier) @function_name
                                (field_identifier) @function_name
                                (qualified_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (reference_declarator
                            (function_declarator
                                declarator: [
                                    (identifier) @function_name
                                    (field_identifier) @function_name
                                    (qualified_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                ]
                [
                    (default_method_clause)
                    (delete_method_clause)
                ]
            ) @function

            ; Prototypes and in-class declarations without bodies. The
            ; return type is captured: without it every prototype stores
            ; the "void" default, while C prototypes record theirs.
            (declaration
                type: (_)? @return_type
                declarator: [
                    (function_declarator
                        declarator: [
                            (identifier) @function_name
                            (qualified_identifier) @function_name
                            (destructor_name) @function_name
                            (operator_name) @function_name
                        ]
                        parameters: (parameter_list) @parameters
                    )
                    (pointer_declarator
                        declarator: (function_declarator
                            declarator: [
                                (identifier) @function_name
                                (qualified_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (pointer_declarator
                            declarator: (function_declarator
                                declarator: [
                                    (identifier) @function_name
                                    (qualified_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                    (reference_declarator
                        (function_declarator
                            declarator: [
                                (identifier) @function_name
                                (qualified_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (reference_declarator
                            (function_declarator
                                declarator: [
                                    (identifier) @function_name
                                    (qualified_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                ]
            ) @declaration

            (field_declaration
                type: (_)? @return_type
                declarator: [
                    (function_declarator
                        declarator: [
                            (field_identifier) @function_name
                            (destructor_name) @function_name
                            (operator_name) @function_name
                        ]
                        parameters: (parameter_list) @parameters
                    )
                    (pointer_declarator
                        declarator: (function_declarator
                            declarator: [
                                (field_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (pointer_declarator
                            declarator: (function_declarator
                                declarator: [
                                    (field_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                    (reference_declarator
                        (function_declarator
                            declarator: [
                                (field_identifier) @function_name
                                (destructor_name) @function_name
                                (operator_name) @function_name
                            ]
                            parameters: (parameter_list) @parameters
                        )
                    )
                    (pointer_declarator
                        declarator: (reference_declarator
                            (function_declarator
                                declarator: [
                                    (field_identifier) @function_name
                                    (destructor_name) @function_name
                                    (operator_name) @function_name
                                ]
                                parameters: (parameter_list) @parameters
                            )
                        )
                    )
                ]
            ) @declaration

            ; Conversion operators have no `operator_name`: the `operator_cast`
            ; is the name, the target type is the return type, and the
            ; parameter list (always empty: the language allows none) rides
            ; along so the text fallback never runs on a parsed list. The
            ; declaration arm below also matches a deleted conversion
            ; (`operator bool() = delete;`), which the grammar files as a
            ; `declaration` with a `default_value`: the `= delete` suffix
            ; already reads as a definition where the row is built.
            (declaration
                declarator: [
                    (operator_cast
                        type: (_)? @return_type
                        declarator: [
                            (abstract_function_declarator
                                parameters: (parameter_list) @parameters)
                            (abstract_pointer_declarator
                                declarator: (abstract_function_declarator
                                    parameters: (parameter_list) @parameters))
                            (abstract_reference_declarator
                                (abstract_function_declarator
                                    parameters: (parameter_list) @parameters))
                        ]
                    ) @function_name
                ]
            ) @declaration

            ; Conversion definitions, inline and out of line. An out-of-line
            ; conversion names no function: the qualified identifier wraps
            ; the `operator_cast` directly, with no `function_declarator`
            ; between them.
            (function_definition
                declarator: [
                    (operator_cast
                        type: (_)? @return_type
                        declarator: [
                            (abstract_function_declarator
                                parameters: (parameter_list) @parameters)
                            (abstract_pointer_declarator
                                declarator: (abstract_function_declarator
                                    parameters: (parameter_list) @parameters))
                            (abstract_reference_declarator
                                (abstract_function_declarator
                                    parameters: (parameter_list) @parameters))
                        ]
                    ) @function_name
                    (qualified_identifier
                        name: (operator_cast
                            type: (_)? @return_type
                            declarator: [
                                (abstract_function_declarator
                                    parameters: (parameter_list) @parameters)
                                (abstract_pointer_declarator
                                    declarator: (abstract_function_declarator
                                        parameters: (parameter_list) @parameters))
                                (abstract_reference_declarator
                                    (abstract_function_declarator
                                        parameters: (parameter_list) @parameters))
                            ]
                        ) @function_name
                    )
                ]
                [
                    (compound_statement) @body
                    (try_statement) @body
                ]
            ) @function
        "#,
        )?;

        // Query for comments
        let comment_query = Query::new(
            language,
            r#"
            (comment) @comment
        "#,
        )?;

        // Query for class/struct/union definitions
        let type_query = Query::new(
            language,
            r#"
            (class_specifier
                name: (type_identifier) @type_name
                body: (field_declaration_list) @body
            ) @class

            (class_specifier
                name: (template_type) @type_name
                body: (field_declaration_list) @body
            ) @class

            (struct_specifier
                name: (type_identifier) @type_name
                body: (field_declaration_list) @body
            ) @struct

            (union_specifier
                name: (type_identifier) @type_name
                body: (field_declaration_list) @body
            ) @union

            (enum_specifier
                name: (type_identifier) @type_name
                body: (enumerator_list) @body
            ) @enum
        "#,
        )?;

        // C++ macro definitions share the C preprocessor node kinds.
        let macro_query = Query::new(
            language,
            r#"
            (preproc_def
                name: (identifier) @macro_name
                value: (_)? @value
            ) @macro

            (preproc_function_def
                name: (identifier) @macro_name
                parameters: (preproc_params) @parameters
                value: (_)? @value
            ) @function_macro
        "#,
        )?;

        // Query for function calls. Qualified calls keep their owner path;
        // member calls keep the receiver beside them in the dispatch sites.
        let call_query = Query::new(
            language,
            r#"
            (call_expression
                function: (identifier) @function_name
            ) @call

            (call_expression
                function: (qualified_identifier) @function_name
            ) @call

            (call_expression
                function: (template_function) @function_name
            ) @call

            (call_expression
                function: (field_expression
                    argument: (_) @receiver
                    field: (field_identifier) @member_name
                )
            ) @method_call

            ; A destructor call spells the class with a tilde (`t.~T()`),
            ; and a member-template call spells its arguments
            ; (`t.tf<int>(1)`). Both name a definition the bare member
            ; reaches. Head-position `template_function`
            ; (`parse<u8>(x)`) already has its own call arm above.
            (call_expression
                function: (field_expression
                    argument: (_) @receiver
                    field: (destructor_name) @member_name
                )
            ) @method_call

            (call_expression
                function: (field_expression
                    argument: (_) @receiver
                    field: (template_method) @member_name
                )
            ) @method_call

            ; A GPU kernel launch runs the kernel it names, so the kernel
            ; is recorded as a call. HIP launches through a macro whose
            ; first argument is the kernel. CUDA and HIP also write
            ; `k<<<grid, block>>>(args)`, which the grammar has no rule
            ; for: it reads `k << <grid, block>`, a template argument
            ; list whose name is missing, shifted right by `(args)`. The
            ; missing name is what tells it from a real shift, and it is
            ; checked where the capture is read.
            (call_expression
                function: (identifier) @launcher
                arguments: (argument_list . (_) @launched_kernel)
                (#eq? @launcher "hipLaunchKernelGGL")
            )

            (binary_expression
                left: (_) @launched_kernel
                operator: "<<"
                right: (template_function) @launch_config
            )
        "#,
        )?;

        // Typedefs as C writes them, and `using X = ...;`, which names a
        // type the same way (`template <class T> using X = ...;` too: the
        // alias sits inside the template declaration).
        let typedef_query = Query::new(
            language,
            &format!(
                "{TYPEDEF_PATTERNS}{}",
                r#"
            (alias_declaration
                name: (type_identifier) @typedef_name
                type: (type_descriptor) @underlying_type
            ) @typedef
        "#
            ),
        )?;

        Ok(LanguageQueries {
            function_query,
            comment_query,
            type_query,
            typedef_query: Some(typedef_query),
            macro_query,
            call_query,
        })
    }

    fn create_rust_queries(language: &tree_sitter::Language) -> Result<LanguageQueries> {
        // Query for function definitions
        let function_query = Query::new(
            language,
            r#"
            (function_item
                name: (identifier) @function_name
                parameters: (parameters) @parameters
                return_type: (_)? @return_type
                body: (block)? @body
            ) @function

            ; A trait method without a default body is a different node,
            ; and without this pattern every bodiless declaration is missed.
            (function_signature_item
                name: (identifier) @function_name
                parameters: (parameters) @parameters
                return_type: (_)? @return_type
            ) @declaration
        "#,
        )?;

        // Query for comments
        let comment_query = Query::new(
            language,
            r#"
            (line_comment) @comment
            (block_comment) @comment
        "#,
        )?;

        // Query for struct/enum definitions
        let type_query = Query::new(
            language,
            r#"
            (struct_item
                name: (type_identifier) @type_name
                body: (field_declaration_list)? @body
            ) @struct

            (enum_item
                name: (type_identifier) @type_name
                body: (enum_variant_list)? @body
            ) @enum
        "#,
        )?;

        // Query for macro definitions (Rust macros)
        let macro_query = Query::new(
            language,
            r#"
            (macro_definition
                name: (identifier) @macro_name
            ) @macro
        "#,
        )?;

        // Query for function calls. Scoped and generic calls keep their
        // full spelling: `Arc::new`, `foo::<u8>`. What the path selects is
        // resolved at query time; the sole rewrite is `Self::`, done where
        // the row is built.
        let call_query = Query::new(
            language,
            r#"
            (call_expression
                function: (identifier) @function_name
            ) @call

            (call_expression
                function: (field_expression
                    value: (_) @receiver
                    field: (field_identifier) @member_name
                )
            ) @method_call

            (call_expression
                function: (scoped_identifier) @function_name
            ) @call

            (call_expression
                function: (generic_function) @function_name
            ) @call

            (macro_invocation
                macro: (_) @rust_macro_call
            ) @macro_call

            (call_expression
                function: (_) @unshaped_head
            ) @unshaped_call
        "#,
        )?;

        Ok(LanguageQueries {
            function_query,
            comment_query,
            type_query,
            typedef_query: None, // Rust doesn't have typedefs like C
            macro_query,
            call_query,
        })
    }

    fn create_python_queries(language: &tree_sitter::Language) -> Result<LanguageQueries> {
        // Query for function definitions (including methods)
        let function_query = Query::new(
            language,
            r#"
            (function_definition
                name: (identifier) @function_name
                parameters: (parameters) @parameters
                return_type: (_)? @return_type
                body: (block) @body
            ) @function
        "#,
        )?;

        // Query for comments
        let comment_query = Query::new(
            language,
            r#"
            (comment) @comment
        "#,
        )?;

        // Query for class definitions
        let type_query = Query::new(
            language,
            r#"
            (class_definition
                name: (identifier) @type_name
                body: (block) @body
            ) @class
        "#,
        )?;

        // Python doesn't have traditional macros, but we can track decorators
        let macro_query = Query::new(
            language,
            r#"
            (decorator
                (identifier) @macro_name
            ) @decorator
        "#,
        )?;

        // Query for function calls
        let call_query = Query::new(
            language,
            r#"
            (call
                function: (identifier) @function_name
            ) @call

            (call
                function: (attribute
                    object: (_) @receiver
                    attribute: (identifier) @member_name
                )
            ) @method_call
        "#,
        )?;

        Ok(LanguageQueries {
            function_query,
            comment_query,
            type_query,
            typedef_query: None, // Python doesn't have typedefs
            macro_query,
            call_query,
        })
    }

    fn create_zig_queries(language: &tree_sitter::Language) -> Result<LanguageQueries> {
        // Named functions and tests. Anonymous `fn` types have no name field
        // and are left to the type query. `!body` is the extern/declaration
        // form; a second pattern without it would also match definitions.
        let function_query = Query::new(
            language,
            r#"
            (function_declaration
                name: (identifier) @function_name
                (parameters) @parameters
                type: (_) @return_type
                body: (block) @body
            ) @function

            (function_declaration
                name: (identifier) @function_name
                (parameters) @parameters
                type: (_) @return_type
                !body
            ) @declaration

            (test_declaration
                (string) @function_name
                (block) @body
            ) @function

            (test_declaration
                (identifier) @function_name
                (block) @body
            ) @function
        "#,
        )?;

        let comment_query = Query::new(
            language,
            r#"
            (comment) @comment
        "#,
        )?;

        // Zig types are `const Name = struct { ... }` (and enum/union/opaque
        // / error). The identifier is the type name; the RHS is the body.
        // Zig 0.16 replaced `@Type` with `@Int`/`@Struct`/`@Union`/`@Enum`/
        // `@Tuple`/`@Pointer`/`@Fn`/`@EnumLiteral`.
        let type_query = Query::new(
            language,
            r#"
            (variable_declaration
                (identifier) @type_name
                (struct_declaration) @body
            ) @struct

            (variable_declaration
                (identifier) @type_name
                (enum_declaration) @body
            ) @enum

            (variable_declaration
                (identifier) @type_name
                (union_declaration) @body
            ) @union

            (variable_declaration
                (identifier) @type_name
                (opaque_declaration) @body
            ) @opaque

            (variable_declaration
                (identifier) @type_name
                (error_set_declaration) @body
            ) @error

            (
              (variable_declaration
                  (identifier) @type_name
                  (builtin_function
                      (builtin_identifier) @builtin
                  )
              ) @type_alias
              (#match? @builtin "^@(Int|Struct|Union|Enum|Tuple|Pointer|Fn|EnumLiteral|Type)$")
            )
        "#,
        )?;

        // Zig has no preprocessor macros.
        let macro_query = Query::new(language, "(source_file)")?;

        let call_query = Query::new(
            language,
            r#"
            (call_expression
                function: (identifier) @function_name
            ) @call

            (call_expression
                function: (field_expression
                    object: (_) @receiver
                    member: (identifier) @member_name
                )
            ) @method_call

            (builtin_function
                (builtin_identifier) @function_name
            ) @call
        "#,
        )?;

        Ok(LanguageQueries {
            function_query,
            comment_query,
            type_query,
            typedef_query: None,
            macro_query,
            call_query,
        })
    }

    /// Helper method to convert absolute path to relative path based on source root
    fn make_relative_path(&self, file_path: &Path, source_root: Option<&Path>) -> String {
        if let Some(root) = source_root {
            file_path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| file_path.to_string_lossy().to_string())
        } else {
            file_path.to_string_lossy().to_string()
        }
    }

    /// Get the appropriate parser for a language
    fn get_parser(&mut self, language: Language) -> &mut Parser {
        match language {
            Language::C => &mut self.c_parser,
            Language::Cpp => &mut self.cpp_parser,
            Language::Rust => &mut self.rust_parser,
            Language::Python => &mut self.python_parser,
            Language::Zig => &mut self.zig_parser,
        }
    }

    /// Get the appropriate queries for a language
    fn get_queries(&self, language: Language) -> &LanguageQueries {
        match language {
            Language::C => self.c_queries,
            Language::Cpp => self.cpp_queries,
            Language::Rust => self.rust_queries,
            Language::Python => self.python_queries,
            Language::Zig => self.zig_queries,
        }
    }

    pub fn analyze_file(
        &mut self,
        file_path: &Path,
    ) -> Result<(Vec<FunctionInfo>, Vec<TypeInfo>, Vec<FunctionInfo>)> {
        self.analyze_file_with_source_root(file_path, None)
    }

    pub fn analyze_file_with_source_root(
        &mut self,
        file_path: &Path,
        source_root: Option<&Path>,
    ) -> Result<(Vec<FunctionInfo>, Vec<TypeInfo>, Vec<FunctionInfo>)> {
        let source_code = std::fs::read_to_string(file_path)?;

        // Assembly reads through the line scanner, not the grammars: no
        // tree-sitter grammar parses GAS-macro sources.
        if crate::asm::is_asm_path(file_path) {
            let git_hash = compute_file_hash(file_path)?.unwrap_or_default();
            let relative_path = self.make_relative_path(file_path, source_root);
            let functions = crate::asm::scan(&source_code, &relative_path, &git_hash);
            let functions = self.deduplicate_functions_within_file(functions, Language::C);
            return Ok((functions, Vec::new(), Vec::new()));
        }

        // Detect language from file extension, and a header's from its text
        let language = self
            .language_for(file_path, &source_code)
            .ok_or_else(|| anyhow::anyhow!("Unsupported file type: {}", file_path.display()))?;

        let parser = self.get_parser(language);
        let tree = parser
            .parse(&source_code, None)
            .ok_or_else(|| anyhow::anyhow!("Failed to parse file: {}", file_path.display()))?;

        // Compute git hash of the file
        let git_hash = compute_file_hash(file_path)?.unwrap_or_default();

        let ctx = ExtractionContext {
            tree: &tree,
            source: &source_code,
            file_path,
            git_hash: &git_hash,
            source_root,
            language,
        };
        let comments = self.extract_comments(&ctx);
        let raw_functions = self.extract_functions(&ctx, &comments)?;
        let mut raw_types = self.extract_types(&ctx, &comments)?;
        let mut raw_macros = Vec::new();

        // Extract typedefs (and C++'s `using` aliases) as TypeInfo with
        // kind="typedef" and add to types
        if matches!(language, Language::C | Language::Cpp) {
            raw_types.extend(self.extract_typedefs_as_typeinfo(
                &tree,
                &source_code,
                file_path,
                &git_hash,
                source_root,
                language,
            )?);
        }

        // Extract macros; the sites in their bodies are dropped on this
        // path, which serves callers that want definitions only.
        let (extracted_macros, _macro_sites, _macro_registrations, _macro_arguments, _macro_edges) =
            self.extract_macros(
                &tree,
                &source_code,
                file_path,
                &git_hash,
                source_root,
                language,
            )?;
        raw_macros.extend(extracted_macros);

        // Call relationships are now embedded in function/macro JSON columns during parsing

        // Perform intra-file deduplication (no thread contention since this is per-file)
        let functions = self.deduplicate_functions_within_file(raw_functions, language);
        let types = self.deduplicate_types_within_file(raw_types);
        let mut macros = self.deduplicate_macros_within_file(raw_macros);

        // Read the directives an unreadable construct swallowed here too, so
        // this path and `analyze_source_with_metadata` cannot answer
        // differently for one file.
        if let Some((healed_source, healed_tree, declared)) =
            self.heal_swallowed_directives(&source_code, &tree, language)
        {
            macros = self
                .graft_recovered_macros(
                    macros,
                    &healed_source,
                    &healed_tree,
                    &declared,
                    file_path,
                    &git_hash,
                    source_root,
                )?
                .macros;
        }

        Ok((functions, types, macros))
    }

    /// Parse a code snippet and extract function definitions
    pub fn analyze_code_snippet(&mut self, code: &str) -> Result<Vec<FunctionInfo>> {
        // Default to C language for code snippets (can be enhanced to accept language parameter)
        let language = Language::C;
        let parser = self.get_parser(language);
        let tree = parser
            .parse(code, None)
            .ok_or_else(|| anyhow::anyhow!("Failed to parse code snippet"))?;

        // Use a dummy path for the snippet and compute hash of the code content
        let dummy_path = Path::new("snippet.c");
        let git_hash = crate::hash::compute_content_hash(code);
        // No git SHA for code snippets
        let ctx = ExtractionContext {
            tree: &tree,
            source: code,
            file_path: dummy_path,
            git_hash: &git_hash,
            source_root: None,
            language,
        };
        self.extract_functions(&ctx, &self.extract_comments(&ctx))
    }

    /// Analyze source code directly with specified file path and git hash
    /// This is used for processing git blob content without writing to disk
    pub fn analyze_source_with_metadata(
        &mut self,
        source_code: &str,
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
    ) -> Result<FileAnalysis> {
        // Assembly reads through the line scanner, not the grammars.
        if crate::asm::is_asm_path(file_path) {
            let relative_path = self.make_relative_path(file_path, source_root);
            let functions = crate::asm::scan(source_code, &relative_path, git_hash);
            let functions = self.deduplicate_functions_within_file(functions, Language::C);
            return Ok(FileAnalysis {
                functions,
                types: Vec::new(),
                macros: Vec::new(),
                dispatch_sites: Vec::new(),
                data_accesses: Vec::new(),
                registrations: Vec::new(),
                argument_functions: Vec::new(),
                unresolved_edges: Vec::new(),
                globals: Vec::new(),
                includes: Vec::new(),
                base_classes: Vec::new(),
            });
        }

        // Detect language from file extension, and a header's from its text
        let language = self
            .language_for(file_path, source_code)
            .ok_or_else(|| anyhow::anyhow!("Unsupported file type: {}", file_path.display()))?;

        let parser = self.get_parser(language);
        let tree = parser.parse(source_code, None).ok_or_else(|| {
            anyhow::anyhow!("Failed to parse source code for: {}", file_path.display())
        })?;

        // An unreadable construct yields an ERROR node that does not stop at
        // the declaration: it runs on and swallows the directives after it, so
        // the file indexes without the macros it defines. Read those from a
        // second parse of the same file with what the ERROR covers blanked.
        let healed = self.heal_swallowed_directives(source_code, &tree, language);

        // Single-pass extraction with optimized call analysis
        let FileAnalysis {
            functions: raw_functions,
            types: mut raw_types,
            macros: raw_macros,
            mut dispatch_sites,
            mut registrations,
            mut argument_functions,
            mut unresolved_edges,
            globals,
            base_classes,
            // The field-expression walk fills this, not extraction.
            data_accesses: _,
            includes,
        } = self.extract_all_with_embedded_data(
            &tree,
            source_code,
            file_path,
            git_hash,
            source_root,
            language,
        )?;

        // Extract typedefs (and C++'s `using` aliases) as TypeInfo with
        // kind="typedef" and add to types
        if matches!(language, Language::C | Language::Cpp) {
            raw_types.extend(self.extract_typedefs_as_typeinfo(
                &tree,
                source_code,
                file_path,
                git_hash,
                source_root,
                language,
            )?);
        }

        // Perform intra-file deduplication (no thread contention since this is per-file)
        let functions = self.deduplicate_functions_within_file(raw_functions, language);
        let types = self.deduplicate_types_within_file(raw_types);
        let mut macros = self.deduplicate_macros_within_file(raw_macros);

        // The healed tree contributes macro rows and nothing else: functions
        // and types stay as the original parse read them, so blanking cannot
        // cost a definition that parses today.
        if let Some((healed_source, healed_tree, declared)) = healed {
            let grafted = self.graft_recovered_macros(
                macros,
                &healed_source,
                &healed_tree,
                &declared,
                file_path,
                git_hash,
                source_root,
            )?;
            macros = grafted.macros;
            dispatch_sites.extend(grafted.dispatch_sites);
            registrations.extend(grafted.registrations);
            argument_functions.extend(grafted.argument_functions);
            unresolved_edges.extend(grafted.unresolved_edges);
        }

        // Call relationships are now embedded in function/macro JSON columns

        // Field reads/writes need their own walk (C, C++, Rust, Python,
        // and Zig): the call-query extraction visits only call contexts,
        // never assignments.
        // Headers read as C++ under `headers_as_cpp` take the C++ path.
        let data_accesses = if language == Language::C
            || language == Language::Cpp
            || language == Language::Rust
            || language == Language::Python
            || language == Language::Zig
        {
            let mut raw = Self::collect_data_accesses(tree.root_node(), source_code, language);
            // The file's path for Python containers, so a `self`
            // files under the same qualified spelling call edges use.
            let python_file = if language == Language::Python {
                Some(self.make_relative_path(file_path, source_root))
            } else {
                None
            };
            Self::type_containers(
                tree.root_node(),
                source_code,
                &mut raw,
                language,
                python_file.as_deref(),
            );
            self.attribute_data_accesses(raw, &functions, file_path, git_hash, source_root)
        } else {
            Vec::new()
        };

        Ok(FileAnalysis {
            functions,
            types,
            macros,
            dispatch_sites,
            data_accesses,
            registrations,
            argument_functions,
            unresolved_edges,
            globals,
            includes,
            base_classes,
        })
    }

    /// Blank the code an `ERROR` covers, reparse, and hand back that source
    /// and tree when the directives inside the span became readable.
    ///
    /// Returns `None` unless the file is one this can help: the pre-gate is
    /// that an `ERROR` covers a line that looks like a directive, so a file
    /// whose ERROR swallows only code pays for no extra parse.
    fn heal_swallowed_directives(
        &mut self,
        source: &str,
        tree: &Tree,
        language: Language,
    ) -> Option<(String, Tree, HashSet<u32>)> {
        // Most files parse whole, and for those the flag on the root is the
        // whole test: reserve the tree walk and the row scan for a file that
        // has an ERROR at all.
        if language != Language::C || !tree.root_node().has_error() {
            return None;
        }

        // The rows the file really opens a directive on, read once from the
        // original source. Gating on these rather than on directive-shaped
        // text keeps a file whose ERROR covers only a commented-out
        // `#define` from paying for a second parse it cannot gain from.
        let declared = Self::define_rows_in_code_region(source);
        if !Self::error_covers_declared_define(tree, &declared) {
            return None;
        }

        let mut text = source.to_string();
        let mut current = tree.clone();
        let mut healed = false;

        for _ in 0..HEAL_ROUND_CAP {
            // A round that changes no text has nothing left to try: the rows
            // an ERROR still covers are all directives, which are never
            // blanked. Without this the loop re-blanks identical rows until
            // the cap, parsing the file as many times for no delta.
            let Some(next_text) = Self::blank_error_lines(&text, &current) else {
                break;
            };
            // Belt to the braces above: a round that reproduces the text it
            // was given has nothing left to blank, whatever the row
            // bookkeeping says.
            if next_text == text {
                break;
            }
            let Some(next_tree) = self.get_parser(language).parse(&next_text, None) else {
                break;
            };
            text = next_text;
            current = next_tree;
            healed = true;
            if !Self::error_covers_declared_define(&current, &declared) {
                break;
            }
        }

        healed.then_some((text, current, declared))
    }

    /// Add the macros a healed parse reads and the original did not.
    ///
    /// Blanking is not semantics-preserving -- it can cost the tokens an
    /// extraction depended on, turning one header from 59 definitions into
    /// 35 -- and it can strip the delimiters around a commented-out
    /// `#define`, inventing one the file never declared. So a gain is
    /// believed only when the healed tree lost nothing, the gained name is
    /// new to the file, and its line held a directive in the original source
    /// outside any comment or string.
    #[allow(clippy::too_many_arguments)]
    fn graft_recovered_macros(
        &self,
        macros: Vec<FunctionInfo>,
        healed_source: &str,
        healed_tree: &Tree,
        declared: &HashSet<u32>,
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
    ) -> Result<GraftedMacros> {
        let (raw_healed, sites, registrations, arguments, edges) = self
            .extract_macros_with_embedded_data(
                healed_tree,
                healed_source,
                file_path,
                git_hash,
                source_root,
                Language::C,
            )?;
        // Losslessness: a healed parse that no longer reads a definition the
        // original read is a corrupted read of the file, not a recovery of
        // it, and a count or a name-superset check cannot tell the two apart.
        // Reject the whole graft rather than reason about which row moved.
        //
        // Ask this of every row the healed tree read, before one row per
        // name and arm survives deduplication: a name defined twice under
        // one arm loses its original row to a longer definition the healing
        // made readable, which is a recovery rather than a loss.
        {
            let readable: HashSet<(&str, u32)> = raw_healed
                .iter()
                .map(|entry| (entry.name.as_str(), entry.line_start))
                .collect();
            if macros
                .iter()
                .any(|entry| !readable.contains(&(entry.name.as_str(), entry.line_start)))
            {
                tracing::info!(
                    file = %file_path.display(),
                    "refused to read the macros an unreadable construct swallowed here: \
                     the second reading of this file that would recover them no longer \
                     sees a definition the first reading does, so nothing it found can \
                     be trusted. The swallowed macros stay missing from the index."
                );
                return Ok(GraftedMacros::keeping(macros));
            }
        }

        // Keep only the rows the file states are `#define`s before one row
        // per name and arm survives: a row that looked like a definition once the
        // construct around it was blanked can carry a longer body than the
        // real definition of the same name, and would take that name's place.
        let (on_define_rows, elsewhere): (Vec<FunctionInfo>, Vec<FunctionInfo>) = raw_healed
            .into_iter()
            .partition(|entry| declared.contains(&entry.line_start));

        let known: HashSet<&str> = macros.iter().map(|entry| entry.name.as_str()).collect();
        let gained: Vec<FunctionInfo> = self
            .deduplicate_macros_within_file(on_define_rows)
            .into_iter()
            // A name the original already read keeps the rows the original
            // read, every arm of it, and gains no arm from the blanked parse:
            // the two parses do not see the same conditionals (the original
            // lost the directives the ERROR swallowed), so a guard read from
            // one is not trusted to name the same arm as a guard read from
            // the other, and on a tie the tree that needed no blanking wins.
            .filter(|entry| !known.contains(entry.name.as_str()))
            .collect();

        // The names a blanked parse found where the file writes a comment or
        // a string. Naming them matters: it is the difference between a file
        // this cannot help and a file it refused to invent a macro for.
        let refused: HashSet<&str> = {
            let taken: HashSet<&str> = gained.iter().map(|entry| entry.name.as_str()).collect();
            elsewhere
                .iter()
                .map(|entry| entry.name.as_str())
                .filter(|name| !known.contains(name) && !taken.contains(name))
                .collect()
        };
        let invented = refused.len();

        if gained.is_empty() {
            if invented > 0 {
                tracing::info!(
                    file = %file_path.display(),
                    refused = invented,
                    "read no macros an unreadable construct swallowed here: every \
                     definition found inside the swallowed part of this file sits where \
                     the file writes a comment or a string, so none of them is a macro \
                     the file defines"
                );
            }
            return Ok(GraftedMacros::keeping(macros));
        }

        // What a recovered body does, not only that it exists. Dropping
        // these would leave `dev_dbg` with a row and no edge to
        // `dev_printk`, which is the same silence one hop along. Offsets
        // survive blanking, so a site read from the healed tree is at the
        // place the file puts it.
        // A file that indexes without the macros it defines says nothing
        // today, which is why the defect stood for as long as it did: 41
        // directives in one logging header, one row, no warning. Say it.
        tracing::info!(
            file = %file_path.display(),
            recovered = gained.len(),
            refused = invented,
            "read {} function-like macro{} an unreadable construct had swallowed in this \
             file{}",
            gained.len(),
            if gained.len() == 1 { "" } else { "s" },
            match invented {
                0 => String::new(),
                1 => ", and refused one more that sits where the file writes a comment or a \
                      string"
                    .to_string(),
                n => format!(
                    ", and refused {n} more that sit where the file writes a comment or a string"
                ),
            }
        );

        let recovered: HashSet<&str> = gained.iter().map(|entry| entry.name.as_str()).collect();
        let grafted = GraftedMacros {
            dispatch_sites: sites
                .into_iter()
                .filter(|site| recovered.contains(site.caller_name.as_str()))
                .collect(),
            registrations: registrations
                .into_iter()
                .filter(|entry| recovered.contains(entry.enclosing_function.as_str()))
                .collect(),
            argument_functions: arguments
                .into_iter()
                .filter(|entry| recovered.contains(entry.enclosing_function.as_str()))
                .collect(),
            unresolved_edges: edges
                .into_iter()
                .filter(|edge| recovered.contains(edge.name.as_str()))
                .collect(),
            macros: {
                let mut all = macros;
                all.extend(gained);
                all
            },
        };
        Ok(grafted)
    }

    /// Whether `define` follows the `#` at `at`, allowing whitespace
    /// between them, as `#  define X(y) y` does.
    fn opens_a_define(bytes: &[u8], at: usize) -> bool {
        let mut at = at;
        while matches!(bytes.get(at), Some(b' ' | b'\t')) {
            at += 1;
        }
        let Some(rest) = bytes.get(at..) else {
            return false;
        };
        rest.starts_with(b"define")
            && !matches!(rest.get(6), Some(b) if b.is_ascii_alphanumeric() || *b == b'_')
    }

    /// Whether an `ERROR` node covers a row on which the file opens a
    /// `#define`.
    ///
    /// This is the pre-gate and the loop's exit test: while it holds, the
    /// file has directives the extraction query cannot see. `declared` holds
    /// 1-based rows and a tree reports 0-based ones.
    fn error_covers_declared_define(tree: &Tree, declared: &HashSet<u32>) -> bool {
        Self::error_rows(tree)
            .into_iter()
            .any(|row| declared.contains(&(row as u32 + 1)))
    }

    /// The rows every `ERROR` node in the tree covers.
    fn error_rows(tree: &Tree) -> Vec<usize> {
        let mut rows = Vec::new();
        let mut cursor = tree.walk();
        let mut descend = true;
        loop {
            let node = cursor.node();
            if node.is_error() {
                rows.extend(node.start_position().row..=node.end_position().row);
                // Everything under an ERROR is inside the span already.
                descend = false;
            }
            if descend && cursor.goto_first_child() {
                continue;
            }
            descend = true;
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return rows;
                }
            }
        }
    }

    /// Blank every row an `ERROR` covers that is not part of a directive,
    /// returning `None` when that leaves the text unchanged.
    ///
    /// Blanking is whole-row and byte-for-byte the same length, so every
    /// offset, row and column outside a blanked row is what it was. Rows are
    /// split on `\n`, which a file using lone `\r` for line endings does not
    /// have: that file reads as one row, no row is ever blanked, and
    /// recovery declines it.
    fn blank_error_lines(text: &str, tree: &Tree) -> Option<String> {
        let directive = Self::directive_lines(text);
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let mut blank = vec![false; directive.len()];
        let mut any = false;
        for row in Self::error_rows(tree) {
            // A row a previous round already blanked would rewrite the same
            // text, and an ERROR that survives blanking covers those rows
            // every round: without this the loop reparses identical source
            // until the cap.
            let worth_blanking = matches!(directive.get(row), Some(false))
                && !blank[row]
                && lines.get(row).is_some_and(|line| !line.trim().is_empty());
            if worth_blanking {
                blank[row] = true;
                any = true;
            }
        }
        if !any {
            return None;
        }

        let mut out = Vec::with_capacity(text.len());
        for (row, line) in lines.iter().enumerate() {
            if blank.get(row).copied().unwrap_or(false) {
                out.extend(line.bytes().map(|byte| {
                    if byte == b'\n' || byte == b'\r' {
                        byte
                    } else {
                        b' '
                    }
                }));
            } else {
                out.extend_from_slice(line.as_bytes());
            }
        }
        String::from_utf8(out).ok()
    }

    /// For each row, whether it is part of a preprocessor directive: it
    /// starts with `#`, or it continues a directive because the row above it
    /// ended in a backslash.
    ///
    /// The continuation rule is what makes recovery worth having. Without it
    /// the body of every multi-line macro is blanked along with the code,
    /// and one logging header recovers 25 of its 41 directives instead of
    /// all of them.
    fn directive_lines(source: &str) -> Vec<bool> {
        let mut rows = Vec::new();
        let mut continuing = false;
        for line in source.split_inclusive('\n') {
            let line = line.trim_end_matches('\n').trim_end_matches('\r');
            let directive = continuing || line.trim_start().starts_with('#');
            rows.push(directive);
            // Only a backslash last on the row splices; whitespace after it
            // does not, and treating it as if it did would pin a row of code
            // as a directive and leave it unblanked.
            continuing = directive && line.ends_with('\\');
        }
        rows
    }

    /// The rows on which the original source opens a `#define` with the `#`
    /// outside any comment or string literal.
    ///
    /// This is what separates a recovered directive from an invented one: a
    /// `#define` inside a block comment becomes a real node once blanking
    /// strips the comment's delimiters, and it was never a definition.
    fn define_rows_in_code_region(source: &str) -> HashSet<u32> {
        #[derive(PartialEq)]
        enum Region {
            Code,
            LineComment,
            BlockComment,
            Str,
            Char,
        }

        let mut declared = HashSet::new();
        let mut region = Region::Code;
        let mut row = 1u32;
        // Whether a `#` here would open a directive: everything before it on
        // this logical line is whitespace or a comment, and the line is not
        // the continuation of another.
        let mut opens_row = true;
        let bytes = source.as_bytes();
        let mut at = 0usize;

        // A byte-order mark is not code and does not stop the row it leads
        // from opening a directive.
        if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            at = 3;
        }

        while at < bytes.len() {
            let byte = bytes[at];
            let next = bytes.get(at + 1).copied();

            if byte == b'\n' {
                // A backslash immediately before the newline splices this row
                // onto the next, and that happens before a comment or a
                // string is recognised: `// ...\` continues the comment over
                // the row below, so a `#` down there opens nothing. Only a
                // lone row-ending backslash splices -- trailing whitespace
                // after it does not.
                let spliced = match at.checked_sub(1).map(|i| bytes[i]) {
                    Some(b'\r') => at.checked_sub(2).map(|i| bytes[i]) == Some(b'\\'),
                    last => last == Some(b'\\'),
                };
                row += 1;
                opens_row = !spliced;
                if !spliced {
                    // A `//` comment ends at an unspliced newline, and so
                    // does an unterminated literal: C has no literal that
                    // crosses a row without a splice, and leaving one open
                    // would hand the rest of the file the wrong region --
                    // which reads a `#define` inside a later comment as
                    // code and believes a macro the file never declared.
                    if matches!(region, Region::LineComment | Region::Str | Region::Char) {
                        region = Region::Code;
                    }
                }
                at += 1;
                continue;
            }

            match region {
                // A comment is whitespace by the time directives are read, so
                // `/* c */ #define REAL(x) x` really does define a macro and
                // neither delimiter closes the row to one.
                Region::Code => match (byte, next) {
                    (b'/', Some(b'/')) => {
                        region = Region::LineComment;
                        at += 2;
                    }
                    (b'/', Some(b'*')) => {
                        region = Region::BlockComment;
                        at += 2;
                    }
                    (b'"', _) => {
                        region = Region::Str;
                        opens_row = false;
                        at += 1;
                    }
                    (b'\'', _) => {
                        region = Region::Char;
                        opens_row = false;
                        at += 1;
                    }
                    (b'#', _) => {
                        // Only a `#define` row matters: a gained row is a
                        // macro definition, and gating on every directive
                        // shape sends files into a second parse that cannot
                        // gain anything from it.
                        if opens_row && Self::opens_a_define(bytes, at + 1) {
                            declared.insert(row);
                        }
                        opens_row = false;
                        at += 1;
                    }
                    _ => {
                        if !byte.is_ascii_whitespace() {
                            opens_row = false;
                        }
                        at += 1;
                    }
                },
                Region::BlockComment => {
                    if (byte, next) == (b'*', Some(b'/')) {
                        region = Region::Code;
                        at += 2;
                    } else {
                        at += 1;
                    }
                }
                Region::Str | Region::Char => {
                    let closes = if region == Region::Str { b'"' } else { b'\'' };
                    if byte == b'\\' {
                        if next == Some(b'\n') {
                            row += 1;
                        }
                        at += 2;
                    } else {
                        if byte == closes {
                            region = Region::Code;
                        }
                        at += 1;
                    }
                }
                Region::LineComment => at += 1,
            }
        }

        declared
    }

    /// Optimized single-pass extraction with embedded JSON data
    /// This replaces multiple tree traversals with one efficient pass
    fn extract_all_with_embedded_data(
        &self,
        tree: &Tree,
        source_code: &str,
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
        language: Language,
    ) -> Result<FileAnalysis> {
        // Single pass: extract all calls once and map them to functions by byte ranges
        let mut extraction = Self::extract_all_calls_optimized(
            self.get_queries(language),
            tree,
            source_code,
            language,
        )?;
        if language == Language::Python {
            // Receiver typing before attribution: a typed receiver becomes
            // a tagged edge beside the function, not a dispatch row.
            let relative = self.make_relative_path(file_path, source_root);
            let scopes = Self::type_python_receivers(
                tree.root_node(),
                source_code,
                Some(&relative),
                &mut extraction.member_sites,
            );
            extraction.python_scopes = Some(scopes);
        }

        // Create extraction context
        let ctx = ExtractionContext {
            tree,
            source: source_code,
            file_path,
            git_hash,
            source_root,
            language,
        };
        let comments = self.extract_comments(&ctx);

        // Extract functions with embedded call data
        let ExtractedFunctions {
            functions,
            mut dispatch_sites,
            mut registrations,
            mut argument_functions,
            mut unresolved_edges,
        } = self.extract_functions_with_calls(&ctx, &extraction, &comments)?;

        // Extract types (single traversal as before)
        let types = self.extract_types(&ctx, &comments)?;

        // Extract macros with embedded data (single traversal)
        let (macros, macro_sites, macro_registrations, macro_arguments, macro_unresolved) = self
            .extract_macros_with_embedded_data(
                tree,
                source_code,
                file_path,
                git_hash,
                source_root,
                language,
            )?;
        dispatch_sites.extend(macro_sites);
        registrations.extend(macro_registrations);
        argument_functions.extend(macro_arguments);
        unresolved_edges.extend(macro_unresolved);

        // Only C states a variable's aggregate this way; other languages get
        // their receivers typed by their own pass.
        let globals = if matches!(language, Language::C) {
            extraction
                .globals
                .iter()
                .map(|raw| GlobalVariable {
                    name: raw.name.clone(),
                    type_name: raw.type_name.clone(),
                    file_path: self.make_relative_path(file_path, source_root),
                    git_file_hash: git_hash.to_string(),
                    line: raw.line,
                })
                .collect()
        } else {
            Vec::new()
        };

        let includes = if matches!(language, Language::C | Language::Cpp) {
            let relative_path = self.make_relative_path(file_path, source_root);
            let mut raw_includes = extraction.includes.clone();
            raw_includes.sort_by_key(|raw| raw.byte_start);
            let mut seen = HashSet::new();
            raw_includes
                .into_iter()
                .filter(|raw| {
                    seen.insert((
                        raw.line,
                        raw.target.clone(),
                        raw.is_system,
                        raw.is_next,
                        raw.is_computed,
                        raw.is_guarded,
                    ))
                })
                .map(|raw| FileInclude {
                    file_path: relative_path.clone(),
                    git_file_hash: git_hash.to_string(),
                    line: raw.line,
                    target: raw.target,
                    is_system: raw.is_system,
                    is_next: raw.is_next,
                    is_computed: raw.is_computed,
                    is_guarded: raw.is_guarded,
                })
                .collect()
        } else {
            Vec::new()
        };

        // A fact inside a body a macro opens is found by two walks; the store
        // keys rows by place, so the pair is one fact and a duplicate.
        let dispatch_sites = Self::keep_innermost(
            dispatch_sites,
            |site| (site.byte_start, site.target.clone().unwrap_or_default()),
            |site| site.caller_name.as_str(),
        );
        let registrations = Self::keep_innermost(
            registrations,
            |registration| (registration.byte_start, registration.target.clone()),
            |registration| registration.enclosing_function.as_str(),
        );
        let argument_functions = Self::keep_innermost(
            argument_functions,
            |argument| (argument.byte_start, argument.target.clone()),
            |argument| argument.enclosing_function.as_str(),
        );

        Ok(FileAnalysis {
            functions,
            types,
            macros,
            dispatch_sites,
            data_accesses: Vec::new(),
            registrations,
            argument_functions,
            unresolved_edges,
            globals,
            includes,
            base_classes: self.extract_base_classes(
                tree,
                source_code,
                file_path,
                git_hash,
                source_root,
                language,
            ),
        })
    }

    /// One place in a file yields one row, attributed to whatever encloses it.
    ///
    /// A body a macro opens is not a `function_definition`, so a fact inside
    /// it is found twice: once by the walk over the function the macro
    /// defines, and once by the walk that collects what no function encloses.
    /// `kargs.set_tid = set_tid` inside `SYSCALL_DEFINE2(clone3, ...)` was
    /// recorded as a registration in `sys_clone3` and as one at file scope,
    /// both at kernel/fork.c:3060. A row is keyed by its place in the file, so
    /// the second is not another fact but the same one, and the database
    /// refuses the pair rather than storing it:
    ///
    /// ```text
    /// Ambiguous merge inserts are prohibited: multiple source rows match
    /// the same target row on (file_path = "kernel/fork.c", ...)
    /// ```
    ///
    /// The row naming what encloses the fact is the one worth keeping.
    fn keep_innermost<T>(
        rows: Vec<T>,
        place: impl Fn(&T) -> (u64, String),
        enclosing: impl Fn(&T) -> &str,
    ) -> Vec<T> {
        let mut best: HashMap<(u64, String), usize> = HashMap::new();
        let mut keep: Vec<bool> = vec![true; rows.len()];
        for (index, row) in rows.iter().enumerate() {
            match best.get(&place(row)) {
                Some(&previous) => {
                    if enclosing(&rows[previous]).is_empty() && !enclosing(row).is_empty() {
                        keep[previous] = false;
                        best.insert(place(row), index);
                    } else {
                        keep[index] = false;
                    }
                }
                None => {
                    best.insert(place(row), index);
                }
            }
        }
        rows.into_iter()
            .zip(keep)
            .filter_map(|(row, keep)| keep.then_some(row))
            .collect()
    }

    /// Extract all calls in a single tree traversal and return with byte positions
    fn extract_all_calls_optimized(
        queries: &LanguageQueries,
        tree: &Tree,
        source_code: &str,
        language: Language,
    ) -> Result<CallExtraction> {
        let mut extraction = CallExtraction::default();
        let mut launches: Vec<(String, usize, usize)> = Vec::new();
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(
            &queries.call_query,
            tree.root_node(),
            source_code.as_bytes(),
        );

        while let Some(call_match) = matches.next() {
            let mut member: Option<tree_sitter::Node> = None;
            let mut receiver: Option<tree_sitter::Node> = None;
            let mut macro_name: Option<tree_sitter::Node> = None;
            let mut macro_args: Option<tree_sitter::Node> = None;
            let mut array_name: Option<tree_sitter::Node> = None;
            let mut static_call_name: Option<tree_sitter::Node> = None;
            let mut static_call_key: Option<tree_sitter::Node> = None;
            let mut static_call_site: Option<tree_sitter::Node> = None;
            let mut launched_kernel: Option<tree_sitter::Node> = None;
            let mut launch_config: Option<tree_sitter::Node> = None;

            for capture in call_match.captures() {
                match queries.call_query.capture_names()[capture.index as usize] {
                    "function_name" => {
                        // An explicit operator call (`a.operator=(b)`)
                        // parses as a plain call to the receiver, with the
                        // operator in an ERROR sibling: it records a call
                        // edge to the variable `a`, which names no
                        // function. Drop it; the grammar yields no
                        // operator node here.
                        let is_operator_spelling = capture.node.parent().is_some_and(|call| {
                            call.kind() == "call_expression"
                                && Self::has_operator_error(call, "operator_name")
                        });
                        if !is_operator_spelling {
                            if let Some(call) =
                                Self::call_site_from_capture(capture.node, source_code)
                            {
                                extraction.calls.push(call);
                            }
                        }
                    }
                    "rust_macro_call" => {
                        // A macro invocation reads as a macro call: the
                        // stored path keeps the `!`, so `pr_info!` reads
                        // as a macro. The index skips `macro_rules!`,
                        // which defines a macro.
                        if let Some((name, start, end)) =
                            Self::call_site_from_capture(capture.node, source_code)
                        {
                            if name != "macro_rules" {
                                extraction.calls.push((format!("{name}!"), start, end));
                            }
                        }
                    }
                    "unshaped_head" => {
                        // A call with a head outside the query shapes
                        // (`(f)()`, `f()()`) records its head and site.
                        const SHAPED: [&str; 4] = [
                            "identifier",
                            "field_expression",
                            "scoped_identifier",
                            "generic_function",
                        ];
                        if !SHAPED.contains(&capture.node.kind()) {
                            let mut text =
                                collapse_whitespace(&source_code[capture.node.byte_range()]);
                            if text.chars().count() > 120 {
                                text = format!("{}...", text.chars().take(120).collect::<String>());
                            }
                            if !text.is_empty() {
                                extraction.fallback_calls.push((
                                    text,
                                    capture.node.start_byte(),
                                    capture.node.start_position().row as u32 + 1,
                                ));
                            }
                        }
                    }
                    "member_name" => member = Some(capture.node),
                    "receiver" => receiver = Some(capture.node),
                    "macro_name" => macro_name = Some(capture.node),
                    "macro_args" => macro_args = Some(capture.node),
                    "array_name" => array_name = Some(capture.node),
                    "static_call_name" => static_call_name = Some(capture.node),
                    "static_call_key" => static_call_key = Some(capture.node),
                    "static_call_site" => static_call_site = Some(capture.node),
                    "launched_kernel" => launched_kernel = Some(capture.node),
                    "launch_config" => launch_config = Some(capture.node),
                    "pointer_expr" => {
                        // `(*fp)(...)`: a call through a pointer value, which
                        // the plain call pattern does not match at all.
                        let text = collapse_whitespace(&source_code[capture.node.byte_range()]);
                        if !text.is_empty() {
                            extraction.member_sites.push(RawDispatchSite {
                                member: String::new(),
                                receiver_expr: Some(text),
                                receiver_type: None,
                                receiver_base_type: None,
                                receiver_field: None,
                                receiver_bound: None,
                                arity: None,
                                arg_texts: None,
                                arg_types: None,
                                receiver_form: None,
                                kind: DispatchKind::PointerDeref,
                                byte_start: capture.node.start_byte(),
                                line: capture.node.start_position().row as u32 + 1,
                                target: None,
                            });
                        }
                    }
                    _ => {}
                }
            }

            // A kernel launch is a call to the kernel. In `k<<<g, b>>>(x)`
            // the launch configuration reads as a template argument list
            // with no name, so it starts with its own `<`; a real shift
            // (`x << f<int>`) never does.
            if let Some(kernel) = launched_kernel {
                if launch_config
                    .is_none_or(|config| source_code[config.byte_range()].starts_with('<'))
                {
                    Self::launched_kernels(kernel, source_code, &mut launches);
                }
            }

            // `table[i](...)`: the call names no function and no member, and
            // the table it indexes is the only thing that says what it can
            // reach. Record the table as the container, with every element a
            // candidate — which is what a runtime index leaves open, and what
            // the kernel's exit-handler and syscall tables are.
            // `static_call(key)(vcpu)`: the callee is itself a call, naming
            // the key that holds the function. The branch is patched at run
            // time, so nothing here dispatches through a pointer.
            if let (Some(name), Some(key), Some(call)) =
                (static_call_name, static_call_key, static_call_site)
            {
                if source_code[name.byte_range()].trim() != "static_call" {
                    continue;
                }
                // `kvm_x86_call(op)` writes `static_call(kvm_x86_##op)`,
                // which parses as an identifier and the rest of the paste
                // beside it. The name it means does not exist until the
                // preprocessor makes it, and half of one joins to nothing, so
                // the key has to be the only thing in there.
                if key
                    .parent()
                    .is_some_and(|args| args.named_child_count() != 1)
                {
                    continue;
                }
                let key = source_code[key.byte_range()].to_string();
                extraction.member_sites.push(RawDispatchSite {
                    member: STATIC_CALL_MEMBER.to_string(),
                    receiver_expr: Some(key.clone()),
                    receiver_type: Some(key),
                    receiver_base_type: None,
                    receiver_field: None,
                    receiver_bound: None,
                    arity: None,
                    arg_texts: None,
                    arg_types: None,
                    receiver_form: None,
                    kind: DispatchKind::StaticCall,
                    byte_start: call.start_byte(),
                    line: call.start_position().row as u32 + 1,
                    target: None,
                });
            }

            if let Some(array) = array_name {
                // The thing indexed has to be nameable, or there is nothing
                // to join a table against. A bare name is the table itself;
                // a field is a table held in a struct, which receiver typing
                // can still say something about. Anything else names no
                // container — a macro body can parse as a subscripted call —
                // and recording one would invent a table out of whatever text
                // sat between the brackets.
                let container = match array.kind() {
                    "identifier" => Some(collapse_whitespace(&source_code[array.byte_range()])),
                    "field_expression" => None,
                    _ => continue,
                };
                let name = collapse_whitespace(&source_code[array.byte_range()]);
                if !name.is_empty() {
                    extraction.member_sites.push(RawDispatchSite {
                        member: ARRAY_ELEMENT_MEMBER.to_string(),
                        receiver_expr: Some(name),
                        // A table is named, not typed: the array variable is
                        // the container, and no struct declares a member of
                        // this name, so the two cannot collide.
                        receiver_type: container,
                        receiver_base_type: None,
                        receiver_field: None,
                        receiver_bound: None,
                        arity: None,
                        arg_texts: None,
                        arg_types: None,
                        receiver_form: None,
                        kind: DispatchKind::ArrayElement,
                        byte_start: array.start_byte(),
                        line: array.start_position().row as u32 + 1,
                        target: None,
                    });
                }
            }

            // An indirect-call macro names the targets it expects, which is
            // the one place the source states the answer outright.
            if let (Some(name), Some(args)) = (macro_name, macro_args) {
                let name = &source_code[name.byte_range()];
                if let Some(kind) = match name {
                    "call_int_hook" => Some(DispatchKind::LsmHookInt),
                    "call_void_hook" => Some(DispatchKind::LsmHookVoid),
                    _ => None,
                } {
                    // The hook is the first argument: a bare slot name. The
                    // dispatch macros' own definition spells it `HOOK`, and
                    // that parameter is never a slot.
                    let mut cursor = args.walk();
                    let first = args.named_children(&mut cursor).next();
                    if let Some(hook) = first {
                        if hook.kind() == "identifier" {
                            let slot = source_code[hook.byte_range()].to_string();
                            if !slot.is_empty() && slot != "HOOK" {
                                extraction.member_sites.push(RawDispatchSite {
                                    member: slot,
                                    receiver_expr: None,
                                    receiver_type: None,
                                    receiver_base_type: None,
                                    receiver_field: None,
                                    receiver_bound: None,
                                    arity: None,
                                    arg_texts: None,
                                    arg_types: None,
                                    receiver_form: None,
                                    kind,
                                    byte_start: hook.start_byte(),
                                    line: hook.start_position().row as u32 + 1,
                                    target: None,
                                });
                            }
                        }
                    }
                }
                if let Some(candidates) = Self::indirect_call_candidate_count(name) {
                    extraction.member_sites.extend(Self::indirect_call_sites(
                        args,
                        source_code,
                        candidates,
                    ));
                }
            }

            // A member call names a member, not a function. Record where the
            // dispatch happens; what it can reach is resolved by joining
            // against the functions installed in that member.
            if let Some(member) = member {
                // An explicit conversion call (`y.operator Foo()`) parses
                // as a field_expression with the `operator` token inside
                // an ERROR child: it stores a member row named `Foo`,
                // which joins nothing. Drop it rather than store a row
                // no definition can reach.
                if member.parent().is_some_and(|field| {
                    field.kind() == "field_expression"
                        && Self::has_operator_error(field, "operator")
                }) {
                    continue;
                }
                // A member template spells its arguments (`tf<int>`); the
                // row keeps the bare name the definition carries (`tf`),
                // which is what the receiver-type join looks up. A
                // template with no name child records no row rather
                // than a spelled row that would join nothing.
                let name = if member.kind() == "template_method" {
                    let Some(name_node) = member.child_by_field_name("name") else {
                        continue;
                    };
                    &source_code[name_node.byte_range()]
                } else {
                    &source_code[member.byte_range()]
                };
                if name.is_empty() {
                    continue;
                }

                let (receiver_expr, kind) = match receiver {
                    Some(receiver) => (
                        Some(collapse_whitespace(&source_code[receiver.byte_range()])),
                        Self::member_kind(member, source_code),
                    ),
                    None => (None, DispatchKind::MemberArrow),
                };
                let arg_texts = Self::call_site_arg_texts(member, source_code);

                extraction.member_sites.push(RawDispatchSite {
                    member: name.to_string(),
                    receiver_expr,
                    receiver_type: None,
                    receiver_base_type: None,
                    receiver_field: None,
                    receiver_bound: None,
                    arity: arg_texts
                        .as_ref()
                        .and_then(|texts| u32::try_from(texts.len()).ok()),
                    arg_texts,
                    arg_types: None,
                    receiver_form: None,
                    kind,
                    byte_start: member.start_byte(),
                    line: member.start_position().row as u32 + 1,
                    target: None,
                });
            }
        }

        if language == Language::Rust {
            Self::rust_head_dispatch(
                tree.root_node(),
                source_code,
                &mut extraction.calls,
                &mut extraction.member_sites,
            );
        }

        let bound = Self::value_names(tree.root_node(), source_code);
        // Where each launched kernel is named, for the handovers below.
        let launched: std::collections::HashSet<usize> =
            launches.iter().map(|(_, start, _)| *start).collect();
        // A kernel named by a local or a parameter (`[&](auto kern) {
        // hipLaunchKernelGGL(kern, ...); }`) is a value, and what it holds
        // is not read here; a handover skips it for the same reason.
        extraction.calls.extend(
            launches
                .into_iter()
                .filter(|(name, start, _)| name.contains("::") || !bound.contains(name, *start)),
        );
        let locals = Self::collect_local_struct_types(tree.root_node(), source_code);
        let walk_b =
            Self::collect_walk_b_facts(tree.root_node(), source_code, &bound, &locals, language);
        extraction.pointer_vars = walk_b.pointer_vars;
        extraction.registrations = walk_b.registrations;
        // The kernel a launch names is recorded as a call to it. Listed as
        // a handover too, it would read as never run, because the launch
        // macro is defined outside the tree. What the launch looks through
        // to find the kernel can be a call itself (`HIP_KERNEL_NAME(k)`),
        // which hands it `k`, so the rows are dropped by where the kernel
        // is named, not by which call takes it.
        extraction.argument_functions = walk_b
            .argument_functions
            .into_iter()
            .filter(|argument| !launched.contains(&argument.byte_start))
            .collect();
        extraction.globals = walk_b.globals;
        extraction.includes = walk_b.includes;

        // The shapes a declaration takes differ per language, so each gets
        // the pass that can read it.
        match language {
            Language::Rust => Self::type_rust_receivers(
                tree.root_node(),
                source_code,
                &mut extraction.member_sites,
            ),
            _ => Self::type_receivers(tree.root_node(), source_code, &mut extraction.member_sites),
        }

        // A keyword is not a member, so anything named after one came from a
        // misread, not from the code. Neither is a member reached from
        // nothing: every dispatch has a receiver, and a site without one came
        // from the same kind of misread — assembly in a macro body, read as C.
        extraction.member_sites.retain(|site| {
            !Self::is_c_keyword(&site.member)
                && !matches!(
                    site.kind,
                    DispatchKind::MemberArrow | DispatchKind::MemberDot
                ) | site
                    .receiver_expr
                    .as_deref()
                    .is_some_and(|receiver| !receiver.trim().is_empty())
        });
        extraction
            .registrations
            .retain(|registration| !Self::is_c_keyword(&registration.member));

        extraction
            .calls
            .sort_unstable_by_key(|(_, start, _)| *start);
        Ok(extraction)
    }

    /// A declared Rust type with references and qualifiers peeled: `&Buf`
    /// is `Buf`, `*const Device` is `Device`. `mut` and `const` fall with
    /// the operator they modify.
    fn strip_rust_ref(ty: &str) -> String {
        let mut rest = ty.trim();
        loop {
            rest = rest.trim();
            if let Some(tail) = rest.strip_prefix("&mut").or_else(|| rest.strip_prefix('&')) {
                rest = tail;
                continue;
            }
            if let Some(tail) = rest.strip_prefix("*mut").or_else(|| rest.strip_prefix('*')) {
                rest = tail;
                continue;
            }
            if let Some(tail) = rest
                .strip_prefix("mut ")
                .or_else(|| rest.strip_prefix("const "))
            {
                rest = tail;
                continue;
            }
            break;
        }
        rest.to_string()
    }

    /// Whether a type spells a plain path: identifiers, `::`, generics,
    /// lifetimes and references only. Tuples, arrays, closures, fn
    /// pointers and `impl`/`dyn` types keep their spelling: renaming to
    /// one of those matches no owner.
    fn is_plain_rust_path(ty: &str) -> bool {
        let ty = ty.trim();
        if ty.is_empty()
            || ty.starts_with("impl ")
            || ty.starts_with("dyn ")
            || !ty.chars().any(|c| c.is_alphanumeric())
        {
            return false;
        }
        let mut depth = 0usize;
        for c in ty.chars() {
            match c {
                '<' => depth += 1,
                '>' => depth = depth.saturating_sub(1),
                '(' | ')' | '|' | ';' | '{' | '}' | '!' | '=' => return false,
                _ => {}
            }
        }
        depth == 0
    }

    /// Rust call heads that have their own dispatch: turbofish methods
    /// and bound-parameter calls. It looks in the merged impl+fn scope
    /// per function (the same layering receiver typing uses) and at the
    /// callee node behind each recorded head:
    ///
    /// - `recv.m::<T>()` (`generic_function` over a `field_expression`)
    ///   rewrites the head to the receiver's declared type
    ///   (`Buf::cast`), which the owner match resolves exactly. The
    ///   turbofish args drop: an argument-less head addresses every
    ///   instantiation. Where the receiver has no declared plain type,
    ///   the head keeps its spelling.
    /// - `P::method` (`scoped_identifier` over one bare identifier)
    ///   records a member site on `method` with `receiver_bound` where P
    ///   is a bounded generic parameter, beside the kept plain edge.
    ///   Unbounded P records nothing: resolvers leave the head alone.
    ///
    /// A rewritten head is a site-less rename, not a new row: inherent
    /// methods have no installation rows for a site to join, so a site
    /// would dangle where the renamed edge resolves.
    ///
    /// Runs before receiver typing so the new sites type like the rest.
    fn rust_head_dispatch(
        root: tree_sitter::Node,
        source: &str,
        calls: &mut [(String, usize, usize)],
        sites: &mut Vec<RawDispatchSite>,
    ) {
        // Merged bounds and declared types per function range: impl
        // bounds underneath, the function's own on top.
        type ScopeMaps = (
            usize,
            usize,
            std::collections::HashMap<String, String>,
            std::collections::HashMap<String, String>,
        );
        let mut scopes: Vec<ScopeMaps> = Vec::new();
        let mut stack = vec![(
            root,
            None::<String>,
            None::<std::collections::HashMap<String, String>>,
        )];
        while let Some((node, self_type, impl_bounds)) = stack.pop() {
            let (self_type, impl_bounds) = if node.kind() == "impl_item" {
                let bounds = Self::rust_generic_bounds_in(node, source);
                let bounds = bounds
                    .into_iter()
                    .chain(Self::rust_impl_trait_bounds_in(node, source))
                    .collect();
                (
                    node.child_by_field_name("type")
                        .and_then(|t| Self::rust_type_name(t, source))
                        .or(self_type),
                    Some(bounds),
                )
            } else {
                (self_type, impl_bounds)
            };
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                stack.push((child, self_type.clone(), impl_bounds.clone()));
            }
            if node.kind() == "function_item" {
                let bounds =
                    Self::merge_fn_bounds(impl_bounds.clone().unwrap_or_default(), node, source);
                let mut declared = std::collections::HashMap::new();
                if let Some(self_type) = &self_type {
                    declared.insert("self".to_string(), self_type.clone());
                }
                Self::rust_declared_types_in(node, source, &mut declared);
                scopes.push((node.start_byte(), node.end_byte(), declared, bounds));
            }
        }
        let scope_at = |byte: usize| {
            scopes
                .iter()
                .filter(|(start, end, _, _)| *start <= byte && byte < *end)
                .min_by_key(|(start, end, _, _)| end - start)
        };
        for (name, start, end) in calls.iter_mut() {
            let (start, end) = (*start, *end);
            let Some(head) = root.descendant_for_byte_range(start, end) else {
                continue;
            };
            match head.kind() {
                "generic_function" => {
                    let function = head.child_by_field_name("function");
                    let is_method = function.is_some_and(|f| f.kind() == "field_expression");
                    if !is_method {
                        continue;
                    }
                    let function = function.unwrap();
                    let (Some(value), Some(field)) = (
                        function.child_by_field_name("value"),
                        function.child_by_field_name("field"),
                    ) else {
                        continue;
                    };
                    // Only a bare-variable receiver renames: field chains
                    // and temporaries need field-type lookup the file may
                    // not have, and the head keeps its spelling for those.
                    if value.kind() != "identifier" {
                        continue;
                    }
                    let recv = source[value.byte_range()].to_string();
                    let method = source[field.byte_range()].to_string();
                    if method.is_empty() {
                        continue;
                    }
                    let scope = scope_at(start);
                    let renamed = scope
                        .and_then(|(_, _, declared, _)| declared.get(&recv))
                        .map(|ty| Self::strip_rust_ref(ty))
                        .filter(|ty| Self::is_plain_rust_path(ty))
                        .map(|ty| format!("{ty}::{method}"));
                    if let Some(renamed) = renamed {
                        *name = renamed;
                    }
                }
                "scoped_identifier" => {
                    let (Some(path), Some(name)) = (
                        head.child_by_field_name("path"),
                        head.child_by_field_name("name"),
                    ) else {
                        continue;
                    };
                    if path.kind() != "identifier" {
                        continue;
                    }
                    let owner = source[path.byte_range()].to_string();
                    if owner.contains('<') || owner.contains("::") || owner == "Self" {
                        continue;
                    }
                    let method = source[name.byte_range()].to_string();
                    if method.is_empty() {
                        continue;
                    }
                    let bound = scope_at(start)
                        .and_then(|(_, _, _, bounds)| bounds.get(&owner).cloned())
                        .unwrap_or_default();
                    if bound.is_empty() {
                        continue;
                    }
                    sites.push(RawDispatchSite {
                        member: method,
                        receiver_expr: Some(owner),
                        receiver_type: None,
                        receiver_base_type: None,
                        receiver_field: None,
                        receiver_bound: Some(bound),
                        arity: None,
                        arg_texts: None,
                        arg_types: None,
                        receiver_form: None,
                        kind: DispatchKind::MemberDot,
                        byte_start: start,
                        line: head.start_position().row as u32 + 1,
                        target: None,
                    });
                }
                _ => {}
            }
        }
    }

    /// Give each Rust dispatch site the type of its receiver.
    ///
    /// Rust states the type of every parameter and of every annotated
    /// binding, and `self` is whatever the enclosing `impl` names, so a
    /// One function's merged generic bounds: the enclosing impl's bounds
    /// underneath, the function's own on top, joined piece-wise where a
    /// method `where` constrains an impl parameter. Shared by receiver
    /// typing and call-head dispatch so both read the same scope.
    fn merge_fn_bounds(
        mut bounds: std::collections::HashMap<String, String>,
        node: tree_sitter::Node,
        source: &str,
    ) -> std::collections::HashMap<String, String> {
        let own = Self::rust_own_generic_params(node, source);
        for (param, bound) in Self::rust_generic_bounds_in(node, source) {
            if bound.is_empty() || own.contains(&param) {
                // The function's own parameters keep their own bounds.
                bounds.insert(param, bound);
                continue;
            }
            // A method `where` on an impl parameter joins both bounds.
            bounds
                .entry(param)
                .and_modify(|held| {
                    if held.is_empty() {
                        *held = bound.clone();
                    } else {
                        for piece in bound.split(" + ") {
                            if !held.split(" + ").any(|have| have == piece) {
                                held.push_str(" + ");
                                held.push_str(piece);
                            }
                        }
                    }
                })
                .or_insert(bound);
        }
        bounds.extend(Self::rust_impl_trait_bounds_in(node, source));
        bounds
    }

    /// receiver that is a plain name can be typed without leaving the file.
    /// C needs its own pass because the shapes differ; this one reads
    /// `function_item`, `parameter` and `let_declaration`.
    fn type_rust_receivers(root: tree_sitter::Node, source: &str, sites: &mut [RawDispatchSite]) {
        if sites.is_empty() {
            return;
        }

        let mut scopes: Vec<RustScope> = Vec::new();
        let mut cursor = root.walk();
        let mut stack = vec![(root, None::<String>, None::<HashMap<String, String>>)];
        while let Some((node, self_type, impl_bounds)) = stack.pop() {
            // `impl Foo { ... }` is what `self` means inside, and its
            // `where` and parameter bounds constrain every method's.
            let (self_type, impl_bounds) = if node.kind() == "impl_item" {
                let bounds = Self::rust_generic_bounds_in(node, source);
                let bounds = bounds
                    .into_iter()
                    .chain(Self::rust_impl_trait_bounds_in(node, source))
                    .collect();
                (
                    node.child_by_field_name("type")
                        .and_then(|t| Self::rust_type_name(t, source))
                        .or(self_type),
                    Some(bounds),
                )
            } else {
                (self_type, impl_bounds)
            };

            cursor.reset(node);
            for child in node.children(&mut cursor) {
                stack.push((child, self_type.clone(), impl_bounds.clone()));
            }

            if node.kind() != "function_item" {
                continue;
            }

            let mut declared = HashMap::new();
            if let Some(self_type) = &self_type {
                declared.insert("self".to_string(), self_type.clone());
            }
            Self::rust_declared_types_in(node, source, &mut declared);
            let bounds =
                Self::merge_fn_bounds(impl_bounds.clone().unwrap_or_default(), node, source);
            scopes.push((node.start_byte(), node.end_byte(), declared, bounds));
        }

        for site in sites.iter_mut() {
            if site.receiver_type.is_some() {
                continue;
            }
            let Some(receiver) = site.receiver_expr.as_deref() else {
                continue;
            };
            // A site belongs to its narrowest enclosing function.
            let Some((_, _, declared, bounds)) = scopes
                .iter()
                .filter(|(start, end, _, _)| site.byte_start >= *start && site.byte_start < *end)
                .min_by_key(|(start, end, _, _)| end - start)
            else {
                continue;
            };

            if is_plain_name(receiver) {
                if let Some(type_name) = declared.get(receiver) {
                    match bounds.get(type_name) {
                        // A bare parameter resolves through its bound.
                        Some(bound) if !bound.is_empty() => {
                            site.receiver_bound = Some(bound.clone());
                            site.receiver_type = Some(type_name.clone());
                        }
                        // An unbounded parameter records no type.
                        Some(_) => {}
                        None => {
                            site.receiver_type = Some(type_name.clone());
                        }
                    }
                } else if let Some(bound) = bounds.get(receiver) {
                    // `impl Display` records the bound with no type.
                    if !bound.is_empty() {
                        site.receiver_bound = Some(bound.clone());
                    }
                }
                continue;
            }

            // `self.inner.write()`: this file states what `self` is, and the
            // fields say what is read from it. What `inner` is declared as
            // belongs to whichever file defines that struct, so the path is
            // recorded and resolution walks it against the types table.
            if let Some((base, fields)) = field_path(receiver) {
                if let Some(base_type) = declared.get(base) {
                    site.receiver_base_type = Some(base_type.clone());
                    site.receiver_field = Some(fields);
                }
            }
        }
    }

    /// What a Rust body binds to a stated type: parameters, annotated
    /// bindings, and aliases of typed bindings. Only identifier
    /// initializers alias, so call results stay untyped.
    fn rust_declared_types_in(
        node: tree_sitter::Node,
        source: &str,
        out: &mut HashMap<String, String>,
    ) {
        // Aliases resolve in source order after the walk.
        let mut aliases: Vec<(String, String)> = Vec::new();
        let mut visit = |current: tree_sitter::Node| -> bool {
            if !matches!(current.kind(), "parameter" | "let_declaration") {
                return true;
            }
            let Some(pattern) = current.child_by_field_name("pattern") else {
                return true;
            };
            if pattern.kind() != "identifier" {
                return true;
            }
            let name = source[pattern.byte_range()].to_string();
            if let Some(type_node) = current.child_by_field_name("type") {
                if let Some(type_name) = Self::rust_type_name(type_node, source) {
                    out.insert(name, type_name);
                }
                return true;
            }
            // An unannotated binding counts only as an alias.
            if current.kind() == "let_declaration" {
                if let Some(value) = current.child_by_field_name("value") {
                    if value.kind() == "identifier" {
                        aliases.push((name, source[value.byte_range()].to_string()));
                    }
                }
            }
            true
        };
        preorder_prune(node, &mut visit);
        aliases.reverse();
        for (name, target) in aliases {
            if let Some(aliased) = out.get(&target).cloned() {
                out.insert(name, aliased);
            }
        }
    }

    /// What bounds a Rust item's generic parameters carry, by parameter.
    /// Every parameter maps, bound or not, so a concrete type stays
    /// distinct from an unbounded parameter.
    fn rust_generic_bounds_in(
        function: tree_sitter::Node,
        source: &str,
    ) -> HashMap<String, String> {
        let mut bounds: HashMap<String, Vec<String>> = HashMap::new();
        if let Some(params) = function.child_by_field_name("type_parameters") {
            let mut cursor = params.walk();
            for child in params.named_children(&mut cursor) {
                if child.kind() != "type_parameter" {
                    continue;
                }
                let (Some(name), bounds_list) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("bounds"),
                ) else {
                    continue;
                };
                let name = source[name.byte_range()].to_string();
                // Every parameter maps, bound or not.
                bounds.entry(name.clone()).or_default();
                Self::take_bound(&mut bounds, &name, bounds_list, source);
            }
        }
        // A `where` clause reads from its own children only.
        let mut cursor = function.walk();
        for child in function.children(&mut cursor) {
            if child.kind() != "where_clause" {
                continue;
            }
            let mut inner = child.walk();
            for predicate in child.children(&mut inner) {
                if predicate.kind() != "where_predicate" {
                    continue;
                }
                let (Some(left), bounds_list) = (
                    predicate.child_by_field_name("left"),
                    predicate.child_by_field_name("bounds"),
                ) else {
                    continue;
                };
                if left.kind() != "type_identifier" {
                    continue;
                }
                Self::take_bound(&mut bounds, &source[left.byte_range()], bounds_list, source);
            }
        }
        bounds
            .into_iter()
            .map(|(param, list)| (param, list.join(" + ")))
            .collect()
    }

    /// One parameter's bounds, without lifetimes or `?Sized` relief.
    fn take_bound(
        bounds: &mut HashMap<String, Vec<String>>,
        param: &str,
        list: Option<tree_sitter::Node>,
        source: &str,
    ) {
        let Some(list) = list else { return };
        let mut cursor = list.walk();
        for child in list.named_children(&mut cursor) {
            if child.kind() == "lifetime" || child.kind() == "removed_trait_bound" {
                continue;
            }
            let text = collapse_whitespace(&source[child.byte_range()]);
            if !text.is_empty() {
                bounds.entry(param.to_string()).or_default().push(text);
            }
        }
    }

    /// The generic names an item declares itself. A method `where` on
    /// any other name constrains the impl's parameter.
    fn rust_own_generic_params(
        function: tree_sitter::Node,
        source: &str,
    ) -> std::collections::HashSet<String> {
        let mut own = std::collections::HashSet::new();
        if let Some(params) = function.child_by_field_name("type_parameters") {
            let mut cursor = params.walk();
            for child in params.named_children(&mut cursor) {
                if child.kind() != "type_parameter" {
                    continue;
                }
                if let Some(name) = child.child_by_field_name("name") {
                    own.insert(source[name.byte_range()].to_string());
                }
            }
        }
        own
    }

    /// The bounds `impl Trait` and `dyn Trait` parameters state, by
    /// parameter name: `fn f(v: impl Display)` maps `v` to `Display`, and
    /// `&dyn Display` unwraps the reference first. These state no type, so
    /// they join the bounds map directly, and the site records the bound
    /// with no receiver type beside it.
    fn rust_impl_trait_bounds_in(
        function: tree_sitter::Node,
        source: &str,
    ) -> HashMap<String, String> {
        let mut bounds = HashMap::new();
        let Some(params) = function.child_by_field_name("parameters") else {
            return bounds;
        };
        let mut cursor = params.walk();
        for child in params.named_children(&mut cursor) {
            if child.kind() != "parameter" {
                continue;
            }
            let (Some(pattern), Some(mut type_node)) = (
                child.child_by_field_name("pattern"),
                child.child_by_field_name("type"),
            ) else {
                continue;
            };
            if pattern.kind() != "identifier" {
                continue;
            }
            while type_node.kind() == "reference_type" {
                let Some(inner) = type_node.child_by_field_name("type") else {
                    break;
                };
                type_node = inner;
            }
            if !matches!(type_node.kind(), "abstract_type" | "dynamic_type") {
                continue;
            }
            let Some(bound) = type_node.child_by_field_name("trait") else {
                continue;
            };
            let text = collapse_whitespace(&source[bound.byte_range()]);
            if !text.is_empty() {
                bounds.insert(source[pattern.byte_range()].to_string(), text);
            }
        }
        bounds
    }

    /// The name a Rust type node denotes, with references, lifetimes and
    /// generic arguments removed: `&mut fmt::Formatter<'_>` is a Formatter.
    ///
    /// A raw pointer is not stripped. `&T` reaches T's methods by
    /// autoderef, so a call on it dispatches on T, but `(*mut T).cast()` is
    /// a method of the pointer, and typing the receiver as T would claim a
    /// member T does not have.
    fn rust_type_name(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut node = node;
        loop {
            match node.kind() {
                "reference_type" => {
                    node = node.child_by_field_name("type")?;
                }
                "generic_type" => {
                    // A call through a smart pointer dispatches on what it
                    // holds: `Arc<TagSet>::raw_tag_set` is a method of
                    // TagSet, reached by Deref. Only pointers that deref to
                    // their argument are seen through; `Vec<T>` has methods
                    // of its own and is not one.
                    let base = node.child_by_field_name("type")?;
                    let base_name = Self::rust_type_name(base, source)?;
                    if !matches!(
                        base_name.as_str(),
                        "Arc" | "Rc" | "Box" | "Pin" | "ARef" | "KBox" | "UniqueArc" | "Owned"
                    ) {
                        return Some(base_name);
                    }
                    let held = node
                        .child_by_field_name("type_arguments")
                        .and_then(|arguments| {
                            let mut cursor = arguments.walk();
                            let found = arguments
                                .named_children(&mut cursor)
                                .find(|child| child.kind() != "lifetime");
                            found
                        });
                    match held {
                        Some(held) => node = held,
                        None => return Some(base_name),
                    }
                }
                "scoped_type_identifier" => {
                    node = node.child_by_field_name("name")?;
                }
                "type_identifier" | "primitive_type" | "identifier" => {
                    return Some(source[node.byte_range()].to_string());
                }
                _ => return None,
            }
        }
    }

    /// Give each member dispatch the type of its receiver, where the file
    /// declares it.
    ///
    /// ```text
    /// static int probe(struct file_operations *ops) { ops->read(...); }
    /// ```
    ///
    /// `ops` is declared here, so the site can say it dispatches through
    /// `file_operations::read` rather than through the data named `read`.
    /// Only names a scope declares are used: a receiver whose type comes from
    /// a header this file does not contain stays untyped, and a receiver that
    /// is itself a data access (`inode->i_fop->read()`) needs the name's
    /// type, which is a query-time lookup in the types table.
    ///
    /// A name declared twice with different types in one function is left
    /// untyped as well. Shadowing is rare, and a site filed under the wrong
    /// type joins with the wrong registrations, which is worse than a site
    /// that admits it does not know.
    fn type_receivers(root: tree_sitter::Node, source: &str, sites: &mut [RawDispatchSite]) {
        if sites.is_empty() {
            return;
        }

        // Declarations outside every function, which any function can see.
        let file_scope = Self::declared_types_in(root, source, true);
        let file_forms = Self::declared_forms_in(root, source, true);

        let mut scopes: Vec<(usize, usize, HashMap<String, Option<String>>)> = Vec::new();
        let mut form_scopes: Vec<(usize, usize, HashMap<String, Option<ReceiverForm>>)> =
            Vec::new();
        let mut arg_scopes: Vec<(usize, usize, HashMap<String, Option<String>>)> = Vec::new();
        let mut visit = |node: tree_sitter::Node| -> bool {
            if node.kind() == "function_definition" {
                scopes.push((
                    node.start_byte(),
                    node.end_byte(),
                    Self::declared_types_in(node, source, false),
                ));
                form_scopes.push((
                    node.start_byte(),
                    node.end_byte(),
                    Self::declared_forms_in(node, source, false),
                ));
                arg_scopes.push((
                    node.start_byte(),
                    node.end_byte(),
                    Self::declared_arg_types_in(node, source),
                ));
            } else if node.kind() == "lambda_expression" {
                // A lambda body is its own argument scope: a call
                // inside it must not read the enclosing function's
                // names for a parameter the lambda shadows.
                arg_scopes.push((
                    node.start_byte(),
                    node.end_byte(),
                    Self::declared_arg_types_in(node, source),
                ));
            }
            true
        };
        preorder_prune(root, &mut visit);

        for site in sites.iter_mut() {
            // An argument reads only the type its own function gives the
            // name, bare identifiers only: a site whose every argument
            // the function proves carries their types, so the join can
            // match the exact overload they spell. A name the function never
            // declares proves nothing, even when a prototype elsewhere
            // spells it; one unproven argument keeps the count-only
            // answer instead of a half-typed list.
            if let Some(texts) = site.arg_texts.as_deref() {
                // Scopes nest, so the last containing scope wins: the
                // walk pushes an enclosing scope before the scopes
                // nested in it, and a call inside a nested scope reads
                // the inner names that shadow the outer ones.
                let scope = arg_scopes
                    .iter()
                    .rfind(|(start, end, _)| site.byte_start >= *start && site.byte_start < *end)
                    .map(|(_, _, declared)| declared);
                let declared_type = |name: &str| -> Option<String> {
                    match scope.and_then(|declared| declared.get(name)) {
                        Some(Some(type_name)) => Some(type_name.clone()),
                        _ => None,
                    }
                };
                site.arg_types = Self::call_argument_types(texts, &declared_type);
            }
            // A table that named itself already has its container: asking
            // the declaration what `kvm_vmx_exit_handlers` is answers `int`,
            // which would replace the answer with a wrong one. A table held
            // in a struct field has not, and typing its base is what would
            // let it be resolved later.
            if matches!(
                site.kind,
                DispatchKind::ArrayElement | DispatchKind::StaticCall
            ) && site.receiver_type.is_some()
            {
                continue;
            }
            let Some(receiver) = site.receiver_expr.as_deref() else {
                continue;
            };

            let scope = scopes
                .iter()
                .find(|(start, end, _)| site.byte_start >= *start && site.byte_start < *end)
                .map(|(_, _, declared)| declared);
            let declared_type = |name: &str| -> Option<String> {
                match scope
                    .and_then(|declared| declared.get(name))
                    .or_else(|| file_scope.get(name))
                {
                    Some(Some(type_name)) => Some(type_name.clone()),
                    _ => None,
                }
            };
            // The form comes from the same declaration the type does: the
            // scope the type lookup reads decides the form too, so the two
            // never disagree about which declaration the site reads.
            let form_scope = form_scopes
                .iter()
                .find(|(start, end, _)| site.byte_start >= *start && site.byte_start < *end)
                .map(|(_, _, declared)| declared);
            let declared_form = |name: &str| -> Option<ReceiverForm> {
                match form_scope
                    .and_then(|declared| declared.get(name))
                    .or_else(|| file_forms.get(name))
                {
                    Some(Some(form)) => Some(*form),
                    _ => None,
                }
            };

            if is_plain_name(receiver) {
                site.receiver_type = declared_type(receiver);
                site.receiver_form = declared_form(receiver);
                continue;
            }

            // `inode->i_fop->read()`: the file proves what `inode` is, and
            // the fields say what is read from it. What `i_fop` is declared
            // as belongs to whichever file declares struct inode, so the path
            // is stored and resolution walks it.
            if let Some((base, fields)) = field_path(receiver) {
                if let Some(base_type) = declared_type(base) {
                    // A table held in a field is keyed by the type and the
                    // field together, which is what the initializer recorded.
                    // Anything else needs the field's own type, which lives
                    // with whichever file declares the struct.
                    if site.kind == DispatchKind::ArrayElement {
                        site.receiver_type = Some(format!("{base_type}.{fields}"));
                    } else {
                        site.receiver_base_type = Some(base_type);
                        site.receiver_field = Some(fields);
                    }
                }
            }
        }
    }

    /// Every data access on a struct in the file: one row per
    /// `field_expression` node, classified by syntactic position.
    /// Operands the compiler never evaluates (`sizeof`, `decltype`,
    /// `noexcept`, and `requires` bodies) contribute nothing;
    /// designators (`.f = x`) are `field_designator` nodes and
    /// never visit here; `offsetof`'s name is a bare
    /// identifier, not a data access. (This grammar has no
    /// `typeof` node.)
    ///
    /// C++ walks the same node with the same operand and member fields.
    /// What differs per language is the keyword filter (C++ adds its own
    /// keywords, and `this` names no member), the member-name reduction
    /// (see `classify_data_access`), and `this` typing (see
    /// `type_containers`).
    ///
    /// Rust walks the same node under different field names: the operand
    /// is `value`, and only a `field_identifier` member names data (a
    /// tuple index is a position, not a name). A head position is a
    /// call, not a data access: it names the method the call runs, and
    /// the call chain logs it (see `classify_data_access`), and `self`
    /// types from the enclosing impl (see `type_containers`).
    ///
    /// Zig walks the same node under a third pair of names: the operand
    /// is `object` and the member a plain `identifier`. Call heads stay
    /// rows (see `classify_data_access`), and a statement writes the
    /// accesses ahead of its `=` (see `classify_data_position`).
    fn collect_data_accesses(
        root: tree_sitter::Node,
        source: &str,
        language: Language,
    ) -> Vec<RawDataAccess> {
        let mut accesses = Vec::new();
        Self::walk_field_expressions(root, source, false, language, &mut accesses);
        // Keywords and receiver-less nodes are never data: anything
        // named after a keyword, or reached from nothing, came from a
        // misread, not from the code.
        accesses.retain(|access| {
            !Self::is_member_keyword(language, &access.name)
                && access
                    .receiver_expr
                    .as_deref()
                    .is_some_and(|receiver| !receiver.trim().is_empty())
        });
        accesses
    }

    fn walk_field_expressions(
        node: tree_sitter::Node,
        source: &str,
        in_unevaluated: bool,
        language: Language,
        out: &mut Vec<RawDataAccess>,
    ) {
        let in_unevaluated = in_unevaluated || Self::is_unevaluated_operand(node, source, language);
        // Python member access is `attribute`, not `field_expression`.
        // The C `attribute` of the same spelling never matches: that
        // arm runs on Python only.
        let is_access_node = node.kind() == "field_expression"
            || (language == Language::Python && node.kind() == "attribute");
        if is_access_node && !in_unevaluated {
            if let Some(raw) = Self::classify_data_access(node, source, language) {
                out.push(raw);
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            Self::walk_field_expressions(child, source, in_unevaluated, language, out);
        }
    }

    /// An operand the compiler never evaluates, so a member read there
    /// takes no access. `sizeof` covers C; the C++ grammar adds
    /// `decltype` and `requires` bodies. `noexcept(x)` parses as a call
    /// through an identifier of that name, not as the operator node, so
    /// the call head is what gives it away; `noexcept` stays a legal C
    /// identifier, so the call check runs on C++ only. Zig names the
    /// unevaluated builtin explicitly: `@TypeOf(s.x)` never evaluates
    /// its operand, while the other builtins (`@sizeOf`, `@import`)
    /// still file the reads inside them.
    fn is_unevaluated_operand(node: tree_sitter::Node, source: &str, language: Language) -> bool {
        match node.kind() {
            "sizeof_expression" | "decltype" | "requires_expression" => true,
            "builtin_function" => {
                let mut cursor = node.walk();
                let is_typeof = node.named_children(&mut cursor).any(|child| {
                    child.kind() == "builtin_identifier" && &source[child.byte_range()] == "@TypeOf"
                });
                is_typeof
            }
            "call_expression" => {
                language == Language::Cpp
                    && node.child_by_field_name("function").is_some_and(|head| {
                        head.kind() == "identifier" && &source[head.byte_range()] == "noexcept"
                    })
            }
            _ => false,
        }
    }

    fn classify_data_access(
        node: tree_sitter::Node,
        source: &str,
        language: Language,
    ) -> Option<RawDataAccess> {
        // Zig names the member `member` and Python names it
        // `attribute`; every other walked language names it `field`.
        let field_node = match language {
            Language::Zig => node.child_by_field_name("member")?,
            Language::Python => node.child_by_field_name("attribute")?,
            _ => node.child_by_field_name("field")?,
        };
        // A qualified name files under its leaf: `d.D::m` names `m`,
        // a member template under its bare name (`D::f<int>` names
        // `f`), and a destructor names nothing a field can hold.
        let (name_node, name) = match language {
            Language::Cpp => {
                if Self::is_pointer_to_member(node, source) {
                    return None;
                }
                let name_node = Self::member_name_node(field_node)?;
                (name_node, source[name_node.byte_range()].to_string())
            }
            Language::Rust => {
                // A call head is a call, not a data access: `s.m(2)`
                // names the method the call runs, and the call chain
                // logs it. A turbofish head (`s.foo::<u8>()`) is always
                // a method call — the compiler rejects a turbofish on a
                // function-pointer field — so it lives in the call chain
                // only. A parenthesized head (`(s.cb)(1)`) stays a row:
                // the access names a field the call reads through.
                if Self::is_rust_method_head(node) {
                    return None;
                }
                // Only a named member names data: a tuple index (`t.0`)
                // is a position, not a name, so it files nothing.
                if field_node.kind() != "field_identifier" {
                    return None;
                }
                (field_node, source[field_node.byte_range()].to_string())
            }
            Language::Zig => {
                // A constructed type names no data (`ns.Box{}` holds the
                // type as a bare access), and neither does a type
                // annotation at any depth (a parameter, variable, or
                // return type, or a comptime length like `[s.len]u8`
                // inside one). Call heads stay rows: a Zig fn-pointer
                // field looks like a method call, so the syntax cannot
                // tell the two apart.
                if Self::is_zig_type_position(node) {
                    return None;
                }
                if field_node.kind() != "identifier" {
                    return None;
                }
                // Quoted members file as written (`s.@"error"` files
                // `@"error"`), matching the types-table side.
                (field_node, source[field_node.byte_range()].to_string())
            }
            Language::Python => {
                // A call head is a call, not data: `self.cb(1)` runs
                // the method, and the call chain logs it. A decorator's
                // top expression is applied as a call the same way, so
                // it files nothing; anything deeper (`pkg.mod` under
                // `@pkg.mod.deco`) still files its row. An annotation
                // names a type, not data: anything under a `type` node
                // files nothing.
                if Self::is_python_call_head(node)
                    || Self::is_python_decorator_head(node)
                    || Self::is_python_type_position(node)
                {
                    return None;
                }
                (field_node, source[field_node.byte_range()].to_string())
            }
            _ => (field_node, source[field_node.byte_range()].to_string()),
        };
        if name.is_empty() {
            return None;
        }
        // Rust names the operand `value`, Zig `object`; Python names it
        // `object`; C and C++ name it `argument`.
        let operand = match language {
            Language::Rust => "value",
            Language::Zig | Language::Python => "object",
            _ => "argument",
        };
        let argument = node.child_by_field_name(operand)?;
        // Tree-sitter binds a leading `*` to the first name of the chain
        // (`[*a.x]` parses with a `list_splat` object), so read through
        // the splat to the inner expression: `*a.x` files as `a.x`
        // wherever that shape appears.
        let argument = if language == Language::Python && argument.kind() == "list_splat" {
            argument.named_child(0)?
        } else {
            argument
        };
        let access = if language == Language::Python {
            Self::classify_python_position(node)?
        } else {
            Self::classify_data_position(node, source)
        };
        let mut receiver = collapse_whitespace(&source[argument.byte_range()]);
        // Tree-sitter binds a leading `*` to the first name of a longer
        // chain, so the object text of `*a.b.c` keeps its star: shed it
        // and the row files as the chain it stars, typed through its
        // base like any other chain. Python only — no other walked
        // language stars a receiver.
        if language == Language::Python {
            receiver = receiver
                .trim_start_matches(|c: char| c == '*' || c.is_whitespace())
                .to_string();
        }
        if receiver.chars().count() > 120 {
            receiver = format!("{}...", receiver.chars().take(120).collect::<String>());
        }
        if receiver.trim().is_empty() {
            return None;
        }
        Some(RawDataAccess {
            name,
            access,
            receiver_expr: Some(receiver),
            container_type: None,
            container_base_type: None,
            container_field: None,
            byte_start: name_node.start_byte(),
            line: name_node.start_position().row as u32 + 1,
        })
    }

    /// The leaf a C++ member access files under. A qualified name unwraps
    /// to its `name` child, level by level (`A::B::m` names `m`); a
    /// dependent name unwraps to the node it stands for, and a member
    /// template to its bare name. A destructor files nothing: no pointer
    /// field can carry that name. A qualified name holding an `ERROR`
    /// files nothing either: the grammar parks the `~` of `::~D` there,
    /// so the leaf is the class, not a member.
    fn member_name_node(field_node: tree_sitter::Node) -> Option<tree_sitter::Node> {
        let mut current = field_node;
        loop {
            match current.kind() {
                "qualified_identifier" => {
                    let mut cursor = current.walk();
                    let has_error = current
                        .children(&mut cursor)
                        .any(|child| child.kind() == "ERROR");
                    if has_error {
                        return None;
                    }
                    current = current.child_by_field_name("name")?;
                }
                "dependent_name" => {
                    current = current.named_child(0)?;
                }
                "template_method" => {
                    current = current.child_by_field_name("name")?;
                }
                "destructor_name" => return None,
                _ => return Some(current),
            }
        }
    }

    /// A pointer-to-member dereference names its pointer variable, not a
    /// member, so the access files nothing. `b.*pm` carries `.*` as its
    /// operator; `p->*pm` misparses with the `*` as an `ERROR` child of
    /// the access. Matching the `*` keeps the skip to that misparse:
    /// other errors around an access leave its row alone.
    fn is_pointer_to_member(node: tree_sitter::Node, source: &str) -> bool {
        if node
            .child_by_field_name("operator")
            .is_some_and(|operator| &source[operator.byte_range()] == ".*")
        {
            return true;
        }
        let mut cursor = node.walk();
        let misparsed_star = node
            .children(&mut cursor)
            .any(|child| child.kind() == "ERROR" && source[child.byte_range()].contains('*'));
        misparsed_star
    }

    /// A call head is a call, not a data access. `s.m(2)` names the
    /// method the call runs and the call chain logs it; a turbofish head
    /// holds the same name one level deeper, as the `function` of a
    /// `generic_function`. Either wrapping means the name reaches a call,
    /// so the accesses table files nothing; a name under any other parent
    /// (including a parenthesized head) still files.
    fn is_rust_method_head(node: tree_sitter::Node) -> bool {
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.kind() == "call_expression" {
            return parent
                .child_by_field_name("function")
                .is_some_and(|head| head == node);
        }
        if parent.kind() == "generic_function" {
            let is_wrapped = parent
                .child_by_field_name("function")
                .is_some_and(|head| head == node);
            if !is_wrapped {
                return false;
            }
            return parent.parent().is_some_and(|grandparent| {
                grandparent.kind() == "call_expression"
                    && grandparent
                        .child_by_field_name("function")
                        .is_some_and(|head| head == parent)
            });
        }
        false
    }

    /// A Zig access that names a type, never data. `ns.Box{}` holds the
    /// constructed type as a bare access under the initializer, and a
    /// parameter, variable, or return annotation holds its type as an
    /// access under a `type` edge at any depth (a comptime length like
    /// `[s.len]u8` nests through `array_type` on the way there).
    fn is_zig_type_position(node: tree_sitter::Node) -> bool {
        if node
            .parent()
            .is_some_and(|parent| parent.kind() == "struct_initializer")
        {
            return true;
        }
        let mut current = node;
        while let Some(parent) = current.parent() {
            let mut cursor = parent.walk();
            let under_type = parent
                .children_by_field_name("type", &mut cursor)
                .any(|typed| typed == current);
            if under_type {
                return true;
            }
            current = parent;
        }
        false
    }

    /// How one `field_expression` is touched: read, written, or
    /// address-taken, from the exact parent position. `s.f.g = x`
    /// writes only `g` (the outermost node is the assignment-left;
    /// inner `s.f` is a read); `&s->f` is `addr` only at the node
    /// that is the `&` operand (parens transparent).
    /// Read+write at one site (`x.f += 1`, `x.f++`) files as write.
    ///
    /// Rust adds two arms with the same rule: `compound_assignment_expr`
    /// writes its `left` (there is no `update_expression`: `s.x++` does
    /// not parse), and `reference_expression` address-takes its `value`
    /// (covering `&` and `&mut`).
    ///
    /// Zig spells both positions with its own nodes. A write is a
    /// `variable_declaration` (`s.y = v` and `s.y += v` share the
    /// node): every named child ahead of the assignment operator
    /// writes, so a destructure (`s.x, s.y = ...`) writes both,
    /// while a later access (`t.x` in `s.y = t.x`) stays a Read.
    /// `&s.x` is a `unary_expression` whose `argument` the `&`
    /// operator takes.
    fn classify_data_position(node: tree_sitter::Node, source: &str) -> AccessKind {
        let mut current = node;
        loop {
            let Some(parent) = current.parent() else {
                return AccessKind::Read;
            };
            match parent.kind() {
                "parenthesized_expression" => {
                    current = parent;
                }
                "assignment_expression" => {
                    return if parent
                        .child_by_field_name("left")
                        .is_some_and(|left| left == current)
                    {
                        AccessKind::Write
                    } else {
                        AccessKind::Read
                    };
                }
                // `s.x += 1` writes `x`: the compound form assigns its
                // left exactly like the plain form does.
                "compound_assignment_expr" => {
                    return if parent
                        .child_by_field_name("left")
                        .is_some_and(|left| left == current)
                    {
                        AccessKind::Write
                    } else {
                        AccessKind::Read
                    };
                }
                "update_expression" => return AccessKind::Write,
                "pointer_expression" => {
                    let is_addr = parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| &source[op.byte_range()] == "&");
                    // `*p->f` dereferences the field's value: a read.
                    return if is_addr
                        && parent
                            .child_by_field_name("argument")
                            .is_some_and(|argument| argument == current)
                    {
                        AccessKind::Addr
                    } else {
                        AccessKind::Read
                    };
                }
                // `&s.x` address-takes `x`: the reference wraps its
                // `value` (an optional `mutable_specifier` marks `&mut`).
                // `*b` (`unary_expression`) dereferences: a read.
                "reference_expression" => {
                    return if parent
                        .child_by_field_name("value")
                        .is_some_and(|value| value == current)
                    {
                        AccessKind::Addr
                    } else {
                        AccessKind::Read
                    };
                }
                // A Zig write holds every named child ahead of the
                // assignment operator (`s.x, s.y = ...` writes both).
                // A parent-kind test alone would misfile the
                // right-hand side, so anything past the operator reads.
                "variable_declaration" => {
                    let mut cursor = parent.walk();
                    let assign = parent
                        .children(&mut cursor)
                        .find(|child| !child.is_named() && child.kind().ends_with('='))
                        .map(|child| child.start_byte());
                    return if assign.is_some_and(|op| current.start_byte() < op) {
                        AccessKind::Write
                    } else {
                        AccessKind::Read
                    };
                }
                // Zig writes `&s.x` as a unary whose `argument` the `&`
                // takes. C, C++ and Rust spell `&` with their own nodes,
                // so their unaries are Reads.
                "unary_expression" => {
                    let is_addr = parent
                        .child_by_field_name("operator")
                        .is_some_and(|op| &source[op.byte_range()] == "&");
                    return if is_addr
                        && parent
                            .child_by_field_name("argument")
                            .is_some_and(|argument| argument == current)
                    {
                        AccessKind::Addr
                    } else {
                        AccessKind::Read
                    };
                }
                _ => return AccessKind::Read,
            }
        }
    }

    /// Whether this Python `attribute` node is the function a call runs:
    /// `self.cb(1)` names the method the chain logs, not data. A
    /// parenthesized head calls all the same: `(self.cb)(1)`.
    fn is_python_call_head(node: tree_sitter::Node) -> bool {
        let mut current = node;
        while let Some(parent) = current.parent() {
            if parent.kind() == "parenthesized_expression" {
                current = parent;
                continue;
            }
            return parent.kind() == "call"
                && parent
                    .child_by_field_name("function")
                    .is_some_and(|head| head == current);
        }
        false
    }

    /// Whether this Python `attribute` node is a decorator's top
    /// expression: `@pkg.mod.deco` applies `deco` as a call, so the top
    /// files nothing; anything deeper (`pkg.mod`) still files its row.
    fn is_python_decorator_head(node: tree_sitter::Node) -> bool {
        node.parent()
            .is_some_and(|parent| parent.kind() == "decorator")
    }

    /// Whether this Python `attribute` node sits inside an annotation:
    /// `p: mod.Foo`, `-> typing.Optional[int]`, and `type X = a.B` all
    /// wrap the annotation in a `type` node, and a type names no data.
    /// A `type` node under a misread alias is not one (see below).
    fn is_python_type_position(node: tree_sitter::Node) -> bool {
        let mut current = node;
        while let Some(parent) = current.parent() {
            if parent.kind() == "type" && !Self::is_misparsed_alias_type(parent) {
                return true;
            }
            current = parent;
        }
        false
    }

    /// Whether a `type` node belongs to a `type X = ...` alias the
    /// grammar misread: a real alias names a plain identifier — or a
    /// generic one (`type X[T] = ...`) — on the left, while
    /// `type(self).f = v` parses with an attribute left. The misparse
    /// is a real assignment of a real value: neither side names a type.
    fn is_misparsed_alias_type(type_node: tree_sitter::Node) -> bool {
        let Some(alias) = type_node.parent() else {
            return false;
        };
        if alias.kind() != "type_alias_statement" {
            return false;
        }
        alias.child_by_field_name("left").is_some_and(|left| {
            if left.kind() != "type" {
                return true;
            }
            let Some(inner) = left.named_child(0) else {
                return false;
            };
            if inner.kind() == "identifier" {
                return false;
            }
            if inner.kind() == "generic_type"
                && inner
                    .named_child(0)
                    .is_some_and(|head| head.kind() == "identifier")
            {
                return false;
            }
            true
        })
    }

    /// Read, write, or nothing for one Python `attribute` node: the
    /// node's position in its statement decides. Target position climbs
    /// through anything that only groups targets — pattern containers
    /// (`pattern_list`, `tuple_pattern`, `list_pattern`,
    /// `list_splat_pattern`), plain groups (`tuple`, `list`,
    /// `expression_list`), splats (`list_splat`), parentheses, and the
    /// `type` nodes of a misread alias — and the boundary node then
    /// decides: a target boundary writes, a value boundary reads.
    /// Anything else — a subscript, a call argument, the object of a
    /// longer chain — reads. A bare `a.b.c: T` files nothing: the
    /// annotation assigns nothing, so the valueless left is not a write
    /// either.
    fn classify_python_position(node: tree_sitter::Node) -> Option<AccessKind> {
        let mut current = node;
        loop {
            let parent = current.parent()?;
            match parent.kind() {
                "parenthesized_expression"
                | "pattern_list"
                | "tuple_pattern"
                | "list_pattern"
                | "list_splat_pattern"
                | "tuple"
                | "list"
                | "expression_list"
                | "list_splat"
                | "type" => {
                    current = parent;
                }
                // `del self.z` deletes `z`: a write. Deleting an entry
                // reads the container instead (`del d[k]` reads `d`),
                // exactly as storing one does.
                "delete_statement" => return Some(AccessKind::Write),
                // `with open(p) as self.fh` binds `fh`: a write.
                "as_pattern_target" => return Some(AccessKind::Write),
                // `a.x = v` and `a.x = b.y = v` write their lefts; a
                // bare `a.b.c: T` assigns nothing and files nothing.
                "assignment" => {
                    return match (
                        parent
                            .child_by_field_name("left")
                            .is_some_and(|left| left == current),
                        parent.child_by_field_name("right").is_some(),
                    ) {
                        (true, true) => Some(AccessKind::Write),
                        (true, false) => None,
                        (false, _) => Some(AccessKind::Read),
                    };
                }
                // `self.x += 1` writes `x` once: the compound form
                // assigns its left exactly like the plain form does.
                "augmented_assignment" => {
                    return if parent
                        .child_by_field_name("left")
                        .is_some_and(|left| left == current)
                    {
                        Some(AccessKind::Write)
                    } else {
                        Some(AccessKind::Read)
                    };
                }
                // `for self.i in ...` binds `i`: a write, and so does a
                // comprehension target (`[y for a.b in z]`).
                "for_statement" | "for_in_clause" => {
                    return if parent
                        .child_by_field_name("left")
                        .is_some_and(|left| left == current)
                    {
                        Some(AccessKind::Write)
                    } else {
                        Some(AccessKind::Read)
                    };
                }
                // A misread `type(self).f = v` assigns its left like an
                // assignment does; a real alias never reaches here (its
                // left is an identifier and its right stays a type).
                "type_alias_statement" => {
                    return if parent
                        .child_by_field_name("left")
                        .is_some_and(|left| left == current)
                    {
                        Some(AccessKind::Write)
                    } else {
                        Some(AccessKind::Read)
                    };
                }
                _ => return Some(AccessKind::Read),
            }
        }
    }

    /// Attribute collected data accesses to their functions: the
    /// innermost function whose line range holds the site, `""` at
    /// file scope (static initializers) and inside macro bodies the
    /// macro-defined function by name (both are already in the final
    /// function list, so no tree walk is needed here).
    fn attribute_data_accesses(
        &self,
        raw: Vec<RawDataAccess>,
        functions: &[FunctionInfo],
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
    ) -> Vec<DataAccess> {
        let relative_path = self.make_relative_path(file_path, source_root);
        raw.into_iter()
            .map(|site| {
                let caller = functions
                    .iter()
                    .filter(|f| site.line >= f.line_start && site.line <= f.line_end)
                    .min_by_key(|f| f.line_end.saturating_sub(f.line_start))
                    .map(|f| f.name.clone())
                    .unwrap_or_default();
                site.attribute(&caller, &relative_path, git_hash)
            })
            .collect()
    }

    /// What each accessed receiver was declared as, mirroring
    /// `type_receivers` for dispatch sites: a plain-name receiver
    /// takes its in-scope declaration; a chained receiver records
    /// the proven base type and the field path, and query time
    /// walks it against the types table.
    ///
    /// C++ additionally types `this` from the enclosing class: the full
    /// owner path of the function definition holding the site (the same
    /// qualifier `enclosing_owner_edge` reads for its C++ `this` arm),
    /// namespaces included. A parameter files the type as written, so
    /// in a namespace the two spellings of one member file under
    /// different keys (`this->m` under `outer::Box`, `p->m` under
    /// `Box`).
    ///
    /// Rust instead types `self` from the enclosing impl and opens one
    /// scope per `function_item` (see `rust_access_scopes`): parameters
    /// and annotated locals type through `rust_type_name`, so a
    /// reference peels to the held type exactly as call receivers do.
    ///
    /// Zig opens one scope per `function_declaration` and
    /// `test_declaration` (see `zig_access_scopes`): parameters and
    /// identifier-left declarations type through `zig_type_name`, so a
    /// pointer peels to the named struct exactly as written. A field-left
    /// statement (`s.y = v`) declares nothing. Receivers shed one
    /// trailing `.*` / `.?` before typing: deref of pointer-to-S is S's
    /// storage, and unwrap of ?S is S.
    fn type_containers(
        root: tree_sitter::Node,
        source: &str,
        sites: &mut [RawDataAccess],
        language: Language,
        python_file: Option<&str>,
    ) {
        if sites.is_empty() {
            return;
        }

        let file_scope = if language == Language::Zig {
            Self::zig_file_scope_types(root, source)
        } else if language == Language::Python {
            // Module-level names type nothing: a module name rebinds
            // freely and its provenance is an import, so every
            // module-level receiver stays untyped.
            HashMap::new()
        } else {
            Self::declared_types_in(root, source, true)
        };

        let mut scopes: Vec<AccessScope> = Vec::new();
        if language == Language::Rust {
            Self::rust_access_scopes(root, source, &mut scopes);
        } else if language == Language::Python {
            Self::python_access_scopes(root, source, &mut scopes, python_file);
        } else if language == Language::Zig {
            Self::zig_access_scopes(root, source, &mut scopes);
        } else {
            let mut visit = |node: tree_sitter::Node| -> bool {
                if node.kind() != "function_definition" {
                    return true;
                }
                let owner = match language {
                    Language::Cpp => Self::owner_qualifier(language, Some(node), source, ""),
                    _ => None,
                };
                scopes.push((
                    node.start_byte(),
                    node.end_byte(),
                    Self::declared_types_in(node, source, false),
                    owner,
                ));
                true
            };
            preorder_prune(root, &mut visit);
        }

        for site in sites.iter_mut() {
            let Some(receiver) = site.receiver_expr.as_deref() else {
                continue;
            };
            // `p.*` and `o.?` read through S itself: shed the one
            // trailing marker before typing, so the idiomatic paths
            // type like the plain receiver does.
            let stripped;
            let receiver: &str = if language == Language::Zig {
                stripped = receiver
                    .strip_suffix(".*")
                    .or_else(|| receiver.strip_suffix(".?"))
                    .unwrap_or(receiver)
                    .to_string();
                &stripped
            } else {
                receiver
            };

            // A site belongs to its narrowest enclosing function: Rust
            // nests functions and impls inside functions, and Python
            // nests functions in functions and classes. C, C++, and Zig
            // keep the first enclosing scope so their rows stay as they
            // are.
            let scope = if language == Language::Rust || language == Language::Python {
                scopes
                    .iter()
                    .filter(|(start, end, _, _)| {
                        site.byte_start >= *start && site.byte_start < *end
                    })
                    .min_by_key(|(start, end, _, _)| end - start)
            } else {
                scopes
                    .iter()
                    .find(|(start, end, _, _)| site.byte_start >= *start && site.byte_start < *end)
            };
            let declared = scope.map(|(_, _, declared, _)| declared);
            let owner = scope.and_then(|(_, _, _, owner)| owner.as_deref());
            let declared_type = |name: &str| -> Option<String> {
                // `this` names no declaration: its type is the class
                // whose definition holds the site.
                if language == Language::Cpp && name == "this" {
                    return owner.map(str::to_string);
                }
                match declared
                    .and_then(|declared| declared.get(name))
                    .or_else(|| file_scope.get(name))
                {
                    Some(Some(type_name)) => Some(type_name.clone()),
                    _ => None,
                }
            };

            if is_plain_name(receiver) {
                site.container_type = declared_type(receiver);
                continue;
            }

            if let Some((base, fields)) = field_path(receiver) {
                if let Some(base_type) = declared_type(base) {
                    site.container_base_type = Some(base_type);
                    site.container_field = Some(fields);
                }
            }
        }
    }

    /// One scope per Rust function body: the parameters and annotated
    /// locals the body declares, with `self` bound to the enclosing
    /// impl's type. Reads the same declarations call-receiver typing
    /// reads (see `rust_declared_types_in`), so a receiver types here
    /// exactly as a dispatch receiver does there.
    fn rust_access_scopes(root: tree_sitter::Node, source: &str, scopes: &mut Vec<AccessScope>) {
        let mut cursor = root.walk();
        let mut stack = vec![(root, None::<String>)];
        while let Some((node, self_type)) = stack.pop() {
            // `impl S { ... }` is what `self` means inside.
            let self_type = if node.kind() == "impl_item" {
                node.child_by_field_name("type")
                    .and_then(|ty| Self::rust_type_name(ty, source))
                    .or(self_type)
            } else {
                self_type
            };
            cursor.reset(node);
            for child in node.children(&mut cursor) {
                stack.push((child, self_type.clone()));
            }
            if node.kind() != "function_item" {
                continue;
            }
            let mut typed: HashMap<String, String> = HashMap::new();
            if let Some(self_type) = &self_type {
                typed.insert("self".to_string(), self_type.clone());
            }
            Self::rust_declared_types_in(node, source, &mut typed);
            let declared: HashMap<String, Option<String>> = typed
                .into_iter()
                .map(|(name, ty)| (name, Some(ty)))
                .collect();
            scopes.push((node.start_byte(), node.end_byte(), declared, None));
        }
    }

    /// One scope per Zig function and test body: the parameters and
    /// identifier-left declarations the body declares, typed through
    /// `zig_type_name`. There is no `this` or `self`: methods take
    /// explicit parameters (`s: *S`), so self-typing comes free from
    /// the declaration walk.
    fn zig_access_scopes(root: tree_sitter::Node, source: &str, scopes: &mut Vec<AccessScope>) {
        let mut visit = |node: tree_sitter::Node| -> bool {
            if !matches!(node.kind(), "function_declaration" | "test_declaration") {
                return true;
            }
            let mut typed: HashMap<String, String> = HashMap::new();
            Self::zig_declared_types_in(node, source, false, &mut typed);
            let declared: HashMap<String, Option<String>> = typed
                .into_iter()
                .map(|(name, ty)| (name, Some(ty)))
                .collect();
            scopes.push((node.start_byte(), node.end_byte(), declared, None));
            true
        };
        preorder_prune(root, &mut visit);
    }

    /// One scope per Python function: the parameters and annotated
    /// locals the body declares, with the first parameter bound to the
    /// enclosing class in call-edge spelling (`pkg.mod.C`, with
    /// `<locals>` for classes defined in functions). The scope covers
    /// the body block alone: defaults and decorators evaluate in the
    /// enclosing scope, so they must not see it. A site belongs to its
    /// narrowest enclosing function: methods nest in classes, and
    /// functions nest in functions.
    fn python_access_scopes(
        root: tree_sitter::Node,
        source: &str,
        scopes: &mut Vec<AccessScope>,
        file: Option<&str>,
    ) {
        let mut visit = |node: tree_sitter::Node| -> bool {
            if node.kind() != "function_definition" {
                return true;
            }
            let declared = Self::python_declared_types_in(node, source, file);
            // No body node: fall back to the function span. Valid code
            // always has a block.
            let (start, end) = node
                .child_by_field_name("body")
                .map(|block| (block.start_byte(), block.end_byte()))
                .unwrap_or((node.start_byte(), node.end_byte()));
            scopes.push((start, end, declared, None));
            true
        };
        preorder_prune(root, &mut visit);
    }

    /// One declaration into a scope map: a name declared twice with
    /// different types says nothing about which one a use refers to,
    /// so the conflict sticks — a third declaration never revives it.
    fn insert_declared(typed: &mut HashMap<String, Option<String>>, name: String, ty: String) {
        if name.is_empty() {
            return;
        }
        match typed.get(&name) {
            Some(Some(known)) if *known != ty => {
                typed.insert(name, None);
            }
            Some(_) => {}
            None => {
                typed.insert(name, Some(ty));
            }
        }
    }

    /// The parameter and annotated-local types one Python function
    /// declares, in one map over the body block. Only annotations
    /// state types: an unannotated parameter or local binds nothing.
    /// `*args` and `**kwargs` bind nothing even when annotated — the
    /// annotation describes the packed items, not the tuple. `self` names the
    /// enclosing class, and so does the first parameter of a classmethod
    /// whatever its spelling; a staticmethod's first parameter is an
    /// ordinary parameter, and any other spelling in a plain method
    /// (`this`, `s`) binds nothing. A `self` in a function nested in a
    /// function is not the instance and binds nothing either.
    fn python_declared_types_in(
        node: tree_sitter::Node,
        source: &str,
        file: Option<&str>,
    ) -> HashMap<String, Option<String>> {
        // Whether this function is a method: a class between the
        // function and the module means the first parameter is the
        // instance. Decorated definitions are transparent; crossing a
        // function boundary means a nested function. The spelling comes
        // from the same qualifier call edges use, so a class defined
        // in a function carries its `<locals>` path.
        let mut is_method = false;
        let mut current = node;
        while let Some(parent) = current.parent() {
            match parent.kind() {
                "decorated_definition" => {}
                "class_definition" => {
                    is_method = true;
                }
                "function_definition" | "module" => break,
                _ => {}
            }
            current = parent;
        }
        let class_name = if is_method {
            file.and_then(|file| Self::python_owner_qualifier(node, source, file))
        } else {
            None
        };

        // `staticmethod`/`classmethod`, by their plain or dotted
        // spelling. A called decorator (`@staticmethod()`) is not one.
        let mut is_static = false;
        let mut is_classmethod = false;
        if let Some(decorated) = node
            .parent()
            .filter(|parent| parent.kind() == "decorated_definition")
        {
            let mut cursor = decorated.walk();
            for child in decorated.children(&mut cursor) {
                if child.kind() != "decorator" {
                    continue;
                }
                let text = source[child.byte_range()]
                    .trim()
                    .trim_start_matches('@')
                    .trim();
                if text == "staticmethod" || text.ends_with(".staticmethod") {
                    is_static = true;
                }
                if text == "classmethod" || text.ends_with(".classmethod") {
                    is_classmethod = true;
                }
            }
        }

        let mut typed: HashMap<String, Option<String>> = HashMap::new();
        let mut first_name: Option<String> = None;
        if let Some(parameters) = node.child_by_field_name("parameters") {
            let mut first = true;
            let mut cursor = parameters.walk();
            for child in parameters.named_children(&mut cursor) {
                // An annotated splat still binds nothing; it still uses up
                // the first-parameter slot.
                let splat =
                    matches!(
                        child.kind(),
                        "list_splat_pattern" | "dictionary_splat_pattern"
                    ) || (matches!(child.kind(), "typed_parameter" | "typed_default_parameter")
                        && child.named_child(0).is_some_and(|inner| {
                            matches!(
                                inner.kind(),
                                "list_splat_pattern" | "dictionary_splat_pattern"
                            )
                        }));
                let name_node = match child.kind() {
                    "identifier" => Some(child),
                    "default_parameter" | "typed_default_parameter" => {
                        child.child_by_field_name("name")
                    }
                    "typed_parameter" => child.named_child(0),
                    _ => None,
                };
                let name = name_node
                    .filter(|name| name.kind() == "identifier")
                    .map(|name| source[name.byte_range()].to_string());
                if first {
                    first_name = if splat { None } else { name.clone() };
                    first = false;
                }
                if splat {
                    continue;
                }
                let Some(name) = name else { continue };
                let type_node = match child.kind() {
                    "typed_parameter" | "typed_default_parameter" => {
                        child.child_by_field_name("type")
                    }
                    _ => None,
                };
                if let Some(type_node) = type_node {
                    if let Some(ty) = Self::python_type_name(type_node, source) {
                        Self::insert_declared(&mut typed, name, ty);
                    }
                }
            }
        }

        // The instance (or the class) needs no annotation: `self`, and
        // a classmethod's first parameter, name the enclosing class. An
        // explicit annotation still wins.
        match (class_name, first_name) {
            (Some(class), Some(first))
                if is_method && !is_static && (is_classmethod || first == "self") =>
            {
                typed.entry(first).or_insert(Some(class));
            }
            _ => {}
        }

        // Annotated locals (`x: Foo = ...`) join the parameters in the
        // body-block scope, never into a nested function or class:
        // those have their own scopes.
        let mut visit = |site: tree_sitter::Node| -> bool {
            if matches!(
                site.kind(),
                "function_definition" | "class_definition" | "lambda"
            ) {
                return false;
            }
            if site.kind() == "assignment" {
                if let (Some(left), Some(type_node)) = (
                    site.child_by_field_name("left"),
                    site.child_by_field_name("type"),
                ) {
                    if left.kind() == "identifier" {
                        if let Some(ty) = Self::python_type_name(type_node, source) {
                            Self::insert_declared(
                                &mut typed,
                                source[left.byte_range()].to_string(),
                                ty,
                            );
                        }
                    }
                }
            }
            true
        };
        if let Some(block) = node.child_by_field_name("body") {
            preorder_prune(block, &mut visit);
        }
        typed
    }

    /// Whether an annotation head names `Optional`: bare or dotted,
    /// so `Optional[X]`, `typing.Optional[X]`, and the `generic_type`
    /// form all strip alike.
    fn is_optional_name(node: tree_sitter::Node, source: &str) -> bool {
        match node.kind() {
            "identifier" => &source[node.byte_range()] == "Optional",
            "attribute" => node
                .child_by_field_name("attribute")
                .is_some_and(|attr| &source[attr.byte_range()] == "Optional"),
            _ => false,
        }
    }

    /// The class an annotation names, if it names exactly one:
    /// identifiers and dotted paths as written (`mod.Foo`), strings by
    /// their contents when the contents name a plain or dotted path
    /// (`"Bar"`), `Optional[X]` by `X` in every spelling (`Optional`,
    /// `typing.Optional`, `X | None`). Every representation funnels
    /// through one no-binding check, so quoted synonyms (`"Any"`) and
    /// synonyms under `Optional` stay unknown exactly like their
    /// unquoted forms. Anything else — other subscripts, other unions,
    /// calls, operators — states no single type and gives nothing.
    fn python_type_name(node: tree_sitter::Node, source: &str) -> Option<String> {
        let name = Self::python_type_name_inner(node, source)?;
        if is_python_synonym(&name) {
            None
        } else {
            Some(name)
        }
    }

    fn python_type_name_inner(node: tree_sitter::Node, source: &str) -> Option<String> {
        match node.kind() {
            "type" => {
                let inner = node.named_child(0)?;
                Self::python_type_name_inner(inner, source)
            }
            "identifier" | "dotted_name" => Some(collapse_whitespace(&source[node.byte_range()])),
            "attribute" => {
                let object = node.child_by_field_name("object")?;
                let field = node.child_by_field_name("attribute")?;
                if field.kind() != "identifier" {
                    return None;
                }
                let base = Self::python_type_name_inner(object, source)?;
                Some(format!("{base}.{}", &source[field.byte_range()]))
            }
            "string" => {
                let text = source[node.byte_range()].trim();
                let unquoted = text
                    .strip_prefix("\"\"\"")
                    .and_then(|text| text.strip_suffix("\"\"\""))
                    .or_else(|| {
                        text.strip_prefix('"')
                            .and_then(|text| text.strip_suffix('"'))
                    })
                    .or_else(|| {
                        text.strip_prefix("'''")
                            .and_then(|text| text.strip_suffix("'''"))
                    })
                    .or_else(|| {
                        text.strip_prefix('\'')
                            .and_then(|text| text.strip_suffix('\''))
                    })?;
                // A forward reference names a class: anything else
                // (`"list[mod.Foo]"`) is not a single type.
                if is_dotted_path(unquoted) {
                    Some(unquoted.to_string())
                } else {
                    None
                }
            }
            "subscript" => {
                let value = node.child_by_field_name("value")?;
                if !Self::is_optional_name(value, source) {
                    return None;
                }
                let inner = node.child_by_field_name("subscript")?;
                if inner.kind() == "tuple" {
                    return None;
                }
                Self::python_type_name_inner(inner, source)
            }
            // A bare `Optional[X]` is a `generic_type`, not a
            // subscript: the name rides beside a `type_parameter` list.
            "generic_type" => {
                let mut cursor = node.walk();
                let mut children = node.named_children(&mut cursor);
                let name = children.next()?;
                if !Self::is_optional_name(name, source) {
                    return None;
                }
                let args = children.next()?;
                if children.next().is_some() || args.kind() != "type_parameter" {
                    return None;
                }
                let mut cursor = args.walk();
                let mut types = args.named_children(&mut cursor);
                let single = types.next()?;
                if types.next().is_some() {
                    return None;
                }
                Self::python_type_name_inner(single, source)
            }
            // `X | None` is a `binary_operator`: the `None` side drops
            // out and the other side decides. Any other union stays
            // untyped.
            "binary_operator" => {
                let mut cursor = node.walk();
                if !node
                    .children(&mut cursor)
                    .any(|child| !child.is_named() && &source[child.byte_range()] == "|")
                {
                    return None;
                }
                let left = node.child_by_field_name("left")?;
                let right = node.child_by_field_name("right")?;
                let is_none = |side: tree_sitter::Node| {
                    side.kind() == "none" && &source[side.byte_range()] == "None"
                };
                if is_none(right) {
                    Self::python_type_name_inner(left, source)
                } else if is_none(left) {
                    Self::python_type_name_inner(right, source)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Names declared at Zig file scope: identifier-left declarations
    /// outside every function and test body. A field-left statement
    /// declares nothing, and an unannotated declaration (`const c =
    /// ...`) states no type.
    fn zig_file_scope_types(
        root: tree_sitter::Node,
        source: &str,
    ) -> HashMap<String, Option<String>> {
        let mut typed: HashMap<String, String> = HashMap::new();
        Self::zig_declared_types_in(root, source, true, &mut typed);
        typed
            .into_iter()
            .map(|(name, ty)| (name, Some(ty)))
            .collect()
    }

    /// Names declared in this Zig subtree with the type each was
    /// declared as. Parameters read `name`/`type`; declarations read
    /// the identifier in the first slot plus the optional `type`
    /// (a field-left statement like `s.y = v` declares nothing, so the
    /// walk skips the whole node). `outer_only` keeps the walk out of
    /// function and test bodies, which is how file scope is collected
    /// without picking up another body's parameters and locals.
    fn zig_declared_types_in(
        node: tree_sitter::Node,
        source: &str,
        outer_only: bool,
        out: &mut HashMap<String, String>,
    ) {
        let mut visit = |current: tree_sitter::Node| -> bool {
            if outer_only && matches!(current.kind(), "function_declaration" | "test_declaration") {
                return false;
            }
            if current.kind() == "parameter" {
                let (Some(name_node), type_node) = (
                    current.child_by_field_name("name"),
                    current.child_by_field_name("type"),
                ) else {
                    return true;
                };
                if name_node.kind() != "identifier" {
                    return true;
                }
                if let Some(type_name) = type_node.and_then(|ty| Self::zig_type_name(ty, source)) {
                    out.insert(source[name_node.byte_range()].to_string(), type_name);
                }
                return true;
            }
            if current.kind() != "variable_declaration" {
                return true;
            }
            let Some(first) = current.named_child(0) else {
                return true;
            };
            if first.kind() != "identifier" {
                return true;
            }
            let name = source[first.byte_range()].to_string();
            if name.is_empty() {
                return true;
            }
            if let Some(type_name) = current
                .child_by_field_name("type")
                .and_then(|ty| Self::zig_type_name(ty, source))
            {
                out.insert(name, type_name);
            }
            true
        };
        preorder_prune(node, &mut visit);
    }

    /// What a Zig type annotation names: the base `identifier` with
    /// `*`, `?`, slices, and array markers peeled. Anything else (a
    /// builtin, a namespaced qualifier, an error union) states no
    /// named struct, so it files nothing.
    fn zig_type_name(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut node = node;
        loop {
            match node.kind() {
                "pointer_type" | "nullable_type" | "slice_type" => {
                    let mut cursor = node.walk();
                    node = node.named_children(&mut cursor).next()?;
                }
                "array_type" => {
                    let mut cursor = node.walk();
                    node = node.named_children(&mut cursor).last()?;
                }
                "identifier" => return Some(source[node.byte_range()].to_string()),
                _ => return None,
            }
        }
    }

    /// Names declared in this subtree with the aggregate type each was
    /// declared as. A name declared twice with conflicting types maps to
    /// `None`: the scope does not say which one a use refers to.
    ///
    /// `outer_only` keeps the walk out of functions entirely, which is how
    /// file scope is collected without picking up another function's
    /// parameters and locals.
    fn declared_types_in(
        node: tree_sitter::Node,
        source: &str,
        outer_only: bool,
    ) -> HashMap<String, Option<String>> {
        let mut declared: HashMap<String, Option<String>> = HashMap::new();
        let mut visit = |node: tree_sitter::Node| -> bool {
            // File scope is what a function did not declare: parameters and
            // locals belong to one function, and reading them as file scope
            // types a receiver in a function that never declared it.
            if outer_only && node.kind() == "function_definition" {
                return false;
            }

            if !matches!(node.kind(), "declaration" | "parameter_declaration") {
                return true;
            }

            let type_name = node
                .child_by_field_name("type")
                .and_then(|type_node| Self::aggregate_type_name(type_node, source));

            let mut cursor = node.walk();
            for declarator in node.children_by_field_name("declarator", &mut cursor) {
                let declarator = if declarator.kind() == "init_declarator" {
                    match declarator.child_by_field_name("declarator") {
                        Some(inner) => inner,
                        None => continue,
                    }
                } else {
                    declarator
                };

                let Some(name) = Self::innermost_declarator_name(declarator) else {
                    continue;
                };
                let name = source[name.byte_range()].to_string();
                if name.is_empty() {
                    continue;
                }

                declared
                    .entry(name)
                    .and_modify(|known| {
                        if *known != type_name {
                            *known = None;
                        }
                    })
                    .or_insert_with(|| type_name.clone());
            }
            true
        };
        preorder_prune(node, &mut visit);

        declared
    }

    /// How each name in this subtree holds its value: by value or through
    /// a pointer or a reference. The walk visits the same declarations the
    /// type walk above reads, so a form and a type always come from the
    /// same declaration. A name declared twice with different shapes maps
    /// to `None`: the scope does not say which one a use refers to.
    ///
    /// `outer_only` keeps the walk out of functions entirely, which is how
    /// file scope is collected without picking up another function's
    /// parameters and locals.
    fn declared_forms_in(
        node: tree_sitter::Node,
        source: &str,
        outer_only: bool,
    ) -> HashMap<String, Option<ReceiverForm>> {
        let mut declared: HashMap<String, Option<ReceiverForm>> = HashMap::new();
        let mut visit = |node: tree_sitter::Node| -> bool {
            // File scope is what a function did not declare: parameters and
            // locals belong to one function, and reading them as file scope
            // types a receiver in a function that never declared it.
            if outer_only && node.kind() == "function_definition" {
                return false;
            }

            if !matches!(node.kind(), "declaration" | "parameter_declaration") {
                return true;
            }

            let mut cursor = node.walk();
            for declarator in node.children_by_field_name("declarator", &mut cursor) {
                let declarator = if declarator.kind() == "init_declarator" {
                    match declarator.child_by_field_name("declarator") {
                        Some(inner) => inner,
                        None => continue,
                    }
                } else {
                    declarator
                };

                // Only a bare identifier holds the value itself; a pointer
                // or a reference holds it indirectly. Anything else wrapped
                // (an array, a function) proves nothing about the form, so
                // the name records null rather than a guess.
                let form = match declarator.kind() {
                    "identifier" => Some(ReceiverForm::Object),
                    "pointer_declarator" | "reference_declarator" => Some(ReceiverForm::Indirect),
                    _ => None,
                };

                let Some(name) = Self::innermost_declarator_name(declarator) else {
                    continue;
                };
                let name = source[name.byte_range()].to_string();
                if name.is_empty() {
                    continue;
                }

                declared
                    .entry(name)
                    .and_modify(|known| {
                        if *known != form {
                            *known = None;
                        }
                    })
                    .or_insert_with(|| form);
            }
            true
        };
        preorder_prune(node, &mut visit);

        declared
    }

    /// Names this function declares as an argument type reads them: a bare
    /// identifier only. A pointer, reference, array or function declarator
    /// proves nothing, so `Num *np` and `Num arr[2]` map to `None` where
    /// the receiver lookup maps them to `Num`. Primitive types resolve
    /// here (`int n` reads `int`); the receiver lookup leaves them
    /// untyped.
    ///
    /// Only the function's own parameters and block locals feed it: a
    /// name the function never declares proves nothing, even when a
    /// prototype elsewhere spells it. A parameter list nested in the
    /// body declares names for its own scope, so the walk stops at
    /// nested parameter lists, lambdas, local classes, and nested
    /// definitions instead of reading them. A lambda carries its own
    /// parameters on an abstract declarator the lookup above does not
    /// follow, so its own scope proves none of them: a call that
    /// passes a lambda parameter keeps the count answer.
    fn declared_arg_types_in(
        node: tree_sitter::Node,
        source: &str,
    ) -> HashMap<String, Option<String>> {
        let mut declared: HashMap<String, Option<String>> = HashMap::new();
        // The function's own parameter list hangs off its declarator,
        // where the pruned walk below never looks: record it first.
        let mut declarator = node.child_by_field_name("declarator");
        while let Some(current) = declarator {
            if current.kind() == "function_declarator" {
                if let Some(parameters) = current.child_by_field_name("parameters") {
                    let mut cursor = parameters.walk();
                    for child in parameters.named_children(&mut cursor) {
                        if child.kind() == "parameter_declaration" {
                            Self::record_arg_declaration(child, source, &mut declared);
                        }
                    }
                }
                break;
            }
            declarator = current.child_by_field_name("declarator");
        }
        let root = node.id();
        let mut visit = |child: tree_sitter::Node| -> bool {
            // Nested scopes declare names the enclosing function's
            // callers never see: a lambda parameter, a block-scope
            // prototype's parameters, and a local class member's
            // parameters must not type the enclosing call, and a call
            // inside a lambda keeps the count answer its own
            // parameters cannot prove.
            if child.id() != root
                && matches!(
                    child.kind(),
                    "parameter_list"
                        | "lambda_expression"
                        | "field_declaration_list"
                        | "function_definition"
                )
            {
                return false;
            }
            if !matches!(child.kind(), "declaration" | "parameter_declaration") {
                return true;
            }
            Self::record_arg_declaration(child, source, &mut declared);
            true
        };
        preorder_prune(node, &mut visit);

        declared
    }

    /// File one `declaration` or `parameter_declaration` under the names
    /// it declares: a bare identifier reads as its declared type, while
    /// a pointer, reference, array, or function declarator proves
    /// nothing, so the name records null rather than the pointee or
    /// element type. A name spelled twice with different types maps to
    /// null the same way: the scope does not say which one a use
    /// refers to.
    fn record_arg_declaration(
        node: tree_sitter::Node,
        source: &str,
        declared: &mut HashMap<String, Option<String>>,
    ) {
        let type_name = node
            .child_by_field_name("type")
            .and_then(|type_node| Self::arg_declared_type_name(type_node, source));

        let mut cursor = node.walk();
        for declarator in node.children_by_field_name("declarator", &mut cursor) {
            let declarator = if declarator.kind() == "init_declarator" {
                match declarator.child_by_field_name("declarator") {
                    Some(inner) => inner,
                    None => continue,
                }
            } else {
                declarator
            };

            // Only a bare identifier carries its declared type into a
            // call: anything wrapped proves nothing, so record null
            // rather than the pointee or element type.
            if declarator.kind() != "identifier" {
                if let Some(name) = Self::innermost_declarator_name(declarator) {
                    let name = source[name.byte_range()].to_string();
                    if !name.is_empty() {
                        declared
                            .entry(name)
                            .and_modify(|known| *known = None)
                            .or_insert(None);
                    }
                }
                continue;
            }

            let name = source[declarator.byte_range()].to_string();
            if name.is_empty() {
                continue;
            }

            declared
                .entry(name)
                .and_modify(|known| {
                    if *known != type_name {
                        *known = None;
                    }
                })
                .or_insert_with(|| type_name.clone());
        }
    }

    /// The type an argument declaration spells, where an argument reads
    /// one. Aggregate names read as they do for receivers; a primitive
    /// type reads as written (`int`, `double`). A qualifier wrapper
    /// reads through to the type it wraps.
    fn arg_declared_type_name(type_node: tree_sitter::Node, source: &str) -> Option<String> {
        if let Some(aggregate) = Self::aggregate_type_name(type_node, source) {
            return Some(aggregate);
        }
        if type_node.kind() == "primitive_type" {
            return Some(source[type_node.byte_range()].to_string());
        }
        if type_node.kind() == "type_descriptor" {
            return type_node
                .child_by_field_name("type")
                .and_then(|inner| Self::arg_declared_type_name(inner, source));
        }
        None
    }

    /// A struct has no member named `long`, because C will not allow one.
    /// Assembly written in a macro body reads as C that says otherwise:
    ///
    /// ```text
    /// #define __ASM_EXTABLE_RAW(insn, fixup, type, data)  \
    ///         .pushsection __ex_table, "a";               \
    ///         .long ((insn) - .);
    /// ```
    ///
    /// `.long ((insn) - .)` parses as a call through a member named `long`,
    /// and `.short (type)` as one named `short`. Rejecting a member that is a
    /// keyword drops those without needing to know which bodies are assembly
    /// — the same reading is wrong wherever it happens.
    fn is_c_keyword(name: &str) -> bool {
        const KEYWORDS: [&str; 55] = [
            // C89 and C99
            "auto",
            "break",
            "case",
            "char",
            "const",
            "continue",
            "default",
            "do",
            "double",
            "else",
            "enum",
            "extern",
            "float",
            "for",
            "goto",
            "if",
            "inline",
            "int",
            "long",
            "register",
            "restrict",
            "return",
            "short",
            "signed",
            "sizeof",
            "static",
            "struct",
            "switch",
            "typedef",
            "union",
            "unsigned",
            "void",
            "volatile",
            "while",
            // C11
            "_Alignas",
            "_Alignof",
            "_Atomic",
            "_Bool",
            "_Complex",
            "_Generic",
            "_Imaginary",
            "_Noreturn",
            "_Static_assert",
            "_Thread_local",
            // C23, and the spellings the older headers get from <stdbool.h>
            // and friends, which a member cannot use either
            "alignas",
            "alignof",
            "bool",
            "constexpr",
            "false",
            "nullptr",
            "static_assert",
            "thread_local",
            "true",
            "typeof",
            "typeof_unqual",
        ];

        KEYWORDS.contains(&name)
    }

    /// A member name no C++ code can use: the C++-only keywords, on top of
    /// the C list. `this` can only be a receiver, never a member name.
    fn is_cpp_keyword(name: &str) -> bool {
        const KEYWORDS: [&str; 39] = [
            "class",
            "namespace",
            "template",
            "typename",
            "new",
            "delete",
            "this",
            "operator",
            "virtual",
            "public",
            "private",
            "protected",
            "friend",
            "explicit",
            "export",
            "mutable",
            "noexcept",
            "throw",
            "try",
            "catch",
            "typeid",
            "using",
            "concept",
            "requires",
            "co_await",
            "co_return",
            "co_yield",
            "consteval",
            "constinit",
            "char8_t",
            "char16_t",
            "char32_t",
            "wchar_t",
            "import",
            "module",
            "static_cast",
            "dynamic_cast",
            "reinterpret_cast",
            "const_cast",
        ];

        KEYWORDS.contains(&name)
    }

    /// A name no member access can file under, in this language: a keyword
    /// is a misread, not data. C++ adds its own keywords on top of the C
    /// list; Rust and Zig each filter only their own set, since C keywords
    /// like `default` are legal field names in both.
    fn is_member_keyword(language: Language, name: &str) -> bool {
        match language {
            Language::Cpp => Self::is_c_keyword(name) || Self::is_cpp_keyword(name),
            Language::Rust => Self::is_rust_keyword(name),
            Language::Zig => Self::is_zig_keyword(name),
            // The Python filter is empty: hard keywords cannot parse as
            // attribute names, and soft keywords (`match`, `case`,
            // `type`) are legal attribute names (`obj.match` files).
            Language::Python => false,
            _ => Self::is_c_keyword(name),
        }
    }

    /// A member name no Zig code can use: the keywords from the language
    /// reference, matching the compiler's own tokenizer list. C keywords
    /// (`default`, `int`, `static`) stay out: they are legal Zig field
    /// names. A quoted member (`s.@"error"`) files as written, so it
    /// never matches a keyword here.
    fn is_zig_keyword(name: &str) -> bool {
        const KEYWORDS: [&str; 46] = [
            "addrspace",
            "align",
            "allowzero",
            "and",
            "anyframe",
            "anytype",
            "asm",
            "break",
            "callconv",
            "catch",
            "comptime",
            "const",
            "continue",
            "defer",
            "else",
            "enum",
            "errdefer",
            "error",
            "export",
            "extern",
            "fn",
            "for",
            "if",
            "inline",
            "noalias",
            "noinline",
            "nosuspend",
            "opaque",
            "or",
            "orelse",
            "packed",
            "pub",
            "resume",
            "return",
            "linksection",
            "struct",
            "suspend",
            "switch",
            "test",
            "threadlocal",
            "try",
            "union",
            "unreachable",
            "var",
            "volatile",
            "while",
        ];

        KEYWORDS.contains(&name)
    }

    /// A member name no Rust code can use: the strict and reserved
    /// keywords from the language reference. Raw identifiers (`r#type`)
    /// spell the prefix as written, so they never match a keyword here
    /// and file as written, matching the types-table side. Weak keywords
    /// (`union`, `raw`, `safe`) and C keywords (`default`) stay out:
    /// they are legal field names. `self`, `super`, `crate`, and `Self`
    /// name no member either.
    fn is_rust_keyword(name: &str) -> bool {
        const KEYWORDS: [&str; 51] = [
            "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn",
            "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
            "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
            "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become",
            "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual",
            "yield", "try",
        ];

        KEYWORDS.contains(&name)
    }

    /// Every `.member = target` in the file whose container type the file
    /// itself states. An initializer whose type is not stated is skipped: a
    /// registration filed under the wrong type joins with the wrong dispatch
    /// sites, which is worse than not having it.
    /// What a function does with one of its parameters.
    ///
    /// A registrar is not a name on a list: it is a function that puts what it
    /// was given somewhere. `request_threaded_irq` stores its handler in
    /// `irqaction::handler`, and `request_irq` is a registrar only because it
    /// hands its own parameter to that one. Enumerating registrars instead
    /// would miss every subsystem's own.
    ///
    /// Intraprocedural: one body, no value tracking beyond the parameter's
    /// own name. A caller that wants the wrapper case follows `HandedOn`.
    pub fn parameter_fate(body: &str, parameter: &str) -> Vec<ParameterFate> {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_c::LANGUAGE.into())
            .is_err()
        {
            return Vec::new();
        }
        let Some(tree) = parser.parse(body, None) else {
            return Vec::new();
        };

        let mut fates = Vec::new();

        // Storing it in a member is what makes the caller's function
        // reachable, and that shape is already recognised.
        let snippet_bound = Self::value_names(tree.root_node(), body);
        let snippet_locals = Self::collect_local_struct_types(tree.root_node(), body);
        let written = Self::collect_walk_b_facts(
            tree.root_node(),
            body,
            &snippet_bound,
            &snippet_locals,
            Language::C,
        )
        .registrations;
        for registration in written {
            if registration.target == parameter {
                fates.push(ParameterFate::StoredIn {
                    container_type: registration.container_type.clone(),
                    member: registration.member.clone(),
                });
            }
        }

        let mut visit = |node: tree_sitter::Node| -> bool {
            if node.kind() != "call_expression" {
                return true;
            }
            let Some(callee) = node.child_by_field_name("function") else {
                return true;
            };
            if callee.kind() == "identifier" && &body[callee.byte_range()] == parameter {
                fates.push(ParameterFate::Invoked);
                return true;
            }
            if callee.kind() != "identifier" {
                return true;
            }
            let callee_name = body[callee.byte_range()].to_string();
            let Some(arguments) = node.child_by_field_name("arguments") else {
                return true;
            };
            for (index, argument) in crate::call_actuals(arguments).into_iter().enumerate() {
                let named = match argument.kind() {
                    "identifier" => Some(argument),
                    "pointer_expression" => argument
                        .child_by_field_name("argument")
                        .filter(|node| node.kind() == "identifier"),
                    _ => None,
                };
                let Some(named) = named else { continue };
                if &body[named.byte_range()] != parameter {
                    continue;
                }
                fates.push(ParameterFate::HandedOn {
                    callee: callee_name.clone(),
                    argument_index: index as u32,
                });
            }
            true
        };
        preorder_prune(tree.root_node(), &mut visit);

        fates
    }

    /// Macros that define a function, and how the function is named.
    ///
    /// `SYSCALL_DEFINE3(old_readdir, ...)` defines `sys_old_readdir`, whose
    /// body follows the invocation. The prefix is convention held in the
    /// macro, not in the call, so the families are listed; the shape they
    /// share — an invocation followed by a block — is what the extractor
    /// recognises.
    fn body_defining_macro(name: &str) -> Option<&'static str> {
        if let Some(rest) = name.strip_prefix("COMPAT_SYSCALL_DEFINE") {
            return rest.parse::<u8>().is_ok().then_some("compat_sys_");
        }
        if let Some(rest) = name.strip_prefix("SYSCALL_DEFINE") {
            return rest.parse::<u8>().is_ok().then_some("sys_");
        }
        None
    }

    /// Functions a macro defines, whose body follows the invocation.
    ///
    /// ```text
    /// SYSCALL_DEFINE3(old_readdir, unsigned int, fd, ...)
    /// {
    ///         ...
    /// }
    /// ```
    ///
    /// The parser reads the invocation as an expression statement and the
    /// block as an unrelated compound statement, so neither the name nor the
    /// body reaches the functions table and every call the body makes is
    /// lost with it.
    fn macro_defined_functions(root: tree_sitter::Node, source: &str) -> Vec<MacroDefinedFunction> {
        let mut found = Vec::new();

        // The invocation and its block are siblings, and a conditional makes
        // them siblings of each other inside it rather than of the file.
        // `SYSCALL_DEFINE3(old_readdir, ...)` sits inside
        // `#ifdef __ARCH_WANT_OLD_READDIR`.
        for children in &Self::file_scope_sequences(root) {
            for (index, node) in children.iter().enumerate() {
                if node.kind() != "expression_statement" {
                    continue;
                }
                let Some(call) = node
                    .named_child(0)
                    .filter(|c| c.kind() == "call_expression")
                else {
                    continue;
                };
                let Some(callee) = call.child_by_field_name("function") else {
                    continue;
                };
                if callee.kind() != "identifier" {
                    continue;
                }
                let Some(prefix) = Self::body_defining_macro(&source[callee.byte_range()]) else {
                    continue;
                };
                // The block has to be next, and has to be a body rather than an
                // initializer: a macro that opens a struct is the same shape.
                let Some(body) = children
                    .get(index + 1)
                    .filter(|next| next.kind() == "compound_statement")
                else {
                    continue;
                };
                let Some(arguments) = call.child_by_field_name("arguments") else {
                    continue;
                };
                let mut argument_cursor = arguments.walk();
                let Some(first) = arguments
                    .named_children(&mut argument_cursor)
                    .find(|argument| argument.kind() == "identifier")
                else {
                    continue;
                };

                found.push(MacroDefinedFunction {
                    name: format!("{prefix}{}", &source[first.byte_range()]),
                    start_byte: node.start_byte(),
                    end_byte: body.end_byte(),
                    line_start: node.start_position().row as u32 + 1,
                    line_end: body.end_position().row as u32 + 1,
                    guard: Self::guard_of(*node, source),
                });
            }
        }

        found
    }

    /// The functions called between two byte offsets, with calls through a
    /// declared function pointer diverted to dispatch sites.
    ///
    /// Taken from the file's pre-computed call list rather than walking the
    /// body again, so a body found by any means can be attributed the same
    /// way.
    fn calls_in_range(
        ctx: &ExtractionContext,
        extraction: &CallExtraction,
        start: usize,
        end: usize,
        pointer_call_sites: &mut Vec<RawDispatchSite>,
    ) -> Vec<(String, usize)> {
        let pointers: HashMap<&str, &PointerVar> = extraction
            .pointer_vars
            .iter()
            .filter(|var| var.byte_start >= start && var.byte_start < end)
            .map(|var| (var.name.as_str(), var))
            .collect();

        let mut calls: Vec<(String, usize)> = Vec::new();
        let first = extraction
            .calls
            .partition_point(|(_, byte, _)| *byte < start);
        for (call_name, call_start, call_end) in &extraction.calls[first..] {
            if *call_start >= end {
                break;
            }
            if *call_end > end {
                continue;
            }
            match pointers.get(call_name.as_str()) {
                Some(var) => pointer_call_sites.push(RawDispatchSite {
                    member: String::new(),
                    receiver_expr: Some(var.name.clone()),
                    receiver_type: None,
                    receiver_base_type: None,
                    receiver_field: None,
                    receiver_bound: None,
                    arity: None,
                    arg_texts: None,
                    arg_types: None,
                    receiver_form: None,
                    kind: if var.is_parameter {
                        DispatchKind::PointerParam
                    } else {
                        DispatchKind::PointerLocal
                    },
                    byte_start: *call_start,
                    line: ctx.source[..*call_start].lines().count() as u32,
                    target: var.target.clone(),
                }),
                None => calls.push((call_name.clone(), *call_start)),
            }
        }

        calls.sort();
        calls.dedup();
        calls
    }

    /// Claim every call site in `[start, end]` for the function being built:
    /// keep sites no range has claimed yet, then sort and dedup by name. Both
    /// the query-matched path and the macro-defined path claim through here,
    /// so a callee called N times yields one edge, not N.
    fn claim_calls(
        ctx: &ExtractionContext,
        extraction: &CallExtraction,
        start: usize,
        end: usize,
        pointer_call_sites: &mut Vec<RawDispatchSite>,
        covered_calls: &mut HashSet<usize>,
    ) -> Vec<String> {
        let mut names: Vec<String> =
            Self::calls_in_range(ctx, extraction, start, end, pointer_call_sites)
                .into_iter()
                .filter(|(_, byte_start)| covered_calls.insert(*byte_start))
                .map(|(name, _)| name)
                .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Rewrite a function's call edges at index time: `Self::assoc` becomes
    /// the enclosing impl's owner, and a bare C++ call gains the enclosing
    /// scope beside it. Everything else stores verbatim.
    ///
    /// The `Self::` rewrite is the sole one allowed: Rust spells the
    /// receiver through the impl, and no call site can address it. A bare
    /// call in a C++ function prefers the enclosing scope at lookup, so the
    /// scope rides along; a spelled path already carries its own, and a
    /// bare Rust call reaches no method at all. Python tags nothing here:
    /// it has no implicit self, so a bare call never reaches a method --
    /// only `self.x()` tags, via the enclosing-owner edge beside this.
    fn rewrite_self_calls(
        language: Language,
        defined_at: Option<tree_sitter::Node>,
        calls: Vec<String>,
        source: &str,
        qualifier: Option<&str>,
    ) -> Vec<CallEdge> {
        let self_owner = if matches!(language, Language::Rust) {
            defined_at.and_then(|node| Self::enclosing_impl_owner(node, source))
        } else {
            None
        };
        calls
            .into_iter()
            .map(|call| {
                let call = match (&language, &self_owner) {
                    (Language::Rust, Some(owner)) => match call.strip_prefix("Self::") {
                        Some(rest) => format!("{owner}::{rest}"),
                        None => call,
                    },
                    _ => call,
                };
                match (&language, qualifier) {
                    (Language::Cpp, Some(owner)) if !call.contains("::") && !call.contains('<') => {
                        CallEdge::Tagged {
                            call,
                            owner: (*owner).to_string(),
                        }
                    }
                    _ => CallEdge::Plain(call),
                }
            })
            .collect()
    }

    /// The `impl` block enclosing a definition, if any, as its owner spells
    /// it: the head `Self::` resolves to.
    fn enclosing_impl_owner(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut parent = node.parent();
        while let Some(current) = parent {
            if current.kind() == "impl_item" {
                return Self::impl_owner(current, source);
            }
            parent = current.parent();
        }
        None
    }

    /// What the file's `use` items name for the head rewrite. The
    /// rewrite reads an alias only where it holds, and resolves a
    /// rooted path against the module holding the `use`.
    fn rust_use_aliases(tree: &Tree, source: &str, file_module: &[String]) -> Vec<UseAlias> {
        let mut aliases = Vec::new();
        Self::collect_use_aliases(
            tree.root_node(),
            source,
            file_module,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut Vec::new(),
            &mut aliases,
        );
        aliases
    }

    fn collect_use_aliases(
        node: tree_sitter::Node,
        source: &str,
        file_module: &[String],
        scope: &mut Vec<usize>,
        mod_names: &mut Vec<String>,
        func_stack: &mut Vec<usize>,
        out: &mut Vec<UseAlias>,
    ) {
        // A `use` in a function body shadows the module's; a `use` in a
        // module shadows the file's. Sibling modules share nothing.
        let pushed = matches!(node.kind(), "mod_item" | "function_item" | "block");
        if pushed {
            scope.push(node.id());
            if node.kind() == "mod_item" {
                if let Some(name) = node.child_by_field_name("name") {
                    mod_names.push(source[name.byte_range()].to_string());
                }
            }
            if node.kind() == "function_item" {
                func_stack.push(node.id());
            }
        }
        if node.kind() == "use_declaration" {
            if let Some(argument) = node.child_by_field_name("argument") {
                let mut module: Vec<String> = file_module.to_vec();
                module.extend(mod_names.iter().cloned());
                let func = func_stack.last().copied();
                Self::resolve_use_tree(argument, None, source, &module, &scope.clone(), func, out);
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            Self::collect_use_aliases(
                child,
                source,
                file_module,
                scope,
                mod_names,
                func_stack,
                out,
            );
        }
        if pushed {
            scope.pop();
            if node.kind() == "mod_item" {
                mod_names.pop();
            }
            if node.kind() == "function_item" {
                func_stack.pop();
            }
        }
    }

    fn resolve_use_tree(
        node: tree_sitter::Node,
        prefix: Option<String>,
        source: &str,
        module: &[String],
        scope: &[usize],
        func: Option<usize>,
        out: &mut Vec<UseAlias>,
    ) {
        // Resolve a path against the module holding the `use`.
        let finish = |text: &str| -> Option<String> {
            let text = text.strip_prefix("::").unwrap_or(text);
            let text = text.strip_prefix("crate::").unwrap_or(text);
            if let Some(rest) = text.strip_prefix("self::") {
                return Some(Self::join_module(module, rest));
            }
            let mut ups = 0;
            let mut rest = text;
            while let Some(after) = rest.strip_prefix("super::") {
                ups += 1;
                rest = after;
            }
            if ups > 0 {
                if ups > module.len() {
                    return None;
                }
                return Some(Self::join_module(&module[..module.len() - ups], rest));
            }
            Some(text.to_string())
        };
        // A rooted member resolves where the `use` sits, outside the
        // outer prefix: `use a::{super::B}` resolves `super::B` there.
        let rooted = |text: &str| {
            ["crate", "self", "super"].contains(&text.split("::").next().unwrap_or(""))
                || text.starts_with("::")
        };
        match node.kind() {
            "identifier" | "self" | "super" | "crate" | "metavariable" => {
                // `use foo;` imports the name as written: no alias. Inside
                // a group the prefix completes it: `use a::{B}` names `a::B`.
                if node.kind() == "identifier" {
                    if let Some(prefix) = prefix {
                        let leaf = &source[node.byte_range()];
                        if let Some(path) = finish(&format!("{prefix}::{leaf}")) {
                            out.push(UseAlias {
                                name: leaf.to_string(),
                                path,
                                scope: scope.to_vec(),
                                func,
                            });
                        }
                    }
                }
            }
            "scoped_identifier" => {
                let text = &source[node.byte_range()];
                if let Some(prefix) = prefix {
                    // A scoped leaf inside a group: `use a::{b::C}`.
                    if let Some(name) = node.child_by_field_name("name") {
                        let full = format!("{prefix}::{text}");
                        if let Some(path) = finish(&full) {
                            out.push(UseAlias {
                                name: source[name.byte_range()].to_string(),
                                path,
                                scope: scope.to_vec(),
                                func,
                            });
                        }
                    }
                } else if let Some(name) = node.child_by_field_name("name") {
                    let alias = &source[name.byte_range()];
                    if alias == "self" {
                        // `use k::l::self` imports `l` itself: the alias is
                        // the path's last segment, the target the path.
                        let path = text.strip_suffix("::self").unwrap_or(text);
                        if let Some(last) = path.rsplit("::").next() {
                            if !last.is_empty() {
                                if let Some(finished) = finish(path) {
                                    out.push(UseAlias {
                                        name: last.to_string(),
                                        path: finished,
                                        scope: scope.to_vec(),
                                        func,
                                    });
                                }
                            }
                        }
                    } else if let Some(path) = finish(text) {
                        // `use a::b::C;`: the alias is the last segment.
                        // `use super::Hertz;`: finished against the module.
                        out.push(UseAlias {
                            name: alias.to_string(),
                            path,
                            scope: scope.to_vec(),
                            func,
                        });
                    }
                }
            }
            "use_as_clause" => {
                let (Some(path), Some(alias)) = (
                    node.child_by_field_name("path"),
                    node.child_by_field_name("alias"),
                ) else {
                    return;
                };
                let full = match &prefix {
                    Some(prefix) => format!("{prefix}::{}", &source[path.byte_range()]),
                    None => source[path.byte_range()].to_string(),
                };
                if let Some(finished) = finish(&full) {
                    out.push(UseAlias {
                        name: source[alias.byte_range()].to_string(),
                        path: finished,
                        scope: scope.to_vec(),
                        func,
                    });
                }
            }
            "scoped_use_list" => {
                // `use a::b::{...}`: the group completes against `a::b`. A
                // nested group is relative to the outer one: `use f::{g::{H}}`
                // completes `g` against `f`. A rooted inner path (`crate`,
                // `self`, `super`, leading `::`) stands on its own.
                let inner = node
                    .child_by_field_name("path")
                    .map(|path| source[path.byte_range()].to_string());
                let prefix = match (prefix.clone(), inner) {
                    (Some(outer), Some(inner)) if !rooted(&inner) => {
                        Some(format!("{outer}::{inner}"))
                    }
                    (_, inner) => inner.or(prefix),
                };
                if let Some(list) = node.child_by_field_name("list") {
                    Self::resolve_use_tree(list, prefix, source, module, scope, func, out);
                }
            }
            "use_list" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.is_named() {
                        Self::resolve_use_tree(
                            child,
                            prefix.clone(),
                            source,
                            module,
                            scope,
                            func,
                            out,
                        );
                    }
                }
            }
            // `use a::*` names no alias, and anything else is not a shape
            // the file writes an alias with: skip both.
            _ => {}
        }
    }

    /// Join module segments with a relative path: the module of the `use`
    /// plus what it names below itself.
    fn join_module(module: &[String], rest: &str) -> String {
        if module.is_empty() {
            return rest.to_string();
        }
        format!("{}::{rest}", module.join("::"))
    }

    /// The item scope enclosing a definition, outermost first: what decides
    /// which `use` an alias resolves through.
    fn item_scope_ids(mut node: Option<tree_sitter::Node>) -> Vec<usize> {
        let mut scope = Vec::new();
        while let Some(current) = node {
            if matches!(current.kind(), "mod_item" | "function_item" | "block") {
                scope.push(current.id());
            }
            node = current.parent();
        }
        scope.reverse();
        scope
    }

    /// The aliases holding at a call site, innermost first. Sibling
    /// modules share nothing, and a nested function shares nothing
    /// upward.
    fn effective_aliases<'a>(
        aliases: &'a [UseAlias],
        scope: &[usize],
        func: Option<usize>,
    ) -> HashMap<&'a str, (&'a str, usize)> {
        let mut best: HashMap<&'a str, (&'a str, usize)> = HashMap::new();
        for alias in aliases {
            // A body alias reads only in its own function; module
            // aliases read in every function they enclose.
            if alias.func.is_some() && alias.func != func {
                continue;
            }
            let shared = alias
                .scope
                .iter()
                .zip(scope.iter())
                .take_while(|(written, enclosing)| written == enclosing)
                .count();
            if shared < alias.scope.len().min(scope.len()) {
                continue;
            }
            match best.get(alias.name.as_str()) {
                Some((_, depth)) if *depth > alias.scope.len() => {}
                _ => {
                    best.insert(
                        alias.name.as_str(),
                        (alias.path.as_str(), alias.scope.len()),
                    );
                }
            }
        }
        best
    }

    fn rewrite_rust_use_aliases(
        calls: Vec<CallEdge>,
        aliases: &HashMap<&str, (&str, usize)>,
        root_shadows: bool,
        shadow: Option<isize>,
    ) -> Vec<CallEdge> {
        // No empty-map early return: an unmapped `bindings::` head still
        // strips where no local module shadows it, resolving as the
        // extern crate.
        calls
            .into_iter()
            .map(|edge| match edge {
                CallEdge::Plain(call) => {
                    CallEdge::Plain(Self::rewrite_use_head(&call, aliases, root_shadows, shadow))
                }
                tagged => tagged,
            })
            .collect()
    }

    /// The byte index of the first `::` outside any `<...>` argument list,
    /// so a separator inside generic arguments never splits the head.
    fn first_top_level_scope(text: &str) -> Option<usize> {
        let bytes = text.as_bytes();
        let mut depth = 0usize;
        let mut at = 0;
        while at + 1 < bytes.len() {
            match bytes[at] {
                b'<' => depth += 1,
                b'>' => depth = depth.saturating_sub(1),
                b':' if bytes[at + 1] == b':' && depth == 0 => return Some(at),
                _ => {}
            }
            at += 1;
        }
        None
    }

    fn rewrite_use_head(
        call: &str,
        aliases: &HashMap<&str, (&str, usize)>,
        root_shadows: bool,
        shadow: Option<isize>,
    ) -> String {
        // A spelled-out `crate::bindings::` head resolves from the root
        // scope: the shim unless the root binds the name to its own
        // module or a non-shim import. Enclosing modules cannot shadow
        // an absolute path, but a root binding still wins however deep
        // the call sits. Anything else keeps the written spelling: a
        // root import marks the shadow, but the rewrite does not follow
        // it to its target.
        if let Some(after) = call.strip_prefix("crate::bindings::") {
            if !root_shadows
                && after
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
            {
                return after.to_string();
            }
            return call.to_string();
        }
        let Some(at) = Self::first_top_level_scope(call) else {
            return call.to_string();
        };
        let (head, rest) = (&call[..at], &call[at..]);
        if matches!(head, "crate" | "self" | "super" | "Self") {
            return call.to_string();
        }
        // The FFI shim is a rename, not an owner: `bindings::seq_printf`
        // names the C function `seq_printf`. A `kernel::bindings` import
        // names the extern crate and strips where the import reads
        // inside the shadowing scope; a `crate::bindings` import starts
        // from the crate root and strips where the root binds nothing of
        // its own. A bare head is the shim where no enclosing module,
        // the definition's own body, or the root declares the module —
        // the kernel crate builds with `--extern bindings`, so it
        // resolves with no import in scope. Anything else keeps its
        // spelling, as does a shadow with no import.
        if head == "bindings" {
            let shim = match aliases.get("bindings") {
                Some((path, depth)) => {
                    let in_scope = shadow.is_none_or(|k| *depth as isize > k + 1);
                    in_scope
                        && (*path == "kernel::bindings" || *path == "bindings" && !root_shadows)
                }
                None => shadow.is_none(),
            };
            if shim {
                return rest.strip_prefix("::").unwrap_or(rest).to_string();
            }
            // A shadowed head resolves to the file's own module: the
            // outer import is invisible at the call site, so the map
            // must not rewrite it either.
            if shadow.is_some() {
                return call.to_string();
            }
        }
        match aliases.get(head) {
            Some((path, _)) => format!("{path}{rest}"),
            None => call.to_string(),
        }
    }

    /// The path the file-top scope binds `bindings` to, if any: a root
    /// `use` names the same name a `crate::bindings` path resolves, so a
    /// non-shim one shadows the shim exactly like a local module does.
    /// Last in tree order wins, matching the alias admission.
    fn root_bindings_path(aliases: &[UseAlias]) -> Option<&str> {
        aliases
            .iter()
            .rev()
            .find(|alias| {
                alias.name == "bindings" && alias.func.is_none() && alias.scope.is_empty()
            })
            .map(|alias| alias.path.as_str())
    }

    /// The scopes declaring `mod bindings`: the file root, plus the
    /// nearest enclosing module of the definition. A sibling subtree's
    /// module does not shadow, so only each enclosing scope's own
    /// children count. Returns root presence separately from the nearest
    /// shadow position (-1 for the root itself, else the index into the
    /// definition's scope ids): a `crate::` path resolves from the root,
    /// so an inner shadow must not mask a root declaration. Doc-comment
    /// doctests (`/// # mod bindings`) are comments, never items, so
    /// they cannot shadow here.
    fn bindings_shadow_at(
        tree: &Tree,
        source: &str,
        func_scope: &[usize],
        defined_at: Option<tree_sitter::Node>,
    ) -> (bool, Option<isize>) {
        let declares_bindings = |scope: tree_sitter::Node| {
            // A module's items hang under its body, not directly under
            // the `mod` node; the file root lists its own children.
            let body = scope.child_by_field_name("body").unwrap_or(scope);
            let mut cursor = body.walk();
            let mut found = false;
            for child in body.children(&mut cursor) {
                if child.kind() == "mod_item"
                    && child
                        .child_by_field_name("name")
                        .is_some_and(|n| &source[n.byte_range()] == "bindings")
                {
                    found = true;
                    break;
                }
            }
            found
        };
        let root_declares = declares_bindings(tree.root_node());
        // The definition's own body is the innermost scope: a module
        // declared there shadows the head for the function's calls.
        if let Some(body) = defined_at.and_then(|node| node.child_by_field_name("body")) {
            if declares_bindings(body) {
                return (root_declares, Some(func_scope.len() as isize));
            }
        }
        let mut enclosing = defined_at.and_then(|node| node.parent());
        while let Some(node) = enclosing {
            if node.kind() == "mod_item" && declares_bindings(node) {
                // A mod ancestor sits in the scope chain by
                // construction; a miss keeps the spelling, fail-closed.
                let k = func_scope
                    .iter()
                    .position(|id| *id == node.id())
                    .map(|k| k as isize)
                    .unwrap_or(func_scope.len() as isize);
                return (root_declares, Some(k));
            }
            enclosing = node.parent();
        }
        if root_declares {
            return (true, Some(-1));
        }
        (false, None)
    }

    /// A member call through `this` (C++) or `self` (Python) as a tagged
    /// edge: the text names no owner, so the enclosing one goes beside it.
    /// Anything else stays a dispatch site for receiver typing to resolve.
    fn enclosing_owner_edge(
        language: Language,
        site: &RawDispatchSite,
        qualifier: Option<&str>,
    ) -> Option<CallEdge> {
        let owner = qualifier?;
        let receiver = site.receiver_expr.as_deref()?;
        let is_self = match language {
            Language::Cpp => receiver == "this",
            // `this`/`self` names the enclosing type (C++ class, Python
            // class, Rust impl), so the call resolves against a known owner
            // instead of falling through to the dispatch table, where a
            // receiver of unknown type would vanish from call tracing.
            Language::Python | Language::Rust => receiver == "self",
            _ => return None,
        };
        if !is_self || site.member.is_empty() {
            return None;
        }
        Some(CallEdge::Tagged {
            call: site.member.clone(),
            owner: owner.to_string(),
        })
    }

    /// A member call through a typed receiver as a tagged edge: the file
    /// proves what the receiver is, so the member resolves against that
    /// owner instead of every same-named member in the tree. `self` never
    /// reaches here — the enclosing-owner edge above already took it —
    /// and an untyped receiver keeps its dispatch row, which is what an
    /// unresolved call still reports.
    fn typed_python_edge(site: &RawDispatchSite) -> Option<CallEdge> {
        let owner = site.receiver_type.as_deref()?;
        if owner.is_empty() || site.member.is_empty() {
            return None;
        }
        Some(CallEdge::Tagged {
            call: site.member.clone(),
            owner: owner.to_string(),
        })
    }

    /// Names that a scope binds to a value rather than to a function.
    ///
    /// `min_t(u32, len, size)` names no function even where the tree defines
    /// one called `len`, so an argument is only worth recording when the file
    /// does not declare that name as a variable or a parameter.
    fn value_names(root: tree_sitter::Node, source: &str) -> ValueNames {
        let mut file_scope = HashSet::new();
        let mut per_function: Vec<(usize, usize, HashSet<String>)> = Vec::new();
        let mut cursor = root.walk();
        let mut stack = vec![(root, false)];
        while let Some((node, in_function)) = stack.pop() {
            let entering_function = node.kind() == "function_definition";
            cursor.reset(node);
            for child in node.children(&mut cursor) {
                stack.push((child, in_function || entering_function));
            }
            if entering_function {
                let mut names = HashSet::new();
                Self::declared_value_names(node, source, &mut names);
                per_function.push((node.start_byte(), node.end_byte(), names));
                continue;
            }
            if !in_function && node.kind() == "declaration" {
                Self::declared_value_names(node, source, &mut file_scope);
            }
        }
        ValueNames {
            file_scope,
            per_function,
        }
    }

    /// Identifiers a declaration binds, skipping function prototypes: those
    /// name a function, which is what an argument is being tested against.
    fn declared_value_names(node: tree_sitter::Node, source: &str, out: &mut HashSet<String>) {
        let mut visit = |current: tree_sitter::Node| -> bool {
            if !matches!(current.kind(), "declaration" | "parameter_declaration") {
                return true;
            }
            let mut cursor = current.walk();
            for declarator in current.children_by_field_name("declarator", &mut cursor) {
                let mut node = declarator;
                let mut is_function = false;
                loop {
                    if node.kind() == "function_declarator" {
                        is_function = true;
                    }
                    if node.kind() == "identifier" {
                        if !is_function {
                            out.insert(source[node.byte_range()].to_string());
                        }
                        break;
                    }
                    match node
                        .child_by_field_name("declarator")
                        .or_else(|| node.named_child(0))
                    {
                        Some(next) => node = next,
                        None => break,
                    }
                }
            }
            true
        };
        preorder_prune(node, &mut visit);
    }

    /// Callees that name a function without handing it anywhere.
    ///
    /// An export names its own function, and `container_of` takes a type and
    /// a member. `module_init` and `module_exit` install one, but the initcall
    /// they build is recorded already, and recording it twice would double
    /// every module entry point.
    fn names_without_handing_over(callee: &str) -> bool {
        callee.starts_with("EXPORT_SYMBOL")
            || callee.starts_with("KSYMTAB")
            || callee.starts_with("SYMBOL_")
            || callee.starts_with("MODULE_")
            || callee.starts_with("BTF_ID")
            || matches!(
                callee,
                "container_of"
                    | "container_of_const"
                    | "offsetof"
                    | "offsetofend"
                    | "sizeof_field"
                    | "typeof_member"
                    | "module_init"
                    | "module_exit"
            )
    }

    /// Variables in this file declared as a struct, union or typedef, by name.
    /// Shadowing is ignored: two locals of the same name in one file with
    /// different types are rare, and the cost is a registration filed under
    /// the wrong one of the two.
    fn collect_local_struct_types(
        root: tree_sitter::Node,
        source: &str,
    ) -> std::collections::HashMap<String, String> {
        let mut types = std::collections::HashMap::new();
        let mut visit = |node: tree_sitter::Node| -> bool {
            if !matches!(node.kind(), "declaration" | "parameter_declaration") {
                return true;
            }

            let Some(type_node) = node.child_by_field_name("type") else {
                return true;
            };
            let Some(type_name) = Self::aggregate_type_name(type_node, source) else {
                return true;
            };

            let mut cursor = node.walk();
            for declarator in node.children_by_field_name("declarator", &mut cursor) {
                let declarator = if declarator.kind() == "init_declarator" {
                    match declarator.child_by_field_name("declarator") {
                        Some(inner) => inner,
                        None => continue,
                    }
                } else {
                    declarator
                };

                if let Some(name) = Self::innermost_declarator_name(declarator) {
                    let name = source[name.byte_range()].to_string();
                    if !name.is_empty() {
                        types.insert(name, type_name.clone());
                    }
                }
            }
            true
        };
        preorder_prune(root, &mut visit);

        types
    }

    /// The type an initializer fills in, taken from the declaration or the
    /// compound literal that holds it. A nested initializer states no type of
    /// its own, and inferring one would need the member's declared type,
    /// which usually lives in another file.
    /// The members one initializer list installs, as (member, value).
    ///
    /// A preprocessor line inside the list defeats the grammar:
    ///
    /// ```text
    /// static const struct tcp_sock_af_ops tcp_sock_ipv4_specific = {
    /// #ifdef CONFIG_TCP_AO
    ///         .ao_lookup = tcp_v4_ao_lookup,
    /// ```
    ///
    /// parses as an error, and `.ao_lookup = tcp_v4_ao_lookup` then recovers
    /// as an *assignment* whose object is the previous pair's value. Reading
    /// only `initializer_pair` children loses every member the first arm of a
    /// conditional installs while keeping the ones after `#else`, which is how
    /// half a struct goes missing with nothing looking wrong.
    ///
    /// An assignment cannot appear in an initializer list in C, so one here is
    /// always that recovery, and the field it assigns to is the member. The
    /// object it appears to assign through is an artefact and is ignored.
    ///
    /// A nested list is skipped: it is its own list with its own container,
    /// and the walk reaches it separately.
    fn initializer_members(list: tree_sitter::Node) -> Vec<(tree_sitter::Node, tree_sitter::Node)> {
        let mut members = Vec::new();
        let mut cursor = list.walk();

        for child in list.named_children(&mut cursor) {
            let named = match child.kind() {
                "initializer_pair" => child
                    .child_by_field_name("designator")
                    .filter(|d| d.kind() == "field_designator")
                    .and_then(|d| d.named_child(0))
                    .zip(child.child_by_field_name("value")),
                "assignment_expression" => child
                    .child_by_field_name("left")
                    .filter(|l| l.kind() == "field_expression")
                    .and_then(|l| l.child_by_field_name("field"))
                    .zip(child.child_by_field_name("right")),
                _ => None,
            };

            if let Some(pair) = named {
                members.push(pair);
            }
        }

        members
    }

    /// A function installed in a static-call key.
    ///
    /// ```text
    /// DEFINE_STATIC_CALL(kvm_x86_run, vmx_vcpu_run);
    /// static_call_update(kvm_x86_run, svm_vcpu_run);
    /// ```
    ///
    /// The key is a slot holding one function, and a call through it is
    /// patched into a direct branch at run time. Nothing dispatches through a
    /// pointer and nothing assigns one, so neither the member walk nor the
    /// table walk sees this.
    ///
    /// A key built by pasting — the kernel writes `static_call(kvm_x86_##op)`
    /// behind `kvm_x86_call(op)` — is not recorded, because the name does not
    /// exist until the preprocessor makes it.
    fn static_call_install(node: tree_sitter::Node, source: &str) -> Option<RawRegistration> {
        let call = match node.kind() {
            "expression_statement" => node.named_child(0)?,
            "call_expression" => node,
            _ => return None,
        };
        if call.kind() != "call_expression" {
            return None;
        }

        let name = call.child_by_field_name("function")?;
        if name.kind() != "identifier" {
            return None;
        }
        let name = &source[name.byte_range()];
        // Only these two install the function they name.
        // `DEFINE_STATIC_CALL_NULL` and `DEFINE_STATIC_CALL_RET0` take a
        // prototype in that position and install nothing or a stub:
        // `DEFINE_STATIC_CALL_NULL(amd_pmu_branch_reset,
        // amd_pmu_branch_reset_t)` names a type, and the key starts out NULL.
        if !matches!(name, "DEFINE_STATIC_CALL" | "static_call_update") {
            return None;
        }

        let arguments = call.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let named: Vec<tree_sitter::Node> = arguments.named_children(&mut cursor).collect();
        let [key, target] = named[..] else {
            return None;
        };
        if key.kind() != "identifier" || target.kind() != "identifier" {
            return None;
        }

        let (key, target) = (
            source[key.byte_range()].to_string(),
            source[target.byte_range()].to_string(),
        );
        if key.is_empty() || target.is_empty() {
            return None;
        }

        Some(RawRegistration {
            container_type: key,
            container_base_type: None,
            container_field: None,
            member: STATIC_CALL_MEMBER.to_string(),
            target,
            byte_start: call.start_byte(),
            line: call.start_position().row as u32 + 1,
            kind: RegistrationKind::Assignment,
        })
    }

    /// An LSM hook implementation filed in its hook slot:
    ///
    /// ```text
    /// LSM_HOOK_INIT(file_open, selinux_file_open),
    /// ```
    ///
    /// The macro puts `{ .scalls = static_calls_table.file_open, .hook =
    /// { .file_open = selinux_file_open } }` in the LSM's hook array, so a
    /// `call_int_hook(file_open, ...)` site can reach it. The slot
    /// namespace is global (`static_calls_table`), shared by every LSM, so
    /// the container holds the table, not a struct. A pasted target
    /// (`bpf_lsm_##NAME`) resolves to nothing until the preprocessor runs:
    /// it records no row. `NAME` is the bpf template's parameter, never a
    /// hook, and records nothing either.
    fn lsm_hook_install(node: tree_sitter::Node, source: &str) -> Option<RawRegistration> {
        let call = match node.kind() {
            "expression_statement" => node.named_child(0)?,
            "call_expression" => node,
            _ => return None,
        };
        if call.kind() != "call_expression" {
            return None;
        }
        let name = call.child_by_field_name("function")?;
        if name.kind() != "identifier" || &source[name.byte_range()] != "LSM_HOOK_INIT" {
            return None;
        }
        let arguments = call.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let named: Vec<tree_sitter::Node> = arguments.named_children(&mut cursor).collect();
        let [hook, target] = named[..] else {
            return None;
        };
        if hook.kind() != "identifier" || target.kind() != "identifier" {
            return None;
        }
        let (hook, target) = (
            source[hook.byte_range()].to_string(),
            source[target.byte_range()].to_string(),
        );
        if hook.is_empty() || hook == "NAME" || target.is_empty() {
            return None;
        }
        // The paste halves (`bpf_lsm_`, `##`, `NAME`) never form one
        // identifier node, but a guard on the raw text keeps the probe
        // working where the grammar changes under it.
        let call_text = &source[call.byte_range()];
        if call_text.contains("##") {
            return None;
        }
        Some(RawRegistration {
            container_type: "static_calls_table".to_string(),
            container_base_type: None,
            container_field: None,
            member: hook,
            target,
            byte_start: call.start_byte(),
            line: call.start_position().row as u32 + 1,
            kind: RegistrationKind::LsmHook,
        })
    }

    /// A function the kernel runs at boot, named by the macro that files it.
    ///
    /// ```text
    /// device_initcall(foo_init);
    /// ```
    ///
    /// The macro puts a pointer to `foo_init` in a section that
    /// `do_initcalls()` walks, so nothing in the source calls it and nothing
    /// assigns it anywhere: the function reads as dead. What the file does say
    /// is which level it is filed under, and that is what this records.
    ///
    /// No dispatch site is claimed. The call is a walk over a linker section
    /// in another file, and pretending to know that from here would be a
    /// guess. `registrations foo_init` answers; `callers foo_init` still says
    /// nothing calls it, which remains true of the source.
    fn initcall(node: tree_sitter::Node, source: &str) -> Option<RawRegistration> {
        // File scope: an initcall inside a function is something else. A
        // conditional is still file scope — `subsys_initcall(cgwb_init)` sits
        // inside `#ifdef CONFIG_CGROUP_WRITEBACK`.
        if node.kind() != "expression_statement" || !Self::at_file_scope(node) {
            return None;
        }

        let call = node
            .named_child(0)
            .filter(|c| c.kind() == "call_expression")?;
        let level = call.child_by_field_name("function")?;
        if level.kind() != "identifier" {
            return None;
        }
        let level = &source[level.byte_range()];
        let (argument_index, _) = Self::entry_point_macro(level)?;

        let arguments = call.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let named: Vec<tree_sitter::Node> = arguments.named_children(&mut cursor).collect();
        // A macro that files a function alongside other values names it at a
        // fixed position; taking anything else would record a string.
        if named.len() != argument_index + 1 && argument_index == 0 {
            return None;
        }
        let &target = named.get(argument_index)?;
        if target.kind() != "identifier" {
            return None;
        }

        let name = source[target.byte_range()].to_string();
        if name.is_empty() {
            return None;
        }

        Some(RawRegistration {
            container_type: level.to_string(),
            container_base_type: None,
            container_field: None,
            member: ARRAY_ELEMENT_MEMBER.to_string(),
            target: name,
            byte_start: target.start_byte(),
            line: target.start_position().row as u32 + 1,
            kind: RegistrationKind::DesignatedInit,
        })
    }

    /// Whether a name files a function into an init or exit section.
    ///
    /// A closed family, spelled out rather than pattern-matched: `module_init`
    /// is one and `mutex_init` is not, and a suffix rule cannot tell them
    /// apart.
    /// The macros that file a function in a linker section, with the
    /// argument that names the function and when that section is walked.
    ///
    /// A section is walked by code that names no function, so nothing in the
    /// tree calls any of these and they all read as dead. There is no rule in
    /// the source that identifies them: the section attribute is inside the
    /// macro definition, and the name is often pasted together there, so the
    /// families are listed.
    pub fn entry_point_macro(name: &str) -> Option<(usize, &'static str)> {
        const BOOT_LEVELS: &[&str] = &[
            "early_initcall",
            "pure_initcall",
            "core_initcall",
            "core_initcall_sync",
            "postcore_initcall",
            "postcore_initcall_sync",
            "arch_initcall",
            "arch_initcall_sync",
            "subsys_initcall",
            "subsys_initcall_sync",
            "fs_initcall",
            "fs_initcall_sync",
            "rootfs_initcall",
            "device_initcall",
            "device_initcall_sync",
            "late_initcall",
            "late_initcall_sync",
            "console_initcall",
            "security_initcall",
            "subsys_initcall_entry",
        ];

        if BOOT_LEVELS.contains(&name) {
            return Some((0, "runs at boot"));
        }

        match name {
            "module_init" => Some((
                0,
                "runs when the module is inserted, or at boot if built in",
            )),
            "module_exit" => Some((0, "runs when the module is removed")),
            "__exitcall" => Some((0, "runs when the kernel shuts down")),
            // The string is the parameter; the function handles it.
            "__setup" | "early_param" => {
                Some((1, "runs at boot if the kernel is given that parameter"))
            }
            // A name, a compatible string, then the function.
            "CLK_OF_DECLARE"
            | "CLK_OF_DECLARE_DRIVER"
            | "IRQCHIP_DECLARE"
            | "TIMER_OF_DECLARE"
            | "OF_DECLARE_1"
            | "OF_DECLARE_1_RET"
            | "OF_DECLARE_2" => Some((2, "runs when a device tree node matches")),
            _ => None,
        }
    }

    /// Whether a name is one of the macros that files a function in a
    /// section.
    pub fn is_initcall_macro(name: &str) -> bool {
        Self::entry_point_macro(name).is_some()
    }

    /// The name of the array of function pointers this list initialises.
    ///
    /// ```text
    /// static int (*kvm_vmx_exit_handlers[])(struct kvm_vcpu *vcpu) = {
    ///         [EXIT_REASON_CPUID] = kvm_emulate_cpuid,
    /// ```
    ///
    /// The declaration states `int`, which says nothing, and the elements
    /// name an index rather than a member — so neither the type walk nor the
    /// member walk can see this, and everything reached through such a table
    /// looks uncalled. What identifies the slot is the table's own name.
    ///
    /// Recognised by shape: a declarator that is a function returning through
    /// a parenthesised pointer to an array, which is how C spells an array of
    /// function pointers and is not how it spells anything else.
    fn function_pointer_table(list: tree_sitter::Node, source: &str) -> Option<Table> {
        let parent = list.parent()?;
        if parent.kind() != "init_declarator" {
            return None;
        }

        let mut node = parent.child_by_field_name("declarator")?;
        let (mut saw_function, mut saw_pointer, mut saw_array) = (false, false, false);
        loop {
            match node.kind() {
                "function_declarator" => saw_function = true,
                "pointer_declarator" => saw_pointer = true,
                "array_declarator" => saw_array = true,
                "identifier" => break,
                _ => {}
            }
            node = node
                .child_by_field_name("declarator")
                .or_else(|| node.named_child(0))?;
        }

        let name = source[node.byte_range()].to_string();
        if name.is_empty() {
            return None;
        }

        // Written out: `int (*handlers[])(struct kvm_vcpu *)`. The declarator
        // says outright that the elements are functions.
        if saw_function && saw_pointer && saw_array {
            return Some(Table {
                name,
                element_type: None,
            });
        }

        // Hidden behind a typedef: `static bfa_isr_func_t bfa_isrs[N]`. All
        // the declarator says is that this is an array of something named
        // elsewhere, so record which name and let the reader ask the typedef
        // whether it is a function pointer. Guessing here would make a table
        // out of every array of enum constants.
        let declared = list.parent()?.parent()?.child_by_field_name("type")?;
        if saw_array && !saw_function && declared.kind() == "type_identifier" {
            return Some(Table {
                name,
                element_type: Some(source[declared.byte_range()].to_string()),
            });
        }

        None
    }

    /// The functions a table of function pointers holds.
    ///
    /// Both designated elements, `[EXIT_REASON_CPUID] = kvm_emulate_cpuid`,
    /// and positional ones. The index is not recorded as the member: a call
    /// through the table computes it at run time, so every element is a
    /// candidate and recording which one would suggest a precision the join
    /// does not have.
    fn table_elements(
        list: tree_sitter::Node,
        source: &str,
        table: &Table,
    ) -> Vec<RawRegistration> {
        let mut found = Vec::new();
        let mut cursor = list.walk();

        for child in list.named_children(&mut cursor) {
            let value = match child.kind() {
                "initializer_pair" => match child.child_by_field_name("value") {
                    Some(value) => value,
                    None => continue,
                },
                "identifier" => child,
                _ => continue,
            };

            let target_node = match value.kind() {
                "identifier" => Some(value),
                "pointer_expression" => value
                    .child_by_field_name("argument")
                    .filter(|a| a.kind() == "identifier"),
                _ => None,
            };
            let Some(target_node) = target_node else {
                continue;
            };

            let target = source[target_node.byte_range()].to_string();
            if target.is_empty() {
                continue;
            }

            found.push(RawRegistration {
                container_type: table.name.clone(),
                // Set only when a typedef stands between the declaration and
                // the fact that these are functions: the row is a claim that
                // holds if that name is a function-pointer typedef, and the
                // reader checks it.
                container_base_type: table.element_type.clone(),
                container_field: None,
                member: ARRAY_ELEMENT_MEMBER.to_string(),
                target,
                byte_start: target_node.start_byte(),
                line: target_node.start_position().row as u32 + 1,
                kind: RegistrationKind::DesignatedInit,
            });
        }

        found
    }

    /// Elements of a table held in a struct field.
    ///
    /// Every element has to be a plain name for the list to be a table of
    /// functions; a list with a value in it is initialising something else,
    /// and recording half of it would claim a table that is not there.
    fn held_table_elements(
        list: tree_sitter::Node,
        source: &str,
        container: &str,
    ) -> Vec<RawRegistration> {
        let mut cursor = list.walk();
        let elements: Vec<tree_sitter::Node> = list.named_children(&mut cursor).collect();
        if elements.is_empty() || elements.iter().any(|e| e.kind() != "identifier") {
            return Vec::new();
        }

        elements
            .iter()
            .map(|element| RawRegistration {
                container_type: container.to_string(),
                container_base_type: None,
                container_field: None,
                member: ARRAY_ELEMENT_MEMBER.to_string(),
                target: source[element.byte_range()].to_string(),
                byte_start: element.start_byte(),
                line: element.start_position().row as u32 + 1,
                kind: RegistrationKind::DesignatedInit,
            })
            .collect()
    }

    /// The type an initializer list fills in, and the path of fields to reach
    /// it from the type the file states.
    ///
    /// A list directly under a declaration or a compound literal names its
    /// own type and the path is empty. A nested one does not:
    ///
    /// ```text
    /// static struct nft_set_type nft_set_rbtree_type = {
    ///         .ops = {
    ///                 .activate = nft_rbtree_activate,
    /// ```
    ///
    /// `activate` belongs to whatever `ops` is declared as within
    /// `nft_set_type`, which lives with that struct rather than here. The
    /// outer type and the path `ops` are what this file proves; resolution
    /// turns them into the container, exactly as it does for a receiver that
    /// reads through a field.
    fn initializer_container(
        list: tree_sitter::Node,
        source: &str,
    ) -> Option<(String, Vec<String>)> {
        let mut node = list;
        let mut path: Vec<String> = Vec::new();

        while let Some(parent) = node.parent() {
            match parent.kind() {
                // `(struct net_protocol) { .handler = tcp_v4_rcv }`
                "compound_literal_expression" => {
                    let outer = parent
                        .child_by_field_name("type")
                        .and_then(|t| Self::aggregate_type_name(t, source))?;
                    path.reverse();
                    return Some((outer, path));
                }
                // `static const struct file_operations fops = { ... };`
                "init_declarator" | "declaration" => {
                    let declaration = if parent.kind() == "declaration" {
                        parent
                    } else {
                        parent.parent()?
                    };
                    let outer = declaration
                        .child_by_field_name("type")
                        .and_then(|t| Self::aggregate_type_name(t, source))?;
                    path.reverse();
                    return Some((outer, path));
                }
                // One level in: remember which field this list is filling and
                // keep looking outward for a type.
                "initializer_pair" => {
                    let designator = parent.child_by_field_name("designator")?;
                    if designator.kind() == "field_designator" {
                        path.push(source[designator.named_child(0)?.byte_range()].to_string());
                    }
                    // A subscript names a slot rather than a field, and every
                    // slot of an array has the array's element type, so
                    // passing through one leaves the path unchanged.
                    node = parent;
                }
                _ => node = parent,
            }
        }

        None
    }

    /// `struct file_operations` and a typedef name both identify a container.
    fn aggregate_type_name(type_node: tree_sitter::Node, source: &str) -> Option<String> {
        match type_node.kind() {
            "struct_specifier" | "union_specifier" => type_node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].to_string()),
            "type_identifier" => Some(source[type_node.byte_range()].to_string()),
            "type_descriptor" => type_node
                .child_by_field_name("type")
                .and_then(|t| Self::aggregate_type_name(t, source)),
            // A qualified parameter (`ns::Box b`) files as written, matching
            // the qualifier-aware types side; a template one (`Box<int> b`)
            // files under its bare name. `auto` files nothing: an undeduced
            // placeholder names no type.
            "qualified_identifier" => Some(source[type_node.byte_range()].to_string()),
            "template_type" => type_node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].to_string()),
            "placeholder_type_specifier" => None,
            _ => None,
        }
    }

    /// True when a declaration sits inside a function body: some ancestor
    /// is a function definition. This replaces the prune the globals walk
    /// used — the fused walk must still descend into function bodies for
    /// the other collectors, so the test happens per node instead.
    fn inside_function(mut node: tree_sitter::Node) -> bool {
        while let Some(parent) = node.parent() {
            if parent.kind() == "function_definition" {
                return true;
            }
            node = parent;
        }
        false
    }

    /// The bare name a qualified use-site stores: `name` reaches the leaf
    /// in both C++ `qualified_identifier` and Rust `scoped_identifier`.
    /// Only an `identifier` leaf stores; a lone `::` has no owner path,
    /// so the shared split keeps it whole and this stores nothing.
    fn qualified_bare_use_target(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut leaf = node;
        while matches!(leaf.kind(), "qualified_identifier" | "scoped_identifier") {
            leaf = leaf.child_by_field_name("name")?;
        }
        if leaf.kind() != "identifier" {
            return None;
        }
        bare_use_site_target(&source[node.byte_range()])?;
        Some(source[leaf.byte_range()].to_string())
    }

    /// Registrations, handed-over arguments, pointer variables and
    /// file-scope globals in a single preorder. `bound` and `locals` come
    /// from walk A: a call may precede its declaration textually, so the
    /// maps must be complete before any call is processed.
    fn collect_walk_b_facts(
        root: tree_sitter::Node,
        source: &str,
        bound: &ValueNames,
        locals: &std::collections::HashMap<String, String>,
        language: Language,
    ) -> WalkBFacts {
        let mut facts = WalkBFacts::default();
        let mut visit = |node: tree_sitter::Node| -> bool {
            // Registrations trigger on any node: the macro shapes probe
            // their own kinds, and lists fill what their container names.
            if let Some(registration) = Self::initcall(node, source) {
                facts.registrations.push(registration);
            } else if let Some(registration) = Self::static_call_install(node, source) {
                facts.registrations.push(registration);
            } else if let Some(registration) = Self::lsm_hook_install(node, source) {
                facts.registrations.push(registration);
            } else if node.kind() == "initializer_list" {
                if let Some(table) = Self::function_pointer_table(node, source) {
                    facts
                        .registrations
                        .extend(Self::table_elements(node, source, &table));
                } else if let Some((outer_type, path)) = Self::initializer_container(node, source) {
                    let (container_type, container_base_type, container_field) = if path.is_empty()
                    {
                        (outer_type, None, None)
                    } else {
                        (String::new(), Some(outer_type), Some(path.join(".")))
                    };

                    for (member_node, value) in Self::initializer_members(node) {
                        let member = source[member_node.byte_range()].to_string();
                        let target = match value.kind() {
                            "identifier" => Some(source[value.byte_range()].to_string()),
                            "qualified_identifier" if language == Language::Cpp => {
                                Self::qualified_bare_use_target(value, source)
                            }
                            "pointer_expression" => match value.child_by_field_name("argument") {
                                Some(argument) if argument.kind() == "identifier" => {
                                    Some(source[argument.byte_range()].to_string())
                                }
                                Some(argument)
                                    if argument.kind() == "qualified_identifier"
                                        && language == Language::Cpp =>
                                {
                                    Self::qualified_bare_use_target(argument, source)
                                }
                                _ => None,
                            },
                            _ => None,
                        };
                        if value.kind() == "initializer_list" && !container_type.is_empty() {
                            facts.registrations.extend(Self::held_table_elements(
                                value,
                                source,
                                &format!("{container_type}.{member}"),
                            ));
                            continue;
                        }

                        let Some(target) = target else {
                            continue;
                        };
                        if member.is_empty() || target.is_empty() {
                            continue;
                        }

                        facts.registrations.push(RawRegistration {
                            container_type: container_type.clone(),
                            container_base_type: container_base_type.clone(),
                            container_field: container_field.clone(),
                            member,
                            target,
                            byte_start: member_node.start_byte(),
                            line: member_node.start_position().row as u32 + 1,
                            kind: RegistrationKind::DesignatedInit,
                        });
                    }
                }
            }

            match node.kind() {
                "preproc_include" if matches!(language, Language::C | Language::Cpp) => {
                    if let Some(path_node) = node.child_by_field_name("path") {
                        let is_guarded = Self::guard_of(node, source).is_some();
                        let line = (node.start_position().row + 1) as u32;
                        if matches!(path_node.kind(), "string_literal" | "system_lib_string") {
                            if let Some((target, is_system)) =
                                Self::parse_include_arg(&source[path_node.byte_range()])
                            {
                                facts.includes.push(RawInclude {
                                    line,
                                    target,
                                    is_system,
                                    is_next: false,
                                    is_computed: false,
                                    is_guarded,
                                    byte_start: node.start_byte(),
                                });
                            }
                        } else {
                            // Record computed includes so closure expansion knows the closure is incomplete.
                            let expr = source[path_node.byte_range()].trim();
                            if !expr.is_empty() {
                                facts.includes.push(RawInclude {
                                    line,
                                    target: expr.to_string(),
                                    is_system: false,
                                    is_next: false,
                                    is_computed: true,
                                    is_guarded,
                                    byte_start: node.start_byte(),
                                });
                            }
                        }
                    }
                    return false;
                }
                "preproc_call" if matches!(language, Language::C | Language::Cpp) => {
                    if let (Some(directive), Some(arg)) = (
                        node.child_by_field_name("directive"),
                        node.child_by_field_name("argument"),
                    ) {
                        let is_include_next = source[directive.byte_range()]
                            .trim()
                            .strip_prefix('#')
                            .map(str::trim)
                            == Some("include_next");
                        if is_include_next {
                            let is_guarded = Self::guard_of(node, source).is_some();
                            let line = (node.start_position().row + 1) as u32;
                            let raw_arg = &source[arg.byte_range()];
                            if let Some((target, is_system)) = Self::parse_include_arg(raw_arg) {
                                facts.includes.push(RawInclude {
                                    line,
                                    target,
                                    is_system,
                                    is_next: true,
                                    is_computed: false,
                                    is_guarded,
                                    byte_start: node.start_byte(),
                                });
                            } else {
                                let expr = raw_arg.trim();
                                if !expr.is_empty() {
                                    facts.includes.push(RawInclude {
                                        line,
                                        target: expr.to_string(),
                                        is_system: false,
                                        is_next: true,
                                        is_computed: true,
                                        is_guarded,
                                        byte_start: node.start_byte(),
                                    });
                                }
                            }
                        }
                    }
                    return false;
                }
                "call_expression" => {
                    let Some(callee) = node.child_by_field_name("function") else {
                        return true;
                    };
                    if callee.kind() != "identifier" {
                        return true;
                    }
                    let callee_name = &source[callee.byte_range()];
                    if Self::names_without_handing_over(callee_name) {
                        return true;
                    }
                    let Some(arguments) = node.child_by_field_name("arguments") else {
                        return true;
                    };
                    // What the function is being attached to, if the call says so.
                    let mut cursor = arguments.walk();
                    let subject = arguments.named_children(&mut cursor).find_map(|argument| {
                        let field = match argument.kind() {
                            "field_expression" => argument,
                            "pointer_expression" => argument
                                .child_by_field_name("argument")
                                .filter(|node| node.kind() == "field_expression")?,
                            _ => return None,
                        };
                        let base = field.child_by_field_name("argument")?;
                        if base.kind() != "identifier" {
                            return None;
                        }
                        let member = field.child_by_field_name("field")?;
                        let base_type = locals.get(&source[base.byte_range()])?;
                        Some((base_type.clone(), source[member.byte_range()].to_string()))
                    });
                    for (index, argument) in crate::call_actuals(arguments).into_iter().enumerate()
                    {
                        // A local of the same name does not shadow a qualified
                        // spelling, so the shadowing filter is skipped for
                        // those rows; a qualified self-call is still recursion.
                        let (anchor, name, taken_address, qualified) = match argument.kind() {
                            "identifier" => (
                                argument,
                                source[argument.byte_range()].to_string(),
                                false,
                                false,
                            ),
                            "qualified_identifier" if language == Language::Cpp => {
                                let Some(leaf) = Self::qualified_bare_use_target(argument, source)
                                else {
                                    continue;
                                };
                                (argument, leaf, false, true)
                            }
                            "scoped_identifier" if language == Language::Rust => {
                                let Some(leaf) = Self::qualified_bare_use_target(argument, source)
                                else {
                                    continue;
                                };
                                (argument, leaf, false, true)
                            }
                            "pointer_expression" => {
                                let Some(inner) = argument.child_by_field_name("argument") else {
                                    continue;
                                };
                                match inner.kind() {
                                    "identifier" => {
                                        (inner, source[inner.byte_range()].to_string(), true, false)
                                    }
                                    "qualified_identifier" if language == Language::Cpp => {
                                        let Some(leaf) =
                                            Self::qualified_bare_use_target(inner, source)
                                        else {
                                            continue;
                                        };
                                        (inner, leaf, true, true)
                                    }
                                    _ => continue,
                                }
                            }
                            _ => continue,
                        };
                        // A call naming itself is recursion, not a handover.
                        if name == callee_name {
                            continue;
                        }
                        if !qualified {
                            if Self::is_c_keyword(&name) {
                                continue;
                            }
                            if bound.contains(&name, anchor.start_byte()) {
                                continue;
                            }
                        }
                        facts.argument_functions.push(RawArgumentFunction {
                            callee: callee_name.to_string(),
                            target: name,
                            argument_index: index as u32,
                            taken_address,
                            subject_type: subject.as_ref().map(|(type_name, _)| type_name.clone()),
                            subject_member: subject.as_ref().map(|(_, member)| member.clone()),
                            byte_start: anchor.start_byte(),
                            line: anchor.start_position().row as u32 + 1,
                        });
                    }
                }
                "assignment_expression" => {
                    let (Some(left), Some(right)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) else {
                        return true;
                    };
                    if left.kind() != "field_expression" {
                        return true;
                    }

                    let target = match right.kind() {
                        "identifier" => source[right.byte_range()].to_string(),
                        "qualified_identifier" if language == Language::Cpp => {
                            let Some(leaf) = Self::qualified_bare_use_target(right, source) else {
                                return true;
                            };
                            leaf
                        }
                        "pointer_expression" => match right.child_by_field_name("argument") {
                            Some(argument) if argument.kind() == "identifier" => {
                                source[argument.byte_range()].to_string()
                            }
                            Some(argument)
                                if argument.kind() == "qualified_identifier"
                                    && language == Language::Cpp =>
                            {
                                let Some(leaf) = Self::qualified_bare_use_target(argument, source)
                                else {
                                    return true;
                                };
                                leaf
                            }
                            _ => return true,
                        },
                        _ => return true,
                    };

                    let Some(member) = left
                        .child_by_field_name("field")
                        .map(|f| source[f.byte_range()].to_string())
                    else {
                        return true;
                    };

                    let Some(receiver) = left.child_by_field_name("argument") else {
                        return true;
                    };
                    let receiver_text = collapse_whitespace(&source[receiver.byte_range()]);

                    let (container_type, container_base_type, container_field) =
                        if receiver.kind() == "identifier" {
                            match locals.get(&receiver_text) {
                                Some(container) => (container.clone(), None, None),
                                None => return true,
                            }
                        } else {
                            match field_path(&receiver_text) {
                                Some((base, path)) => match locals.get(base) {
                                    Some(base_type) => {
                                        (String::new(), Some(base_type.clone()), Some(path))
                                    }
                                    None => return true,
                                },
                                None => return true,
                            }
                        };

                    facts.registrations.push(RawRegistration {
                        container_type,
                        container_base_type,
                        container_field,
                        member,
                        target,
                        byte_start: node.start_byte(),
                        line: node.start_position().row as u32 + 1,
                        kind: RegistrationKind::Assignment,
                    });
                }
                "declaration" | "parameter_declaration" => {
                    let is_parameter = node.kind() == "parameter_declaration";
                    {
                        let mut cursor = node.walk();
                        for declarator in node.children_by_field_name("declarator", &mut cursor) {
                            let (declarator, target) = if declarator.kind() == "init_declarator" {
                                let value =
                                    declarator.child_by_field_name("value").and_then(|value| {
                                        (value.kind() == "identifier")
                                            .then(|| source[value.byte_range()].to_string())
                                    });
                                match declarator.child_by_field_name("declarator") {
                                    Some(inner) => (inner, value),
                                    None => continue,
                                }
                            } else {
                                (declarator, None)
                            };

                            if !Self::declares_function_pointer(declarator) {
                                continue;
                            }

                            if let Some(name_node) = Self::innermost_declarator_name(declarator) {
                                let name = source[name_node.byte_range()].to_string();
                                if !name.is_empty() {
                                    facts.pointer_vars.push(PointerVar {
                                        name,
                                        byte_start: node.start_byte(),
                                        target,
                                        is_parameter,
                                    });
                                }
                            }
                        }
                    }
                    if node.kind() == "declaration" && !Self::inside_function(node) {
                        let Some(type_node) = node.child_by_field_name("type") else {
                            return true;
                        };
                        let Some(type_name) = Self::aggregate_type_name(type_node, source) else {
                            return true;
                        };
                        let mut cursor = node.walk();
                        for declarator in node.children_by_field_name("declarator", &mut cursor) {
                            let mut current = declarator;
                            let mut is_function = false;
                            loop {
                                if current.kind() == "function_declarator" {
                                    is_function = true;
                                }
                                if current.kind() == "identifier" {
                                    // A prototype names a function, not a variable.
                                    if !is_function {
                                        facts.globals.push(RawGlobal {
                                            name: source[current.byte_range()].to_string(),
                                            type_name: type_name.clone(),
                                            line: current.start_position().row as u32 + 1,
                                        });
                                    }
                                    break;
                                }
                                match current
                                    .child_by_field_name("declarator")
                                    .or_else(|| current.named_child(0))
                                {
                                    Some(next) => current = next,
                                    None => break,
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            true
        };
        preorder_prune(root, &mut visit);
        facts
    }

    /// True for `int (*fp)(void)`: a function declarator whose own declarator
    /// is a parenthesised pointer, as opposed to a plain function declaration.
    fn declares_function_pointer(declarator: tree_sitter::Node) -> bool {
        let mut node = declarator;

        loop {
            if node.kind() == "function_declarator" {
                let inner = node.child_by_field_name("declarator");
                return matches!(inner.map(|i| i.kind()), Some("parenthesized_declarator"));
            }

            match node.child_by_field_name("declarator") {
                Some(inner) => node = inner,
                None => return false,
            }
        }
    }

    /// How many candidates an indirect-call macro names before the call's own
    /// arguments begin. `INDIRECT_CALL_2(f, f2, f1, ...)` names two;
    /// `INDIRECT_CALL_INET(f, f2, f1, ...)` is a two-candidate alias
    /// (include/linux/indirect_call_wrapper.h). The count has to come from the
    /// macro, not from the shape of the arguments: a call's own arguments are
    /// identifiers just as often as the candidates are.
    fn indirect_call_candidate_count(name: &str) -> Option<usize> {
        match name {
            "INDIRECT_CALL_INET" => Some(2),
            "INDIRECT_CALL_INET_1" => Some(1),
            _ => name
                .strip_prefix("INDIRECT_CALL_")
                .and_then(|suffix| suffix.parse::<usize>().ok())
                .filter(|count| *count > 0),
        }
    }

    /// One site per candidate the macro names, all pointing at the same
    /// dispatch: `INDIRECT_CALL_2(ipprot->handler, tcp_v4_rcv, udp_rcv, skb)`
    /// dispatches through `handler` and names two candidates.
    fn indirect_call_sites(
        args: tree_sitter::Node,
        source: &str,
        candidates: usize,
    ) -> Vec<RawDispatchSite> {
        let mut cursor = args.walk();
        let arguments: Vec<tree_sitter::Node> = args.named_children(&mut cursor).collect();

        let Some(dispatch) = arguments.first() else {
            return Vec::new();
        };

        // The dispatch expression is usually a member: keep the member name
        // so the site joins with everything installed in that slot.
        let member = if dispatch.kind() == "field_expression" {
            dispatch
                .child_by_field_name("field")
                .map(|field| source[field.byte_range()].to_string())
                .unwrap_or_default()
        } else {
            String::new()
        };

        let mut sites = Vec::new();
        for candidate in arguments.iter().skip(1).take(candidates) {
            if candidate.kind() != "identifier" {
                continue;
            }

            sites.push(RawDispatchSite {
                member: member.clone(),
                receiver_expr: Some(collapse_whitespace(&source[dispatch.byte_range()])),
                receiver_type: None,
                receiver_base_type: None,
                receiver_field: None,
                receiver_bound: None,
                arity: None,
                arg_texts: None,
                arg_types: None,
                receiver_form: None,
                kind: DispatchKind::MacroDeclared,
                byte_start: candidate.start_byte(),
                line: candidate.start_position().row as u32 + 1,
                target: Some(source[candidate.byte_range()].to_string()),
            });
        }

        sites
    }

    /// Return true if a call or member node carries an explicit-operator
    /// spelling: the grammar files the `operator` token under an ERROR
    /// sibling instead of a callee node. `wanted` names the recovery
    /// shape to look for (`operator_name` under a plain call, the
    /// `operator` token under a member call); any other ERROR keeps
    /// its rows.
    fn has_operator_error(node: tree_sitter::Node, wanted: &str) -> bool {
        let mut cursor = node.walk();
        let found = node.children(&mut cursor).any(|child| {
            if child.kind() != "ERROR" {
                return false;
            }
            let mut stack = vec![child];
            while let Some(next) = stack.pop() {
                if next.kind() == wanted {
                    return true;
                }
                let mut inner = next.walk();
                stack.extend(next.children(&mut inner));
            }
            false
        });
        found
    }

    /// `a->m()` and `a.m()` differ only in the operator between receiver and
    /// member, which the grammar leaves as an anonymous node.
    fn member_kind(member: tree_sitter::Node, source_code: &str) -> DispatchKind {
        let field = member
            .parent()
            .and_then(|field_expression| field_expression.child_by_field_name("operator"));

        match field.map(|op| &source_code[op.byte_range()]) {
            Some(".") => DispatchKind::MemberDot,
            _ => DispatchKind::MemberArrow,
        }
    }

    /// The argument texts of the call around a member name, in order.
    /// `None` where no enclosing call spells its arguments out, so those
    /// sites carry no count and no types, and fall back to the first
    /// definition in the tree.
    fn call_site_arg_texts(member: tree_sitter::Node, source: &str) -> Option<Vec<String>> {
        let mut node = member.parent()?;
        while matches!(node.kind(), "field_expression" | "attribute") {
            node = node.parent()?;
        }
        if !matches!(node.kind(), "call_expression" | "call") {
            return None;
        }
        let arguments = match node.child_by_field_name("arguments") {
            Some(arguments) => arguments,
            None => {
                let mut cursor = node.walk();
                let found = node
                    .children(&mut cursor)
                    .find(|child| matches!(child.kind(), "argument_list" | "arguments"));
                found?
            }
        };
        Some(
            crate::call_actuals(arguments)
                .iter()
                .map(|actual| source[actual.byte_range()].to_string())
                .collect(),
        )
    }

    /// The type one call argument proves, where its function proves one. A
    /// literal reads as the type it spells (`1` reads `int`, `1.5f` reads
    /// `float`, `'c'` reads `char`, `"s"` reads `const char *`), and a
    /// bare identifier reads as its declared type through `lookup`.
    /// Anything else — a call result, arithmetic, an undeclared name,
    /// or a name a pointer or array declarator declares — proves nothing.
    fn call_argument_type(text: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        let text = text.trim();
        if matches!(text, "true" | "false") {
            return Some("bool".to_string());
        }
        let mut chars = text.chars();
        let first = chars.next()?;
        if first == '\'' {
            return Some("char".to_string());
        }
        if first == '"' || text.starts_with("R\"") {
            return Some("const char *".to_string());
        }
        if first.is_ascii_digit()
            || (first == '.' && chars.next().is_some_and(|c| c.is_ascii_digit()))
        {
            return Self::cpp_number_type(text);
        }
        if is_plain_name(text) {
            return lookup(text);
        }
        None
    }

    /// The types of a call's arguments, in order. `None` where any
    /// argument proves nothing: a half-typed list would narrow the join
    /// on a guess, so the site keeps the count-only answer instead.
    fn call_argument_types(
        texts: &[String],
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Option<Vec<String>> {
        texts
            .iter()
            .map(|text| Self::call_argument_type(text, lookup))
            .collect()
    }

    /// The type a C++ number literal spells. Integers take their suffix
    /// (`1u` reads `unsigned int`, `1ll` reads `long long`); without one
    /// the literal reads `int` only where its value fits, and a larger
    /// value proves nothing rather than a narrowed type. Floating-point
    /// takes its suffix the same way (`1.5f` reads `float`); without one
    /// it reads `double`. Anything else — a user-defined suffix, a hex
    /// float, a shape this list does not cover — proves nothing.
    fn cpp_number_type(text: &str) -> Option<String> {
        // Digit separators ride in the literal text; they are not type.
        let digits: String = text.chars().filter(|&c| c != '\'').collect();
        let text = digits.as_str();
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            let split = rest
                .find(|c: char| !"0123456789abcdefABCDEF".contains(c))
                .unwrap_or(rest.len());
            let (digits, suffix) = rest.split_at(split);
            if digits.is_empty() {
                return None;
            }
            if suffix.is_empty() {
                let value = u128::from_str_radix(digits, 16).ok()?;
                return (value <= i32::MAX as u128).then(|| "int".to_string());
            }
            return Self::cpp_integer_suffix(&suffix.to_ascii_lowercase()).map(|s| s.to_string());
        }
        if let Some(rest) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
            let split = rest
                .find(|c: char| c != '0' && c != '1')
                .unwrap_or(rest.len());
            let (digits, suffix) = rest.split_at(split);
            if digits.is_empty() {
                return None;
            }
            if suffix.is_empty() {
                let value = u128::from_str_radix(digits, 2).ok()?;
                return (value <= i32::MAX as u128).then(|| "int".to_string());
            }
            return Self::cpp_integer_suffix(&suffix.to_ascii_lowercase()).map(|s| s.to_string());
        }
        let split = text
            .find(|c: char| !"0123456789.+-eE".contains(c))
            .unwrap_or(text.len());
        let (number, suffix) = text.split_at(split);
        if !number.chars().any(|c| c.is_ascii_digit()) {
            return None;
        }
        if number.contains('.') || number.contains('e') || number.contains('E') {
            return match suffix.to_ascii_lowercase().as_str() {
                "" => Some("double".to_string()),
                "f" => Some("float".to_string()),
                "l" => Some("long double".to_string()),
                _ => None,
            };
        }
        if suffix.is_empty() {
            let value = number.parse::<u128>().ok()?;
            return (value <= i32::MAX as u128).then(|| "int".to_string());
        }
        Self::cpp_integer_suffix(&suffix.to_ascii_lowercase()).map(|s| s.to_string())
    }

    /// The type an integer suffix spells. The caller lowercases first,
    /// so `1U` and `1u` read the same.
    fn cpp_integer_suffix(suffix: &str) -> Option<&'static str> {
        match suffix {
            "u" => Some("unsigned int"),
            "l" => Some("long"),
            "ll" => Some("long long"),
            "ul" | "lu" => Some("unsigned long"),
            "ull" | "llu" => Some("unsigned long long"),
            _ => None,
        }
    }

    /// Turn one `function_name` capture into a call site: the called name and
    /// the byte range it occupies, which is what maps a call to its caller.
    fn call_site_from_capture(
        node: tree_sitter::Node,
        source_code: &str,
    ) -> Option<(String, usize, usize)> {
        let name = node.utf8_text(source_code.as_bytes()).unwrap_or("");

        // Skip empty names and obvious non-functions.
        if name.is_empty() || name.chars().all(|c| c.is_numeric()) {
            return None;
        }

        Some((name.to_string(), node.start_byte(), node.end_byte()))
    }

    /// The kernels a launch runs, as call sites. A kernel named with
    /// template arguments records the bare name its definition carries
    /// (`k<float, 4>` is `k`, `ns::k<T>` is `ns::k`), as a member
    /// template call does. Parentheses (which keep a template's commas
    /// out of the launch macro's arguments), HIP's `HIP_KERNEL_NAME`
    /// wrapper and both arms of `?:` are looked through; any other
    /// expression names no kernel and records nothing.
    fn launched_kernels(
        node: tree_sitter::Node,
        source_code: &str,
        calls: &mut Vec<(String, usize, usize)>,
    ) {
        match node.kind() {
            "identifier" | "qualified_identifier" | "template_function" => {
                let mut leaf = node;
                while leaf.kind() == "qualified_identifier" {
                    let Some(name) = leaf.child_by_field_name("name") else {
                        return;
                    };
                    leaf = name;
                }
                let end = match leaf.kind() {
                    "identifier" => leaf.end_byte(),
                    "template_function" => match leaf.child_by_field_name("arguments") {
                        Some(arguments) => arguments.start_byte(),
                        None => return,
                    },
                    _ => return,
                };
                let name = source_code[node.start_byte()..end].trim_end();
                if !name.is_empty() {
                    calls.push((name.to_string(), node.start_byte(), end));
                }
            }
            "parenthesized_expression" => {
                if let Some(inner) = node.named_child(0) {
                    Self::launched_kernels(inner, source_code, calls);
                }
            }
            "conditional_expression" => {
                for arm in ["consequence", "alternative"] {
                    if let Some(arm) = node.child_by_field_name(arm) {
                        Self::launched_kernels(arm, source_code, calls);
                    }
                }
            }
            "call_expression" => {
                let wraps = node
                    .child_by_field_name("function")
                    .is_some_and(|head| &source_code[head.byte_range()] == "HIP_KERNEL_NAME");
                if !wraps {
                    return;
                }
                if let Some(inner) = node
                    .child_by_field_name("arguments")
                    .filter(|arguments| arguments.named_child_count() == 1)
                    .and_then(|arguments| arguments.named_child(0))
                {
                    Self::launched_kernels(inner, source_code, calls);
                }
            }
            _ => {}
        }
    }

    /// Extract functions with pre-computed call data (avoids per-function tree traversals)
    fn extract_functions_with_calls(
        &self,
        ctx: &ExtractionContext,
        extraction: &CallExtraction,
        comments: &LeadingComments<'_>,
    ) -> Result<ExtractedFunctions> {
        let mut dispatch_sites: Vec<DispatchSite> = Vec::new();
        let mut registrations: Vec<Registration> = Vec::new();
        let mut trait_impls: Vec<RawRegistration> = Vec::new();
        let mut covered_sites: std::collections::HashSet<usize> = Default::default();
        let mut covered_registrations: std::collections::HashSet<usize> = Default::default();
        // A call site belongs to exactly one function: the innermost
        // holder claims it first (matches run smallest-range first), and a
        // range that contains another cannot claim what it holds.
        let mut covered_calls: std::collections::HashSet<usize> = Default::default();
        let mut argument_functions: Vec<ArgumentFunction> = Vec::new();
        let mut covered_argument_functions: std::collections::HashSet<usize> = Default::default();
        let mut pointer_call_sites: Vec<RawDispatchSite> = Vec::new();
        let mut unresolved_edges: Vec<crate::types::UnresolvedEdge> = Vec::new();
        let mut covered_fallback: std::collections::HashSet<usize> = Default::default();
        // Aliases read file-locally: each function reads the entries
        // holding at its own scope.
        let rust_aliases: Vec<UseAlias> = match ctx.language {
            Language::Rust => {
                let relative = self.make_relative_path(ctx.file_path, ctx.source_root);
                let file_module = Self::rust_module_of(&relative);
                Self::rust_use_aliases(ctx.tree, ctx.source, &file_module)
            }
            _ => Vec::new(),
        };
        let queries = self.get_queries(ctx.language);
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(
            &queries.function_query,
            ctx.tree.root_node(),
            ctx.source.as_bytes(),
        );
        // Parse first, attribute second: matches stream in tree order, and
        // a range that contains another would otherwise claim the inner
        // one's sites first. Smallest span runs first, so each site belongs
        // to exactly one function.
        let mut parsed = Vec::new();
        while let Some(m) = matches.next() {
            if let Some(p) = self.parse_function_match(ctx, queries, m) {
                parsed.push(p);
            }
        }
        parsed.sort_by_key(|p| p.function_end_byte.saturating_sub(p.function_start_byte));
        let mut functions = Vec::new();

        for parsed in parsed {
            let ParsedFunction {
                name,
                return_type,
                parameters,
                line_start,
                mut line_end,
                function_start_byte,
                mut function_end_byte,
                body_start_byte,
                function_node,
                declaration_node,
                has_body,
            } = parsed;

            // A body the parser stopped reading early ends at the break
            // rather than at its closing brace, and the statements after
            // it are reparented to file scope where they belong to nobody.
            // Counting braces recovers the end, and the range is all the
            // attribution below needs.
            if has_body && body_start_byte > 0 {
                if let Some(recovered) = Self::body_end_by_braces(
                    ctx.source,
                    body_start_byte,
                    function_node.map_or(ctx.source.len(), Self::next_definition_start),
                ) {
                    if recovered > function_end_byte {
                        function_end_byte = recovered;
                        line_end = ctx.source[..recovered].lines().count() as u32;
                    }
                }
            }

            // Extract complete function text including top comments
            let complete_body = comments.with_definition(
                &ctx.source[function_start_byte..function_end_byte],
                line_start,
            );

            // Only extract calls and types for functions with bodies (not just declarations)
            let (unique_calls, function_types) = if has_body {
                // Function pointers declared by this function: a call
                // naming one of them dispatches through a value.
                // Each site belongs to exactly one function: matches run
                // smallest-range first, so the innermost holder claims
                // its sites before any containing range sees them.
                let unique_calls: Vec<String> = Self::claim_calls(
                    ctx,
                    extraction,
                    function_start_byte,
                    function_end_byte,
                    &mut pointer_call_sites,
                    &mut covered_calls,
                );

                // Extract types used by this function (parameters and return type)
                let default_void = "void".to_string();
                let return_type_str = return_type.as_ref().unwrap_or(&default_void);
                let function_types = self.extract_function_types(return_type_str, &parameters);

                (unique_calls, function_types)
            } else {
                // For declarations only, don't extract calls or types from body
                (Vec::new(), Vec::new())
            };

            let defined_at = function_node.or(declaration_node);
            let relative_path = self.make_relative_path(ctx.file_path, ctx.source_root);
            let qualifier =
                Self::owner_qualifier(ctx.language, defined_at, ctx.source, &relative_path);
            // A trait-impl method installs in its trait slot; the row
            // reads at file scope.
            if matches!(ctx.language, Language::Rust) {
                if let Some(qualifier) = qualifier.as_deref() {
                    if let Some((implementor, trait_)) =
                        crate::types::split_trait_qualifier(qualifier)
                    {
                        trait_impls.push(RawRegistration {
                            container_type: trait_.to_string(),
                            container_base_type: None,
                            container_field: None,
                            member: name.clone(),
                            target: format!("{implementor}::{name}"),
                            byte_start: function_start_byte,
                            line: line_start,
                            kind: RegistrationKind::TraitImpl,
                        });
                    }
                }
            }
            // Member calls through `this`/`self` name no path: the
            // enclosing owner goes beside them as a tagged edge instead
            // of a dispatch site, which could never resolve them.
            let mut tagged = Vec::new();

            for raw in extraction
                .member_sites
                .iter()
                .chain(pointer_call_sites.iter())
                .filter(|site| {
                    site.byte_start >= function_start_byte && site.byte_start < function_end_byte
                })
            {
                // Nested matches overlap, so one site can fall in several
                // ranges; a site is one row regardless.
                if !covered_sites.insert(raw.byte_start) {
                    continue;
                }
                if let Some(edge) =
                    Self::enclosing_owner_edge(ctx.language, raw, qualifier.as_deref())
                {
                    tagged.push(edge);
                    continue;
                }
                if ctx.language == Language::Python {
                    if let Some(edge) = Self::typed_python_edge(raw) {
                        tagged.push(edge);
                        continue;
                    }
                }
                dispatch_sites.push(raw.attribute(
                    &name,
                    &self.make_relative_path(ctx.file_path, ctx.source_root),
                    ctx.git_hash,
                ));
            }

            for raw in extraction.registrations.iter().filter(|reg| {
                reg.byte_start >= function_start_byte && reg.byte_start < function_end_byte
            }) {
                if !covered_registrations.insert(raw.byte_start) {
                    continue;
                }
                registrations.push(raw.attribute(
                    &name,
                    &self.make_relative_path(ctx.file_path, ctx.source_root),
                    ctx.git_hash,
                ));
            }

            for raw in extraction.argument_functions.iter().filter(|arg| {
                arg.byte_start >= function_start_byte && arg.byte_start < function_end_byte
            }) {
                if !covered_argument_functions.insert(raw.byte_start) {
                    continue;
                }
                argument_functions.push(raw.attribute(
                    &name,
                    &self.make_relative_path(ctx.file_path, ctx.source_root),
                    ctx.git_hash,
                ));
            }

            // The fallback bucket, attributed like a call: what the function
            // reaches through a shape the query does not name. One site is
            // one breadcrumb regardless of which range claims it first.
            for (head, byte_start, line) in &extraction.fallback_calls {
                if *byte_start < function_start_byte || *byte_start >= function_end_byte {
                    continue;
                }
                if !covered_fallback.insert(*byte_start) {
                    continue;
                }
                unresolved_edges.push(crate::types::UnresolvedEdge {
                    name: name.clone(),
                    direction: "out".to_string(),
                    kind: "rust:unrecognized_call_shape".to_string(),
                    evidence: head.clone(),
                    locations: vec![crate::types::EdgeLocation {
                        role: "invocation".to_string(),
                        file_path: relative_path.clone(),
                        line: *line,
                    }],
                    file_path: relative_path.clone(),
                    git_file_hash: ctx.git_hash.to_string(),
                    line: *line,
                });
            }

            let mut calls = Self::rewrite_self_calls(
                ctx.language,
                defined_at,
                unique_calls,
                ctx.source,
                qualifier.as_deref(),
            );
            // A construction names its class, not its initializer: where
            // the name spells a visible class, the edge to `__init__`
            // goes beside the bare one, qualified. A class from
            // anywhere else resolves at query time through the
            // imports, a shadowed head reads as its binding, and an
            // unknown name resolves to nothing at all.
            if ctx.language == Language::Python {
                if let Some(scopes) = extraction.python_scopes.as_ref() {
                    // `calls` holds one plain edge per claimed name for
                    // Python, so each name's visible class decides which
                    // name one more edge beside.
                    for call in calls
                        .iter()
                        .filter_map(|edge| match edge {
                            CallEdge::Plain(name) => Some(name.clone()),
                            CallEdge::Tagged { .. } => None,
                        })
                        .collect::<Vec<_>>()
                    {
                        let first = extraction
                            .calls
                            .partition_point(|(_, byte, _)| *byte < function_start_byte);
                        let qualified = extraction.calls[first..]
                            .iter()
                            .take_while(|(_, byte, _)| *byte < function_end_byte)
                            .filter(|(head, _, _)| head == &call)
                            .find_map(|(_, byte, _)| {
                                if Self::python_name_bound(scopes, *byte, call.as_str()) {
                                    return None;
                                }
                                Self::python_class_lookup(
                                    &scopes.scopes,
                                    &scopes.scope_classes,
                                    &scopes.body_classes,
                                    *byte,
                                    call.as_str(),
                                )
                            });
                        if let Some(qualified) = qualified {
                            calls.push(CallEdge::Tagged {
                                call: "__init__".to_string(),
                                owner: qualified,
                            });
                        }
                    }
                }
            }
            // Rewrite the head through aliases holding at this definition.
            let func_scope = Self::item_scope_ids(defined_at);
            let admitted = Self::effective_aliases(
                &rust_aliases,
                &func_scope,
                defined_at.map(|node| node.id()),
            );
            // The `use`-head rewrite, shim strip included, reads Rust
            // imports: every other language keeps its heads as written.
            // The root scope binds what a `crate::` path resolves: its
            // own module, or a non-shim import of the name, shadows the
            // shim for the whole file.
            let mut calls = if ctx.language == Language::Rust {
                let (root_declares, shadow) =
                    Self::bindings_shadow_at(ctx.tree, ctx.source, &func_scope, defined_at);
                let root_shadows = root_declares
                    || Self::root_bindings_path(&rust_aliases)
                        .is_some_and(|path| path != "bindings" && path != "kernel::bindings");
                Self::rewrite_rust_use_aliases(calls, &admitted, root_shadows, shadow)
            } else {
                calls
            };
            // A bare call beside its `this`/`self` twin names the same
            // edge twice; the store keeps one.
            calls.extend(tagged);
            calls.sort();
            calls.dedup();
            let is_static = match ctx.language {
                Language::C => {
                    qualifier.is_none()
                        && defined_at.is_some_and(|node| {
                            Self::has_static_storage_class_node(node, ctx.source)
                        })
                }
                Language::Cpp => defined_at.is_some_and(|node| {
                    Self::is_in_anonymous_cpp_namespace(node)
                        || (!Self::is_in_cpp_record_scope(node)
                            && Self::has_static_storage_class_node(node, ctx.source))
                }),
                _ => false,
            };
            // Virtual-ness comes only from the declaration's own spelling:
            // a declaration in another file that this definition answers
            // carries the bit on its own row, and the join reads both.
            let is_virtual = matches!(ctx.language, Language::Cpp)
                && defined_at.is_some_and(Self::cpp_declares_virtual);
            // The trailing qualifiers come from the same spelling: the
            // declaration row and the definition row each carry their own.
            let method_qualifiers = if matches!(ctx.language, Language::Cpp) {
                defined_at.and_then(|node| Self::cpp_method_qualifiers(node, ctx.source))
            } else {
                None
            };
            let func = FunctionInfo {
                name: name.clone(),
                file_path: relative_path.clone(),
                git_file_hash: ctx.git_hash.to_string(),
                line_start,
                line_end,
                return_type: return_type.unwrap_or_else(|| "void".to_string()),
                parameters: parameters.clone(),
                body: complete_body,
                calls: if calls.is_empty() { None } else { Some(calls) },
                types: if function_types.is_empty() {
                    None
                } else {
                    Some(function_types)
                },
                guard: defined_at.and_then(|node| match ctx.language {
                    // Each language records its arms as written: the C
                    // preprocessor, Rust attributes, Python conditions
                    // and handlers, Zig comptime conditions. Opaque
                    // everywhere but C: guards filter, never decide row
                    // survival.
                    Language::Rust => Self::rust_cfg_guard(node, ctx.source),
                    Language::C | Language::Cpp => Self::guard_of(node, ctx.source),
                    Language::Python => Self::python_guard(node, ctx.source),
                    Language::Zig => Self::zig_guard(node, ctx.source),
                }),
                qualifier,
                is_static,
                is_virtual,
                method_qualifiers,
            };

            if name == "btrfs_lookup_inode" {
                tracing::debug!(
                    "{}: FunctionInfo created with {} parameters",
                    name,
                    func.parameters.len()
                );
            }

            functions.push(func);
        }

        // Most ops tables sit at file scope and belong to no function.
        for raw in extraction
            .registrations
            .iter()
            .filter(|reg| !covered_registrations.contains(&reg.byte_start))
        {
            registrations.push(raw.attribute(
                "",
                &self.make_relative_path(ctx.file_path, ctx.source_root),
                ctx.git_hash,
            ));
        }

        // Trait installations read at file scope.
        for raw in &trait_impls {
            registrations.push(raw.attribute(
                "",
                &self.make_relative_path(ctx.file_path, ctx.source_root),
                ctx.git_hash,
            ));
        }

        for raw in extraction
            .argument_functions
            .iter()
            .filter(|arg| !covered_argument_functions.contains(&arg.byte_start))
        {
            argument_functions.push(raw.attribute(
                "",
                &self.make_relative_path(ctx.file_path, ctx.source_root),
                ctx.git_hash,
            ));
        }

        // Python module level and class bodies, C++ and Rust static
        // initializers: a dispatch that belongs to no function still happened.
        for raw in extraction
            .member_sites
            .iter()
            .filter(|site| !covered_sites.contains(&site.byte_start))
        {
            dispatch_sites.push(raw.attribute(
                "",
                &self.make_relative_path(ctx.file_path, ctx.source_root),
                ctx.git_hash,
            ));
        }

        // A macro can open a function the query cannot match, and the body
        // that follows carries every call the function makes. The node
        // shapes this reads are the same in C++.
        if matches!(ctx.language, Language::C | Language::Cpp) {
            for defined in Self::macro_defined_functions(ctx.tree.root_node(), ctx.source) {
                // Already read by the query under this arm. Another arm of
                // the same name is another definition, and is kept.
                if functions
                    .iter()
                    .any(|f: &FunctionInfo| f.name == defined.name && f.guard == defined.guard)
                {
                    continue;
                }
                let calls: Vec<String> = Self::claim_calls(
                    ctx,
                    extraction,
                    defined.start_byte,
                    defined.end_byte,
                    &mut pointer_call_sites,
                    &mut covered_calls,
                );

                for raw in extraction.registrations.iter().filter(|reg| {
                    reg.byte_start >= defined.start_byte && reg.byte_start < defined.end_byte
                }) {
                    if !covered_registrations.insert(raw.byte_start) {
                        continue;
                    }
                    registrations.push(raw.attribute(
                        &defined.name,
                        &self.make_relative_path(ctx.file_path, ctx.source_root),
                        ctx.git_hash,
                    ));
                }

                for raw in extraction.member_sites.iter().filter(|site| {
                    site.byte_start >= defined.start_byte && site.byte_start < defined.end_byte
                }) {
                    if !covered_sites.insert(raw.byte_start) {
                        continue;
                    }
                    dispatch_sites.push(raw.attribute(
                        &defined.name,
                        &self.make_relative_path(ctx.file_path, ctx.source_root),
                        ctx.git_hash,
                    ));
                }

                functions.push(FunctionInfo {
                    name: defined.name,
                    file_path: self.make_relative_path(ctx.file_path, ctx.source_root),
                    git_file_hash: ctx.git_hash.to_string(),
                    line_start: defined.line_start,
                    line_end: defined.line_end,
                    // What the macro expands to is not in this file, and a
                    // guessed return type would be read as a fact.
                    return_type: String::new(),
                    parameters: Vec::new(),
                    body: ctx.source[defined.start_byte..defined.end_byte].to_string(),
                    calls: (!calls.is_empty())
                        .then_some(calls.into_iter().map(CallEdge::from).collect()),
                    types: None,
                    guard: defined.guard.clone(),
                    // A macro-opened C function has no owner to record.
                    qualifier: None,
                    is_static: false,
                    is_virtual: false,
                    method_qualifiers: None,
                });
            }
        }

        Ok(ExtractedFunctions {
            functions,
            dispatch_sites,
            registrations,
            argument_functions,
            unresolved_edges,
        })
    }

    /// Extract macros with embedded call/type data (optimized)
    fn extract_macros_with_embedded_data(
        &self,
        tree: &Tree,
        source: &str,
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
        language: Language,
    ) -> Result<ExtractedMacros> {
        // This is the same as extract_macros but named differently for clarity
        // Macros are not as performance-critical as functions since they're fewer in number
        self.extract_macros(tree, source, file_path, git_hash, source_root, language)
    }

    /// Legacy extract_functions method for backward compatibility with older analyze methods
    fn extract_functions(
        &self,
        ctx: &ExtractionContext,
        comments: &LeadingComments<'_>,
    ) -> Result<Vec<FunctionInfo>> {
        // Use the optimized approach but without pre-computed calls (for compatibility)
        let extraction = Self::extract_all_calls_optimized(
            self.get_queries(ctx.language),
            ctx.tree,
            ctx.source,
            ctx.language,
        )?;
        let ExtractedFunctions { functions, .. } =
            self.extract_functions_with_calls(ctx, &extraction, comments)?;

        Ok(functions)
    }

    fn extract_comments<'a>(&self, ctx: &ExtractionContext<'a>) -> LeadingComments<'a> {
        let queries = self.get_queries(ctx.language);
        let mut cursor = QueryCursor::new();
        let mut captures = cursor.captures(
            &queries.comment_query,
            ctx.tree.root_node(),
            ctx.source.as_bytes(),
        );
        let mut comments = Vec::new();

        while let Some((m, _)) = captures.next() {
            for capture in m.captures() {
                let node = capture.node;
                let text = &ctx.source[node.byte_range()];
                let start_line = node.start_position().row as u32 + 1;
                let end_line = node.end_position().row as u32 + 1;
                comments.push((start_line, end_line, text));
            }
        }

        LeadingComments::new(ctx.source, comments)
    }

    /// Every direct base each C++ class names, as written: `class Mid :
    /// public Base` records (`Mid`, `Base`). Only direct bases: the
    /// transitive closure is walked at query time, so re-reading one file
    /// never leaves another file's closure behind. Only C++ spells bases;
    /// every other language records nothing.
    fn extract_base_classes(
        &self,
        tree: &Tree,
        source: &str,
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
        language: Language,
    ) -> Vec<BaseClass> {
        if language != Language::Cpp {
            return Vec::new();
        }
        let relative_path = self.make_relative_path(file_path, source_root);
        let mut rows = Vec::new();
        let mut visit = |node: tree_sitter::Node| -> bool {
            if !matches!(node.kind(), "class_specifier" | "struct_specifier") {
                return true;
            }
            let Some(name) = node
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(source.as_bytes()).ok())
            else {
                return true;
            };
            let qualifier = Self::owner_qualifier(language, Some(node), source, &relative_path);
            let child = crate::types::qualified_name(name, qualifier.as_deref());
            let mut cursor = node.walk();
            for child_node in node.children(&mut cursor) {
                if child_node.kind() != "base_class_clause" {
                    continue;
                }
                let mut clause = child_node.walk();
                for base in child_node.children(&mut clause) {
                    if !matches!(
                        base.kind(),
                        "type_identifier" | "qualified_identifier" | "template_type"
                    ) {
                        continue;
                    }
                    let spelling =
                        Self::one_line_type(base.utf8_text(source.as_bytes()).unwrap_or_default());
                    if spelling.is_empty() {
                        continue;
                    }
                    rows.push(BaseClass {
                        child: child.clone(),
                        base: spelling,
                        file_path: relative_path.clone(),
                        git_file_hash: git_hash.to_string(),
                    });
                }
            }
            true
        };
        preorder_prune(tree.root_node(), &mut visit);
        rows
    }

    fn extract_types(
        &self,
        ctx: &ExtractionContext,
        comments: &LeadingComments<'_>,
    ) -> Result<Vec<TypeInfo>> {
        let ExtractionContext {
            tree,
            source,
            file_path,
            git_hash,
            source_root,
            language,
        } = *ctx;
        let queries = self.get_queries(language);
        let mut cursor = QueryCursor::new();
        let mut captures =
            cursor.captures(&queries.type_query, tree.root_node(), source.as_bytes());
        let mut types = Vec::new();

        while let Some((m, _)) = captures.next() {
            let mut type_name = None;
            let mut kind = String::new();
            let mut members = Vec::new();
            let mut line_start = 0;
            let mut type_start_byte = 0;
            let mut type_end_byte = 0;
            let mut type_node = None;

            for capture in m.captures() {
                let node = capture.node;
                let text = &source[node.byte_range()];
                let capture_name = queries.type_query.capture_names()[capture.index as usize];

                match capture_name {
                    "type_name" => {
                        type_name = Some(text.to_string());
                        line_start = node.start_position().row as u32 + 1;
                    }
                    "body" => {
                        members = self.parse_struct_members_from_node(node, source, language);
                    }
                    "struct" => {
                        kind = "struct".to_string();
                        type_start_byte = node.start_byte();
                        type_end_byte = node.end_byte();

                        type_node = Some(node);
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    "union" => {
                        kind = "union".to_string();
                        type_start_byte = node.start_byte();
                        type_end_byte = node.end_byte();

                        type_node = Some(node);
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    "enum" => {
                        kind = "enum".to_string();
                        type_start_byte = node.start_byte();
                        type_end_byte = node.end_byte();

                        type_node = Some(node);
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    "class" => {
                        kind = "class".to_string();
                        type_start_byte = node.start_byte();
                        type_end_byte = node.end_byte();

                        type_node = Some(node);
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    "opaque" => {
                        kind = "opaque".to_string();
                        type_start_byte = node.start_byte();
                        type_end_byte = node.end_byte();

                        type_node = Some(node);
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    "error" => {
                        kind = "error".to_string();
                        type_start_byte = node.start_byte();
                        type_end_byte = node.end_byte();

                        type_node = Some(node);
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    "type_alias" => {
                        kind = "type".to_string();
                        type_start_byte = node.start_byte();
                        type_end_byte = node.end_byte();

                        type_node = Some(node);
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    _ => {}
                }
            }

            if let Some(name) = type_name {
                // Extract complete type definition including top comments
                let complete_definition =
                    comments.with_definition(&source[type_start_byte..type_end_byte], line_start);

                // Extract types referenced by this type's members
                let referenced_types = self.extract_type_referenced_types(&members);

                let relative_path = self.make_relative_path(file_path, source_root);
                let type_info = TypeInfo {
                    name,
                    file_path: relative_path.clone(),
                    git_file_hash: git_hash.to_string(),
                    line_start,
                    kind,
                    size: None, // Tree-sitter can't calculate size
                    members,
                    definition: complete_definition,
                    types: if referenced_types.is_empty() {
                        None
                    } else {
                        Some(referenced_types)
                    },
                    // The same owner function that writes
                    // functions.qualifier: a method's qualifier joins this
                    // with the type's name.
                    qualifier: Self::owner_qualifier(language, type_node, source, &relative_path),
                };
                types.push(type_info);
            }
        }

        Ok(types)
    }

    fn extract_typedefs_as_typeinfo(
        &self,
        tree: &Tree,
        source: &str,
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
        language: Language,
    ) -> Result<Vec<TypeInfo>> {
        let typedef_query = self
            .get_queries(language)
            .typedef_query
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("No typedef query available for this language"))?;
        let relative_path = self.make_relative_path(file_path, source_root);

        let mut cursor = QueryCursor::new();
        let mut captures = cursor.captures(typedef_query, tree.root_node(), source.as_bytes());
        let mut typedef_types = Vec::new();

        while let Some((m, _)) = captures.next() {
            let mut typedef_name = None;
            let mut underlying_type = None;
            let mut line_start = 0;
            let mut typedef_start_byte = 0;
            let mut typedef_end_byte = 0;
            let mut typedef_node = None;
            let mut pointer_params: Option<String> = None;

            for capture in m.captures() {
                let node = capture.node;
                let text = &source[node.byte_range()];
                let capture_name = typedef_query.capture_names()[capture.index as usize];

                match capture_name {
                    "typedef_name" => {
                        typedef_name = Some(text.to_string());
                        line_start = node.start_position().row as u32 + 1;
                    }
                    "underlying_type" => {
                        underlying_type = Some(text.to_string());
                    }
                    // `typedef void (*bfa_isr_func_t)(struct bfa_s *)` aliases
                    // a function pointer, and the return type alone would read
                    // as an alias for `void`. Spell what it points at.
                    "pointer_params" => {
                        pointer_params = Some(collapse_whitespace(text));
                    }
                    "typedef" => {
                        typedef_node = Some(node);
                        typedef_start_byte = node.start_byte();
                        typedef_end_byte = node.end_byte();
                        if line_start == 0 {
                            line_start = node.start_position().row as u32 + 1;
                        }
                    }
                    _ => {}
                }
            }

            if let Some(name) = typedef_name {
                // Get the complete typedef definition
                let definition = &source[typedef_start_byte..typedef_end_byte];

                // What a function-pointer typedef aliases is a pointer to a
                // function, not the return type the grammar puts in `type`.
                let underlying_type = match pointer_params {
                    Some(params) => underlying_type
                        .map(|returns| format!("{returns} (*){params}"))
                        .or(Some(format!("(*){params}"))),
                    None => underlying_type,
                };

                // Create TypeInfo with kind="typedef"
                // Store underlying type info in the definition field
                let full_definition = if let Some(ref underlying) = underlying_type {
                    format!("// Underlying type: {underlying}\n{definition}")
                } else {
                    definition.to_string()
                };

                // Extract types referenced by this typedef (from the underlying type)
                let referenced_types = if let Some(ref underlying) = underlying_type {
                    if let Some(cleaned_type) = self.extract_type_name_from_declaration(underlying)
                    {
                        if !self.is_primitive_type(&cleaned_type) {
                            vec![cleaned_type]
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };

                let type_info = TypeInfo {
                    name,
                    file_path: relative_path.clone(),
                    git_file_hash: git_hash.to_string(),
                    line_start,
                    kind: "typedef".to_string(),
                    size: None,          // Typedefs don't have intrinsic size
                    members: Vec::new(), // Typedefs don't have members
                    definition: full_definition,
                    types: if referenced_types.is_empty() {
                        None
                    } else {
                        Some(referenced_types)
                    },
                    // C has no owners; a C++ alias is named where it sits,
                    // as a class is (`rad::arch`, `Box` for a member alias).
                    qualifier: Self::owner_qualifier(
                        language,
                        typedef_node,
                        source,
                        &relative_path,
                    ),
                };
                typedef_types.push(type_info);
            }
        }

        Ok(typedef_types)
    }

    fn extract_macros(
        &self,
        tree: &Tree,
        source: &str,
        file_path: &Path,
        git_hash: &str,
        source_root: Option<&Path>,
        language: Language,
    ) -> Result<ExtractedMacros> {
        // Macro bodies are re-parsed as C; one parser serves the whole file.
        let mut body_parser = tree_sitter::Parser::new();
        body_parser.set_language(&tree_sitter_c::LANGUAGE.into())?;
        let mut dispatch_sites: Vec<DispatchSite> = Vec::new();
        let mut registrations: Vec<Registration> = Vec::new();
        let mut argument_functions: Vec<ArgumentFunction> = Vec::new();
        let mut unresolved_edges: Vec<crate::types::UnresolvedEdge> = Vec::new();
        let queries = self.get_queries(language);
        let mut cursor = QueryCursor::new();
        // matches(), not captures(): a match arrives once with every capture
        // present. captures() yields the same match repeatedly as each
        // capture is found, and the early yields have no body yet.
        let mut matches = cursor.matches(&queries.macro_query, tree.root_node(), source.as_bytes());
        let mut macros = Vec::new();

        while let Some(m) = matches.next() {
            let mut body: Option<tree_sitter::Node> = None;
            let mut macro_name = None;
            let mut parameters = None;
            let mut definition = String::new();
            let mut line_start = 0;
            let mut is_function_like = false;
            let mut macro_node: Option<tree_sitter::Node> = None;

            for capture in m.captures() {
                let node = capture.node;
                let text = &source[node.byte_range()];
                let capture_name = queries.macro_query.capture_names()[capture.index as usize];

                match capture_name {
                    "macro_name" => {
                        macro_name = Some(text.to_string());
                        line_start = node.start_position().row as u32 + 1;
                    }
                    "parameters" => {
                        parameters = Some(self.parse_macro_parameters(text));
                        is_function_like = true;
                    }
                    "value" => body = Some(node),
                    "macro" | "function_macro" => {
                        definition = text.to_string();
                        macro_node = Some(node);
                        if capture_name == "function_macro" {
                            is_function_like = true;
                        }
                    }
                    _ => {}
                }
            }

            if let Some(name) = macro_name {
                // Extract calls and types from macro definition
                let facts = match body {
                    Some(body) => {
                        let mut facts = Self::macro_body_calls_and_types(
                            &mut body_parser,
                            queries,
                            &source[body.byte_range()],
                        );

                        // Positions come back relative to the body; place them
                        // in the file so a fact is where the macro is.
                        let body_start = body.start_byte();
                        let body_line = body.start_position().row as u32 + 1;
                        for site in &mut facts.sites {
                            site.byte_start += body_start;
                            site.line = body_line + site.line.saturating_sub(1);
                        }
                        // A macro's own parameter is not a function.
                        // `#define hypercall_update(hc) static_call_update(hv_hypercall, hc)`
                        // installs whatever a caller passes, and `hc` names
                        // that nowhere.
                        if let Some(names) = parameters.as_ref() {
                            facts.registrations.retain(|r| !names.contains(&r.target));
                            facts
                                .argument_functions
                                .retain(|a| !names.contains(&a.target));

                            // A macro that calls one of its own parameters
                            //
                            //     #define printk_index_wrap(_p_func, fmt, ...) \
                            //             _p_func(fmt, ##__VA_ARGS__)
                            //
                            // calls whatever its caller passed. Recording
                            // `_p_func` as the callee names a function that
                            // does not exist, and recording nothing says the
                            // macro calls only what is left. The edge is real
                            // and its other end is at the invocation site.
                            let called_parameters: Vec<String> = facts
                                .calls
                                .iter()
                                .filter(|call| names.contains(call))
                                .cloned()
                                .collect();
                            facts.calls.retain(|call| !names.contains(call));
                            for parameter in called_parameters {
                                let position = names
                                    .iter()
                                    .position(|name| *name == parameter)
                                    .unwrap_or(0);
                                unresolved_edges.push(crate::types::UnresolvedEdge {
                                    name: name.clone(),
                                    direction: "out".to_string(),
                                    kind: "c:macro_parameter_call".to_string(),
                                    evidence: format!("{parameter} (parameter {position})"),
                                    locations: vec![crate::types::EdgeLocation {
                                        role: "definition".to_string(),
                                        file_path: self.make_relative_path(file_path, source_root),
                                        line: body_line,
                                    }],
                                    file_path: self.make_relative_path(file_path, source_root),
                                    git_file_hash: git_hash.to_string(),
                                    line: body_line,
                                });
                            }
                        }
                        for registration in &mut facts.registrations {
                            registration.byte_start += body_start;
                            registration.line = body_line + registration.line.saturating_sub(1);
                        }
                        for argument in &mut facts.argument_functions {
                            argument.byte_start += body_start;
                            argument.line = body_line + argument.line.saturating_sub(1);
                        }

                        facts
                    }
                    None => MacroBodyFacts::default(),
                };
                let (macro_calls, macro_types) = (facts.calls, facts.types);

                let relative_path = self.make_relative_path(file_path, source_root);
                dispatch_sites.extend(
                    facts
                        .sites
                        .iter()
                        .map(|raw| raw.attribute(&name, &relative_path, git_hash)),
                );
                registrations.extend(
                    facts
                        .registrations
                        .iter()
                        .map(|raw| raw.attribute(&name, &relative_path, git_hash)),
                );
                argument_functions.extend(
                    facts
                        .argument_functions
                        .iter()
                        .map(|raw| raw.attribute(&name, &relative_path, git_hash)),
                );

                let macro_info = FunctionInfo::from_macro(MacroParams {
                    name,
                    file_path: self.make_relative_path(file_path, source_root),
                    git_file_hash: git_hash.to_string(),
                    line_start,
                    parameters: parameters.unwrap_or_default(),
                    definition,
                    calls: if macro_calls.is_empty() {
                        None
                    } else {
                        Some(macro_calls.into_iter().map(CallEdge::from).collect())
                    },
                    types: if macro_types.is_empty() {
                        None
                    } else {
                        Some(macro_types)
                    },
                    guard: macro_node.and_then(|node| Self::guard_of(node, source)),
                });

                // Function-like macros, and the object-like ones needed to
                // read a declaration. `} __packed;` and `} lru_gen;` parse
                // identically — a field_declaration with a field_identifier —
                // so the only way to tell an attribute from a member name is
                // to know what the identifier expands to, and that is written
                // in another file.
                let body_text = body.map(|b| &source[b.byte_range()]).unwrap_or("");
                if is_function_like || Self::expands_to_an_attribute(body_text) {
                    macros.push(macro_info);
                }
            }
        }

        Ok((
            macros,
            dispatch_sites,
            registrations,
            argument_functions,
            unresolved_edges,
        ))
    }

    /// Whether an object-like macro body is, or leads to, a compiler attribute.
    ///
    /// Kept wide on purpose. `__packed` states it outright, while
    /// `____cacheline_aligned_in_smp` expands to `____cacheline_aligned`,
    /// which states it, so an alias has to be kept to be followed later. The
    /// alias is one identifier; a body of anything else is not on the way to
    /// an attribute and is left out, which is what keeps this from meaning
    /// "every #define in the tree" — there are six million of those.
    fn expands_to_an_attribute(body: &str) -> bool {
        let body = body.trim();

        let is_identifier = || {
            let mut chars = body.chars();
            chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        };

        body.contains("__attribute__") || is_identifier()
    }

    fn parse_parameters_from_node(
        &self,
        node: tree_sitter::Node,
        source: &str,
    ) -> Vec<ParameterInfo> {
        if node.kind() == "parameters" {
            return Self::parse_zig_parameters(node, source);
        }

        let mut parameters = Vec::new();

        // Walk through the parameter_list node to find parameter children.
        // tree-sitter-cpp spells a defaulted parameter
        // (`int x = 0`) as optional_parameter_declaration and a pack
        // (`Args... args`) as variadic_parameter_declaration: only plain
        // parameter_declaration would drop both, leaving a ghost
        // declaration beside every defaulted body and wrong parameter
        // data. The default value is not part of the type, and the pack
        // keeps its `...` through the declarator, so every kind reads
        // through the same single-parameter reader.
        let mut saw_parameter = false;
        let mut cursor = node.walk();

        if cursor.goto_first_child() {
            loop {
                let current_node = cursor.node();

                // Look for parameter nodes of every kind the grammar has
                if matches!(
                    current_node.kind(),
                    "parameter_declaration"
                        | "optional_parameter_declaration"
                        | "variadic_parameter_declaration"
                ) {
                    saw_parameter = true;
                    let param_info = self.parse_single_parameter(current_node, source);
                    if let Some(param) = param_info {
                        parameters.push(param);
                    }
                }

                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }

        // If no parameter node was found through normal parsing, try the
        // alternative approach. A list the tree parsed keeps what the
        // tree said even when every parameter carries a default: the
        // text fallback would re-read `int x = 0` as a type of `int x =`
        // with a name of `0`.
        if !saw_parameter {
            parameters = self.parse_parameters_alternative(node, source);
        }

        parameters
    }

    /// Alternative parameter parsing for complex function signatures
    fn parse_parameters_alternative(
        &self,
        node: tree_sitter::Node,
        source: &str,
    ) -> Vec<ParameterInfo> {
        let mut parameters = Vec::new();
        let text = &source[node.byte_range()];

        // Remove newlines and normalize whitespace for easier parsing
        let normalized = text.replace(['\n', '\t'], " ");
        let normalized = Regex::new(r"\s+").unwrap().replace_all(&normalized, " ");

        // Split by commas but be careful about nested parentheses
        let param_parts = self.split_parameters(&normalized);

        for part in param_parts {
            let part = part.trim();
            if part.is_empty() || part == "void" {
                continue;
            }

            // Try to extract parameter name and type
            if let Some((type_name, param_name)) = self.extract_param_type_and_name(part) {
                parameters.push(ParameterInfo {
                    name: param_name,
                    type_name,
                    type_file_path: None,
                    type_git_file_hash: None,
                });
            }
        }

        parameters
    }

    /// Split parameter list by commas, being careful about nested structures
    fn split_parameters(&self, text: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut paren_depth = 0;
        let mut in_params = false;

        for ch in text.chars() {
            match ch {
                '(' => {
                    if !in_params {
                        in_params = true;
                        continue;
                    }
                    paren_depth += 1;
                    current.push(ch);
                }
                ')' => {
                    if paren_depth == 0 {
                        if !current.trim().is_empty() {
                            parts.push(current.trim().to_string());
                        }
                        break;
                    }
                    paren_depth -= 1;
                    current.push(ch);
                }
                ',' => {
                    if paren_depth == 0 && in_params {
                        parts.push(current.trim().to_string());
                        current.clear();
                    } else {
                        current.push(ch);
                    }
                }
                _ => {
                    if in_params {
                        current.push(ch);
                    }
                }
            }
        }

        parts
    }

    /// Extract parameter type and name from a parameter string
    fn extract_param_type_and_name(&self, param: &str) -> Option<(String, String)> {
        let param = param.trim();

        // Handle function pointers and complex cases later, for now focus on simple cases
        let words: Vec<&str> = param.split_whitespace().collect();
        if words.is_empty() {
            return None;
        }

        // Last word is usually the parameter name
        let param_name = words.last()?.trim_start_matches('*').to_string();

        // Everything else is the type
        let mut type_parts = words[..words.len() - 1].to_vec();

        // Count asterisks in the parameter name position to add to type
        let asterisks = words.last()?.chars().take_while(|&c| c == '*').count();
        if asterisks > 0 {
            type_parts.extend(std::iter::repeat_n("*", asterisks));
        }

        if type_parts.is_empty() {
            return None;
        }

        let type_name = type_parts.join(" ");

        Some((type_name, param_name))
    }

    fn parse_single_parameter(
        &self,
        node: tree_sitter::Node,
        source: &str,
    ) -> Option<ParameterInfo> {
        let type_node = node.child_by_field_name("type")?;
        let base_type = Self::render_declaration_type(node, type_node, source);

        let (name, shape) = match node.child_by_field_name("declarator") {
            Some(declarator) => match Self::innermost_declarator_name(declarator) {
                Some(name_node) => (
                    source[name_node.byte_range()].to_string(),
                    Self::abstract_declarator(declarator, name_node, source),
                ),
                // An abstract declarator names nothing: `int (*)(void)`, `char *`.
                None => (
                    String::new(),
                    collapse_whitespace(&source[declarator.byte_range()]),
                ),
            },
            None => (String::new(), String::new()),
        };

        let type_name = if shape.is_empty() {
            base_type
        } else {
            format!("{base_type} {shape}")
        };

        Some(ParameterInfo {
            name,
            type_name,
            type_file_path: None, // resolved later in the type resolution phase
            type_git_file_hash: None, // resolved later in the type resolution phase
        })
    }

    /// Where the next definition begins, which bounds how far a broken body
    /// may be read. Without a bound, a body holding an unbalanced brace inside
    /// a conditional would swallow the rest of the file. `usize::MAX` means no
    /// definition follows; the caller clamps to the source's length.
    fn next_definition_start(node: tree_sitter::Node) -> usize {
        let mut sibling = node.next_sibling();
        while let Some(current) = sibling {
            if current.kind() == "function_definition" {
                return current.start_byte();
            }
            sibling = current.next_sibling();
        }
        usize::MAX
    }

    /// Read one function match the way the loop always has; `None` when the
    /// match names no function.
    fn parse_function_match<'a>(
        &self,
        ctx: &ExtractionContext<'a>,
        queries: &LanguageQueries,
        m: &tree_sitter::QueryMatch<'_, 'a>,
    ) -> Option<ParsedFunction<'a>> {
        let mut function_name = None;
        let mut return_type = None;
        let mut parameters = Vec::new();
        let mut line_start = 0;
        let mut line_end = 0;
        let mut function_start_byte = 0;
        let mut function_end_byte = 0;
        let mut body_start_byte = 0;
        let mut function_node = None;
        // A declaration has no definition node, but sits under an arm
        // all the same; without it a declaration and the definition it
        // announces under one `#ifdef` read as two configurations.
        let mut declaration_node = None;

        for capture in m.captures() {
            let node = capture.node;
            let text = &ctx.source[node.byte_range()];
            let capture_name = queries.function_query.capture_names()[capture.index as usize];

            match capture_name {
                "function_name" => {
                    let mut text = text.to_string();
                    if ctx.language == Language::Cpp && node.kind() == "operator_cast" {
                        // A conversion spells its target with its
                        // parameters (`operator bool() const`), and no
                        // `operator_name` exists to capture instead: the
                        // name keeps the target only, the way
                        // `operator==` keeps its spelling.
                        if let Some(index) = text.find('(') {
                            text.truncate(index);
                            text = text.trim_end().to_string();
                        }
                    }
                    function_name = Some(text);
                    line_start = node.start_position().row as u32 + 1;
                }
                "return_type" => {
                    return_type = Some(text.to_string());
                }
                "parameters" => {
                    parameters = self.parse_parameters_from_node(node, ctx.source);
                    if let Some(ref name) = function_name {
                        if name == "btrfs_lookup_inode" {
                            tracing::debug!(
                                "{}: parameters capture matched, parsed {} params",
                                name,
                                parameters.len()
                            );
                        }
                    }
                }
                "body" => {
                    line_end = node.end_position().row as u32 + 1;
                    body_start_byte = node.start_byte();
                }
                "function" | "function_ptr" | "function_ptr2" => {
                    // All function types with bodies - process fully
                    function_start_byte = node.start_byte();
                    function_end_byte = node.end_byte();
                    function_node = Some(node);
                    if line_end == 0 {
                        line_end = node.end_position().row as u32 + 1;
                    }
                    if line_start == 0 {
                        line_start = node.start_position().row as u32 + 1;
                    }

                    // Extract return type from the full function text if not already captured
                    if return_type.is_none() {
                        return_type = Some(self.extract_return_type_from_function(
                            node,
                            ctx.source,
                            &function_name,
                        ));
                    }
                }
                "declaration" if function_start_byte == 0 => {
                    // Function declaration without body - skip call/type extraction
                    // Set minimal bounds for declaration-only functions
                    declaration_node = Some(node);
                    function_start_byte = node.start_byte();
                    function_end_byte = node.end_byte();
                    if line_end == 0 {
                        line_end = node.end_position().row as u32 + 1;
                    }
                    if line_start == 0 {
                        line_start = node.start_position().row as u32 + 1;
                    }
                }
                _ => {}
            }
        }

        let mut name = function_name?;
        // C++ spells the owner in the declarator (`ns::Box::get`):
        // the name column keeps the bare name, and the scope moves
        // to the qualifier. The return type was already read against
        // the qualified spelling above, which is what places it.
        if ctx.language == Language::Cpp {
            if let Some((_, bare)) = name.rsplit_once("::") {
                name = bare.to_string();
            }
        }
        // Track which capture patterns were matched to determine if function has body
        let mut matched_patterns = std::collections::HashSet::new();
        for capture in m.captures() {
            let capture_name = queries.function_query.capture_names()[capture.index as usize];
            matched_patterns.insert(capture_name.to_string());
        }

        // Fallback parameter extraction if TreeSitter query didn't capture them
        if parameters.is_empty() && !matched_patterns.contains("parameters") {
            // Try to manually find parameter_list nodes in the function AST
            for capture in m.captures() {
                let node = capture.node;
                if self.try_extract_parameters_from_node(node, ctx.source, &mut parameters) {
                    if name == "btrfs_lookup_inode" {
                        tracing::debug!(
                            "{}: Fallback parameter extraction found {} params",
                            name,
                            parameters.len()
                        );
                    }
                    break;
                }
            }
        }

        // Determine if this function has a body based on matched patterns
        let has_body = matched_patterns.contains("body")
            || matched_patterns.contains("function")
            || matched_patterns.contains("function_ptr")
            || matched_patterns.contains("function_ptr2");

        Some(ParsedFunction {
            name,
            return_type,
            parameters,
            line_start,
            line_end,
            function_start_byte,
            function_end_byte,
            body_start_byte,
            function_node,
            declaration_node,
            has_body,
        })
    }

    /// The closing brace of the block opening at `open`, found by counting
    /// braces rather than by asking the parser, which is the point: the parser
    /// is what gave up.
    ///
    /// A declaration built by a macro -- `TRAILING_OVERLAP(...) x = {...};` --
    /// is not parseable C, so the grammar ends the function at that line and
    /// makes the remaining statements children of the translation unit. The
    /// function then records the calls above the break and none below it, and
    /// says nothing about the difference. 1,176 statements across the tree sit
    /// at file scope this way, holding 687 call sites, 451 of them outside
    /// tools/.
    ///
    /// Strings, character literals and comments are skipped, since a brace
    /// inside any of them is text rather than structure.
    fn body_end_by_braces(source: &str, open: usize, limit: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        if bytes.get(open) != Some(&b'{') {
            return None;
        }
        let end = limit.min(bytes.len());
        let mut depth = 0usize;
        let mut index = open;
        while index < end {
            match bytes[index] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(index + 1);
                    }
                }
                b'"' | b'\'' => {
                    let quote = bytes[index];
                    index += 1;
                    while index < end && bytes[index] != quote {
                        index += if bytes[index] == b'\\' { 2 } else { 1 };
                    }
                }
                b'/' if bytes.get(index + 1) == Some(&b'/') => {
                    while index < end && bytes[index] != b'\n' {
                        index += 1;
                    }
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    index += 2;
                    while index + 1 < end && !(bytes[index] == b'*' && bytes[index + 1] == b'/') {
                        index += 1;
                    }
                    index += 1;
                }
                _ => {}
            }
            index += 1;
        }
        None
    }

    /// A preprocessor conditional does not nest what it holds: a definition
    /// inside `#ifdef` belongs to the scope the `#ifdef` itself sits in.
    ///
    /// Every walk over a scope has to look through these nodes, and each one
    /// that decided so for itself spelled the set differently. Two listed four
    /// kinds by name and so dropped everything under `#elifdef` and
    /// `#elifndef`; a third matched every `preproc_` node. Three copies cost
    /// 345 initcalls, 16,223 `dev_dbg` call sites and 213 syscall bodies
    /// before this was one definition.
    fn is_conditional_group(kind: &str) -> bool {
        kind.starts_with("preproc_if") || kind.starts_with("preproc_el")
    }

    /// The configuration under which a definition exists: the condition of
    /// every conditional arm enclosing it, outermost first, joined by `&&`.
    /// `None` where no conditional encloses it, which is most definitions.
    ///
    /// `include/linux/sched.h` defines `_cond_resched()` four times, one per
    /// configuration, and the index keeps whichever the collapse prefers --
    /// `return 0;` -- so every route that does something is invisible and the
    /// query reports a clean dead end. Telling the four apart starts with
    /// being able to say which is which.
    ///
    /// The arms of one conditional are not siblings in this grammar: an
    /// `#elif` and an `#else` are children of the `#if` they belong to. So an
    /// arm's condition is its own **plus the negation of the arm above it**,
    /// which is what the measurement that missed this got wrong -- requiring
    /// the chains of two definitions to diverge reported 493 collapsed names
    /// instead of 9,778, and missed `_cond_resched` itself.
    fn guard_of(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut terms: Vec<String> = Vec::new();
        let mut child = node;
        let mut parent = node.parent();

        while let Some(current) = parent {
            if let Some(condition) = Self::arm_condition(current, source) {
                if !Self::is_include_guard(current, source) {
                    let term = crate::guard::as_conjunct(&condition);
                    // Reached through the arm below this one: the condition
                    // that got us here is that this one did not hold.
                    let via_alternative = current
                        .child_by_field_name("alternative")
                        .is_some_and(|alternative| alternative.id() == child.id());
                    terms.push(if via_alternative {
                        crate::guard::negate_term(&term)
                    } else {
                        term
                    });
                }
            }
            child = current;
            parent = current.parent();
        }

        if terms.is_empty() {
            return None;
        }
        terms.reverse();
        Some(terms.join(" && "))
    }

    /// Whether one node holds another: the arm a definition sits in is the
    /// child whose byte range covers it.
    fn holds(ancestor: tree_sitter::Node, node: tree_sitter::Node) -> bool {
        ancestor.start_byte() <= node.start_byte() && node.end_byte() <= ancestor.end_byte()
    }

    /// The `#[cfg]` predicates holding at a Rust definition, outermost
    /// first, as written: `cfg(unix)`. Attributes attach to the item below
    /// them, so each level reads its own preceding siblings, and an
    /// enclosing item lends its predicates to everything inside it.
    ///
    /// Only `cfg` guards the item; `cfg_attr` lends an attribute or not but
    /// compiles the item either way. Opaque to the compatibility filter,
    /// which reads C-preprocessor CONFIG spellings only: a cfg predicate
    /// contributes no facts, so it never filters -- survival is the merge
    /// key's job now. A C/C++ guard naming CONFIG_* does filter.
    fn rust_cfg_guard(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut terms = Vec::new();
        let mut current = node;
        loop {
            let mut sibling = current.prev_sibling();
            while let Some(candidate) = sibling {
                match candidate.kind() {
                    "attribute_item" => {
                        if let Some(predicate) = Self::cfg_predicate(candidate, source) {
                            terms.push(predicate);
                        }
                    }
                    "line_comment" | "block_comment" => {}
                    _ => break,
                }
                sibling = candidate.prev_sibling();
            }
            let Some(parent) = current.parent() else {
                break;
            };
            current = parent;
        }
        if terms.is_empty() {
            return None;
        }
        terms.reverse();
        Some(terms.join(" && "))
    }

    /// The predicate of one `#[cfg(...)]` attribute: `cfg(unix)` for
    /// `#[cfg(unix)]`. `None` for anything else, including documentation
    /// and `cfg_attr`, which compile the item either way.
    fn cfg_predicate(attribute: tree_sitter::Node, source: &str) -> Option<String> {
        let inner = attribute.named_child(0)?;
        if inner.kind() != "attribute" {
            return None;
        }
        let head = inner.named_child(0)?;
        if head.kind() != "identifier" {
            return None;
        }
        if head.utf8_text(source.as_bytes()).ok()? != "cfg" {
            return None;
        }
        let arguments = inner.child_by_field_name("arguments")?;
        let text = arguments.utf8_text(source.as_bytes()).ok()?;
        Some(format!("cfg{}", Self::one_line(text)))
    }

    /// The conditions holding at a Python definition, outermost first, as
    /// written: `TYPE_CHECKING` for the `if` arm, `not (TYPE_CHECKING)` for
    /// the `else` arm, `try` and `except ImportError` for `try`/`except`.
    /// Opaque: never evaluated, so it never filters.
    fn python_guard(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut terms = Vec::new();
        let mut child = node;
        let mut parent = node.parent();
        while let Some(current) = parent {
            match current.kind() {
                "if_statement" => {
                    let condition = current.child_by_field_name("condition")?;
                    let text = Self::one_line(condition.utf8_text(source.as_bytes()).ok()?);
                    let via_alternative = current
                        .child_by_field_name("alternative")
                        .is_some_and(|alternative| Self::holds(alternative, child));
                    terms.push(if via_alternative {
                        format!("not ({text})")
                    } else {
                        text
                    });
                }
                "try_statement" => {
                    terms.push(Self::python_try_arm(current, child, source));
                }
                _ => {}
            }
            child = current;
            parent = current.parent();
        }
        if terms.is_empty() {
            return None;
        }
        terms.reverse();
        Some(terms.join(" && "))
    }

    /// Which arm of a `try` a definition sits in: `try` for the body,
    /// `except ImportError` for a handler, `else` and `finally` for those.
    fn python_try_arm(
        statement: tree_sitter::Node,
        child: tree_sitter::Node,
        source: &str,
    ) -> String {
        if statement
            .child_by_field_name("body")
            .is_some_and(|body| Self::holds(body, child))
        {
            return "try".to_string();
        }
        let mut cursor = statement.walk();
        for branch in statement.named_children(&mut cursor) {
            if !Self::holds(branch, child) {
                continue;
            }
            return match branch.kind() {
                "except_clause" => {
                    let mut arm = "except".to_string();
                    if let Some(value) = branch.child_by_field_name("value") {
                        if let Ok(text) = value.utf8_text(source.as_bytes()) {
                            arm.push(' ');
                            arm.push_str(&Self::one_line(text));
                        }
                    }
                    arm
                }
                "else_clause" => "else".to_string(),
                "finally_clause" => "finally".to_string(),
                _ => "try".to_string(),
            };
        }
        "try".to_string()
    }

    /// The conditions holding at a Zig definition, outermost first, as
    /// written: `comptime x == 1` for the `if` arm, `not (comptime x == 1)`
    /// for the `else` arm. Opaque: never evaluated, so it never filters.
    fn zig_guard(node: tree_sitter::Node, source: &str) -> Option<String> {
        let mut terms = Vec::new();
        let mut child = node;
        let mut parent = node.parent();
        while let Some(current) = parent {
            if matches!(current.kind(), "if_expression" | "if_statement") {
                let condition = current
                    .child_by_field_name("condition")
                    .and_then(|condition| condition.utf8_text(source.as_bytes()).ok())
                    .map(Self::one_line)
                    .unwrap_or_default();
                // The first non-condition branch is the consequent;
                // anything after it is the alternative.
                let mut order = current.walk();
                let in_first = current
                    .named_children(&mut order)
                    .find(|branch| {
                        current
                            .child_by_field_name("condition")
                            .is_none_or(|condition| condition.id() != branch.id())
                    })
                    .is_some_and(|first| Self::holds(first, child));
                terms.push(if in_first {
                    condition
                } else {
                    format!("not ({condition})")
                });
            }
            child = current;
            parent = current.parent();
        }
        if terms.is_empty() {
            return None;
        }
        terms.reverse();
        Some(terms.join(" && "))
    }

    /// Whether a conditional is the header's include guard: an `#ifndef X`
    /// (or `#if !defined(X)`) whose first line is `#define X`, with no
    /// `#else`, wrapping everything else in the file.
    ///
    /// Every definition in a header sits under it, so it tells no two of
    /// them apart and holds in every build that reads the header; carried
    /// into the guard it is noise on every row, and it makes two independent
    /// `#if`s look as if they shared a conditional. Anything less than the
    /// whole-file wrapper is a real condition: `#ifndef MODE` / `#define
    /// MODE` / ... / `#else` picks between two definitions, and dropping it
    /// would merge them.
    fn is_include_guard(node: tree_sitter::Node, source: &str) -> bool {
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.kind() != "translation_unit" || node.child_by_field_name("alternative").is_some()
        {
            return false;
        }
        let text = |n: tree_sitter::Node| n.utf8_text(source.as_bytes()).ok().map(str::to_string);
        let guarded_name = match node.kind() {
            "preproc_ifdef" => {
                let is_ifndef = node
                    .child(0)
                    .and_then(|directive| directive.utf8_text(source.as_bytes()).ok())
                    .is_some_and(|directive| directive.ends_with("ndef"));
                if !is_ifndef {
                    return false;
                }
                node.child_by_field_name("name").and_then(text)
            }
            "preproc_if" => node
                .child_by_field_name("condition")
                .and_then(text)
                .map(|condition| Self::one_line(&condition))
                .and_then(|condition| {
                    let inner = condition.strip_prefix('!')?.trim();
                    let name = inner
                        .strip_prefix("defined(")
                        .and_then(|rest| rest.strip_suffix(')'))
                        .or_else(|| inner.strip_prefix("defined "))?
                        .trim();
                    crate::guard::is_atom(name).then(|| name.to_string())
                }),
            _ => None,
        };
        let Some(guarded_name) = guarded_name else {
            return false;
        };

        // The wrapper is the file's only top-level construct.
        let mut top = parent.walk();
        let alone = parent
            .named_children(&mut top)
            .filter(|named| named.kind() != "comment")
            .all(|named| named.id() == node.id());
        if !alone {
            return false;
        }

        let skip: Vec<usize> = ["name", "condition"]
            .iter()
            .filter_map(|field| node.child_by_field_name(field).map(|n| n.id()))
            .collect();
        let mut cursor = node.walk();
        let first = node
            .named_children(&mut cursor)
            .find(|named| !skip.contains(&named.id()) && named.kind() != "comment");
        first.is_some_and(|define| {
            define.kind() == "preproc_def"
                && define.child_by_field_name("name").and_then(text).as_deref()
                    == Some(guarded_name.as_str())
        })
    }

    /// The condition a conditional node asserts, as the file writes it, with
    /// line continuations and runs of whitespace collapsed so that one arm
    /// reads as one predicate. `#else` asserts nothing of its own; what it
    /// means is the negation of the arm above, which its parent supplies.
    fn arm_condition(node: tree_sitter::Node, source: &str) -> Option<String> {
        let text_of = |field: &str| {
            node.child_by_field_name(field)
                .and_then(|child| child.utf8_text(source.as_bytes()).ok())
                .map(Self::one_line)
        };

        match node.kind() {
            "preproc_if" | "preproc_elif" => text_of("condition"),
            "preproc_ifdef" | "preproc_elifdef" => {
                let name = text_of("name")?;
                // One node kind spells both `#ifdef` and `#ifndef`; the
                // directive itself is the only thing that says which.
                let negated = node
                    .child(0)
                    .and_then(|directive| directive.utf8_text(source.as_bytes()).ok())
                    .is_some_and(|directive| directive.ends_with("ndef"));
                Some(if negated {
                    format!("!defined({name})")
                } else {
                    format!("defined({name})")
                })
            }
            _ => None,
        }
    }

    /// The entity owning a Rust definition: the module path plus every
    /// enclosing item, outermost first.
    ///
    /// `fn new` in `impl Arc<T>` in `mod sync` in `sync/arc.rs` is
    /// `sync::arc::sync::Arc`, and the ten of them in one file are ten rows,
    /// not one row the length comparison prefers. The module half comes from
    /// the file path plus inline `mod`s; the owner half from the enclosing
    /// `impl` or `trait`; a function declared inside another function adds
    /// the outer one. `None` where the name stands alone: a free function in
    /// a file with no path to name, which in practice is only a snippet with
    /// no file.
    fn rust_owner_qualifier(
        node: tree_sitter::Node,
        source: &str,
        file_path: &str,
    ) -> Option<String> {
        let text_of = |node: tree_sitter::Node| {
            node.child_by_field_name("name")
                .and_then(|name| name.utf8_text(source.as_bytes()).ok())
                .map(str::to_string)
        };
        let mut segments: Vec<String> = Vec::new();
        let mut parent = node.parent();
        while let Some(current) = parent {
            let segment = match current.kind() {
                "mod_item" | "trait_item" | "function_item" => text_of(current),
                "impl_item" => Self::impl_owner(current, source),
                _ => None,
            };
            segments.extend(segment);
            parent = current.parent();
        }
        segments.reverse();
        let mut qualified = Self::rust_module_of(file_path);
        qualified.extend(segments);
        if qualified.is_empty() {
            return None;
        }
        Some(qualified.join("::"))
    }

    /// The module a file's items live in: its path with `/` as `::` and the
    /// `.rs` gone, so `sync/arc.rs` is `sync::arc`.
    ///
    /// A trailing `mod` collapses: `sync/mod.rs` IS module `sync`, by the
    /// language's own rule, and storing `sync::mod` would coin a module no
    /// path in the tree can spell. `lib.rs` and `main.rs` are kept as
    /// written: their module is the crate, whose name no file states.
    ///
    /// A file pulled in through `#[path = "..."]` keeps its path-derived
    /// module: the attribute sits on the `mod` declaration in another file,
    /// where this file's parse cannot see it. Qualified matching is by
    /// suffix, so the true path still matches on its tail.
    fn rust_module_of(file_path: &str) -> Vec<String> {
        let without_extension = file_path.strip_suffix(".rs").unwrap_or(file_path);
        let mut segments: Vec<String> = without_extension
            .split('/')
            .filter(|segment| !segment.is_empty() && *segment != ".")
            .map(str::to_string)
            .collect();
        if segments.last().is_some_and(|last| last == "mod") {
            segments.pop();
        }
        segments
    }

    /// The owner an `impl` block lends the methods inside it: the full type
    /// text for an inherent impl, `<Type as Trait<Args>>` for a trait impl.
    ///
    /// This is identity, not dispatch, so it shares nothing with
    /// `rust_type_name`: that sees through `Arc` to `T` because a call
    /// through a smart pointer dispatches on what it holds, but `Arc::new`
    /// and `UniqueArc::new` are two methods and keyed on `T` they are one
    /// row. The type keeps its full text, arguments included: `Split<&T>`
    /// is not `Split<&mut T>`, and zerocopy, auxiliary, and regulator all
    /// split inherent impls by concrete arguments. Dropping them collapsed
    /// fourteen rows on the kernel tree. A call site writes the bare path,
    /// and qualified matching strips arguments for a query that spells
    /// none, so `Split::m` still finds every instantiation.
    fn impl_owner(impl_node: tree_sitter::Node, source: &str) -> Option<String> {
        let self_type = impl_node.child_by_field_name("type")?;
        let text_of = |node: tree_sitter::Node| {
            node.utf8_text(source.as_bytes())
                .ok()
                .map(Self::one_line_type)
        };
        match impl_node.child_by_field_name("trait") {
            Some(trait_node) => Some(format!(
                "<{} as {}>",
                text_of(self_type)?,
                text_of(trait_node)?
            )),
            None => text_of(self_type),
        }
    }

    /// The entity owning a C++ definition: every enclosing namespace and
    /// class, outermost first, in the file's own spelling.
    ///
    /// Out-of-line definitions take their scope from the qualified-id:
    /// `int ns::Box::get()` is owned by `ns::Box`, not by the namespace the
    /// definition happens to sit in. A scope the enclosing namespaces
    /// already spell is not spelled twice. An explicit specialisation keeps
    /// its arguments (`ns::Box<int>`), while a primary template's own
    /// parameters are stripped, so the out-of-line definition shares its key
    /// with the in-class declaration and folds into it.
    ///
    /// `None` where the name stands alone: a free function with no
    /// namespace around it.
    fn cpp_owner_qualifier(defined_at: tree_sitter::Node, source: &str) -> Option<String> {
        if let Some((_, scope)) = Self::cpp_qualified_scope(defined_at, source) {
            let params = Self::cpp_template_params(defined_at, source);
            let stripped: Vec<String> = scope
                .iter()
                .map(|segment| Self::cpp_strip_primary_args(segment, &params))
                .collect();
            let mut qualified = Self::cpp_enclosing_scope(defined_at, source);
            // A redundant qualification restates the enclosing namespaces;
            // spelling them twice would coin an owner nothing writes.
            if stripped.len() >= qualified.len() && stripped[..qualified.len()] == qualified[..] {
                qualified = stripped;
            } else {
                qualified.extend(stripped);
            }
            if qualified.is_empty() {
                return None;
            }
            return Some(qualified.join("::"));
        }
        let qualified = Self::cpp_enclosing_scope(defined_at, source);
        if qualified.is_empty() {
            return None;
        }
        Some(qualified.join("::"))
    }

    /// The bare name and the spelled scope of a C++ declarator: `get` and
    /// `ns::Box` for `int ns::Box::get()`. `None` where the declarator names
    /// no scope, which is every in-class and file-scope definition.
    fn cpp_qualified_scope(
        defined_at: tree_sitter::Node,
        source: &str,
    ) -> Option<(String, Vec<CppScopeSegment>)> {
        let mut declarator = defined_at.child_by_field_name("declarator")?;
        loop {
            match declarator.kind() {
                "function_declarator" => {
                    declarator = declarator.child_by_field_name("declarator")?;
                }
                "pointer_declarator"
                | "reference_declarator"
                | "parenthesized_declarator"
                | "attributed_declarator" => {
                    // A reference hangs its function off no `declarator`
                    // field (`S &self()`), so the positional child is the
                    // fallback where the field is absent.
                    declarator = declarator
                        .child_by_field_name("declarator")
                        .or_else(|| declarator.named_child(0))?;
                }
                _ => break,
            }
        }
        if declarator.kind() != "qualified_identifier" {
            return None;
        }
        // The scope nests outward: `a::b::C::m` is scope `a` of scope `b` of
        // scope `C` of `m`, so the walk collects outermost first already.
        let mut segments = Vec::new();
        let mut current = declarator;
        loop {
            let scope = current.child_by_field_name("scope")?;
            segments.push(Self::cpp_scope_segment(scope, source));
            let name = current.child_by_field_name("name")?;
            if name.kind() == "qualified_identifier" {
                current = name;
            } else {
                let bare = name.utf8_text(source.as_bytes()).ok()?.to_string();
                return Some((bare, segments));
            }
        }
    }

    /// One step of a spelled C++ scope: a plain name, or a template with its
    /// arguments as written, for the primary-template strip to decide on.
    fn cpp_scope_segment(node: tree_sitter::Node, source: &str) -> CppScopeSegment {
        if node.kind() == "template_type" {
            let name = node
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(source.as_bytes()).ok())
                .unwrap_or_default()
                .to_string();
            let arguments = node
                .child_by_field_name("arguments")
                .map(|arguments| {
                    let mut cursor = arguments.walk();
                    arguments
                        .named_children(&mut cursor)
                        .filter_map(|argument| {
                            argument
                                .utf8_text(source.as_bytes())
                                .ok()
                                .map(str::to_string)
                        })
                        .collect()
                })
                .unwrap_or_default();
            return CppScopeSegment::Template { name, arguments };
        }
        CppScopeSegment::Plain(
            node.utf8_text(source.as_bytes())
                .ok()
                .map(Self::one_line_type)
                .unwrap_or_default(),
        )
    }

    /// The template parameters a C++ definition is written under: every
    /// enclosing `template<...>` head's declared names, outermost first.
    fn cpp_template_params(defined_at: tree_sitter::Node, source: &str) -> Vec<String> {
        let mut params = Vec::new();
        let mut parent = defined_at.parent();
        while let Some(current) = parent {
            if current.kind() == "template_declaration" {
                if let Some(list) = current.child_by_field_name("parameters") {
                    let mut cursor = list.walk();
                    for parameter in list.named_children(&mut cursor) {
                        if parameter.kind() == "template_parameter_list" {
                            continue;
                        }
                        if let Some(name) = Self::cpp_parameter_name(parameter, source) {
                            params.push(name);
                        }
                    }
                }
            }
            parent = current.parent();
        }
        params
    }

    /// The name a template parameter declares: `T` in `typename T`, `N` in
    /// `int N`, `Args` in `typename... Args`. A use of another name in a
    /// default or a bound declares nothing, so only the declared position
    /// is read.
    fn cpp_parameter_name(node: tree_sitter::Node, source: &str) -> Option<String> {
        if matches!(node.kind(), "type_identifier" | "identifier") {
            return node.utf8_text(source.as_bytes()).ok().map(str::to_string);
        }
        if matches!(
            node.kind(),
            "type_parameter_declaration" | "variadic_type_parameter_declaration"
        ) {
            let mut cursor = node.walk();
            return node
                .named_children(&mut cursor)
                .find(|child| matches!(child.kind(), "type_identifier" | "identifier"))
                .and_then(|child| child.utf8_text(source.as_bytes()).ok())
                .map(str::to_string);
        }
        if node.kind() == "parameter_declaration" {
            let declarator = node.child_by_field_name("declarator")?;
            return Self::cpp_parameter_name(declarator, source);
        }
        None
    }

    /// Strip a primary template's own parameters from a scope segment:
    /// `Box<T>` under `template<typename T>` is `Box`, while `Box<int>`
    /// stays. The arguments must name the enclosing parameters in order;
    /// anything else is a specialisation and keeps its spelling.
    fn cpp_strip_primary_args(segment: &CppScopeSegment, params: &[String]) -> String {
        match segment {
            CppScopeSegment::Plain(name) => name.clone(),
            CppScopeSegment::Template { name, arguments } => {
                let bare: Vec<&str> = arguments
                    .iter()
                    .map(|argument| {
                        argument
                            .trim()
                            .strip_suffix("...")
                            .unwrap_or(argument.trim())
                    })
                    .collect();
                let is_primary = !params.is_empty()
                    && bare.len() == params.len()
                    && bare
                        .iter()
                        .zip(params.iter())
                        .all(|(argument, param)| *argument == param);
                if is_primary {
                    name.clone()
                } else {
                    format!("{name}<{}>", arguments.join(", "))
                }
            }
        }
    }

    /// True where a C++ declaration spells the method virtual: a `virtual`
    /// keyword on the declaration, or an `override` or `final` specifier
    /// on its declarator. Only the declaration's own spelling counts:
    /// virtual-ness inherited from a base method is derived at query time,
    /// since extraction reads one file at a time and a stored inherited
    /// bit would go stale when only the base's file is re-read.
    fn cpp_declares_virtual(defined_at: tree_sitter::Node) -> bool {
        let mut stack = vec![defined_at];
        while let Some(node) = stack.pop() {
            // A body cannot spell virtual-ness; only the head decides.
            if node.kind() == "compound_statement" || node.kind() == "try_statement" {
                continue;
            }
            if node.kind() == "virtual" || node.kind() == "virtual_specifier" {
                return true;
            }
            let mut cursor = node.walk();
            stack.extend(node.children(&mut cursor));
        }
        false
    }

    /// The method's trailing qualifiers as written: the cv-qualifiers
    /// (`const`, `volatile`) and the ref-qualifier (`&`, `&&`) hanging
    /// off the declarator, canonicalised to cv-then-ref order
    /// (`"const volatile &&"`). `Some("")` where the method spells none.
    /// `None` where no function declarator is found; the join treats a
    /// null qualifier as matching nothing, so such a row never expands.
    ///
    /// Only the declarator's own children count: parameter qualifiers
    /// live under the parameter list, and `virtual`/`override`/`final`
    /// spell virtual-ness, not identity.
    fn cpp_method_qualifiers(defined_at: tree_sitter::Node, source: &str) -> Option<String> {
        // A declarator returning a pointer or a reference wraps the
        // function one, the same walk the scope split reads through.
        let mut declarator = defined_at.child_by_field_name("declarator")?;
        loop {
            match declarator.kind() {
                "function_declarator" => break,
                "pointer_declarator"
                | "reference_declarator"
                | "parenthesized_declarator"
                | "attributed_declarator" => {
                    declarator = declarator
                        .child_by_field_name("declarator")
                        .or_else(|| declarator.named_child(0))?;
                }
                _ => return None,
            }
        }
        let mut has_const = false;
        let mut has_volatile = false;
        let mut ref_qualifier = String::new();
        let mut cursor = declarator.walk();
        for child in declarator.named_children(&mut cursor) {
            match child.kind() {
                "type_qualifier" => {
                    for token in child
                        .utf8_text(source.as_bytes())
                        .unwrap_or_default()
                        .split_whitespace()
                    {
                        match token {
                            "const" => has_const = true,
                            "volatile" => has_volatile = true,
                            _ => {}
                        }
                    }
                }
                "ref_qualifier" => {
                    ref_qualifier = child
                        .utf8_text(source.as_bytes())
                        .ok()
                        .map(Self::one_line_type)
                        .unwrap_or_default();
                }
                _ => {}
            }
        }
        let mut spelled = String::new();
        if has_const {
            spelled.push_str("const");
        }
        if has_volatile {
            if !spelled.is_empty() {
                spelled.push(' ');
            }
            spelled.push_str("volatile");
        }
        if !ref_qualifier.is_empty() {
            if !spelled.is_empty() {
                spelled.push(' ');
            }
            spelled.push_str(&ref_qualifier);
        }
        Some(spelled)
    }

    /// The namespaces and classes enclosing a C++ definition, outermost
    /// first, as written. Template declarations are transparent: the class
    /// name carries its own arguments, or none for a primary template.
    /// Anonymous scopes contribute no segment; nothing can spell them.
    fn cpp_enclosing_scope(defined_at: tree_sitter::Node, source: &str) -> Vec<String> {
        let mut segments = Vec::new();
        let mut parent = defined_at.parent();
        // A friend is owned by nobody: `friend void swap(Box&, Box&)` in
        // `ns::Box` is a free function of `ns`, and a hidden friend defined
        // in the class body is a namespace-scope function all the same. The
        // class the friend is written in therefore contributes no segment,
        // while the namespaces around it still do. A friend written with a
        // qualified-id takes its scope from that id, as out-of-line
        // definitions already do, so only the enclosing walk skips.
        let mut under_friend = false;
        while let Some(current) = parent {
            match current.kind() {
                "friend_declaration" => {
                    under_friend = true;
                }
                "namespace_definition" => {
                    if let Some(name) = current.child_by_field_name("name") {
                        let text = name
                            .utf8_text(source.as_bytes())
                            .ok()
                            .map(Self::one_line_type)
                            .unwrap_or_default();
                        if !text.is_empty() {
                            segments.push(text);
                        }
                    }
                }
                "class_specifier" | "struct_specifier" | "union_specifier" if !under_friend => {
                    if let Some(name) = current.child_by_field_name("name") {
                        let text = name
                            .utf8_text(source.as_bytes())
                            .ok()
                            .map(Self::one_line_type)
                            .unwrap_or_default();
                        if !text.is_empty() {
                            segments.push(text);
                        }
                    }
                }
                _ => {}
            }
            parent = current.parent();
        }
        segments.reverse();
        segments
    }

    /// A name the file proves nothing about: an unprovable rebinding
    /// discards whatever a provable one said before it. Sticky the way
    /// `insert_declared` conflicts are: nothing later revives the name.
    fn poison_declared(typed: &mut HashMap<String, Option<String>>, name: String) {
        if !name.is_empty() {
            typed.insert(name, None);
        }
    }

    /// The type a right-hand side proves, if it proves one: a call to a
    /// bare name proves its class only where the name is a class this
    /// file defines and no binding shadows — a factory function spells
    /// exactly like a constructor, and only the class table tells them
    /// apart (`C(...)` is `C`; `make(...)` is nothing). The lookup
    /// answers bound or unbound, not the type: `Some` — even around
    /// `None` — is a shadowing binding, and only the outer `None`
    /// falls through to the class table. A bare name reads whatever
    /// the lookup proves about it; anything else —
    /// attribute and subscript calls, literals, operators — proves
    /// nothing.
    fn python_value_type(
        rhs: tree_sitter::Node,
        source: &str,
        lookup: &dyn Fn(&str) -> Option<Option<String>>,
        classes: &dyn Fn(&str) -> Option<String>,
    ) -> Option<String> {
        match rhs.kind() {
            "call" => {
                let head = rhs.child_by_field_name("function")?;
                if head.kind() != "identifier" {
                    return None;
                }
                let name = source[head.byte_range()].trim();
                if !is_plain_name(name) || lookup(name).is_some() {
                    return None;
                }
                classes(name)
            }
            "identifier" => lookup(source[rhs.byte_range()].trim()).flatten(),
            _ => None,
        }
    }

    /// One file's call-receiver facts: the function scopes, the module
    /// bindings, the class table, and the constructor-proved attribute
    /// types. Module level binds only the module block's direct
    /// statements: a name bound under an `if` or a `try` is conditional,
    /// and conditional is uncertain. A `global` write in any function
    /// poisons the module binding the same way: the call may rebind it
    /// before any site after it runs.
    fn python_call_scopes(
        root: tree_sitter::Node,
        source: &str,
        file: Option<&str>,
    ) -> PythonCallScopes {
        let mut built = PythonCallScopes::default();
        Self::python_access_scopes(root, source, &mut built.scopes, file);

        // Class names collect before any body reads them, in the scope
        // that sees them, so a constructor in an earlier class still
        // proves through a class defined later.
        let mut names = |node: tree_sitter::Node| -> bool {
            if node.kind() == "class_definition" {
                Self::python_record_class(
                    node,
                    source,
                    file,
                    &built.scopes,
                    &mut built.scope_classes,
                    &mut built.body_classes,
                );
            }
            true
        };
        preorder_prune(root, &mut names);

        let mut cursor = root.walk();
        let top: Vec<tree_sitter::Node> = root.children(&mut cursor).collect();
        for stmt in top {
            match stmt.kind() {
                "class_definition" => {}
                // A function definition rebinds its name to something
                // no call can prove: a later `def C` shadows an
                // earlier `class C`, so the class table must not read
                // through it.
                "function_definition" => {
                    if let Some(name_node) = stmt.child_by_field_name("name") {
                        if name_node.kind() == "identifier" {
                            Self::poison_declared(
                                &mut built.globals,
                                source[name_node.byte_range()].trim().to_string(),
                            );
                        }
                    }
                }
                "decorated_definition" => {
                    if let Some(definition) = stmt.child_by_field_name("definition") {
                        if definition.kind() == "function_definition" {
                            if let Some(name_node) = definition.child_by_field_name("name") {
                                if name_node.kind() == "identifier" {
                                    Self::poison_declared(
                                        &mut built.globals,
                                        source[name_node.byte_range()].trim().to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
                "expression_statement" => {
                    // A walrus inside still binds: poison its targets
                    // before the assignment binds.
                    let mut walrus = |node: tree_sitter::Node| -> bool {
                        if node.kind() == "named_expression" {
                            if let Some(name_node) = node.named_child(0) {
                                if name_node.kind() == "identifier" {
                                    Self::poison_declared(
                                        &mut built.globals,
                                        source[name_node.byte_range()].trim().to_string(),
                                    );
                                }
                            }
                        }
                        true
                    };
                    preorder_prune(stmt, &mut walrus);
                    let mut inner = stmt.walk();
                    let assignment = stmt
                        .children(&mut inner)
                        .find(|child| child.kind() == "assignment");
                    if let Some(assignment) = assignment {
                        Self::python_bind_module(
                            assignment,
                            source,
                            &PythonClassScopes {
                                scopes: &built.scopes,
                                scope_classes: &built.scope_classes,
                                body_classes: &built.body_classes,
                                globals: None,
                            },
                            &mut built.globals,
                        );
                    }
                }
                _ => {
                    // Rebinds only poison here: the direct bindings
                    // above already proved what they prove. Star imports
                    // poison everything they can reach.
                    Self::python_poison_module(stmt, source, &mut built.globals);
                }
            }
        }

        // A `global` write anywhere rebinds the module name whenever the
        // function runs, so no site can trust the module binding.
        let mut globals = std::mem::take(&mut built.globals);
        let mut poison = |node: tree_sitter::Node| -> bool {
            if node.kind() == "function_definition" {
                Self::python_poison_globals(node, source, &mut globals);
            }
            true
        };
        preorder_prune(root, &mut poison);
        built.globals = globals;

        // Strict rebinding overlay over copies of the function maps, and
        // the `nonlocal` names that rebind whatever scope holds them.
        // Events align with scopes by index, so the site pass reads
        // one function's rebindings beside its declarations.
        let snapshot = built.clone();
        built.flow.events = vec![Vec::new(); built.scopes.len()];
        built.flow.bindings = vec![Vec::new(); built.scopes.len()];
        let mut nonlocal = std::collections::HashSet::new();
        let mut collect = |node: tree_sitter::Node| -> bool {
            if node.kind() == "nonlocal_statement" {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "identifier" {
                        nonlocal.insert(source[child.byte_range()].trim().to_string());
                    }
                }
            }
            true
        };
        preorder_prune(root, &mut collect);
        // A `nonlocal` write rebinds whatever scope holds the name, and
        // no span says which reads run after it: a killing event in
        // every scope keeps every read uncertain. The events land
        // before the walks, so copies stamped while walking see them
        // the way later sites do.
        if !nonlocal.is_empty() {
            for events in built.flow.events.iter_mut() {
                for name in nonlocal.iter() {
                    events.push((0, Some(name.clone())));
                }
            }
        }
        let mut overlay = |node: tree_sitter::Node| -> bool {
            if node.kind() == "function_definition" {
                Self::python_overlay_function(node, source, &snapshot, &mut built);
            }
            true
        };
        preorder_prune(root, &mut overlay);
        // Class bodies read last: the constructor pass resolves its
        // right-hand sides against the overlay's finished timelines,
        // so a parameter or a local shadowing a class name reads as
        // the shadow, not the class. Nothing above reads `attrs`, so
        // the later pass changes no earlier proof.
        let mut bodies = |node: tree_sitter::Node| -> bool {
            if node.kind() == "class_definition" {
                Self::python_collect_class(
                    node,
                    source,
                    file,
                    &PythonClassScopes {
                        scopes: &built.scopes,
                        scope_classes: &built.scope_classes,
                        body_classes: &built.body_classes,
                        globals: Some(&built.globals),
                    },
                    &PythonTimelines {
                        scopes: &built.scopes,
                        bindings: &built.flow.bindings,
                        events: &built.flow.events,
                    },
                    &mut built.attrs,
                    &mut built.flow.attr_dels,
                );
            }
            true
        };
        preorder_prune(root, &mut bodies);
        built
    }

    /// Bind one module-level assignment: an annotation states the type,
    /// a provable right-hand side infers it, anything else poisons the
    /// name. Everything spells as written: the lookup matches the
    /// spelling against stored qualifiers later.
    fn python_bind_module(
        assignment: tree_sitter::Node,
        source: &str,
        class_scopes: &PythonClassScopes,
        globals: &mut HashMap<String, Option<String>>,
    ) {
        let Some(left) = assignment.child_by_field_name("left") else {
            return;
        };
        if left.kind() != "identifier" {
            // A destructuring target proves nothing about any name it
            // binds: each element may hold anything.
            let mut bound = Vec::new();
            Self::python_left_binds(left, source, &mut bound);
            for name in bound {
                Self::poison_declared(globals, name);
            }
            return;
        }
        let name = source[left.byte_range()].trim().to_string();
        if let Some(type_node) = assignment.child_by_field_name("type") {
            if let Some(ty) = Self::python_type_name(type_node, source) {
                Self::insert_declared(globals, name, ty);
                return;
            }
            // An unnameable annotation states nothing: the value
            // proves, so fall through to the right-hand side.
        }
        let Some(right) = assignment.child_by_field_name("right") else {
            return;
        };
        let lookup = |proven_name: &str| globals.get(proven_name).cloned();
        match Self::python_value_type(right, source, &lookup, &|head| {
            Self::python_class_lookup(
                class_scopes.scopes,
                class_scopes.scope_classes,
                class_scopes.body_classes,
                right.start_byte(),
                head,
            )
        }) {
            Some(ty) => Self::insert_declared(globals, name, ty),
            None => Self::poison_declared(globals, name),
        }
    }

    /// The names one import statement binds: `import a.b` binds `a`, an
    /// alias binds its spelling, `from m import x` binds `x`. A star
    /// import binds nothing nameable — the caller poisons everything.
    fn python_import_names(stmt: tree_sitter::Node, source: &str) -> (Vec<String>, bool) {
        let mut names = Vec::new();
        let mut star = false;
        let mut cursor = stmt.walk();
        for child in stmt.children(&mut cursor) {
            match child.kind() {
                "dotted_name" => {
                    // `import a.b` binds `a`; `from m import x` binds
                    // the whole (single-segment) name.
                    let mut inner = child.walk();
                    let ids: Vec<tree_sitter::Node> = child
                        .children(&mut inner)
                        .filter(|leaf| leaf.kind() == "identifier")
                        .collect();
                    let first = if stmt.kind() == "import_statement" {
                        ids.first()
                    } else {
                        ids.last()
                    };
                    if let Some(id) = first {
                        let name = source[id.byte_range()].trim().to_string();
                        if !name.is_empty() {
                            names.push(name);
                        }
                    }
                }
                "aliased_import" => {
                    if let Some(alias) = child.child_by_field_name("alias") {
                        let name = source[alias.byte_range()].trim().to_string();
                        if !name.is_empty() {
                            names.push(name);
                        }
                    }
                }
                "wildcard_import" => star = true,
                _ => {}
            }
        }
        (names, star)
    }

    /// Poison every module name one top-level statement rebinds:
    /// assignments outside the direct-binding pass prove nothing, and
    /// neither do loop targets, `as` captures, walrus bindings, dels,
    /// imports, or match captures. Comprehension bindings poison too:
    /// over-approximating a leaked name only ever untypes. A `global`
    /// or `nonlocal` statement at module level is a syntax error, so
    /// there is no skip set to consult.
    fn python_poison_module(
        stmt: tree_sitter::Node,
        source: &str,
        globals: &mut HashMap<String, Option<String>>,
    ) {
        let mut visit = |node: tree_sitter::Node| -> bool {
            match node.kind() {
                "function_definition" | "class_definition" | "lambda" => false,
                "assignment" | "augmented_assignment" => {
                    let Some(left) = node.child_by_field_name("left") else {
                        return false;
                    };
                    if left.kind() == "identifier" {
                        Self::poison_declared(
                            globals,
                            source[left.byte_range()].trim().to_string(),
                        );
                    } else if left.kind() != "attribute" {
                        let mut bound = Vec::new();
                        Self::python_left_binds(left, source, &mut bound);
                        for name in bound {
                            Self::poison_declared(globals, name);
                        }
                    }
                    false
                }
                "for_statement" => {
                    if let Some(left) = node.child_by_field_name("left") {
                        let mut bound = Vec::new();
                        Self::python_left_binds(left, source, &mut bound);
                        for name in bound {
                            Self::poison_declared(globals, name);
                        }
                    }
                    true
                }
                "as_pattern_target" => {
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "identifier" {
                            Self::poison_declared(
                                globals,
                                source[child.byte_range()].trim().to_string(),
                            );
                        }
                    }
                    false
                }
                "named_expression" => {
                    if let Some(name_node) = node.named_child(0) {
                        if name_node.kind() == "identifier" {
                            Self::poison_declared(
                                globals,
                                source[name_node.byte_range()].trim().to_string(),
                            );
                        }
                    }
                    true
                }
                "delete_statement" => {
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "identifier" {
                            Self::poison_declared(
                                globals,
                                source[child.byte_range()].trim().to_string(),
                            );
                        }
                    }
                    false
                }
                "import_statement" | "import_from_statement" => {
                    let (names, star) = Self::python_import_names(node, source);
                    for name in names {
                        Self::poison_declared(globals, name);
                    }
                    if star {
                        Self::python_poison_all(globals);
                    }
                    false
                }
                "case_pattern" => {
                    let mut bound = Vec::new();
                    Self::python_pattern_binds(node, source, &mut bound);
                    for name in bound {
                        Self::poison_declared(globals, name);
                    }
                    false
                }
                _ => true,
            }
        };
        preorder_prune(stmt, &mut visit);
    }

    /// Poison every module name a function rebinds through `global`,
    /// including deleting one: a `del` of a global-declared name
    /// unbinds the module binding the same way a write does.
    fn python_poison_globals(
        function: tree_sitter::Node,
        source: &str,
        globals: &mut HashMap<String, Option<String>>,
    ) {
        let mut declared = std::collections::HashSet::new();
        let mut collect = |node: tree_sitter::Node| -> bool {
            if node.kind() == "global_statement" {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "identifier" {
                        declared.insert(source[child.byte_range()].trim().to_string());
                    }
                }
            }
            true
        };
        preorder_prune(function, &mut collect);
        let mut visit = |node: tree_sitter::Node| -> bool {
            match node.kind() {
                "global_statement" => {
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "identifier" {
                            Self::poison_declared(
                                globals,
                                source[child.byte_range()].trim().to_string(),
                            );
                        }
                    }
                    false
                }
                "delete_statement" => {
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "identifier" {
                            let name = source[child.byte_range()].trim().to_string();
                            if declared.contains(&name) {
                                Self::poison_declared(globals, name);
                            }
                        }
                    }
                    false
                }
                _ => true,
            }
        };
        preorder_prune(function, &mut visit);
    }

    /// Stamp one binding into a scope's timeline, with a killing event
    /// where the binding is conditional: reads before the byte keep the
    /// earlier value, reads after an unconditional one take this one,
    /// and reads after a conditional one take nothing. A rebinding the
    /// timeline already proves records nothing: the value stands
    /// confirmed.
    fn python_stamp_binding(
        byte: usize,
        name: String,
        ty: Option<String>,
        conditional: bool,
        bindings: &mut Vec<(usize, String, Option<String>)>,
        events: &mut Vec<(usize, Option<String>)>,
    ) {
        let confirmed = bindings.iter().rev().find_map(|(at, known, proven)| {
            if known == &name && *at < byte {
                Some(proven.clone())
            } else {
                None
            }
        });
        // A confirming write changes nothing a read can see — but only
        // where it runs unconditionally. A conditional confirm still
        // kills what follows: the other branch may hold anything.
        if !conditional && confirmed.is_some_and(|proven| proven == ty) {
            return;
        }
        bindings.push((byte, name.clone(), ty));
        if conditional {
            events.push((byte, Some(name)));
        }
    }

    /// Stamp the names one `del` unbinds with unknown: reads after it
    /// prove nothing, reads before it keep going. Attribute deletions
    /// belong to the constructor pass's deletion events and skip here.
    fn python_overlay_delete(
        node: tree_sitter::Node,
        source: &str,
        bindings: &mut Vec<(usize, String, Option<String>)>,
        events: &mut Vec<(usize, Option<String>)>,
        conditional: bool,
        in_loop: bool,
        skip: &std::collections::HashSet<String>,
    ) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            match child.kind() {
                "identifier" => {
                    let name = source[child.byte_range()].trim().to_string();
                    if !skip.contains(&name) && !in_loop {
                        Self::python_stamp_binding(
                            child.end_byte(),
                            name,
                            None,
                            conditional,
                            bindings,
                            events,
                        );
                    }
                }
                "attribute" => {}
                _ => Self::python_overlay_delete(
                    child,
                    source,
                    bindings,
                    events,
                    conditional,
                    in_loop,
                    skip,
                ),
            }
        }
    }
    /// Poison the instance attribute one target writes, where the scope
    /// map proves the object is a known instance: `for self.h in ...`
    /// unproves `h` on the spot. Anything else binds no attribute.
    fn python_poison_target_attr(
        target: tree_sitter::Node,
        source: &str,
        map: &HashMap<String, Option<String>>,
        attrs: &mut HashMap<String, HashMap<String, Option<String>>>,
    ) {
        match target.kind() {
            "attribute" => {
                let (Some(object), Some(field)) = (
                    target.child_by_field_name("object"),
                    target.child_by_field_name("attribute"),
                ) else {
                    return;
                };
                if object.kind() != "identifier" || field.kind() != "identifier" {
                    return;
                }
                let object_name = source[object.byte_range()].trim();
                for (qualified, class_attrs) in attrs.iter_mut() {
                    if map.get(object_name) == Some(&Some(qualified.clone())) {
                        Self::poison_declared(
                            class_attrs,
                            source[field.byte_range()].trim().to_string(),
                        );
                        return;
                    }
                }
            }
            _ => {
                let mut cursor = target.walk();
                for child in target.children(&mut cursor) {
                    Self::python_poison_target_attr(child, source, map, attrs);
                }
            }
        }
    }

    /// The bare names one destructuring target rebinds: every identifier
    /// leaf, except inside an attribute (`a.b, c = v` rebinds `c`;
    /// `a` only loses a field).
    fn python_left_binds(node: tree_sitter::Node, source: &str, out: &mut Vec<String>) {
        match node.kind() {
            "attribute" => {}
            "identifier" => {
                let name = source[node.byte_range()].trim().to_string();
                if !name.is_empty() {
                    out.push(name);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    Self::python_left_binds(child, source, out);
                }
            }
        }
    }

    /// The bare names one match case binds: single-segment names capture,
    /// dotted paths match values, class heads name their class, and
    /// keyword names name their keyword. Anything else recurses, so a
    /// capture nested in a pattern still reports.
    fn python_pattern_binds(node: tree_sitter::Node, source: &str, out: &mut Vec<String>) {
        match node.kind() {
            "class_pattern" => {
                let mut cursor = node.walk();
                let mut first = true;
                for child in node.children(&mut cursor) {
                    if first && child.kind() == "dotted_name" {
                        first = false;
                        continue;
                    }
                    first = false;
                    Self::python_pattern_binds(child, source, out);
                }
            }
            "keyword_pattern" => {
                let mut cursor = node.walk();
                let mut skipped = false;
                for child in node.children(&mut cursor) {
                    if !skipped && child.kind() == "identifier" {
                        skipped = true;
                        continue;
                    }
                    Self::python_pattern_binds(child, source, out);
                }
            }
            "dotted_name" => {
                let mut inner = node.walk();
                let mut ids = node
                    .children(&mut inner)
                    .filter(|leaf| leaf.kind() == "identifier");
                let (first, second) = (ids.next(), ids.next());
                if let (Some(id), None) = (first, second) {
                    let name = source[id.byte_range()].trim().to_string();
                    if !name.is_empty() {
                        out.push(name);
                    }
                }
            }
            "identifier" => {
                let name = source[node.byte_range()].trim().to_string();
                if !name.is_empty() {
                    out.push(name);
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    Self::python_pattern_binds(child, source, out);
                }
            }
        }
    }

    /// Poison every name in a map: a star import rebinds whatever it
    /// wants, so every binding the map holds turns uncertain. The keys
    /// stay: the names are still locals, only their types are unknown.
    fn python_poison_all(map: &mut HashMap<String, Option<String>>) {
        for name in map.keys().cloned().collect::<Vec<_>>() {
            map.insert(name, None);
        }
    }

    /// The names one loop can rebind across its own iterations: every
    /// binding form in its subtree, nested scopes pruned. A starry loop
    /// rebinds whatever it wants and reports `None`, so every site it
    /// holds turns uncertain.
    fn python_loop_rebinds(
        root: tree_sitter::Node,
        source: &str,
        skip: &std::collections::HashSet<String>,
    ) -> Option<std::collections::HashSet<String>> {
        let mut bound = std::collections::HashSet::new();
        let mut starry = false;
        let mut visit = |node: tree_sitter::Node| -> bool {
            match node.kind() {
                "function_definition" | "class_definition" | "lambda" => false,
                "assignment" | "augmented_assignment" => {
                    let Some(left) = node.child_by_field_name("left") else {
                        return false;
                    };
                    if left.kind() == "identifier" {
                        let name = source[left.byte_range()].trim().to_string();
                        if !skip.contains(&name) {
                            bound.insert(name);
                        }
                    } else if left.kind() != "attribute" {
                        let mut leaves = Vec::new();
                        Self::python_left_binds(left, source, &mut leaves);
                        for name in leaves {
                            if !skip.contains(&name) {
                                bound.insert(name);
                            }
                        }
                    }
                    false
                }
                "for_statement" => {
                    if let Some(left) = node.child_by_field_name("left") {
                        let mut leaves = Vec::new();
                        Self::python_left_binds(left, source, &mut leaves);
                        for name in leaves {
                            if !skip.contains(&name) {
                                bound.insert(name);
                            }
                        }
                    }
                    true
                }
                "as_pattern_target" => {
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "identifier" {
                            let name = source[child.byte_range()].trim().to_string();
                            if !skip.contains(&name) {
                                bound.insert(name);
                            }
                        }
                    }
                    false
                }
                "named_expression" => {
                    if let Some(name_node) = node.named_child(0) {
                        if name_node.kind() == "identifier" {
                            let name = source[name_node.byte_range()].trim().to_string();
                            if !skip.contains(&name) {
                                bound.insert(name);
                            }
                        }
                    }
                    true
                }
                "delete_statement" => {
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "identifier" {
                            let name = source[child.byte_range()].trim().to_string();
                            if !skip.contains(&name) {
                                bound.insert(name);
                            }
                        }
                    }
                    false
                }
                "import_statement" | "import_from_statement" => {
                    let (names, star) = Self::python_import_names(node, source);
                    for name in names {
                        if !skip.contains(&name) {
                            bound.insert(name);
                        }
                    }
                    starry |= star;
                    false
                }
                "case_pattern" => {
                    let mut names = Vec::new();
                    Self::python_pattern_binds(node, source, &mut names);
                    for name in names {
                        if !skip.contains(&name) {
                            bound.insert(name);
                        }
                    }
                    false
                }
                "global_statement" | "nonlocal_statement" => false,
                _ => true,
            }
        };
        preorder_prune(root, &mut visit);
        if starry {
            None
        } else {
            Some(bound)
        }
    }

    /// The declared type a scope chain holds about a bare name, without
    /// any timeline: the narrowest enclosing function first, then the
    /// functions enclosing it, then the module. `Some` — even around
    /// `None` — is a shadowing declaration, and only the outer `None`
    /// falls through; a poisoned module name shadows the same way.
    /// The build-time reader for right-hand sides alongside the
    /// finished enclosing timelines.
    fn python_lookup_declared(
        built: &PythonCallScopes,
        byte: usize,
        name: &str,
    ) -> Option<Option<String>> {
        let mut chain: Vec<(usize, &HashMap<String, Option<String>>)> = built
            .scopes
            .iter()
            .filter(|(start, end, _, _)| byte >= *start && byte < *end)
            .map(|(start, end, declared, _)| (end - start, declared))
            .collect();
        chain.sort_by_key(|(span, _)| *span);
        for (_, declared) in chain {
            if let Some(ty) = declared.get(name) {
                return Some(ty.clone());
            }
        }
        built.globals.get(name).cloned()
    }
    /// Whether any scope the byte sits in binds the name: a stamped
    /// statement, a declaration, or the module. A bound name reads as
    /// its binding, never as the class table's same spelling — the
    /// guard behind every class-table read. A killing event does not
    /// unbind: the name still shadows, it just proves nothing. A star
    /// event before the byte binds everything to unknown.
    fn python_name_bound(built: &PythonCallScopes, byte: usize, name: &str) -> bool {
        for (index, (start, end, declared, _)) in built.scopes.iter().enumerate() {
            if byte < *start || byte >= *end {
                continue;
            }
            if declared.contains_key(name) {
                return true;
            }
            if index < built.flow.bindings.len()
                && built.flow.bindings[index]
                    .iter()
                    .any(|(at, known, _)| known == name && *at <= byte)
            {
                return true;
            }
            if index < built.flow.events.len()
                && built.flow.events[index]
                    .iter()
                    .any(|(at, rebound)| *at < byte && rebound.is_none())
            {
                return true;
            }
        }
        built.globals.contains_key(name)
    }
    /// The qualified class a bare name spells at one byte, through
    /// the same scope chain other names resolve through: the
    /// innermost function scope holding the name wins, then the
    /// module. A name bound anywhere else — a parameter, a stamped
    /// statement, a declaration — is found by the binding lookup
    /// first and never reaches here, so this answers class or
    /// nothing. Class bodies do not participate: a method body
    /// cannot see them. Reads positioned for class-scope evaluation
    /// instead — default values, decorators, and code directly in a
    /// class body — consult the innermost enclosing class body,
    /// order-checked, then fall back to the module. Flow-insensitive
    /// within function and module scopes: a body runs after its
    /// scope finishes loading, so a later definition is in place;
    /// the only false proof is a read before the definition in the
    /// same straight-line scope, which fails at runtime anyway. A
    /// conditional definition stays visible.
    fn python_class_lookup(
        scopes: &[AccessScope],
        scope_classes: &HashMap<Option<usize>, HashMap<String, String>>,
        body_classes: &[(usize, usize, PythonBodyClasses)],
        byte: usize,
        name: &str,
    ) -> Option<String> {
        let mut chain: Vec<(usize, usize)> = scopes
            .iter()
            .enumerate()
            .filter(|(_, (start, end, _, _))| byte >= *start && byte < *end)
            .map(|(index, (start, end, _, _))| (end - start, index))
            .collect();
        chain.sort();
        if !chain.is_empty() {
            for (_, index) in &chain {
                if let Some(hit) = scope_classes
                    .get(&Some(*index))
                    .and_then(|defined| defined.get(name))
                {
                    return Some(hit.clone());
                }
            }
        } else {
            let mut best: Option<&(usize, usize, PythonBodyClasses)> = None;
            for body in body_classes {
                if byte >= body.0
                    && byte < body.1
                    && best.is_none_or(|held| (body.1 - body.0) < (held.1 - held.0))
                {
                    best = Some(body);
                }
            }
            if let Some((_, _, defs)) = best {
                if let Some((_, qualified, def_at)) =
                    defs.iter().find(|(known, _, _)| known == name)
                {
                    if *def_at <= byte {
                        return Some(qualified.clone());
                    }
                }
            }
        }
        scope_classes
            .get(&None)
            .and_then(|defined| defined.get(name))
            .cloned()
    }
    /// What one scope's stamped timeline proves about a bare name at
    /// one byte: the latest binding at or before the byte wins, and a
    /// killing event before it unproves. `None` means the scope never
    /// binds the name — fall through to the outer scope. `Some` is the
    /// binding, `None` inside it a name bound but unproven: a
    /// parameter or an earlier statement shadows the outer scope
    /// whether or not it proves a type. Loop-back reads stay a
    /// residual: a write later in the same loop is not stamped yet
    /// while the overlay walks, so a factory head shadowed only
    /// after the read misproves, and the site pass kills reads of
    /// rebound names, not of names their derivation read.
    fn python_timeline_lookup(
        bindings: &[(usize, String, Option<String>)],
        events: &[(usize, Option<String>)],
        byte: usize,
        name: &str,
    ) -> Option<Option<String>> {
        let mut latest: Option<&Option<String>> = None;
        for (at, known, proven) in bindings {
            if known == name && *at <= byte {
                latest = Some(proven);
            }
        }
        let proven = latest?;
        if events.iter().any(|(at, rebound)| {
            *at < byte && rebound.as_deref().is_none_or(|rebound| rebound == name)
        }) {
            return Some(None);
        }
        Some(proven.clone())
    }
    /// The type a scope-chain timeline proves about a bare name at one
    /// byte: the narrowest enclosing function first, then the functions
    /// enclosing it, then the module. The timeline decides: the latest
    /// binding at or before the byte wins, and a scope that binds the
    /// name only later shadows the outer scopes with unbound. A textual
    /// rebinding before the byte kills the value, and so does a loop
    /// head event: a site the loop can reach back over reads a later
    /// iteration's value. Class bodies never bind bare
    /// names.
    fn python_resolve(built: &PythonCallScopes, byte: usize, name: &str) -> Option<String> {
        let mut chain: Vec<(usize, usize)> = built
            .scopes
            .iter()
            .enumerate()
            .filter(|(_, (start, end, _, _))| byte >= *start && byte < *end)
            .map(|(index, (start, end, _, _))| (end - start, index))
            .collect();
        chain.sort();
        // The value's own scope, if any scope timestamps the name: the
        // narrowest holder wins, and a holder that binds only later
        // shadows the outer scopes with unbound.
        let mut holder: Option<usize> = None;
        for (_, index) in chain.iter() {
            let bindings = &built.flow.bindings[*index];
            if bindings.iter().any(|(_, known, _)| known == name) {
                holder = Some(*index);
                break;
            }
        }
        let Some(index) = holder else {
            // No function binds the name: the module does, or nothing
            // does. A star import in any holder still kills the read.
            for (_, scope) in chain.iter() {
                if built.flow.events[*scope]
                    .iter()
                    .any(|(at, rebound)| *at < byte && rebound.is_none())
                {
                    return None;
                }
            }
            return built.globals.get(name).cloned().flatten();
        };
        let mut latest: Option<(usize, &Option<String>)> = None;
        for (at, known, proven) in built.flow.bindings[index].iter() {
            if known == name && *at <= byte && latest.is_none_or(|(held, _)| *at >= held) {
                latest = Some((*at, proven));
            }
        }
        let ty = latest?.1.clone()?;
        // A textual rebinding before the byte kills the value — in the
        // value's own scope or any scope between the read and it. A
        // star kills regardless of the name it meant. Loop-back needs
        // no separate rule: every loop pushes its head event beside
        // itself, from the same rebind set, so a read the loop can
        // reach back over already dies above.
        let holder_pos = chain.iter().position(|(_, i)| *i == index).unwrap_or(0);
        for (_, scope) in chain.iter().take(holder_pos + 1) {
            if built.flow.events[*scope].iter().any(|(at, rebound)| {
                *at < byte && rebound.as_deref().is_none_or(|rebound| rebound == name)
            }) {
                return None;
            }
        }
        Some(ty)
    }

    /// One rebinding statement into a scope's timeline, with its textual
    /// event: an unannotated plain assignment proves what its
    /// right-hand side proves, an annotation governs, and every other
    /// binding form stamps unknown. The event byte is the end of the
    /// bound name for plain and augmented assignments — the right-hand
    /// side reads what the bind has not yet replaced — and the
    /// statement start for everything else. A rebinding the timeline
    /// already proves records nothing: the value stands confirmed.
    /// Returns whether the walk recurses: binding forms never nest a
    /// scope, so only loop and conditional bodies do.
    fn python_overlay_visit(
        node: tree_sitter::Node,
        source: &str,
        resolve: &dyn Fn(usize, &str) -> Option<Option<String>>,
        attrs: &mut HashMap<String, HashMap<String, Option<String>>>,
        ctx: PythonRebindCtx,
        read: &PythonScopeRead<'_>,
        write: &mut PythonScopeWrite<'_>,
    ) -> bool {
        // In a loop body the loop's head event owns every rebinding:
        // stamping here would claim values the next iteration replaces.
        // The loop walk records those events beside the loop itself.
        let conditional = ctx == PythonRebindCtx::Conditional;
        let in_loop = ctx == PythonRebindCtx::Loop;
        match node.kind() {
            "function_definition" | "class_definition" | "lambda" => false,
            "assignment" => {
                let Some(left) = node.child_by_field_name("left") else {
                    return false;
                };
                if left.kind() == "attribute" {
                    return false;
                }
                if left.kind() == "identifier" {
                    let name = source[left.byte_range()].trim().to_string();
                    if read.skip.contains(&name) {
                        return false;
                    }
                    if in_loop {
                        return false;
                    }
                    // An annotation governs: the declared type states
                    // what the name holds, whatever the value says. An
                    // annotated-but-unprovable name still binds: the
                    // timestamp shadows the outer scope with unknown.
                    let ty = node
                        .child_by_field_name("type")
                        .map(|type_node| Self::python_type_name(type_node, source))
                        .unwrap_or_else(|| {
                            node.child_by_field_name("right").and_then(|right| {
                                // The timeline stamped so far shadows the
                                // declarations: a parameter or an earlier
                                // statement binds the name, whatever the
                                // outer scope says. Only an unbound name
                                // falls through to it.
                                let lookup = |proven_name: &str| match Self::python_timeline_lookup(
                                    write.bindings,
                                    write.events,
                                    right.start_byte(),
                                    proven_name,
                                ) {
                                    Some(ty) => Some(ty),
                                    None => resolve(right.start_byte(), proven_name),
                                };
                                Self::python_value_type(right, source, &lookup, &|head| {
                                    Self::python_class_lookup(
                                        read.class_scopes.scopes,
                                        read.class_scopes.scope_classes,
                                        read.class_scopes.body_classes,
                                        right.start_byte(),
                                        head,
                                    )
                                })
                            })
                        });
                    Self::python_stamp_binding(
                        node.end_byte(),
                        name,
                        ty,
                        conditional,
                        write.bindings,
                        &mut *write.events,
                    );
                    return false;
                }
                let mut bound = Vec::new();
                Self::python_left_binds(left, source, &mut bound);
                for name in bound {
                    if read.skip.contains(&name) {
                        continue;
                    }
                    if in_loop {
                        continue;
                    }
                    Self::python_stamp_binding(
                        node.start_byte(),
                        name,
                        None,
                        conditional,
                        write.bindings,
                        &mut *write.events,
                    );
                }
                false
            }
            "augmented_assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    if left.kind() == "identifier" {
                        let name = source[left.byte_range()].trim().to_string();
                        if !read.skip.contains(&name) && !in_loop {
                            // The read-modify-write completes at the
                            // statement end: right-hand reads keep the
                            // pre-statement value.
                            Self::python_stamp_binding(
                                node.end_byte(),
                                name,
                                None,
                                conditional,
                                write.bindings,
                                &mut *write.events,
                            );
                        }
                    }
                }
                false
            }
            // A loop binds its targets before its body runs, so the
            // event sits at the loop head: reads before the loop keep
            // the outer value, reads in and after it do not. The loop
            // walk records those events beside the loop itself.
            "for_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    Self::python_poison_target_attr(left, source, read.declared, attrs);
                    // (Target-name stamps live in the block walker,
                    // which owns `for_statement` nodes directly.)
                }
                true
            }
            "as_pattern_target" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "identifier" {
                        let name = source[child.byte_range()].trim().to_string();
                        if !read.skip.contains(&name) && !in_loop {
                            Self::python_stamp_binding(
                                node.start_byte(),
                                name,
                                None,
                                conditional,
                                write.bindings,
                                &mut *write.events,
                            );
                        }
                    }
                }
                false
            }
            "named_expression" => {
                if let Some(name_node) = node.named_child(0) {
                    if name_node.kind() == "identifier" {
                        let name = source[name_node.byte_range()].trim().to_string();
                        if !read.skip.contains(&name) && !in_loop {
                            // The target binds once its value is known:
                            // value reads keep the pre-expression state.
                            Self::python_stamp_binding(
                                node.end_byte(),
                                name,
                                None,
                                conditional,
                                write.bindings,
                                &mut *write.events,
                            );
                        }
                    }
                }
                true
            }
            "delete_statement" => {
                Self::python_overlay_delete(
                    node,
                    source,
                    write.bindings,
                    &mut *write.events,
                    conditional,
                    in_loop,
                    read.skip,
                );
                false
            }
            "import_statement" | "import_from_statement" => {
                let (names, star) = Self::python_import_names(node, source);
                for name in names {
                    if !read.skip.contains(&name) && !in_loop {
                        Self::python_stamp_binding(
                            node.start_byte(),
                            name,
                            None,
                            conditional,
                            write.bindings,
                            &mut *write.events,
                        );
                    }
                }
                if star {
                    write.events.push((node.start_byte(), None));
                }
                false
            }
            "case_pattern" => {
                let mut bound = Vec::new();
                Self::python_pattern_binds(node, source, &mut bound);
                for name in bound {
                    if read.skip.contains(&name) {
                        continue;
                    }
                    if in_loop {
                        continue;
                    }
                    Self::python_stamp_binding(
                        node.start_byte(),
                        name,
                        None,
                        conditional,
                        write.bindings,
                        &mut *write.events,
                    );
                }
                false
            }
            "global_statement" | "nonlocal_statement" => false,
            _ => true,
        }
    }

    /// The `global` and `nonlocal` names one function declares: writes
    /// to them rebind another scope, so the rebinding pass skips them
    /// here and poisons their own scope instead.
    fn python_scope_exceptions(
        function: tree_sitter::Node,
        source: &str,
    ) -> std::collections::HashSet<String> {
        let mut skip = std::collections::HashSet::new();
        let mut visit = |node: tree_sitter::Node| -> bool {
            match node.kind() {
                "function_definition" | "class_definition" | "lambda" => node.id() == function.id(),
                "global_statement" | "nonlocal_statement" => {
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "identifier" {
                            skip.insert(source[child.byte_range()].trim().to_string());
                        }
                    }
                    false
                }
                _ => true,
            }
        };
        preorder_prune(function, &mut visit);
        skip
    }

    /// Walk one function body stamping rebinding into its timeline.
    /// Straight-line code stamps; conditionals stamp with a killing
    /// event; loop bodies stamp nothing — the loop's head event owns
    /// them. Comprehensions prune: their write.bindings never leak, except a
    /// walrus inside one, which stays unmodeled.
    fn python_overlay_block(
        node: tree_sitter::Node,
        source: &str,
        resolve: &dyn Fn(usize, &str) -> Option<Option<String>>,
        attrs: &mut HashMap<String, HashMap<String, Option<String>>>,
        ctx: PythonRebindCtx,
        read: &PythonScopeRead<'_>,
        write: &mut PythonScopeWrite<'_>,
    ) {
        match node.kind() {
            // A lambda's parameters and a comprehension's targets bind
            // nothing here: a use inside one reads the outer binding,
            // even where the inner name shadows it. Zero stdlib sites
            // hit this, so it stays a stated gap rather than a scope
            // model: span-bounded shadowing needs range-aware
            // resolution, which the timeline does not do.
            "function_definition"
            | "class_definition"
            | "lambda"
            | "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => return,
            "if_statement" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "comment" {
                        continue;
                    }
                    if child.kind() == "condition"
                        || node
                            .child_by_field_name("condition")
                            .is_some_and(|condition| condition.id() == child.id())
                    {
                        Self::python_overlay_block(child, source, resolve, attrs, ctx, read, write);
                    } else {
                        Self::python_overlay_block(
                            child,
                            source,
                            resolve,
                            attrs,
                            PythonRebindCtx::Conditional,
                            read,
                            write,
                        );
                    }
                }
                return;
            }
            "for_statement" => {
                // The loop walk owns the targets; the iterable reads
                // what holds before the loop runs.
                if let Some(left) = node.child_by_field_name("left") {
                    Self::python_poison_target_attr(left, source, read.declared, attrs);
                    // The target binds before each body run, unproven:
                    // stamp it so the class table never reads through a
                    // loop variable.
                    let mut bound = Vec::new();
                    Self::python_left_binds(left, source, &mut bound);
                    for name in bound {
                        if read.skip.contains(&name) {
                            continue;
                        }
                        Self::python_stamp_binding(
                            node.start_byte(),
                            name,
                            None,
                            ctx == PythonRebindCtx::Conditional,
                            write.bindings,
                            &mut *write.events,
                        );
                    }
                }
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if node
                        .child_by_field_name("left")
                        .is_some_and(|left| left.id() == child.id())
                    {
                        continue;
                    }
                    let next = if child.kind() == "block" {
                        PythonRebindCtx::Loop
                    } else if child.kind() == "else_clause" {
                        PythonRebindCtx::Conditional
                    } else {
                        ctx
                    };
                    Self::python_overlay_block(child, source, resolve, attrs, next, read, write);
                }
                return;
            }
            "while_statement" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    let next = if node
                        .child_by_field_name("condition")
                        .is_some_and(|condition| condition.id() == child.id())
                    {
                        ctx
                    } else if child.kind() == "block" {
                        PythonRebindCtx::Loop
                    } else {
                        PythonRebindCtx::Conditional
                    };
                    Self::python_overlay_block(child, source, resolve, attrs, next, read, write);
                }
                return;
            }
            "try_statement" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    let next = if child.kind() == "finally_clause" {
                        ctx
                    } else {
                        PythonRebindCtx::Conditional
                    };
                    Self::python_overlay_block(child, source, resolve, attrs, next, read, write);
                }
                return;
            }
            "match_statement" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    let next = if node
                        .child_by_field_name("subject")
                        .is_some_and(|subject| subject.id() == child.id())
                    {
                        ctx
                    } else {
                        PythonRebindCtx::Conditional
                    };
                    Self::python_overlay_block(child, source, resolve, attrs, next, read, write);
                }
                return;
            }
            _ => {}
        }
        if Self::python_overlay_visit(node, source, resolve, attrs, ctx, read, write) {
            let mut cursor = node.walk();
            let children: Vec<tree_sitter::Node> = node.children(&mut cursor).collect();
            for child in children {
                Self::python_overlay_block(child, source, resolve, attrs, ctx, read, write);
            }
        }
    }
    /// The scope index whose body span is exactly this block, for the
    /// parameter seeding, the constructor timelines, and the class
    /// names: three readers, one matcher.
    fn python_scope_index(scopes: &[AccessScope], start: usize, end: usize) -> Option<usize> {
        scopes
            .iter()
            .position(|(scope_start, scope_end, _, _)| *scope_start == start && *scope_end == end)
    }

    /// Strict rebinding timeline for one function body: parameters seed
    /// it with what the declaration pass proves, then the body walk
    /// stamps every rebinding in source order. A loop records its head
    /// event beside itself, so reads in and after it lose the outer
    /// value while reads before it keep going.
    fn python_overlay_function(
        function: tree_sitter::Node,
        source: &str,
        snapshot: &PythonCallScopes,
        built: &mut PythonCallScopes,
    ) {
        let Some(block) = function.child_by_field_name("body") else {
            return;
        };
        let (start, end) = (block.start_byte(), block.end_byte());
        let Some(index) = Self::python_scope_index(&built.scopes, start, end) else {
            return;
        };
        let skip = Self::python_scope_exceptions(function, source);
        // Finished enclosing timelines: outer walks complete before
        // inner ones start, so a copy reads the value that actually
        // reaches it, not the declaration's stale type. A scope that
        // never binds the name falls through; a bound-but-killed one
        // shadows, and declarations answer after that.
        let mut enclosing: Vec<PythonEnclosingTimeline> = Vec::new();
        for (other, (other_start, other_end, _, _)) in built.scopes.iter().enumerate() {
            if other != index && *other_start <= start && *other_end >= end {
                enclosing.push((
                    other_end - other_start,
                    built.flow.bindings[other].clone(),
                    built.flow.events[other].clone(),
                ));
            }
        }
        enclosing.sort_by_key(|(span, _, _)| *span);
        let resolve = |byte: usize, name: &str| -> Option<Option<String>> {
            for (_, bindings, events) in enclosing.iter() {
                match Self::python_timeline_lookup(bindings, events, byte, name) {
                    None => continue,
                    hit => return hit,
                }
            }
            Self::python_lookup_declared(snapshot, byte, name)
        };
        // Parameters seed the timeline with what the declaration pass
        // proves about them: annotated ones their type, the rest
        // unknown — which still shadows the outer scope correctly.
        if let Some(parameters) = function.child_by_field_name("parameters") {
            let declared = &snapshot.scopes[index].2;
            let mut cursor = parameters.walk();
            for child in parameters.named_children(&mut cursor) {
                let name_node = match child.kind() {
                    "identifier" => Some(child),
                    "default_parameter" | "typed_default_parameter" => {
                        child.child_by_field_name("name")
                    }
                    "typed_parameter" => child.named_child(0),
                    "list_splat_pattern" | "dictionary_splat_pattern" => Some(child),
                    _ => None,
                };
                let Some(name_node) = name_node else {
                    continue;
                };
                let (name, ty) = if name_node.kind() == "identifier" {
                    let name = source[name_node.byte_range()].trim().to_string();
                    let ty = declared.get(&name).cloned().flatten();
                    (name, ty)
                } else {
                    let mut cursor = name_node.walk();
                    let Some(id) = name_node
                        .children(&mut cursor)
                        .find(|leaf| leaf.kind() == "identifier")
                    else {
                        continue;
                    };
                    (source[id.byte_range()].trim().to_string(), None)
                };
                if name.is_empty() || skip.contains(&name) {
                    continue;
                }
                built.flow.bindings[index].push((start, name, ty));
            }
        }
        // The bindings, attrs, and events borrows never overlap: the
        // walk touches one scope's facts at a time.
        {
            let read = PythonScopeRead {
                declared: &snapshot.scopes[index].2,
                skip: &skip,
                class_scopes: PythonClassScopes {
                    scopes: &snapshot.scopes,
                    scope_classes: &snapshot.scope_classes,
                    body_classes: &snapshot.body_classes,
                    globals: None,
                },
            };
            let mut write = PythonScopeWrite {
                bindings: &mut built.flow.bindings[index],
                events: &mut built.flow.events[index],
            };
            // The attrs borrow never overlaps the write borrow: the
            // walk touches one scope's facts at a time.
            Self::python_overlay_block(
                block,
                source,
                &resolve,
                &mut built.attrs,
                PythonRebindCtx::Straight,
                &read,
                &mut write,
            );
        }
        // Every loop holds what its subtree can rebind across
        // iterations, and its head event kills what follows it: reads
        // before the loop keep the outer value.
        let mut loops = |node: tree_sitter::Node| -> bool {
            match node.kind() {
                "function_definition" | "class_definition" | "lambda" => {
                    return node.id() == function.id();
                }
                "for_statement" | "while_statement" => {
                    let rebinds = Self::python_loop_rebinds(node, source, &skip);
                    match &rebinds {
                        None => built.flow.events[index].push((node.start_byte(), None)),
                        Some(names) => {
                            for name in names {
                                built.flow.events[index]
                                    .push((node.start_byte(), Some(name.clone())));
                            }
                        }
                    }
                }
                _ => {}
            }
            true
        };
        preorder_prune(block, &mut loops);
    }

    /// One class and its constructor-proved attributes: the qualified
    /// spelling under the class's own name, the class-body annotations,
    /// and what `__init__` writes through a receiver the scope proves
    /// is the instance. Any other method's write to the same attribute
    /// poisons it: the constructor no longer says what a later read
    /// finds.
    /// Record one class definition in the scope that sees it: the
    /// module, one function body, or the class body holding a nested
    /// definition. Function and module entries are flow-insensitive
    /// within their scope: a body runs after its scope finishes
    /// loading, so a later definition is in place (the only false
    /// proof is a read before the definition in the same
    /// straight-line scope, which fails at runtime anyway). A
    /// conditional definition stays visible. Nested
    /// definitions record under their class body with their byte, so
    /// only later reads in that body see them. Same name twice in
    /// one scope overwrites: if/else alternatives share their path,
    /// and sequential redefinitions leave the last one standing, as
    /// at runtime.
    fn python_record_class(
        class_node: tree_sitter::Node,
        source: &str,
        file: Option<&str>,
        scopes: &[AccessScope],
        scope_classes: &mut HashMap<Option<usize>, HashMap<String, String>>,
        body_classes: &mut Vec<(usize, usize, PythonBodyClasses)>,
    ) {
        let Some(name_node) = class_node.child_by_field_name("name") else {
            return;
        };
        if name_node.kind() != "identifier" {
            return;
        }
        let name = source[name_node.byte_range()].trim().to_string();
        if name.is_empty() {
            return;
        }
        let Some(file) = file else {
            return;
        };
        let Some(enclosing) = Self::python_owner_qualifier(class_node, source, file) else {
            return;
        };
        if enclosing.is_empty() {
            return;
        }
        let qualified = format!("{enclosing}.{name}");
        let def_at = class_node.start_byte();
        let mut current = class_node;
        while let Some(parent) = current.parent() {
            match parent.kind() {
                "function_definition" => {
                    let Some(block) = parent.child_by_field_name("body") else {
                        return;
                    };
                    let Some(index) =
                        Self::python_scope_index(scopes, block.start_byte(), block.end_byte())
                    else {
                        return;
                    };
                    scope_classes
                        .entry(Some(index))
                        .or_default()
                        .insert(name, qualified);
                    return;
                }
                "module" => {
                    scope_classes
                        .entry(None)
                        .or_default()
                        .insert(name, qualified);
                    return;
                }
                "class_definition" => {
                    let Some(body) = parent.child_by_field_name("body") else {
                        return;
                    };
                    let (start, end) = (body.start_byte(), body.end_byte());
                    match body_classes
                        .iter_mut()
                        .find(|(held_start, held_end, _)| *held_start == start && *held_end == end)
                    {
                        Some((_, _, defs)) => {
                            if let Some(slot) = defs.iter_mut().find(|(known, _, _)| known == &name)
                            {
                                *slot = (name, qualified, def_at);
                            } else {
                                defs.push((name, qualified, def_at));
                            }
                        }
                        None => body_classes.push((start, end, vec![(name, qualified, def_at)])),
                    }
                    return;
                }
                _ => {}
            }
            current = parent;
        }
    }

    fn python_collect_class(
        class_node: tree_sitter::Node,
        source: &str,
        file: Option<&str>,
        class_scopes: &PythonClassScopes,
        timelines: &PythonTimelines,
        attrs: &mut HashMap<String, HashMap<String, Option<String>>>,
        attr_dels: &mut Vec<(String, String, usize, usize, usize)>,
    ) {
        let Some(name_node) = class_node.child_by_field_name("name") else {
            return;
        };
        if name_node.kind() != "identifier" {
            return;
        }
        let name = source[name_node.byte_range()].trim().to_string();
        let Some(file) = file else {
            return;
        };
        let Some(enclosing) = Self::python_owner_qualifier(class_node, source, file) else {
            return;
        };
        if enclosing.is_empty() {
            return;
        }
        let qualified = format!("{enclosing}.{name}");
        let class_attrs = attrs.entry(qualified.clone()).or_default();

        let Some(body) = class_node.child_by_field_name("body") else {
            return;
        };
        let mut cursor = body.walk();
        let mut init = None;
        let mut others = Vec::new();
        for child in body.children(&mut cursor) {
            let function = match child.kind() {
                "function_definition" => Some(child),
                "decorated_definition" => child
                    .child_by_field_name("definition")
                    .filter(|definition| definition.kind() == "function_definition"),
                _ => None,
            };
            if let Some(function) = function {
                let is_init = function
                    .child_by_field_name("name")
                    .is_some_and(|name| source[name.byte_range()].trim() == "__init__");
                if is_init {
                    init = Some(function);
                } else {
                    others.push(function);
                }
                continue;
            }
            if child.kind() == "expression_statement" {
                let mut inner = child.walk();
                let assignment = child
                    .children(&mut inner)
                    .find(|candidate| candidate.kind() == "assignment");
                if let Some(assignment) = assignment {
                    Self::python_bind_class_attr(assignment, source, class_attrs);
                }
            }
        }

        // The constructor's proofs land first; every other method's
        // write poisons what shares its name, whatever the order the
        // file defines them in. Augmented writes prove nothing anywhere
        // and poison on the spot; deletions record their event, which
        // keeps the reads before them.
        if let Some(init) = init {
            let declared = Self::python_declared_types_in(init, source, Some(file));
            // The overlay's finished timeline for this constructor:
            // parameters seeded, every statement stamped, nonlocal
            // kills applied. A right-hand side shadowed here reads
            // as the shadow, the way the overlay reads its own.
            let timeline_index = init
                .child_by_field_name("body")
                .and_then(|block| {
                    Self::python_scope_index(timelines.scopes, block.start_byte(), block.end_byte())
                })
                .filter(|index| {
                    *index < timelines.bindings.len() && *index < timelines.events.len()
                });
            let timeline = |byte: usize, name: &str| {
                timeline_index.and_then(|index| {
                    Self::python_timeline_lookup(
                        &timelines.bindings[index],
                        &timelines.events[index],
                        byte,
                        name,
                    )
                })
            };
            let mut visit = |node: tree_sitter::Node| -> bool {
                if matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "lambda"
                ) {
                    return node.id() == init.id();
                }
                match node.kind() {
                    "assignment" => Self::python_bind_self_attr(
                        node,
                        source,
                        &qualified,
                        &declared,
                        &timeline,
                        class_attrs,
                        class_scopes,
                    ),
                    "augmented_assignment" => Self::python_poison_self_attr(
                        node,
                        source,
                        &qualified,
                        &declared,
                        class_attrs,
                    ),
                    "for_statement" => {
                        if let Some(target) = node.child_by_field_name("left") {
                            Self::python_poison_self_target(
                                target,
                                source,
                                &qualified,
                                &declared,
                                class_attrs,
                            );
                        }
                    }
                    "delete_statement" => {
                        if let Some(block) = init.child_by_field_name("body") {
                            Self::python_record_self_del(
                                node,
                                source,
                                &qualified,
                                &declared,
                                (block.start_byte(), block.end_byte()),
                                attr_dels,
                            );
                        }
                    }
                    _ => {}
                }
                true
            };
            if let Some(block) = init.child_by_field_name("body") {
                preorder_prune(block, &mut visit);
            }
        }
        for function in others {
            let declared = Self::python_declared_types_in(function, source, Some(file));
            let mut visit = |node: tree_sitter::Node| -> bool {
                if matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "lambda"
                ) {
                    return node.id() == function.id();
                }
                match node.kind() {
                    "assignment" | "augmented_assignment" => Self::python_poison_self_attr(
                        node,
                        source,
                        &qualified,
                        &declared,
                        class_attrs,
                    ),
                    "for_statement" => {
                        if let Some(target) = node.child_by_field_name("left") {
                            Self::python_poison_self_target(
                                target,
                                source,
                                &qualified,
                                &declared,
                                class_attrs,
                            );
                        }
                    }
                    "delete_statement" => {
                        if let Some(block) = function.child_by_field_name("body") {
                            Self::python_record_self_del(
                                node,
                                source,
                                &qualified,
                                &declared,
                                (block.start_byte(), block.end_byte()),
                                attr_dels,
                            );
                        }
                    }
                    _ => {}
                }
                true
            };
            if let Some(block) = function.child_by_field_name("body") {
                preorder_prune(block, &mut visit);
            }
        }
    }

    /// Record what one `del` unproves through the instance, with the
    /// deleter's function span: reads in the same span keep what sits
    /// before the `del`, reads anywhere else lose the attribute.
    /// Nested scopes prune: a deletion inside one runs when it runs, if
    /// it runs, which no span can say.
    fn python_record_self_del(
        node: tree_sitter::Node,
        source: &str,
        qualified: &str,
        declared: &HashMap<String, Option<String>>,
        deleter: (usize, usize),
        attr_dels: &mut Vec<(String, String, usize, usize, usize)>,
    ) {
        match node.kind() {
            "function_definition" | "class_definition" | "lambda" => {}
            "attribute" => {
                let (Some(object), Some(field)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("attribute"),
                ) else {
                    return;
                };
                if object.kind() != "identifier" || field.kind() != "identifier" {
                    return;
                }
                let object_name = source[object.byte_range()].trim();
                if declared.get(object_name) == Some(&Some(qualified.to_string())) {
                    attr_dels.push((
                        qualified.to_string(),
                        source[field.byte_range()].trim().to_string(),
                        deleter.0,
                        deleter.1,
                        node.start_byte(),
                    ));
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    Self::python_record_self_del(
                        child, source, qualified, declared, deleter, attr_dels,
                    );
                }
            }
        }
    }

    /// Bind one class-body annotation (`w: str`): the annotation states
    /// the attribute's type, whatever the value beside it says. An
    /// unannotated class value states nothing about the instance.
    fn python_bind_class_attr(
        assignment: tree_sitter::Node,
        source: &str,
        attrs: &mut HashMap<String, Option<String>>,
    ) {
        let Some(left) = assignment.child_by_field_name("left") else {
            return;
        };
        if left.kind() != "identifier" {
            return;
        }
        let Some(type_node) = assignment.child_by_field_name("type") else {
            return;
        };
        if let Some(ty) = Self::python_type_name(type_node, source) {
            Self::insert_declared(attrs, source[left.byte_range()].trim().to_string(), ty);
        }
    }

    /// The attribute an assignment writes through the instance, if it
    /// writes one: `self.a` where the scope proves `self` is this class.
    /// Any other spelling writes something the constructor does not own.
    fn python_self_attr(
        assignment: tree_sitter::Node,
        source: &str,
        qualified: &str,
        declared: &HashMap<String, Option<String>>,
    ) -> Option<String> {
        let left = assignment.child_by_field_name("left")?;
        if left.kind() != "attribute" {
            return None;
        }
        let object = left.child_by_field_name("object")?;
        if object.kind() != "identifier" {
            return None;
        }
        let field = left.child_by_field_name("attribute")?;
        if field.kind() != "identifier" {
            return None;
        }
        let object_name = source[object.byte_range()].trim();
        if declared.get(object_name) != Some(&Some(qualified.to_string())) {
            return None;
        }
        Some(source[field.byte_range()].trim().to_string())
    }

    /// Bind one constructor write through the instance: an annotation
    /// states the type, a provable right-hand side infers it, anything
    /// else poisons the attribute.
    fn python_bind_self_attr(
        assignment: tree_sitter::Node,
        source: &str,
        qualified: &str,
        declared: &HashMap<String, Option<String>>,
        timeline: &dyn Fn(usize, &str) -> Option<Option<String>>,
        attrs: &mut HashMap<String, Option<String>>,
        class_scopes: &PythonClassScopes,
    ) {
        let Some(attr) = Self::python_self_attr(assignment, source, qualified, declared) else {
            return;
        };
        // A write that may not run proves nothing: the branch not
        // taken keeps whatever the attribute held before.
        if Self::python_write_conditional(assignment) {
            Self::poison_declared(attrs, attr);
            return;
        }
        if let Some(type_node) = assignment.child_by_field_name("type") {
            if let Some(ty) = Self::python_type_name(type_node, source) {
                Self::insert_declared(attrs, attr, ty);
            }
            return;
        }
        let Some(right) = assignment.child_by_field_name("right") else {
            return;
        };
        let lookup = |proven_name: &str| match timeline(right.start_byte(), proven_name) {
            Some(ty) => Some(ty),
            None => declared.get(proven_name).cloned().or_else(|| {
                class_scopes
                    .globals
                    .and_then(|globals| globals.get(proven_name).cloned())
            }),
        };
        match Self::python_value_type(right, source, &lookup, &|head| {
            Self::python_class_lookup(
                class_scopes.scopes,
                class_scopes.scope_classes,
                class_scopes.body_classes,
                right.start_byte(),
                head,
            )
        }) {
            Some(ty) => Self::insert_declared(attrs, attr, ty),
            None => Self::poison_declared(attrs, attr),
        }
    }

    /// Poison the instance attributes one loop target writes: `for
    /// self.h in ...` unproves `h` the way any other method's write
    /// does. Anything off another object is not this class's proof.
    fn python_poison_self_target(
        target: tree_sitter::Node,
        source: &str,
        qualified: &str,
        declared: &HashMap<String, Option<String>>,
        attrs: &mut HashMap<String, Option<String>>,
    ) {
        match target.kind() {
            "attribute" => {
                let (Some(object), Some(field)) = (
                    target.child_by_field_name("object"),
                    target.child_by_field_name("attribute"),
                ) else {
                    return;
                };
                if object.kind() != "identifier" || field.kind() != "identifier" {
                    return;
                }
                let object_name = source[object.byte_range()].trim();
                if declared.get(object_name) == Some(&Some(qualified.to_string())) {
                    Self::poison_declared(attrs, source[field.byte_range()].trim().to_string());
                }
            }
            _ => {
                let mut cursor = target.walk();
                for child in target.children(&mut cursor) {
                    Self::python_poison_self_target(child, source, qualified, declared, attrs);
                }
            }
        }
    }

    /// Whether one constructor write may not run: under an `if`, a
    /// `try` outside `finally`, a loop body, or a `match` arm. Mirrors
    /// the overlay's conditional contexts, so the class pass never
    /// proves what the timeline would kill. A `with` body is
    /// straight-line, the way the overlay walks it.
    fn python_write_conditional(node: tree_sitter::Node) -> bool {
        let mut child = node;
        let mut current = node.parent();
        let mut under_finally = false;
        while let Some(parent) = current {
            if parent.kind() == "function_definition" {
                return false;
            }
            match parent.kind() {
                "if_statement" => {
                    let is_condition = child.kind() == "condition"
                        || parent
                            .child_by_field_name("condition")
                            .is_some_and(|held| held.id() == child.id());
                    if !is_condition {
                        return true;
                    }
                }
                "try_statement" => {
                    if child.kind() != "finally_clause" && !under_finally {
                        return true;
                    }
                    // The finally guarantee is consumed by its own
                    // `try`: higher statements stay conditional.
                    under_finally = false;
                }
                "finally_clause" => {
                    under_finally = true;
                }
                "for_statement" | "while_statement" => {
                    let is_head = parent
                        .child_by_field_name("left")
                        .is_some_and(|held| held.id() == child.id())
                        || parent
                            .child_by_field_name("condition")
                            .is_some_and(|held| held.id() == child.id());
                    if !is_head {
                        return true;
                    }
                }
                "match_statement" => {
                    let is_subject = parent
                        .child_by_field_name("subject")
                        .is_some_and(|held| held.id() == child.id());
                    if !is_subject {
                        return true;
                    }
                }
                "function_definition" | "class_definition" | "lambda" => return true,
                _ => {}
            }
            child = parent;
            current = parent.parent();
        }
        false
    }

    /// Poison one attribute another method writes through the instance.
    fn python_poison_self_attr(
        assignment: tree_sitter::Node,
        source: &str,
        qualified: &str,
        declared: &HashMap<String, Option<String>>,
        attrs: &mut HashMap<String, Option<String>>,
    ) {
        if let Some(attr) = Self::python_self_attr(assignment, source, qualified, declared) {
            Self::poison_declared(attrs, attr);
        }
    }

    /// Whether a deletion unproves one attribute at one byte: a `del`
    /// in the site's own function kills only the reads after it, while
    /// a `del` anywhere else kills every read — method execution order
    /// is unknowable statically. The innermost holder decides sameness:
    /// the narrowest scope holding the site is its function.
    fn python_attr_deleted(built: &PythonCallScopes, owner: &str, attr: &str, byte: usize) -> bool {
        let mut holder: Option<(usize, usize, usize)> = None;
        for (start, end, _, _) in built.scopes.iter() {
            if byte >= *start && byte < *end {
                let span = end - start;
                if holder.is_none_or(|(held_span, _, _)| span < held_span) {
                    holder = Some((span, *start, *end));
                }
            }
        }
        built
            .flow
            .attr_dels
            .iter()
            .any(|(qual, deleted, del_start, del_end, at)| {
                qual == owner
                    && deleted == attr
                    && match holder {
                        Some((_, start, end)) if *del_start == start && *del_end == end => {
                            *at < byte
                        }
                        _ => true,
                    }
            })
    }

    /// Give each Python dispatch site the type of its receiver, where
    /// the file proves one: a bare name reads the scope chain, a class
    /// name reads the class table, and a one-level attribute off a
    /// proven class reads the constructor's proof. Anything deeper, or
    /// off anything unproven, stays untyped for import resolution to
    /// read later.
    fn type_python_receivers(
        root: tree_sitter::Node,
        source: &str,
        file: Option<&str>,
        sites: &mut [RawDispatchSite],
    ) -> PythonCallScopes {
        let built = Self::python_call_scopes(root, source, file);
        for site in sites.iter_mut() {
            if site.receiver_type.is_some() || site.member.is_empty() {
                continue;
            }
            let Some(receiver) = site.receiver_expr.as_deref() else {
                continue;
            };
            let stripped = Self::strip_python_parens(receiver);
            if is_plain_name(stripped) {
                // A bound name reads as its binding; only an unbound
                // spelling reaches the class scopes.
                if !Self::python_name_bound(&built, site.byte_start, stripped) {
                    if let Some(qualified) = Self::python_class_lookup(
                        &built.scopes,
                        &built.scope_classes,
                        &built.body_classes,
                        site.byte_start,
                        stripped,
                    ) {
                        site.receiver_type = Some(qualified);
                        continue;
                    }
                }
                site.receiver_type = Self::python_resolve(&built, site.byte_start, stripped);
                // A resolved spelling that names a visible same-file
                // class records qualified, so the edge meets its
                // definition; anything else stays as written.
                if let Some(resolved) = site.receiver_type.clone() {
                    if let Some(qualified) = Self::python_class_lookup(
                        &built.scopes,
                        &built.scope_classes,
                        &built.body_classes,
                        site.byte_start,
                        resolved.as_str(),
                    ) {
                        site.receiver_type = Some(qualified);
                    }
                }
                continue;
            }
            if !is_dotted_path(stripped) {
                continue;
            }
            let mut segments = stripped.split('.');
            let base = segments.next().unwrap_or("");
            let rest: Vec<&str> = segments.collect();
            if rest.len() != 1 || !is_plain_name(base) {
                continue;
            }
            // A bound base reads as its binding; only an unbound
            // spelling reaches the class scopes.
            let mut base_type = None;
            if !Self::python_name_bound(&built, site.byte_start, base) {
                base_type = Self::python_class_lookup(
                    &built.scopes,
                    &built.scope_classes,
                    &built.body_classes,
                    site.byte_start,
                    base,
                );
            }
            let base_type =
                base_type.or_else(|| Self::python_resolve(&built, site.byte_start, base));
            let Some(base_type) = base_type else {
                continue;
            };
            // A spelling that resolves to a same-file class records
            // qualified; anything else stays as written for the
            // query-time bridge.
            let owner = Self::python_class_lookup(
                &built.scopes,
                &built.scope_classes,
                &built.body_classes,
                site.byte_start,
                base_type.as_str(),
            )
            .unwrap_or(base_type);
            if let Some(attr_types) = built.attrs.get(owner.as_str()) {
                site.receiver_type = attr_types.get(rest[0]).cloned().flatten();
                if site.receiver_type.is_some()
                    && Self::python_attr_deleted(&built, owner.as_str(), rest[0], site.byte_start)
                {
                    site.receiver_type = None;
                }
            }
        }
        built
    }

    /// Shed parenthesised spellings: `(self).m()` reads its receiver
    /// through the parentheses, the way the data-access pass reads
    /// through a splat.
    fn strip_python_parens(text: &str) -> &str {
        let mut stripped = text.trim();
        loop {
            let inner = stripped.trim();
            if inner.len() >= 2 && inner.starts_with('(') && inner.ends_with(')') {
                stripped = inner[1..inner.len() - 1].trim();
                continue;
            }
            return stripped;
        }
    }

    /// The entity owning a Python definition: the module path plus every
    /// enclosing class and function, in `__qualname__` spelling. A function
    /// nested in a function adds `<locals>`, the way tracebacks spell it:
    /// `outer.<locals>.inner` is owned by `pkg.mod.outer.<locals>`.
    ///
    /// The module is the file's path with `/` as `.` and the `.py` gone; a
    /// package's `__init__` is the package itself. A free function carries
    /// the module alone, the way a Rust free function carries its module.
    fn python_owner_qualifier(
        defined_at: tree_sitter::Node,
        source: &str,
        file_path: &str,
    ) -> Option<String> {
        let mut qualified = Self::python_module_of(file_path);
        let mut scopes = Vec::new();
        let mut parent = defined_at.parent();
        while let Some(current) = parent {
            match current.kind() {
                "class_definition" => {
                    if let Some(name) = current.child_by_field_name("name") {
                        if let Ok(text) = name.utf8_text(source.as_bytes()) {
                            scopes.push(text.to_string());
                        }
                    }
                }
                "function_definition" => {
                    if let Some(name) = current.child_by_field_name("name") {
                        if let Ok(text) = name.utf8_text(source.as_bytes()) {
                            scopes.push(format!("{text}.<locals>"));
                        }
                    }
                }
                _ => {}
            }
            parent = current.parent();
        }
        scopes.reverse();
        qualified.extend(scopes);
        if qualified.is_empty() {
            return None;
        }
        Some(qualified.join("."))
    }

    /// The module a Python file's items live in: its path with `/` as `.`
    /// and the `.py` gone, so `pkg/mod.py` is `pkg.mod`. A package's
    /// `__init__` is the package itself, the way `mod.rs` is its module in
    /// Rust, and `lib` and `main` stay as written.
    fn python_module_of(file_path: &str) -> Vec<String> {
        let without_extension = file_path.strip_suffix(".py").unwrap_or(file_path);
        let mut segments: Vec<String> = without_extension
            .split('/')
            .filter(|segment| !segment.is_empty() && *segment != ".")
            .map(str::to_string)
            .collect();
        if segments.last().is_some_and(|last| last == "__init__") {
            segments.pop();
        }
        segments
    }

    /// The entity owning a Zig definition: the module path plus every
    /// enclosing container, outermost first. `init` in `const A = struct`
    /// in `src/main.zig` is `src.main.A`, and a free function carries the
    /// module alone.
    fn zig_owner_qualifier(
        defined_at: tree_sitter::Node,
        source: &str,
        file_path: &str,
    ) -> Option<String> {
        let mut qualified: Vec<String> = file_path
            .strip_suffix(".zig")
            .unwrap_or(file_path)
            .split('/')
            .filter(|segment| !segment.is_empty() && *segment != ".")
            .map(str::to_string)
            .collect();
        let mut scopes = Vec::new();
        let mut parent = defined_at.parent();
        while let Some(current) = parent {
            if matches!(
                current.kind(),
                "struct_declaration"
                    | "enum_declaration"
                    | "union_declaration"
                    | "opaque_declaration"
                    | "error_set_declaration"
            ) {
                // A container is named by the `const` that binds it. The
                // binding is usually the parent, but an `if` arm sits
                // between the container and its `const`, so see through
                // conditions and blocks to find it.
                let mut anchor = current.parent();
                while let Some(binding) = anchor {
                    match binding.kind() {
                        "variable_declaration" => {
                            let mut cursor = binding.walk();
                            if let Some(name) = binding
                                .named_children(&mut cursor)
                                .find(|child| child.kind() == "identifier")
                            {
                                if let Ok(text) = name.utf8_text(source.as_bytes()) {
                                    scopes.push(text.to_string());
                                }
                            }
                            break;
                        }
                        "if_expression" | "if_statement" | "block" => {
                            anchor = binding.parent();
                        }
                        _ => break,
                    }
                }
            }
            parent = current.parent();
        }
        scopes.reverse();
        qualified.extend(scopes);
        if qualified.is_empty() {
            return None;
        }
        Some(qualified.join("."))
    }

    /// Type text on one line: runs of whitespace become single spaces. No
    /// comment stripping: a lifetime (`&'a T`) is not a character constant,
    /// and the guard text's treatment would eat it.
    fn one_line_type(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The entity owning a definition, in the language's own spelling.
    ///
    /// Rust keeps its module-and-owner qualifier, C++ its `ns::Class`,
    /// Python its `pkg.mod.Class`, Zig its `mod.Struct`; C has no owners.
    /// `None` where the name stands alone. The same function writes the
    /// qualifier on types, so the join contract holds: a method's qualifier
    /// is its type's qualifier plus the separator plus the type's name.
    fn owner_qualifier(
        language: Language,
        defined_at: Option<tree_sitter::Node>,
        source: &str,
        file_path: &str,
    ) -> Option<String> {
        let node = defined_at?;
        match language {
            Language::Rust => Self::rust_owner_qualifier(node, source, file_path),
            Language::Cpp => Self::cpp_owner_qualifier(node, source),
            Language::Python => Self::python_owner_qualifier(node, source, file_path),
            Language::Zig => Self::zig_owner_qualifier(node, source, file_path),
            Language::C => None,
        }
    }

    /// One predicate on one line: continuations go, comments go, and runs of
    /// whitespace become single spaces, so the same arm reads the same
    /// however the file wraps or annotates it -- and a parenthesis in a
    /// comment is not left behind to be counted as part of the condition.
    fn one_line(text: &str) -> String {
        let spliced = text.replace("\\\r\n", "").replace("\\\n", "");
        Self::without_comments(&spliced)
            .split_whitespace()
            // A continuation with trailing blanks after the backslash.
            .filter(|piece| *piece != "\\")
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The text with its `/* */` and `//` comments replaced by a space,
    /// leaving character constants alone: `'/'` opens no comment.
    fn without_comments(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut kept = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            match (bytes[at], bytes.get(at + 1)) {
                (b'/', Some(b'*')) => {
                    at = text[at + 2..]
                        .find("*/")
                        .map_or(bytes.len(), |end| at + 2 + end + 2);
                    kept.push(b' ');
                }
                (b'/', Some(b'/')) => {
                    at = text[at..].find('\n').map_or(bytes.len(), |end| at + end);
                    kept.push(b' ');
                }
                (b'\'', _) => {
                    let end = crate::guard::char_constant_end(bytes, at);
                    kept.extend_from_slice(&bytes[at..end]);
                    at = end;
                }
                (byte, _) => {
                    kept.push(byte);
                    at += 1;
                }
            }
        }
        String::from_utf8(kept).unwrap_or_else(|_| text.to_string())
    }

    /// Whether the node sits at file scope, reading through conditionals.
    fn at_file_scope(node: tree_sitter::Node) -> bool {
        let mut parent = node.parent();
        while let Some(current) = parent {
            if !Self::is_conditional_group(current.kind()) {
                return current.kind() == "translation_unit";
            }
            parent = current.parent();
        }
        false
    }

    /// Every run of siblings at file scope: the translation unit's children,
    /// and the children of each conditional it holds, recursively.
    ///
    /// A pair of siblings is what identifies a body a macro opens, and a
    /// conditional makes the pair siblings of each other inside it rather than
    /// of the file, so the runs have to be kept apart rather than flattened.
    fn file_scope_sequences<'tree>(
        root: tree_sitter::Node<'tree>,
    ) -> Vec<Vec<tree_sitter::Node<'tree>>> {
        let mut groups = vec![root];
        let mut sequences: Vec<Vec<tree_sitter::Node>> = Vec::new();
        while let Some(parent) = groups.pop() {
            let mut cursor = parent.walk();
            let children: Vec<tree_sitter::Node> = parent.children(&mut cursor).collect();
            for child in &children {
                if Self::is_conditional_group(child.kind()) {
                    groups.push(*child);
                }
            }
            sequences.push(children);
        }
        sequences
    }

    /// The field declarations of a struct or union body, including the ones a
    /// preprocessor conditional holds.
    ///
    /// ```text
    /// struct task_struct {
    ///         int always;
    /// #ifdef CONFIG_SMP
    ///         int on_cpu;
    /// #endif
    /// ```
    ///
    /// The grammar puts that declaration inside a `preproc_ifdef` node rather
    /// than directly in the body, so reading only the body's own children
    /// drops every member a config option guards. task_struct declares 263
    /// members and 140 were recorded.
    ///
    /// Every arm is read. Which one a build takes is not knowable from the
    /// source, and a member declared in either is one the type can have.
    fn field_declarations<'tree>(body: tree_sitter::Node<'tree>) -> Vec<tree_sitter::Node<'tree>> {
        let body_id = body.id();
        let mut declarations = Vec::new();
        let mut visit = |node: tree_sitter::Node<'tree>| -> bool {
            // The walk descends only where the stack went: the body and
            // conditional groups. Anything else is dropped unvisited, and a
            // field is collected, not descended into.
            if node.kind() == "field_declaration" {
                declarations.push(node);
                return false;
            }
            node.id() == body_id || Self::is_conditional_group(node.kind())
        };
        preorder_prune(body, &mut visit);

        // A stack reverses each level; the source order is what a reader of
        // the type expects, and what an offset comparison needs.
        declarations.sort_by_key(|node| node.start_byte());
        declarations
    }

    fn parse_zig_parameters(node: tree_sitter::Node, source: &str) -> Vec<ParameterInfo> {
        let mut parameters = Vec::new();
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() != "parameter" {
                continue;
            }
            let name = child
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].to_string())
                .unwrap_or_default();
            let type_name = child
                .child_by_field_name("type")
                .map(|n| collapse_whitespace(&source[n.byte_range()]))
                .unwrap_or_default();
            if name.is_empty() && type_name.is_empty() {
                continue;
            }
            parameters.push(ParameterInfo {
                name,
                type_name,
                type_file_path: None,
                type_git_file_hash: None,
            });
        }
        parameters
    }

    fn parse_zig_container_fields(body_node: tree_sitter::Node, source: &str) -> Vec<FieldInfo> {
        let mut members = Vec::new();
        let mut cursor = body_node.walk();
        for child in body_node.children(&mut cursor) {
            if child.kind() != "container_field" {
                continue;
            }
            let name_node = child.child_by_field_name("name");
            let type_node = child.child_by_field_name("type");
            let (name, type_name) = match (name_node, type_node) {
                (Some(name), Some(ty)) => (
                    source[name.byte_range()].to_string(),
                    collapse_whitespace(&source[ty.byte_range()]),
                ),
                (Some(name), None) => (source[name.byte_range()].to_string(), String::new()),
                (None, Some(ty)) => (String::new(), collapse_whitespace(&source[ty.byte_range()])),
                (None, None) => continue,
            };
            if name.is_empty() && type_name.is_empty() {
                continue;
            }
            members.push(FieldInfo {
                name,
                type_name,
                offset: None,
            });
        }
        members
    }

    /// Fields of a Rust struct.
    ///
    /// The type is reduced to the aggregate it names, so that a chain like
    /// `self.inner.write()` can be walked: what a member is declared as has
    /// to match what a receiver is typed as, and receivers are recorded
    /// without their references or generic arguments.
    fn parse_rust_container_fields(body_node: tree_sitter::Node, source: &str) -> Vec<FieldInfo> {
        let mut members = Vec::new();
        let mut cursor = body_node.walk();
        for child in body_node.children(&mut cursor) {
            if child.kind() != "field_declaration" {
                continue;
            }
            let (Some(name), Some(type_node)) = (
                child.child_by_field_name("name"),
                child.child_by_field_name("type"),
            ) else {
                continue;
            };
            members.push(FieldInfo {
                name: source[name.byte_range()].to_string(),
                type_name: Self::rust_type_name(type_node, source)
                    .unwrap_or_else(|| collapse_whitespace(&source[type_node.byte_range()])),
                offset: None,
            });
        }
        members
    }

    fn parse_zig_error_members(body_node: tree_sitter::Node, source: &str) -> Vec<FieldInfo> {
        let mut members = Vec::new();
        let mut cursor = body_node.walk();
        for child in body_node.children(&mut cursor) {
            if child.kind() != "identifier" {
                continue;
            }
            let name = source[child.byte_range()].to_string();
            if name.is_empty() {
                continue;
            }
            members.push(FieldInfo {
                name,
                type_name: String::new(),
                offset: None,
            });
        }
        members
    }

    fn parse_struct_members_from_node(
        &self,
        body_node: tree_sitter::Node,
        source: &str,
        language: Language,
    ) -> Vec<FieldInfo> {
        match body_node.kind() {
            "error_set_declaration" => return Self::parse_zig_error_members(body_node, source),
            "struct_declaration" | "enum_declaration" | "union_declaration"
            | "opaque_declaration" => {
                return Self::parse_zig_container_fields(body_node, source);
            }
            // C names its struct body the same thing, and its fields carry a
            // declarator rather than a name.
            "field_declaration_list" if matches!(language, Language::Rust) => {
                return Self::parse_rust_container_fields(body_node, source);
            }
            _ => {}
        }

        let mut members = Vec::new();

        for declaration in Self::field_declarations(body_node) {
            if let Some(field_info) = self.parse_field_declaration_node(declaration, source, "") {
                members.extend(field_info);
            }
        }

        // Fallback to string-based parsing if Tree-sitter parsing didn't find anything
        if members.is_empty() {
            members = self.parse_struct_members_string_fallback(&source[body_node.byte_range()]);
        }

        members
    }

    fn parse_field_declaration_node(
        &self,
        field_decl_node: tree_sitter::Node,
        source: &str,
        prefix: &str,
    ) -> Option<Vec<FieldInfo>> {
        let type_node = field_decl_node.child_by_field_name("type")?;
        let base_type = Self::render_declaration_type(field_decl_node, type_node, source);
        let inline_body = Self::inline_aggregate_body(type_node);

        let mut fields = Vec::new();
        let mut cursor = field_decl_node.walk();
        let declarators: Vec<tree_sitter::Node> = field_decl_node
            .children_by_field_name("declarator", &mut cursor)
            .collect();

        // An anonymous member declares no name of its own: C makes its members
        // members of the enclosing struct, reachable as `parent->inner`.
        if declarators.is_empty() {
            let body = inline_body?;
            return Some(self.parse_struct_members_from_node_prefixed(body, source, prefix));
        }

        for declarator in declarators {
            let Some(name_node) = Self::innermost_declarator_name(declarator) else {
                continue;
            };
            let name = source[name_node.byte_range()].to_string();
            // Error recovery can leave a zero-width identifier behind.
            if name.is_empty() {
                continue;
            }
            let shape = Self::abstract_declarator(declarator, name_node, source);

            let type_name = if shape.is_empty() {
                base_type.clone()
            } else {
                format!("{base_type} {shape}")
            };

            fields.push(FieldInfo {
                name: format!("{prefix}{name}"),
                type_name,
                offset: None,
            });

            // An inline aggregate has no name to look its members up by, so
            // report them here, qualified by the member that holds them.
            if let Some(body) = inline_body {
                let nested_prefix = format!("{prefix}{name}.");
                fields.extend(self.parse_struct_members_from_node_prefixed(
                    body,
                    source,
                    &nested_prefix,
                ));
            }
        }

        if fields.is_empty() {
            None
        } else {
            Some(fields)
        }
    }

    /// The body of an inline `struct`/`union`/`enum` definition, if the type is
    /// spelled out here rather than referred to by name.
    fn inline_aggregate_body(type_node: tree_sitter::Node) -> Option<tree_sitter::Node> {
        match type_node.kind() {
            "struct_specifier" | "union_specifier" => type_node.child_by_field_name("body"),
            _ => None,
        }
    }

    fn parse_struct_members_from_node_prefixed(
        &self,
        body_node: tree_sitter::Node,
        source: &str,
        prefix: &str,
    ) -> Vec<FieldInfo> {
        let mut members = Vec::new();
        for declaration in Self::field_declarations(body_node) {
            if let Some(fields) = self.parse_field_declaration_node(declaration, source, prefix) {
                members.extend(fields);
            }
        }

        members
    }

    /// Render a declaration's type, including qualifiers that sit beside the
    /// type node rather than inside it (`const char *x` keeps its `const`).
    fn render_declaration_type(
        decl_node: tree_sitter::Node,
        type_node: tree_sitter::Node,
        source: &str,
    ) -> String {
        let mut parts = Vec::new();
        let mut cursor = decl_node.walk();
        for child in decl_node.children(&mut cursor) {
            if child.start_byte() >= type_node.start_byte() {
                break;
            }
            if matches!(child.kind(), "type_qualifier" | "storage_class_specifier") {
                parts.push(collapse_whitespace(&source[child.byte_range()]));
            }
        }
        parts.push(Self::render_type_node(type_node, source));

        parts.join(" ")
    }

    /// Render the type of a declaration, keeping an inline aggregate short.
    fn render_type_node(type_node: tree_sitter::Node, source: &str) -> String {
        let keyword = match type_node.kind() {
            "struct_specifier" => Some("struct"),
            "union_specifier" => Some("union"),
            "enum_specifier" => Some("enum"),
            _ => None,
        };

        if let Some(keyword) = keyword {
            if type_node.child_by_field_name("body").is_some() {
                return match type_node.child_by_field_name("name") {
                    Some(name) => format!("{keyword} {} {{...}}", &source[name.byte_range()]),
                    None => format!("{keyword} {{...}}"),
                };
            }
        }

        collapse_whitespace(&source[type_node.byte_range()])
    }

    /// Follow a declarator down to the identifier it declares, without
    /// descending into a function declarator's parameters.
    ///
    /// tree-sitter-cpp hangs the identifier of a reference declarator
    /// (`&o`) off no `declarator` field, so the generic arm bails and the
    /// name stays glued to the type (`const Box &o` in the class against
    /// `const Box & o` out of line, which no whitespace fold can join).
    /// A parameter pack (`Args... args`) hangs its identifier off a
    /// variadic_declarator the same way, so that node steps down to its
    /// child too, leaving the `...` in the abstract shape beside the
    /// name it declares.
    fn innermost_declarator_name(declarator: tree_sitter::Node) -> Option<tree_sitter::Node> {
        let mut node = declarator;

        loop {
            match node.kind() {
                "field_identifier" | "identifier" | "type_identifier" => return Some(node),
                "parenthesized_declarator" | "reference_declarator" | "variadic_declarator" => {
                    node = node.named_child(0)?
                }
                _ => node = node.child_by_field_name("declarator")?,
            }
        }
    }

    /// The declarator with its identifier removed: `(*read)(struct file *f)`
    /// becomes `(*)(struct file *f)`, `*next` becomes `*`, `x[4]` becomes `[4]`.
    fn abstract_declarator(
        declarator: tree_sitter::Node,
        name_node: tree_sitter::Node,
        source: &str,
    ) -> String {
        let text = &source[declarator.byte_range()];
        let start = name_node.start_byte() - declarator.start_byte();
        let end = name_node.end_byte() - declarator.start_byte();

        collapse_whitespace(&format!("{}{}", &text[..start], &text[end..]))
    }

    fn parse_single_field_declaration_line(&self, line: &str) -> Vec<FieldInfo> {
        let mut fields = Vec::new();

        // Handle complex field declarations including pointers, arrays, and bit fields
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let last_part = parts.last().unwrap_or(&"");

            // Extract field name and modifiers from the last part
            let (field_name, field_modifiers) = self.extract_field_name_and_modifiers(last_part);

            if !field_name.is_empty() {
                // Build complete type string
                let base_type = parts[..parts.len() - 1].join(" ");
                let complete_type = if field_modifiers.is_empty() {
                    base_type
                } else {
                    format!("{base_type} {field_modifiers}")
                };

                fields.push(FieldInfo {
                    name: field_name,
                    type_name: complete_type,
                    offset: None,
                });
            }
        }

        fields
    }

    fn extract_field_name_and_modifiers(&self, declarator: &str) -> (String, String) {
        // Handle various patterns:
        // *name -> name, with pointer in modifiers
        // name[SIZE] -> name, with array in modifiers
        // name:bits -> name, with bit field info
        // *name[SIZE] -> name, with pointer and array

        let mut name = declarator.to_string();
        let mut modifiers = Vec::new();

        // Handle bit fields (name:bits)
        if let Some(colon_pos) = name.find(':') {
            let bits = name[colon_pos..].to_string();
            name = name[..colon_pos].to_string();
            modifiers.push(bits);
        }

        // Handle arrays (name[size] or name[])
        if let Some(bracket_start) = name.find('[') {
            let array_part = name[bracket_start..].to_string();
            name = name[..bracket_start].to_string();
            modifiers.insert(0, array_part); // Insert at beginning to maintain order
        }

        // Handle pointers (*name, **name, etc.)
        let mut pointer_count = 0;
        while name.starts_with('*') {
            pointer_count += 1;
            name = name[1..].to_string();
        }
        if pointer_count > 0 {
            modifiers.insert(0, "*".repeat(pointer_count));
        }

        // Clean up the name
        let clean_name = name.trim().to_string();

        // Only return valid identifiers
        if clean_name.chars().all(|c| c.is_alphanumeric() || c == '_') && !clean_name.is_empty() {
            (clean_name, modifiers.join(""))
        } else {
            (String::new(), String::new())
        }
    }

    fn parse_struct_members_string_fallback(&self, body_text: &str) -> Vec<FieldInfo> {
        let mut members = Vec::new();

        // Basic field parsing - look for declarations ending with semicolon
        for line in body_text.lines() {
            let line = line.trim();
            if line.ends_with(';')
                && !line.is_empty()
                && !line.starts_with("//")
                && !line.starts_with("/*")
            {
                let line = line.trim_end_matches(';').trim();

                // Skip empty lines and comments
                if line.is_empty() {
                    continue;
                }

                // Use the improved parsing logic
                let mut parsed_fields = self.parse_single_field_declaration_line(line);
                members.append(&mut parsed_fields);
            }
        }

        members
    }

    /// Extract return type from the full function definition text
    fn extract_return_type_from_function(
        &self,
        function_node: tree_sitter::Node,
        source: &str,
        function_name: &Option<String>,
    ) -> String {
        let function_text = &source[function_node.byte_range()];

        // Find the function name position to know where the return type ends
        if let Some(name) = function_name {
            if let Some(name_pos) = function_text.find(name) {
                let return_type_text = &function_text[..name_pos].trim();

                // Extract everything before the function name as the return type
                // Remove common storage class and function specifiers that aren't part of the return type
                let mut parts: Vec<&str> = return_type_text.split_whitespace().collect();

                // Remove storage class specifiers and function specifiers, but keep type-related keywords
                parts.retain(|&part| {
                    !matches!(part, "static" | "extern" | "inline" | "auto" | "register")
                });

                let return_type = parts.join(" ");

                if return_type.is_empty() {
                    "void".to_string()
                } else {
                    return_type
                }
            } else {
                "void".to_string()
            }
        } else {
            "void".to_string()
        }
    }

    fn parse_macro_parameters(&self, params_text: &str) -> Vec<String> {
        let cleaned = params_text
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        if cleaned.is_empty() {
            return Vec::new();
        }

        cleaned
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    }

    // REMOVED: extract_call_relationships method
    // This method was removed because call relationships are now embedded directly
    // in function JSON columns during parsing, making separate call relationship
    // extraction unnecessary. The optimized approach stores calls as JSON arrays
    // within each FunctionInfo record rather than maintaining separate call tables.

    /// Analyze file with type resolution using a global type registry
    /// Resolve types for already-analyzed results without re-parsing the file
    pub fn resolve_types_for_analysis(
        &self,
        mut functions: Vec<FunctionInfo>,
        types: &[TypeInfo],
        global_types: &GlobalTypeRegistry,
    ) -> Vec<FunctionInfo> {
        // Build local type map from current file - typedefs are now included in types with kind="typedef"
        let mut local_types = HashMap::new();
        for type_info in types {
            local_types.insert(
                type_info.name.clone(),
                (type_info.file_path.clone(), type_info.git_file_hash.clone()),
            );
        }

        // Resolve function parameter types
        for function in &mut functions {
            function.parameters =
                self.resolve_parameter_types(&function.parameters, &local_types, global_types);
        }

        functions
    }

    pub fn analyze_file_with_type_resolution(
        &mut self,
        file_path: &Path,
        source_root: Option<&Path>,
        global_types: &GlobalTypeRegistry,
    ) -> Result<(Vec<FunctionInfo>, Vec<TypeInfo>, Vec<FunctionInfo>)> {
        // First do normal analysis
        let (mut functions, types, macros) =
            self.analyze_file_with_source_root(file_path, source_root)?;

        // Resolve types for functions - typedefs are now included in types
        functions = self.resolve_types_for_analysis(functions, &types, global_types);

        Ok((functions, types, macros))
    }

    /// Resolve parameter types using local and global type registries
    fn resolve_parameter_types(
        &self,
        parameters: &[ParameterInfo],
        local_types: &HashMap<String, (String, String)>,
        global_types: &GlobalTypeRegistry,
    ) -> Vec<ParameterInfo> {
        parameters
            .iter()
            .map(|param| {
                let (type_file_path, type_git_file_hash) =
                    self.lookup_parameter_type(&param.type_name, local_types, global_types);

                ParameterInfo {
                    name: param.name.clone(),
                    type_name: param.type_name.clone(),
                    type_file_path,
                    type_git_file_hash,
                }
            })
            .collect()
    }

    /// Look up type information for a parameter type name
    fn lookup_parameter_type(
        &self,
        type_name: &str,
        local_types: &HashMap<String, (String, String)>,
        global_types: &GlobalTypeRegistry,
    ) -> (Option<String>, Option<String>) {
        // Clean the type name by removing decorations
        let cleaned_name = self.clean_parameter_type_name(type_name);

        // First check local types (same file)
        if let Some((file_path, hash)) = local_types.get(&cleaned_name) {
            return (Some(file_path.clone()), Some(hash.clone()));
        }

        // Then check global types (other files)
        if let Some((file_path, hash)) = global_types.lookup_type(&cleaned_name) {
            return (Some(file_path), Some(hash));
        }

        // Check for common variations
        for variant in self.generate_type_name_variants(&cleaned_name) {
            if let Some((file_path, hash)) = local_types.get(&variant) {
                return (Some(file_path.clone()), Some(hash.clone()));
            }
            if let Some((file_path, hash)) = global_types.lookup_type(&variant) {
                return (Some(file_path), Some(hash));
            }
        }

        // Type not found - could be built-in type or external
        (None, None)
    }

    /// Clean type name for parameter lookup
    fn clean_parameter_type_name(&self, type_name: &str) -> String {
        let cleaned = type_name
            .trim()
            .replace("const ", "")
            .replace("volatile ", "")
            .replace("static ", "")
            .replace("extern ", "")
            .replace("inline ", "")
            .replace(" *", "")
            .replace("*", "")
            .replace(" &", "")
            .replace("&", "")
            .trim()
            .to_string();

        // Handle array syntax like "char[256]" or "unsigned long [ 2 ]"
        if let Some(bracket_pos) = cleaned.find('[') {
            cleaned[..bracket_pos].trim().to_string()
        } else {
            cleaned
        }
    }

    /// Generate common variations of type names for lookup
    fn generate_type_name_variants(&self, base_name: &str) -> Vec<String> {
        let mut variants = Vec::new();

        // Add struct prefix if not present
        if !base_name.starts_with("struct ")
            && !base_name.starts_with("union ")
            && !base_name.starts_with("enum ")
        {
            variants.push(format!("struct {base_name}"));
            variants.push(format!("union {base_name}"));
            variants.push(format!("enum {base_name}"));
        }

        // Remove struct/union/enum prefix if present
        if let Some(stripped) = base_name.strip_prefix("struct ") {
            variants.push(stripped.to_string());
        } else if let Some(stripped) = base_name.strip_prefix("union ") {
            variants.push(stripped.to_string());
        } else if let Some(stripped) = base_name.strip_prefix("enum ") {
            variants.push(stripped.to_string());
        }

        variants
    }

    /// Build a local type map from current file's types (typedefs are included as types with kind="typedef")
    pub fn build_local_type_map(&self, types: &[TypeInfo]) -> HashMap<String, (String, String)> {
        let mut local_types = HashMap::new();

        for type_info in types {
            local_types.insert(
                type_info.name.clone(),
                (type_info.file_path.clone(), type_info.git_file_hash.clone()),
            );
        }

        local_types
    }

    /// Extract types used by a function (parameters and return type)
    fn extract_function_types(
        &self,
        return_type: &str,
        parameters: &[ParameterInfo],
    ) -> Vec<String> {
        let mut types = Vec::new();

        // Extract from return type
        if let Some(cleaned_type) = self.extract_type_name_from_declaration(return_type) {
            if !self.is_primitive_type(&cleaned_type) {
                types.push(cleaned_type);
            }
        }

        // Extract from parameters
        for param in parameters {
            if let Some(cleaned_type) = self.extract_type_name_from_declaration(&param.type_name) {
                if !self.is_primitive_type(&cleaned_type) {
                    types.push(cleaned_type);
                }
            }
        }

        // Remove duplicates and sort
        types.sort();
        types.dedup();
        types
    }

    /// Extract types referenced by a type's members
    fn extract_type_referenced_types(&self, members: &[FieldInfo]) -> Vec<String> {
        let mut types = Vec::new();

        for member in members {
            if let Some(cleaned_type) = self.extract_type_name_from_declaration(&member.type_name) {
                if !self.is_primitive_type(&cleaned_type) {
                    types.push(cleaned_type);
                }
            }
        }

        // Remove duplicates and sort
        types.sort();
        types.dedup();
        types
    }

    /// Extract clean type name from a type declaration (removes pointers, const, etc.)
    fn extract_type_name_from_declaration(&self, type_declaration: &str) -> Option<String> {
        let cleaned = type_declaration
            .trim()
            .replace("const ", "")
            .replace("volatile ", "")
            .replace("static ", "")
            .replace("extern ", "")
            .replace("inline ", "")
            .replace(" *", "")
            .replace("*", "")
            .replace(" &", "")
            .replace("&", "");

        // Handle array syntax like "char[256]" or "unsigned long[2]"
        let array_cleaned = if let Some(bracket_pos) = cleaned.find('[') {
            cleaned[..bracket_pos].trim().to_string()
        } else {
            cleaned
        };

        let words: Vec<&str> = array_cleaned.split_whitespace().collect();
        if words.is_empty() {
            return None;
        }

        // Handle struct/union/enum types
        if words[0] == "struct" || words[0] == "union" || words[0] == "enum" {
            if words.len() >= 2 {
                Some(words[1].to_string())
            } else {
                None
            }
        } else {
            // Filter out compiler directives and return the main type
            let filtered_words: Vec<&str> = words
                .into_iter()
                .filter(|word| !word.starts_with("__"))
                .collect();

            if filtered_words.is_empty() {
                None
            } else {
                Some(filtered_words.join(" "))
            }
        }
    }

    /// Check if a type name is a primitive type
    fn is_primitive_type(&self, type_name: &str) -> bool {
        matches!(
            type_name,
            "void"
                | "char"
                | "short"
                | "int"
                | "long"
                | "long long"
                | "unsigned"
                | "unsigned long long"
                | "float"
                | "double"
                | "int8_t"
                | "int16_t"
                | "int32_t"
                | "int64_t"
                | "uint8_t"
                | "uint16_t"
                | "uint32_t"
                | "uint64_t"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "s8"
                | "s16"
                | "s32"
                | "s64"
                | "__u8"
                | "__u16"
                | "__u32"
                | "__u64"
                | "__s8"
                | "__s16"
                | "__s32"
                | "__s64"
                | "u_int"
                | "uint"
                | "U32"
                | "size_t"
                | "ssize_t"
                | "ptrdiff_t"
                | "intptr_t"
                | "uintptr_t"
                | "off_t"
                | "loff_t"
                | "bool"
                | "_Bool"
        )
    }

    /// Parse a macro body as C and report what it calls and which types it
    /// names.
    ///
    /// A `#define` body is not a translation unit — it can be an expression,
    /// a statement, a declaration or an initializer — so it is tried in each
    /// of those contexts and the cleanest parse wins.
    fn macro_body_calls_and_types(
        parser: &mut tree_sitter::Parser,
        queries: &LanguageQueries,
        body: &str,
    ) -> MacroBodyFacts {
        let body = body.trim();
        if body.is_empty() {
            return MacroBodyFacts::default();
        }

        let Some((tree, wrapped, prefix_len)) = Self::parse_macro_body(parser, body) else {
            return MacroBodyFacts {
                calls: Self::scan_macro_body_calls(body),
                ..Default::default()
            };
        };

        let mut calls = Vec::new();
        let mut any_call = false;
        let mut cursor = QueryCursor::new();
        let mut captures =
            cursor.captures(&queries.call_query, tree.root_node(), wrapped.as_bytes());
        while let Some((call_match, _)) = captures.next() {
            for capture in call_match.captures() {
                match queries.call_query.capture_names()[capture.index as usize] {
                    "function_name" => {
                        let name = &wrapped[capture.node.byte_range()];
                        if !name.is_empty() {
                            calls.push(name.to_string());
                        }
                    }
                    // A call that names no function is still a call, and
                    // knowing one is there is what keeps the scan below off.
                    "call" | "method_call" | "deref_call" | "macro_call" => any_call = true,
                    _ => {}
                }
            }
        }

        let mut types = Vec::new();
        let mut visit = |node: tree_sitter::Node| -> bool {
            match node.kind() {
                "struct_specifier" | "union_specifier" | "enum_specifier" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        types.push(wrapped[name.byte_range()].to_string());
                    }
                }
                "type_identifier" => types.push(wrapped[node.byte_range()].to_string()),
                _ => {}
            }
            true
        };
        preorder_prune(tree.root_node(), &mut visit);

        // Plenty of bodies are fragments that are not valid C on their own —
        // `"prefix: " fmt` and friends — and parse into something with no call
        // in it. Scanning finds the call there; the parse is what keeps the
        // scan from reading grouping parens as calls in the ordinary case.
        //
        // A body whose only call goes through a member has no function to
        // name, and scanning it reads the member as one: `(p)->func->target(p)`
        // is not a call to `target`. The dispatch is recorded as a site.
        if calls.is_empty() && !any_call {
            calls = Self::scan_macro_body_calls(body);
        }

        // The wrapper introduces names of its own; they are not the macro's.
        calls.retain(|name| !name.starts_with("__semcode_"));
        types.retain(|name| !name.starts_with("__semcode_"));

        calls.sort();
        calls.dedup();
        types.sort();
        types.dedup();

        // A macro body dispatches like any other code: `((o)->run())` is a
        // call through a member wherever it is written. Positions are in the
        // wrapped text, and the caller maps them back to the file.
        let extraction = Self::extract_all_calls_optimized(queries, &tree, &wrapped, Language::C)
            .unwrap_or_default();
        let mut sites = extraction.member_sites;

        // A macro body can install a function as well as call one, when it
        // declares the thing it initialises:
        //
        //     #define DEFINE_OPS(name, fn) struct ops name = { .run = fn }
        //
        // A bare `{ .run = fn }` states no type — the wrapper's type is the
        // wrapper's, not the macro's — so it registers nothing, as elsewhere.
        // The fused walk already collected these; the wrapper prefix is
        // stripped below like the sites above.
        let mut registrations = extraction.registrations;
        registrations.retain(|r| !r.container_type.starts_with("__semcode_"));

        // The wrapper sits on one line before the body, so a position maps
        // back by subtracting its length; a body spanning several lines keeps
        // its own line offsets.
        sites.retain(|site| site.byte_start >= prefix_len);
        for site in &mut sites {
            site.byte_start -= prefix_len;
        }
        registrations.retain(|r| r.byte_start >= prefix_len);
        for registration in &mut registrations {
            registration.byte_start -= prefix_len;
        }

        // A macro body hands a function over as well as calling one:
        //
        //     #define printk(fmt, ...) printk_index_wrap(_printk, fmt, ...)
        //
        // Reading the handover only outside macros is why `callers _printk`
        // named four functions in a tree where 5,729 call it.
        let mut argument_functions = extraction.argument_functions;
        argument_functions.retain(|argument| {
            !argument.callee.starts_with("__semcode_")
                && !argument.target.starts_with("__semcode_")
                && argument.byte_start >= prefix_len
        });
        for argument in &mut argument_functions {
            argument.byte_start -= prefix_len;
        }

        MacroBodyFacts {
            calls,
            types,
            sites,
            registrations,
            argument_functions,
        }
    }

    /// Parse a macro body in whichever context it fits: the tree, the text it
    /// was parsed in, and how far the wrapper pushed the body along, so node
    /// ranges can be read back into the file.
    ///
    /// A body that does not parse cleanly is used anyway, structure included.
    /// That is deliberate and measured: harvesting sites and registrations
    /// only from an error-free parse costs 819 registrations and 134 dispatch
    /// sites on a Linux tree, to remove 29 wrong rows. A body full of token
    /// pasting never parses cleanly, and its `.read = seq_read` says what it
    /// installs regardless.
    ///
    /// What error recovery does invent is filtered where it can be recognised
    /// rather than by refusing the tree: a member named after a keyword and a
    /// member call with no receiver are both impossible in C, and both are
    /// dropped. Between them they cover the assembler bodies, which is where
    /// invented structure was actually coming from.
    fn parse_macro_body(
        parser: &mut tree_sitter::Parser,
        body: &str,
    ) -> Option<(Tree, String, usize)> {
        const CONTEXTS: [(&str, &str); 3] = [
            ("void __semcode_body(void) { ", "; }"),
            ("", ""),
            ("struct __semcode_s __semcode_v = ", ";"),
        ];

        let mut best: Option<(Tree, String, usize, usize)> = None;

        for (prefix, suffix) in CONTEXTS {
            let wrapped = format!("{prefix}{body}{suffix}");
            let Some(tree) = parser.parse(&wrapped, None) else {
                continue;
            };

            // Macro bodies are always parsed as C, whatever file they came
            // from; the counter follows the tree that was walked.
            let errors = Self::count_parse_errors(tree.root_node());
            if errors == 0 {
                return Some((tree, wrapped, prefix.len()));
            }

            match &best {
                Some((_, _, _, fewest)) if *fewest <= errors => {}
                _ => best = Some((tree, wrapped, prefix.len(), errors)),
            }
        }

        best.map(|(tree, wrapped, prefix_len, _)| (tree, wrapped, prefix_len))
    }

    fn count_parse_errors(node: tree_sitter::Node) -> usize {
        if !node.has_error() {
            return 0;
        }

        let mut errors = 0;
        let mut visit = |node: tree_sitter::Node| -> bool {
            if node.is_error() || node.is_missing() {
                errors += 1;
            }
            true
        };
        preorder_prune(node, &mut visit);

        errors
    }

    /// Identifiers immediately before a '(' in a macro body, less the
    /// keywords that take a parenthesised operand without being a call.
    fn scan_macro_body_calls(body: &str) -> Vec<String> {
        const NOT_CALLS: [&str; 12] = [
            "if",
            "for",
            "while",
            "switch",
            "return",
            "sizeof",
            "typeof",
            "__typeof__",
            "defined",
            "case",
            "do",
            "else",
        ];

        let mut calls = Vec::new();
        for (offset, _) in body.match_indices('(') {
            let before = body[..offset].trim_end();
            // Step back over the delimiter by its own width: a body can hold
            // any UTF-8, and slicing at delimiter + 1 splits a character.
            let start = before
                .char_indices()
                .rev()
                .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(0);
            let name = &before[start..];

            let is_identifier = !name.is_empty()
                && !name.starts_with(|c: char| c.is_numeric())
                && name.chars().all(|c| c.is_alphanumeric() || c == '_');
            if is_identifier && !NOT_CALLS.contains(&name) {
                calls.push(name.to_string());
            }
        }

        calls
    }

    /// Whether a declaration folds into one of the definitions beside it.
    ///
    /// Only C++ overloads, so only there is the declaration matched on its
    /// parameter type sequence: names differ between a prototype and its
    /// body, so only canonicalised types compare. Every other language
    /// folds unconditionally; C has no overloading, so a prototype always
    /// announces the one definition its key names, however each side spells
    /// the parameters (`baz()` beside `baz(void)`, `int a[]` beside
    /// `int *a`).
    ///
    /// The match compares parameter types and trailing qualifiers: a
    /// `const` declaration folds into the `const` body, never the plain
    /// one beside it, carrying the bit with it. A plain declaration is a
    /// separate overload, not a prototype of the `const` body, so it
    /// keeps its own row. Definitions at different lines still survive
    /// beside each other, so the const and plain bodies of one name
    /// coexist as two rows.
    ///
    /// A folding declaration carries its virtual-ness onto the definition
    /// it announces: the declaration is the row that spells it, and
    /// dropping the bit with the row would lose what the file proves.
    /// Only the declaration's own spelling travels, onto the definition
    /// spelling the same trailing qualifiers; nothing here inherits
    /// from another class.
    fn fold_declaration_into_definition(
        declaration: &FunctionInfo,
        definitions: &mut [FunctionInfo],
        match_parameters: bool,
    ) -> bool {
        if !match_parameters {
            let folded = !definitions.is_empty();
            if folded {
                for definition in definitions.iter_mut() {
                    definition.is_virtual |= declaration.is_virtual;
                }
            }
            return folded;
        }
        let mut folded = false;
        for definition in definitions.iter_mut() {
            if crate::types::normalised_param_types(&declaration.parameters)
                == crate::types::normalised_param_types(&definition.parameters)
                && declaration.method_qualifiers == definition.method_qualifiers
            {
                definition.is_virtual |= declaration.is_virtual;
                folded = true;
            }
        }
        folded
    }

    /// Extract the path from an `#include` argument, stopping at the closing `"` or `>`
    /// to ignore trailing comments.
    fn parse_include_arg(raw: &str) -> Option<(String, bool)> {
        let trimmed = raw.trim_start();
        if let Some(rest) = trimmed.strip_prefix('"') {
            let end = rest.find('"')?;
            let target = rest[..end].trim();
            return (!target.is_empty()).then(|| (target.to_string(), false));
        }
        if let Some(rest) = trimmed.strip_prefix('<') {
            let end = rest.find('>')?;
            let target = rest[..end].trim();
            return (!target.is_empty()).then(|| (target.to_string(), true));
        }
        None
    }

    /// Checks for a top-level `static` specifier before the declarator, ignoring
    /// bodies and parameter lists (e.g. `int dst[static 10]`). Also inspects
    /// adjacent `ERROR` nodes produced when macros like `__init` confuse Tree-sitter.
    fn has_static_storage_class_node(node: tree_sitter::Node, source: &str) -> bool {
        fn subtree_has_static(sub: tree_sitter::Node, source: &str) -> bool {
            if sub.kind() == "comment" || sub.kind() == "string_literal" {
                return false;
            }
            if sub.kind() == "storage_class_specifier"
                && source[sub.byte_range()].trim() == "static"
            {
                return true;
            }
            if sub.child_count() == 0 && source[sub.byte_range()].trim() == "static" {
                return true;
            }
            let mut cursor = sub.walk();
            for child in sub.children(&mut cursor) {
                if subtree_has_static(child, source) {
                    return true;
                }
            }
            false
        }

        // Reject `ERROR` nodes containing statement/block tokens so an earlier syntax
        // error cannot bleed its `static` onto the next function.
        let is_plausible_specifier_error = |err: tree_sitter::Node| -> bool {
            let text = &source[err.byte_range()];
            !text.contains([';', '{', '}', '=']) && subtree_has_static(err, source)
        };

        let declarator_start = node
            .child_by_field_name("declarator")
            .map(|d| d.start_byte())
            .unwrap_or(node.end_byte());
        let mut cursor = node.walk();
        let mut found_static = false;
        for child in node.children(&mut cursor) {
            if child.start_byte() >= declarator_start || child.kind() == "compound_statement" {
                break;
            }
            if child.kind() == "storage_class_specifier"
                && source[child.byte_range()].trim() == "static"
            {
                found_static = true;
            } else if child.kind() == "ERROR" {
                if source[child.byte_range()].contains([';', '{', '}', '=']) {
                    // Earlier broken declaration ended here; discard any `static` seen before it.
                    found_static = false;
                } else if subtree_has_static(child, source) {
                    found_static = true;
                }
            }
        }
        if found_static {
            return true;
        }
        // Tree-sitter can place `static` in a preceding sibling `ERROR` node when a
        // macro attribute (e.g. `__init`) sits before the declarator.
        if let Some(prev) = node.prev_sibling() {
            if prev.kind() == "ERROR"
                && prev.end_byte() <= node.start_byte()
                && Self::is_only_whitespace_or_comments(&source[prev.end_byte()..node.start_byte()])
                && is_plausible_specifier_error(prev)
            {
                return true;
            }
        }
        false
    }

    fn is_only_whitespace_or_comments(slice: &str) -> bool {
        let bytes = slice.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_whitespace() {
                i += 1;
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    }

    fn is_in_anonymous_cpp_namespace(defined_at: tree_sitter::Node) -> bool {
        let mut parent = defined_at.parent();
        while let Some(current) = parent {
            if current.kind() == "namespace_definition"
                && current.child_by_field_name("name").is_none()
            {
                return true;
            }
            parent = current.parent();
        }
        false
    }

    /// Class `static` methods have external linkage (unless in an anonymous namespace);
    /// `friend` declarations inside a class are still free functions.
    fn is_in_cpp_record_scope(defined_at: tree_sitter::Node) -> bool {
        let mut parent = defined_at.parent();
        while let Some(current) = parent {
            match current.kind() {
                "friend_declaration" => return false,
                "class_specifier" | "struct_specifier" | "union_specifier" => return true,
                _ => {}
            }
            parent = current.parent();
        }
        false
    }

    /// Deduplicate functions within a single file (no threading issues).
    ///
    /// One row per name per preprocessor arm per owner per line:
    /// `_cond_resched()` is defined four times in `sched.h`, once per
    /// configuration, and ten `fn new` in one Rust file are ten owners, and
    /// `Box::get()` beside `Box::get(int)` are two definitions, not copies
    /// of one. A declaration folds into the definition it announces -- a
    /// prototype and its body are one row, not two -- and two definitions
    /// never merge: definitions at different lines are different rows even
    /// when nothing else tells them apart. Only rows that truly coincide,
    /// the same definition read twice at one line, still collapse, keeping
    /// the longer span, longer body, or richer parameters. Overloads that
    /// happen to share one line collapse with them: the line is the only
    /// discriminator the key keeps until a signature column separates them.
    /// A declaration whose types match no definition in the group announces
    /// an overload with no body in this file and survives as its own row.
    /// With no definition in the group at all, only C++ keeps one row per
    /// line: other languages have no overloading, so a repeated prototype
    /// is one row however often it is written.
    fn deduplicate_functions_within_file(
        &self,
        raw_functions: Vec<FunctionInfo>,
        language: Language,
    ) -> Vec<FunctionInfo> {
        use std::collections::HashMap;

        // Only C++ overloads, so only there does a declaration have to
        // announce the definition it folds into; elsewhere the key names
        // the one definition and the prototype folds into it.
        let match_parameters = language == Language::Cpp;

        // Track declarations without `guard` so `static` forward declarations in
        // `#if`/`#else` arms propagate internal linkage to a later unguarded definition.
        struct DeclLinkage {
            line_start: u32,
            is_static: bool,
            guard: Option<String>,
            param_types: Option<Vec<String>>,
        }
        let mut all_decls_by_sym: HashMap<(String, Option<String>), Vec<DeclLinkage>> =
            HashMap::new();
        for func in &raw_functions {
            if !crate::types::row_defines_the_function(&func.return_type, &func.body) {
                all_decls_by_sym
                    .entry((func.name.clone(), func.qualifier.clone()))
                    .or_default()
                    .push(DeclLinkage {
                        line_start: func.line_start,
                        is_static: func.is_static,
                        guard: func.guard.clone(),
                        param_types: match_parameters
                            .then(|| crate::types::normalised_param_types(&func.parameters)),
                    });
            }
        }

        let mut groups: HashMap<(String, Option<String>, Option<String>), Vec<FunctionInfo>> =
            HashMap::new();
        for func in raw_functions {
            groups
                .entry(func.declaration_fold_key())
                .or_default()
                .push(func);
        }

        let mut kept = Vec::new();
        for (_, rows) in groups {
            let (definitions, declarations): (Vec<FunctionInfo>, Vec<FunctionInfo>) =
                rows.into_iter().partition(|row| {
                    crate::types::row_defines_the_function(&row.return_type, &row.body)
                });
            if definitions.is_empty() {
                // No definition to fold into. Only C++ overloads, so only
                // there are declarations at different lines different
                // identities (the normal header shape): each line survives.
                // Elsewhere every declaration announces the same definition
                // to come, so the group is one row however often the
                // prototype repeats, keeping the longer span or the richer
                // parameters. Same-line copies are one declaration read
                // twice, so they collapse here by the old preference.
                if !match_parameters {
                    if let Some(winner) = declarations.into_iter().reduce(|a, b| {
                        if Self::new_row_wins(&a, &b) {
                            b
                        } else {
                            a
                        }
                    }) {
                        kept.push(winner);
                    }
                    continue;
                }
                let mut by_line: HashMap<u32, Vec<FunctionInfo>> = HashMap::new();
                for declaration in declarations {
                    by_line
                        .entry(declaration.line_start)
                        .or_default()
                        .push(declaration);
                }
                for (_, coinciding) in by_line {
                    if let Some(winner) = coinciding.into_iter().reduce(|a, b| {
                        if Self::new_row_wins(&a, &b) {
                            b
                        } else {
                            a
                        }
                    }) {
                        kept.push(winner);
                    }
                }
                continue;
            }
            // Every definition survives. Same-line rows are the same
            // definition read twice, which the merge below would refuse, so
            // they collapse here by the old preference. A declaration folds
            // only into the definition whose parameter types and trailing
            // qualifiers it announces; any declaration matching no
            // definition is an overload with no body in this file and
            // survives beside the definitions.
            let mut by_line: HashMap<u32, Vec<FunctionInfo>> = HashMap::new();
            for definition in definitions {
                by_line
                    .entry(definition.line_start)
                    .or_default()
                    .push(definition);
            }
            let any_static_decl = !match_parameters && declarations.iter().any(|d| d.is_static);
            let mut surviving_definitions = Vec::new();
            for (_, coinciding) in by_line {
                if let Some(mut winner) =
                    coinciding
                        .into_iter()
                        .reduce(|a, b| if Self::new_row_wins(&a, &b) { b } else { a })
                {
                    if any_static_decl {
                        winner.is_static = true;
                    } else if match_parameters {
                        let winner_params =
                            crate::types::normalised_param_types(&winner.parameters);
                        if declarations.iter().any(|d| {
                            d.is_static
                                && crate::types::normalised_param_types(&d.parameters)
                                    == winner_params
                        }) {
                            winner.is_static = true;
                        }
                    }
                    // Propagate internal linkage from an earlier unguarded `static` prototype,
                    // or when all earlier prototypes matching this signature are `static`.
                    if !winner.is_static {
                        if let Some(decls) =
                            all_decls_by_sym.get(&(winner.name.clone(), winner.qualifier.clone()))
                        {
                            let winner_params = match_parameters
                                .then(|| crate::types::normalised_param_types(&winner.parameters));
                            let matching_prior: Vec<&DeclLinkage> = decls
                                .iter()
                                .filter(|d| {
                                    d.line_start < winner.line_start
                                        && (!match_parameters || d.param_types == winner_params)
                                })
                                .collect();
                            let unguarded_static = matching_prior
                                .iter()
                                .any(|d| d.is_static && d.guard.is_none());
                            let all_prior_static = !matching_prior.is_empty()
                                && matching_prior.iter().all(|d| d.is_static);
                            if unguarded_static || all_prior_static {
                                winner.is_static = true;
                            }
                        }
                    }
                    surviving_definitions.push(winner);
                }
            }
            for declaration in declarations {
                if !Self::fold_declaration_into_definition(
                    &declaration,
                    &mut surviving_definitions,
                    match_parameters,
                ) {
                    surviving_definitions.push(declaration);
                }
            }
            // Same-line copies of one surviving declaration are one row;
            // declarations at different lines are different overloads.
            let mut by_line: HashMap<u32, Vec<FunctionInfo>> = HashMap::new();
            for row in surviving_definitions {
                by_line.entry(row.line_start).or_default().push(row);
            }
            for (_, coinciding) in by_line {
                if let Some(winner) =
                    coinciding
                        .into_iter()
                        .reduce(|a, b| if Self::new_row_wins(&a, &b) { b } else { a })
                {
                    kept.push(winner);
                }
            }
        }

        kept
    }

    /// Whether a new row replaces the kept one when two rows coincide: the
    /// longer span first, then the longer body, then richer parameters.
    fn new_row_wins(existing: &FunctionInfo, new: &FunctionInfo) -> bool {
        let existing_span = existing.line_end.saturating_sub(existing.line_start);
        let new_span = new.line_end.saturating_sub(new.line_start);

        // Prefer functions with both parameters AND substantial body content
        let existing_has_body = existing_span > 0
            && !existing.parameters.is_empty()
            && !existing.body.trim().is_empty();
        let new_has_body =
            new_span > 0 && !new.parameters.is_empty() && !new.body.trim().is_empty();

        if new_has_body && !existing_has_body {
            true // New has body, existing doesn't
        } else if !new_has_body && existing_has_body {
            false // Existing has body, new doesn't
        } else {
            // Both have bodies or both don't, prefer longer/more detailed one
            new_span > existing_span
                || (new_span == existing_span && new.body.len() > existing.body.len())
                || new.parameters.len() > existing.parameters.len()
        }
    }

    /// Deduplicate types within a single file
    /// One row per name per kind per owner: `mod a`'s `Foo` and `mod b`'s
    /// `Foo` coexist, and so do `ns1::Box` and `ns2::Box`. Within one owner
    /// the preference is unchanged: more members or a longer definition wins.
    fn deduplicate_types_within_file(&self, raw_types: Vec<TypeInfo>) -> Vec<TypeInfo> {
        use std::collections::HashMap;

        let mut seen_types = HashMap::<(String, String, Option<String>), TypeInfo>::new();

        for type_info in raw_types {
            let key = (
                type_info.name.clone(),
                type_info.kind.clone(),
                type_info.qualifier.clone(),
            );

            if let Some(existing) = seen_types.get(&key) {
                // If definitions are identical, skip
                if existing.definition == type_info.definition {
                    continue;
                }

                // Prefer types with more members or longer definitions
                let should_replace = type_info.members.len() > existing.members.len()
                    || (type_info.members.len() == existing.members.len()
                        && type_info.definition.len() > existing.definition.len());

                if !should_replace {
                    continue;
                }
            }

            seen_types.insert(key, type_info);
        }

        seen_types.into_values().collect()
    }

    /// Deduplicate macros within a single file, one row per name per
    /// preprocessor arm.
    ///
    /// `dev_dbg()` has three arms, and keyed on name alone the longest body
    /// won: the `#else` arm a `CONFIG_DYNAMIC_DEBUG` build never uses. Arms
    /// are now distinct rows. A name redefined under the same arm (`pr_fmt`
    /// after each `#undef`) still collapses, and there the longer body wins
    /// as before.
    fn deduplicate_macros_within_file(&self, raw_macros: Vec<FunctionInfo>) -> Vec<FunctionInfo> {
        use std::collections::HashMap;

        let mut seen_macros = HashMap::<(String, Option<String>), FunctionInfo>::new();

        for macro_info in raw_macros {
            let key = (macro_info.name.clone(), macro_info.guard.clone());

            if let Some(existing) = seen_macros.get(&key) {
                // If bodies are identical, skip
                if existing.body == macro_info.body {
                    continue;
                }

                // Prefer longer/more detailed bodies
                let should_replace = macro_info.body.len() > existing.body.len();

                if !should_replace {
                    continue;
                }
            }

            seen_macros.insert(key, macro_info);
        }

        seen_macros.into_values().collect()
    }

    /// Fallback method to extract parameters by recursively searching for parameter_list nodes
    fn try_extract_parameters_from_node(
        &self,
        node: tree_sitter::Node,
        source: &str,
        parameters: &mut Vec<ParameterInfo>,
    ) -> bool {
        // Check if this node is a parameter_list (C) or parameters (Zig)
        if node.kind() == "parameter_list" || node.kind() == "parameters" {
            let extracted_params = self.parse_parameters_from_node(node, source);
            if !extracted_params.is_empty() {
                parameters.extend(extracted_params);
                return true;
            }
        }

        // Recursively search child nodes
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if self.try_extract_parameters_from_node(child, source, parameters) {
                return true;
            }
        }

        false
    }
}

/// Maximum number of non-blank lines allowed between a leading comment
/// block and the entity it documents. One forward declaration is the
/// common case; a long block of unrelated prototypes means the comment
/// documents the block, not the definition below it.
const MAX_INTERVENING_LINES: usize = 3;

/// Source lines and comment spans shared by all definitions in a file.
struct LeadingComments<'a> {
    lines: Vec<&'a str>,
    comments: Vec<(u32, u32, &'a str)>,
}

impl<'a> LeadingComments<'a> {
    fn new(source: &'a str, mut comments: Vec<(u32, u32, &'a str)>) -> Self {
        comments.sort_by_key(|&(start_line, _, _)| start_line);
        let lines = if comments.is_empty() {
            Vec::new()
        } else {
            source.lines().collect()
        };
        Self { lines, comments }
    }

    fn with_definition(&self, definition: &str, start_line: u32) -> String {
        let leading = self.leading_at(start_line);
        if leading.is_empty() {
            return definition.to_owned();
        }

        let comment_bytes = leading
            .iter()
            .map(|comment| comment.len() + 1)
            .sum::<usize>();
        let mut body = String::with_capacity(comment_bytes + 1 + definition.len());
        for comment in leading {
            body.push_str(comment);
            body.push('\n');
        }
        body.push('\n');
        body.push_str(definition);
        body
    }

    fn leading_at(&self, start_line: u32) -> Vec<&'a str> {
        let mut leading = Vec::new();
        let mut current_line = start_line.saturating_sub(1);
        let end = self
            .comments
            .partition_point(|&(comment_start, _, _)| comment_start <= current_line);

        for &(comment_start, comment_end, text) in self.comments[..end].iter().rev() {
            if comment_end > current_line {
                continue;
            }
            if !gap_is_transparent(&self.lines, comment_end, current_line) {
                break;
            }
            leading.push(text);
            current_line = comment_start.saturating_sub(1);
        }

        leading.reverse();
        leading
    }
}

/// True when every line strictly after `comment_end_line` and up to and
/// including `current_line` (both 1-based) may sit between a comment and
/// the entity it documents without breaking the association.
fn gap_is_transparent(lines: &[&str], comment_end_line: u32, current_line: u32) -> bool {
    let mut non_blank = 0usize;
    // 1-based line N is index N-1, so lines (comment_end_line, current_line]
    // are indices comment_end_line ..= current_line - 1.
    for idx in (comment_end_line as usize)..(current_line as usize) {
        let Some(line) = lines.get(idx) else {
            return false;
        };
        if line.trim().is_empty() {
            continue;
        }
        non_blank += 1;
        if non_blank > MAX_INTERVENING_LINES || !line_is_association_transparent(line) {
            return false;
        }
    }
    true
}

/// A line that does not break the association between a comment above it
/// and a definition below it.
///
/// Continuation lines of the comment itself are transparent, and so is a
/// forward declaration. The kernel routinely places a prototype between a
/// comment and the definition it describes — `kernel/sched/fair.c` has
/// `dequeue_throttled_task()`'s explanatory comment separated from the
/// definition by `static void detach_task_cfs_rq(struct task_struct *p);`.
/// Treating that prototype as an unrelated statement silently dropped the
/// comment, which is the one artifact that says the behaviour is
/// intentional.
fn line_is_association_transparent(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
        return true;
    }
    is_forward_declaration(line.trim())
}

/// Recognise `<return type> <name>(<params>) <attrs>;` with no body.
///
/// Deliberately strict: one statement, no braces, no assignment, and a
/// parameter list. That admits prototypes (including attribute-decorated
/// ones such as `... __releases(&rq->lock);`) and rejects variable
/// definitions, macro invocations with initialisers, and anything that
/// opens a block.
fn is_forward_declaration(trimmed: &str) -> bool {
    let Some(body) = trimmed.strip_suffix(';') else {
        return false;
    };
    if body.contains('{') || body.contains('}') || body.contains(';') || body.contains('=') {
        return false;
    }
    let Some(open) = body.find('(') else {
        return false;
    };
    let Some(close) = body.rfind(')') else {
        return false;
    };
    if open == 0 || close <= open {
        return false;
    }

    // A declarator-shaped statement is also how a file-scope macro
    // expands — `static DEFINE_MUTEX(some_lock);` parses exactly like a
    // prototype. Those define an object, so a comment above one documents
    // the object, not whatever follows it. Two things separate them: the
    // declared name is not SHOUTY, and a prototype has a return type in
    // front of it.
    let head = &body[..open];
    let name = head
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or_default();
    if name.is_empty() || !name.chars().any(|c| c.is_lowercase()) {
        return false;
    }
    !head[..head.len() - name.len()].trim().is_empty()
}

#[cfg(test)]
mod leading_comment_tests {
    use super::*;

    fn comment(start: u32, end: u32, text: &str) -> (u32, u32, &str) {
        (start, end, text)
    }

    #[test]
    fn adjacent_comment_is_collected() {
        let source = "/* doc */\nvoid f(void)\n{\n}\n";
        let comments = vec![comment(1, 1, "/* doc */")];
        assert_eq!(
            LeadingComments::new(source, comments).leading_at(2),
            vec!["/* doc */"]
        );
    }

    /// The kernel/sched/fair.c:6642-6651 shape: comment, forward
    /// declaration, definition. Before the fix the prototype made the
    /// comment unreachable.
    #[test]
    fn forward_declaration_between_comment_and_definition_is_transparent() {
        let source = concat!(
            "/*\n",
            " * Task is throttled and someone wants to dequeue it again:\n",
            " * ... task sched class change etc.\n",
            " */\n",
            "static void detach_task_cfs_rq(struct task_struct *p);\n",
            "static void dequeue_throttled_task(struct task_struct *p, int flags)\n",
            "{\n",
            "}\n",
        );
        let doc = "/*\n * Task is throttled and someone wants to dequeue it again:\n * ... task sched class change etc.\n */";
        let comments = vec![comment(1, 4, doc)];
        assert_eq!(
            LeadingComments::new(source, comments).leading_at(6),
            vec![doc],
        );
    }

    #[test]
    fn blank_line_and_prototype_together_stay_transparent() {
        let source = concat!(
            "/* doc */\n",
            "static int helper(void);\n",
            "\n",
            "void f(void)\n",
            "{\n",
            "}\n",
        );
        let comments = vec![comment(1, 1, "/* doc */")];
        assert_eq!(
            LeadingComments::new(source, comments).leading_at(4),
            vec!["/* doc */"]
        );
    }

    #[test]
    fn unrelated_statement_still_breaks_the_association() {
        let source = concat!(
            "/* doc for the include block */\n",
            "#include <linux/sched.h>\n",
            "void f(void)\n",
            "{\n",
            "}\n",
        );
        let comments = vec![comment(1, 1, "/* doc for the include block */")];
        assert!(LeadingComments::new(source, comments)
            .leading_at(3)
            .is_empty());
    }

    #[test]
    fn variable_definition_breaks_the_association() {
        let source = concat!(
            "/* doc */\n",
            "static DEFINE_MUTEX(some_lock);\n",
            "void f(void)\n",
            "{\n",
            "}\n",
        );
        let comments = vec![comment(1, 1, "/* doc */")];
        assert!(LeadingComments::new(source, comments)
            .leading_at(3)
            .is_empty());
    }

    #[test]
    fn a_long_block_of_prototypes_breaks_the_association() {
        let source = concat!(
            "/* doc for the whole group */\n",
            "static void a(void);\n",
            "static void b(void);\n",
            "static void c(void);\n",
            "static void d(void);\n",
            "void f(void)\n",
            "{\n",
            "}\n",
        );
        let comments = vec![comment(1, 1, "/* doc for the whole group */")];
        assert!(LeadingComments::new(source, comments)
            .leading_at(6)
            .is_empty());
    }

    #[test]
    fn stacked_comment_blocks_are_collected_in_order() {
        let source = "/* first */\n/* second */\nvoid f(void)\n{\n}\n";
        let comments = vec![comment(1, 1, "/* first */"), comment(2, 2, "/* second */")];
        assert_eq!(
            LeadingComments::new(source, comments).leading_at(3),
            vec!["/* first */", "/* second */"]
        );
    }

    #[test]
    fn comments_below_the_entity_are_ignored() {
        let source = "void f(void)\n{\n}\n/* trailing */\n";
        let comments = vec![comment(4, 4, "/* trailing */")];
        assert!(LeadingComments::new(source, comments)
            .leading_at(1)
            .is_empty());
    }

    #[test]
    fn attribute_decorated_prototype_is_a_forward_declaration() {
        assert!(is_forward_declaration(
            "static void f(struct rq *rq) __releases(rq->lock);"
        ));
        assert!(!is_forward_declaration("static int x = f(1);"));
        assert!(!is_forward_declaration("void f(void) { }"));
        assert!(!is_forward_declaration("static int counter;"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembly_versions_apart_from_the_grammars() {
        // `.S` records `N+asm-M`: a scanner fix re-reads only assembly,
        // never the grammars' rows. Anything with a grammar keeps its
        // language version.
        let asm = extractor_version_for_file(Path::new("arch/x86/entry.S"), false);
        assert!(
            asm.starts_with(&format!("{EXTRACTOR_VERSION}+asm-")),
            "asm version must ride the shared one: {asm}"
        );
        let c = extractor_version_for_file(Path::new("kernel/fork.c"), false);
        assert!(!c.contains("+asm-"), "{c}");
        assert!(c.starts_with(&format!("{EXTRACTOR_VERSION}+")), "{c}");
    }

    #[test]
    fn a_header_records_both_grammars_and_the_rule() {
        // Its text picks the grammar, and the staleness checks do not read
        // text: a `.h` records both, so either bump re-reads it.
        let h = extractor_version_for_file(Path::new("include/box.h"), false);
        assert_eq!(h, header_extractor_version());
        assert!(h.starts_with(&format!("{EXTRACTOR_VERSION}+")), "{h}");
        for part in [
            format!("tree-sitter-c-{TREE_SITTER_C_VERSION}+"),
            format!("tree-sitter-cpp-{TREE_SITTER_CPP_VERSION}+"),
        ] {
            assert!(h.contains(&part), "{h} lacks {part}");
        }
        assert!(h.ends_with(&format!("+h.{HEADER_RULE_REVISION}")), "{h}");
        // Every header read as C++ records C++'s, as other headers do.
        let cpp = extractor_version(Language::Cpp);
        assert_eq!(extractor_version_for_file(Path::new("box.h"), true), cpp);
        assert_eq!(extractor_version_for_file(Path::new("box.hpp"), false), cpp);
        let c = extractor_version(Language::C);
        assert_eq!(extractor_version_for_file(Path::new("box.c"), false), c);
    }

    #[test]
    fn a_header_is_read_by_its_text() {
        // The shape that was missed: a namespace, a const reference and a
        // default argument in a `.h`. Read as C, none of it parses.
        let source = "#pragma once\n\
                      namespace rad::arch {\n\
                      inline const char *type_of(const Encoding &e, long *block = nullptr) {\n\
                      \treturn nullptr;\n\
                      }\n\
                      }\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("arch/rad_ggml.h"), "hash", None)
            .unwrap();
        let names: Vec<&str> = analysis.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"type_of"), "{names:?}");

        // A `#pragma` between an include guard's `#ifndef` and its `#define`
        // leaves it a guard, and the namespace in it unconditional.
        let source = "#ifndef GP_H\n\
                      #pragma once\n\
                      #define GP_H\n\
                      namespace gp { inline int f_gp(void) { return 1; } }\n\
                      #endif\n";
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("gp.h"), "hash", None)
            .unwrap();
        assert!(
            analysis
                .functions
                .iter()
                .any(|f| f.name == "f_gp" && f.qualifier.as_deref() == Some("gp")),
            "{:?}",
            analysis
                .functions
                .iter()
                .map(|f| (&f.name, &f.qualifier))
                .collect::<Vec<_>>()
        );

        // A C header whose names are C++ keywords stays C, typedefs and all.
        let source = "typedef struct node { struct node *new; } node_t;\n\
                      static inline node_t *next(node_t *this) { return this->new; }\n";
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("list.h"), "hash", None)
            .unwrap();
        let names: Vec<&str> = analysis.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"next"), "{names:?}");
        assert!(
            analysis
                .types
                .iter()
                .any(|t| t.name == "node_t" && t.kind == "typedef" && t.qualifier.is_none()),
            "{:?}",
            analysis.types
        );
    }

    #[test]
    fn cpp_typedefs_and_aliases_are_types() {
        // C++ names a type with `typedef`, as C does, and with `using`: each
        // is a typedef row, owned where it sits, as a class is.
        let source = "namespace geom {\n\
                      struct Box { using Coord = int; int w, h; };\n\
                      typedef int (*AreaFn)(const Box &b);\n\
                      typedef unsigned long Size;\n\
                      using Scale = int;\n\
                      template <class T> using Ptr = T *;\n\
                      }\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("geom.hpp"), "hash", None)
            .unwrap();
        let mut typedefs: Vec<(&str, Option<&str>)> = analysis
            .types
            .iter()
            .filter(|t| t.kind == "typedef")
            .map(|t| (t.name.as_str(), t.qualifier.as_deref()))
            .collect();
        typedefs.sort();
        assert_eq!(
            typedefs,
            [
                ("AreaFn", Some("geom")),
                ("Coord", Some("geom::Box")),
                ("Ptr", Some("geom")),
                ("Scale", Some("geom")),
                ("Size", Some("geom")),
            ]
        );
        // A function-pointer alias spells what it points at, as in C.
        let area = analysis.types.iter().find(|t| t.name == "AreaFn").unwrap();
        assert!(
            area.definition.contains("(*)(const Box &b)"),
            "{}",
            area.definition
        );
    }

    fn fields_of(source: &str, type_name: &str) -> Vec<(String, String)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("test.c"), "testhash", None)
            .unwrap();
        let types = analysis.types;

        let ty = types
            .iter()
            .find(|t| t.name.ends_with(type_name))
            .unwrap_or_else(|| panic!("type {type_name} not extracted"));

        ty.members
            .iter()
            .map(|m| (m.name.clone(), m.type_name.clone()))
            .collect()
    }

    #[test]
    fn each_definition_carries_only_its_own_doc_comment() {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "/* doc a */\n\
                 void a(void)\n\
                 {\n\
                 }\n\
                 \n\
                 /* doc s */\n\
                 struct s {\n\
                 \tint x;\n\
                 };\n\
                 \n\
                 /* doc b */\n\
                 void b(void)\n\
                 {\n\
                 }\n",
                Path::new("test.c"),
                "testhash",
                None,
            )
            .unwrap();

        let docs = ["/* doc a */", "/* doc s */", "/* doc b */"];
        let text_of = |name: &str| -> &str {
            analysis
                .functions
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.body.as_str())
                .or_else(|| {
                    analysis
                        .types
                        .iter()
                        .find(|t| t.name == name)
                        .map(|t| t.definition.as_str())
                })
                .unwrap_or_else(|| panic!("{name} not extracted"))
        };

        for (name, own) in [("a", docs[0]), ("s", docs[1]), ("b", docs[2])] {
            let text = text_of(name);
            for doc in docs {
                assert_eq!(text.contains(doc), doc == own, "{name}: {text}");
            }
        }
    }

    #[test]
    fn a_member_behind_a_config_option_is_extracted() {
        // task_struct declares 263 members and 140 were recorded: everything
        // a config option guards was dropped, so a field audit of the type
        // silently ignored half of it.
        let fields = fields_of(
            "struct task_struct {\n\
             \tint always;\n\
             #ifdef CONFIG_SMP\n\
             \tint on_cpu;\n\
             #endif\n\
             \tint after;\n\
             };\n",
            "task_struct",
        );

        let names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["always", "on_cpu", "after"], "{fields:?}");
    }

    #[test]
    fn both_arms_of_a_conditional_member_are_extracted() {
        // Which arm a build takes is not knowable from the source, and a
        // member declared in either is one the type can have.
        // An unguarded member is needed: with every member guarded, nothing
        // is found by the walk and a string fallback rescues the struct,
        // which is why a small test does not show the defect.
        let fields = fields_of(
            "struct t {\n\
             \tint plain;\n\
             #ifdef CONFIG_64BIT\n\
             \tlong wide;\n\
             #else\n\
             \tint narrow;\n\
             #endif\n\
             };\n",
            "t",
        );

        let names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"wide"), "{fields:?}");
        assert!(names.contains(&"narrow"), "{fields:?}");
    }

    #[test]
    fn a_member_behind_nested_conditionals_is_extracted() {
        let fields = fields_of(
            "struct t {\n\
             \tint plain;\n\
             #ifdef CONFIG_A\n\
             #ifdef CONFIG_B\n\
             \tint deep;\n\
             #endif\n\
             #endif\n\
             };\n",
            "t",
        );

        let names: Vec<&str> = fields.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["plain", "deep"], "{fields:?}");
    }

    fn analyze(source: &str, path: &str) -> (Vec<FunctionInfo>, Vec<DispatchSite>) {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
            .unwrap();
        (analysis.functions, analysis.dispatch_sites)
    }

    fn analyze_cpp(source: &str) -> FileAnalysis {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        analyzer
            .analyze_source_with_metadata(source, Path::new("test.cpp"), "testhash", None)
            .unwrap()
    }

    #[test]
    fn only_a_virtual_spelling_marks_the_method() {
        // `virtual`, `override` and `final` each spell it; a plain
        // declaration never does, however virtual its base is. The Mid
        // bit below comes from its own `override`, never from Base.
        let analysis = analyze_cpp(
            "struct Base { virtual void v(); void w(); virtual ~Base(); };\n\
             struct Mid : public Base { void v() override; void u() override final; void w(); };\n",
        );
        let bit = |owner: &str, name: &str| {
            analysis
                .functions
                .iter()
                .find(|f| f.qualifier.as_deref() == Some(owner) && f.name == name)
                .unwrap_or_else(|| panic!("no {owner}::{name}"))
                .is_virtual
        };
        assert!(bit("Base", "v"), "virtual keyword");
        assert!(!bit("Base", "w"), "plain declaration");
        assert!(bit("Base", "~Base"), "virtual destructor");
        assert!(bit("Mid", "v"), "override");
        assert!(bit("Mid", "u"), "override final");
        assert!(!bit("Mid", "w"), "plain override-free declaration");
    }

    #[test]
    fn a_folding_declaration_carries_virtual_onto_its_definition() {
        // The declaration is the row that spells it; dropping the bit with
        // the folded row would lose what the file proves.
        let analysis = analyze_cpp("struct Base { virtual void v(); };\nvoid Base::v() {}\n");
        let rows: Vec<_> = analysis
            .functions
            .iter()
            .filter(|f| f.qualifier.as_deref() == Some("Base") && f.name == "v")
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(rows[0].is_virtual, "{rows:?}");
    }

    #[test]
    fn an_out_of_line_definition_alone_is_not_virtual() {
        // No declaration in this file spells it, so the row carries no
        // bit: the declaration row in another file carries its own.
        let analysis = analyze_cpp("struct Base {};\nvoid Base::v() {}\n");
        let row = analysis
            .functions
            .iter()
            .find(|f| f.qualifier.as_deref() == Some("Base") && f.name == "v")
            .expect("no Base::v");
        assert!(!row.is_virtual);
    }

    #[test]
    fn trailing_cv_and_ref_qualifiers_are_recorded() {
        // The join tells an override from a hiding overload by these: a
        // plain method hides its `const` base namesake, while a top-level
        // parameter `const` still overrides.
        let analysis = analyze_cpp(
            "struct Base { virtual void c() const; virtual void r(int); };\n\
             struct Leaf : public Base { void c(); void r(const int); };\n\
             void Base::c() const {}\n\
             void Base::r(int) {}\n\
             void Leaf::c() {}\n\
             void Leaf::r(const int) {}\n",
        );
        let qualifiers = |owner: &str, name: &str| {
            analysis
                .functions
                .iter()
                .filter(|f| f.qualifier.as_deref() == Some(owner) && f.name == name)
                .map(|f| f.method_qualifiers.clone())
                .collect::<Vec<_>>()
        };
        // Each row carries its own spelling, declaration or definition.
        assert_eq!(
            qualifiers("Base", "c"),
            vec![Some("const".to_string())],
            "{:?}",
            analysis.functions
        );
        assert_eq!(qualifiers("Leaf", "c"), vec![Some(String::new())]);
        assert_eq!(qualifiers("Base", "r"), vec![Some(String::new())]);
        assert_eq!(qualifiers("Leaf", "r"), vec![Some(String::new())]);
    }

    #[test]
    fn volatile_and_ref_qualifiers_canonicalise() {
        // Whatever order the file spells them, the stored form reads
        // cv-then-ref: `const volatile &&`, never `volatile const &&`.
        let analysis = analyze_cpp(
            "struct V {\n\
             \tvoid a() volatile;\n\
             \tvoid b() volatile const;\n\
             \tvoid c() &;\n\
             \tvoid d() &&;\n\
             \tvoid e() const &;\n\
             \tvoid f();\n\
             };\n",
        );
        let qualifier = |name: &str| {
            analysis
                .functions
                .iter()
                .find(|f| f.qualifier.as_deref() == Some("V") && f.name == name)
                .unwrap_or_else(|| panic!("no V::{name}"))
                .method_qualifiers
                .clone()
        };
        assert_eq!(qualifier("a"), Some("volatile".to_string()));
        assert_eq!(qualifier("b"), Some("const volatile".to_string()));
        assert_eq!(qualifier("c"), Some("&".to_string()));
        assert_eq!(qualifier("d"), Some("&&".to_string()));
        assert_eq!(qualifier("e"), Some("const &".to_string()));
        assert_eq!(qualifier("f"), Some(String::new()));
    }

    #[test]
    fn non_cpp_functions_carry_no_qualifiers() {
        // Only C++ methods spell trailing qualifiers. A C++ free function
        // still reads as spelled-empty, never as unknown, while a C
        // function carries no qualifier column value at all.
        let (functions, _) = analyze("void f(void) {}\n", "test.c");
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].method_qualifiers, None);
        let analysis = analyze_cpp("void g() {}\n");
        let row = analysis
            .functions
            .iter()
            .find(|f| f.name == "g")
            .expect("no g");
        assert_eq!(row.method_qualifiers, Some(String::new()));
    }

    #[test]
    fn receiver_form_follows_the_declarator_shape() {
        // Pointers and references hold the value indirectly, even where
        // the call itself spells a dot; values hold it directly. An
        // undeclared receiver proves nothing either way.
        let (_functions, sites) = analyze(
            "struct Base {};\n\
             void calls(Base *b, Base &r, Base v) { b->v(); r.v(); v.v(); }\n\
             void objs() { Base o; o.v(); Base *p = nullptr; p->v(); }\n\
             void u() { q->v(); }\n",
            "test.cpp",
        );
        let mut forms: Vec<(String, Option<ReceiverForm>)> = sites
            .iter()
            .map(|s| (s.caller_name.clone(), s.receiver_form))
            .collect();
        // Sites attribute per function, so callers may arrive out of
        // source order; the sort is stable, keeping each function's own
        // calls in the order it wrote them.
        forms.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            forms,
            vec![
                ("calls".to_string(), Some(ReceiverForm::Indirect)),
                ("calls".to_string(), Some(ReceiverForm::Indirect)),
                ("calls".to_string(), Some(ReceiverForm::Object)),
                ("objs".to_string(), Some(ReceiverForm::Object)),
                ("objs".to_string(), Some(ReceiverForm::Indirect)),
                ("u".to_string(), None),
            ],
            "{sites:?}"
        );
    }

    #[test]
    fn base_clauses_record_direct_bases_as_written() {
        let analysis = analyze_cpp(
            "struct A {};\n\
             struct B : public A {};\n\
             struct C : private B, public A {};\n\
             struct F : virtual public B {};\n\
             namespace ns { struct D {}; struct E : public D {}; }\n",
        );
        let mut edges: Vec<(&str, &str)> = analysis
            .base_classes
            .iter()
            .map(|row| (row.child.as_str(), row.base.as_str()))
            .collect();
        edges.sort();
        assert_eq!(
            edges,
            vec![
                ("B", "A"),
                ("C", "A"),
                ("C", "B"),
                ("F", "B"),
                ("ns::E", "D"),
            ]
        );
    }

    #[test]
    fn template_bases_keep_their_arguments() {
        let analysis = analyze_cpp(
            "template <typename T> struct TBase {};\nstruct G : public TBase<int> {};\n",
        );
        assert_eq!(
            analysis.base_classes.len(),
            1,
            "{:?}",
            analysis.base_classes
        );
        assert_eq!(analysis.base_classes[0].child, "G");
        assert_eq!(analysis.base_classes[0].base, "TBase<int>");
    }

    #[test]
    fn c_files_record_no_bases() {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "struct s { int x; };\n",
                Path::new("test.c"),
                "testhash",
                None,
            )
            .unwrap();
        assert!(analysis.base_classes.is_empty());
    }

    #[test]
    fn indirect_call_macro_names_its_candidates() {
        // The shape of ip_protocol_deliver_rcu: the macro states the targets
        // it expects, and the dispatch goes through a member.
        let (_functions, sites) = analyze(
            "struct net_protocol { int (*handler)(struct sk_buff *); };\n\
             int deliver(const struct net_protocol *ipprot, struct sk_buff *skb) {\n\
             \treturn INDIRECT_CALL_2(ipprot->handler, tcp_v4_rcv, udp_rcv, skb);\n\
             }\n",
            "test.c",
        );

        let declared: Vec<&DispatchSite> = sites
            .iter()
            .filter(|s| s.kind == DispatchKind::MacroDeclared)
            .collect();

        let targets: Vec<&str> = declared
            .iter()
            .filter_map(|s| s.target.as_deref())
            .collect();
        assert_eq!(targets, vec!["tcp_v4_rcv", "udp_rcv"], "sites: {sites:?}");

        // Both candidates describe the same dispatch, through the same member.
        assert!(declared.iter().all(|s| s.member == "handler"));
        assert!(declared
            .iter()
            .all(|s| s.receiver_expr.as_deref() == Some("ipprot->handler")));
        assert!(declared.iter().all(|s| s.caller_name == "deliver"));
    }

    #[test]
    fn an_ordinary_call_declares_no_candidates() {
        let (_functions, sites) = analyze(
            "int helper(int x);\n\
             int go(int x) { return helper(x); }\n",
            "test.c",
        );

        assert!(
            !sites.iter().any(|s| s.kind == DispatchKind::MacroDeclared),
            "ordinary call treated as an indirect-call macro: {sites:?}"
        );
    }

    #[test]
    fn a_call_in_a_nested_function_belongs_to_the_inner_one() {
        // A range that contains another claimed the inner one's calls:
        // `outer` listed `inner_mark`, which only `inner` calls. Matches
        // run smallest-range first now, so each site belongs to exactly one.
        let (functions, _sites) = analyze(
            "int outer_mark(void) { return 1; }\n\
             int inner_mark(void) { return 2; }\n\
             void outer(void)\n\
             {\n\
             \tvoid inner(void)\n\
             \t{\n\
             \t\tinner_mark();\n\
             \t}\n\
             \touter_mark();\n\
             \tinner();\n\
             }\n",
            "test.c",
        );

        let calls_of = |name: &str| {
            functions
                .iter()
                .find(|f| f.name == name)
                .map(|f| {
                    let mut names: Vec<&str> = f
                        .calls
                        .iter()
                        .flat_map(|v| v.iter())
                        .map(|e| e.callee())
                        .collect();
                    names.sort_unstable();
                    names
                })
                .unwrap()
        };

        assert_eq!(calls_of("inner"), vec!["inner_mark"]);
        assert_eq!(calls_of("outer"), vec!["inner", "outer_mark"]);
    }

    #[test]
    fn call_through_a_dereferenced_pointer_is_recorded() {
        // `(*fp)(...)` matched no call pattern at all, so the call site was
        // simply absent from the index.
        let (_functions, sites) = analyze(
            "struct file;\n\
             int deref(int (*fp)(struct file *), struct file *f) { return (*fp)(f); }\n",
            "test.c",
        );

        let deref: Vec<&DispatchSite> = sites
            .iter()
            .filter(|s| s.kind == DispatchKind::PointerDeref)
            .collect();
        assert_eq!(deref.len(), 1, "expected the deref call: {sites:?}");
        assert_eq!(deref[0].receiver_expr.as_deref(), Some("fp"));
        assert_eq!(deref[0].caller_name, "deref");
    }

    #[test]
    fn call_through_a_pointer_variable_is_not_a_call_to_that_name() {
        let (functions, sites) = analyze(
            "struct file;\n\
             int my_read(struct file *f) { return 1; }\n\
             int fp(struct file *f) { return 2; }\n\
             int go(struct file *f) {\n\
             \tint (*fp)(struct file *) = my_read;\n\
             \treturn fp(f);\n\
             }\n",
            "test.c",
        );

        let go = functions.iter().find(|f| f.name == "go").unwrap();
        // A function named `fp` exists here, which is what made the variable
        // name resolve to a real, unrelated function.
        assert!(
            !go.calls
                .clone()
                .unwrap_or_default()
                .iter()
                .any(|c| c == "fp"),
            "pointer variable recorded as a called function: {:?}",
            go.calls
        );

        let local: Vec<&DispatchSite> = sites
            .iter()
            .filter(|s| s.kind == DispatchKind::PointerLocal)
            .collect();
        assert_eq!(local.len(), 1, "expected the pointer call: {sites:?}");
        // The declaration says what it was initialised with.
        assert_eq!(local[0].target.as_deref(), Some("my_read"));
    }

    #[test]
    fn call_through_a_pointer_parameter_is_marked_as_one() {
        let (_functions, sites) = analyze(
            "int go(int (*cb)(int), int x) { return cb(x); }\n",
            "test.c",
        );

        let param: Vec<&DispatchSite> = sites
            .iter()
            .filter(|s| s.kind == DispatchKind::PointerParam)
            .collect();
        assert_eq!(param.len(), 1, "expected the parameter call: {sites:?}");
        assert_eq!(param[0].receiver_expr.as_deref(), Some("cb"));
        // Nothing in this function says what cb points at.
        assert_eq!(param[0].target, None);
    }

    fn macro_calls(source: &str, macro_name: &str) -> Vec<String> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        // Macros come back separately; the indexer merges them into the
        // functions table.
        let macros = analyzer
            .analyze_source_with_metadata(source, Path::new("test.c"), "testhash", None)
            .unwrap()
            .macros;

        macros
            .iter()
            .find(|f| f.name == macro_name)
            .unwrap_or_else(|| panic!("macro {macro_name} not extracted"))
            .calls
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|edge| edge.callee().to_string())
            .collect()
    }

    #[test]
    fn every_analyzer_shares_one_set_of_queries() {
        // Compiling them is the whole cost of an analyzer, and one is built
        // per file. Two analyzers must point at the same queries, not hold
        // two copies of them.
        let first = TreeSitterAnalyzer::new().unwrap();
        let second = TreeSitterAnalyzer::new().unwrap();

        assert!(std::ptr::eq(first.c_queries, second.c_queries));
        assert!(std::ptr::eq(first.rust_queries, second.rust_queries));
        assert!(std::ptr::eq(first.python_queries, second.python_queries));
    }

    #[test]
    fn a_receiver_declared_here_carries_its_type() {
        let (_functions, sites) = analyze(
            "struct file_operations { int (*read)(void); };\n\
             int probe(struct file_operations *ops) { return ops->read(); }\n",
            "test.c",
        );

        assert_eq!(sites.len(), 1, "{sites:?}");
        assert_eq!(sites[0].member, "read");
        assert_eq!(sites[0].receiver_type.as_deref(), Some("file_operations"));
    }

    #[test]
    fn a_local_declaration_types_the_receiver_too() {
        let (_functions, sites) = analyze(
            "struct ops { int (*run)(void); };\n\
             int probe(void) { struct ops *o = get(); return o->run(); }\n",
            "test.c",
        );

        assert_eq!(sites[0].receiver_type.as_deref(), Some("ops"));
    }

    #[test]
    fn an_undeclared_receiver_stays_untyped() {
        // `ops` comes from somewhere this file does not show. Guessing a type
        // here files the site against registrations it has nothing to do with.
        let (_functions, sites) = analyze("int probe(void) { return ops->read(); }\n", "test.c");

        assert_eq!(sites.len(), 1, "{sites:?}");
        assert_eq!(sites[0].receiver_type, None);
    }

    #[test]
    fn a_name_declared_as_two_types_in_one_function_stays_untyped() {
        let (_functions, sites) = analyze(
            "struct a { int (*run)(void); };\n\
             struct b { int (*run)(void); };\n\
             int probe(void) {\n\
                 { struct a *o = first(); o->run(); }\n\
                 { struct b *o = second(); return o->run(); }\n\
             }\n",
            "test.c",
        );

        assert_eq!(sites.len(), 2, "{sites:?}");
        assert!(
            sites.iter().all(|site| site.receiver_type.is_none()),
            "picked a type for a shadowed name: {sites:?}"
        );
    }

    #[test]
    fn a_receiver_declared_in_another_function_does_not_leak() {
        let (_functions, sites) = analyze(
            "struct ops { int (*run)(void); };\n\
             int typed(struct ops *o) { return o->run(); }\n\
             int untyped(void) { return o->run(); }\n",
            "test.c",
        );

        let typed = sites.iter().find(|s| s.caller_name == "typed").unwrap();
        let untyped = sites.iter().find(|s| s.caller_name == "untyped").unwrap();
        assert_eq!(typed.receiver_type.as_deref(), Some("ops"));
        assert_eq!(untyped.receiver_type, None);
    }

    #[test]
    fn a_field_chain_receiver_records_the_base_and_the_field() {
        // `inode->i_fop` is typed by what `i_fop` is declared as, which is in
        // whichever file declares struct inode. What this file proves is the
        // type of `inode` and the name of the field.
        let (_functions, sites) = analyze(
            "struct inode { struct file_operations *i_fop; };\n\
             int probe(struct inode *inode) { return inode->i_fop->read(); }\n",
            "test.c",
        );

        let read = sites.iter().find(|s| s.member == "read").unwrap();
        assert_eq!(read.receiver_expr.as_deref(), Some("inode->i_fop"));
        assert_eq!(read.receiver_type, None);
        assert_eq!(read.receiver_base_type.as_deref(), Some("inode"));
        assert_eq!(read.receiver_field.as_deref(), Some("i_fop"));
    }

    #[test]
    fn a_field_chain_on_an_undeclared_base_records_nothing() {
        let (_functions, sites) = analyze(
            "int probe(void) { return global->ops->read(); }\n",
            "test.c",
        );

        let read = sites.iter().find(|s| s.member == "read").unwrap();
        assert_eq!(read.receiver_base_type, None);
        assert_eq!(read.receiver_field, None);
    }

    #[test]
    fn a_longer_chain_records_every_step() {
        // `a->b->c` needs the type of `b` before the type of `c`. Both hops
        // are lookups in the types table, so record the path and let
        // resolution walk it.
        let (_functions, sites) = analyze(
            "struct outer { struct middle *b; };\n\
             int probe(struct outer *a) { return a->b->c->run(); }\n",
            "test.c",
        );

        let run = sites.iter().find(|s| s.member == "run").unwrap();
        assert_eq!(run.receiver_expr.as_deref(), Some("a->b->c"));
        assert_eq!(run.receiver_base_type.as_deref(), Some("outer"));
        assert_eq!(run.receiver_field.as_deref(), Some("b.c"));
    }

    #[test]
    fn a_path_keeps_every_field_however_long() {
        // Four fields, mixed arrow and dot, which is what a chain through an
        // embedded struct looks like.
        let (_functions, sites) = analyze(
            "struct l1 { int x; };\n\
             int probe(struct l1 *a) { return a->b.c->d->run(); }\n",
            "test.c",
        );

        let run = sites.iter().find(|s| s.member == "run").unwrap();
        assert_eq!(run.receiver_base_type.as_deref(), Some("l1"));
        assert_eq!(run.receiver_field.as_deref(), Some("b.c.d"));
    }

    #[test]
    fn a_registration_keeps_every_field_however_long() {
        let source = "struct l1 { int x; };\n\
                      int setup(struct l1 *a) {\n\
                      \ta->b->c->d->handler = my_handler;\n\
                      \treturn 0;\n\
                      }\n";
        let registrations = registration_rows(source, "test.c");

        assert_eq!(registrations.len(), 1, "{registrations:?}");
        assert_eq!(registrations[0].container_base_type.as_deref(), Some("l1"));
        assert_eq!(registrations[0].container_field.as_deref(), Some("b.c.d"));
        assert_eq!(registrations[0].member, "handler");
    }

    #[test]
    fn a_chain_through_a_call_records_nothing() {
        // `ath9k_hw_common(_ah)->ops` needs the return type of a function,
        // which is a different lookup; reading half the chain would file the
        // site under the wrong type.
        let (_functions, sites) = analyze(
            "struct ops { int (*run)(void); };\n\
             int probe(void *ah) { return common(ah)->ops->run(); }\n",
            "test.c",
        );

        let run = sites.iter().find(|s| s.member == "run").unwrap();
        assert_eq!(run.receiver_base_type, None);
    }

    #[test]
    fn assembly_in_a_macro_body_is_not_a_dispatch() {
        // arch/arm64/include/asm/asm-extable.h, under __ASSEMBLER__.
        let (_functions, sites) = analyze(
            "#define __ASM_EXTABLE_RAW(insn, fixup) \\\n\
             \t.pushsection __ex_table, \"a\";\\\n\
             \t.long ((insn) - .);\\\n\
             \t.short (fixup);\n",
            "test.c",
        );

        assert!(
            sites.is_empty(),
            "read assembler directives as members: {sites:?}"
        );
    }

    #[test]
    fn an_assignment_through_a_field_records_the_path() {
        // fs/super.c installs every superblock's shrinker this way. `s` is
        // declared here; what `s_shrink` points at is declared with struct
        // super_block, so the container is resolved later.
        let source = "struct super_block { struct shrinker *s_shrink; };\n\
                      int setup(struct super_block *s) {\n\
                      \ts->s_shrink->scan_objects = super_cache_scan;\n\
                      \treturn 0;\n\
                      }\n";
        let registrations = registration_rows(source, "super.c");

        assert_eq!(registrations.len(), 1, "{registrations:?}");
        let entry = &registrations[0];
        assert_eq!(entry.container_type, "");
        assert_eq!(entry.container_base_type.as_deref(), Some("super_block"));
        assert_eq!(entry.container_field.as_deref(), Some("s_shrink"));
        assert_eq!(entry.member, "scan_objects");
        assert_eq!(entry.target, "super_cache_scan");
    }

    #[test]
    fn an_assignment_on_a_declared_name_still_names_its_container() {
        // mm/workingset.c installs through a file-scope pointer, which the
        // file types on its own; nothing is deferred.
        let source = "static struct shrinker *workingset_shadow_shrinker;\n\
                      int init(void) {\n\
                      \tworkingset_shadow_shrinker->scan_objects = scan_shadow_nodes;\n\
                      \treturn 0;\n\
                      }\n";
        let registrations = registration_rows(source, "workingset.c");

        assert_eq!(registrations.len(), 1, "{registrations:?}");
        assert_eq!(registrations[0].container_type, "shrinker");
        assert_eq!(registrations[0].container_base_type, None);
    }

    #[test]
    fn an_assignment_through_an_undeclared_base_records_nothing() {
        let registrations = registration_rows(
            "int setup(void) { p->q->handler = my_handler; return 0; }\n",
            "test.c",
        );

        assert!(registrations.is_empty(), "{registrations:?}");
    }

    #[test]
    fn a_macro_that_declares_a_table_records_no_function() {
        // A macro that declares what it initialises does state the type, so
        // this used to be recorded as `ops::run = fn`. But `fn` is the
        // macro's own parameter: it names whatever a caller passes, which is
        // to say nothing, and a row claiming a function called `fn` was
        // installed is a claim about a function that does not exist.
        //
        // Over a Linux tree this shape recorded 16 rows across 12 macros, and
        // none of them installed a function: `TNUM(_v, _m)` fills
        // `tnum::value` with an integer, `XA_LIMIT(_min, _max)` fills
        // `xa_limit::min`, `UVC_INFO_QUIRK(q)` fills a bitmask. They are value
        // constructors, and what they fill is not callable.
        let found = registrations_of(
            "struct ops { int (*run)(void); };\n\
             #define DEFINE_OPS(name, fn) struct ops name = { .run = fn }\n",
            "test.c",
        );

        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_bare_initializer_macro_registers_nothing() {
        // `{ .run = impl }` states no type. Reading one off the context the
        // body was parsed in would file the registration under a type that
        // exists nowhere in the source.
        let found = registrations_of(
            "int impl(void);\n\
             #define OPS_BODY { .run = impl }\n\
             #define OPS_BODY_FN(f) { .run = f }\n",
            "test.c",
        );

        assert!(
            found.is_empty(),
            "registered against the wrapper: {found:?}"
        );
    }

    #[test]
    fn a_macro_that_only_dispatches_calls_no_function() {
        // drivers/gpu/drm/nouveau writes its accessors this way. The member
        // is not a function, and recording it as one is the defect the
        // dispatch sites exist to avoid.
        let source = "struct ops { int (*target)(void); };\n\
                      #define nvkm_memory_target(p) (p)->func->target(p)\n";
        let (_functions, sites) = analyze(source, "test.c");

        assert_eq!(
            macro_calls(source, "nvkm_memory_target"),
            Vec::<String>::new(),
            "member read as a call"
        );
        assert_eq!(sites.len(), 1, "dispatch not recorded: {sites:?}");
        assert_eq!(sites[0].member, "target");
    }

    #[test]
    fn a_macro_body_that_dispatches_records_a_site() {
        // Whole subsystems put their indirection in a macro:
        // include/linux/efi.h writes `((p)->f(args))`.
        let (_functions, sites) = analyze(
            "struct ops { int (*run)(void); };\n\
             #define CALL_RUN(o) ((o)->run())\n",
            "test.c",
        );

        assert_eq!(sites.len(), 1, "expected the site in the body: {sites:?}");
        assert_eq!(sites[0].member, "run");
        assert_eq!(sites[0].kind, DispatchKind::MemberArrow);
        // The site belongs to the macro, since that is where it is written.
        assert_eq!(sites[0].caller_name, "CALL_RUN");
        assert_eq!(sites[0].line, 2);
    }

    #[test]
    fn a_dispatching_macro_and_its_user_are_separate_sites() {
        let (_functions, sites) = analyze(
            "struct ops { int (*run)(void); };\n\
             #define CALL_RUN(o) ((o)->run())\n\
             int user(struct ops *o) { return CALL_RUN(o); }\n\
             int direct(struct ops *o) { return o->run(); }\n",
            "test.c",
        );

        let callers: Vec<&str> = sites.iter().map(|s| s.caller_name.as_str()).collect();
        assert!(
            callers.contains(&"CALL_RUN"),
            "macro site missing: {sites:?}"
        );
        assert!(callers.contains(&"direct"), "plain site missing: {sites:?}");
        // The expansion is not visible here, so the user of the macro has no
        // site of its own; it reaches the dispatch through the macro.
        assert!(!callers.contains(&"user"), "invented a site: {sites:?}");
    }

    #[test]
    fn macro_body_calls_come_from_a_real_parse() {
        // A scan can only match an identifier before a paren. A parse sees
        // the structure, so a call nested in an expression, a cast or a
        // statement expression is found, and a keyword taking a parenthesised
        // operand is not read as a call.
        let source = "int helper(int x) { return x; }\n\
                      int other(int x) { return x; }\n\
                      #define NESTED(x) helper(other(x) + 1)\n\
                      #define CAST(x) ((unsigned long)helper(x))\n\
                      #define STMT(x) ({ int __v = helper(x); __v; })\n\
                      #define GUARD(x) if (x) helper(x)\n";

        assert_eq!(
            macro_calls(source, "NESTED"),
            vec!["helper".to_string(), "other".to_string()]
        );
        assert_eq!(macro_calls(source, "CAST"), vec!["helper".to_string()]);
        assert_eq!(macro_calls(source, "STMT"), vec!["helper".to_string()]);
        assert_eq!(macro_calls(source, "GUARD"), vec!["helper".to_string()]);
    }

    #[test]
    fn an_initializer_macro_body_parses_as_one() {
        // `{ .read = wrap(f) }` is neither a statement nor an expression; it
        // parses only as an initializer, which is one of the contexts tried.
        let source = "int wrap(int (*f)(void));\n\
                      #define OPS_INIT(f) { .read = wrap(f), .write = 0 }\n";

        assert_eq!(macro_calls(source, "OPS_INIT"), vec!["wrap".to_string()]);
    }

    #[test]
    fn a_fragment_body_still_reports_its_call() {
        // `"prefix: " fmt` is not valid C alone, and the kernel is full of
        // it. The parse finds nothing, so the scan answers instead.
        let source = "int printk(const char *fmt, int x);\n\
                      #define pr_thing(x) printk(\"thing: \" \"%d\", x)\n";

        assert_eq!(macro_calls(source, "pr_thing"), vec!["printk".to_string()]);
    }

    #[test]
    fn macro_body_calls_are_found_without_a_space_before_the_paren() {
        // The kernel spelling. Before, only `helper ( x )` was recognised, so
        // a wrapper macro contributed no edges at all.
        let source = "int helper(int x) { return x; }\n\
                      void spin_lock_irq(int *lock) { }\n\
                      #define TIGHT(x) helper(x)\n\
                      #define SPACED(x) helper( x )\n\
                      #define xa_lock_irq(xa) spin_lock_irq(&(xa)->xa_lock)\n";

        assert_eq!(macro_calls(source, "TIGHT"), vec!["helper".to_string()]);
        assert_eq!(macro_calls(source, "SPACED"), vec!["helper".to_string()]);
        assert_eq!(
            macro_calls(source, "xa_lock_irq"),
            vec!["spin_lock_irq".to_string()]
        );
    }

    #[test]
    fn macro_body_with_multibyte_text_does_not_panic() {
        // Kernel headers carry UTF-8 in comments and strings; slicing the
        // body at a byte offset inside one of those characters panics, and a
        // panicking worker takes every file it had left with it.
        let source = "int helper(int x) { return x; }\n\
                      #define DEGREES(x) /* 45° turn */ helper(x)\n\
                      #define NAMED(x) \"café\" helper(x)\n";

        assert_eq!(macro_calls(source, "DEGREES"), vec!["helper".to_string()]);
        assert_eq!(macro_calls(source, "NAMED"), vec!["helper".to_string()]);
    }

    #[test]
    fn macro_body_parentheses_that_are_not_calls_record_nothing() {
        let source = "#define GROUPED(x) ((x) + 1)\n\
                      #define CASTED(x) ((unsigned long)(x))\n";

        assert!(
            macro_calls(source, "GROUPED").is_empty(),
            "grouping parens read as a call: {:?}",
            macro_calls(source, "GROUPED")
        );
        // A cast names a type, not a function; `(x)` has no identifier before it.
        assert!(
            !macro_calls(source, "CASTED").contains(&"x".to_string()),
            "cast operand read as a call: {:?}",
            macro_calls(source, "CASTED")
        );
    }

    /// Whole rows, for tests that care about what was deferred.
    fn registration_rows(source: &str, path: &str) -> Vec<crate::types::Registration> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        analyzer
            .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
            .unwrap()
            .registrations
    }

    fn registrations_of(source: &str, path: &str) -> Vec<(String, String, String, String)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        analyzer
            .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
            .unwrap()
            .registrations
            .into_iter()
            .map(|r| (r.container_type, r.member, r.target, r.enclosing_function))
            .collect()
    }

    #[test]
    fn file_scope_ops_table_registers_its_functions() {
        let found = registrations_of(
            "struct file;\n\
             struct file_operations { int (*read)(struct file *); };\n\
             static int my_read(struct file *f) { return 0; }\n\
             static int my_write(struct file *f) { return 0; }\n\
             static const struct file_operations fops = {\n\
             \t.read = my_read,\n\
             \t.write = &my_write,\n\
             \t.owner = 0,\n\
             };\n",
            "test.c",
        );

        assert_eq!(
            found,
            vec![
                (
                    "file_operations".to_string(),
                    "read".to_string(),
                    "my_read".to_string(),
                    String::new()
                ),
                // `&f` and `f` install the same thing.
                (
                    "file_operations".to_string(),
                    "write".to_string(),
                    "my_write".to_string(),
                    String::new()
                ),
            ]
        );
    }

    #[test]
    fn compound_literal_inside_a_function_registers_with_its_cast_type() {
        // net/ipv4/af_inet.c: the registration issue #9 asks about is written
        // inside inet_init, as a compound literal assigned to a member.
        let found = registrations_of(
            "struct sk_buff;\n\
             struct net_protocol { int (*handler)(struct sk_buff *); int no_policy; };\n\
             struct hotdata { struct net_protocol tcp_protocol; };\n\
             static struct hotdata net_hotdata;\n\
             int tcp_v4_rcv(struct sk_buff *skb);\n\
             static int inet_init(void)\n\
             {\n\
             \tnet_hotdata.tcp_protocol = (struct net_protocol) {\n\
             \t\t.handler = tcp_v4_rcv,\n\
             \t\t.no_policy = 1,\n\
             \t};\n\
             \treturn 0;\n\
             }\n",
            "af_inet.c",
        );

        assert_eq!(
            found,
            vec![(
                "net_protocol".to_string(),
                "handler".to_string(),
                "tcp_v4_rcv".to_string(),
                "inet_init".to_string()
            )]
        );
    }

    #[test]
    fn assignment_to_a_member_registers_when_the_receiver_is_typed_here() {
        let found = registrations_of(
            "struct ops { int (*run)(void); };\n\
             int impl(void);\n\
             void setup(struct ops *o) { o->run = impl; }\n",
            "test.c",
        );

        assert_eq!(
            found,
            vec![(
                "ops".to_string(),
                "run".to_string(),
                "impl".to_string(),
                "setup".to_string()
            )]
        );
    }

    #[test]
    fn assignment_through_an_untyped_receiver_registers_nothing() {
        // `container_of(...)` returns something this file cannot type, and
        // guessing the type would file the registration against the wrong
        // dispatch sites.
        let found = registrations_of(
            "int impl(void);\n\
             void setup(void *p) { GET_OPS(p)->run = impl; }\n",
            "test.c",
        );

        assert!(
            found.is_empty(),
            "registered under a guessed type: {found:?}"
        );
    }

    #[test]
    fn a_nested_initializer_records_the_path_to_its_container() {
        // The inner member belongs to whatever `in` is declared as, which is
        // stated with struct outer rather than here. That used to be a reason
        // to record nothing; it is now the same field lookup a chained
        // receiver does, so record the outer type and the path.
        let found = registration_rows(
            "struct outer { struct inner { int (*run)(void); } in; };\n\
             int impl(void);\n\
             static struct outer o = { .in = { .run = impl } };\n",
            "test.c",
        );

        let run = found
            .iter()
            .find(|r| r.member == "run")
            .expect("nested initializer not recorded at all");
        assert_eq!(run.container_type, "");
        assert_eq!(run.container_base_type.as_deref(), Some("outer"));
        assert_eq!(run.container_field.as_deref(), Some("in"));
        assert_eq!(run.target, "impl");
    }

    #[test]
    fn a_positional_group_records_the_outer_type() {
        // A known limitation, pinned rather than fixed.
        //
        // `{ { .run = impl } }` initialises outer's first member, whose type
        // is inner, so filing run under outer is wrong here. It is right when
        // the member is an anonymous struct or union, which C flattens into
        // the outer type, and the two are indistinguishable from one file: the
        // member list lives with the type, elsewhere.
        //
        // Refusing every positional group costs far more than it saves. Over a
        // Linux tree it dropped ~95,000 registrations to remove 4,004 whose
        // container does not declare the member, because the great majority
        // are the anonymous case and correct. Deciding it needs the type,
        // which is why the fix belongs where types are known.
        let found = registration_rows(
            "struct inner { int (*run)(void); };\n\
             struct outer { struct inner in; };\n\
             int impl(void);\n\
             static struct outer o = { { .run = impl } };\n",
            "test.c",
        );

        let run = found.iter().find(|r| r.member == "run").unwrap();
        assert_eq!(run.container_type, "outer");
    }

    #[test]
    fn a_typedef_for_a_function_pointer_is_recorded() {
        // `typedef void (*bfa_isr_func_t)(struct bfa_s *)` puts the name
        // inside a function declarator, so a query wanting a bare
        // type_identifier matches nothing and the typedef is not recorded at
        // all. Every table declared through one is then unrecognisable.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "typedef void (*bfa_isr_func_t)(struct bfa_s *bfa);\n\
                 typedef unsigned long sector_t;\n",
                Path::new("bfa.h"),
                "testhash",
                None,
            )
            .unwrap();

        let typedefs: Vec<&TypeInfo> = analysis
            .types
            .iter()
            .filter(|t| t.kind == "typedef")
            .collect();
        let names: Vec<&str> = typedefs.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"bfa_isr_func_t"), "{names:?}");
        assert!(names.contains(&"sector_t"), "{names:?}");

        let pointer = typedefs
            .iter()
            .find(|t| t.name == "bfa_isr_func_t")
            .unwrap();
        assert!(
            pointer.definition.contains("(*)"),
            "a reader cannot tell it is a function pointer: {:?}",
            pointer.definition
        );
    }

    #[test]
    fn a_static_call_that_installs_nothing_records_nothing() {
        // `DEFINE_STATIC_CALL_NULL(name, type)` takes a prototype in the
        // second position and leaves the key NULL, so the name there is a
        // type and nothing is installed.
        let found = registration_rows(
            "typedef void (*amd_pmu_branch_reset_t)(void);\n\
             DEFINE_STATIC_CALL_NULL(amd_pmu_branch_reset, amd_pmu_branch_reset_t);\n",
            "core.c",
        );

        assert!(
            found.iter().all(|r| r.member != "()"),
            "a prototype was recorded as an installed function: {found:?}"
        );
    }

    #[test]
    fn a_macro_parameter_is_not_an_installed_function() {
        // `#define hypercall_update(hc) static_call_update(hv_hypercall, hc)`
        // installs whatever a caller passes; `hc` names that nowhere.
        let found = registration_rows(
            "#define hypercall_update(hc) static_call_update(hv_hypercall, hc)\n",
            "mshyperv.c",
        );

        assert!(
            found.iter().all(|r| r.target != "hc"),
            "a macro parameter was recorded as a function: {found:?}"
        );
    }

    #[test]
    fn a_static_call_key_holds_the_function_installed_in_it() {
        let found = registration_rows(
            "int vmx_vcpu_run(struct kvm_vcpu *vcpu);\n\
             DEFINE_STATIC_CALL(kvm_x86_run, vmx_vcpu_run);\n",
            "x86.c",
        );

        let row = found
            .iter()
            .find(|r| r.target == "vmx_vcpu_run")
            .unwrap_or_else(|| panic!("not recorded: {found:?}"));
        assert_eq!(row.container_type, "kvm_x86_run");
        assert_eq!(row.member, "()");
    }

    #[test]
    fn a_call_through_a_static_call_key_is_a_dispatch_site() {
        let (_functions, sites) = analyze(
            "int kvm_arch_vcpu_ioctl_run(struct kvm_vcpu *vcpu)\n\
             {\n\
             \tint r = 0;\n\
             \tr = static_call(kvm_x86_run)(vcpu);\n\
             \treturn r;\n\
             }\n",
            "x86.c",
        );

        let site = sites
            .iter()
            .find(|s| s.kind == DispatchKind::StaticCall)
            .unwrap_or_else(|| panic!("no static call site: {sites:?}"));
        assert_eq!(site.member, "()");
        assert_eq!(site.receiver_type.as_deref(), Some("kvm_x86_run"));
    }

    #[test]
    fn an_initcall_inside_a_conditional_is_recorded() {
        let (_functions, _sites) = analyze("int cgwb_init(void) { return 0; }\n", "bdi.c");
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "#ifdef CONFIG_CGROUP_WRITEBACK\n\
                 static int cgwb_init(void) { return 0; }\n\
                 subsys_initcall(cgwb_init);\n\
                 #endif\n",
                std::path::Path::new("bdi.c"),
                "hash",
                None,
            )
            .unwrap();
        assert!(
            analysis
                .registrations
                .iter()
                .any(|r| r.target == "cgwb_init" && r.container_type == "subsys_initcall"),
            "{:?}",
            analysis.registrations
        );
    }

    #[test]
    fn a_pasted_static_call_key_is_not_guessed() {
        // `kvm_x86_call(op)` expands to `static_call(kvm_x86_##op)`; the name
        // does not exist until the preprocessor makes it.
        let (_functions, sites) = analyze(
            "int f(struct kvm_vcpu *vcpu)\n\
             {\n\
             \tint r = 0;\n\
             \tr = static_call(kvm_x86_##op)(vcpu);\n\
             \treturn r;\n\
             }\n",
            "x86.c",
        );

        assert!(
            sites.iter().all(|s| s.kind != DispatchKind::StaticCall),
            "{sites:?}"
        );
    }

    #[test]
    fn an_initcall_records_the_level_it_is_filed_under() {
        // Nothing calls `foo_init` and nothing assigns it: the macro puts a
        // pointer to it in a section, so without this it reads as dead code.
        let found = registration_rows(
            "static int foo_init(void)\n\
             {\n\
             \tint rc = 0;\n\
             \treturn rc;\n\
             }\n\
             device_initcall(foo_init);\n",
            "foo.c",
        );

        let row = found
            .iter()
            .find(|r| r.target == "foo_init")
            .unwrap_or_else(|| panic!("initcall not recorded: {found:?}"));
        assert_eq!(row.container_type, "device_initcall");
        assert_eq!(row.member, "[]");
    }

    #[test]
    fn a_call_that_merely_ends_in_init_is_not_an_initcall() {
        // `module_init` is one of these and `mutex_init` is not; a suffix
        // rule cannot tell them apart, which is why the family is spelled out.
        let found = registration_rows(
            "struct mutex { int x; };\n\
             static struct mutex lock;\n\
             int helper(void)\n\
             {\n\
             \tint value = 7;\n\
             \treturn value;\n\
             }\n\
             mutex_init(lock);\n",
            "foo.c",
        );

        assert!(
            found.iter().all(|r| r.container_type != "mutex_init"),
            "{found:?}"
        );
    }

    #[test]
    fn a_table_declared_through_a_typedef_is_a_claim_to_check() {
        // `static bfa_isr_func_t bfa_isrs[N] = { ... }` says only that this
        // is an array of something named elsewhere. Record the elements and
        // the name, so the reader can ask the typedef whether they are
        // functions; deciding here would need a file this one does not have.
        let found = registration_rows(
            "int bfa_isr_unhandled(void);\n\
             int bfa_fcdiag_intr(void);\n\
             static bfa_isr_func_t bfa_isrs[BFI_MC_MAX] = {\n\
             \tbfa_isr_unhandled,\n\
             \tbfa_fcdiag_intr,\n\
             };\n",
            "bfa_core.c",
        );

        assert_eq!(found.len(), 2, "{found:?}");
        for row in &found {
            assert_eq!(row.container_type, "bfa_isrs");
            assert_eq!(row.member, "[]");
            assert_eq!(
                row.container_base_type.as_deref(),
                Some("bfa_isr_func_t"),
                "the claim to check is missing: {row:?}"
            );
        }
    }

    #[test]
    fn a_table_that_spells_out_its_functions_makes_no_claim() {
        let found = registration_rows(
            "int handle_cpuid(struct kvm_vcpu *vcpu);\n\
             static int (*handlers[])(struct kvm_vcpu *vcpu) = {\n\
             \t[EXIT_REASON_CPUID] = handle_cpuid,\n\
             };\n",
            "vmx.c",
        );

        let row = found.first().expect("dropped");
        assert_eq!(row.container_type, "handlers");
        assert_eq!(row.container_base_type, None);
    }

    #[test]
    fn a_table_of_function_pointers_records_its_elements() {
        // kvm_vmx_exit_handlers is this shape. The declaration's type is
        // `int`, and the elements name an exit reason rather than a member,
        // so nothing else in the extractor sees these installations.
        let found = registration_rows(
            "int handle_cpuid(struct kvm_vcpu *vcpu);\n\
             int handle_vmx_instruction(struct kvm_vcpu *vcpu);\n\
             static int (*kvm_vmx_exit_handlers[])(struct kvm_vcpu *vcpu) = {\n\
             \t[EXIT_REASON_CPUID] = handle_cpuid,\n\
             \t[EXIT_REASON_VMCALL] = handle_vmx_instruction,\n\
             };\n",
            "vmx.c",
        );

        let targets: Vec<&str> = found.iter().map(|r| r.target.as_str()).collect();
        assert!(targets.contains(&"handle_cpuid"), "{found:?}");
        assert!(targets.contains(&"handle_vmx_instruction"), "{found:?}");
        for row in &found {
            assert_eq!(row.container_type, "kvm_vmx_exit_handlers");
            assert_eq!(row.member, "[]");
        }
    }

    #[test]
    fn a_positional_table_records_its_elements() {
        let found = registration_rows(
            "int first(void);\n\
             int second(void);\n\
             static int (*table[])(void) = { first, second };\n",
            "t.c",
        );

        let targets: Vec<&str> = found.iter().map(|r| r.target.as_str()).collect();
        assert_eq!(targets, vec!["first", "second"], "{found:?}");
    }

    #[test]
    fn an_array_of_structs_is_not_a_table_of_function_pointers() {
        // `.read = f` inside an array of ops structs still records the member
        // and the struct, not the array.
        let found = registration_rows(
            "struct ops { int (*read)(void); };\n\
             int impl(void);\n\
             static struct ops table[] = { [0] = { .read = impl } };\n",
            "t.c",
        );

        let read = found.iter().find(|r| r.target == "impl").expect("dropped");
        assert_eq!(read.member, "read");
        assert_eq!(read.container_type, "ops");
    }

    #[test]
    fn a_table_held_in_a_field_is_keyed_by_the_type_and_the_field() {
        // `chip->get_delay[i]()` dispatches through an array a struct holds.
        // The array has no name of its own, so the key is the type and the
        // field, which is what the initializer of such a field records.
        let (_functions, sites) = analyze(
            "int azx_get_position(struct azx *chip, int i)\n\
             {\n\
             \treturn chip->get_delay[i](chip);\n\
             }\n",
            "hda.c",
        );

        let site = sites
            .iter()
            .find(|s| s.kind == DispatchKind::ArrayElement)
            .expect("no array dispatch site");
        assert_eq!(site.receiver_expr.as_deref(), Some("chip->get_delay"));
        assert_eq!(site.receiver_type.as_deref(), Some("azx.get_delay"));
    }

    #[test]
    fn a_field_table_on_an_untyped_base_names_no_container() {
        // Nothing here says what `chip` is, and a key built from a guess
        // joins with whatever else guessed the same way.
        let (_functions, sites) = analyze(
            "int azx_get_position(int i)\n\
             {\n\
             \treturn chip->get_delay[i](chip);\n\
             }\n",
            "hda.c",
        );

        let site = sites
            .iter()
            .find(|s| s.kind == DispatchKind::ArrayElement)
            .expect("no array dispatch site");
        assert_eq!(site.receiver_type, None, "{site:?}");
    }

    #[test]
    fn a_call_through_a_table_is_a_dispatch_site() {
        let (_functions, sites) = analyze(
            "int __vmx_handle_exit(struct kvm_vcpu *vcpu, int r)\n\
             {\n\
             \tint i = exit_reason.basic;\n\
             \tif (!kvm_vmx_exit_handlers[i])\n\
             \t\treturn 0;\n\
             \treturn kvm_vmx_exit_handlers[i](vcpu);\n\
             }\n",
            "vmx.c",
        );

        let site = sites
            .iter()
            .find(|s| s.kind == DispatchKind::ArrayElement)
            .expect("no array dispatch site");
        assert_eq!(site.member, "[]");
        assert_eq!(site.receiver_type.as_deref(), Some("kvm_vmx_exit_handlers"));
        assert_eq!(site.caller_name, "__vmx_handle_exit");
    }

    #[test]
    fn an_array_slot_keeps_the_element_type() {
        // Every slot of an array holds the array's element type, so passing
        // through `[0]` changes nothing about which struct owns the member.
        let found = registration_rows(
            "struct entry { int (*run)(void); };\n\
             int impl(void);\n\
             static struct entry table[] = { [0] = { .run = impl } };\n",
            "test.c",
        );

        let run = found
            .iter()
            .find(|r| r.member == "run")
            .expect("array slot recorded nothing");
        assert_eq!(run.container_type, "entry");
        assert_eq!(run.container_base_type, None);
    }

    #[test]
    fn an_array_slot_inside_a_field_keeps_the_path() {
        let found = registration_rows(
            "struct entry { int (*run)(void); };\n\
             struct holder { struct entry table[4]; };\n\
             int impl(void);\n\
             static struct holder h = { .table = { [0] = { .run = impl } } };\n",
            "test.c",
        );

        let run = found.iter().find(|r| r.member == "run").unwrap();
        assert_eq!(run.container_base_type.as_deref(), Some("holder"));
        assert_eq!(run.container_field.as_deref(), Some("table"));
    }

    #[test]
    fn a_member_behind_a_config_option_is_recorded() {
        // net/ipv4/tcp_ipv4.c guards half of tcp_sock_ipv4_specific this way.
        // Which arm a build takes is not knowable here, and a function
        // installed by either is one something can dispatch to.
        let found = registration_rows(
            "struct ops { int (*plain)(void); int (*guarded)(void); int (*other)(void); };\n\
             int plain_impl(void);\n\
             int guarded_impl(void);\n\
             int other_impl(void);\n\
             static struct ops o = {\n\
             \t.plain = plain_impl,\n\
             #ifdef CONFIG_SOMETHING\n\
             \t.guarded = guarded_impl,\n\
             #else\n\
             \t.other = other_impl,\n\
             #endif\n\
             };\n",
            "test.c",
        );

        let members: Vec<&str> = found.iter().map(|r| r.member.as_str()).collect();
        assert!(members.contains(&"plain"), "{found:?}");
        assert!(
            members.contains(&"guarded"),
            "the arm before #else was lost: {found:?}"
        );
        assert!(members.contains(&"other"), "{found:?}");
        assert!(found.iter().all(|r| r.container_type == "ops"), "{found:?}");
        let guarded = found.iter().find(|r| r.member == "guarded").unwrap();
        assert_eq!(guarded.target, "guarded_impl");
    }

    #[test]
    fn typedef_container_is_recorded_by_its_name() {
        let found = registrations_of(
            "typedef struct { int (*run)(void); } Ops;\n\
             int impl(void);\n\
             static Ops ops = { .run = impl };\n",
            "test.c",
        );

        assert_eq!(
            found,
            vec![(
                "Ops".to_string(),
                "run".to_string(),
                "impl".to_string(),
                String::new()
            )]
        );
    }

    #[test]
    fn member_call_is_a_dispatch_site_not_a_call_to_the_member() {
        let (functions, sites) = analyze(
            "struct file;\n\
             struct ops { int (*read)(struct file *); };\n\
             int read(struct file *f) { return 0; }\n\
             int go(struct ops *o, struct file *f) { return o->read(f); }\n",
            "test.c",
        );

        let go = functions.iter().find(|f| f.name == "go").unwrap();
        // A real function named `read` exists, which is exactly how a member
        // name became a confident wrong answer before.
        assert!(
            !go.calls
                .clone()
                .unwrap_or_default()
                .iter()
                .any(|c| c == "read"),
            "member name recorded as a called function: {:?}",
            go.calls
        );

        assert_eq!(sites.len(), 1, "expected one dispatch site: {sites:?}");
        let site = &sites[0];
        assert_eq!(site.caller_name, "go");
        assert_eq!(site.member, "read");
        assert_eq!(site.receiver_expr.as_deref(), Some("o"));
        assert_eq!(site.kind, DispatchKind::MemberArrow);
        assert_eq!(site.line, 4);
    }

    #[test]
    fn dot_and_arrow_are_distinguished() {
        let (_functions, sites) = analyze(
            "struct ops { int (*run)(void); };\n\
             int go(struct ops *p, struct ops v) { return p->run() + v.run(); }\n",
            "test.c",
        );

        let kinds: Vec<DispatchKind> = sites.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            vec![DispatchKind::MemberArrow, DispatchKind::MemberDot]
        );
    }

    #[test]
    fn dispatch_outside_any_function_is_still_recorded() {
        // Python module level and class bodies run code; a site there belongs
        // to no function, and dropping it is how it stays invisible today.
        let (_functions, sites) = analyze(
            "class Handler:\n\
             \tdef handle(self):\n\
             \t\treturn 1\n\
             \n\
             h = Handler()\n\
             h.handle()\n",
            "test.py",
        );

        let module_level: Vec<&DispatchSite> =
            sites.iter().filter(|s| s.caller_name.is_empty()).collect();
        assert_eq!(
            module_level.len(),
            1,
            "expected the module-level dispatch: {sites:?}"
        );
        assert_eq!(module_level[0].member, "handle");
        assert_eq!(module_level[0].line, 6);
    }

    #[test]
    fn function_pointer_field_keeps_its_own_name() {
        let fields = fields_of(
            "struct file;\n\
             struct file_operations {\n\
             \tint (*read)(struct file *f, char *buf);\n\
             \tint (*write)(struct file *f, const char *buf);\n\
             };\n",
            "file_operations",
        );

        assert_eq!(
            fields,
            vec![
                (
                    "read".to_string(),
                    "int (*)(struct file *f, char *buf)".to_string()
                ),
                (
                    "write".to_string(),
                    "int (*)(struct file *f, const char *buf)".to_string()
                ),
            ]
        );
    }

    fn params_of(source: &str, func_name: &str) -> Vec<(String, String)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let functions = analyzer
            .analyze_source_with_metadata(source, Path::new("test.c"), "testhash", None)
            .unwrap()
            .functions;

        let func = functions
            .iter()
            .find(|f| f.name == func_name)
            .unwrap_or_else(|| panic!("function {func_name} not extracted"));

        func.parameters
            .iter()
            .map(|p| (p.name.clone(), p.type_name.clone()))
            .collect()
    }

    #[test]
    fn function_pointer_parameter_keeps_its_name() {
        let params = params_of(
            "struct file;\n\
             int deref(int (*fp)(struct file *, char *), struct file *f) { return 0; }\n",
            "deref",
        );

        assert_eq!(
            params,
            vec![
                (
                    "fp".to_string(),
                    "int (*)(struct file *, char *)".to_string()
                ),
                ("f".to_string(), "struct file *".to_string()),
            ]
        );
    }

    #[test]
    fn parameter_shapes_round_trip() {
        let params = params_of(
            "struct file;\n\
             int shapes(int plain, const char *name, char buf[16], struct file *f,\n\
             \t   void (**pp)(int), int) { return 0; }\n",
            "shapes",
        );

        let actual: Vec<(&str, &str)> = params
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();

        assert_eq!(
            actual,
            vec![
                ("plain", "int"),
                ("name", "const char *"),
                ("buf", "char [16]"),
                ("f", "struct file *"),
                ("pp", "void (**)(int)"),
                ("", "int"),
            ]
        );
    }

    #[test]
    fn anonymous_members_belong_to_the_enclosing_struct() {
        // C makes the members of an anonymous union members of the parent.
        let fields = fields_of(
            "struct wrapper {\n\
             \tint tag;\n\
             \tunion { int u1; long u2; };\n\
             \tunion { int v1; long v2; } named;\n\
             };\n",
            "wrapper",
        );

        let actual: Vec<(&str, &str)> = fields
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();

        assert_eq!(
            actual,
            vec![
                ("tag", "int"),
                // anonymous: reachable as wrapper.u1
                ("u1", "int"),
                ("u2", "long"),
                // named inline aggregate: the member, then what it holds
                ("named", "union {...}"),
                ("named.v1", "int"),
                ("named.v2", "long"),
            ]
        );
    }

    #[test]
    fn declarator_shapes_round_trip() {
        let fields = fields_of(
            "struct file;\n\
             struct tricky {\n\
             \tint plain;\n\
             \tint a, b;\n\
             \tchar *ptr;\n\
             \tconst char * const cptr;\n\
             \tint arr[4];\n\
             \tint matrix[2][3];\n\
             \tunsigned int bits : 3;\n\
             \tvoid (**pptr)(int);\n\
             \tint (*table[8])(void);\n\
             \tstruct file *next;\n\
             \tstruct { int inner; } nested;\n\
             };\n",
            "tricky",
        );

        let expected = vec![
            ("plain", "int"),
            ("a", "int"),
            ("b", "int"),
            ("ptr", "char *"),
            ("cptr", "const char * const"),
            ("arr", "int [4]"),
            ("matrix", "int [2][3]"),
            ("bits", "unsigned int"),
            ("pptr", "void (**)(int)"),
            ("table", "int (*[8])(void)"),
            ("next", "struct file *"),
            ("nested", "struct {...}"),
            ("nested.inner", "int"),
        ];

        let actual: Vec<(&str, &str)> = fields
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .collect();

        assert_eq!(actual, expected);
    }
}

#[cfg(test)]
mod attribute_macros {
    use super::TreeSitterAnalyzer;

    #[test]
    fn a_macro_stating_an_attribute_is_kept() {
        assert!(TreeSitterAnalyzer::expands_to_an_attribute(
            "__attribute__((packed))"
        ));
    }

    #[test]
    fn an_alias_is_kept_so_it_can_be_followed() {
        // ____cacheline_aligned_in_smp expands to ____cacheline_aligned, which
        // is where the attribute is stated. Dropping the alias loses the
        // chain.
        assert!(TreeSitterAnalyzer::expands_to_an_attribute(
            "____cacheline_aligned"
        ));
    }

    #[test]
    fn a_value_is_not_an_attribute() {
        // Six million #defines in a kernel; keeping the ones that cannot lead
        // to an attribute is what makes this affordable.
        assert!(!TreeSitterAnalyzer::expands_to_an_attribute("(1 << 4)"));
        assert!(!TreeSitterAnalyzer::expands_to_an_attribute("0x40"));
        assert!(!TreeSitterAnalyzer::expands_to_an_attribute(""));
    }
}

#[cfg(test)]
mod zig_tests {
    use super::*;

    const ZIG_016: &str = r#"
const std = @import("std");

const Point = struct {
    x: i32,
    y: i32,

    pub fn add(self: Point, other: Point) Point {
        return .{ .x = self.x + other.x, .y = self.y + other.y };
    }
};

const Color = enum(u8) {
    red,
    green,
    blue,
};

const Bits = packed union(u2) {
    a: i2,
    b: u2,
};

const Handle = opaque {};

const IoError = error{
    Timeout,
    Reset,
};

const Width = @Int(.unsigned, 10);
const Pair = @Tuple(&.{ i32, bool });
const Tag = @EnumLiteral();

pub fn sum(a: i32, b: i32) i32 {
    const Int8 = @Int(.unsigned, 8);
    const p = Point{ .x = a, .y = b };
    const q = p.add(Point{ .x = 1, .y = 1 });
    _ = Int8;
    return helper(q.x);
}

fn helper(v: i32) i32 {
    return v;
}

pub extern fn imported(x: u32) void;

test "sum" {
    _ = sum(1, 2);
}

test "helper ok" {
    _ = helper(0);
}
"#;

    fn analyze_zig(source: &str) -> FileAnalysis {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        analyzer
            .analyze_source_with_metadata(source, Path::new("sample.zig"), "testhash", None)
            .unwrap()
    }

    #[test]
    fn zig_016_functions_have_names_params_and_return_types() {
        let analysis = analyze_zig(ZIG_016);
        let names: Vec<&str> = analysis.functions.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"sum"), "{names:?}");
        assert!(names.contains(&"helper"), "{names:?}");
        assert!(names.contains(&"add"), "{names:?}");
        assert!(names.contains(&"imported"), "{names:?}");
        assert!(names.contains(&"\"sum\""), "{names:?}");
        assert!(names.contains(&"\"helper ok\""), "{names:?}");

        let sum = analysis.functions.iter().find(|f| f.name == "sum").unwrap();
        assert_eq!(sum.return_type, "i32");
        assert_eq!(sum.parameters.len(), 2, "{:?}", sum.parameters);
        assert_eq!(sum.parameters[0].name, "a");
        assert_eq!(sum.parameters[0].type_name, "i32");
        assert_eq!(sum.parameters[1].name, "b");
        assert_eq!(sum.parameters[1].type_name, "i32");
        assert!(
            sum.calls
                .as_ref()
                .is_some_and(|c| c.iter().any(|n| n == "helper")),
            "sum calls: {:?}",
            sum.calls
        );
    }

    #[test]
    fn zig_016_types_include_packed_union_backing_int_and_type_builtins() {
        let analysis = analyze_zig(ZIG_016);
        let by_name: std::collections::HashMap<&str, &TypeInfo> = analysis
            .types
            .iter()
            .map(|t| (t.name.as_str(), t))
            .collect();

        let point = by_name.get("Point").expect("Point");
        assert_eq!(point.kind, "struct");
        let fields: Vec<&str> = point.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(fields, vec!["x", "y"], "{:?}", point.members);
        assert_eq!(point.members[0].type_name, "i32");

        let bits = by_name.get("Bits").expect("Bits");
        assert_eq!(bits.kind, "union");
        assert!(
            bits.definition.contains("packed union(u2)"),
            "{}",
            bits.definition
        );

        let color = by_name.get("Color").expect("Color");
        assert_eq!(color.kind, "enum");
        let variants: Vec<&str> = color.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            variants,
            vec!["red", "green", "blue"],
            "{:?}",
            color.members
        );

        assert_eq!(by_name.get("Handle").expect("Handle").kind, "opaque");

        let err = by_name.get("IoError").expect("IoError");
        assert_eq!(err.kind, "error");
        let errors: Vec<&str> = err.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(errors, vec!["Timeout", "Reset"], "{:?}", err.members);

        assert_eq!(by_name.get("Width").expect("Width").kind, "type");
        assert!(by_name.get("Width").unwrap().definition.contains("@Int"));
        assert_eq!(by_name.get("Pair").expect("Pair").kind, "type");
        assert_eq!(by_name.get("Tag").expect("Tag").kind, "type");
        assert!(
            !by_name.contains_key("std"),
            "std = @import is not a type builtin"
        );
    }

    #[test]
    fn zig_016_records_method_and_builtin_calls() {
        let analysis = analyze_zig(ZIG_016);
        let sum = analysis.functions.iter().find(|f| f.name == "sum").unwrap();
        let member_calls: Vec<&str> = analysis
            .dispatch_sites
            .iter()
            .filter(|s| s.caller_name == "sum")
            .map(|s| s.member.as_str())
            .collect();
        assert!(
            member_calls.contains(&"add"),
            "dispatch sites for sum: {member_calls:?}"
        );

        assert!(
            sum.calls
                .as_ref()
                .is_some_and(|c| c.iter().any(|n| n == "@Int")),
            "sum builtin calls: {:?}",
            sum.calls
        );
    }

    #[test]
    fn language_detects_zig_extension() {
        assert_eq!(
            Language::from_path(Path::new("src/main.zig")),
            Some(Language::Zig)
        );
        assert_eq!(
            Language::from_path(Path::new("src/main.rs")),
            Some(Language::Rust)
        );
    }

    #[test]
    fn cpp_extensions_read_as_cpp_and_headers_default_to_c() {
        for path in [
            "box.cpp", "box.cc", "box.cxx", "box.c++", "box.hh", "box.hpp", "box.hip", "box.cu",
            "box.cuh",
        ] {
            assert_eq!(
                Language::from_path(Path::new(path)),
                Some(Language::Cpp),
                "{path}"
            );
        }
        assert_eq!(Language::from_path(Path::new("box.h")), Some(Language::C));
        assert_eq!(
            Language::from_path_with_headers(Path::new("box.h"), true),
            Some(Language::Cpp)
        );
    }
}

#[cfg(test)]
mod parameter_fate_tests {
    use super::{ParameterFate, TreeSitterAnalyzer};

    #[test]
    fn a_parameter_written_into_a_member_is_stored() {
        let body = "int request_threaded_irq(unsigned int irq, irq_handler_t handler)\n\
                    {\n\
                    \tstruct irqaction *action = kzalloc(sizeof(*action));\n\
                    \taction->handler = handler;\n\
                    \treturn 0;\n\
                    }\n";
        let fates = TreeSitterAnalyzer::parameter_fate(body, "handler");
        assert!(
            fates.iter().any(|fate| matches!(
                fate,
                ParameterFate::StoredIn { container_type, member }
                    if container_type == "irqaction" && member == "handler"
            )),
            "{fates:?}"
        );
    }

    #[test]
    fn a_wrapper_hands_its_parameter_on() {
        let body = "static inline int request_irq(unsigned int irq, irq_handler_t handler,\n\
                    \t\tunsigned long flags, const char *name, void *dev)\n\
                    {\n\
                    \treturn request_threaded_irq(irq, handler, NULL, flags, name, dev);\n\
                    }\n";
        let fates = TreeSitterAnalyzer::parameter_fate(body, "handler");
        assert_eq!(
            fates,
            vec![ParameterFate::HandedOn {
                callee: "request_threaded_irq".to_string(),
                argument_index: 1,
            }],
            "{fates:?}"
        );
    }

    #[test]
    fn a_parameter_that_is_called_is_invoked() {
        let body = "static void run(void (*fn)(void)) { fn(); }\n";
        assert_eq!(
            TreeSitterAnalyzer::parameter_fate(body, "fn"),
            vec![ParameterFate::Invoked]
        );
    }

    #[test]
    fn a_parameter_only_read_has_no_fate() {
        let body = "static int add(int a, int b) { return a + b; }\n";
        assert!(TreeSitterAnalyzer::parameter_fate(body, "a").is_empty());
    }
}

#[cfg(test)]
mod rust_receiver_tests {
    use super::*;

    fn sites_of(source: &str) -> Vec<RawDispatchSite> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let queries = TreeSitterAnalyzer::rust_queries().unwrap();
        let mut extraction =
            TreeSitterAnalyzer::extract_all_calls_optimized(queries, &tree, source, Language::Rust)
                .unwrap();
        std::mem::take(&mut extraction.member_sites)
    }

    fn receiver_type_of(sites: &[RawDispatchSite], member: &str) -> Option<String> {
        sites
            .iter()
            .find(|site| site.member == member)
            .and_then(|site| site.receiver_type.clone())
    }

    #[test]
    fn a_rust_struct_records_its_fields() {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "struct GenDisk {\n\
                 \ttagset: Arc<TagSet>,\n\
                 \tcount: u32,\n\
                 }\n",
                std::path::Path::new("x.rs"),
                "hash",
                None,
            )
            .unwrap();
        let disk = analysis
            .types
            .iter()
            .find(|t| t.name == "GenDisk")
            .unwrap_or_else(|| panic!("{:?}", analysis.types));
        let members: Vec<(&str, &str)> = disk
            .members
            .iter()
            .map(|m| (m.name.as_str(), m.type_name.as_str()))
            .collect();
        // The member's type is reduced the same way a receiver's is, so the
        // two can be compared when walking a chain.
        assert_eq!(members, vec![("tagset", "TagSet"), ("count", "u32")]);
    }

    #[test]
    fn self_is_the_type_the_impl_names() {
        let sites = sites_of(
            "struct VmallocPageIter;\n\
             impl<'a> Iterator for VmallocPageIter<'a> {\n\
             \tfn next(&mut self) -> Option<u32> { self.size() }\n\
             }\n",
        );
        assert_eq!(
            receiver_type_of(&sites, "size").as_deref(),
            Some("VmallocPageIter"),
            "{sites:?}"
        );
    }

    fn qualifiers_of(source: &str, path: &str) -> Vec<(String, Option<String>)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new(path), "hash", None)
            .unwrap();
        let mut found: Vec<(String, Option<String>)> = analysis
            .functions
            .iter()
            .map(|f| (f.name.clone(), f.qualifier.clone()))
            .collect();
        found.sort();
        found
    }

    #[test]
    fn grammar_versions_match_the_lockfile() {
        // The per-language versions are only honest while the consts spell
        // what Cargo resolved. A grammar bump that forgets its const would
        // silently keep the old version and never re-read the language.
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
        let mut versions = std::collections::HashMap::new();
        let mut name: Option<String> = None;
        for line in lock.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("name = ") {
                name = Some(rest.trim_matches('"').to_string());
            } else if let Some(rest) = line.strip_prefix("version = ") {
                if let Some(name) = name.take() {
                    versions.insert(name, rest.trim_matches('"').to_string());
                }
            }
        }
        for (krate, pinned) in [
            ("tree-sitter-c", TREE_SITTER_C_VERSION),
            ("tree-sitter-cpp", TREE_SITTER_CPP_VERSION),
            ("tree-sitter-python", TREE_SITTER_PYTHON_VERSION),
            ("tree-sitter-rust", TREE_SITTER_RUST_VERSION),
            ("tree-sitter-zig", TREE_SITTER_ZIG_VERSION),
        ] {
            assert_eq!(
                versions.get(krate).map(String::as_str),
                Some(pinned),
                "{krate} moved in Cargo.lock without its version const"
            );
        }
        // Every language's version carries the shared part, so one bump
        // re-reads them all.
        for (_, version) in extractor_versions() {
            assert!(
                version.starts_with(&format!("{EXTRACTOR_VERSION}+")),
                "{version} lost the shared part"
            );
        }
    }

    /// The (name, kind, qualifier) of every type in a file, sorted.
    fn type_qualifiers_of(source: &str, path: &str) -> Vec<(String, String, Option<String>)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new(path), "hash", None)
            .unwrap();
        let mut found: Vec<(String, String, Option<String>)> = analysis
            .types
            .iter()
            .map(|t| (t.name.clone(), t.kind.clone(), t.qualifier.clone()))
            .collect();
        found.sort();
        found
    }

    #[test]
    fn same_named_types_in_one_file_coexist() {
        // Same-named types in two modules stay apart: `mod a`'s `Foo`
        // and `mod b`'s `Foo` are two rows, told apart by the qualifier
        // the owner function writes.
        let found = type_qualifiers_of(
            "mod a {\n\
             \tpub struct Foo;\n\
             }\n\
             mod b {\n\
             \tpub struct Foo;\n\
             }\n",
            "x.rs",
        );
        assert_eq!(
            found,
            vec![
                (
                    "Foo".to_string(),
                    "struct".to_string(),
                    Some("x::a".to_string())
                ),
                (
                    "Foo".to_string(),
                    "struct".to_string(),
                    Some("x::b".to_string())
                ),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn method_qualifiers_join_to_their_types() {
        // Join contract: functions.qualifier is types.qualifier plus the
        // separator plus types.name, in each language's own spelling.
        // Without the types qualifier the two owners below collapse, and no
        // receiver type can join to its methods' qualifier.
        let cases = [
            (
                "mod a {\n\
                 \tpub struct Foo;\n\
                 \timpl Foo {\n\
                 \t\tfn m(&self) {}\n\
                 \t}\n\
                 }\n\
                 mod b {\n\
                 \tpub struct Foo;\n\
                 \timpl Foo {\n\
                 \t\tfn m(&self) {}\n\
                 \t}\n\
                 }\n",
                "x.rs",
                "::",
                "Foo",
            ),
            (
                "namespace ns1 {\n\
                 class Box {\n\
                 public:\n\
                 \tint get();\n\
                 };\n\
                 }\n\
                 namespace ns2 {\n\
                 class Box {\n\
                 public:\n\
                 \tint get();\n\
                 };\n\
                 }\n\
                 int ns1::Box::get() { return 1; }\n\
                 int ns2::Box::get() { return 2; }\n",
                "box.cpp",
                "::",
                "Box",
            ),
            (
                "class A:\n\
                 \tdef m(self):\n\
                 \t\tpass\n\
                 class B:\n\
                 \tdef m(self):\n\
                 \t\tpass\n",
                "pkg/mod.py",
                ".",
                "A",
            ),
            (
                "const A = struct {\n\
                 \tpub fn init() void {}\n\
                 };\n\
                 const B = struct {\n\
                 \tpub fn init() void {}\n\
                 };\n",
                "src/main.zig",
                ".",
                "A",
            ),
        ];
        for (source, path, separator, first_type) in cases {
            let mut analyzer = TreeSitterAnalyzer::new().unwrap();
            let analysis = analyzer
                .analyze_source_with_metadata(source, std::path::Path::new(path), "hash", None)
                .unwrap();
            // Every method's qualifier joins from a type row in the file.
            for function in &analysis.functions {
                let Some(method_qualifier) = function.qualifier.as_deref() else {
                    continue;
                };
                let joined = analysis
                    .types
                    .iter()
                    .map(|t| match t.qualifier.as_deref() {
                        Some(type_qualifier) => {
                            format!("{type_qualifier}{separator}{}", t.name)
                        }
                        None => t.name.clone(),
                    })
                    .any(|joined| joined == method_qualifier);
                assert!(
                    joined,
                    "{path}: {} has no type row joining to {method_qualifier}",
                    function.name
                );
            }
            // The fixture's first type keeps its own qualifier.
            assert!(
                analysis
                    .types
                    .iter()
                    .any(|t| t.name == first_type && t.qualifier.is_some()),
                "{path}: no qualified row for {first_type}: {:#?}",
                analysis.types
            );
        }
    }

    /// The (name, guard, qualifier) of every function in a file, sorted.
    fn guards_of(source: &str, path: &str) -> Vec<(String, Option<String>, Option<String>)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new(path), "hash", None)
            .unwrap();
        let mut found: Vec<(String, Option<String>, Option<String>)> = analysis
            .functions
            .iter()
            .map(|f| (f.name.clone(), f.guard.clone(), f.qualifier.clone()))
            .collect();
        found.sort();
        found
    }

    #[test]
    fn rust_cfg_arms_record_their_predicates() {
        // Rust records each configuration arm as written: one method per
        // configuration reads its #[cfg], so the arms are two rows.
        let found = guards_of(
            "#[cfg(unix)]\n\
             impl Handle {\n\
             \tfn deref(&self) -> u32 { 1 }\n\
             }\n\
             #[cfg(windows)]\n\
             impl Handle {\n\
             \tfn deref(&self) -> u32 { 2 }\n\
             }\n",
            "lib.rs",
        );
        assert_eq!(
            found,
            vec![
                (
                    "deref".to_string(),
                    Some("cfg(unix)".to_string()),
                    Some("lib::Handle".to_string()),
                ),
                (
                    "deref".to_string(),
                    Some("cfg(windows)".to_string()),
                    Some("lib::Handle".to_string()),
                ),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn cpp_preprocessor_arms_read_like_c() {
        // C++ shares the C preprocessor node kinds, so its arms guard the
        // same way.
        let found = guards_of(
            "#ifdef USE_FAST\n\
             int get() { return 1; }\n\
             #else\n\
             int get() { return 0; }\n\
             #endif\n",
            "get.cpp",
        );
        assert_eq!(found.len(), 2, "{found:?}");
        let mut guards: Vec<Option<String>> =
            found.iter().map(|(_, guard, _)| guard.clone()).collect();
        guards.sort();
        assert_eq!(
            guards,
            vec![
                Some("!defined(USE_FAST)".to_string()),
                Some("defined(USE_FAST)".to_string()),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn python_conditional_definitions_guard_opaquely() {
        // TYPE_CHECKING and try-import arms record their condition as
        // written; the names survive on their lines either way.
        let found = guards_of(
            "if TYPE_CHECKING:\n\
             \tdef f():\n\
             \t\tpass\n\
             else:\n\
             \tdef f():\n\
             \t\tpass\n\
             try:\n\
             \tdef g():\n\
             \t\tpass\n\
             except ImportError:\n\
             \tdef g():\n\
             \t\tpass\n",
            "pkg/mod.py",
        );
        assert_eq!(
            found,
            vec![
                (
                    "f".to_string(),
                    Some("TYPE_CHECKING".to_string()),
                    Some("pkg.mod".to_string()),
                ),
                (
                    "f".to_string(),
                    Some("not (TYPE_CHECKING)".to_string()),
                    Some("pkg.mod".to_string()),
                ),
                (
                    "g".to_string(),
                    Some("except ImportError".to_string()),
                    Some("pkg.mod".to_string()),
                ),
                (
                    "g".to_string(),
                    Some("try".to_string()),
                    Some("pkg.mod".to_string()),
                ),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn zig_comptime_arms_guard_opaquely() {
        // Comptime arms record their condition as written.
        let found = guards_of(
            "const A = if (comptime x == 1) struct {\n\
             \tpub fn init() void {}\n\
             } else struct {\n\
             \tpub fn init() void {}\n\
             };\n",
            "src/main.zig",
        );
        assert_eq!(
            found,
            vec![
                (
                    "init".to_string(),
                    Some("comptime x == 1".to_string()),
                    Some("src.main.A".to_string()),
                ),
                (
                    "init".to_string(),
                    Some("not (comptime x == 1)".to_string()),
                    Some("src.main.A".to_string()),
                ),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn opaque_guards_never_filter() {
        // Guards filter only: a non-Kconfig guard contributes no facts and
        // contradicts nothing, so Python, Zig and cfg arms never prune a
        // chain the way a CONFIG arm can.
        for guard in [
            "TYPE_CHECKING",
            "not (TYPE_CHECKING)",
            "try",
            "except ImportError",
            "comptime x == 1",
            "cfg(unix)",
        ] {
            assert!(
                crate::guard::config_facts(guard).is_empty(),
                "{guard} contributed facts"
            );
            assert!(
                crate::guard::contradiction(&["defined(CONFIG_X)"], guard).is_none(),
                "{guard} contradicted a held fact"
            );
        }
    }

    /// The (name, calls) of every function in a file, sorted by name.
    fn call_edges_of(source: &str, path: &str) -> Vec<(String, Vec<crate::types::CallEdge>)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new(path), "hash", None)
            .unwrap();
        let mut found: Vec<(String, Vec<crate::types::CallEdge>)> = analysis
            .functions
            .iter()
            .map(|f| (f.name.clone(), f.calls.clone().unwrap_or_default()))
            .collect();
        found.sort();
        found
    }

    fn tagged(call: &str, owner: &str) -> crate::types::CallEdge {
        crate::types::CallEdge::Tagged {
            call: call.to_string(),
            owner: owner.to_string(),
        }
    }

    fn plain(call: &str) -> crate::types::CallEdge {
        crate::types::CallEdge::Plain(call.to_string())
    }

    #[test]
    fn rust_scoped_calls_store_verbatim_with_self_rewritten() {
        // `Self::assoc` rewrites to the enclosing impl's owner, and a head
        // the file aliases rewrites through the `use` map. Every other path
        // stores verbatim, arguments included; what it selects is for query
        // time.
        let found = call_edges_of(
            "mod m {\n\
             struct H;\n\
             impl H {\n\
             \tfn new() -> u32 { Self::assoc() }\n\
             \tfn assoc() -> u32 { 1 }\n\
             }\n\
             }\n\
             fn free() -> u32 { Arc::new(1); crate::m::H::assoc(); foo::<u8>(); }\n",
            // `crate::` in written code stays written: only the `use` map
            // is finished, never a head the file spells.
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("new"), vec![plain("H::assoc")], "{found:?}");
        assert!(get("assoc").is_empty(), "{found:?}");
        assert_eq!(
            get("free"),
            vec![
                plain("Arc::new"),
                plain("crate::m::H::assoc"),
                plain("foo::<u8>"),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn rust_use_aliases_rewrite_the_head_they_name() {
        // Heads rewrite through the alias: `H::assoc` reads as
        // `m::H::assoc` (the fixture pairs a `crate::` import with an
        // `as` rename, so one rewrite covers both).
        let found = call_edges_of(
            "use crate::m::H;\n\
             use other::O as P;\n\
             fn user() -> u32 { H::assoc() + P::run() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(
            get("user"),
            vec![plain("m::H::assoc"), plain("other::O::run")],
            "{found:?}"
        );
    }

    #[test]
    fn rust_bindings_heads_strip_to_the_c_function() {
        // The shim is a rename, not an owner: `bindings::seq_printf`
        // reads as `seq_printf` (the `use` binds the generated shim,
        // so the head must shed it to match the C definition — even
        // where a local function shares the name, which then reads as
        // an honest ambiguity).
        let found = call_edges_of(
            "use crate::bindings;\n\
             fn seq_printf() -> u32 { 1 }\n\
             fn user() -> u32 { bindings::seq_printf() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("user"), vec![plain("seq_printf")], "{found:?}");
    }

    #[test]
    fn rust_bindings_strips_only_the_shim() {
        // A top-level `mod bindings` is the owner the file means: the
        // module shadows every head in the file, so each spelling stays
        // (an explicit `as` rename binds a different head and is
        // unaffected). Any other import keeps its rewritten path for
        // the same reason: only the `crate::` and `kernel::` shim forms
        // strip.
        let found = call_edges_of(
            "mod bindings {\n\
             \tpub fn foo() -> u32 { 1 }\n\
             }\n\
             use other::bindings as B;\n\
             fn a() -> u32 { bindings::foo() }\n\
             fn b() -> u32 { B::foo() }\n\
             fn seq_printf() -> u32 { 1 }\n\
             fn c() -> u32 { bindings::seq_printf() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("a"), vec![plain("bindings::foo")], "{found:?}");
        assert_eq!(get("b"), vec![plain("other::bindings::foo")], "{found:?}");
        assert_eq!(get("c"), vec![plain("bindings::seq_printf")], "{found:?}");
    }

    #[test]
    fn rust_bindings_keeps_a_competing_import() {
        // `use other::bindings` binds the head itself to another
        // module: the head keeps its rewritten path (a strip-everything
        // variant strips here, so this pins the map check, not just the
        // shadow flag).
        let found = call_edges_of(
            "use other::bindings;\n\
             fn d() -> u32 { bindings::foo() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("d"), vec![plain("other::bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_body_import_reads_in_its_function_only() {
        // A body import shadows the shim inside its own function, but
        // the sibling call beside it still strips: the map must not
        // leak across functions (the top-level `use` in the previous
        // test reads file-wide by contrast, which is why it lives in
        // its own fixture).
        let found = call_edges_of(
            "fn e() -> u32 { use other::bindings; bindings::bar() }\n\
             fn f() -> u32 { bindings::baz() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("e"), vec![plain("other::bindings::bar")], "{found:?}");
        assert_eq!(get("f"), vec![plain("baz")], "{found:?}");
    }

    #[test]
    fn rust_bindings_shadow_is_lexical() {
        // The module shadows only its own subtree: the call inside
        // `outer` keeps its spelling while the top-level call beside
        // it strips (a file-wide flag would hold both off).
        let found = call_edges_of(
            "mod outer {\n\
             \tmod bindings {\n\
             \t\tpub fn foo() -> u32 { 1 }\n\
             \t}\n\
             \tpub fn inner() -> u32 { bindings::foo() }\n\
             }\n\
             fn top() -> u32 { bindings::bar() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        let inner = found
            .iter()
            .find(|(n, _)| n.ends_with("inner"))
            .map(|(_, calls)| calls.clone())
            .unwrap();
        assert_eq!(inner, vec![plain("bindings::foo")], "{found:?}");
        assert_eq!(get("top"), vec![plain("bar")], "{found:?}");
    }

    #[test]
    fn rust_bindings_strips_past_a_glob() {
        // A glob names no alias, so the head still strips: the kernel's
        // own import-free files all sit beside a prelude glob, and no
        // in-tree glob provides a `bindings` name (prelude, super, and
        // uapi globs were censused).
        let found = call_edges_of(
            "use other::*;\n\
             use crate::prelude::*;\n\
             fn g() -> u32 { bindings::qux() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("g"), vec![plain("qux")], "{found:?}");
    }

    #[test]
    fn bindings_heads_keep_their_spelling_outside_rust() {
        // The rewrite handles Rust imports only: a C++ `bindings::`
        // head is a genuine qualifier and keeps its spelling.
        let found = call_edges_of("int foo();\nint f() { return bindings::foo(); }\n", "x.cc");
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_full_crate_path_strips_like_an_import() {
        // A spelled-out `crate::bindings::` head takes the imported
        // decision: the shim where the root declares no module of its
        // own, the file's spelling where it does.
        let found = call_edges_of("fn w() -> u32 { crate::bindings::wibble() }\n", "lib.rs");
        let shadowed = call_edges_of(
            "mod bindings {\n\
             \tpub fn wobble() -> u32 { 1 }\n\
             }\n\
             fn v() -> u32 { crate::bindings::wobble() }\n",
            "shadow.rs",
        );
        let get = |found: &[(String, Vec<crate::types::CallEdge>)], name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get(&found, "w"), vec![plain("wibble")], "{found:?}");
        assert_eq!(
            get(&shadowed, "v"),
            vec![plain("crate::bindings::wobble")],
            "{shadowed:?}"
        );
    }

    #[test]
    fn rust_bindings_outer_crate_import_loses_to_inner_module() {
        // A file-level `use crate::bindings` reads outside the nested
        // module, so the inner module wins at the call site and the head
        // keeps its spelling (position alone would strip here, since no
        // root module exists).
        let found = call_edges_of(
            "use crate::bindings;\n\
             mod a {\n\
             \tmod bindings {\n\
             \t\tpub fn foo() -> u32 { 1 }\n\
             \t}\n\
             \tpub fn f() -> u32 { bindings::foo() }\n\
             }\n",
            "lib.rs",
        );
        let f = found
            .iter()
            .find(|(n, _)| n == "f" || n.ends_with("::f"))
            .map(|(_, calls)| calls.clone())
            .unwrap();
        assert_eq!(f, vec![plain("bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_function_body_module_shadows() {
        // A module declared in the function body is the innermost scope:
        // the call names it, not the shim, with no import anywhere.
        let found = call_edges_of(
            "fn f() -> u32 {\n\
             \tmod bindings {\n\
             \t\tpub fn foo() -> u32 { 1 }\n\
             \t}\n\
             \tbindings::foo()\n\
             }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_root_import_names_the_local_module() {
        // The root scope binds `bindings` to the file's own module
        // through an import: a `crate::` path resolves that binding, so
        // the full-path call keeps its spelling (position alone would
        // strip it, since no module declaration exists).
        let found = call_edges_of(
            "mod alt {\n\
             \tpub fn foo() -> u32 { 1 }\n\
             }\n\
             use crate::alt as bindings;\n\
             fn f() -> u32 { crate::bindings::foo() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("crate::bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_child_crate_import_follows_the_root_binding() {
        // The child's `use crate::bindings` resolves the root scope's
        // binding, which names the local module: the call keeps the
        // written spelling (the import path alone reads as the shim).
        let found = call_edges_of(
            "mod alt {\n\
             \tpub fn foo() -> u32 { 1 }\n\
             }\n\
             use crate::alt as bindings;\n\
             mod child {\n\
             \tuse crate::bindings;\n\
             \tpub fn g() -> u32 { bindings::foo() }\n\
             }\n",
            "lib.rs",
        );
        let g = found
            .iter()
            .find(|(n, _)| n == "g" || n.ends_with("::g"))
            .map(|(_, calls)| calls.clone())
            .unwrap();
        assert_eq!(g, vec![plain("bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_inner_shadow_masks_no_root_declaration() {
        // Both scopes declare the module: the `crate::` path resolves
        // from the root, where the module sits, so the full-path call
        // keeps its spelling even though an inner shadow is nearer. The
        // function-local import names that same root module, so its call
        // keeps the written spelling too (a root-blind rule strips both).
        let found = call_edges_of(
            "mod bindings {\n\
             \tpub fn foo() -> u32 { 1 }\n\
             }\n\
             mod child {\n\
             \tmod bindings {\n\
             \t\tpub fn bar() -> u32 { 2 }\n\
             \t}\n\
             \tpub fn f() -> u32 { crate::bindings::foo() }\n\
             \tpub fn g() -> u32 { use crate::bindings; bindings::foo() }\n\
             }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name || n.ends_with(&format!("::{name}")))
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("crate::bindings::foo")], "{found:?}");
        assert_eq!(get("g"), vec![plain("bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_child_import_names_the_file_module() {
        // `use crate::bindings` inside a child module names the file's
        // own top-level module, not the shim: the absolute path resolves
        // from the root, where the module sits. The head keeps its
        // spelling (position alone would strip here, since the import
        // reads inside the shadowing scope).
        let found = call_edges_of(
            "mod bindings {\n\
             \tpub fn foo() -> u32 { 1 }\n\
             }\n\
             mod child {\n\
             \tuse crate::bindings;\n\
             \tpub fn f() -> u32 { bindings::foo() }\n\
             }\n",
            "lib.rs",
        );
        let f = found
            .iter()
            .find(|(n, _)| n == "f" || n.ends_with("::f"))
            .map(|(_, calls)| calls.clone())
            .unwrap();
        assert_eq!(f, vec![plain("bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_inner_module_wins_over_outer_import() {
        // The inverse of the import-wins test: a file-level shim import
        // reads outside the child's own module, so the inner module
        // wins at the call site and the head keeps its spelling.
        let found = call_edges_of(
            "use kernel::bindings;\n\
             mod child {\n\
             \tmod bindings {\n\
             \t\tpub fn foo() -> u32 { 1 }\n\
             \t}\n\
             \tpub fn g() -> u32 { bindings::foo() }\n\
             }\n",
            "lib.rs",
        );
        let g = found
            .iter()
            .find(|(n, _)| n == "g" || n.ends_with("::g"))
            .map(|(_, calls)| calls.clone())
            .unwrap();
        assert_eq!(g, vec![plain("bindings::foo")], "{found:?}");
    }

    #[test]
    fn rust_bindings_import_wins_over_an_outer_module() {
        // The import reads in its own scope ahead of the file's
        // module: the call strips where the body names the shim, while
        // the top-level call beside it keeps its spelling.
        let found = call_edges_of(
            "mod bindings {\n\
             \tpub fn foo() -> u32 { 1 }\n\
             }\n\
             fn h() -> u32 { use kernel::bindings; bindings::foo() }\n\
             fn i() -> u32 { bindings::bar() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("h"), vec![plain("foo")], "{found:?}");
        assert_eq!(get("i"), vec![plain("bindings::bar")], "{found:?}");
    }

    #[test]
    fn rust_bindings_strips_without_an_import() {
        // No `use` binds `bindings`, and no local module shadows it:
        // the head is the extern crate the kernel passes with
        // `--extern bindings` — the pattern of `rust/kernel/print.rs`,
        // which names no import — and strips. `use kernel::bindings`
        // names the same shim through the crate root's re-export.
        // Bare `use bindings;` records no alias, so it runs this same
        // unmapped branch; the fixture pins the spelling anyway.
        let found = call_edges_of(
            "use crate::fmt;\n\
             fn a() -> u32 { bindings::seq_printf() }\n",
            "print.rs",
        );
        let kernel = call_edges_of(
            "use kernel::bindings;\n\
             fn b() -> u32 { bindings::seq_printf() }\n",
            "node.rs",
        );
        let bare = call_edges_of(
            "use bindings;\n\
             fn c() -> u32 { bindings::seq_printf() }\n",
            "param.rs",
        );
        let get = |found: &[(String, Vec<crate::types::CallEdge>)], name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get(&found, "a"), vec![plain("seq_printf")], "{found:?}");
        assert_eq!(get(&kernel, "b"), vec![plain("seq_printf")], "{kernel:?}");
        assert_eq!(get(&bare, "c"), vec![plain("seq_printf")], "{bare:?}");
    }

    #[test]
    fn rust_use_groups_and_nesting_resolve_to_full_paths() {
        // Groups, nesting, `self` and `as` read as full paths (the
        // fixture holds a glob and a bare call beside the rewrites to
        // pin the no-alias cases).
        let found = call_edges_of(
            "use a::{C, D as E};\n\
             use f::{g::{H}};\n\
             use k::l::self;\n\
             use m::*;\n\
             use n::o::fetch;\n\
             fn user() -> u32 {\n\
             \tC::new(); E::run(); H::build(); l::go(); G::skip(); fetch();\n\
             }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(
            get("user"),
            vec![
                plain("G::skip"),
                plain("a::C::new"),
                plain("a::D::run"),
                plain("f::g::H::build"),
                plain("fetch"),
                plain("k::l::go"),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn rust_positions_never_consult_the_alias_map() {
        // Rooted heads keep their spelling (the fixture plants a
        // colliding alias to force the guard to fire).
        let found = call_edges_of(
            "use a::b as C;\n\
             struct H;\n\
             impl H {\n\
             \tfn new() -> u32 { Self::assoc() + C::f() }\n\
             \tfn assoc() -> u32 { 1 }\n\
             }\n\
             fn free() -> u32 { crate::H::new() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        // `Self::assoc` resolves through the impl; `C::f` through the map.
        assert_eq!(
            get("new"),
            vec![plain("H::assoc"), plain("a::b::f")],
            "{found:?}"
        );
        assert_eq!(get("free"), vec![plain("crate::H::new")], "{found:?}");
    }

    #[test]
    fn rust_use_through_a_reexport_keeps_the_written_path() {
        // A re-export alias stores the written path: `Arc::new` reads as
        // `sync::Arc::new` (resolving `sync::arc` would guess a private
        // module the file never names).
        let found = call_edges_of(
            "use crate::sync::Arc;\n\
             fn user() -> u32 { Arc::new() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("user"), vec![plain("sync::Arc::new")], "{found:?}");
    }

    #[test]
    fn rust_use_super_finishes_against_the_enclosing_module() {
        // `super::` resolves against the enclosing module: `Hertz::now`
        // reads as `clk::Hertz::now` (`mod common_clk` in `clk.rs`
        // forces a one-level climb).
        let found = call_edges_of(
            "mod common_clk {\n\
             \tuse super::Hertz;\n\
             \tfn init() -> u32 { Hertz::now() }\n\
             }\n",
            "clk.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("init"), vec![plain("clk::Hertz::now")], "{found:?}");
    }

    #[test]
    fn rust_use_inner_scope_shadows_the_outer_alias() {
        // The inner alias wins inside its module (two `use`s bind one
        // name, so file order cannot decide).
        let found = call_edges_of(
            "use a::Foo;\n\
             mod m {\n\
             \tuse b::Foo;\n\
             \tfn f() -> u32 { Foo::new() }\n\
             }\n\
             fn g() -> u32 { Foo::new() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("b::Foo::new")], "{found:?}");
        assert_eq!(get("g"), vec![plain("a::Foo::new")], "{found:?}");
    }

    #[test]
    fn rust_use_sibling_modules_do_not_see_each_other() {
        // Each module reads its own alias (one head with two bindings
        // forces isolation).
        let found = call_edges_of(
            "mod a {\n\
             \tuse x::Foo;\n\
             \tfn f() -> u32 { Foo::new() }\n\
             }\n\
             mod b {\n\
             \tuse y::Foo;\n\
             \tfn g() -> u32 { Foo::new() }\n\
             }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("x::Foo::new")], "{found:?}");
        assert_eq!(get("g"), vec![plain("y::Foo::new")], "{found:?}");
    }

    #[test]
    fn rust_use_in_the_body_reaches_the_whole_function() {
        // A body alias reads across its whole function (the `use` sits
        // beside the call, and block items read throughout the block).
        let found = call_edges_of(
            "use a::Foo;\n\
             fn f() -> u32 {\n\
             \tuse b::Foo;\n\
             \tFoo::new()\n\
             }\n\
             fn g() -> u32 { Foo::new() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("b::Foo::new")], "{found:?}");
        assert_eq!(get("g"), vec![plain("a::Foo::new")], "{found:?}");
    }

    #[test]
    fn rust_use_in_a_nested_function_stays_there() {
        // A nested body alias reads only in the nested function (the
        // outer call shares the head, so leakage would rewrite it).
        let found = call_edges_of(
            "use a::Foo;\n\
             fn f() -> u32 {\n\
             \tfn g() -> u32 {\n\
             \t\tuse b::Foo;\n\
             \t\tFoo::new()\n\
             \t}\n\
             \tFoo::new() + g()\n\
             }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("g"), vec![plain("b::Foo::new")], "{found:?}");
        assert_eq!(
            get("f"),
            vec![plain("a::Foo::new"), plain("g")],
            "{found:?}"
        );
    }

    #[test]
    fn rust_use_super_at_the_crate_root_names_the_root() {
        // `super::` at the top level reads as the name (no parent
        // module exists to pop).
        let found = call_edges_of(
            "use super::Hertz;\n\
             fn f() -> u32 { Hertz::now() }\n",
            "lib.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(get("f"), vec![plain("Hertz::now")], "{found:?}");
    }

    #[test]
    fn rust_macro_invocations_are_calls_not_silence() {
        // Macro invocations read as macro calls: `pr_info!` keeps the
        // `!` (the `macro_rules!` beside it forces the skip to fire).
        let found = call_edges_of(
            "macro_rules! mine {\n\
             \t() => {};\n\
             }\n\
             fn emit() { pr_info!(\"x\"); crate::print_macro!(\"y\"); }\n",
            "print.rs",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(
            get("emit"),
            vec![plain("crate::print_macro!"), plain("pr_info!")],
            "{found:?}"
        );
    }

    #[test]
    fn rust_unshaped_calls_are_breadcrumbs_not_silence() {
        // `(f)()` and `f()()` parse, but none of the query's shapes match
        // them: the fallback bucket records the head with the invocation
        // site, so the next unusual shape is visible instead of silent.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "fn f() -> u32 { 1 }\n\
                 fn user() -> u32 { (f)() + f()() }\n",
                std::path::Path::new("lib.rs"),
                "hash",
                None,
            )
            .unwrap();
        let edges: Vec<_> = analysis
            .unresolved_edges
            .iter()
            .filter(|e| e.kind == "rust:unrecognized_call_shape")
            .collect();
        assert_eq!(edges.len(), 2, "{:?}", analysis.unresolved_edges);
        assert!(edges.iter().all(|e| e.name == "user"), "{edges:?}");
        assert!(edges.iter().all(|e| e.direction == "out"), "{edges:?}");
        // A reason with no place to look is a shrug.
        assert!(edges.iter().all(|e| !e.locations.is_empty()), "{edges:?}");
    }

    #[test]
    fn cpp_member_calls_carry_their_enclosing_owner() {
        // A bare call in a member, and `this->` beside it, name the same
        // edge: the enclosing owner goes beside the call. A spelled path
        // already carries its own and stores verbatim.
        let found = call_edges_of(
            "namespace ns {\n\
             class Box {\n\
             public:\n\
             \tstatic int get_static();\n\
             \tint run();\n\
             };\n\
             int Box::get_static() { return 1; }\n\
             int Box::run() { get_static(); return this->get_static(); }\n\
             }\n\
             int free() { return ns::Box::get_static(); }\n",
            "box.cpp",
        );
        let get = |name: &str| {
            found
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, calls)| calls.clone())
                .unwrap()
        };
        assert_eq!(
            get("run"),
            vec![tagged("get_static", "ns::Box")],
            "{found:?}"
        );
        assert!(get("get_static").is_empty(), "{found:?}");
        assert_eq!(get("free"), vec![plain("ns::Box::get_static")], "{found:?}");
    }

    #[test]
    fn python_self_calls_carry_their_enclosing_owner() {
        // `self.helper()` names no path, so the enclosing class goes
        // beside it; it stops being a dispatch site, which could never
        // resolve it. A bare call stays plain: Python has no implicit
        // self, so one never reaches a method.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "class C:\n\
                 \tdef m(self):\n\
                 \t\tself.helper()\n\
                 \t\tbare()\n\
                 \tdef helper(self):\n\
                 \t\tpass\n",
                std::path::Path::new("pkg/mod.py"),
                "hash",
                None,
            )
            .unwrap();
        let m = analysis.functions.iter().find(|f| f.name == "m").unwrap();
        assert_eq!(
            m.calls.clone().unwrap_or_default(),
            vec![plain("bare"), tagged("helper", "pkg.mod.C")],
            "{:?}",
            analysis.functions
        );
        assert!(
            analysis.dispatch_sites.iter().all(
                |site| site.member != "helper" || site.receiver_expr.as_deref() != Some("self")
            ),
            "{:#?}",
            analysis.dispatch_sites
        );
    }

    #[test]
    fn callee_edges_with_arguments_look_up_bare() {
        // A stored `f<int>` looks up `f`; a spelled owner keeps its
        // arguments for the exact match.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "template <typename T> T f() { return T(); }\n\
                 namespace ns {\n\
                 template <typename T> struct Box { static T conv(); };\n\
                 template <typename T> T Box<T>::conv() { return T(); }\n\
                 }\n\
                 int use() { auto x = f<int>(); auto y = ns::Box<int>::conv(); }\n",
                std::path::Path::new("use.cpp"),
                "hash",
                None,
            )
            .unwrap();
        let use_fn = analysis.functions.iter().find(|f| f.name == "use").unwrap();
        assert_eq!(
            use_fn.calls.clone().unwrap_or_default(),
            vec![plain("f<int>"), plain("ns::Box<int>::conv")],
            "{:?}",
            analysis.functions
        );
    }

    #[test]
    fn cpp_definitions_carry_namespace_and_class() {
        // C++ owners use the language's own spelling: overloads,
        // constructors and an operator share the class owner, and the
        // out-of-line definitions
        // fold into their in-class declarations, so each pair is one row.
        let found = qualifiers_of(
            "namespace ns {\n\
             class Box {\n\
             public:\n\
             \tBox();\n\
             \tint get();\n\
             \tint get(int x);\n\
             \tbool operator==(const Box& o);\n\
             };\n\
             }\n\
             ns::Box::Box() {}\n\
             int ns::Box::get() { return 1; }\n\
             int ns::Box::get(int x) { return x; }\n\
             bool ns::Box::operator==(const Box& o) { return true; }\n",
            "box.cpp",
        );
        assert_eq!(
            found,
            vec![
                ("Box".to_string(), Some("ns::Box".to_string())),
                ("get".to_string(), Some("ns::Box".to_string())),
                ("get".to_string(), Some("ns::Box".to_string())),
                ("operator==".to_string(), Some("ns::Box".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn cpp_primary_template_strips_its_params_and_spec_keeps_them() {
        // `Box<T>::conv` is owned by `ns::Box`, the key its in-class
        // declaration carries, so the pair folds; `Box<int>::conv` keeps its
        // arguments and stays apart.
        let found = qualifiers_of(
            "namespace ns {\n\
             template <typename T>\n\
             class Box {\n\
             public:\n\
             \tT conv(T v);\n\
             };\n\
             template <>\n\
             class Box<int> {\n\
             public:\n\
             \tint conv(int v);\n\
             };\n\
             }\n\
             template <typename T>\n\
             T ns::Box<T>::conv(T v) { return v; }\n\
             template <>\n\
             int ns::Box<int>::conv(int v) { return v + 1; }\n",
            "box.cpp",
        );
        assert_eq!(
            found,
            vec![
                ("conv".to_string(), Some("ns::Box".to_string())),
                ("conv".to_string(), Some("ns::Box<int>".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn cpp_struct_and_union_members_carry_their_owner() {
        // Structs and unions own their in-class members exactly like
        // classes: a template struct's method used to report only the
        // namespace, which broke the functions.qualifier == types.qualifier
        // + "::" + types.name join and let same-named methods
        // of different structs share an owner. The member below is
        // inline-bodied; the union one is declaration-only.
        let found = qualifiers_of(
            "namespace ns {\n\
             template <typename T>\n\
             struct Box {\n\
             \tT conv(T v) { return v; }\n\
             };\n\
             union U {\n\
             \tvoid clear();\n\
             };\n\
             }\n",
            "box.cpp",
        );
        assert_eq!(
            found,
            vec![
                ("clear".to_string(), Some("ns::U".to_string())),
                ("conv".to_string(), Some("ns::Box".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn cpp_declaration_only_overloads_all_survive() {
        // The normal C++ header shape: two declarations, no definition.
        // Different lines are different identities, so both survive; only
        // same-line copies of one declaration collapse.
        let found = qualifiers_of(
            "namespace ns {\n\
             class Box {\n\
             public:\n\
             \tint get();\n\
             \tint get(int x);\n\
             };\n\
             }\n",
            "box.hpp",
        );
        assert_eq!(
            found,
            vec![
                ("get".to_string(), Some("ns::Box".to_string())),
                ("get".to_string(), Some("ns::Box".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn cpp_undefined_overload_survives_beside_a_defined_sibling() {
        // One in-class declaration announces the out-of-line body and folds
        // into it; the sibling declaration announces an overload with no
        // body in this file, so it survives beside the definition. Folding
        // compares parameter types, since names differ between a prototype
        // and its body.
        let found = qualifiers_of(
            "namespace ns {\n\
             class Box {\n\
             public:\n\
             \tint get();\n\
             \tint get(int x);\n\
             };\n\
             int Box::get() { return 1; }\n\
             }\n",
            "box.cpp",
        );
        assert_eq!(
            found,
            vec![
                ("get".to_string(), Some("ns::Box".to_string())),
                ("get".to_string(), Some("ns::Box".to_string())),
            ],
            "{found:?}"
        );
        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[test]
    fn cpp_reference_parameters_fold_whatever_the_spacing() {
        // The declarator name is not part of the type: `const Box &o`
        // in the class and `const Box& o` out of line are one row, and
        // so are the unnamed `const Box&` prototype and its body. Without
        // the strip the name stays glued to the type with the source's
        // spacing, and every reference parameter leaves a ghost row.
        let found = qualifiers_of(
            "namespace ns {\nclass Box {\npublic:\n\tint set(const Box &o);\n\tint get(const Box&);\n};\nint Box::set(const Box& o) { return 0; }\nint Box::get(const Box& o) { return 0; }\n}\n",
            "box.cpp",
        );
        assert_eq!(found.len(), 2, "{found:?}");
    }

    /// The parameter types of the single `name` row in `functions`,
    /// for folds where the qualifier alone cannot tell the story.
    fn params_of_single_row(source: &str, path: &str, name: &str) -> Vec<String> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new(path), "hash", None)
            .unwrap();
        let functions = analysis.functions;
        assert_eq!(functions.len(), 1, "{functions:#?}");
        assert_eq!(functions[0].name, name, "{functions:#?}");
        assert!(
            crate::types::row_defines_the_function(&functions[0].return_type, &functions[0].body),
            "{functions:#?}"
        );
        functions[0]
            .parameters
            .iter()
            .map(|param| param.type_name.clone())
            .collect()
    }

    #[test]
    fn cpp_defaulted_parameters_fold_into_their_body() {
        // A default argument is not part of the parameter: `get(int x = 0)`
        // announces the same function `get(int x)` defines, and the stored
        // parameter is the bare type rather than the source spelling.
        let types = params_of_single_row(
            "namespace ns {\nclass Box {\npublic:\n\tint get(int x = 0);\n};\nint Box::get(int x) { return x; }\n}\n",
            "box.cpp",
            "get",
        );
        assert_eq!(types, vec!["int".to_string()], "{types:?}");
    }

    #[test]
    fn cpp_number_literal_types_cover_the_closed_list() {
        // Every shape the extractor claims pins its reading here, and
        // every shape outside the list proves nothing: a guessed type
        // would narrow the overload join on a guess.
        let cases = [
            ("1", Some("int")),
            ("1U", Some("unsigned int")),
            ("1u", Some("unsigned int")),
            ("1l", Some("long")),
            ("1L", Some("long")),
            ("1ll", Some("long long")),
            ("1ul", Some("unsigned long")),
            ("1lu", Some("unsigned long")),
            ("1ull", Some("unsigned long long")),
            ("1llu", Some("unsigned long long")),
            ("0x1F", Some("int")),
            ("0X1f", Some("int")),
            ("0x1Fu", Some("unsigned int")),
            ("0b101", Some("int")),
            ("0B101l", Some("long")),
            ("0755", Some("int")),
            ("1'000", Some("int")),
            ("1.5", Some("double")),
            ("1.", Some("double")),
            (".5", Some("double")),
            ("1e5", Some("double")),
            ("1E-3", Some("double")),
            ("1.5f", Some("float")),
            ("1.5F", Some("float")),
            ("1e5f", Some("float")),
            ("1.5l", Some("long double")),
            ("1.5L", Some("long double")),
            // A suffix-less value beyond `int` proves nothing: decimal
            // `3000000000` reads `long`, and hex `0x80000000` reads
            // `unsigned int`, so claiming `int` would narrow wrong.
            ("3000000000", None),
            ("0x80000000", None),
            ("0xFFFFFFFF", None),
            // Outside the closed list: user-defined suffixes, hex floats,
            // and shapes no overload spells.
            ("12_km", None),
            ("1.5df", None),
            ("0x1p3", None),
            ("1f", None),
            ("0x", None),
            ("1__2", None),
        ];
        for (text, wanted) in cases {
            assert_eq!(
                TreeSitterAnalyzer::cpp_number_type(text).as_deref(),
                wanted,
                "{text:?}"
            );
        }
    }

    #[test]
    fn cpp_call_argument_types_read_literals_and_declared_names() {
        // Literals classify on their own; bare identifiers read through
        // the mocked declarations; anything else (a call result,
        // arithmetic, an unknown name) proves nothing, and one unproven
        // argument drops the whole list.
        let declared = |name: &str| match name {
            "n" => Some("int".to_string()),
            "d" => Some("double".to_string()),
            _ => None,
        };
        let cases = [
            ("1", Some("int")),
            ("1.5", Some("double")),
            ("1.5f", Some("float")),
            ("'c'", Some("char")),
            ("\"s\"", Some("const char *")),
            ("R\"(s)\"", Some("const char *")),
            ("true", Some("bool")),
            ("false", Some("bool")),
            ("n", Some("int")),
            ("d", Some("double")),
            ("unknown", None),
            ("nullptr", None),
            ("make()", None),
            ("n + 1", None),
            ("&n", None),
            ("this", None),
        ];
        for (text, wanted) in cases {
            assert_eq!(
                TreeSitterAnalyzer::call_argument_type(text, &declared).as_deref(),
                wanted,
                "{text:?}"
            );
        }
        assert_eq!(
            TreeSitterAnalyzer::call_argument_types(&["1".to_string(), "n".to_string()], &declared),
            Some(vec!["int".to_string(), "int".to_string()]),
            "every argument proven keeps the list"
        );
        assert_eq!(
            TreeSitterAnalyzer::call_argument_types(
                &["1".to_string(), "unknown".to_string()],
                &declared
            ),
            None,
            "one unproven argument drops the list"
        );
        assert_eq!(
            TreeSitterAnalyzer::call_argument_types(&[], &declared),
            Some(vec![]),
            "no arguments is a proven empty list"
        );
    }

    #[test]
    fn cpp_mixed_defaulted_parameters_still_count_every_parameter() {
        // `f(int a, int b = 0)` declares two parameters, not one: the
        // defaulted tail still counts, so the declaration meets the
        // two-parameter body instead of leaving a ghost row beside it.
        let types = params_of_single_row(
            "int f(int a, int b = 0);\nint f(int a, int b) { return a + b; }\n",
            "f.cpp",
            "f",
        );
        assert_eq!(
            types,
            vec!["int".to_string(), "int".to_string()],
            "{types:?}"
        );
    }

    #[test]
    fn cpp_variadic_pack_parameter_folds_into_its_body() {
        // The pack keeps its `...`: `emplace(Args... args)` stores one
        // parameter spelling the pack, the same on both sides, so the
        // in-class declaration folds into the out-of-line body.
        let types = params_of_single_row(
            "template<typename... Args>\nstruct T {\n\tvoid emplace(Args... args);\n};\ntemplate<typename... Args>\nvoid T<Args...>::emplace(Args... args) { }\n",
            "t.cpp",
            "emplace",
        );
        assert_eq!(types, vec!["Args ...".to_string()], "{types:?}");
    }

    #[test]
    fn cpp_toplevel_const_on_by_value_parameters_folds() {
        // `int` and `const int` declare the same function when the
        // parameter is passed by value: the const qualifies nothing the
        // caller can observe. The fold compares canonicalised types, while
        // the surviving definition keeps its spelling as written.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "namespace ns {\nclass Box {\npublic:\n\tint get(int x);\n};\nint Box::get(const int x) { return x; }\n}\n",
                std::path::Path::new("box.cpp"),
                "hash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        assert_eq!(functions.len(), 1, "{functions:#?}");
        let types: Vec<String> = functions[0]
            .parameters
            .iter()
            .map(|param| param.type_name.clone())
            .collect();
        assert_eq!(types, vec!["const int".to_string()], "{types:?}");
    }

    #[test]
    fn cpp_const_and_plain_definitions_coexist() {
        // The fold compares parameter types only, not the trailing const:
        // each declaration folds whatever const each side carries, and the
        // const and plain bodies survive on their lines as two rows.
        let found = qualifiers_of(
            "namespace ns {\nclass Box {\npublic:\n\tint at(int i) const;\n\tint at(int i);\n};\nint Box::at(int i) const { return 0; }\nint Box::at(int i) { return 1; }\n}\n",
            "box.cpp",
        );
        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[test]
    fn cpp_destructors_and_defaults_belong_to_the_class() {
        // `~Widget` keeps its spelling, and `= default` defines the
        // constructor it announces.
        let found = qualifiers_of(
            "class Widget {\n\
             public:\n\
             \tWidget();\n\
             \t~Widget();\n\
             };\n\
             Widget::Widget() = default;\n\
             Widget::~Widget() {}\n",
            "widget.cpp",
        );
        let analysis_functions = found;
        assert_eq!(
            analysis_functions,
            vec![
                ("Widget".to_string(), Some("Widget".to_string())),
                ("~Widget".to_string(), Some("Widget".to_string())),
            ],
            "{analysis_functions:?}"
        );
    }

    #[test]
    fn cpp_pointer_and_reference_returns_are_extracted() {
        // A declarator returning a pointer or a reference wraps the
        // function (`char *name()`, `S &self()`): without an arm for the
        // wrapper no row is extracted at all, in any position. Each shape
        // below is one row, and a declaration announcing a wrapped body
        // folds into it.
        let free = qualifiers_of("const char *name(int n) { return 0; }\n", "b.cpp");
        assert_eq!(free, vec![("name".to_string(), None)], "{free:?}");
        let double = qualifiers_of("char **dup(int n) { return 0; }\n", "b2.cpp");
        assert_eq!(double, vec![("dup".to_string(), None)], "{double:?}");
        let ooline = qualifiers_of("const char *S::name(int n) { return 0; }\n", "c.cpp");
        assert_eq!(
            ooline,
            vec![("name".to_string(), Some("S".to_string()))],
            "{ooline:?}"
        );
        let decl = qualifiers_of("struct S {\n  const char *name(int n);\n};\n", "d.cpp");
        assert_eq!(
            decl,
            vec![("name".to_string(), Some("S".to_string()))],
            "{decl:?}"
        );
        let inline = qualifiers_of(
            "struct S {\n  const char *name(int n) { return 0; }\n};\n",
            "e.cpp",
        );
        assert_eq!(
            inline,
            vec![("name".to_string(), Some("S".to_string()))],
            "{inline:?}"
        );
        let folded = qualifiers_of(
            "struct S {\n  S &self();\n};\nS &S::self() { return *this; }\n",
            "f.cpp",
        );
        assert_eq!(
            folded,
            vec![("self".to_string(), Some("S".to_string()))],
            "{folded:?}"
        );
        let namespaced = qualifiers_of(
            "namespace ns {\nchar *dup(const char *s) { return 0; }\n}\n",
            "g.cpp",
        );
        assert_eq!(
            namespaced,
            vec![("dup".to_string(), Some("ns".to_string()))],
            "{namespaced:?}"
        );
    }

    #[test]
    fn cpp_prototypes_record_their_return_type() {
        // Both declaration arms capture the return type: without the
        // capture every prototype stores the "void" default, leaving the
        // normal header shape with wrong data in a stored column.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "struct S {\n  int g(int n = 0);\n  int h(int n);\n};\nint free_f(int n = 1);\n",
                std::path::Path::new("d.cpp"),
                "hash",
                None,
            )
            .unwrap();
        let mut returns: Vec<(&str, &str)> = analysis
            .functions
            .iter()
            .map(|function| (function.name.as_str(), function.return_type.as_str()))
            .collect();
        returns.sort();
        assert_eq!(
            returns,
            vec![("free_f", "int"), ("g", "int"), ("h", "int")],
            "{returns:?}"
        );
    }

    #[test]
    fn cpp_brace_default_arguments_do_not_define() {
        // A brace inside the parameter list is a default argument, not a
        // body: `= {}`, `Box{}` and `{1, 2}` each announce the function
        // their body defines, so every pair is one row. A call inside a
        // default (`h(1, 2)`) announces the same way.
        let braced = params_of_single_row(
            "int g(int n = {});\nint g(int n) { return n; }\n",
            "a.cpp",
            "g",
        );
        assert_eq!(braced, vec!["int".to_string()], "{braced:?}");
        let constructed = params_of_single_row(
            "int g(Box b = Box{});\nint g(Box b) { return 0; }\n",
            "b.cpp",
            "g",
        );
        assert_eq!(constructed, vec!["Box".to_string()], "{constructed:?}");
        let listed = params_of_single_row(
            "int g(std::vector<int> v = {1, 2});\nint g(std::vector<int> v) { return 0; }\n",
            "c.cpp",
            "g",
        );
        assert_eq!(listed, vec!["std::vector<int>".to_string()], "{listed:?}");
        let called = params_of_single_row(
            "int g(int n = h(1, 2));\nint g(int n) { return n; }\n",
            "call.cpp",
            "g",
        );
        assert_eq!(called, vec!["int".to_string()], "{called:?}");
    }

    #[test]
    fn cpp_brace_default_declaration_only_declares() {
        // A declaration-only header with a braced default is one row that
        // declares rather than defines: the brace belongs to the default
        // argument, so the prototype test still recognises the row.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "struct S {\n  int g(int n = {});\n};\n",
                std::path::Path::new("d.cpp"),
                "hash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        assert_eq!(functions.len(), 1, "{functions:#?}");
        assert!(
            !crate::types::row_defines_the_function(&functions[0].return_type, &functions[0].body),
            "{functions:#?}"
        );
    }

    #[test]
    fn cpp_const_pointer_parameter_folds() {
        // A qualifier after the last `*` is top-level too: `char * const`
        // declares the same function `char *` defines, so the pair is one
        // row keeping the body's spelling.
        let types = params_of_single_row(
            "void f(char *p);\nvoid f(char * const p) { }\n",
            "f.cpp",
            "f",
        );
        assert_eq!(types, vec!["char * const".to_string()], "{types:?}");
    }

    #[test]
    fn cpp_reference_to_pointer_returns_fold() {
        // `int *&slot()` wraps the function in a pointer around a
        // reference: without the fifth declarator shape the declaration
        // never meets the body, leaving a ghost row beside it.
        let types = params_of_single_row(
            "struct S {\n  int *&slot();\n};\nint *&S::slot() { static int *p; return p; }\n",
            "f.cpp",
            "slot",
        );
        assert_eq!(types, Vec::<String>::new(), "{types:?}");
    }

    #[test]
    fn cpp_friends_belong_to_the_namespace() {
        // A friend is a non-member: the declaration in the class takes the
        // enclosing namespace as its owner, so it meets the out-of-line
        // definition it announces and the pair is one row. A hidden friend
        // defined in the class body is a namespace-scope function too.
        let declared = qualifiers_of(
            "namespace ns {\nstruct Box {\n  friend std::ostream &operator<<(std::ostream &os, const Box &b);\n};\nstd::ostream &operator<<(std::ostream &os, const Box &b) { return os; }\n}\n",
            "b.cpp",
        );
        assert_eq!(
            declared,
            vec![("operator<<".to_string(), Some("ns".to_string()))],
            "{declared:?}"
        );
        let swapped = qualifiers_of(
            "namespace ns {\nstruct Box {\n  friend void swap(Box &a, Box &b);\n};\nvoid swap(Box &a, Box &b) { }\n}\n",
            "c.cpp",
        );
        assert_eq!(
            swapped,
            vec![("swap".to_string(), Some("ns".to_string()))],
            "{swapped:?}"
        );
        let hidden = qualifiers_of(
            "namespace ns {\nstruct Box {\n  friend bool operator==(const Box &a, const Box &b) { return true; }\n};\n}\n",
            "a.cpp",
        );
        assert_eq!(
            hidden,
            vec![("operator==".to_string(), Some("ns".to_string()))],
            "{hidden:?}"
        );
    }

    #[test]
    fn cpp_conversion_operators_are_extracted() {
        // A conversion has no `operator_name`: the `operator_cast` is the
        // name and its target is the return type, so the in-class
        // declaration carries the class owner and folds into the out-of-line
        // definition. An inline conversion is one row on its own.
        let converted = qualifiers_of(
            "struct S {\n  operator bool() const;\n};\nS::operator bool() const { return true; }\n",
            "j.cpp",
        );
        assert_eq!(
            converted,
            vec![("operator bool".to_string(), Some("S".to_string()))],
            "{converted:?}"
        );
        let inline = qualifiers_of(
            "struct S {\n  explicit operator bool() const { return true; }\n};\n",
            "c.cpp",
        );
        assert_eq!(
            inline,
            vec![("operator bool".to_string(), Some("S".to_string()))],
            "{inline:?}"
        );
    }

    #[test]
    fn cpp_function_try_blocks_define() {
        // A function-try-block is a body: the out-of-line `S::S() try {}`
        // defines the constructor the in-class declaration announces, so
        // the pair is one row that defines.
        let types = params_of_single_row(
            "struct S {\n  S();\n};\nS::S() try { } catch (...) { }\n",
            "d.cpp",
            "S",
        );
        assert_eq!(types, Vec::<String>::new(), "{types:?}");
    }

    #[test]
    fn python_definitions_carry_module_and_owner() {
        // Python owners use the language's own spelling: methods carry the
        // class, nested functions spell `<locals>`, and free functions
        // carry the module.
        let found = qualifiers_of(
            "class C:\n\
             \tdef m(self):\n\
             \t\tpass\n\
             \t@property\n\
             \tdef x(self):\n\
             \t\treturn 1\n\
             \t@x.setter\n\
             \tdef x(self, v):\n\
             \t\tpass\n\
             def outer():\n\
             \tdef inner():\n\
             \t\tpass\n\
             def free():\n\
             \tpass\n",
            "pkg/mod.py",
        );
        assert_eq!(
            found,
            vec![
                ("free".to_string(), Some("pkg.mod".to_string())),
                (
                    "inner".to_string(),
                    Some("pkg.mod.outer.<locals>".to_string())
                ),
                ("m".to_string(), Some("pkg.mod.C".to_string())),
                ("outer".to_string(), Some("pkg.mod".to_string())),
                ("x".to_string(), Some("pkg.mod.C".to_string())),
                ("x".to_string(), Some("pkg.mod.C".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn zig_definitions_carry_module_and_container() {
        // Zig owners use the language's own spelling: methods carry the
        // struct, nested containers nest, and free functions carry the
        // module.
        let found = qualifiers_of(
            "const A = struct {\n\
             \tpub fn init() void {}\n\
             };\n\
             const B = struct {\n\
             \tpub fn init() void {}\n\
             };\n\
             const O = struct {\n\
             \tconst I = struct {\n\
             \t\tpub fn m() void {}\n\
             \t};\n\
             };\n\
             pub fn free() void {}\n",
            "src/main.zig",
        );
        assert_eq!(
            found,
            vec![
                ("free".to_string(), Some("src.main".to_string())),
                ("init".to_string(), Some("src.main.A".to_string())),
                ("init".to_string(), Some("src.main.B".to_string())),
                ("m".to_string(), Some("src.main.O.I".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn c_definitions_stand_alone() {
        // C has no owners: the qualifier stays empty.
        let found = qualifiers_of(
            "int get(void);\nint get(void)\n{\n\treturn 1;\n}\n",
            "get.c",
        );
        assert_eq!(found, vec![("get".to_string(), None)], "{found:?}");
    }

    #[test]
    fn rust_definitions_carry_module_and_owner() {
        // The qualifier contract in one file: inline modules nest under the
        // file's module, the same type in two modules stays two owners, a
        // trait lends its name to declarations and defaults alike, and a
        // free function carries the module alone.
        let found = qualifiers_of(
            "mod a {\n\
             \tmod b {\n\
             \t\tstruct T;\n\
             \t\timpl T {\n\
             \t\t\tfn f() {}\n\
             \t\t}\n\
             \t}\n\
             \tstruct Foo;\n\
             \timpl Foo {\n\
             \t\tfn f() {}\n\
             \t}\n\
             }\n\
             mod b {\n\
             \tstruct Foo;\n\
             \timpl Foo {\n\
             \t\tfn f() {}\n\
             \t}\n\
             }\n\
             trait Tr {\n\
             \tfn g(&self);\n\
             \tfn h(&self) {}\n\
             }\n\
             fn free() {}\n",
            "x.rs",
        );
        assert_eq!(
            found,
            vec![
                ("f".to_string(), Some("x::a::Foo".to_string())),
                ("f".to_string(), Some("x::a::b::T".to_string())),
                ("f".to_string(), Some("x::b::Foo".to_string())),
                ("free".to_string(), Some("x".to_string())),
                ("g".to_string(), Some("x::Tr".to_string())),
                ("h".to_string(), Some("x::Tr".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn smart_pointer_methods_do_not_share_an_owner() {
        // `Arc::new` and `UniqueArc::new` are two methods. Receiver typing
        // sees both through to `T`, which is right for dispatch and wrong
        // for identity: keyed on `T` they are one row. The type keeps its
        // arguments, and matching strips them for a query that spells none.
        let found = qualifiers_of(
            "struct Arc<T>(T);\n\
             struct UniqueArc<T>(T);\n\
             impl<T> Arc<T> {\n\
             \tfn new(contents: T) -> Self { Self(contents) }\n\
             }\n\
             impl<T> UniqueArc<T> {\n\
             \tfn new(value: T) -> Self { Self(value) }\n\
             }\n",
            "arc.rs",
        );
        assert_eq!(
            found,
            vec![
                ("new".to_string(), Some("arc::Arc<T>".to_string())),
                ("new".to_string(), Some("arc::UniqueArc<T>".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn inherent_impls_split_by_arguments_stay_apart() {
        // `Regulator<Disabled>::get` and `Regulator<Enabled>::get` share the
        // bare type; with arguments dropped they are one row. The kernel
        // splits inherent impls this way (regulator, auxiliary, zerocopy),
        // so the type keeps its full text.
        let found = qualifiers_of(
            "struct Regulator<S>(S);\n\
             struct Disabled;\n\
             struct Enabled;\n\
             impl Regulator<Disabled> {\n\
             \tfn get() {}\n\
             }\n\
             impl Regulator<Enabled> {\n\
             \tfn get() {}\n\
             }\n\
             impl<'a, T> Split<&'a T> {\n\
             \tfn via_unchecked() {}\n\
             }\n\
             impl<'a, T> Split<&'a mut T> {\n\
             \tfn via_unchecked() {}\n\
             }\n",
            "reg.rs",
        );
        assert_eq!(
            found,
            vec![
                (
                    "get".to_string(),
                    Some("reg::Regulator<Disabled>".to_string())
                ),
                (
                    "get".to_string(),
                    Some("reg::Regulator<Enabled>".to_string())
                ),
                (
                    "via_unchecked".to_string(),
                    Some("reg::Split<&'a T>".to_string())
                ),
                (
                    "via_unchecked".to_string(),
                    Some("reg::Split<&'a mut T>".to_string())
                ),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn trait_impls_carry_trait_and_type() {
        // `Display::fmt` and `Debug::fmt` for one type share `module::Foo`,
        // `From<u8>` shares the bare trait with `From<u16>`, and `Pointer
        // for &T` shares trait and type name with `Pointer for &mut T`.
        // Each pair is two definitions, so the qualifier carries both halves
        // with their arguments.
        let found = qualifiers_of(
            "struct Foo;\n\
             struct Error;\n\
             impl Display for Foo {\n\
             \tfn fmt(&self) {}\n\
             }\n\
             impl Debug for Foo {\n\
             \tfn fmt(&self) {}\n\
             }\n\
             impl From<u8> for Error {\n\
             \tfn from(_: u8) -> Self { Error }\n\
             }\n\
             impl From<u16> for Error {\n\
             \tfn from(_: u16) -> Self { Error }\n\
             }\n\
             impl<T: ?Sized> Pointer for &T {\n\
             \tfn fmt(&self) {}\n\
             }\n\
             impl<T: ?Sized> Pointer for &mut T {\n\
             \tfn fmt(&self) {}\n\
             }\n\
             impl<T: ?Sized> Pointer for *const T {\n\
             \tfn fmt(&self) {}\n\
             }\n",
            "fmt.rs",
        );
        assert_eq!(
            found,
            vec![
                ("fmt".to_string(), Some("fmt::<&T as Pointer>".to_string()),),
                (
                    "fmt".to_string(),
                    Some("fmt::<&mut T as Pointer>".to_string()),
                ),
                (
                    "fmt".to_string(),
                    Some("fmt::<*const T as Pointer>".to_string()),
                ),
                ("fmt".to_string(), Some("fmt::<Foo as Debug>".to_string()),),
                ("fmt".to_string(), Some("fmt::<Foo as Display>".to_string()),),
                (
                    "from".to_string(),
                    Some("fmt::<Error as From<u16>>".to_string()),
                ),
                (
                    "from".to_string(),
                    Some("fmt::<Error as From<u8>>".to_string()),
                ),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn nested_items_extend_the_qualifier() {
        let found = qualifiers_of(
            "fn outer() {\n\
             \tfn inner() {}\n\
             }\n",
            "nest.rs",
        );
        assert_eq!(
            found,
            vec![
                ("inner".to_string(), Some("nest::outer".to_string())),
                ("outer".to_string(), Some("nest".to_string())),
            ],
            "{found:?}"
        );
    }

    #[test]
    fn non_rust_definitions_have_no_owner() {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "int add(int a, int b) { return a + b; }\n",
                std::path::Path::new("add.c"),
                "hash",
                None,
            )
            .unwrap();
        assert_eq!(analysis.functions.len(), 1);
        assert_eq!(analysis.functions[0].qualifier, None);
    }

    #[test]
    fn mod_rs_is_its_parent_while_lib_rs_is_kept() {
        assert_eq!(
            TreeSitterAnalyzer::rust_module_of("sync/mod.rs"),
            vec!["sync".to_string()]
        );
        assert_eq!(
            TreeSitterAnalyzer::rust_module_of("sync/arc.rs"),
            vec!["sync".to_string(), "arc".to_string()]
        );
        assert_eq!(
            TreeSitterAnalyzer::rust_module_of("kernel/lib.rs"),
            vec!["kernel".to_string(), "lib".to_string()]
        );
    }

    #[test]
    fn a_parameter_is_typed_from_its_declaration() {
        let sites = sites_of("fn show(fmt: &mut fmt::Formatter<'_>) { fmt.write_str(\"x\"); }\n");
        assert_eq!(
            receiver_type_of(&sites, "write_str").as_deref(),
            Some("Formatter"),
            "{sites:?}"
        );
    }

    #[test]
    fn a_field_chain_records_the_base_and_the_path() {
        let sites = sites_of(
            "impl GenDisk {\n\
             \tfn go(&self) { self.inner.write(); }\n\
             }\n",
        );
        let site = sites.iter().find(|s| s.member == "write").unwrap();
        assert_eq!(
            site.receiver_base_type.as_deref(),
            Some("GenDisk"),
            "{site:?}"
        );
        assert_eq!(site.receiver_field.as_deref(), Some("inner"), "{site:?}");
    }

    #[test]
    fn a_smart_pointer_is_the_type_it_holds() {
        let sites = sites_of("fn f(tagset: Arc<TagSet<T>>) { tagset.raw_tag_set(); }\n");
        assert_eq!(
            receiver_type_of(&sites, "raw_tag_set").as_deref(),
            Some("TagSet"),
            "{sites:?}"
        );
    }

    #[test]
    fn a_container_is_not_the_type_it_holds() {
        // Vec has methods of its own; `.len()` is one of them.
        let sites = sites_of("fn f(items: Vec<Request>) { items.len(); }\n");
        assert_eq!(
            receiver_type_of(&sites, "len").as_deref(),
            Some("Vec"),
            "{sites:?}"
        );
    }

    #[test]
    fn an_alias_binding_carries_the_aliased_type() {
        // `let d = dev` states nothing, but `dev` is already known: the
        // alias is exact, while `let x = foo()` stays untyped because no
        // callee return type is guessed.
        let sites = sites_of(
            "fn go(dev: Device) {\n\
             \tlet d = dev;\n\
             \tlet e = d;\n\
             \td.read();\n\
             \te.read();\n\
             \tlet x = foo();\n\
             \tx.bar();\n\
             }\n",
        );
        let typed: Vec<_> = sites
            .iter()
            .filter(|s| s.member == "read")
            .map(|s| s.receiver_type.clone())
            .collect();
        assert_eq!(
            typed,
            vec![Some("Device".to_string()), Some("Device".to_string())],
            "{sites:?}"
        );
        assert_eq!(receiver_type_of(&sites, "bar"), None, "{sites:?}");
    }

    #[test]
    fn a_generic_param_receiver_carries_its_bound() {
        // A bare parameter resolves through its bound (the inline bound
        // puts `Display` directly on `T`).
        let sites = sites_of("fn show<T: Display>(v: T) { v.fmt(); }\n");
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type.as_deref(), Some("T"), "{site:?}");
        assert_eq!(site.receiver_bound.as_deref(), Some("Display"), "{site:?}");
    }

    #[test]
    fn a_where_clause_bound_rides_the_site_too() {
        // A `where` bound reads as an inline bound (the fixture spells
        // `fmt::Display` in the clause to pin the module prefix).
        let sites = sites_of("fn show<T>(v: T) where T: fmt::Display { v.fmt(); }\n");
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type.as_deref(), Some("T"), "{site:?}");
        assert_eq!(
            site.receiver_bound.as_deref(),
            Some("fmt::Display"),
            "{site:?}"
        );
    }

    #[test]
    fn bounds_join_and_lifetimes_do_not() {
        // A bound list joins with ` + `, without lifetimes or `?Sized`
        // relief (the fixture mixes both into one list).
        let sites = sites_of("fn f<'a, T: Display + Debug + 'a>(v: T) { v.fmt(); }\n");
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(
            site.receiver_bound.as_deref(),
            Some("Display + Debug"),
            "{site:?}"
        );

        let sites = sites_of("fn g<T: ?Sized>(v: &T) { v.fmt(); }\n");
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type, None, "{site:?}");
        assert_eq!(site.receiver_bound, None, "{site:?}");
    }

    #[test]
    fn an_unbounded_param_stays_opaque() {
        // An unbounded parameter records no type (a bare `T` gives the
        // join nothing to read).
        let sites = sites_of("fn f<T>(v: T) { v.fmt(); }\n");
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type, None, "{site:?}");
        assert_eq!(site.receiver_bound, None, "{site:?}");
    }

    #[test]
    fn an_impl_block_bound_constrains_its_methods() {
        // An impl bound constrains every method (the fixture declares
        // `T` once on the impl).
        let sites = sites_of(
            "impl<T: Display> Foo<T> {\n\
             \tfn show(&self, v: T) { v.fmt(); }\n\
             }\n",
        );
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type.as_deref(), Some("T"), "{site:?}");
        assert_eq!(site.receiver_bound.as_deref(), Some("Display"), "{site:?}");
    }

    #[test]
    fn a_function_param_keeps_its_own_bound_beside_the_impl_bound() {
        // Each item's parameters keep their own bounds (the fixture
        // declares `T` on the impl and `U` on the method).
        let sites = sites_of(
            "impl<T: Display> Foo<T> {\n\
             \tfn show<U: Debug>(&self, v: T, w: U) { v.fmt(); w.dbg(); }\n\
             }\n",
        );
        let fmt = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(fmt.receiver_bound.as_deref(), Some("Display"), "{fmt:?}");
        let dbg = sites.iter().find(|s| s.member == "dbg").unwrap();
        assert_eq!(dbg.receiver_bound.as_deref(), Some("Debug"), "{dbg:?}");
    }

    #[test]
    fn a_method_where_clause_adds_to_the_impl_bound() {
        // A method `where` on an impl parameter joins both bounds (the
        // fixture constrains `T` twice, forcing the union).
        let sites = sites_of(
            "impl<T: Display> Foo<T> {\n\
             \tfn show(&self, v: T) where T: Debug { v.fmt(); }\n\
             }\n",
        );
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type.as_deref(), Some("T"), "{site:?}");
        assert_eq!(
            site.receiver_bound.as_deref(),
            Some("Display + Debug"),
            "{site:?}"
        );
    }

    #[test]
    fn an_impl_trait_param_is_a_bound_with_no_type() {
        // `impl Display` records the bound with no type.
        let sites = sites_of("fn show(v: impl Display) { v.fmt(); }\n");
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type, None, "{site:?}");
        assert_eq!(site.receiver_bound.as_deref(), Some("Display"), "{site:?}");
    }

    #[test]
    fn a_dyn_param_is_a_bound_behind_a_reference() {
        // `&dyn Display` records the bound behind the reference.
        let sites = sites_of("fn show(v: &dyn Display) { v.fmt(); }\n");
        let site = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(site.receiver_type, None, "{site:?}");
        assert_eq!(site.receiver_bound.as_deref(), Some("Display"), "{site:?}");
    }

    #[test]
    fn a_nested_function_shadows_the_outer_scope() {
        // A site belongs to its narrowest function (the nested `w: U`
        // shares nothing with the outer `v: T`).
        let sites = sites_of(
            "fn o<T: Display>(v: T) {\n\
             \tv.fmt();\n\
             \tfn i<U: Debug>(w: U) { w.dbg(); }\n\
             }\n",
        );
        let fmt = sites.iter().find(|s| s.member == "fmt").unwrap();
        assert_eq!(fmt.receiver_bound.as_deref(), Some("Display"), "{fmt:?}");
        let dbg = sites.iter().find(|s| s.member == "dbg").unwrap();
        assert_eq!(dbg.receiver_bound.as_deref(), Some("Debug"), "{dbg:?}");
    }

    #[test]
    fn trait_impl_methods_are_installed_in_their_trait() {
        // A trait-impl method installs in its trait slot (one trait, one
        // inherent method, and one declaration force the three cases).
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "trait Display {\n\
                 \tfn fmt(&self) -> i32;\n\
                 }\n\
                 struct Foo;\n\
                 impl Foo {\n\
                 \tfn inherent(&self) -> i32 { 1 }\n\
                 }\n\
                 impl Display for Foo {\n\
                 \tfn fmt(&self) -> i32 { 0 }\n\
                 }\n",
                std::path::Path::new("x.rs"),
                "hash",
                None,
            )
            .unwrap();
        let installed: Vec<_> = analysis
            .registrations
            .iter()
            .filter(|r| r.kind == crate::types::RegistrationKind::TraitImpl)
            .collect();
        assert_eq!(installed.len(), 1, "{:?}", analysis.registrations);
        assert_eq!(installed[0].container_type, "Display");
        assert_eq!(installed[0].member, "fmt");
        assert_eq!(installed[0].target, "Foo::fmt");
    }

    #[test]
    fn a_raw_pointer_is_not_its_pointee() {
        // `.cast()` belongs to the pointer. Typing the receiver as `request`
        // would claim a member that struct does not have.
        let sites = sites_of("fn f(ptr: *mut request) { ptr.cast(); }\n");
        assert_eq!(receiver_type_of(&sites, "cast"), None, "{sites:?}");
    }
}

#[cfg(test)]
mod argument_subject_tests {
    use super::*;

    #[test]
    fn the_analysis_keeps_the_subject() {
        let source = "struct inode { int i_state; struct rcu_head i_rcu; };\n\
                      static void i_callback(struct rcu_head *head) { }\n\
                      static void destroy_inode(struct inode *inode)\n\
                      {\n\
                      \tcall_rcu(&inode->i_rcu, i_callback);\n\
                      }\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new("rcu.c"), "hash", None)
            .unwrap();
        let row = analysis
            .argument_functions
            .iter()
            .find(|r| r.target == "i_callback")
            .unwrap();
        assert_eq!(row.subject_type.as_deref(), Some("inode"), "{row:?}");
    }

    #[test]
    fn a_callback_is_attached_to_the_object_holding_the_head() {
        let source = "static void destroy_inode(struct inode *inode)\n\
                      {\n\
                      \tcall_rcu(&inode->i_rcu, i_callback);\n\
                      }\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let found = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new("rcu.c"), "hash", None)
            .unwrap()
            .argument_functions;
        let row = found
            .iter()
            .find(|row| row.target == "i_callback")
            .unwrap_or_else(|| panic!("i_callback not recorded: {found:?}"));
        assert_eq!(row.subject_type.as_deref(), Some("inode"), "{row:?}");
        assert_eq!(row.subject_member.as_deref(), Some("i_rcu"), "{row:?}");
    }
}

#[cfg(test)]
mod qualified_use_site_tests {
    use super::*;

    fn handover_rows(source: &str, path: &str) -> Vec<ArgumentFunction> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        analyzer
            .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
            .unwrap()
            .argument_functions
    }

    fn registration_rows(source: &str, path: &str) -> Vec<Registration> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        analyzer
            .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
            .unwrap()
            .registrations
    }

    #[test]
    fn a_qualified_handover_stores_the_bare_leaf() {
        let found = handover_rows("void f() { register_dev(ns::my_read); }\n", "t.cpp");
        let row = found
            .iter()
            .find(|row| row.callee == "register_dev")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "my_read", "{row:?}");
        assert!(!row.taken_address, "{row:?}");
    }

    #[test]
    fn a_shadowing_local_does_not_hide_a_qualified_spelling() {
        // A local `my_read` shadows the bare name, not `ns::my_read`,
        // so the row is still recorded.
        let found = handover_rows(
            "void f() { int my_read = 0; register_dev(ns::my_read); }\n",
            "t.cpp",
        );
        assert!(
            found
                .iter()
                .any(|row| row.callee == "register_dev" && row.target == "my_read"),
            "{found:?}"
        );
    }

    #[test]
    fn a_qualified_designated_init_stores_the_bare_leaf() {
        let found = registration_rows(
            "struct file; struct file_operations { int (*read)(struct file *); };\n\
             static const struct file_operations fops = { .read = ns::my_read };\n",
            "t.cpp",
        );
        let row = found
            .iter()
            .find(|row| row.member == "read")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "my_read", "{row:?}");
        assert_eq!(row.kind, RegistrationKind::DesignatedInit, "{row:?}");
    }

    #[test]
    fn a_qualified_assignment_stores_the_bare_leaf() {
        let found = registration_rows(
            "struct ops { int (*run)(void); };\n\
             void setup(struct ops *o) { o->run = ns::impl_fn; }\n",
            "t.cpp",
        );
        let row = found
            .iter()
            .find(|row| row.member == "run")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "impl_fn", "{row:?}");
        assert_eq!(row.kind, RegistrationKind::Assignment, "{row:?}");
        assert_eq!(row.container_type, "ops", "{row:?}");
    }

    #[test]
    fn an_addressed_qualified_assignment_stores_the_bare_leaf() {
        let found = registration_rows(
            "struct ops { int (*run)(void); };\n\
             void setup(struct ops *o) { o->run = &ns::impl_fn; }\n",
            "t.cpp",
        );
        let row = found
            .iter()
            .find(|row| row.member == "run")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "impl_fn", "{row:?}");
        assert_eq!(row.kind, RegistrationKind::Assignment, "{row:?}");
        assert_eq!(row.container_type, "ops", "{row:?}");
    }

    #[test]
    fn a_spaced_qualified_handover_stores_the_bare_leaf() {
        // Whitespace after `::` is still the same leaf: the walk holds
        // the leaf node, so the stored target has no leading space.
        let found = handover_rows("void f() { register_dev(ns:: my_read); }\n", "t.cpp");
        let row = found
            .iter()
            .find(|row| row.callee == "register_dev")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "my_read", "{row:?}");
        assert!(!row.taken_address, "{row:?}");
    }

    #[test]
    fn a_reduced_target_meets_its_bare_definition() {
        // The stored target is the bare leaf, which is exactly what the
        // definition side files under: the two meet by equality.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "static int my_read(void) { return 0; }\n\
                 void f() { register_dev(ns::my_read); }\n",
                Path::new("t.cpp"),
                "testhash",
                None,
            )
            .unwrap();
        let row = analysis
            .argument_functions
            .iter()
            .find(|row| row.callee == "register_dev")
            .unwrap_or_else(|| panic!("no row: {:?}", analysis.argument_functions));
        let function = analysis
            .functions
            .iter()
            .find(|f| f.name == "my_read")
            .unwrap_or_else(|| {
                panic!(
                    "no definition: {:?}",
                    analysis
                        .functions
                        .iter()
                        .map(|f| &f.name)
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(row.target, function.name, "{row:?} vs {function:?}");
    }

    #[test]
    fn an_addressed_qualified_handover_marks_taken() {
        // `&ns::my_read` records the same row with taken=true.
        let found = handover_rows("void f() { register_dev(&ns::my_read); }\n", "t.cpp");
        let row = found
            .iter()
            .find(|row| row.callee == "register_dev")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "my_read", "{row:?}");
        assert!(row.taken_address, "{row:?}");
    }

    #[test]
    fn an_addressed_qualified_designated_init_stores_the_bare_leaf() {
        let found = registration_rows(
            "struct file; struct file_operations { int (*read)(struct file *); };\n\
             static const struct file_operations fops = { .read = &ns::my_read };\n",
            "t.cpp",
        );
        let row = found
            .iter()
            .find(|row| row.member == "read")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "my_read", "{row:?}");
        assert_eq!(row.kind, RegistrationKind::DesignatedInit, "{row:?}");
    }

    #[test]
    fn a_qualified_rust_handover_stores_the_bare_leaf() {
        let found = handover_rows("fn f() { register(m::handler); }\n", "t.rs");
        let row = found
            .iter()
            .find(|row| row.callee == "register")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "handler", "{row:?}");
        assert!(!row.taken_address, "{row:?}");
    }

    #[test]
    fn a_scoped_leading_rust_handover_stores_the_bare_leaf() {
        // A scoped leading `::` still has an owner path, so the shared
        // cut stores the leaf: one rule for both languages.
        let found = handover_rows("fn f() { register(::m::handler); }\n", "t.rs");
        let row = found
            .iter()
            .find(|row| row.callee == "register")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "handler", "{row:?}");
        assert!(!row.taken_address, "{row:?}");
    }

    #[test]
    fn an_aliased_rust_handler_records_the_alias() {
        // The stored target is the name at the use-site: resolving the
        // import and cutting again would store `handler` instead of `h`.
        let found = handover_rows("use m::handler as h;\nfn f() { register(h); }\n", "t.rs");
        let row = found
            .iter()
            .find(|row| row.callee == "register")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "h", "{row:?}");
        assert!(!row.taken_address, "{row:?}");
    }

    #[test]
    fn the_bare_handover_path_still_records() {
        // The reduction must not break the existing bare path.
        let found = handover_rows("void f() { register_dev(my_read); }\n", "t.cpp");
        let row = found
            .iter()
            .find(|row| row.callee == "register_dev")
            .unwrap_or_else(|| panic!("no row: {found:?}"));
        assert_eq!(row.target, "my_read", "{row:?}");
        assert!(!row.taken_address, "{row:?}");
    }

    #[test]
    fn a_scoped_spelling_inside_a_python_string_records_nothing() {
        // The gate keys on the node kind, not on text: a `::` inside a
        // Python string literal must not produce a `::` target.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "register(\"::my_read\")\n",
                Path::new("t.py"),
                "testhash",
                None,
            )
            .unwrap();
        assert!(
            analysis
                .registrations
                .iter()
                .all(|row| !row.target.contains("::")),
            "{:?}",
            analysis.registrations
        );
        assert!(
            analysis
                .argument_functions
                .iter()
                .all(|row| !row.target.contains("::")),
            "{:?}",
            analysis.argument_functions
        );
    }

    #[test]
    fn dotted_spellings_record_no_dotted_target() {
        // Python and Zig walk B store no spelled-out row at all; what
        // matters is that no future arm stores one unreduced.
        for (source, path) in [
            ("register(mod.func)\n", "t.py"),
            ("fn f() void { _ = register(mod.func); }\n", "t.zig"),
        ] {
            let mut analyzer = TreeSitterAnalyzer::new().unwrap();
            let analysis = analyzer
                .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
                .unwrap();
            assert!(
                analysis
                    .registrations
                    .iter()
                    .all(|row| !row.target.contains('.')),
                "{path}: {:?}",
                analysis.registrations
            );
            assert!(
                analysis
                    .argument_functions
                    .iter()
                    .all(|row| !row.target.contains('.')),
                "{path}: {:?}",
                analysis.argument_functions
            );
        }
    }
}

#[cfg(test)]
mod held_table_tests {
    use super::*;

    #[test]
    fn a_table_held_in_a_field_joins_its_sites() {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "struct ngene_info {\n\
                 \tint (*demod_attach[4])(struct ngene_channel *);\n\
                 };\n\
                 static int demod_attach_stv0900(struct ngene_channel *c) { return 0; }\n\
                 static struct ngene_info ngene_info_duoflex = {\n\
                 \t.demod_attach = { demod_attach_stv0900, demod_attach_stv0900 },\n\
                 };\n\
                 static int probe(struct ngene_info *info, struct ngene_channel *c, int i)\n\
                 {\n\
                 \treturn info->demod_attach[i](c);\n\
                 }\n",
                std::path::Path::new("ngene.c"),
                "hash",
                None,
            )
            .unwrap();

        let installed: Vec<&crate::types::Registration> = analysis
            .registrations
            .iter()
            .filter(|r| r.target == "demod_attach_stv0900")
            .collect();
        assert_eq!(installed.len(), 2, "{:?}", analysis.registrations);
        assert_eq!(installed[0].container_type, "ngene_info.demod_attach");
        assert_eq!(installed[0].member, ARRAY_ELEMENT_MEMBER);

        // The site has to arrive at the same key or the two never meet.
        let site = analysis
            .dispatch_sites
            .iter()
            .find(|s| s.member == ARRAY_ELEMENT_MEMBER)
            .unwrap_or_else(|| panic!("{:?}", analysis.dispatch_sites));
        assert_eq!(
            site.receiver_type.as_deref(),
            Some("ngene_info.demod_attach"),
            "{site:?}"
        );
    }
}

#[cfg(test)]
mod macro_defined_tests {
    use super::*;

    #[test]
    fn a_syscall_body_becomes_a_function() {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "SYSCALL_DEFINE3(old_readdir, unsigned int, fd,\n\
                 \t\tstruct old_linux_dirent __user *, dirent, unsigned int, count)\n\
                 {\n\
                 \tint error;\n\
                 \terror = iterate_dir(f, &buf.ctx);\n\
                 \treturn error;\n\
                 }\n",
                std::path::Path::new("readdir.c"),
                "hash",
                None,
            )
            .unwrap();

        let syscall = analysis
            .functions
            .iter()
            .find(|f| f.name == "sys_old_readdir")
            .unwrap_or_else(|| {
                panic!(
                    "{:?}",
                    analysis
                        .functions
                        .iter()
                        .map(|f| &f.name)
                        .collect::<Vec<_>>()
                )
            });

        // The body's calls are what make everything below the syscall
        // reachable from it, in both directions.
        assert!(
            syscall
                .calls
                .as_ref()
                .is_some_and(|c| c.iter().any(|n| n == "iterate_dir")),
            "{syscall:?}"
        );
    }

    #[test]
    fn a_macro_body_records_the_function_it_hands_over() {
        // `printk(fmt, ...)` hands `_printk` to `printk_index_wrap`, which
        // calls it. Reading handovers only outside macro bodies is why
        // `callers _printk` named four functions in a tree where 5,729 call it.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "#define printk_index_wrap(_p_func, fmt, ...) _p_func(fmt, ##__VA_ARGS__)\n\
                 #define printk(fmt, ...) printk_index_wrap(_printk, fmt, ##__VA_ARGS__)\n",
                std::path::Path::new("printk.h"),
                "hash",
                None,
            )
            .unwrap();

        let handover = analysis
            .argument_functions
            .iter()
            .find(|a| a.target == "_printk")
            .unwrap_or_else(|| panic!("{:?}", analysis.argument_functions));
        assert_eq!(handover.callee, "printk_index_wrap", "{handover:?}");
        assert_eq!(handover.enclosing_function, "printk", "{handover:?}");
        assert_eq!(handover.line, 2, "{handover:?}");
    }

    #[test]
    fn a_fact_inside_a_macro_defined_body_is_recorded_once() {
        // The body a SYSCALL_DEFINE opens is not a function_definition, so the
        // walk that collects what no function encloses finds this assignment
        // too. Two rows for one place in one file is what the database calls
        // an ambiguous merge, and it refuses the whole batch.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "SYSCALL_DEFINE2(clone3, struct clone_args __user *, uargs, size_t, size)\n\
                 {\n\
                 \tstruct kernel_clone_args kargs;\n\
                 \n\
                 \tkargs.set_tid = set_tid;\n\
                 \treturn kernel_clone(&kargs);\n\
                 }\n",
                std::path::Path::new("fork.c"),
                "hash",
                None,
            )
            .unwrap();

        let rows: Vec<_> = analysis
            .registrations
            .iter()
            .filter(|r| r.target == "set_tid")
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].enclosing_function, "sys_clone3", "{rows:?}");
    }

    #[test]
    fn a_macro_that_calls_its_parameter_records_where_to_look() {
        // The call is real and its callee is whatever the invocation passed.
        // Recording `_p_func` as a callee names a function no tree has.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "#define printk_index_wrap(_p_func, fmt, ...) _p_func(fmt, ##__VA_ARGS__)\n",
                std::path::Path::new("printk.h"),
                "hash",
                None,
            )
            .unwrap();

        let edge = analysis
            .unresolved_edges
            .iter()
            .find(|e| e.name == "printk_index_wrap")
            .unwrap_or_else(|| panic!("{:?}", analysis.unresolved_edges));
        assert_eq!(edge.direction, "out", "{edge:?}");
        assert_eq!(edge.kind, "c:macro_parameter_call", "{edge:?}");
        assert!(edge.evidence.contains("_p_func"), "{edge:?}");
        // A reason with no place to look is a shrug.
        assert!(!edge.locations.is_empty(), "{edge:?}");
        assert_eq!(edge.locations[0].role, "definition", "{edge:?}");
        assert_eq!(edge.locations[0].line, 1, "{edge:?}");

        let macro_row = analysis
            .macros
            .iter()
            .find(|m| m.name == "printk_index_wrap")
            .unwrap();
        assert!(
            !macro_row
                .calls
                .clone()
                .unwrap_or_default()
                .iter()
                .any(|c| c == "_p_func"),
            "{macro_row:?}"
        );
    }

    #[test]
    fn a_macro_parameter_is_not_a_handover() {
        // `_p_func` is the macro's own parameter: whatever a caller passes is
        // named nowhere in this file.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "#define call_it(_p_func, fmt) helper(_p_func, fmt)\n",
                std::path::Path::new("wrap.h"),
                "hash",
                None,
            )
            .unwrap();
        assert!(
            !analysis
                .argument_functions
                .iter()
                .any(|a| a.target == "_p_func"),
            "{:?}",
            analysis.argument_functions
        );
    }

    #[test]
    fn a_body_the_parser_abandoned_keeps_its_calls() {
        // `TRAILING_OVERLAP(...) x = {...};` is not parseable C. The grammar
        // ends the function at that line and makes the statements after it
        // children of the translation unit, so the calls below the break
        // belong to nobody and nothing says so.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "static int freeze(struct nvdimm *nvdimm)\n\
                 {\n\
                 \tstruct nfit_mem *mem = provider_data(nvdimm);\n\
                 \tTRAILING_OVERLAP(struct nd_cmd_pkg, pkg, nd_payload,\n\
                 \t\tstruct nd_intel_freeze_lock cmd;\n\
                 \t) nd_cmd = {\n\
                 \t\t.pkg = { .nd_size_out = 4, },\n\
                 \t};\n\
                 \n\
                 \tif (!test_bit(0, &mem->dsm_mask))\n\
                 \t\treturn -ENOTTY;\n\
                 \treturn nvdimm_ctl(nvdimm, &nd_cmd);\n\
                 }\n",
                std::path::Path::new("intel.c"),
                "hash",
                None,
            )
            .unwrap();

        let freeze = analysis
            .functions
            .iter()
            .find(|f| f.name == "freeze")
            .unwrap();
        let calls = freeze.calls.clone().unwrap_or_default();
        for expected in ["provider_data", "test_bit", "nvdimm_ctl"] {
            assert!(calls.iter().any(|c| c == expected), "{calls:?}");
        }
    }

    #[test]
    fn a_body_the_parser_read_whole_is_unchanged() {
        // The recovery must not extend a function whose body parsed, or every
        // range in the file would drift by whatever follows it.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "static int first(void)\n\
                 {\n\
                 \treturn one();\n\
                 }\n\
                 \n\
                 static int second(void)\n\
                 {\n\
                 \treturn two();\n\
                 }\n",
                std::path::Path::new("plain.c"),
                "hash",
                None,
            )
            .unwrap();
        let first = analysis
            .functions
            .iter()
            .find(|f| f.name == "first")
            .unwrap();
        assert_eq!(first.line_end, 4, "{first:?}");
        let calls = first.calls.clone().unwrap_or_default();
        assert!(calls.iter().any(|c| c == "one"), "{calls:?}");
        assert!(!calls.iter().any(|c| c == "two"), "{calls:?}");
    }

    #[test]
    fn a_body_under_elifdef_becomes_a_function() {
        // `#elifdef` is a conditional like any other, and a walk that lists
        // conditional kinds by name rather than asking one question drops
        // whatever the list omits.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "#ifdef CONFIG_A\n\
                 SYSCALL_DEFINE1(alpha, int, x)\n\
                 {\n\
                 \treturn one(x);\n\
                 }\n\
                 #elifdef CONFIG_B\n\
                 SYSCALL_DEFINE1(beta, int, x)\n\
                 {\n\
                 \treturn two(x);\n\
                 }\n\
                 #endif\n",
                std::path::Path::new("alpha.c"),
                "hash",
                None,
            )
            .unwrap();

        let names: Vec<&String> = analysis.functions.iter().map(|f| &f.name).collect();
        assert!(names.iter().any(|n| *n == "sys_alpha"), "{names:?}");
        assert!(names.iter().any(|n| *n == "sys_beta"), "{names:?}");
        let beta = analysis
            .functions
            .iter()
            .find(|f| f.name == "sys_beta")
            .unwrap();
        assert!(
            beta.calls
                .as_ref()
                .is_some_and(|c| c.iter().any(|n| n == "two")),
            "{beta:?}"
        );
    }

    #[test]
    fn a_macro_defined_body_dedups_repeated_callees() {
        // A SYSCALL body calling bar() three times yields one bar edge,
        // not three: claiming sorts and dedups by name.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "SYSCALL_DEFINE1(alpha, int, x)\n\
                 {\n\
                 \tbar(x);\n\
                 \tbar(x);\n\
                 \tbar(x);\n\
                 \tbaz(x);\n\
                 \treturn 0;\n\
                 }\n",
                std::path::Path::new("alpha.c"),
                "hash",
                None,
            )
            .unwrap();
        let sys = analysis
            .functions
            .iter()
            .find(|f| f.name == "sys_alpha")
            .unwrap();
        let calls = sys.calls.clone().unwrap_or_default();
        let names: Vec<String> = calls.iter().map(|c| c.callee().to_string()).collect();
        assert_eq!(names, vec!["SYSCALL_DEFINE1", "bar", "baz"], "{names:?}");
    }

    #[test]
    fn an_initcall_under_elifdef_is_recorded() {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "#ifdef CONFIG_A\n\
                 static int early_init(void) { return 0; }\n\
                 subsys_initcall(early_init);\n\
                 #elifdef CONFIG_B\n\
                 static int late_init(void) { return 0; }\n\
                 subsys_initcall(late_init);\n\
                 #endif\n",
                std::path::Path::new("init.c"),
                "hash",
                None,
            )
            .unwrap();
        assert!(
            analysis
                .registrations
                .iter()
                .any(|r| r.target == "late_init" && r.container_type == "subsys_initcall"),
            "{:?}",
            analysis.registrations
        );
    }

    #[test]
    fn cfg_arms_of_one_method_coexist() {
        // One method defined once per configuration is two definitions,
        // not one row the merge prefers. Guards are recorded as written;
        // what matters here is that both lines
        // survive with the same name and owner.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "#[cfg(unix)]\n\
                impl Handle {\n\
                \tfn deref(&self) -> u32 { 1 }\n\
                }\n\
                #[cfg(windows)]\n\
                impl Handle {\n\
                \tfn deref(&self) -> u32 { 2 }\n\
                }\n",
                std::path::Path::new("lib.rs"),
                "testhash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        let mut derefs: Vec<u32> = functions
            .iter()
            .filter(|f| f.name == "deref")
            .map(|f| f.line_start)
            .collect();
        derefs.sort();
        assert_eq!(derefs.len(), 2, "{functions:#?}");
        assert_ne!(derefs[0], derefs[1], "{functions:#?}");
    }

    #[test]
    fn property_and_setter_coexist() {
        // A @property and its @x.setter share the name and the owner, and
        // differ only in line.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "class C:\n\
                \t@property\n\
                \tdef x(self):\n\
                \t\treturn 1\n\
                \t@x.setter\n\
                \tdef x(self, v):\n\
                \t\tpass\n",
                std::path::Path::new("pkg/mod.py"),
                "testhash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        let mut xs: Vec<u32> = functions
            .iter()
            .filter(|f| f.name == "x")
            .map(|f| f.line_start)
            .collect();
        xs.sort();
        assert_eq!(xs.len(), 2, "{functions:#?}");
        assert_ne!(xs[0], xs[1], "{functions:#?}");
    }

    #[test]
    fn same_named_methods_of_sibling_types_coexist() {
        // A.init and B.init share the name and differ in owner and line,
        // so neither may swallow the other.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "const A = struct {\n\
                \tpub fn init() void {}\n\
                };\n\
                const B = struct {\n\
                \tpub fn init() void {}\n\
                };\n",
                std::path::Path::new("src/main.zig"),
                "testhash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        let mut inits: Vec<u32> = functions
            .iter()
            .filter(|f| f.name == "init")
            .map(|f| f.line_start)
            .collect();
        inits.sort();
        assert_eq!(inits.len(), 2, "{functions:#?}");
        assert_ne!(inits[0], inits[1], "{functions:#?}");
    }

    #[test]
    fn a_declaration_folds_into_its_definition() {
        // A prototype and the body it announces are one row, not two: the
        // definition survives with its own line.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "int get(void);\nint get(void)\n{\n\treturn 1;\n}\n",
                std::path::Path::new("get.c"),
                "testhash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        let gets: Vec<&FunctionInfo> = functions.iter().filter(|f| f.name == "get").collect();
        assert_eq!(gets.len(), 1, "{functions:#?}");
        assert!(
            crate::types::row_defines_the_function(&gets[0].return_type, &gets[0].body),
            "{gets:#?}"
        );
    }

    #[test]
    fn c_prototypes_spelled_differently_still_fold() {
        // C has no overloading: a prototype always announces the one
        // definition its key names, however each side spells the
        // parameters. `baz()` meets `baz(void)`, and `int a[]` meets
        // `int *a`; comparing parameter types here would leave a ghost
        // declaration beside every kernel-style prototype.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "static int baz();\nstatic int baz(void)\n{\n\treturn 0;\n}\nstatic int qux(int a[]);\nstatic int qux(int *a)\n{\n\treturn 0;\n}\n",
                std::path::Path::new("decl.c"),
                "testhash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        assert_eq!(functions.len(), 2, "{functions:#?}");
        for func in &functions {
            assert!(
                crate::types::row_defines_the_function(&func.return_type, &func.body),
                "{func:#?}"
            );
        }
    }

    #[test]
    fn c_repeated_prototypes_without_a_body_are_one_row() {
        // C has no overloading: two spellings of one prototype with no
        // body anywhere announce the same definition to come, so the
        // group is one row rather than one row per line.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "int foo(int a);\nint foo(int b);\n",
                std::path::Path::new("foo.h"),
                "testhash",
                None,
            )
            .unwrap();
        let functions = analysis.functions;
        assert_eq!(functions.len(), 1, "{functions:#?}");
    }

    #[test]
    fn star_and_ampersand_spacing_canonicalises() {
        // `&&` must survive as one token: spacing `&` apart first would
        // split it in two.
        assert_eq!(
            crate::types::canonical_param_type("const Box&"),
            "const Box &"
        );
        assert_eq!(
            crate::types::canonical_param_type("const Box &&o"),
            "const Box && o"
        );
        assert_eq!(
            crate::types::canonical_param_type("void (**)(int)"),
            "void ( * * )(int)"
        );
        assert_eq!(crate::types::canonical_param_type("char [16]"), "char [16]");
        // Top-level const on a by-value parameter is not part of the
        // signature: `int get(int x)` and `get(const int x)` declare the
        // same function. The strip stops at any pointer, reference,
        // array or function shape, where the const qualifies what the
        // parameter points at rather than the parameter itself.
        assert_eq!(crate::types::canonical_param_type("const int"), "int");
        assert_eq!(
            crate::types::canonical_param_type("volatile unsigned int"),
            "unsigned int"
        );
        assert_eq!(
            crate::types::canonical_param_type("const Box &"),
            "const Box &"
        );
        assert_eq!(
            crate::types::canonical_param_type("const char *"),
            "const char *"
        );
    }
    #[test]
    fn a_macro_opening_an_initializer_is_not_a_function() {
        // `define_machine(pseries) { .memory_block_size = ... }` is the same
        // shape with a struct in the braces.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(
                "define_machine(pseries) {\n\
                 \t.name = \"pSeries\",\n\
                 };\n",
                std::path::Path::new("setup.c"),
                "hash",
                None,
            )
            .unwrap();
        assert!(
            !analysis
                .functions
                .iter()
                .any(|f| f.name.starts_with("sys_")),
            "{:?}",
            analysis
                .functions
                .iter()
                .map(|f| &f.name)
                .collect::<Vec<_>>()
        );
    }
}

#[cfg(test)]
mod preproc_error_recovery_tests {
    //! What an unparseable construct does to the `#define`s after it.
    //!
    //! A construct tree-sitter-c cannot read -- an attribute macro between
    //! the storage class and the return type, `static inline __printf(3, 4)`
    //! -- yields an `ERROR` node that does not stop at the declaration. It
    //! runs on and swallows every following directive, so no
    //! `preproc_function_def` exists for the extraction query to match.
    //! `include/linux/dev_printk.h` contributes one of its 41 function-like
    //! macros to the index for this reason, and nothing is logged: the file
    //! indexes "successfully".
    //!
    //! Measured on Linux 50d05c7c76c9 with tree-sitter 0.26.11 and
    //! tree-sitter-c 0.24.2: 1,224 function-like `#define`s across 435 files
    //! do not exist in the index. The parser version is part of that
    //! measurement.
    //!
    //! These fixtures are the shapes, reduced until each is the smallest
    //! source that still reproduces what the tree does. The tests that hold
    //! today record what is lost and where recovery must not go; the ones
    //! marked `ignore` are the recovery's own gates, and they fail until it
    //! exists (`cargo test -- --ignored`).

    use super::*;

    /// The defect, minimised. `before` is indexed; `after` is not.
    const ATTRIBUTE_SWALLOW: &str = "#define before(x) x\n\
         \n\
         static inline __printf(3, 4)\n\
         void plain_printk(const char *level, const char *fmt, ...)\n\
         {}\n\
         \n\
         #define after(x) x\n";

    /// `dev_printk.h`'s shape: one macro, then the unreadable declaration,
    /// then everything the header exists to define -- including a macro
    /// whose body continues over a line and one defined once per branch.
    const LOGGING_HEADER: &str = "#define dev_fmt(fmt) fmt\n\
         \n\
         static inline __printf(3, 4)\n\
         void dev_printk_emit(int level, const struct device *dev, const char *fmt, ...)\n\
         {}\n\
         \n\
         #define dev_printk(level, dev, fmt, ...) \\\n\
         \tdev_printk_emit(level, dev, fmt, ##__VA_ARGS__)\n\
         \n\
         #define dev_err(dev, fmt, ...) dev_printk(3, dev, fmt, ##__VA_ARGS__)\n\
         \n\
         #ifdef CONFIG_DYNAMIC_DEBUG\n\
         #define dev_dbg(dev, fmt, ...) dynamic_dev_dbg(dev, fmt, ##__VA_ARGS__)\n\
         #elif defined(DEBUG)\n\
         #define dev_dbg(dev, fmt, ...) dev_printk(7, dev, fmt, ##__VA_ARGS__)\n\
         #else\n\
         #define dev_dbg(dev, fmt, ...) dev_no_printk(dev, fmt)\n\
         #endif\n";

    /// A commented-out `#define` inside the swallowed span. Recovery works
    /// by blanking what an `ERROR` covers, which can strip the comment
    /// delimiters around this one and leave a directive the file never
    /// declared.
    const SWALLOWED_COMMENT: &str = "#define kept(x) x\n\
         \n\
         static inline __printf(3, 4)\n\
         void plain_printk(const char *level, const char *fmt, ...)\n\
         {\n\
         \tif (level) {\n\
         \n\
         /*\n\
          * #define GHOST(x) x\n\
          */\n\
         #define real(x) x\n";

    /// A `#define` between the members of an `enum`. The grammar reports a
    /// missing comma and produces no node for the directive, and the span
    /// covers only the directive's own lines, so the file's later macros are
    /// unaffected. Recovery blanks code lines, not directives, so this one
    /// is out of its reach by construction.
    const DEFINE_INSIDE_ENUM: &str = "enum thing {\n\
         \tFIRST,\n\
         #define IN_ENUM(x) x\n\
         \tSECOND\n\
         #define SECOND_IN_ENUM(x) x\n\
         };\n\
         \n\
         #define after_enum(x) x\n";

    fn macros_in(source: &str) -> Vec<(String, u32)> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new("fixture.h"), "hash", None)
            .unwrap();
        let mut found: Vec<(String, u32)> = analysis
            .macros
            .iter()
            .map(|entry| (entry.name.clone(), entry.line_start))
            .collect();
        found.sort();
        found
    }

    /// Somewhere for a test to read what the analyzer said.
    #[derive(Clone, Default)]
    struct Recorded(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Recorded {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Recorded {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// The process-wide subscriber `log_of` installs. It records nothing and
    /// answers "ask per event" for every log line. tracing-core decides for
    /// every thread whether a log line is wanted when a thread first reaches
    /// it, and again whenever a subscriber is created; while a single scoped
    /// subscriber is alive, a first reach asks only the reaching thread's own.
    /// A test with no subscriber that first reaches a line while a `log_of`
    /// runs beside it would switch the line off for that `log_of`.
    /// With this as the global default, that first reach answers "ask per
    /// event", which defers each event to the emitting thread's subscriber.
    /// The INFO hint keeps debug and trace lines statically off.
    struct AskEveryTime;

    impl tracing::Subscriber for AskEveryTime {
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            false
        }
        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::INFO)
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, _: &tracing::Event<'_>) {}
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// What the analyzer logs while reading one file. The subscriber is
    /// thread-local, so tests running beside each other do not read each
    /// other's lines.
    fn log_of(source: &str) -> String {
        static GLOBAL: std::sync::Once = std::sync::Once::new();
        GLOBAL.call_once(|| {
            tracing::subscriber::set_global_default(AskEveryTime)
                .expect("log_of needs AskEveryTime as the global default");
        });
        let recorded = Recorded::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(recorded.clone())
            .with_max_level(tracing::Level::INFO)
            .without_time()
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let _ = macros_in(source);
        });
        let bytes = recorded.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    fn macro_names(source: &str) -> Vec<String> {
        let mut names: Vec<String> = macros_in(source)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        names.dedup();
        names
    }

    #[test]
    fn a_define_between_enum_members_is_lost_and_takes_nothing_with_it() {
        // Both directives inside the braces are gone, and the macro after
        // the enum is not, which is what bounds this case: the span does not
        // run on. Recovery must not claim it.
        assert_eq!(
            macros_in(DEFINE_INSIDE_ENUM),
            vec![("after_enum".to_string(), 8)]
        );
    }

    #[test]
    fn a_commented_out_define_is_never_a_definition() {
        // The guard against a phantom: a count that goes up is not evidence
        // that what was gained was ever declared. This holds now because
        // nothing in the swallowed span is read at all, and it must still
        // hold once the span is recovered.
        for source in [
            ATTRIBUTE_SWALLOW,
            LOGGING_HEADER,
            SWALLOWED_COMMENT,
            DEFINE_INSIDE_ENUM,
        ] {
            assert!(
                !macro_names(source).contains(&"GHOST".to_string()),
                "a macro inside a comment was extracted"
            );
        }
    }

    #[test]
    fn what_parses_today_is_the_baseline_recovery_may_not_lose() {
        // Recovery replaces a parse with one of a blanked file, and blanking
        // is not semantics-preserving: a prototype turned dce_hwseq.h from
        // 59 definitions into 35 by blanking a struct whose tokens the
        // extraction depended on. Every pair here must survive, so the
        // baseline is stated rather than recomputed from whatever the
        // recovered tree happens to return. Recovery adds rows, so this
        // states what may not go missing and not what the whole list is --
        // the lists themselves are the gates below.
        for (source, baseline) in [
            (SWALLOWED_COMMENT, ("kept", 1u32)),
            (ATTRIBUTE_SWALLOW, ("before", 1)),
            (LOGGING_HEADER, ("dev_fmt", 1)),
            (DEFINE_INSIDE_ENUM, ("after_enum", 8)),
        ] {
            let found = macros_in(source);
            assert!(
                found
                    .iter()
                    .any(|(name, line)| name == baseline.0 && *line == baseline.1),
                "the directive above the unreadable line: {baseline:?} not in {found:?}"
            );
        }
    }

    #[test]
    fn recovery_finds_the_directive_after_an_unreadable_declaration() {
        assert_eq!(
            macros_in(ATTRIBUTE_SWALLOW),
            vec![("after".to_string(), 7), ("before".to_string(), 1)]
        );
    }

    #[test]
    fn recovery_finds_every_name_a_logging_header_defines() {
        // Names, not directive lines: dev_dbg is defined three times here
        // and the index holds one row per name per file. Which arm that row
        // comes from is a separate question, and the answer today is
        // whichever body is longest.
        let mut names = macro_names(LOGGING_HEADER);
        names.sort();
        assert_eq!(names, vec!["dev_dbg", "dev_err", "dev_fmt", "dev_printk"]);
    }

    #[test]
    fn recovery_finds_the_real_directive_beside_a_commented_out_one() {
        let names = macro_names(SWALLOWED_COMMENT);
        assert!(names.contains(&"real".to_string()), "{names:?}");
        assert!(!names.contains(&"GHOST".to_string()), "{names:?}");
    }

    /// A `//` comment whose row ends in a backslash. The splice happens
    /// before comments are read, so the `#define` below it is comment text
    /// and not a definition -- but it is directive-shaped, so blanking
    /// leaves it alone while destroying the `//` above it, and the healed
    /// tree holds a real node for it.
    const SPLICED_COMMENT: &str = "#define kept(x) x\n\
         static inline __printf(3, 4)\n\
         int broken(const char *fmt, ...);\n\
         // this comment continues over the row below \\\n\
         #define PHANTOM(x) x\n\
         #define REAL(x) x\n";

    /// A name defined once above the unreadable construct and once inside
    /// the span it swallows, with a longer body. One row per name survives
    /// deduplication and the longer body wins it, so the row the original
    /// parse read is not in the healed parse's deduplicated set.
    const REPEATED_NAME: &str = "#define DUP(x) x\n\
         static inline __printf(3, 4)\n\
         int broken(const char *fmt, ...);\n\
         #define DUP(x) a_longer_expansion_of(x, x, x)\n\
         #define NEWFOUND(x) x\n";

    #[test]
    fn a_spliced_comment_hides_the_directive_below_it() {
        // Blanking destroys the `//` and leaves the row under it, which is
        // where a phantom comes from that the masked scan of the original
        // has to refuse. The real directive below it is still recovered.
        let names = macro_names(SPLICED_COMMENT);
        assert!(!names.contains(&"PHANTOM".to_string()), "{names:?}");
        assert!(names.contains(&"REAL".to_string()), "{names:?}");
        assert!(names.contains(&"kept".to_string()), "{names:?}");
    }

    #[test]
    fn a_name_defined_twice_does_not_forfeit_the_others() {
        // The losslessness guard asks whether the healed tree still *reads*
        // every original definition, which it must ask before one row per
        // name survives. Asking it afterwards rejects this whole graft and
        // forfeits a macro that was recovered correctly -- and a logging
        // header defining one name once per `#if` arm is exactly this shape.
        let names = macro_names(REPEATED_NAME);
        assert!(names.contains(&"NEWFOUND".to_string()), "{names:?}");
        assert!(names.contains(&"DUP".to_string()), "{names:?}");
    }

    /// A string literal spliced over a row, then a commented-out
    /// `#define`. Counting the spliced newline as no row at all puts every
    /// row after it out of step, and the comment's row then reads as code.
    const SPLICED_STRING: &str = "#define before(x) \"a\\\nb\"\n\
         static inline __printf(3, 4)\n\
         int broken(const char *fmt, ...);\n\
         /*\n\
         #define GHOST(x) x */\n\
         #define real(x) x\n";

    /// An apostrophe in prose the compiler never compiles, above a
    /// commented-out `#define`. A scan that lets a literal run past the end
    /// of its row is inside a string from there on, so the comment below
    /// looks like code.
    const UNTERMINATED_QUOTE: &str = "#define before(x) x\n\
         static inline __printf(3, 4)\n\
         int broken(const char *fmt, ...);\n\
         #if 0\n\
         this doesn't build\n\
         #endif\n\
         /* it's gone\n\
         #define GHOST(x) x\n\
          */\n\
         #define real(x) x\n";

    /// A row inside a spliced comment that defines the same name as a real
    /// swallowed definition below it, with a longer body. One row per name
    /// survives, and the longer body wins, so choosing the survivor before
    /// the file has been asked which rows are comments hands the name to
    /// the row that was never a definition.
    const PHANTOM_TAKES_A_NAME: &str = "#define kept(x) x\n\
         static inline __printf(3, 4)\n\
         int broken(const char *fmt, ...);\n\
         // this comment continues over the row below \\\n\
         #define shared(x) a_much_longer_expansion_of(x, x, x, x)\n\
         #define shared(x) x\n";

    #[test]
    fn a_phantom_cannot_take_the_name_of_a_real_definition() {
        // The real definition is on row 6 and the comment's row 5 carries
        // the longer body. Recovering row 5 would be inventing a macro; not
        // recovering row 6 because row 5 outbid it loses a real one.
        let found = macros_in(PHANTOM_TAKES_A_NAME);
        assert!(
            found.contains(&("shared".to_string(), 6)),
            "the real definition was not recovered: {found:?}"
        );
        assert!(
            !found
                .iter()
                .any(|(name, line)| name == "shared" && *line == 5),
            "a row the file writes as a comment was read as a definition: {found:?}"
        );
    }

    #[test]
    fn a_file_whose_macros_were_recovered_says_which_and_how_many() {
        // The defect stood as long as it did because a file that indexes
        // without the macros it defines indexes "successfully": 41
        // directives in one logging header, one row, nothing logged.
        let said = log_of(LOGGING_HEADER);
        // Five: dev_printk, dev_err, and each of dev_dbg's three arms.
        assert!(
            said.contains("read 5 function-like macros"),
            "the count of what was recovered is not in the log: {said}"
        );
        assert!(said.contains("fixture.h"), "{said}");
    }

    #[test]
    fn a_file_where_a_definition_was_refused_says_that_too() {
        // Recovery declining is as much a fact about the file as recovery
        // working. Here one row looked like a definition once the construct
        // around it was blanked, and the file states it is the continuation
        // of a comment.
        let said = log_of(SPLICED_COMMENT);
        assert!(said.contains("refused=1"), "{said}");
    }

    #[test]
    fn a_file_the_parser_reads_whole_says_nothing() {
        // Silence is the answer for the file with nothing to recover, or the
        // log is noise: 1,639 files on one kernel tree enter recovery and
        // 139 of them gain anything.
        let said = log_of("#define fine(x) x\n\nvoid plain(void)\n{}\n");
        assert!(said.is_empty(), "{said}");
    }

    #[test]
    fn a_recovered_macro_brings_what_its_body_does() {
        // A row for the definition is half of it. The body of a recovered
        // macro calls through a parameter, and that edge has to arrive with
        // it -- a definition whose calls are dropped is the same silence one
        // hop along.
        let source = "#define kept(x) x\n\
             static inline __printf(3, 4)\n\
             int broken(const char *fmt, ...);\n\
             #define call_through(f) f(1)\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, std::path::Path::new("fixture.h"), "hash", None)
            .unwrap();
        assert!(
            analysis
                .macros
                .iter()
                .any(|entry| entry.name == "call_through"),
            "the definition itself was not recovered"
        );
        assert!(
            analysis
                .unresolved_edges
                .iter()
                .any(|edge| edge.name == "call_through"),
            "recovered the definition and dropped what it calls: {:?}",
            analysis
                .unresolved_edges
                .iter()
                .map(|edge| (&edge.name, &edge.kind))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_spliced_string_keeps_the_rows_after_it_in_step() {
        // Counting the spliced newline as no row puts the block comment one
        // row off, and the commented-out `#define` is then believed. The
        // real macro below it stays unread either way -- blanking leaves the
        // comment's closing `*/` behind and the fresh ERROR over it is the
        // tail this does not reach -- so what this pins is that being unable
        // to recover a row is never an excuse to invent one.
        let names = macro_names(SPLICED_STRING);
        assert!(!names.contains(&"GHOST".to_string()), "{names:?}");
        assert_eq!(names, vec!["before".to_string()]);
    }

    #[test]
    fn an_unterminated_literal_ends_with_its_row() {
        let names = macro_names(UNTERMINATED_QUOTE);
        assert!(!names.contains(&"GHOST".to_string()), "{names:?}");
        assert!(names.contains(&"real".to_string()), "{names:?}");
    }

    #[test]
    fn a_round_with_nothing_left_to_blank_does_not_reparse() {
        // An ERROR that survives blanking covers the same rows every round.
        // Where those rows are empty there is no text to change, and a round
        // that hands back what it was given makes the file parse again for
        // nothing, up to the round cap.
        let source = "#if A\n\n#elif B\n\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let tree = analyzer
            .get_parser(Language::C)
            .parse(source, None)
            .unwrap();
        assert!(
            TreeSitterAnalyzer::blank_error_lines(source, &tree).is_none(),
            "a round rewrote rows that were already blank"
        );
    }

    #[test]
    fn a_comment_does_not_stop_a_row_from_opening_a_directive() {
        // A comment is whitespace by the time directives are read, so a
        // `#define` after one on the same row is a definition and the masked
        // scan may not refuse it as a gain.
        // A byte-order mark leads the file, not the row, which is why it is
        // on the first of these.
        let source =
            "\u{feff}#define after_a_byte_order_mark(x) x\n/* c */ #define after_comment(x) x\n";
        let mut rows: Vec<u32> = TreeSitterAnalyzer::define_rows_in_code_region(source)
            .into_iter()
            .collect();
        rows.sort();
        assert_eq!(rows, vec![1, 2]);
    }

    #[test]
    fn a_file_the_parser_reads_whole_is_never_reparsed() {
        // The pre-gate. Recovery costs a second parse of the file, so a file
        // whose parse holds no ERROR over a directive must not enter it --
        // and neither must one whose ERROR covers only code.
        let clean = "#define fine(x) x\n\nvoid plain(void)\n{}\n";
        let error_over_code_only = "void plain(void)\n{\n\tint x = = 1;\n}\n";
        for source in [clean, error_over_code_only] {
            let mut analyzer = TreeSitterAnalyzer::new().unwrap();
            let tree = analyzer
                .get_parser(Language::C)
                .parse(source, None)
                .unwrap();
            assert!(
                analyzer
                    .heal_swallowed_directives(source, &tree, Language::C)
                    .is_none(),
                "recovery ran on a file it cannot help: {source:?}"
            );
        }
    }

    #[test]
    fn a_continuation_line_is_part_of_the_directive_it_continues() {
        // Blanking a continuation line destroys the body of every multi-line
        // macro, which is the difference between reading 25 of a logging
        // header's 41 directives and all of them. A backslash on a line of
        // code continues nothing.
        let source = "#define two(x) \\\n\tuse(x)\n\nint code = 1; \\\nstill_code;\n";
        assert_eq!(
            TreeSitterAnalyzer::directive_lines(source),
            vec![true, true, false, false, false]
        );
    }

    #[test]
    fn blanking_keeps_every_offset_outside_the_rows_it_blanks() {
        // The recovered rows are reported at their original line and byte
        // offset, which holds only because blanking is whole-row and
        // byte-for-byte the same length.
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let tree = analyzer
            .get_parser(Language::C)
            .parse(ATTRIBUTE_SWALLOW, None)
            .unwrap();
        let (healed, _, _) = analyzer
            .heal_swallowed_directives(ATTRIBUTE_SWALLOW, &tree, Language::C)
            .expect("the fixture is the case recovery exists for");
        assert_eq!(healed.len(), ATTRIBUTE_SWALLOW.len());
        assert_eq!(
            healed.lines().count(),
            ATTRIBUTE_SWALLOW.lines().count(),
            "a blanked row is still a row"
        );
        for (blanked, original) in healed.lines().zip(ATTRIBUTE_SWALLOW.lines()) {
            assert!(
                blanked == original || blanked.trim().is_empty(),
                "a row was rewritten rather than blanked: {blanked:?}"
            );
            assert_eq!(blanked.len(), original.len());
        }
    }

    #[test]
    fn a_directive_inside_a_comment_or_a_string_is_not_one() {
        // What separates a recovered directive from an invented one. The
        // scan runs on the original source, before any blanking, so the
        // commented-out `#define` is never in code region.
        let source = "#define first(x) x\n\
             /*\n\
              * #define in_block(x) x\n\
              */\n\
             // #define in_line(x) x\n\
             const char *s = \"\\n#define in_string(x) x\";\n\
             #define last(x) x\n";
        let declared = TreeSitterAnalyzer::define_rows_in_code_region(source);
        let mut rows: Vec<u32> = declared.into_iter().collect();
        rows.sort();
        assert_eq!(rows, vec![1, 7]);
    }
}

#[cfg(test)]
mod config_variant_tests {
    //! Which configuration a definition belongs to.
    //!
    //! `include/linux/sched.h` defines `_cond_resched()` four times, one per
    //! configuration; the index keeps one of them and the other three are
    //! invisible, so `cond_resched()` reports a dead end rather than a
    //! missing answer. Reading the arm a definition sits under is the first
    //! half of telling them apart.

    use super::*;

    /// Every arm shape one conditional can have, and a nested one.
    const ARMS: &str = "#if defined(CONFIG_A) || defined(CONFIG_B)\n\
         #define pick(x) one(x)\n\
         #elif defined(DEBUG)\n\
         #define pick(x) two(x)\n\
         #else\n\
         #define pick(x) three(x)\n\
         #endif\n\
         \n\
         #ifndef HAVE_IT\n\
         #define plain(x) x\n\
         #endif\n\
         \n\
         #ifdef CONFIG_OUTER\n\
         #if defined(CONFIG_INNER)\n\
         #define nested(x) x\n\
         #endif\n\
         #endif\n\
         \n\
         #define unguarded(x) x\n";

    /// The guard of every macro the source defines, by name.
    fn guards_in(source: &str) -> Vec<(String, Option<String>)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_c::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();

        let mut found = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "preproc_function_def" {
                let name = node
                    .child_by_field_name("name")
                    .and_then(|child| child.utf8_text(source.as_bytes()).ok())
                    .unwrap_or_default()
                    .to_string();
                found.push((name, TreeSitterAnalyzer::guard_of(node, source)));
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                stack.push(child);
            }
        }
        found.sort();
        found
    }

    #[test]
    fn each_arm_of_one_conditional_reads_as_its_own_configuration() {
        // The three arms of one `#if` are not three copies of one condition:
        // the second holds only where the first did not, and the third only
        // where neither did. An `#else` states nothing of its own.
        let mut guards: Vec<String> = guards_in(ARMS)
            .into_iter()
            .filter(|(name, _)| name == "pick")
            .filter_map(|(_, guard)| guard)
            .collect();
        guards.sort();
        let mut expected = vec![
            "(defined(CONFIG_A) || defined(CONFIG_B))".to_string(),
            "!(defined(CONFIG_A) || defined(CONFIG_B)) && defined(DEBUG)".to_string(),
            "!(defined(CONFIG_A) || defined(CONFIG_B)) && !defined(DEBUG)".to_string(),
        ];
        expected.sort();
        assert_eq!(guards, expected);
    }

    #[test]
    fn the_four_arms_of_cond_resched_read_as_four_configurations() {
        // `include/linux/sched.h`'s shape, and the motivating case: four
        // definitions of one name, one per configuration, of which the index
        // keeps `return 0;` -- so the three that do something, including the
        // route through `__cond_resched()` to `rcu_all_qs()`, are invisible.
        let sched = "#ifdef CONFIG_PREEMPT_DYNAMIC
             #if defined(CONFIG_HAVE_PREEMPT_DYNAMIC_CALL)
             #define _cond_resched(x) static_call_mod(cond_resched)(x)
             #elif defined(CONFIG_HAVE_PREEMPT_DYNAMIC_KEY)
             #define _cond_resched(x) dynamic_cond_resched(x)
             #endif
             #else
             #ifndef CONFIG_PREEMPTION
             #define _cond_resched(x) __cond_resched(x)
             #else
             #define _cond_resched(x) 0
             #endif
             #endif
";
        let mut guards: Vec<String> = guards_in(sched)
            .into_iter()
            .filter_map(|(name, guard)| (name == "_cond_resched").then_some(guard).flatten())
            .collect();
        guards.sort();
        let mut expected = vec![
            "defined(CONFIG_PREEMPT_DYNAMIC) && defined(CONFIG_HAVE_PREEMPT_DYNAMIC_CALL)"
                .to_string(),
            "defined(CONFIG_PREEMPT_DYNAMIC) && !defined(CONFIG_HAVE_PREEMPT_DYNAMIC_CALL) && \
             defined(CONFIG_HAVE_PREEMPT_DYNAMIC_KEY)"
                .replace("             ", "")
                .to_string(),
            "!defined(CONFIG_PREEMPT_DYNAMIC) && !defined(CONFIG_PREEMPTION)".to_string(),
            "!defined(CONFIG_PREEMPT_DYNAMIC) && defined(CONFIG_PREEMPTION)".to_string(),
        ];
        expected.sort();
        assert_eq!(guards.len(), 4, "{guards:?}");
        assert_eq!(guards, expected);
    }

    #[test]
    fn a_definition_no_conditional_holds_has_no_guard() {
        // Most definitions in a tree are this, and a guard on all of them
        // would make the column useless as a discriminator.
        let guards = guards_in(ARMS);
        assert_eq!(
            guards
                .iter()
                .find(|(name, _)| name == "unguarded")
                .map(|(_, guard)| guard.clone()),
            Some(None)
        );
    }

    #[test]
    fn ifndef_is_the_negation_and_nesting_reads_outermost_first() {
        let guards = guards_in(ARMS);
        let guard_of = |wanted: &str| {
            guards
                .iter()
                .find(|(name, _)| name == wanted)
                .and_then(|(_, guard)| guard.clone())
        };
        assert_eq!(guard_of("plain"), Some("!defined(HAVE_IT)".to_string()));
        assert_eq!(
            guard_of("nested"),
            Some("defined(CONFIG_OUTER) && defined(CONFIG_INNER)".to_string())
        );
    }

    #[test]
    fn an_arm_reads_the_same_however_the_file_wraps_it() {
        // Kernel headers wrap long conditions over a continuation, and two
        // definitions under the same arm have to compare equal whether or
        // not the file wrapped it.
        let wrapped = "#if defined(CONFIG_DYNAMIC_DEBUG) || \\\n\
             \t(defined(CONFIG_DYNAMIC_DEBUG_CORE) && defined(DYNAMIC_DEBUG_MODULE))\n\
             #define wrapped(x) x\n\
             #endif\n";
        let inline = "#if defined(CONFIG_DYNAMIC_DEBUG) || (defined(CONFIG_DYNAMIC_DEBUG_CORE) && defined(DYNAMIC_DEBUG_MODULE))\n\
             #define wrapped(x) x\n\
             #endif\n";
        assert_eq!(guards_in(wrapped), guards_in(inline));
    }

    #[test]
    fn an_outer_disjunction_stays_whole_under_an_inner_arm() {
        // `&&` binds tighter than `||`: joined bare, the outer arm's
        // disjunction would absorb the inner condition into its second half.
        let source = "#if !defined(CONFIG_PREEMPTION) || defined(CONFIG_PREEMPT_DYNAMIC)\n\
             #if defined(CONFIG_HAVE_PREEMPT_DYNAMIC_CALL)\n\
             #define inner(x) x\n\
             #endif\n\
             #define outer(x) x\n\
             #endif\n";
        assert_eq!(
            guards_in(source),
            vec![
                (
                    "inner".to_string(),
                    Some(
                        "(!defined(CONFIG_PREEMPTION) || defined(CONFIG_PREEMPT_DYNAMIC)) && \
                         defined(CONFIG_HAVE_PREEMPT_DYNAMIC_CALL)"
                            .to_string()
                    ),
                ),
                (
                    "outer".to_string(),
                    Some(
                        "(!defined(CONFIG_PREEMPTION) || defined(CONFIG_PREEMPT_DYNAMIC))"
                            .to_string()
                    ),
                ),
            ]
        );
    }

    /// A row of `_cond_resched` under `guard`, with a body of `body_len`.
    fn arm(guard: Option<&str>, body_len: usize) -> FunctionInfo {
        FunctionInfo {
            name: "_cond_resched".to_string(),
            file_path: "include/linux/sched.h".to_string(),
            git_file_hash: "abc".to_string(),
            line_start: 1,
            line_end: 2,
            return_type: "void".to_string(),
            parameters: Vec::new(),
            body: "x".repeat(body_len),
            calls: None,
            types: None,
            guard: guard.map(str::to_string),
            qualifier: None,
            is_static: false,
            is_virtual: false,
            method_qualifiers: None,
        }
    }

    #[test]
    fn each_arm_survives_with_its_own_guard() {
        // Three arms of one name are three definitions: none of them is
        // collapsed into another, whatever their bodies.
        let analyzer = TreeSitterAnalyzer::new().unwrap();
        let rows = analyzer.deduplicate_functions_within_file(
            vec![
                arm(Some("defined(CONFIG_A)"), 100),
                arm(Some("!defined(CONFIG_A) && defined(CONFIG_B)"), 50),
                arm(Some("!defined(CONFIG_A) && !defined(CONFIG_B)"), 60),
            ],
            Language::C,
        );
        let mut guards: Vec<Option<String>> = rows.into_iter().map(|row| row.guard).collect();
        guards.sort();
        assert_eq!(
            guards,
            vec![
                Some("!defined(CONFIG_A) && !defined(CONFIG_B)".to_string()),
                Some("!defined(CONFIG_A) && defined(CONFIG_B)".to_string()),
                Some("defined(CONFIG_A)".to_string()),
            ]
        );
    }

    #[test]
    fn within_one_arm_the_old_preference_still_decides() {
        // The key changed which rows are distinct, not which row wins a
        // genuine tie: two definitions under one arm still collapse to the
        // longer one, and file scope is an arm of its own.
        let analyzer = TreeSitterAnalyzer::new().unwrap();
        let mut rows = analyzer.deduplicate_functions_within_file(
            vec![
                arm(Some("defined(CONFIG_A)"), 10),
                arm(Some("defined(CONFIG_A)"), 30),
                arm(None, 5),
                arm(None, 20),
            ],
            Language::C,
        );
        rows.sort_by_key(|row| row.body.len());
        let kept: Vec<(Option<&str>, usize)> = rows
            .iter()
            .map(|row| (row.guard.as_deref(), row.body.len()))
            .collect();
        assert_eq!(kept, vec![(None, 20), (Some("defined(CONFIG_A)"), 30)]);
    }

    /// `include/linux/sched.h`, the four `_cond_resched()` arms verbatim.
    const COND_RESCHED: &str =
        "#if !defined(CONFIG_PREEMPTION) || defined(CONFIG_PREEMPT_DYNAMIC)\n\
         extern int __cond_resched(void);\n\
         \n\
         #if defined(CONFIG_PREEMPT_DYNAMIC) && defined(CONFIG_HAVE_PREEMPT_DYNAMIC_CALL)\n\
         \n\
         DECLARE_STATIC_CALL(cond_resched, __cond_resched);\n\
         \n\
         static __always_inline int _cond_resched(void)\n\
         {\n\
         \treturn static_call_mod(cond_resched)();\n\
         }\n\
         \n\
         #elif defined(CONFIG_PREEMPT_DYNAMIC) && defined(CONFIG_HAVE_PREEMPT_DYNAMIC_KEY)\n\
         \n\
         extern int dynamic_cond_resched(void);\n\
         \n\
         static __always_inline int _cond_resched(void)\n\
         {\n\
         \treturn dynamic_cond_resched();\n\
         }\n\
         \n\
         #else /* !CONFIG_PREEMPTION */\n\
         \n\
         static inline int _cond_resched(void)\n\
         {\n\
         \treturn __cond_resched();\n\
         }\n\
         \n\
         #endif /* PREEMPT_DYNAMIC && CONFIG_HAVE_PREEMPT_DYNAMIC_CALL */\n\
         \n\
         #else /* CONFIG_PREEMPTION && !CONFIG_PREEMPT_DYNAMIC */\n\
         \n\
         static inline int _cond_resched(void)\n\
         {\n\
         \treturn 0;\n\
         }\n\
         \n\
         #endif /* !CONFIG_PREEMPTION || CONFIG_PREEMPT_DYNAMIC */\n";

    /// `include/linux/dev_printk.h`, the three `dev_dbg()` arms verbatim.
    const DEV_DBG: &str = "#if defined(CONFIG_DYNAMIC_DEBUG) || \\\n\
         \t(defined(CONFIG_DYNAMIC_DEBUG_CORE) && defined(DYNAMIC_DEBUG_MODULE))\n\
         #define dev_dbg(dev, fmt, ...)\t\t\t\t\t\t\\\n\
         \tdynamic_dev_dbg(dev, dev_fmt(fmt), ##__VA_ARGS__)\n\
         #elif defined(DEBUG)\n\
         #define dev_dbg(dev, fmt, ...)\t\t\t\t\t\t\\\n\
         \tdev_printk(KERN_DEBUG, dev, dev_fmt(fmt), ##__VA_ARGS__)\n\
         #else\n\
         #define dev_dbg(dev, fmt, ...)\t\t\t\t\t\t\\\n\
         \tdev_no_printk(KERN_DEBUG, dev, dev_fmt(fmt), ##__VA_ARGS__)\n\
         #endif\n";

    /// Every row the file analysis keeps for `name`, functions and macros
    /// alike, ordered by line.
    fn kept_definitions(source: &str, path: &str, name: &str) -> Vec<FunctionInfo> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
            .unwrap();
        let mut rows: Vec<FunctionInfo> = analysis
            .functions
            .into_iter()
            .chain(analysis.macros)
            .filter(|row| row.name == name)
            .collect();
        rows.sort_by_key(|row| row.line_start);
        rows
    }

    /// What each kept row of `name` does and under which arm, by line.
    fn arms_of(source: &str, path: &str, name: &str) -> Vec<(Option<String>, String)> {
        kept_definitions(source, path, name)
            .into_iter()
            .map(|row| (row.guard, row.body))
            .collect()
    }

    #[test]
    fn cond_resched_keeps_all_four_arms() {
        // The case this exists for: all four arms are indexed, each under
        // its own configuration, so the route through `__cond_resched()` is
        // there to follow instead of a clean dead end at `return 0;`.
        let arms = arms_of(COND_RESCHED, "include/linux/sched.h", "_cond_resched");
        let outer = "(!defined(CONFIG_PREEMPTION) || defined(CONFIG_PREEMPT_DYNAMIC))";
        let call = "defined(CONFIG_PREEMPT_DYNAMIC) && defined(CONFIG_HAVE_PREEMPT_DYNAMIC_CALL)";
        let key = "defined(CONFIG_PREEMPT_DYNAMIC) && defined(CONFIG_HAVE_PREEMPT_DYNAMIC_KEY)";
        let expected = [
            (
                format!("{outer} && ({call})"),
                "static_call_mod(cond_resched)",
            ),
            (
                format!("{outer} && !({call}) && ({key})"),
                "dynamic_cond_resched()",
            ),
            (
                format!("{outer} && !({call}) && !({key})"),
                "__cond_resched()",
            ),
            (format!("!{outer}"), "return 0;"),
        ];
        assert_eq!(arms.len(), expected.len(), "{arms:#?}");
        for ((guard, body), (want_guard, want_body)) in arms.iter().zip(expected.iter()) {
            assert_eq!(guard.as_deref(), Some(want_guard.as_str()), "{arms:#?}");
            assert!(body.contains(want_body), "{body}");
        }
    }

    #[test]
    fn dev_dbg_keeps_the_dynamic_debug_arm() {
        // Swallowed-directive recovery pointed 16,125 call sites at `dev_dbg`, and the row they reached
        // was the `#else` arm. Every arm is now there, the one a
        // CONFIG_DYNAMIC_DEBUG build uses included.
        let arms = arms_of(DEV_DBG, "include/linux/dev_printk.h", "dev_dbg");
        let bodies: Vec<&str> = arms.iter().map(|(_, body)| body.as_str()).collect();
        assert_eq!(arms.len(), 3, "{arms:#?}");
        assert!(bodies[0].contains("dynamic_dev_dbg("), "{bodies:#?}");
        assert!(bodies[1].contains("dev_printk("), "{bodies:#?}");
        assert!(bodies[2].contains("dev_no_printk("), "{bodies:#?}");
        let guards: HashSet<&Option<String>> = arms.iter().map(|(guard, _)| guard).collect();
        assert_eq!(guards.len(), 3, "{arms:#?}");
    }

    #[test]
    fn a_macro_redefined_under_one_arm_stays_one_row() {
        // `arch/x86/kernel/cpu/bugs.c` redefines `pr_fmt` 19 times at file
        // scope, one per section. Those share an arm, so they are not
        // configurations and must stay collapsed: that is a different defect
        // from the one keying on the arm fixes.
        let source = "#undef pr_fmt\n\
             #define pr_fmt(fmt)\t\"mitigations: \" fmt\n\
             \n\
             #undef pr_fmt\n\
             #define pr_fmt(fmt)\t\"MDS: \" fmt\n\
             \n\
             #undef pr_fmt\n\
             #define pr_fmt(fmt)\t\"Spectre V1 : \" fmt\n";
        let arms = arms_of(source, "arch/x86/kernel/cpu/bugs.c", "pr_fmt");
        assert_eq!(arms.len(), 1, "{arms:#?}");
        assert_eq!(arms[0].0, None);
    }

    #[test]
    fn a_declaration_and_its_definition_under_one_arm_are_one_row() {
        // The declaration sits under the same `#ifdef` as the definition.
        // Read as file scope, it would be an arm of its own and survive
        // beside the definition as a second, bodiless configuration.
        let source = "#ifdef CONFIG_X\n\
             static int foo(int x);\n\
             static int foo(int x) { return x; }\n\
             #endif\n";
        let arms = arms_of(source, "fixture.c", "foo");
        assert_eq!(arms.len(), 1, "{arms:#?}");
        assert_eq!(arms[0].0.as_deref(), Some("defined(CONFIG_X)"));
        assert!(arms[0].1.contains("return x;"), "{arms:#?}");
    }

    #[test]
    fn each_arm_of_a_macro_opened_function_is_kept() {
        // A function a macro opens is found after the query's own, and was
        // skipped when the name was already taken -- by its other arm.
        let source = "#if A\n\
             SYSCALL_DEFINE1(foo, int, x) { return one(); }\n\
             #else\n\
             SYSCALL_DEFINE1(foo, int, x) { return two(); }\n\
             #endif\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("fixture.c"), "testhash", None)
            .unwrap();
        let bodies: Vec<(Option<String>, String)> = analysis
            .functions
            .into_iter()
            .filter(|row| row.name.ends_with("foo"))
            .map(|row| (row.guard, row.body))
            .collect();
        assert_eq!(bodies.len(), 2, "{bodies:#?}");
        assert!(bodies
            .iter()
            .any(|(guard, body)| guard.as_deref() == Some("A") && body.contains("one()")));
        assert!(bodies
            .iter()
            .any(|(guard, body)| guard.as_deref() == Some("!A") && body.contains("two()")));
    }

    #[test]
    fn a_condition_is_kept_whole_whatever_it_contains() {
        // A parenthesis in a character constant or a comment cannot be
        // allowed to decide where a condition ends.
        let quoted = "#if '(' == 40 || defined(A)\n\
             #if defined(INNER)\n\
             #define hit(x) x\n\
             #endif\n\
             #endif\n";
        assert_eq!(
            guards_in(quoted),
            vec![(
                "hit".to_string(),
                Some("('(' == 40 || defined(A)) && defined(INNER)".to_string())
            )]
        );
        let commented = "#if (A /* ( */) || (B /* ) */)\n\
             #if C\n\
             #define hit(x) x\n\
             #endif\n\
             #endif\n";
        assert_eq!(
            guards_in(commented),
            vec![("hit".to_string(), Some("((A ) || (B )) && C".to_string()))]
        );
        let quoted_groups = "#if (A == '(') || (B == ')')\n\
             #if C\n\
             #define hit(x) x\n\
             #endif\n\
             #endif\n";
        assert_eq!(
            guards_in(quoted_groups),
            vec![(
                "hit".to_string(),
                Some("((A == '(') || (B == ')')) && C".to_string())
            )]
        );
        let spliced = "#if A\\\n|| B\n\
             #if C\n\
             #define hit(x) x\n\
             #endif\n\
             #endif\n";
        assert_eq!(
            guards_in(spliced),
            vec![("hit".to_string(), Some("(A|| B) && C".to_string()))]
        );
    }

    #[test]
    fn negating_two_groups_does_not_strip_their_parentheses() {
        // `!(A) && (B)` opens with `!(` and closes with `)` but is two
        // groups; its `#else` is the negation of all of it.
        let source = "#if !(A) && (B)\n\
             #define pick(x) one(x)\n\
             #else\n\
             #define pick(x) two(x)\n\
             #endif\n";
        let mut guards: Vec<String> = guards_in(source)
            .into_iter()
            .filter_map(|(_, guard)| guard)
            .collect();
        guards.sort();
        assert_eq!(
            guards,
            vec!["!(!(A) && (B))".to_string(), "(!(A) && (B))".to_string()]
        );
    }

    #[test]
    fn a_header_include_guard_is_not_part_of_any_guard() {
        // Every definition in a header sits under its include guard. Carried
        // into the guard it is noise on every row, and it would make two
        // independent `#if`s look as if they shared a conditional.
        let source = "#ifndef _LINUX_THING_H\n\
             #define _LINUX_THING_H\n\
             #define plain(x) x\n\
             #ifdef CONFIG_A\n\
             #define armed(x) x\n\
             #endif\n\
             #endif /* _LINUX_THING_H */\n";
        assert_eq!(
            guards_in(source),
            vec![
                ("armed".to_string(), Some("defined(CONFIG_A)".to_string())),
                ("plain".to_string(), None),
            ]
        );
        // An #ifndef that does not define its own name is a real condition.
        let fallback = "#ifndef pr_fmt\n\
             #define other(x) x\n\
             #endif\n";
        assert_eq!(
            guards_in(fallback),
            vec![("other".to_string(), Some("!defined(pr_fmt)".to_string()))]
        );
    }

    #[test]
    fn an_ifndef_with_an_else_is_a_real_condition() {
        // Not an include guard: it picks between two definitions, and
        // dropping it would collapse them into one.
        let source = "#ifndef MODE\n\
             #define MODE\n\
             #define pick(x) one(x)\n\
             #else\n\
             #define pick(x) two(x)\n\
             #endif\n";
        assert_eq!(
            guards_in(source),
            vec![
                ("pick".to_string(), Some("!defined(MODE)".to_string())),
                ("pick".to_string(), Some("defined(MODE)".to_string())),
            ]
        );
    }

    #[test]
    fn extracts_c_and_cpp_static_linkage_accurately() {
        let c_source = "static int plain_static(void) { return 1; }\n\
             static inline void inline_static(void) {}\n\
             static __always_inline int kernel_static(void) { return 2; }\n\
             __maybe_unused static int leading_attr_static(void) { return 3; }\n\
             static __attribute__((noinline)) void gnu_attr_static(void) {}\n\
             static int __init kernel_init_static(void) { return 0; }\n\
             static void __exit kernel_exit_static(void) {}\n\
             static noinline_for_stack int kernel_noinline_static(void) { return 4; }\n\
             static void forward_static(void);\n\
             void forward_static(void) {}\n\
             int extern_with_local_static(void) { static int count = 0; return ++count; }\n\
             /* static */ int commented_extern(void) { return 0; }\n\
             void array_param_extern(int dst[static 10]) { (void)dst; }\n\
             static bad_syntax_decl = = ;\n\
             int after_error_extern(void) { return 5; }\n\
             #ifdef CONFIG_A\n\
             static int guarded_decl_static(void);\n\
             #else\n\
             static int guarded_decl_static(void);\n\
             #endif\n\
             int guarded_decl_static(void) { return 6; }\n\
             #ifdef CONFIG_A\n\
             static int mixed_decl(void);\n\
             #else\n\
             extern int mixed_decl(void);\n\
             #endif\n\
             int mixed_decl(void) { return 7; }\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(c_source, Path::new("sample.c"), "h1", None)
            .unwrap();
        let is_static_of = |name: &str| {
            analysis
                .functions
                .iter()
                .find(|f| {
                    f.name == name
                        && crate::types::row_defines_the_function(&f.return_type, &f.body)
                })
                .unwrap_or_else(|| panic!("missing definition for {name}"))
                .is_static
        };
        assert!(is_static_of("plain_static"));
        assert!(is_static_of("inline_static"));
        assert!(is_static_of("kernel_static"));
        assert!(is_static_of("leading_attr_static"));
        assert!(is_static_of("gnu_attr_static"));
        assert!(is_static_of("kernel_init_static"));
        assert!(is_static_of("kernel_exit_static"));
        assert!(is_static_of("kernel_noinline_static"));
        assert!(is_static_of("forward_static"));
        assert!(is_static_of("guarded_decl_static"));
        assert!(!is_static_of("mixed_decl"));
        assert!(!is_static_of("extern_with_local_static"));
        assert!(!is_static_of("commented_extern"));
        assert!(!is_static_of("array_param_extern"));
        assert!(!is_static_of("after_error_extern"));

        let cpp_source = "class Widget {\n\
             public:\n\
                 static int create() { return 1; }\n\
             };\n\
             static int file_local() { return 2; }\n\
             static int cpp_fwd(int x);\n\
             int cpp_fwd(int x) { return x; }\n\
             int cpp_fwd(double x) { return (int)x; }\n\
             namespace detail {\n\
                 static int ns_local() { return 3; }\n\
             }\n\
             namespace {\n\
                 int anon_ns_fn() { return 4; }\n\
             }\n";
        let cpp = analyzer
            .analyze_source_with_metadata(cpp_source, Path::new("widget.cpp"), "h2", None)
            .unwrap();
        let create = cpp.functions.iter().find(|f| f.name == "create").unwrap();
        assert!(!create.is_static);
        let file_local = cpp
            .functions
            .iter()
            .find(|f| f.name == "file_local")
            .unwrap();
        assert!(file_local.is_static);
        let cpp_fwd_int = cpp
            .functions
            .iter()
            .find(|f| {
                f.name == "cpp_fwd" && f.parameters.iter().any(|p| p.type_name.contains("int"))
            })
            .unwrap();
        assert!(cpp_fwd_int.is_static);
        let cpp_fwd_double = cpp
            .functions
            .iter()
            .find(|f| {
                f.name == "cpp_fwd" && f.parameters.iter().any(|p| p.type_name.contains("double"))
            })
            .unwrap();
        assert!(!cpp_fwd_double.is_static);
        let ns_local = cpp.functions.iter().find(|f| f.name == "ns_local").unwrap();
        assert!(ns_local.is_static);
        let anon_ns = cpp
            .functions
            .iter()
            .find(|f| f.name == "anon_ns_fn")
            .unwrap();
        assert!(anon_ns.is_static);
    }

    #[test]
    fn extracts_preproc_includes_and_records_computed_and_guarded_flags() {
        let source = "#ifndef _XFS_ITEM_H\n\
             #define _XFS_ITEM_H\n\
             /* #include \"in_comment.h\" */\n\
             // #include <in_line_comment.h>\n\
             #include \"xfs.h\" /* trailing comment */\n\
             #include <linux/types.h> // trailing line comment\n\
             #ifdef CONFIG_A\n\
             #include \"cond_a.h\"\n\
             #else\n\
             #include \"cond_b.h\"\n\
             #endif\n\
             #  include_next <asm/pgtable.h> /* fallback */\n\
             #include_next \"local_next.h\"\n\
             #include COMPUTED_HEADER\n\
             const char *s = \"#include \\\"in_string.h\\\"\";\n\
             #endif\n";
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("fs/xfs/item.h"), "h3", None)
            .unwrap();
        let got: Vec<(&str, bool, bool, bool, bool)> = analysis
            .includes
            .iter()
            .map(|i| {
                (
                    i.target.as_str(),
                    i.is_system,
                    i.is_next,
                    i.is_computed,
                    i.is_guarded,
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("xfs.h", false, false, false, false),
                ("linux/types.h", true, false, false, false),
                ("cond_a.h", false, false, false, true),
                ("cond_b.h", false, false, false, true),
                ("asm/pgtable.h", true, true, false, false),
                ("local_next.h", false, true, false, false),
                ("COMPUTED_HEADER", false, false, true, false),
            ]
        );
    }

    #[test]
    fn an_if_not_defined_include_guard_is_recognized_and_a_partial_one_is_not() {
        let whole = "/* header */\n\
             #if !defined(_ASM_THING_H)\n\
             #define _ASM_THING_H\n\
             #define plain(x) x\n\
             #endif\n";
        assert_eq!(guards_in(whole), vec![("plain".to_string(), None)]);
        // Something after the wrapper: not the whole file, so a condition.
        let partial = "#ifndef ONCE\n\
             #define ONCE\n\
             #define inside(x) x\n\
             #endif\n\
             #define outside(x) x\n";
        assert_eq!(
            guards_in(partial),
            vec![
                ("inside".to_string(), Some("!defined(ONCE)".to_string())),
                ("outside".to_string(), None),
            ]
        );
    }
}

#[cfg(test)]
mod data_access_tests {
    use super::*;
    use crate::types::AccessKind;

    fn accesses_of(source: &str) -> Vec<DataAccess> {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let analysis = analyzer
            .analyze_source_with_metadata(source, Path::new("test.c"), "testhash", None)
            .unwrap();
        analysis.data_accesses
    }

    fn by_name(accesses: &[DataAccess], name: &str) -> Vec<(AccessKind, u32, String)> {
        accesses
            .iter()
            .filter(|a| a.name == name)
            .map(|a| (a.access, a.line, a.caller_name.clone()))
            .collect()
    }

    #[test]
    fn read_write_addr_classify() {
        let accesses = accesses_of(
            "struct s { int f; int g; int h; };\n\
             int go(struct s *s) {\n\
             \tint x = s->f;\n\
             \ts->g = x + 1;\n\
             \ttake(&s->h);\n\
             \treturn x;\n\
             }\n",
        );
        assert_eq!(
            by_name(&accesses, "f"),
            vec![(AccessKind::Read, 3, "go".to_string())]
        );
        assert_eq!(
            by_name(&accesses, "g"),
            vec![(AccessKind::Write, 4, "go".to_string())]
        );
        assert_eq!(
            by_name(&accesses, "h"),
            vec![(AccessKind::Addr, 5, "go".to_string())]
        );
    }

    #[test]
    fn nested_chain_writes_only_the_outermost() {
        // `s.f.g = x`: g is the assignment-left (write), f is read.
        let accesses = accesses_of(
            "struct in { int f; };\n\
             struct out { struct in s; int g; };\n\
             void go(struct out *o, int x) { o->s.f = x; o->s.f += x; }\n",
        );
        let writes: Vec<&str> = accesses
            .iter()
            .filter(|a| a.access == AccessKind::Write)
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(writes, vec!["f", "f"], "accesses: {accesses:?}");
        let reads: Vec<&str> = accesses
            .iter()
            .filter(|a| a.access == AccessKind::Read)
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(reads, vec!["s", "s"], "accesses: {accesses:?}");
    }

    #[test]
    fn same_field_twice_on_one_line_is_two_rows() {
        let accesses = accesses_of(
            "struct s { int x; };\n\
             void go(struct s *s) { s->x = s->x + 1; }\n",
        );
        assert_eq!(accesses.len(), 2, "accesses: {accesses:?}");
        assert_eq!(accesses[0].access, AccessKind::Write);
        assert_eq!(accesses[1].access, AccessKind::Read);
        assert_ne!(accesses[0].byte_start, accesses[1].byte_start);
    }

    #[test]
    fn same_name_nested_keeps_both_rows() {
        // `a->b->b`: inner and outer expressions share a start byte,
        // but the field identifiers do not -- expression-start keying
        // would merge these, identifier keying keeps both.
        let accesses = accesses_of(
            "struct in { int b; };\n\
             struct out { struct in b; };\n\
             int go(struct out *a) { return a->b.b; }\n",
        );
        assert_eq!(accesses.len(), 2, "accesses: {accesses:?}");
        assert_ne!(accesses[0].byte_start, accesses[1].byte_start);
        assert!(accesses.iter().all(|a| a.name == "b"));
    }

    #[test]
    fn address_taken_through_parens_is_addr() {
        let accesses = accesses_of(
            "struct s { int f; int g; };\n\
             void go(struct s *s) { take(&(s->f)); take(&s->g); }\n",
        );
        assert_eq!(
            by_name(&accesses, "f"),
            vec![(AccessKind::Addr, 2, "go".to_string())]
        );
        assert_eq!(
            by_name(&accesses, "g"),
            vec![(AccessKind::Addr, 2, "go".to_string())]
        );
    }

    #[test]
    fn dereference_of_field_value_is_read() {
        let accesses = accesses_of(
            "struct s { int *p; };\n\
             int go(struct s *s) { return *s->p; }\n",
        );
        assert_eq!(
            by_name(&accesses, "p"),
            vec![(AccessKind::Read, 2, "go".to_string())]
        );
    }

    #[test]
    fn increment_and_compound_assign_are_writes() {
        let accesses = accesses_of(
            "struct s { int f; int g; };\n\
             void go(struct s *s) { s->f++; ++s->g; }\n",
        );
        assert_eq!(
            by_name(&accesses, "f"),
            vec![(AccessKind::Write, 2, "go".to_string())]
        );
        assert_eq!(
            by_name(&accesses, "g"),
            vec![(AccessKind::Write, 2, "go".to_string())]
        );
    }

    #[test]
    fn sizeof_and_designator_and_offsetof_contribute_nothing() {
        let accesses = accesses_of(
            "#include <stddef.h>\n\
             struct s { int f; int g; int h; };\n\
             struct t { int f; };\n\
             static struct t zero = { .f = 1 };\n\
             int go(struct s *s) { return sizeof(s->g) + __builtin_offsetof(struct s, h); }\n",
        );
        assert!(accesses.is_empty(), "accesses: {accesses:?}");
    }

    #[test]
    fn member_call_records_a_read_overlap() {
        // `ops->read()` dispatches AND reads the member: both tables
        // record it, answering different questions.
        let accesses = accesses_of(
            "struct file;\n\
             struct ops { int (*read)(struct file *); };\n\
             int go(struct ops *o, struct file *f) { return o->read(f); }\n",
        );
        assert_eq!(
            by_name(&accesses, "read"),
            vec![(AccessKind::Read, 3, "go".to_string())]
        );
    }

    #[test]
    fn file_scope_access_belongs_to_no_function() {
        let accesses = accesses_of(
            "struct s { int f; };\n\
             struct s *saved;\n\
             struct s zero = { 0 };\n\
             void keep(struct s *s) { saved = s; }\n\
             int read_saved(void) { return saved->f; }\n",
        );
        // `saved = s` has no member access; `saved->f` belongs to read_saved.
        assert_eq!(
            by_name(&accesses, "f"),
            vec![(AccessKind::Read, 5, "read_saved".to_string())]
        );
    }

    #[test]
    fn plain_name_receiver_resolves_its_declaration() {
        let accesses = accesses_of(
            "struct s { int tag; };\n\
             int go(struct s *dev) { return dev->tag; }\n",
        );
        assert_eq!(accesses.len(), 1);
        // Bare struct name, the `declared_types_in` convention shared
        // with dispatch receiver types (no `struct`/pointer decoration).
        assert_eq!(accesses[0].container_type.as_deref(), Some("s"));
    }

    #[test]
    fn chained_receiver_records_base_and_path() {
        let accesses = accesses_of(
            "struct in { int tag; };\n\
             struct out { struct in *priv; };\n\
             int go(struct out *dev) { return dev->priv->tag; }\n",
        );
        let tag: Vec<&DataAccess> = accesses.iter().filter(|a| a.name == "tag").collect();
        assert_eq!(tag.len(), 1);
        assert_eq!(tag[0].container_base_type.as_deref(), Some("out"));
        assert_eq!(tag[0].container_field.as_deref(), Some("priv"));
    }
}

#[cfg(test)]
mod kernel_launch_tests {
    use super::*;

    fn analyze(source: &str, path: &str) -> FileAnalysis {
        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        analyzer
            .analyze_source_with_metadata(source, Path::new(path), "testhash", None)
            .unwrap()
    }

    /// The callees of one function, sorted.
    fn callees(analysis: &FileAnalysis, function: &str) -> Vec<String> {
        let found = analysis
            .functions
            .iter()
            .find(|f| f.name == function)
            .unwrap_or_else(|| panic!("no {function}: {:?}", analysis.functions));
        let mut names: Vec<String> = found
            .calls
            .iter()
            .flatten()
            .map(|edge| edge.callee().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_hip_launch_calls_the_kernel_it_names() {
        let analysis = analyze(
            "void plain(float *y) { hipLaunchKernelGGL(k_plain, dim3(1), dim3(64), 0, 0, y); }\n\
             void args(float *y) { hipLaunchKernelGGL(k_args<float, 4>, dim3(1), dim3(64), 0, 0, y); }\n\
             void paren(float *y) { hipLaunchKernelGGL((k_paren<float, 4>), dim3(1), dim3(64), 0, 0, y); }\n\
             void named(float *y) { hipLaunchKernelGGL(HIP_KERNEL_NAME(k_named<float, 4>), dim3(1), dim3(64), 0, 0, y); }\n\
             void scoped(float *y) { hipLaunchKernelGGL(ns::k_scoped<float>, dim3(1), dim3(64), 0, 0, y); }\n\
             void either(bool c, float *y) { hipLaunchKernelGGL(c ? k_a<1> : k_b<2>, dim3(1), dim3(64), 0, 0, y); }\n",
            "launch.hip",
        );
        let launch = |kernel: &str| -> Vec<String> {
            let mut names = vec![
                "dim3".to_string(),
                "hipLaunchKernelGGL".to_string(),
                kernel.to_string(),
            ];
            names.sort();
            names
        };
        assert_eq!(callees(&analysis, "plain"), launch("k_plain"));
        assert_eq!(callees(&analysis, "args"), launch("k_args"));
        assert_eq!(callees(&analysis, "paren"), launch("k_paren"));
        let mut named = launch("k_named");
        named.insert(0, "HIP_KERNEL_NAME".to_string());
        assert_eq!(callees(&analysis, "named"), named);
        assert_eq!(callees(&analysis, "scoped"), launch("ns::k_scoped"));
        let mut either = launch("k_a");
        either.push("k_b".to_string());
        either.sort();
        assert_eq!(callees(&analysis, "either"), either);
        // The kernel is a call, so it is not also a handover.
        assert!(
            analysis.argument_functions.is_empty(),
            "{:?}",
            analysis.argument_functions
        );
    }

    #[test]
    fn a_triple_chevron_launch_calls_the_kernel_it_names() {
        let analysis = analyze(
            "void plain(float *y) { k_plain<<<1, 32>>>(y); }\n\
             void args(float *y, hipStream_t st) { k_args<float, 4><<<dim3(2), 64, 0, st>>>(y); }\n\
             void scoped(float *y) { ns::k_scoped<float><<<1, 32>>>(y); }\n\
             void either(bool c, float *y) { (c ? k_a<1> : k_b<2>)<<<1, 32>>>(y); }\n\
             void bare() { k_bare<<<1, 1>>>(); }\n",
            "launch.cu",
        );
        assert_eq!(callees(&analysis, "plain"), ["k_plain"]);
        assert_eq!(callees(&analysis, "args"), ["dim3", "k_args"]);
        assert_eq!(callees(&analysis, "scoped"), ["ns::k_scoped"]);
        assert_eq!(callees(&analysis, "either"), ["k_a", "k_b"]);
        assert_eq!(callees(&analysis, "bare"), ["k_bare"]);
    }

    #[test]
    fn a_kernel_held_in_a_value_records_no_call() {
        // A lambda parameter or a local holds whatever kernel it was
        // given; the launch names no function, so nothing is recorded.
        let analysis = analyze(
            "void run(float *y)\n\
             {\n\
             \tauto launch = [&](auto kern) { hipLaunchKernelGGL(kern, dim3(1), dim3(64), 0, 0, y); };\n\
             \tauto k = k_plain;\n\
             \tk<<<1, 32>>>(y);\n\
             }\n",
            "launch.hip",
        );
        let found = callees(&analysis, "run");
        assert!(
            !found.iter().any(|name| name == "kern" || name == "k"),
            "{found:?}"
        );
        assert!(
            found.iter().any(|name| name == "hipLaunchKernelGGL"),
            "{found:?}"
        );
    }

    #[test]
    fn a_launched_kernel_is_not_also_handed_over() {
        // `HIP_KERNEL_NAME(k)` is a call that hands it `k`; the launch
        // looks through it, and through parentheses and `?:` around it,
        // to the kernel it runs. That kernel is a call only. The same
        // kernel handed to some other call is still a handover.
        let analysis = analyze(
            "void named(float *y) { hipLaunchKernelGGL(HIP_KERNEL_NAME(k_named), dim3(1), dim3(64), 0, 0, y); }\n\
             void scoped(float *y) { hipLaunchKernelGGL(HIP_KERNEL_NAME(ns::k_scoped), dim3(1), dim3(64), 0, 0, y); }\n\
             void paren(float *y) { hipLaunchKernelGGL((HIP_KERNEL_NAME(k_paren)), dim3(1), dim3(64), 0, 0, y); }\n\
             void either(bool c, float *y) { hipLaunchKernelGGL(c ? HIP_KERNEL_NAME(k_a) : (k_b), dim3(1), dim3(64), 0, 0, y); }\n\
             void chevron(float *y) { HIP_KERNEL_NAME(k_chevron)<<<1, 32>>>(y); }\n\
             void handed(float *y) { hipLaunchKernelGGL(HIP_KERNEL_NAME(k_handed), dim3(1), dim3(64), 0, 0, y); enqueue(k_handed, y); }\n",
            "launch.hip",
        );
        for (function, kernel) in [
            ("named", "k_named"),
            ("scoped", "ns::k_scoped"),
            ("paren", "k_paren"),
            ("either", "k_a"),
            ("either", "k_b"),
            ("chevron", "k_chevron"),
            ("handed", "k_handed"),
        ] {
            let found = callees(&analysis, function);
            assert!(
                found.iter().any(|name| name == kernel),
                "{function}: {found:?}"
            );
        }
        let handed: Vec<(&str, &str)> = analysis
            .argument_functions
            .iter()
            .map(|row| (row.callee.as_str(), row.target.as_str()))
            .collect();
        assert_eq!(handed, [("enqueue", "k_handed")]);
    }

    #[test]
    fn a_shift_or_another_call_is_not_a_launch() {
        // A shift of a template's value and a kernel handed to some other
        // call name no launch: the first records nothing, the second the
        // handover it always did.
        let analysis = analyze(
            "int shift(int a) { return a << width<int>; }\n\
             void other(float *y) { enqueue(k_plain, y); }\n",
            "launch.hip",
        );
        assert!(callees(&analysis, "shift").is_empty());
        assert_eq!(callees(&analysis, "other"), ["enqueue"]);
        assert!(
            analysis
                .argument_functions
                .iter()
                .any(|row| row.callee == "enqueue" && row.target == "k_plain"),
            "{:?}",
            analysis.argument_functions
        );
    }

    #[test]
    fn a_launch_read_as_c_keeps_its_handover() {
        // Launches are read in C++ only: a file (or a macro body) read
        // as C records the handover, as before.
        let analysis = analyze(
            "void plain(float *y) { hipLaunchKernelGGL(k_plain, dim3(1), dim3(64), 0, 0, y); }\n",
            "launch.c",
        );
        assert_eq!(callees(&analysis, "plain"), ["dim3", "hipLaunchKernelGGL"]);
        assert!(
            analysis
                .argument_functions
                .iter()
                .any(|row| row.callee == "hipLaunchKernelGGL" && row.target == "k_plain"),
            "{:?}",
            analysis.argument_functions
        );
    }

    #[test]
    fn a_launch_in_a_cpp_header_calls_the_kernel() {
        // A `.h` whose code uses C++ is read as C++, so its launches are
        // calls, as in a `.hip` file. A `.h` that stays C keeps the
        // handover, as a `.c` file does.
        let analysis = analyze(
            "#pragma once\n\
             namespace rad {\n\
             template <int N> void chevron(float *y) { k_chevron<N><<<1, 32>>>(y); }\n\
             inline void hip(float *y) { hipLaunchKernelGGL(k_hip, dim3(1), dim3(64), 0, 0, y); }\n\
             }\n",
            "launch.h",
        );
        assert_eq!(callees(&analysis, "chevron"), ["k_chevron"]);
        assert_eq!(
            callees(&analysis, "hip"),
            ["dim3", "hipLaunchKernelGGL", "k_hip"]
        );
        assert!(
            analysis.argument_functions.is_empty(),
            "{:?}",
            analysis.argument_functions
        );

        let analysis = analyze(
            "static inline void plain(float *y) { hipLaunchKernelGGL(k_plain, dim3(1), dim3(64), 0, 0, y); }\n",
            "launch.h",
        );
        assert_eq!(callees(&analysis, "plain"), ["dim3", "hipLaunchKernelGGL"]);
        assert!(
            analysis
                .argument_functions
                .iter()
                .any(|row| row.callee == "hipLaunchKernelGGL" && row.target == "k_plain"),
            "{:?}",
            analysis.argument_functions
        );
    }
}
