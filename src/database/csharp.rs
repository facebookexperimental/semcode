// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the C# types of a tree say about a name written in one of its files,
//! and which definitions a call then reaches.

use crate::csharp::{declared_path, is_plain_name, Walk, CALL_MARK, TYPE_PATH, UNPLACED};
use crate::types::{
    qualified_name, qualifier_matches_path, split_callee_edge, BaseClass, DispatchSite,
    FunctionInfo, ReceiverForm, TypeInfo,
};
use std::collections::{BTreeSet, HashMap};

/// The C# types of one revision, by the names their files give them.
#[derive(Debug, Default)]
pub(crate) struct Types {
    by_name: HashMap<String, Vec<Declared>>,
    /// The types a file declares.
    by_file: HashMap<String, Vec<String>>,
    /// By name, the owner of each method read so far and what it returns.
    methods: HashMap<String, Vec<(String, String)>>,
    /// What each type derives from, in the order it is written.
    bases: HashMap<String, Vec<String>>,
    /// What derives from each type, by the last name of the type and with
    /// the path the base list gives it.
    derived: HashMap<String, Vec<(String, String)>>,
}

/// A type: the parts of a partial one are one type.
#[derive(Debug)]
struct Declared {
    path: String,
    /// The name of each field and property, and the type it is given.
    members: Vec<(String, String)>,
}

impl Types {
    pub(crate) fn new(rows: Vec<TypeInfo>) -> Self {
        let mut found = Types::default();
        for row in rows {
            let path = qualified_name(&row.name, row.qualifier.as_deref());
            found
                .by_file
                .entry(row.file_path)
                .or_default()
                .push(path.clone());
            let named = found.by_name.entry(row.name).or_default();
            let at = named
                .iter()
                .position(|known| known.path == path)
                .unwrap_or_else(|| {
                    named.push(Declared {
                        path,
                        members: Vec::new(),
                    });
                    named.len() - 1
                });
            named[at].members.extend(
                row.members
                    .into_iter()
                    .map(|field| (field.name, field.type_name)),
            );
        }
        found
    }

    /// The types a file declares: the scopes its code is written in.
    fn of_file(&self, file: &str) -> &[String] {
        self.by_file.get(file).map_or(&[], Vec::as_slice)
    }

    /// The types a path can name where it is written inside `scopes`.
    ///
    /// Two projects of one tree often hold a type of the same name, and C#
    /// takes the one in the nearest namespace around the code. Where none
    /// is, a `using` decides, which is not in the index: every candidate is
    /// returned.
    fn find(&self, path: &str, scopes: &[String]) -> Vec<&Declared> {
        let name = last_name(path);
        let mut found: Vec<(&Declared, Option<usize>)> = self
            .by_name
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|ty| {
                let around = ty.path.strip_suffix(path)?;
                let around = match around.strip_suffix("::") {
                    Some(namespace) => namespace,
                    None if around.is_empty() => "",
                    None => return None,
                };
                let encloses = scopes.iter().any(|scope| {
                    around.is_empty()
                        || scope
                            .strip_prefix(around)
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
                });
                Some((ty, encloses.then_some(around.len())))
            })
            .collect();
        if let Some(nearest) = found.iter().map(|(_, near)| *near).max().flatten() {
            found.retain(|(_, near)| *near == Some(nearest));
        }
        found.into_iter().map(|(ty, _)| ty).collect()
    }

    /// The full path of the type a path names, the path itself where the
    /// index has no such type, and `None` where it could be several.
    pub(crate) fn place(&self, path: &str, scopes: &[String]) -> Option<String> {
        match self.find(path, scopes).as_slice() {
            [] => Some(path.to_string()),
            [only] => Some(only.path.clone()),
            _ => None,
        }
    }

    /// Add the base lists. A base is written as a name, `IStore`: it is the
    /// type that name means where the class is.
    pub(crate) fn add_bases(&mut self, mut rows: Vec<BaseClass>) {
        rows.retain(|row| row.file_path.ends_with(".cs"));
        rows.sort_by(|a, b| {
            (&a.child, &a.file_path, a.ordinal).cmp(&(&b.child, &b.file_path, b.ordinal))
        });
        for row in rows {
            let scope = [row.child];
            let bases: Vec<String> = match self.find(&row.base, &scope).as_slice() {
                [] => vec![row.base],
                // Which one a `using` says; a call through any may be meant.
                several => several.iter().map(|ty| ty.path.clone()).collect(),
            };
            let [child] = scope;
            for base in bases {
                self.derived
                    .entry(last_name(&base).to_string())
                    .or_default()
                    .push((base.clone(), child.clone()));
                self.bases.entry(child.clone()).or_default().push(base);
            }
        }
    }

    /// What a type derives from, nearest first.
    fn ancestors(&self, class: &str) -> Vec<String> {
        nearest_first(class, |class| {
            self.bases.get(class).into_iter().flatten().collect()
        })
    }

    /// What derives from a type, nearest first.
    fn descendants(&self, class: &str) -> Vec<String> {
        nearest_first(class, |class| {
            // A type of a library has the name each file gives it, `Stream`
            // or `System.IO.Stream`; one of the tree has its full path.
            let known = self.has(class);
            self.derived
                .get(last_name(class))
                .into_iter()
                .flatten()
                .filter(|(base, _)| base == class || (!known && same_type(base, class)))
                .map(|(_, child)| child)
                .collect()
        })
    }

    /// The type of a site's receiver, placed among the types of the tree.
    ///
    /// Where the file could not finish it, `receiver_field` holds the rest
    /// of the way. `order.Customer.Notify()` stored the type of `order` and
    /// `Customer`: what that is declared as is read here. A path that opens
    /// with [`UNPLACED`] or [`TYPE_PATH`] starts at a name: `Clock.Now()`
    /// written in a class with a base stored `?Clock`, because C# looks a
    /// name up among the members first and among the types second. The same
    /// order is followed here.
    pub(crate) fn receiver(&self, site: &DispatchSite) -> Option<String> {
        let scopes = self.of_file(&site.file_path);
        if let Some(path) = site.receiver_type.as_deref() {
            return self.place(path, scopes);
        }
        let base = site.receiver_base_type.as_deref()?;
        let steps = site.receiver_field.as_deref()?;
        let named = steps
            .strip_prefix(UNPLACED)
            .or_else(|| steps.strip_prefix(TYPE_PATH));
        let names: Vec<&str> = named.unwrap_or(steps).split('.').collect();

        // Where the walk starts, and how many steps that took.
        let (from, taken) = match self.find(base, scopes).as_slice() {
            [only] if named.is_none() || self.member(only, names[0]).is_some() => (*only, 0),
            _ if named.is_none() => return None,
            _ => {
                let scopes = [base.to_string()];
                let plain = names.iter().take_while(|name| is_plain_name(name)).count();
                let longest = (1..=plain)
                    .rev()
                    .map(|taken| (self.find(&names[..taken].join("::"), &scopes), taken))
                    .find(|(types, _)| !types.is_empty());
                match longest {
                    Some((types, taken)) if types.len() == 1 => (types[0], taken),
                    // A type of a library: no part of it is in the tree.
                    None if steps.starts_with(TYPE_PATH) && plain == names.len() => {
                        return Some(names.join("::"));
                    }
                    _ => return None,
                }
            }
        };
        self.walk(from, &names[taken..])
    }

    /// Follow the steps from a type: each is a member of the type reached, or
    /// a step within it, to what it holds or to what awaiting it yields.
    fn walk(&self, from: &Declared, steps: &[&str]) -> Option<String> {
        let mut walk = Walk::from_type(&from.path);
        let mut scopes = [from.path.clone()];
        for step in steps {
            if !Walk::is_member(step) {
                walk.within(step);
                continue;
            }
            let found = self.find(walk.path()?, &scopes);
            let [container] = found.as_slice() else {
                return None;
            };
            let (holder, declared) = self.member(container, step)?;
            walk.follow(declared);
            // A type is written as the file of the declaration names it.
            scopes = [holder.path.clone()];
        }
        self.place(walk.path()?, &scopes)
    }

    /// What each declaration of a member says its type is, or for a method,
    /// `Load()`, what it says it returns: of the type itself, else of the
    /// nearest base that has the member. With them, the type that has it.
    fn member<'a>(&'a self, of: &'a Declared, step: &str) -> Option<(&'a Declared, Vec<&'a str>)> {
        let own = self.own_member(of, step);
        if !own.is_empty() {
            return Some((of, own));
        }
        self.ancestors(&of.path).iter().find_map(|base| {
            let base = *self.find(base, &[]).iter().find(|ty| ty.path == *base)?;
            let declared = self.own_member(base, step);
            (!declared.is_empty()).then_some((base, declared))
        })
    }

    fn own_member<'a>(&'a self, of: &'a Declared, step: &str) -> Vec<&'a str> {
        match step.strip_suffix(CALL_MARK) {
            Some(method) => self
                .methods
                .get(method)
                .into_iter()
                .flatten()
                .filter(|(owner, _)| *owner == of.path)
                .map(|(_, returns)| returns.as_str())
                .collect(),
            None => of
                .members
                .iter()
                .filter(|(member, _)| member == step)
                .map(|(_, type_name)| type_name.as_str())
                .collect(),
        }
    }

    /// The methods whose return types the receivers of these sites need.
    pub(crate) fn methods_called_by(&self, sites: &[DispatchSite]) -> Vec<String> {
        let called: BTreeSet<&str> = sites
            .iter()
            .filter(|site| site.receiver_type.is_none() && site.file_path.ends_with(".cs"))
            .filter_map(|site| site.receiver_field.as_deref())
            .flat_map(|steps| steps.trim_start_matches([UNPLACED, TYPE_PATH]).split('.'))
            .filter_map(|step| step.strip_suffix(CALL_MARK))
            .collect();
        called.into_iter().map(str::to_string).collect()
    }

    pub(crate) fn add_methods(&mut self, rows: Vec<FunctionInfo>) {
        for row in rows {
            let Some(owner) = row.qualifier.filter(|_| row.file_path.ends_with(".cs")) else {
                continue;
            };
            self.methods
                .entry(row.name)
                .or_default()
                .push((owner, row.return_type));
        }
    }

    /// The full path of the type that has a field or a property, for a name
    /// with an owner.
    pub(crate) fn owner_of_data(&self, name: &str) -> Option<&str> {
        let (member, owner) = split_callee_edge(name);
        self.find(owner?, &[])
            .into_iter()
            .find(|ty| ty.members.iter().any(|(field, _)| field == member))
            .map(|ty| ty.path.as_str())
    }

    pub(crate) fn has(&self, path: &str) -> bool {
        !self.find(path, &[]).is_empty()
    }
}

fn last_name(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

/// Everything `next` leads to from a type, level by level.
fn nearest_first<'a>(from: &'a str, next: impl Fn(&str) -> Vec<&'a String>) -> Vec<String> {
    let mut found: Vec<&'a String> = Vec::new();
    let mut at = 0;
    let mut class = from;
    loop {
        for reached in next(class) {
            if reached != from && !found.contains(&reached) {
                found.push(reached);
            }
        }
        let Some(following) = found.get(at) else {
            return found.into_iter().cloned().collect();
        };
        class = following;
        at += 1;
    }
}

/// Whether two spellings can name one type: one ends in the other.
fn same_type(first: &str, second: &str) -> bool {
    qualifier_matches_path(first, second) || qualifier_matches_path(second, first)
}

/// A definition a call reaches.
#[derive(Debug, Clone)]
pub(crate) struct Reached<'a> {
    pub definition: &'a FunctionInfo,
    /// The type whose method this one stands in for, where the call names
    /// that type and not the definition's own.
    pub stands_in_for: Option<String>,
}

/// The definitions among `asked` that a call on `receiver` reaches. `named`
/// holds every row of the member's name.
///
/// The method the call names is the one of the receiver's type, or of the
/// nearest base that has it. Where that method can be replaced, or belongs to
/// a base outside the index (`IDisposable`), every type below the receiver
/// that has the method may be the one running. Where no type above has one,
/// an extension method may be meant.
pub(crate) fn reached<'a>(
    site: &DispatchSite,
    receiver: &str,
    asked: &'a [FunctionInfo],
    named: &[FunctionInfo],
    types: &Types,
) -> Vec<Reached<'a>> {
    let owned_by = |method: &FunctionInfo, class: &str| {
        method
            .qualifier
            .as_deref()
            .is_some_and(|owner| qualifier_matches_path(owner, class))
    };
    // The type that holds the method the call names.
    let ancestors = types.ancestors(receiver);
    let above = || std::iter::once(receiver).chain(ancestors.iter().map(String::as_str));
    let holds = |class: &str, fitting: bool| {
        named
            .iter()
            .any(|method| owned_by(method, class) && (!fitting || takes(method, site.arity)))
    };
    let holder = above()
        .find(|class| holds(class, true))
        .or_else(|| above().find(|class| holds(class, false)));

    let mut found: Vec<Reached> = Vec::new();
    if let Some(holder) = holder {
        let own = asked
            .iter()
            .filter(|method| owned_by(method, holder))
            .collect();
        found.extend(
            prefer_fitting(own, site.arity)
                .into_iter()
                .map(|definition| Reached {
                    definition,
                    stands_in_for: None,
                }),
        );
    }

    // `base.Save()` and `Type.Save()` run what they name.
    if site.receiver_form == Some(ReceiverForm::Indirect) {
        let replaceable = match holder {
            Some(holder) => named
                .iter()
                .any(|method| method.is_virtual && owned_by(method, holder)),
            None => true,
        };
        if replaceable {
            // The types whose method may run: each below the receiver, and
            // what it inherits. In `class File : Base, IStore`, `Base` may
            // have what `IStore` asks for.
            let mut below = BTreeSet::new();
            for class in types.descendants(receiver) {
                below.extend(
                    types
                        .ancestors(&class)
                        .into_iter()
                        .filter(|above| !ancestors.iter().any(|known| same_type(known, above))),
                );
                below.insert(class);
            }
            let stand_ins = asked
                .iter()
                .filter(|method| {
                    !found
                        .iter()
                        .any(|known| std::ptr::eq(known.definition, *method))
                        && !holder.is_some_and(|holder| owned_by(method, holder))
                        && method
                            .qualifier
                            .as_deref()
                            .is_some_and(|owner| below.iter().any(|class| same_type(class, owner)))
                })
                .collect();
            found.extend(
                prefer_fitting(stand_ins, site.arity)
                    .into_iter()
                    .map(|definition| Reached {
                        definition,
                        stands_in_for: Some(holder.unwrap_or(receiver).to_string()),
                    }),
            );
        }
    }

    if found.is_empty() && holder.is_none() {
        let extensions = asked
            .iter()
            .filter(|method| above().any(|class| extends(method, class)))
            .collect();
        found.extend(
            prefer_fitting(extensions, site.arity)
                .into_iter()
                .map(|definition| Reached {
                    definition,
                    stands_in_for: None,
                }),
        );
    }
    found
}

/// The overloads that take the arguments of a call, or all of them where
/// none does and the count therefore says nothing.
fn prefer_fitting(mut methods: Vec<&FunctionInfo>, given: Option<u32>) -> Vec<&FunctionInfo> {
    if methods.iter().any(|method| takes(method, given)) {
        methods.retain(|method| takes(method, given));
    }
    // `F(1)` is `F(int)` and not `F(int, int = 0)`.
    if let Some(given) = given {
        let exact = |method: &&FunctionInfo| method.parameters.len() == given as usize;
        if methods.iter().any(exact) {
            methods.retain(exact);
        }
    }
    methods
}

/// Whether a method extends this type, named by any suffix of its path.
fn extends(method: &FunctionInfo, receiver: &str) -> bool {
    extended_type(method)
        .flatten()
        .is_some_and(|extended| same_type(&extended, receiver))
}

/// Whether a call on this type could be one of `asked`, though the tree does
/// not show it.
pub(crate) fn may_reach(
    receiver: &str,
    asked: &[FunctionInfo],
    named: &[FunctionInfo],
    types: &Types,
) -> bool {
    may_extend(receiver, asked, named, types)
        || (!types.has(receiver)
            && !named.iter().any(|method| extends(method, receiver))
            && asked
                .iter()
                .any(|method| overrides_library(method, named, types)))
}

/// Whether a method overrides one of a library. `Blob : MemoryStream` that
/// overrides `Read` is reached through `Stream`, and that a `MemoryStream`
/// is a `Stream` is not in the tree.
fn overrides_library(method: &FunctionInfo, named: &[FunctionInfo], types: &Types) -> bool {
    let head = method.body.split(['(', '{']).next().unwrap_or_default();
    let Some(owner) = method.qualifier.as_deref() else {
        return false;
    };
    head.split_whitespace().any(|word| word == "override")
        && !types.ancestors(owner).iter().any(|above| {
            named
                .iter()
                .any(|other| other.qualifier.as_deref() == Some(above.as_str()))
        })
}

/// Whether a call on this type could be one of the extension methods in
/// `asked`, though nothing here says so: no method of the name belongs to
/// the type or extends it.
fn may_extend(
    receiver: &str,
    asked: &[FunctionInfo],
    named: &[FunctionInfo],
    types: &Types,
) -> bool {
    let ancestors = types.ancestors(receiver);
    let mut above = std::iter::once(receiver).chain(ancestors.iter().map(String::as_str));
    asked.iter().any(|method| extended_type(method).is_some())
        && !above.any(|class| {
            named.iter().any(|method| {
                method
                    .qualifier
                    .as_deref()
                    .is_some_and(|owner| qualifier_matches_path(owner, class))
                    || extends(method, class)
            })
        })
}

/// Whether a method takes this many arguments. `int page = 0` may be left
/// out, `params` takes any number, and an extension method called on what it
/// extends is given one less than it declares. No count fits every method.
fn takes(method: &FunctionInfo, arguments: Option<u32>) -> bool {
    let Some(given) = arguments.map(|given| given as usize) else {
        return true;
    };
    let declared = &method.parameters;
    let any_number = declared
        .last()
        .is_some_and(|last| last.type_name.starts_with("params "));
    let needed = declared
        .iter()
        .filter(|parameter| {
            !parameter.type_name.contains(" = ") && !parameter.type_name.starts_with("params ")
        })
        .count();
    let fits = |given: usize| needed <= given && (any_number || given <= declared.len());
    fits(given) || (is_extension(method) && fits(given + 1))
}

/// Whether two rows take the same parameters. A default is written on one
/// half of a partial method and not on the other.
pub(crate) fn same_parameters(one: &FunctionInfo, other: &FunctionInfo) -> bool {
    let types = |method: &FunctionInfo| -> Vec<String> {
        method
            .parameters
            .iter()
            .map(|parameter| {
                let written = parameter.type_name.as_str();
                written.split(" = ").next().unwrap_or(written).to_string()
            })
            .collect()
    };
    types(one) == types(other)
}

fn is_extension(method: &FunctionInfo) -> bool {
    method
        .parameters
        .first()
        .is_some_and(|first| first.type_name.starts_with("this "))
}

/// The type an extension method can be called on: `Some(None)` where that is
/// no single named type, as for `this T value` or `this byte[] data`.
fn extended_type(method: &FunctionInfo) -> Option<Option<String>> {
    if !method.file_path.ends_with(".cs") || !is_extension(method) {
        return None;
    }
    let mut text = method.parameters[0].type_name.as_str();
    while let Some(rest) = ["this ", "ref ", "in ", "readonly ", "scoped "]
        .iter()
        .find_map(|word| text.strip_prefix(word))
    {
        text = rest;
    }
    // A type parameter is told by the convention every C# style guide states.
    Some(declared_path(text).filter(|path| path != "T" && !is_type_parameter_name(path)))
}

fn is_type_parameter_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next() == Some('T') && chars.next().is_some_and(char::is_uppercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn types(files: &[(&str, &str)]) -> (Types, Vec<DispatchSite>) {
        let mut rows = Vec::new();
        let mut sites = Vec::new();
        for (path, source) in files {
            let analysis = crate::TreeSitterAnalyzer::new()
                .unwrap()
                .analyze_source_with_metadata(source, std::path::Path::new(path), "hash", None)
                .unwrap();
            rows.extend(analysis.types);
            sites.extend(analysis.dispatch_sites);
        }
        (Types::new(rows), sites)
    }

    #[test]
    fn a_name_means_the_type_of_the_nearest_namespace() {
        let (types, _) = types(&[
            (
                "a.cs",
                "namespace Shop.Edit { class Window { } class Bar { } }",
            ),
            (
                "b.cs",
                "namespace Shop.View { class Window { } class Pane { } }",
            ),
            ("c.cs", "namespace Shop { class Pane { } } class Window { }"),
        ]);
        let place = |path: &str, scope: &str| types.place(path, &[scope.to_string()]);
        for (path, scope, found) in [
            ("Window", "Shop::Edit::Bar", Some("Shop::Edit::Window")),
            ("Window", "Shop::View::Pane", Some("Shop::View::Window")),
            ("Window", "Shop::Pane", Some("Window")),
            ("Pane", "Shop::Edit::Bar", Some("Shop::Pane")),
            (
                "View::Window",
                "Shop::Edit::Bar",
                Some("Shop::View::Window"),
            ),
            // Not one of the two encloses the code.
            ("Pane", "Desk::Main", None),
            // Not in the tree at all.
            ("Timer", "Shop::Pane", Some("Timer")),
        ] {
            assert_eq!(place(path, scope).as_deref(), found, "{path} in {scope}");
        }
    }

    #[test]
    fn a_path_of_names_is_a_type_and_then_its_members() {
        let (types, sites) = types(&[
            (
                "a.cs",
                "namespace Shop.Host;\n\
                 public class Context { public static IHost Current { get; } }\n\
                 public interface IHost { void Stop(); }\n",
            ),
            (
                "b.cs",
                "using Shop.Host;\n\
                 class Closed { void F() {\n\
                     Shop.Host.Context.Current.Stop();\n\
                     Context.Current.Stop();\n\
                     Library.Thing.Stop();\n\
                     Context.Other.Stop();\n\
                 } }\n\
                 class Open : Base { void F() {\n\
                     Context.Current.Stop();\n\
                     Library.Thing.Stop();\n\
                 } }\n",
            ),
        ]);
        let receivers: Vec<(u32, Option<String>)> = sites
            .iter()
            .map(|site| (site.line, types.receiver(site)))
            .collect();
        let host = Some("Shop::Host::IHost".to_string());
        assert_eq!(
            receivers,
            [
                (3, host.clone()),
                (4, host.clone()),
                (5, Some("Library::Thing".to_string())),
                // The tree has the type and not the member: it says nothing.
                (6, None),
                (9, host),
                // `Library` may be a member of a base that is not here.
                (10, None),
            ]
        );
    }
    fn methods(source: &str) -> Vec<FunctionInfo> {
        crate::TreeSitterAnalyzer::new()
            .unwrap()
            .analyze_source_with_metadata(source, std::path::Path::new("a.cs"), "hash", None)
            .unwrap()
            .functions
    }

    #[test]
    fn a_count_of_arguments_fits_defaults_params_and_extensions() {
        let rows = methods(
            "static class Box {\n\
                 static void F(int a, int b = 0, string c = \"x\") { }\n\
                 static void G(int a, params int[] rest) { }\n\
                 static void H(this Box box, int a) { }\n\
             }\n",
        );
        let fits = |name: &str| -> Vec<u32> {
            let method = rows.iter().find(|row| row.name == name).unwrap();
            (0..5).filter(|&given| takes(method, Some(given))).collect()
        };
        assert_eq!(fits("F"), [1, 2, 3]);
        assert_eq!(fits("G"), [1, 2, 3, 4]);
        assert_eq!(fits("H"), [1, 2]);
    }

    #[test]
    fn an_extension_method_names_what_it_extends() {
        let rows = methods(
            "static class Box {\n\
                 static void A(this IList<Order> a) { }\n\
                 static void B<T>(this T a) { }\n\
                 static void C(this ref Shop.Size a) { }\n\
                 static void D(Order a) { }\n\
             }\n",
        );
        let extended: Vec<Option<Option<String>>> = ["A", "B", "C", "D"]
            .iter()
            .map(|name| extended_type(rows.iter().find(|row| row.name == *name).unwrap()))
            .collect();
        assert_eq!(
            extended,
            [
                Some(Some("IList".to_string())),
                Some(None),
                Some(Some("Shop::Size".to_string())),
                None,
            ]
        );
    }

    fn call(source: &str, asked: &str, line: u32) -> Vec<String> {
        let analysis = crate::TreeSitterAnalyzer::new()
            .unwrap()
            .analyze_source_with_metadata(source, std::path::Path::new("a.cs"), "hash", None)
            .unwrap();
        let mut types = Types::new(analysis.types);
        types.add_bases(analysis.base_classes);
        let site = analysis
            .dispatch_sites
            .iter()
            .find(|site| site.line == line && site.member == asked)
            .unwrap();
        let named: Vec<FunctionInfo> = analysis
            .functions
            .into_iter()
            .filter(|method| method.name == asked)
            .collect();
        let receiver = site.receiver_type.as_deref().unwrap();
        let mut found: Vec<String> = reached(site, receiver, &named, &named, &types)
            .into_iter()
            .map(|found| {
                let owner = found.definition.qualifier.as_deref().unwrap();
                match found.stands_in_for {
                    Some(held) => format!("{owner} for {held}"),
                    None => owner.to_string(),
                }
            })
            .collect();
        found.sort();
        found
    }

    const TREE: &str = "\
interface IStore { void Save(int a); }
class Base { public virtual void Load() { } public void Own() { } public void Dispose() { } }
class FileStore : Base, IStore { public override void Load() { } public void Save(int a) { } }
class WebStore : FileStore { public override void Load() { } }
class Log { public void Save(int a) { } public void Load() { } }
class Door : IDisposable { public void Dispose() { } }
class Keep : Base, IDisposable { }
class User {
    void F(IStore a) { a.Save(1); }
    void F(Base a) { a.Load(); }
    void F(FileStore a) { a.Load(); }
    void F(WebStore a) { a.Own(); }
    void F(WebStore a) { a.Save(1); }
    void F(System.IDisposable a) { a.Dispose(); }
}
class Late : Base { public override void Load() { base.Load(); } }
";

    #[test]
    fn a_call_reaches_what_can_stand_in_for_the_method_it_names() {
        for (line, member, found) in [
            (9, "Save", &["FileStore for IStore", "IStore"][..]),
            (
                10,
                "Load",
                &[
                    "Base",
                    "FileStore for Base",
                    "Late for Base",
                    "WebStore for Base",
                ],
            ),
            (11, "Load", &["FileStore", "WebStore for FileStore"]),
            // Inherited through two classes.
            (12, "Own", &["Base"]),
            (13, "Save", &["FileStore"]),
            // The interface is not in the tree; the types that name it are.
            // `Keep` has the method from `Base`.
            (
                14,
                "Dispose",
                &[
                    "Base for System::IDisposable",
                    "Door for System::IDisposable",
                ],
            ),
            // `base.` runs the base's own.
            (16, "Load", &["Base"]),
        ] {
            assert_eq!(call(TREE, member, line), found, "line {line}");
        }
    }

    #[test]
    fn an_override_of_a_library_method_may_be_called_through_the_library() {
        let analysis = crate::TreeSitterAnalyzer::new()
            .unwrap()
            .analyze_source_with_metadata(
                "class Blob : MemoryStream { public override int Read() { return 0; } }\n\
                 class Page { public virtual int Read() { return 0; } }\n\
                 class Book : Page { public override int Read() { return 1; } }\n",
                std::path::Path::new("a.cs"),
                "hash",
                None,
            )
            .unwrap();
        let mut types = Types::new(analysis.types);
        types.add_bases(analysis.base_classes);
        let named = analysis.functions;
        for (owner, receiver, found) in [
            ("Blob", "Stream", true),
            ("Blob", "Page", false),
            ("Page", "Stream", false),
            ("Book", "Stream", false),
        ] {
            let asked: Vec<FunctionInfo> = named
                .iter()
                .filter(|method| method.qualifier.as_deref() == Some(owner))
                .cloned()
                .collect();
            assert_eq!(
                may_reach(receiver, &asked, &named, &types),
                found,
                "{owner} through {receiver}"
            );
        }
    }
}
