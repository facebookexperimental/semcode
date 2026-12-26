// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the C# types of a tree say about a name written in one of its files,
//! and which definitions a call then reaches.

use crate::csharp::{declared_path, is_plain_name, Walk, CALL_MARK, TYPE_PATH, UNPLACED};
use crate::types::{
    qualified_name, qualifier_matches_path, split_callee_edge, DispatchSite, FunctionInfo, TypeInfo,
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
        let name = path.rsplit("::").next().unwrap_or(path);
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
            [only] if named.is_none() || !self.member(only, names[0]).is_empty() => (*only, 0),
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
            walk.follow(self.member(container, step));
            scopes = [container.path.clone()];
        }
        self.place(walk.path()?, &scopes)
    }

    /// What each declaration of a member of a type says its type is, or for
    /// a method, `Load()`, what it says it returns.
    fn member<'a>(&'a self, of: &'a Declared, step: &str) -> Vec<&'a str> {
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

/// The definitions among `asked` that a call on `receiver` reaches. `named`
/// holds every row of the member's name.
///
/// A method of the receiver's own type comes first. Where the type has none
/// of that name, an extension method of the type may be meant.
pub(crate) fn reached<'a>(
    site: &DispatchSite,
    receiver: &str,
    asked: &'a [FunctionInfo],
    named: &[FunctionInfo],
) -> Vec<&'a FunctionInfo> {
    let owned = |method: &FunctionInfo| {
        method
            .qualifier
            .as_deref()
            .is_some_and(|owner| qualifier_matches_path(owner, receiver))
    };
    let mut found: Vec<&FunctionInfo> = asked.iter().filter(|method| owned(method)).collect();
    if found.is_empty() && !named.iter().any(owned) {
        found = asked
            .iter()
            .filter(|method| extends(method, receiver))
            .collect();
    }
    prefer_fitting(found, site.arity)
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
    extended_type(method).flatten().is_some_and(|extended| {
        qualifier_matches_path(&extended, receiver) || qualifier_matches_path(receiver, &extended)
    })
}

/// Whether a call on this type could be one of the extension methods in
/// `asked`, though nothing here says so: no method of the name belongs to
/// the type or extends it.
pub(crate) fn may_extend(receiver: &str, asked: &[FunctionInfo], named: &[FunctionInfo]) -> bool {
    asked.iter().any(|method| extended_type(method).is_some())
        && !named.iter().any(|method| {
            method
                .qualifier
                .as_deref()
                .is_some_and(|owner| qualifier_matches_path(owner, receiver))
                || extends(method, receiver)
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
}
