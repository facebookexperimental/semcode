// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the C# types of a tree say about a name written in one of its files.

use crate::csharp::{declared_path, TYPE_PATH, UNPLACED};
use crate::types::{qualified_name, DispatchSite, TypeInfo};
use std::collections::HashMap;

/// The C# types of one revision, by the names their files give them.
#[derive(Debug, Default)]
pub(crate) struct Types {
    by_name: HashMap<String, Vec<Declared>>,
    /// The types a file declares.
    by_file: HashMap<String, Vec<String>>,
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
            [only] if named.is_none() || only.member(names[0]).next().is_some() => (*only, 0),
            _ if named.is_none() => return None,
            _ => {
                let scopes = [base.to_string()];
                let longest = (1..=names.len())
                    .rev()
                    .map(|taken| (self.find(&names[..taken].join("::"), &scopes), taken))
                    .find(|(types, _)| !types.is_empty());
                match longest {
                    Some((types, taken)) if types.len() == 1 => (types[0], taken),
                    // A type of a library: no part of it is in the tree.
                    None if steps.starts_with(TYPE_PATH) => return Some(names.join("::")),
                    _ => return None,
                }
            }
        };
        self.walk(from, &names[taken..])
    }

    fn walk(&self, from: &Declared, steps: &[&str]) -> Option<String> {
        let Some((step, rest)) = steps.split_first() else {
            return Some(from.path.clone());
        };
        let mut declared = from.member(step).map(declared_path);
        let next = declared.next()??;
        // The parts of a partial class under `#if` arms may disagree.
        if declared.any(|other| other.as_deref() != Some(next.as_str())) {
            return None;
        }
        let scopes = [from.path.clone()];
        match self.find(&next, &scopes).as_slice() {
            [only] => self.walk(only, rest),
            [] if rest.is_empty() => Some(next),
            _ => None,
        }
    }
}

impl Declared {
    /// What each declaration of a member says its type is.
    fn member<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.members
            .iter()
            .filter(move |(member, _)| member == name)
            .map(|(_, type_name)| type_name.as_str())
    }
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
}
