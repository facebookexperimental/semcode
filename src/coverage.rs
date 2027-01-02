// SPDX-License-Identifier: MIT OR Apache-2.0
//! What an index read, for the answers that report an absence.
//!
//! "No function 'gg_moe' found" reads as "gg_moe does not exist". What the
//! index knows is narrower: none of the files it parsed defines it. The two
//! part wherever the code sits in a file the index never read -- a GPU kernel
//! in a `.hip` file, an X-macro table in an `.inc`, sources under an extension
//! the index was not built for -- or in code the parser could not make sense
//! of. A reader, human or agent, who takes the first for the second stops
//! looking, and an agent writes "does not exist" into its answer.
//!
//! So every negative answer carries what was searched, from facts the
//! repository holds: the extensions the index was built with (`schema_meta`'s
//! `index:extensions`, else the indexer defaults) and the tracked files at the
//! commit whose extensions are not among them, counted by extension. The note
//! says only that much: the walk can also be narrowed by `--include` and
//! `--max-depth`, which the index does not record, so "files with an indexed
//! extension" is not "files that were indexed", and the note does not claim it.
//!
//! One parser limit is known from the record as well: `.h` headers are read
//! as C. In a tree that also has C++ sources, a header function with a C++
//! signature does not parse and is missing from the index although its file
//! was read, so the note says that too.

use crate::database::DatabaseManager;
use dashmap::DashMap;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// The tracked files at one commit, split by whether the index was built for
/// their extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// The extensions the index was built with, as recorded.
    pub extensions: Vec<String>,
    /// Tracked files whose extension is one of them.
    pub with_indexed_extension: usize,
    /// Tracked files with any other extension, by extension ("" for none),
    /// most files first, then by name.
    pub not_indexed: Vec<(String, usize)>,
    /// Tracked C++ files (by extension), whatever the index was built for.
    pub cpp_files: usize,
    /// Tracked C# files, where the index was built for them.
    pub csharp_files: usize,
    /// Whether `.h` was indexed with each header read as C unless its code
    /// uses C++, rather than every header as C++, as the index records.
    pub headers_by_text: bool,
}

impl Coverage {
    /// Split `paths` by extension against `extensions`, compared exactly as the
    /// indexer compares them (`S` and `s` are different extensions).
    pub fn from_paths<'a, I>(paths: I, extensions: &[String]) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut with_indexed_extension = 0;
        let mut cpp_files = 0;
        let mut csharp_files = 0;
        let mut other: HashMap<String, usize> = HashMap::new();
        for path in paths {
            if crate::file_extensions::is_c_cpp_file(path)
                && !path.ends_with(".c")
                && !path.ends_with(".h")
            {
                cpp_files += 1;
            }
            let ext = std::path::Path::new(path)
                .extension()
                .map(|e| e.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !ext.is_empty() && extensions.contains(&ext) {
                with_indexed_extension += 1;
                csharp_files += usize::from(ext == "cs");
            } else {
                *other.entry(ext).or_default() += 1;
            }
        }
        let mut not_indexed: Vec<(String, usize)> = other.into_iter().collect();
        not_indexed.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Coverage {
            extensions: extensions.to_vec(),
            with_indexed_extension,
            not_indexed,
            cpp_files,
            csharp_files,
            headers_by_text: false,
        }
    }

    /// Record how `.h` was read: `headers_as_cpp` as the index recorded it.
    /// Only a recorded `false` (each header by its text) sets the flag; an
    /// index that does not say gets no claim about it.
    pub fn with_header_routing(mut self, headers_as_cpp: Option<bool>) -> Self {
        self.headers_by_text =
            headers_as_cpp == Some(false) && self.extensions.iter().any(|e| e == "h");
        self
    }

    /// The parser limit the record shows, as a sentence, or "".
    fn header_limit(&self) -> String {
        if self.headers_by_text && self.cpp_files > 0 {
            format!(
                " `.h` headers were read as C unless code outside `#if` blocks (include guards \
                 aside) has C++-only syntax such as a namespace, a template or `::`, and this \
                 tree has {} C++ files: C++ in a header read as C, such as code under `#ifdef \
                 __cplusplus`, does not parse and is not in the index.",
                self.cpp_files
            )
        } else {
            String::new()
        }
    }

    /// What an answer about data leaves out: the reader of C# files records
    /// calls and types, and no access and no installed function. "" where the
    /// index holds no C#.
    pub fn csharp_data_limit(&self) -> String {
        match self.csharp_files {
            0 => String::new(),
            count => format!(
                "Note: {count} C# (.cs) files are in this tree. Where their code reads, sets or \
                 installs a field, property or event is not recorded; search the source text."
            ),
        }
    }

    /// One line to append to an answer that found nothing.
    pub fn note(&self, git_sha: &str) -> String {
        const SHOWN: usize = 5;
        let sha = &git_sha[..git_sha.len().min(8)];
        let built = self
            .extensions
            .iter()
            .map(|e| format!(".{e}"))
            .collect::<Vec<_>>()
            .join(" ");
        let total: usize = self.not_indexed.iter().map(|(_, n)| n).sum();
        if total == 0 {
            return format!(
                "Coverage at {sha}: every tracked file has an indexed extension ({built}); \
                 code the parser could not read is still not in the index.{}",
                self.header_limit()
            );
        }
        let mut parts: Vec<String> = self
            .not_indexed
            .iter()
            .take(SHOWN)
            .map(|(ext, n)| {
                if ext.is_empty() {
                    format!("{n} with no extension")
                } else {
                    format!("{n} .{ext}")
                }
            })
            .collect();
        if self.not_indexed.len() > SHOWN {
            let rest: usize = self.not_indexed[SHOWN..].iter().map(|(_, n)| n).sum();
            parts.push(format!(
                "{rest} in {} more extensions",
                self.not_indexed.len() - SHOWN
            ));
        }
        format!(
            "Coverage at {sha}: this searched files with the extensions the index was built for \
             ({built}; {} tracked files). {total} tracked files have other extensions and were \
             not indexed: {}. Code in those files, or code the parser could not read, is not in \
             the index, so this answer covers the indexed files only.{}",
            self.with_indexed_extension,
            parts.join(", "),
            self.header_limit()
        )
    }
}

/// What a regex search over function bodies reads, for the answer that finds
/// no match: the rows of the `functions` table, which hold definitions,
/// prototypes and function-like macros. Globals with their initialisers and
/// object-like macros are other tables, and are never searched.
pub const BODY_GREP_SCOPE: &str = "This searched the text of indexed functions (prototypes \
     included) and function-like macros; code outside them (initialised tables, variable \
     initialisers, object-like macros) was not searched.";

fn cache() -> &'static DashMap<String, Arc<Coverage>> {
    static CACHE: OnceLock<DashMap<String, Arc<Coverage>>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// The coverage of `db` at `git_sha`: one tree walk per repository, commit and
/// extension set in a process, then cached. `None` where the extensions or
/// the tree cannot be read; a negative answer then goes out without a note
/// rather than with a guessed one.
pub async fn coverage_at(db: &DatabaseManager, git_sha: &str) -> Option<Arc<Coverage>> {
    let extensions: Vec<String> = match db.recorded_index_options().await {
        Ok(Some((extensions, _))) => extensions,
        Ok(None) => crate::file_extensions::default_extensions(),
        Err(_) => return None,
    };
    let headers_as_cpp = db.recorded_headers_as_cpp().await.ok()?;
    let repo = db.repo_path().to_string();
    let key = format!(
        "{repo}\0{git_sha}\0{}\0{headers_as_cpp:?}",
        extensions.join(",")
    );
    if let Some(hit) = cache().get(&key) {
        return Some(hit.clone());
    }
    let sha = git_sha.to_string();
    let exts = extensions.clone();
    let coverage = tokio::task::spawn_blocking(move || {
        let mut paths: Vec<String> = Vec::new();
        crate::git::walk_tree_at_commit(&repo, &sha, |path, _| {
            paths.push(path.to_string());
            Ok(())
        })
        .ok()?;
        Some(
            Coverage::from_paths(paths.iter().map(String::as_str), &exts)
                .with_header_routing(headers_as_cpp),
        )
    })
    .await
    .ok()??;
    let coverage = Arc::new(coverage);
    cache().insert(key, coverage.clone());
    Some(coverage)
}

/// The note for a negative answer at `git_sha`, or an empty string where the
/// coverage cannot be read.
pub async fn absence_note(db: &DatabaseManager, git_sha: &str) -> String {
    coverage_at(db, git_sha)
        .await
        .map(|c| c.note(git_sha))
        .unwrap_or_default()
}

/// [`Coverage::csharp_data_limit`] at `git_sha`.
pub async fn csharp_data_note(db: &DatabaseManager, git_sha: &str) -> String {
    coverage_at(db, git_sha)
        .await
        .map(|c| c.csharp_data_limit())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exts(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn splits_by_extension_exactly_as_the_indexer_compares() {
        let paths = [
            "src/a.c",
            "src/b.h",
            "lib/k.hip",
            "lib/l.hip",
            "lib/rows.inc",
            "arch/x/entry.S",
            "arch/x/out.s",
            "README",
            ".gitignore",
        ];
        let c = Coverage::from_paths(paths, &exts(&["c", "h", "S"]));
        assert_eq!(c.with_indexed_extension, 3);
        assert_eq!(
            c.not_indexed,
            vec![
                ("".to_string(), 2),
                ("hip".to_string(), 2),
                ("inc".to_string(), 1),
                ("s".to_string(), 1),
            ]
        );
    }

    #[test]
    fn the_note_names_what_was_not_indexed_and_never_claims_absence() {
        let c = Coverage::from_paths(
            ["a.c", "k1.hip", "k2.hip", "k3.hip", "t.inc"],
            &exts(&["c", "h"]),
        );
        let note = c.note("0e8502f7a6d1e9b4");
        assert!(note.starts_with("Coverage at 0e8502f7:"), "{note}");
        assert!(note.contains("(.c .h; 1 tracked files)"), "{note}");
        assert!(
            note.contains("4 tracked files have other extensions"),
            "{note}"
        );
        assert!(note.contains("3 .hip, 1 .inc"), "{note}");
        assert!(note.contains("covers the indexed files only"), "{note}");
        assert!(!note.contains("does not exist"), "{note}");
    }

    #[test]
    fn the_note_folds_the_long_tail() {
        let paths: Vec<String> = (0..8).map(|i| format!("f{i}.x{i}")).collect();
        let c = Coverage::from_paths(paths.iter().map(String::as_str), &exts(&["c"]));
        let note = c.note("abc");
        assert!(note.contains("3 in 3 more extensions"), "{note}");
    }

    #[test]
    fn headers_read_by_text_are_named_only_beside_cpp_and_only_when_recorded() {
        let mixed = ["a.c", "r.h", "k.cpp", "k.hpp"];
        let c = Coverage::from_paths(mixed, &exts(&["c", "h", "cpp", "hpp"]));
        assert_eq!(c.cpp_files, 2);
        assert!(
            !c.note("abc").contains("read as C"),
            "not recorded: no claim"
        );
        let c = c.with_header_routing(Some(false));
        let note = c.note("abc");
        assert!(
            note.contains("`.h` headers were read as C unless code outside `#if` blocks"),
            "{note}"
        );
        assert!(note.contains("this tree has 2 C++ files"), "{note}");
        let c = c.with_header_routing(Some(true));
        assert!(!c.note("abc").contains("read as C"));
        // A C tree: headers read as C is simply right.
        let c = Coverage::from_paths(["a.c", "b.h"], &exts(&["c", "h"]))
            .with_header_routing(Some(false));
        assert!(!c.note("abc").contains("read as C"));
    }

    #[test]
    fn full_coverage_still_names_the_parser_limit() {
        let c = Coverage::from_paths(["a.c", "b.h"], &exts(&["c", "h"]));
        let note = c.note("abc");
        assert!(
            note.contains("every tracked file has an indexed extension"),
            "{note}"
        );
        assert!(note.contains("could not read"), "{note}");
    }

    #[test]
    fn an_answer_about_data_says_that_csharp_is_not_in_it() {
        let paths = ["a.c", "b.cs", "c.cs"];
        let limit = |list: &[&str]| Coverage::from_paths(paths, &exts(list)).csharp_data_limit();
        assert!(limit(&["c", "cs"]).contains("2 C# (.cs) files"));
        // Not indexed: the coverage line says that.
        assert_eq!(limit(&["c"]), "");
    }
}
