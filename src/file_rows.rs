// SPDX-License-Identifier: MIT OR Apache-2.0
//! Definitions in one file, read from bytes already in hand.
//!
//! The caller reads once and hands the bytes over with the resolved path
//! (which names the language); nothing here reads the file again, so the
//! bytes and the language cannot disagree under a concurrent write.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::hash::compute_blake3_hash;
use crate::treesitter_analyzer::TreeSitterAnalyzer;
use crate::types::row_defines_the_function;

/// One definition in a file: the verb DTO.
///
/// `guard` is always serialized (no `skip_serializing_if`), so every row
/// carries the key even at file scope where it is null.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRow {
    pub name: String,
    pub line_start: u32,
    pub line_end: u32,
    pub guard: Option<String>,
    pub body_hash: String,
    pub body: String,
}

/// Definitions in `bytes`, in file order.
///
/// `resolved_path` is only the language key: it is never read and never
/// normalized here. The source must be valid UTF-8, like the indexer's
/// `read_to_string`.
pub fn rows_from_bytes(bytes: &[u8], resolved_path: &Path) -> Result<Vec<FileRow>> {
    let source = std::str::from_utf8(bytes)
        .map_err(|e| anyhow::anyhow!("cannot decode {} as UTF-8: {e}", resolved_path.display()))?;
    let mut analyzer = TreeSitterAnalyzer::new()?;
    let analysis = analyzer.analyze_source_with_metadata(source, resolved_path, "", None)?;
    let mut rows: Vec<FileRow> = analysis
        .functions
        .into_iter()
        .filter(|f| row_defines_the_function(&f.return_type, &f.body))
        // Macro-row pass-through is intentional DB parity: empty-return-type rows are macro definitions stored as functions.
        .map(|f| FileRow {
            name: f.name,
            line_start: f.line_start,
            line_end: f.line_end,
            guard: f.guard,
            body_hash: compute_blake3_hash(&f.body),
            body: f.body,
        })
        .collect();
    rows.sort_by_key(|row| row.line_start);
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::treesitter_analyzer::TreeSitterAnalyzer;
    use crate::types::row_defines_the_function;

    const FIXTURE: &str = "int file_top(void)\n\
        {\n\
        \x20   return 1;\n\
        }\n\
        int declared_only(int x);\n\
        #ifdef CONFIG_A\n\
        int guarded_fn(void)\n\
        {\n\
        \x20   return 2;\n\
        }\n\
        #else\n\
        int guarded_fn(void)\n\
        {\n\
        \x20   return 3;\n\
        }\n\
        #endif\n\
        int file_bottom(void)\n\
        {\n\
        \x20   return 4;\n\
        }\n\
        #define FUNCTION_LIKE_MACRO(x) ((x) + 1)\n";

    fn rows() -> Vec<FileRow> {
        rows_from_bytes(FIXTURE.as_bytes(), Path::new("fixture.c")).unwrap()
    }

    #[test]
    fn pins_line_spans_file_order_and_guards() {
        let rows = rows();
        let key: Vec<(&str, u32, u32, Option<&str>)> = rows
            .iter()
            .map(|r| {
                (
                    r.name.as_str(),
                    r.line_start,
                    r.line_end,
                    r.guard.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            key,
            vec![
                ("file_top", 1, 4, None),
                ("guarded_fn", 7, 10, Some("defined(CONFIG_A)")),
                ("guarded_fn", 12, 15, Some("!defined(CONFIG_A)")),
                ("file_bottom", 17, 20, None),
            ]
        );
    }

    #[test]
    fn excludes_prototypes_and_the_macro_table() {
        let rows = rows();
        assert!(rows.iter().all(|r| r.name != "declared_only"));
        assert!(rows.iter().all(|r| r.name != "FUNCTION_LIKE_MACRO"));
    }

    #[test]
    fn guard_key_present_and_hashes_are_64_hex() {
        for row in rows() {
            let value = serde_json::to_value(&row).unwrap();
            let object = value.as_object().unwrap();
            assert!(object.contains_key("guard"), "{value}");
            assert_eq!(row.body_hash.len(), 64, "{value}");
            assert!(
                row.body_hash.bytes().all(|b| b.is_ascii_hexdigit()),
                "{value}"
            );
        }
    }

    #[test]
    fn body_hash_is_blake3_of_the_emitted_body() {
        // Direct crate call, never the wrapper, so a broken wrapper goes red.
        for row in rows() {
            let expected = hex::encode(blake3::hash(row.body.as_bytes()).as_bytes());
            assert_eq!(row.body_hash, expected, "{}", row.name);
        }
    }

    #[test]
    fn rejects_non_utf8() {
        let error = rows_from_bytes(&[0xff, 0xfe, b'a'], Path::new("bad.c")).unwrap_err();
        assert!(error.to_string().contains("UTF-8"), "{error:#}");
    }

    #[test]
    fn matches_the_path_based_extractor_from_a_single_read() {
        // One read: the bytes below serve both the helper and the
        // expectation, so no second read can observe a changed file.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.c");
        std::fs::write(&path, FIXTURE).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let rows = rows_from_bytes(&bytes, &path).unwrap();

        let mut analyzer = TreeSitterAnalyzer::new().unwrap();
        let (functions, _, macros) = analyzer.analyze_file(&path).unwrap();
        assert!(
            macros.iter().any(|m| m.name == "FUNCTION_LIKE_MACRO"),
            "fixture must hold a macro-table row the helper never reads"
        );
        let mut expected: Vec<(String, u32, u32, Option<String>, String, String)> = functions
            .into_iter()
            .filter(|f| row_defines_the_function(&f.return_type, &f.body))
            .map(|f| {
                let hash = hex::encode(blake3::hash(f.body.as_bytes()).as_bytes());
                (f.name, f.line_start, f.line_end, f.guard, hash, f.body)
            })
            .collect();
        expected.sort_by_key(|row| row.1);
        let actual: Vec<(String, u32, u32, Option<String>, String, String)> = rows
            .into_iter()
            .map(|r| {
                (
                    r.name,
                    r.line_start,
                    r.line_end,
                    r.guard,
                    r.body_hash,
                    r.body,
                )
            })
            .collect();
        assert_eq!(actual, expected);
    }
}
