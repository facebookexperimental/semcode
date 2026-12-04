// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Python direct-base rows. Each test files its rows through the
// extractor: one row per positional superclass spelling, in clause
// order with a 0-based ordinal, the child dot-qualified. Keyword
// arguments are not bases; dynamic shapes file verbatim and read
// back as gap markers at lookup.
use std::path::Path;

use semcode::TreeSitterAnalyzer;

fn bases_of_py(source: &str) -> Vec<(String, String, Option<i64>)> {
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    analyzer
        .analyze_source_with_metadata(source, Path::new("pkg/mod.py"), "testhash", None)
        .unwrap()
        .base_classes
        .into_iter()
        .map(|row| (row.child, row.base, row.ordinal))
        .collect()
}

/// A single base files qualified with ordinal zero.
#[test]
fn single_base_files_qualified() {
    assert_eq!(
        bases_of_py("class B(A):\n\x20pass\n"),
        vec![("pkg.mod.B".to_string(), "A".to_string(), Some(0))]
    );
}

/// Multiple bases file in clause order with dense ordinals; a
/// dotted spelling stays as written.
#[test]
fn multiple_bases_file_ordered() {
    assert_eq!(
        bases_of_py("class C(B, mixin.M):\n\x20pass\n"),
        vec![
            ("pkg.mod.C".to_string(), "B".to_string(), Some(0)),
            ("pkg.mod.C".to_string(), "mixin.M".to_string(), Some(1)),
        ]
    );
}

/// A subscript stays whole: lookup strips, the row keeps fidelity.
#[test]
fn subscript_base_kept_whole() {
    assert_eq!(
        bases_of_py("class C(Base[T]):\n\x20pass\n"),
        vec![("pkg.mod.C".to_string(), "Base[T]".to_string(), Some(0))]
    );
}

/// `metaclass=` is a keyword argument, never a base.
#[test]
fn metaclass_keyword_skipped() {
    assert_eq!(
        bases_of_py("class C(Base, metaclass=Meta):\n\x20pass\n"),
        vec![("pkg.mod.C".to_string(), "Base".to_string(), Some(0))]
    );
}

/// Any other keyword argument is skipped the same way.
#[test]
fn other_keyword_skipped() {
    assert_eq!(
        bases_of_py("class C(Base, foo=1):\n\x20pass\n"),
        vec![("pkg.mod.C".to_string(), "Base".to_string(), Some(0))]
    );
}

/// A splat files verbatim: its sigil never matches a class, so
/// lookup reads it as a gap marker.
#[test]
fn splat_base_files_verbatim_gap() {
    assert_eq!(
        bases_of_py("class C(Base, *bases):\n\x20pass\n"),
        vec![
            ("pkg.mod.C".to_string(), "Base".to_string(), Some(0)),
            ("pkg.mod.C".to_string(), "*bases".to_string(), Some(1)),
        ]
    );
}

/// A keyword splat files verbatim for the same reason.
#[test]
fn keyword_splat_files_verbatim_gap() {
    assert_eq!(
        bases_of_py("class C(Base, **kw):\n\x20pass\n"),
        vec![
            ("pkg.mod.C".to_string(), "Base".to_string(), Some(0)),
            ("pkg.mod.C".to_string(), "**kw".to_string(), Some(1)),
        ]
    );
}

/// A decorated class still files its bases.
#[test]
fn decorated_class_files_bases() {
    assert_eq!(
        bases_of_py("@deco\nclass C(Base):\n\x20pass\n"),
        vec![("pkg.mod.C".to_string(), "Base".to_string(), Some(0))]
    );
}

/// A nested class files its dot-qualified child.
#[test]
fn nested_class_files_qualified_child() {
    assert_eq!(
        bases_of_py("class Outer:\n\x20class C(Base):\n\x20\x20pass\n"),
        vec![("pkg.mod.Outer.C".to_string(), "Base".to_string(), Some(0))]
    );
}

/// An empty superclass list files nothing.
#[test]
fn empty_bases_file_nothing() {
    assert!(bases_of_py("class C():\n\x20pass\n").is_empty());
    assert!(bases_of_py("class C:\n\x20pass\n").is_empty());
}

/// A from-imported base files as spelled: resolution happens at
/// lookup, the row keeps the source spelling.
#[test]
fn from_import_base_kept_as_written() {
    assert_eq!(
        bases_of_py("from m import Base\nclass C(Base):\n\x20pass\n"),
        vec![("pkg.mod.C".to_string(), "Base".to_string(), Some(0))]
    );
}

/// A wrapped base list matches once collapsed to one line.
#[test]
fn wrapped_base_matches_collapsed() {
    assert_eq!(
        bases_of_py("class C(\n\x20Base[T],\n\x20Other,\n):\n\x20pass\n"),
        vec![
            ("pkg.mod.C".to_string(), "Base[T]".to_string(), Some(0)),
            ("pkg.mod.C".to_string(), "Other".to_string(), Some(1)),
        ]
    );
}

/// A PEP 695 type-parameter list spells no bases: nothing files.
#[test]
fn pep695_type_params_file_nothing() {
    assert!(bases_of_py("class C[T]:\n\x20pass\n").is_empty());
}

/// A dropped ordinal column comes back on reopen with rows kept.
#[tokio::test]
async fn ordinal_column_migrates_back() {
    use semcode::{BaseClass, DatabaseManager};

    let dir = tempfile::tempdir().unwrap();
    let db = DatabaseManager::new(
        dir.path().join(".semcode.db").to_str().unwrap(),
        dir.path().to_string_lossy().into_owned(),
    )
    .await
    .unwrap();
    db.create_tables().await.unwrap();
    db.insert_base_classes(vec![
        BaseClass {
            child: "pkg.mod.C".to_string(),
            base: "B".to_string(),
            ordinal: Some(0),
            file_path: "pkg/mod.py".to_string(),
            git_file_hash: "abc123".to_string(),
        },
        BaseClass {
            child: "pkg.mod.C".to_string(),
            base: "mixin.M".to_string(),
            ordinal: Some(1),
            file_path: "pkg/mod.py".to_string(),
            git_file_hash: "abc123".to_string(),
        },
    ])
    .await
    .unwrap();

    // Dropping the column reaches the shape an older build leaves
    // behind; reopening adds it back, keeping both rows.
    db.connection()
        .open_table("base_classes")
        .execute()
        .await
        .unwrap()
        .drop_columns(&["ordinal"])
        .await
        .unwrap();
    drop(db);
    let db = DatabaseManager::new(
        dir.path().join(".semcode.db").to_str().unwrap(),
        dir.path().to_string_lossy().into_owned(),
    )
    .await
    .unwrap();
    db.create_tables().await.unwrap();
    let table = db
        .connection()
        .open_table("base_classes")
        .execute()
        .await
        .unwrap();
    assert!(
        table
            .schema()
            .await
            .unwrap()
            .fields()
            .iter()
            .any(|f| f.name() == "ordinal"),
        "migration did not add the ordinal column back"
    );
    assert_eq!(table.count_rows(None).await.unwrap(), 2);
}

/// A comment inside the base list is not a positional: it files
/// nothing and shifts no ordinal.
#[test]
fn comment_in_bases_files_nothing() {
    assert_eq!(
        bases_of_py("class C(Base, # note\n\x20Other):\n\x20pass\n"),
        vec![
            ("pkg.mod.C".to_string(), "Base".to_string(), Some(0)),
            ("pkg.mod.C".to_string(), "Other".to_string(), Some(1)),
        ]
    );
}
