// SPDX-License-Identifier: MIT OR Apache-2.0
//
// An index written by an older semcode does not hold what a newer one
// extracts. It has to say so, or every later run trusts it and skips the
// files that would have produced the missing rows.
use semcode::{
    extractor_version, header_extractor_version, DatabaseManager, Language, ProcessedFileRecord,
    EXTRACTOR_VERSION, SCHEMA_VERSION,
};
use std::sync::Arc;

async fn manager(dir: &std::path::Path) -> DatabaseManager {
    let db = DatabaseManager::new(
        dir.join(".semcode.db").to_str().unwrap(),
        dir.to_string_lossy().into_owned(),
    )
    .await
    .unwrap();
    db.create_tables().await.unwrap();
    db
}

#[tokio::test]
async fn a_fresh_index_is_current() {
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    assert_eq!(
        db.stored_schema_version().await.unwrap(),
        Some(SCHEMA_VERSION)
    );
    assert!(!db.index_predates_reader().await.unwrap());
}

#[tokio::test]
async fn version_20_backfills_type_references_from_version_19() {
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;
    db.insert_types(vec![semcode::TypeInfo {
        name: "referrer".to_string(),
        file_path: "a.h".to_string(),
        git_file_hash: "abc".to_string(),
        line_start: 1,
        kind: "struct".to_string(),
        size: None,
        members: Vec::new(),
        definition: "struct referrer { struct target *p; };".to_string(),
        types: Some(vec!["target".to_string(), "target".to_string()]),
        qualifier: None,
    }])
    .await
    .unwrap();
    // A v19 database can still contain files stamped by an older extractor.
    db.mark_files_processed(vec![ProcessedFileRecord {
        file: "a.h".to_string(),
        git_sha: None,
        git_file_sha: "abc".to_string(),
        extractor_version: Some("11".to_string()),
    }])
    .await
    .unwrap();
    let connection = db.connection();
    connection
        .open_table("schema_meta")
        .execute()
        .await
        .unwrap()
        .update()
        .only_if("key = 'schema_version'")
        .column("value", "'19'")
        .execute()
        .await
        .unwrap();
    connection.drop_table("type_references", &[]).await.unwrap();
    drop(db);

    let db = manager(dir.path()).await;
    assert_eq!(db.stored_schema_version().await.unwrap(), Some(20));
    let table = db
        .connection()
        .open_table("type_references")
        .execute()
        .await
        .unwrap();
    assert_eq!(
        table
            .count_rows(Some("referenced_type = 'target'".to_string()))
            .await
            .unwrap(),
        1
    );
    assert!(table
        .list_indices()
        .await
        .unwrap()
        .iter()
        .any(|index| index.columns == ["referenced_type"]));
}

#[tokio::test]
async fn an_index_without_a_mark_is_stamped_not_dropped() {
    // What an older semcode leaves behind: tables with rows in them and no
    // record of what wrote them. Creating the missing table must not claim
    // the rows are as new as the build that found them -- but on its own the
    // missing mark proves nothing about the rows: the mark may have been lost
    // while the rows and their processed records are current, and dropping
    // those rows while their files count as read would leave holes no reindex
    // fills. With no stale processed record behind them, reopening stamps the
    // current version and drops nothing; staleness is carried by the
    // processed records, which still name the older extractor.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;
    drop(db);

    let path = dir.path().join(".semcode.db").join("schema_meta.lance");
    std::fs::remove_dir_all(&path).expect("schema_meta should exist to be removed");

    let db = manager(dir.path()).await;
    assert_eq!(
        db.stored_schema_version().await.unwrap(),
        Some(SCHEMA_VERSION)
    );
    assert!(
        !db.index_predates_reader().await.unwrap(),
        "an empty index with no stale record was taken for an older one"
    );

    // Once the tree has been read again, it holds what this build writes.
    db.record_index_build(&["c".to_string(), "h".to_string()], false, false)
        .await
        .unwrap();
    assert!(!db.index_predates_reader().await.unwrap());
}

#[tokio::test]
async fn an_index_records_how_it_was_built() {
    // Rebuilding an index for different extensions changes what a query can
    // find, so what it was built for has to be written down rather than
    // assumed.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    assert_eq!(db.recorded_index_options().await.unwrap(), None);

    db.record_index_build(&["c".to_string(), "h".to_string()], true, false)
        .await
        .unwrap();
    assert_eq!(
        db.recorded_index_options().await.unwrap(),
        Some((vec!["c".to_string(), "h".to_string()], true))
    );

    // Indexing again with other options replaces them rather than adding a
    // second answer.
    db.record_index_build(&["rs".to_string()], false, false)
        .await
        .unwrap();
    assert_eq!(
        db.recorded_index_options().await.unwrap(),
        Some((vec!["rs".to_string()], false))
    );
}

#[tokio::test]
async fn a_file_read_by_this_extractor_may_be_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    db.mark_file_processed(
        "fs/read_write.c".to_string(),
        Some("deadbeef".to_string()),
        "cafe1234".to_string(),
        Language::C,
    )
    .await
    .unwrap();

    let skippable = db.processed_by_this_extractor().await.unwrap();
    assert!(
        skippable.contains(&("cafe1234".to_string(), "fs/read_write.c".to_string())),
        "a file this build read is not in the skip set: {skippable:?}"
    );
    assert!(
        !db.index_predates_reader().await.unwrap(),
        "a file this build read makes the index look stale"
    );
}

#[tokio::test]
async fn an_asm_file_written_by_this_build_is_current() {
    // The indexer records `extractor_version_for_file`, which spells an
    // assembly path `N+asm-M`. The reader must expect that same spelling:
    // when it derived the expectation from the language map instead, every
    // tree with a `.S` file read stale on a freshly built index.
    use std::path::Path;
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    let version = semcode::extractor_version_for_file(Path::new("arch/x86/entry.S"), false);
    db.mark_files_processed(vec![semcode::ProcessedFileRecord {
        file: "arch/x86/entry.S".to_string(),
        git_sha: Some("deadbeef".to_string()),
        git_file_sha: "cafe1234".to_string(),
        extractor_version: Some(version),
    }])
    .await
    .unwrap();

    assert!(
        !db.index_predates_reader().await.unwrap(),
        "a freshly indexed asm file makes the index look stale"
    );
}

#[tokio::test]
async fn a_processed_file_without_an_extractor_version_is_stale() {
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    db.mark_files_processed(vec![semcode::ProcessedFileRecord {
        file: "fs/old.c".to_string(),
        git_sha: None,
        git_file_sha: "cafe1234".to_string(),
        extractor_version: None,
    }])
    .await
    .unwrap();

    assert!(db.index_predates_reader().await.unwrap());
}

#[tokio::test]
async fn a_file_read_by_an_older_extractor_is_forgotten() {
    // After the whole tree has been read, a row still carrying an older
    // version is content the tree does not have. Left in place, one such row
    // makes the index answer "older than this build" for ever, and
    // re-indexing never clears the refusal it is meant to clear.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    db.mark_file_processed(
        "fs/super.c".to_string(),
        Some("deadbeef".to_string()),
        "cafe1234".to_string(),
        Language::C,
    )
    .await
    .unwrap();

    // Nothing is older than this build, so nothing is forgotten.
    assert_eq!(db.forget_older_processed_files().await.unwrap(), 0);
    assert!(db
        .processed_by_this_extractor()
        .await
        .unwrap()
        .contains(&("cafe1234".to_string(), "fs/super.c".to_string())));

    // A row from an older extractor goes, and the index stops calling itself
    // stale on the strength of it.
    db.mark_files_processed(vec![semcode::ProcessedFileRecord {
        file: "fs/older.c".to_string(),
        git_sha: None,
        git_file_sha: "cafe9999".to_string(),
        extractor_version: Some("0+tree-sitter-c-0.0.0".to_string()),
    }])
    .await
    .unwrap();
    assert!(db.index_predates_reader().await.unwrap());
    db.forget_older_processed_files().await.unwrap();
    let skippable = db.processed_by_this_extractor().await.unwrap();
    assert!(
        skippable.contains(&("cafe1234".to_string(), "fs/super.c".to_string())),
        "{skippable:?}"
    );
    assert!(
        !skippable.contains(&("cafe1234".to_string(), "fs/moved.c".to_string())),
        "a moved file re-analyzes under its new path: {skippable:?}"
    );
    assert!(
        !skippable.contains(&("cafe9999".to_string(), "fs/older.c".to_string())),
        "{skippable:?}"
    );
    assert!(!db.index_predates_reader().await.unwrap());
}

#[tokio::test]
async fn tables_written_before_the_key_columns_are_started_again() {
    // An older index has `functions` without a merge-key column the merge
    // key names (`guard` since version 10, `qualifier` since 11), and every
    // insert into such a table fails, so re-indexing, the one repair a user
    // will try, could never succeed. `object_macros` carries `guard` only.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;
    db.record_branch_indexed("main", "cafe1234", None)
        .await
        .unwrap();
    for (name, missing) in [
        ("functions", vec!["guard", "qualifier", "is_static"]),
        ("object_macros", vec!["guard"]),
    ] {
        let table = db.connection().open_table(name).execute().await.unwrap();
        let schema = table.schema().await.unwrap();
        let older = std::sync::Arc::new(arrow_schema::Schema::new(
            schema
                .fields()
                .iter()
                .filter(|field| !missing.contains(&field.name().as_str()))
                .cloned()
                .collect::<Vec<_>>(),
        ));
        db.connection().drop_table(name, &[]).await.unwrap();
        db.connection()
            .create_empty_table(name, older)
            .execute()
            .await
            .unwrap();
    }
    drop(db);

    let db = manager(dir.path()).await;
    for (name, missing) in [
        ("functions", vec!["guard", "qualifier", "is_static"]),
        ("object_macros", vec!["guard"]),
    ] {
        let table = db.connection().open_table(name).execute().await.unwrap();
        let schema = table.schema().await.unwrap();
        for column in missing {
            assert!(
                schema.fields().iter().any(|field| field.name() == column),
                "{name} still lacks the {column} column"
            );
        }
    }
    // The branch's functions went with the table, so it is not current.
    assert!(!db.is_branch_current("main", "cafe1234").await.unwrap());
    db.insert_functions(vec![semcode::FunctionInfo {
        name: "pick".to_string(),
        file_path: "pick.h".to_string(),
        git_file_hash: "abc".to_string(),
        line_start: 1,
        line_end: 1,
        return_type: String::new(),
        parameters: Vec::new(),
        body: "#define pick(x) x".to_string(),
        calls: None,
        types: None,
        guard: Some("defined(CONFIG_A)".to_string()),
        qualifier: None,
        is_static: false,
        is_virtual: false,
        method_qualifiers: None,
    }])
    .await
    .unwrap();
}

#[tokio::test]
async fn tables_are_started_again_across_the_v12_bump() {
    // Version 12 changed what a row means (line_start in the functions merge
    // key, qualifier on types), so rows an older build wrote cannot be merged
    // correctly. Opening such an index starts functions and types again and
    // stamps the current version, instead of trusting the old rows or
    // refusing every insert.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;
    db.insert_functions(vec![semcode::FunctionInfo {
        name: "get".to_string(),
        file_path: "box.cpp".to_string(),
        git_file_hash: "abc".to_string(),
        line_start: 9,
        line_end: 9,
        return_type: String::new(),
        parameters: Vec::new(),
        body: "int get();".to_string(),
        calls: None,
        types: None,
        guard: None,
        qualifier: Some("ns::Box".to_string()),
        is_static: false,
        is_virtual: false,
        method_qualifiers: None,
    }])
    .await
    .unwrap();
    db.insert_types(vec![semcode::TypeInfo {
        name: "Box".to_string(),
        file_path: "box.cpp".to_string(),
        git_file_hash: "abc".to_string(),
        line_start: 3,
        kind: "struct".to_string(),
        size: None,
        members: Vec::new(),
        definition: "struct Box {};".to_string(),
        types: None,
        qualifier: None,
    }])
    .await
    .unwrap();

    // The file's processed record still names the version 11 extractor, the
    // way a real version 11 index reads. That stale record is what proves
    // old rows are in the tables and starts them again.
    db.mark_files_processed(vec![semcode::ProcessedFileRecord {
        file: "box.cpp".to_string(),
        git_sha: None,
        git_file_sha: "abc".to_string(),
        extractor_version: Some("11".to_string()),
    }])
    .await
    .unwrap();

    // Backdate the stamp the way an index written by version 11 reads.
    let table = db
        .connection()
        .open_table("schema_meta")
        .execute()
        .await
        .unwrap();
    table.delete("key = 'schema_version'").await.unwrap();
    let schema = std::sync::Arc::new(arrow_schema::Schema::new(vec![
        arrow_schema::Field::new("key", arrow_schema::DataType::Utf8, false),
        arrow_schema::Field::new("value", arrow_schema::DataType::Utf8, false),
    ]));
    let batch = arrow::record_batch::RecordBatch::try_new(
        schema,
        vec![
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["schema_version"]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["11"]))
                as arrow::array::ArrayRef,
        ],
    )
    .unwrap();
    table.add(vec![batch]).execute().await.unwrap();
    drop(db);

    let db = manager(dir.path()).await;
    assert_eq!(
        db.stored_schema_version().await.unwrap(),
        Some(SCHEMA_VERSION)
    );
    assert!(
        db.get_all_functions().await.unwrap().is_empty(),
        "functions written by version 11 survived the v12 migration"
    );
    assert!(
        db.get_all_types().await.unwrap().is_empty(),
        "types written by version 11 survived the v12 migration"
    );

    // The stale processed record survives the migration, so the index still
    // refuses to trust itself until the tree is read again -- the drop above
    // is repaired by the re-read the refusal forces.
    assert!(
        db.index_predates_reader().await.unwrap(),
        "an index holding version 11 rows was taken for a current one"
    );
    db.forget_older_processed_files().await.unwrap();
    db.record_index_build(&["cpp".to_string()], false, false)
        .await
        .unwrap();
    assert!(!db.index_predates_reader().await.unwrap());

    // The migrated tables still take rows under the new key.
    db.insert_functions(vec![semcode::FunctionInfo {
        name: "get".to_string(),
        file_path: "box.cpp".to_string(),
        git_file_hash: "abc".to_string(),
        line_start: 9,
        line_end: 9,
        return_type: "int".to_string(),
        parameters: Vec::new(),
        body: "int get() { return 1; }".to_string(),
        calls: None,
        types: None,
        guard: None,
        qualifier: Some("ns::Box".to_string()),
        is_static: false,
        is_virtual: false,
        method_qualifiers: None,
    }])
    .await
    .unwrap();
    assert_eq!(db.get_all_functions().await.unwrap().len(), 1);

    // Reopening a current index drops nothing.
    drop(db);
    let db = manager(dir.path()).await;
    assert_eq!(db.get_all_functions().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_real_v11_index_starts_functions_and_types_again() {
    // A v11 index as v11 really wrote it: processed_files carries an Int64
    // extractor_version holding 11, and schema_version reads 11. The order
    // matters: the processed migration runs first and empties the table, so the staleness decision has to be taken before
    // it, while the Int64 column still proves the index predates v12.
    // Without that, the old function and type rows survive beside the
    // re-read rows, whose new qualifiers and guards no longer match them.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;
    db.insert_functions(vec![semcode::FunctionInfo {
        name: "get".to_string(),
        file_path: "box.cpp".to_string(),
        git_file_hash: "abc".to_string(),
        line_start: 9,
        line_end: 9,
        return_type: "int".to_string(),
        parameters: Vec::new(),
        body: "int get() { return 1; }".to_string(),
        calls: None,
        types: None,
        guard: None,
        qualifier: None,
        is_static: false,
        is_virtual: false,
        method_qualifiers: None,
    }])
    .await
    .unwrap();
    db.insert_types(vec![semcode::TypeInfo {
        name: "Box".to_string(),
        file_path: "box.cpp".to_string(),
        git_file_hash: "abc".to_string(),
        line_start: 3,
        kind: "struct".to_string(),
        size: None,
        members: Vec::new(),
        definition: "struct Box {};".to_string(),
        types: None,
        qualifier: None,
    }])
    .await
    .unwrap();

    // processed_files with the v11 Int64 column and one v11 row.
    let table = db
        .connection()
        .open_table("processed_files")
        .execute()
        .await
        .unwrap();
    let schema = table.schema().await.unwrap();
    let older = std::sync::Arc::new(arrow_schema::Schema::new(
        schema
            .fields()
            .iter()
            .map(|f| {
                if f.name() == "extractor_version" {
                    arrow_schema::Field::new(
                        "extractor_version",
                        arrow_schema::DataType::Int64,
                        true,
                    )
                } else {
                    (**f).clone()
                }
            })
            .collect::<Vec<_>>(),
    ));
    db.connection()
        .drop_table("processed_files", &[])
        .await
        .unwrap();
    db.connection()
        .create_empty_table("processed_files", older.clone())
        .execute()
        .await
        .unwrap();
    assert!(!db.index_predates_reader().await.unwrap());
    let table = db
        .connection()
        .open_table("processed_files")
        .execute()
        .await
        .unwrap();
    let batch = arrow::record_batch::RecordBatch::try_new(
        older,
        vec![
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["box.cpp"]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::StringArray::from(vec![None::<&str>]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["abc"]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::Int64Array::from(vec![Some(11)]))
                as arrow::array::ArrayRef,
        ],
    )
    .unwrap();
    table.add(vec![batch]).execute().await.unwrap();

    // schema_version backdated the way an index written by version 11 reads.
    let meta = db
        .connection()
        .open_table("schema_meta")
        .execute()
        .await
        .unwrap();
    meta.delete("key = 'schema_version'").await.unwrap();
    let schema = std::sync::Arc::new(arrow_schema::Schema::new(vec![
        arrow_schema::Field::new("key", arrow_schema::DataType::Utf8, false),
        arrow_schema::Field::new("value", arrow_schema::DataType::Utf8, false),
    ]));
    let batch = arrow::record_batch::RecordBatch::try_new(
        schema,
        vec![
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["schema_version"]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["11"]))
                as arrow::array::ArrayRef,
        ],
    )
    .unwrap();
    meta.add(vec![batch]).execute().await.unwrap();
    drop(db);

    let db = manager(dir.path()).await;
    assert!(
        db.get_all_functions().await.unwrap().is_empty(),
        "v11 function rows survived a real v11->v12 open"
    );
    assert!(
        db.get_all_types().await.unwrap().is_empty(),
        "v11 type rows survived a real v11->v12 open"
    );
    assert_eq!(
        db.stored_schema_version().await.unwrap(),
        Some(SCHEMA_VERSION)
    );
}

#[tokio::test]
async fn the_index_records_how_its_headers_were_routed() {
    // Headers default to C; the choice rides with the index so a later run
    // reading them the other way knows they are not what it would write.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    assert_eq!(db.recorded_headers_as_cpp().await.unwrap(), None);

    db.record_index_build(&["c".to_string(), "h".to_string()], false, false)
        .await
        .unwrap();
    assert_eq!(db.recorded_headers_as_cpp().await.unwrap(), Some(false));

    // One opt-in path records the other choice.
    db.record_index_build(&["c".to_string(), "h".to_string()], false, true)
        .await
        .unwrap();
    assert_eq!(db.recorded_headers_as_cpp().await.unwrap(), Some(true));
}

#[tokio::test]
async fn a_grammar_bump_re_reads_only_its_language() {
    // Versions move per language: a stale Rust row makes the index predate
    // the reader while the C row beside it stays skippable.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    db.mark_files_processed(vec![
        semcode::ProcessedFileRecord {
            file: "fs/read_write.c".to_string(),
            git_sha: None,
            git_file_sha: "cafe1234".to_string(),
            extractor_version: Some(extractor_version(Language::C)),
        },
        semcode::ProcessedFileRecord {
            file: "src/older.rs".to_string(),
            git_sha: None,
            git_file_sha: "cafe9999".to_string(),
            extractor_version: Some("0+tree-sitter-rust-0.0.0".to_string()),
        },
    ])
    .await
    .unwrap();

    assert!(db.index_predates_reader().await.unwrap());
    let skippable = db.processed_by_this_extractor().await.unwrap();
    assert!(
        skippable.contains(&("cafe1234".to_string(), "fs/read_write.c".to_string())),
        "{skippable:?}"
    );
    assert!(
        !skippable.contains(&("cafe9999".to_string(), "src/older.rs".to_string())),
        "{skippable:?}"
    );

    db.forget_older_processed_files().await.unwrap();
    assert!(!db.index_predates_reader().await.unwrap());
}

#[tokio::test]
async fn flipping_the_header_routing_rescans_the_headers() {
    // A header read as C by its path alone, as every header was before its
    // text picked the language, is stale, while a C file beside it is
    // untouched: a header records the rule that read it, not the file's
    // extension.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    db.mark_files_processed(vec![
        semcode::ProcessedFileRecord {
            file: "include/box.h".to_string(),
            git_sha: None,
            git_file_sha: "cafe1234".to_string(),
            extractor_version: Some(extractor_version(Language::C)),
        },
        semcode::ProcessedFileRecord {
            file: "src/get.c".to_string(),
            git_sha: None,
            git_file_sha: "cafe9999".to_string(),
            extractor_version: Some(extractor_version(Language::C)),
        },
    ])
    .await
    .unwrap();
    db.record_index_build(&["c".to_string(), "h".to_string()], false, false)
        .await
        .unwrap();
    let header_is_stale_and_c_is_not = |skippable: std::collections::HashSet<(String, String)>| {
        assert!(
            !skippable.contains(&("cafe1234".to_string(), "include/box.h".to_string())),
            "{skippable:?}"
        );
        assert!(
            skippable.contains(&("cafe9999".to_string(), "src/get.c".to_string())),
            "{skippable:?}"
        );
    };
    assert!(db.index_predates_reader().await.unwrap());
    header_is_stale_and_c_is_not(db.processed_by_this_extractor().await.unwrap());

    // Read again by its text, and the index is current.
    db.mark_files_processed(vec![semcode::ProcessedFileRecord {
        file: "include/box.h".to_string(),
        git_sha: None,
        git_file_sha: "cafe1234".to_string(),
        extractor_version: Some(header_extractor_version()),
    }])
    .await
    .unwrap();
    assert!(!db.index_predates_reader().await.unwrap());

    // The same rows when every header is read as C++: only the header is
    // stale.
    db.record_index_build(&["c".to_string(), "h".to_string()], false, true)
        .await
        .unwrap();
    assert!(db.index_predates_reader().await.unwrap());
    header_is_stale_and_c_is_not(db.processed_by_this_extractor().await.unwrap());

    // Read again as C++, and the index is current under the new routing.
    db.mark_files_processed(vec![semcode::ProcessedFileRecord {
        file: "include/box.h".to_string(),
        git_sha: None,
        git_file_sha: "cafe1234".to_string(),
        extractor_version: Some(extractor_version(Language::Cpp)),
    }])
    .await
    .unwrap();
    assert!(!db.index_predates_reader().await.unwrap());
}

#[tokio::test]
async fn a_processed_table_with_integer_versions_is_started_again() {
    // Commits before the per-language versions recorded integers. No row
    // in that column can name the language that read its file, so opening
    // such a table starts it again instead of trusting the old versions.
    let dir = tempfile::tempdir().unwrap();
    let db = manager(dir.path()).await;

    let table = db
        .connection()
        .open_table("processed_files")
        .execute()
        .await
        .unwrap();
    let schema = table.schema().await.unwrap();
    let older = std::sync::Arc::new(arrow_schema::Schema::new(
        schema
            .fields()
            .iter()
            .map(|field| {
                if field.name() == "extractor_version" {
                    arrow_schema::Field::new(
                        "extractor_version",
                        arrow_schema::DataType::Int64,
                        true,
                    )
                } else {
                    (**field).clone()
                }
            })
            .collect::<Vec<_>>(),
    ));
    db.connection()
        .drop_table("processed_files", &[])
        .await
        .unwrap();
    db.connection()
        .create_empty_table("processed_files", older.clone())
        .execute()
        .await
        .unwrap();
    let table = db
        .connection()
        .open_table("processed_files")
        .execute()
        .await
        .unwrap();
    let batch = arrow::record_batch::RecordBatch::try_new(
        older,
        vec![
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["fs/old.c"]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::StringArray::from(vec![None::<&str>]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::StringArray::from(vec!["cafe1234"]))
                as arrow::array::ArrayRef,
            std::sync::Arc::new(arrow::array::Int64Array::from(vec![Some(11)]))
                as arrow::array::ArrayRef,
        ],
    )
    .unwrap();
    table.add(vec![batch]).execute().await.unwrap();
    assert!(db.index_predates_reader().await.unwrap());
    drop(db);

    let db = manager(dir.path()).await;
    let table = db
        .connection()
        .open_table("processed_files")
        .execute()
        .await
        .unwrap();
    let field = table
        .schema()
        .await
        .unwrap()
        .fields()
        .iter()
        .find(|field| field.name() == "extractor_version")
        .unwrap()
        .as_ref()
        .clone();
    assert_eq!(
        field.data_type(),
        &arrow_schema::DataType::Utf8,
        "integer versions survived the migration"
    );
    assert_eq!(
        table.count_rows(None).await.unwrap(),
        0,
        "rows no language can be named for survived the migration"
    );
}

fn git_run(repo: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        // Do not inherit developer's git configuration.
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Semcode Test")
        .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
        .env("GIT_COMMITTER_NAME", "Semcode Test")
        .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

#[tokio::test]
async fn an_old_dispatch_table_is_refilled_by_reindex() {
    // A version 14-shaped index holds dispatch rows without the arity
    // column, and processed records naming the previous extractor. Opening
    // it drops the column-less table, and only the stale records make the
    // re-index that follows read the files again: without the extractor
    // bump the records count as current, the files are skipped, and every
    // member-call answer stays empty.
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("widget.cpp"),
        "struct Gadget {\n\tvoid process(int v) { (void)v; }\n};\nvoid gad()\n{\n\tGadget g;\n\tg.process(1);\n}\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "member fixture"]);

    let git_sha = semcode::git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(manager(repo).await);
    semcode::git_range::process_git_tree(
        repo,
        &git_sha,
        &["cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    // Control: the fresh index answers the member call.
    let callers = db
        .find_indirect_callers("Gadget::process", &git_sha)
        .await
        .unwrap();
    assert_eq!(callers.len(), 1, "{callers:?}");
    assert_eq!(callers[0].caller_name, "gad", "{callers:?}");

    // Backdate the processed records to name the previous extractor, the
    // way a version 14 index reads: same files and hashes, older reader.
    // The "10" is the extractor this bump replaces; the grammar suffix
    // comes from this build so the shape never drifts from the lockfile.
    let current = extractor_version(Language::Cpp);
    let previous = current.replacen(&format!("{EXTRACTOR_VERSION}+"), "10+", 1);
    // Without the bump previous == current: the records stay current, the
    // reopen below trusts them, and the staleness assert fails. That is the
    // bug this test pins: only the bump makes these records stale.
    let mut records: Vec<ProcessedFileRecord> = db.get_all_processed_files().await.unwrap();
    assert!(!records.is_empty(), "the index recorded no files");
    for record in &mut records {
        record.extractor_version = Some(previous.clone());
    }
    db.mark_files_processed(records).await.unwrap();

    // A version 14 dispatch table has no arity column. The open below
    // drops a table missing a column it must hold, rows and all, so
    // rebuilding it empty here changes nothing observable.
    let table = db
        .connection()
        .open_table("dispatch_sites")
        .execute()
        .await
        .unwrap();
    let schema = table.schema().await.unwrap();
    assert!(
        schema.fields().iter().any(|f| f.name() == "arity"),
        "this build wrote no arity column to drop"
    );
    let older = std::sync::Arc::new(arrow_schema::Schema::new(
        schema
            .fields()
            .iter()
            .filter(|field| field.name() != "arity")
            .cloned()
            .collect::<Vec<_>>(),
    ));
    db.connection()
        .drop_table("dispatch_sites", &[])
        .await
        .unwrap();
    db.connection()
        .create_empty_table("dispatch_sites", older)
        .execute()
        .await
        .unwrap();
    drop(db);

    // Opening the old shape drops the column-less table and starts it
    // again empty; the stale records refuse to trust the index until the
    // tree is read again.
    let db = Arc::new(manager(repo).await);
    let table = db
        .connection()
        .open_table("dispatch_sites")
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
            .any(|field| field.name() == "arity"),
        "the arity column did not come back with the reopen"
    );
    assert_eq!(
        table.count_rows(None).await.unwrap(),
        0,
        "a column-less dispatch table survived the open"
    );
    assert!(
        db.index_predates_reader().await.unwrap(),
        "an index holding previous-extractor rows was taken for a current one"
    );

    // Re-indexing without --clear refills the dropped table, and the
    // member-call caller is listed again. Without the extractor bump the
    // records count as current, the file is skipped, and this stays empty.
    semcode::git_range::process_git_tree(
        repo,
        &git_sha,
        &["cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    let callers = db
        .find_indirect_callers("Gadget::process", &git_sha)
        .await
        .unwrap();
    assert_eq!(callers.len(), 1, "{callers:?}");
    assert_eq!(callers[0].caller_name, "gad", "{callers:?}");
}

#[tokio::test]
async fn an_old_dispatch_table_gains_null_arg_types_in_place() {
    // A version 16-shaped index holds dispatch rows without the arg_types
    // column, and processed records naming the current extractor. Opening
    // it adds the column with nulls and keeps every row: nothing re-reads
    // their files, the index counts as current, and a null takes the
    // count-only answer, so the member-call answer is unchanged. A drop
    // here would strand the rows, since no stale record makes the files
    // be read again.
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("widget.cpp"),
        "struct Gadget {\n\tvoid process(int v) { (void)v; }\n};\nvoid gad()\n{\n\tGadget g;\n\tg.process(1);\n}\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "member fixture"]);

    let git_sha = semcode::git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(manager(repo).await);
    semcode::git_range::process_git_tree(
        repo,
        &git_sha,
        &["cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    // Control: the fresh row carries its argument types.
    let rows = db.find_dispatch_sites_by_caller("gad").await.unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].arg_types, Some(vec!["int".to_string()]), "{rows:?}");

    // A version 16 dispatch table has no arg_types column. Dropping just
    // the column keeps the rows and reaches the shape an older build
    // leaves behind.
    let table = db
        .connection()
        .open_table("dispatch_sites")
        .execute()
        .await
        .unwrap();
    table.drop_columns(&["arg_types"]).await.unwrap();
    drop(db);

    // Reopening adds the column with nulls, keeps the row, and trusts the
    // index: the records name this build's extractor, so nothing is stale.
    let db = Arc::new(manager(repo).await);
    let table = db
        .connection()
        .open_table("dispatch_sites")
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
            .any(|field| field.name() == "arg_types"),
        "the arg_types column did not come back with the reopen"
    );
    assert_eq!(
        table.count_rows(None).await.unwrap(),
        1,
        "a row was lost adding the column"
    );
    let rows = db.find_dispatch_sites_by_caller("gad").await.unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].arg_types, None, "{rows:?}");
    assert!(
        !db.index_predates_reader().await.unwrap(),
        "an index holding current-extractor rows was taken for an older one"
    );

    // The null row takes the count-only answer and still lists the
    // caller under the one overload.
    let callers = db
        .find_indirect_callers("Gadget::process", &git_sha)
        .await
        .unwrap();
    assert_eq!(callers.len(), 1, "{callers:?}");
    assert_eq!(callers[0].caller_name, "gad", "{callers:?}");
}

#[tokio::test]
async fn a_pre_hierarchy_index_answers_static_until_reextracted() {
    // A version 17-shaped index holds no base rows and no receiver forms:
    // `Base::v` is virtual, but nothing records that `Mid` derives from
    // it. Under this build it answers statically; re-extracting fills the
    // storage and the override set appears. A join that read absent
    // storage as overrides would list the indirect caller under `Mid::v`
    // before the re-extract.
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("base.hpp"),
        "struct Base {\n\tvirtual void v();\n};\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("main.cpp"),
        "#include \"base.hpp\"\n\
         struct Mid : public Base {\n\
         \tvoid v() override;\n\
         };\n\
         void Base::v() { (void)0; }\n\
         void Mid::v() { (void)0; }\n\
         void vbase()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->v();\n\
         }\n\
         void vmid()\n\
         {\n\
         \tMid *m = nullptr;\n\
         \tm->v();\n\
         }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "hierarchy fixture"]);

    let git_sha = semcode::git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(manager(repo).await);
    semcode::git_range::process_git_tree(
        repo,
        &git_sha,
        &["cpp".to_string(), "hpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    // Control: the fresh index joins the indirect call to the override.
    let callers = db.find_indirect_callers("Mid::v", &git_sha).await.unwrap();
    let mut names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["vbase", "vmid"], "{callers:?}");

    // Backdate the processed records to name the previous extractor, the
    // way a version 17 index reads: same files and hashes, older reader.
    // The "12" is the extractor this bump replaces; the grammar suffix
    // comes from this build so the shape never drifts from the lockfile.
    let current = extractor_version(Language::Cpp);
    let previous = current.replacen(&format!("{EXTRACTOR_VERSION}+"), "12+", 1);
    // Without the bump previous == current: the records stay current, the
    // reopen below trusts them, and the staleness assert fails. That is the
    // bug this test pins: only the bump makes these records stale.
    let mut records: Vec<ProcessedFileRecord> = db.get_all_processed_files().await.unwrap();
    assert!(!records.is_empty(), "the index recorded no files");
    for record in &mut records {
        record.extractor_version = Some(previous.clone());
    }
    db.mark_files_processed(records).await.unwrap();

    // A version 17 index has no base table, no receiver form, and no
    // virtual flag or qualifier column. Dropping them reaches the shape
    // an older build leaves behind; the rows themselves stay.
    db.connection()
        .drop_table("base_classes", &[])
        .await
        .unwrap();
    let dispatch = db
        .connection()
        .open_table("dispatch_sites")
        .execute()
        .await
        .unwrap();
    dispatch.drop_columns(&["receiver_form"]).await.unwrap();
    let functions = db
        .connection()
        .open_table("functions")
        .execute()
        .await
        .unwrap();
    functions
        .drop_columns(&["is_virtual", "method_qualifiers"])
        .await
        .unwrap();
    drop(db);

    // Reopening creates the base table empty and adds all three columns
    // with nulls, keeping every row. The stale records refuse to trust
    // the index until the tree is read again, and until then every
    // answer is the static one.
    let db = Arc::new(manager(repo).await);
    assert!(
        db.index_predates_reader().await.unwrap(),
        "an index holding previous-extractor rows was taken for a current one"
    );
    let callers = db.find_indirect_callers("Base::v", &git_sha).await.unwrap();
    let mut names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["vbase"], "{callers:?}");
    let callers = db.find_indirect_callers("Mid::v", &git_sha).await.unwrap();
    let mut names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["vmid"], "{callers:?}");

    // Re-extracting refills the dropped storage, and the override set
    // appears. Without the extractor bump the records would count as
    // current, the files would be skipped, and this would stay static.
    semcode::git_range::process_git_tree(
        repo,
        &git_sha,
        &["cpp".to_string(), "hpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    let callers = db.find_indirect_callers("Mid::v", &git_sha).await.unwrap();
    let mut names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["vbase", "vmid"], "{callers:?}");
    assert!(
        !db.index_predates_reader().await.unwrap(),
        "a re-extracted index still reads as stale"
    );
}

/// The recorded extractor strings, spelled out: any change to the
/// format, a grammar, or a revision re-reads that language's files, so
/// every change arrives here deliberately. The per-language revision
/// keeps its historical `da.N` token: renaming it would invalidate
/// every indexed file, which is what this pin guards against.
#[test]
fn extractor_versions_record_whole_file_extraction() {
    let shared = semcode::EXTRACTOR_VERSION;
    let cases = [
        (Language::C, "c-0.24.2", 0),
        (Language::Cpp, "cpp-0.23.4", 2),
        (Language::Python, "python-0.25.0", 13),
        (Language::Rust, "rust-0.24.2", 1),
        (Language::Zig, "zig-1.1.2", 1),
    ];
    for (language, grammar, revision) in cases {
        assert_eq!(
            extractor_version(language),
            format!("{shared}+tree-sitter-{grammar}+da.{revision}"),
            "{language:?}"
        );
    }
}
