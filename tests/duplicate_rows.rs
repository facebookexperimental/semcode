// SPDX-License-Identifier: MIT OR Apache-2.0
//
// What an insert does when a batch holds the same row twice.
//
// A batch built from several commits holds the same file at the same content
// hash more than once: a file unchanged between two commits is analysed under
// each. `merge_insert` refuses a batch in which two source rows match one
// target row, so the duplicate does not become a duplicate row -- it fails the
// insert of everything batched with it, and the tree indexes with an error.
use semcode::DatabaseManager;
use semcode::{DispatchSite, Registration};
use std::sync::Arc;

async fn database() -> (tempfile::TempDir, Arc<DatabaseManager>) {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            dir.path().join(".semcode.db").to_str().unwrap(),
            dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    (dir, db)
}

fn registration() -> Registration {
    Registration {
        container_type: "kernel_clone_args".into(),
        container_base_type: None,
        container_field: None,
        member: "set_tid".into(),
        target: "set_tid".into(),
        file_path: "kernel/fork.c".into(),
        git_file_hash: "f0e2e131a9a5af7b25e71c1d28af1a6aebdc4319".into(),
        byte_start: 77208,
        line: 3060,
        enclosing_function: "sys_clone3".into(),
        kind: semcode::RegistrationKind::Assignment,
    }
}

#[tokio::test]
async fn a_batch_holding_one_row_twice_still_inserts() {
    let (_dir, db) = database().await;

    // The row exists first, as it does after the commit that introduced the
    // file has been indexed. A later batch that holds it twice then has two
    // source rows matching one target row, which is what merge_insert refuses:
    //
    //     Ambiguous merge inserts are prohibited: multiple source rows match
    //     the same target row on (file_path = "kernel/fork.c", ...)
    db.insert_registrations(vec![registration()]).await.unwrap();

    db.insert_registrations(vec![registration(), registration()])
        .await
        .expect("a batch holding an existing row twice must still insert");

    let found = db.find_registrations_of("set_tid").await.unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
}

#[tokio::test]
async fn a_batch_holding_one_dispatch_site_twice_still_inserts() {
    let (_dir, db) = database().await;
    let site = DispatchSite {
        caller_name: "io_submit_one".into(),
        file_path: "fs/aio.c".into(),
        git_file_hash: "f57fa21a250353019f78e56dda9ca1be2667892a".into(),
        byte_start: 58144,
        line: 2000,
        member: "ki_complete".into(),
        receiver_expr: Some("iocb".into()),
        receiver_type: None,
        receiver_base_type: None,
        receiver_field: None,
        receiver_bound: None,
        arity: None,
        arg_types: None,
        kind: semcode::DispatchKind::MemberArrow,
        target: None,
        receiver_form: None,
    };

    db.insert_dispatch_sites(vec![site.clone()]).await.unwrap();

    db.insert_dispatch_sites(vec![site.clone(), site])
        .await
        .expect("a batch holding an existing site twice must still insert");
}

#[tokio::test]
async fn a_generic_bound_survives_the_round_trip() {
    // The bound writes and reads back beside the type (a bound beside
    // a type forces the nullable column to hold it).
    let (_dir, db) = database().await;
    let site = DispatchSite {
        caller_name: "show".into(),
        file_path: "x.rs".into(),
        git_file_hash: "abc123".into(),
        byte_start: 100,
        line: 5,
        member: "fmt".into(),
        receiver_expr: Some("v".into()),
        receiver_type: Some("T".into()),
        receiver_base_type: None,
        receiver_field: None,
        receiver_bound: Some("Display".into()),
        arity: Some(2),
        arg_types: Some(vec!["int".into(), "double".into()]),
        kind: semcode::DispatchKind::MemberArrow,
        target: None,
        receiver_form: None,
    };
    db.insert_dispatch_sites(vec![site]).await.unwrap();

    let found = db.find_dispatch_sites_by_caller("show").await.unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].receiver_type.as_deref(), Some("T"), "{found:?}");
    assert_eq!(
        found[0].receiver_bound.as_deref(),
        Some("Display"),
        "{found:?}"
    );
    assert_eq!(found[0].arity, Some(2), "{found:?}");
    assert_eq!(
        found[0].arg_types,
        Some(vec!["int".to_string(), "double".to_string()]),
        "{found:?}"
    );
}

#[tokio::test]
async fn two_definitions_at_different_lines_both_insert() {
    // The v12 merge key carries line_start: two definitions that share a
    // name, guard and owner are two rows, and neither insert may refuse the
    // batch the way a same-key duplicate once did.
    let (_dir, db) = database().await;

    let definition = |line_start: u32, body: &str| semcode::FunctionInfo {
        name: "get".into(),
        file_path: "box.cpp".into(),
        git_file_hash: "abc123".into(),
        line_start,
        line_end: line_start + 2,
        return_type: "int".into(),
        parameters: Vec::new(),
        body: body.into(),
        calls: None,
        types: None,
        guard: None,
        qualifier: Some("ns::Box".into()),
        is_static: false,
        is_virtual: false,
        method_qualifiers: None,
    };
    db.insert_functions(vec![
        definition(5, "int get() { return 1; }"),
        definition(9, "int get(int x) { return x; }"),
    ])
    .await
    .expect("two definitions at different lines must both insert");

    let found = db
        .find_all_functions("get")
        .await
        .unwrap()
        .into_iter()
        .filter(|f| f.file_path == "box.cpp")
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 2, "{found:#?}");
}

#[tokio::test]
async fn two_same_named_types_under_different_owners_both_insert() {
    // Store level: `ns1::Box` and `ns2::Box` share every merge column
    // but the qualifier, and neither insert may
    // refuse the batch.
    let (_dir, db) = database().await;

    let definition = |qualifier: &str| semcode::TypeInfo {
        name: "Box".into(),
        file_path: "box.cpp".into(),
        git_file_hash: "abc123".into(),
        line_start: 3,
        kind: "class".into(),
        size: None,
        members: Vec::new(),
        definition: "class Box {};".into(),
        types: None,
        qualifier: Some(qualifier.into()),
    };
    db.insert_types(vec![definition("ns1"), definition("ns2")])
        .await
        .expect("two same-named types under different owners must both insert");

    let found = db
        .get_all_types()
        .await
        .unwrap()
        .into_iter()
        .filter(|t| t.name == "Box" && t.file_path == "box.cpp")
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 2, "{found:#?}");
}

#[tokio::test]
async fn two_mechanisms_failing_at_one_place_are_two_rows() {
    // Both rows insert at one place: the two kinds read as two rows
    // (one batch holds both, so dedup by place alone would keep one).
    let (_dir, db) = database().await;

    let edge = |kind: &str| semcode::UnresolvedEdge {
        name: "run".into(),
        direction: "out".into(),
        kind: kind.into(),
        evidence: "(f)()".into(),
        locations: vec![semcode::EdgeLocation {
            role: "invocation".into(),
            file_path: "x.rs".into(),
            line: 9,
        }],
        file_path: "x.rs".into(),
        git_file_hash: "abc123".into(),
        line: 9,
    };
    db.insert_unresolved_edges(vec![
        edge("rust:unrecognized_call_shape"),
        edge("c:macro_parameter_call"),
    ])
    .await
    .expect("two kinds at one place must both insert");

    let found = db
        .find_unresolved_edges_git_aware("run", "abc123")
        .await
        .unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
}
