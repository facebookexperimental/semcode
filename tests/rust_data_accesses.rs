// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Rust member-access capture. Each test files its rows through the
// extractor; C, C++ and Zig rows land beside them, and the Python
// fixture files its one row typed `p.A`. C reference rows: four
// touches of x and two of y, all typed point.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, AccessKind, DataAccess, DatabaseManager, TreeSitterAnalyzer};

fn accesses_of_rust(source: &str) -> Vec<DataAccess> {
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    analyzer
        .analyze_source_with_metadata(source, Path::new("test.rs"), "testhash", None)
        .unwrap()
        .data_accesses
}

fn by_name(accesses: &[DataAccess], name: &str) -> Vec<(AccessKind, u32, String)> {
    accesses
        .iter()
        .filter(|a| a.name == name)
        .map(|a| (a.access, a.line, a.caller_name.clone()))
        .collect()
}

fn container_of(accesses: &[DataAccess], name: &str) -> Vec<Option<String>> {
    accesses
        .iter()
        .filter(|a| a.name == name)
        .map(|a| a.container_type.clone())
        .collect()
}

#[test]
fn rust_read_write_addr_pluseq_classify() {
    let accesses = accesses_of_rust(
        "struct S { x: i32, y: i32, z: i32, w: i32 }\n\
         fn get(s: &S) -> i32 { s.x }\n\
         fn set(s: &mut S, v: i32) { s.y = v; }\n\
         fn addr(s: &S) { let _r = &s.z; }\n\
         fn addr_mut(s: &mut S) { let _r = &mut s.z; }\n\
         fn bump(s: &mut S) { s.w += 1; }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "get".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Write, 3, "set".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "z"),
        vec![
            (AccessKind::Addr, 4, "addr".to_string()),
            (AccessKind::Addr, 5, "addr_mut".to_string())
        ]
    );
    assert_eq!(
        by_name(&accesses, "w"),
        vec![(AccessKind::Write, 6, "bump".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
    assert_eq!(container_of(&accesses, "y"), vec![Some("S".to_string())]);
    assert_eq!(
        container_of(&accesses, "z"),
        vec![Some("S".to_string()), Some("S".to_string())]
    );
    assert_eq!(container_of(&accesses, "w"), vec![Some("S".to_string())]);
}

/// Without the compound arm `+=` would file as a Read: the Write
/// assert pins the arm, and the right-hand side stays a Read.
#[test]
fn compound_assign_writes_left_reads_right() {
    let accesses = accesses_of_rust(
        "struct S { x: i32, y: i32 }\n\
         fn acc(s: &mut S, t: &S) { s.y += t.x; }\n",
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Write, 2, "acc".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "acc".to_string())]
    );
}

/// A call head is a call, not a data access: `s.m(2)` names the method
/// the call runs, and the call chain logs it. The accesses table files
/// nothing — without the skip every `.iter()` and `.clone()` would
/// answer `accesses S m` with methods.
#[test]
fn method_head_files_no_access() {
    let accesses = accesses_of_rust(
        "struct S { x: i32 }\n\
         fn call(s: &S) { s.m(2); }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

/// A turbofish head is always a method call: the compiler rejects a
/// turbofish on a function-pointer field, so `s.foo::<u8>()` is never
/// a field load. The call chain logs it; the accesses table files
/// nothing.
#[test]
fn turbofish_head_files_no_access() {
    let accesses = accesses_of_rust(
        "struct S { x: i32 }\n\
         fn call(s: &S) { s.foo::<u8>(); }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn parenthesized_head_files_as_read() {
    // `(s.cb)(1)` calls through a function-pointer field: the head is
    // a real field load, so `cb` files as a Read.
    let accesses = accesses_of_rust(
        "struct S { cb: fn(i32) -> i32 }\n\
         fn call(s: &S) { (s.cb)(1); }\n",
    );
    assert_eq!(
        by_name(&accesses, "cb"),
        vec![(AccessKind::Read, 2, "call".to_string())]
    );
    assert_eq!(container_of(&accesses, "cb"), vec![Some("S".to_string())]);
}

/// Without the `self` rule `self.x` files untyped: the container
/// assert pins the enclosing-impl typing.
#[test]
fn self_types_from_enclosing_impl() {
    let accesses = accesses_of_rust(
        "struct S { x: i32 }\n\
         impl S {\n\
         fn touch(&self) { self.x = 1; }\n\
         }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Write, 3, "touch".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
}

#[test]
fn rust_chain_reads_inner_and_types_outer_through_base() {
    let accesses = accesses_of_rust(
        "struct Inner { v: i32 }\n\
         struct Outer { inner: Inner }\n\
         fn f(o: &Outer) -> i32 { o.inner.v }\n",
    );
    assert_eq!(
        by_name(&accesses, "inner"),
        vec![(AccessKind::Read, 3, "f".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "inner"),
        vec![Some("Outer".to_string())]
    );
    let outer: Vec<&DataAccess> = accesses.iter().filter(|a| a.name == "v").collect();
    assert_eq!(outer.len(), 1);
    assert_eq!(outer[0].container_base_type.as_deref(), Some("Outer"));
    assert_eq!(outer[0].container_field.as_deref(), Some("inner"));
}

/// A struct literal is no declared receiver: the row files with a NULL
/// container, consistent with untyped C rows.
#[test]
fn struct_literal_receiver_files_untyped_row() {
    let accesses = accesses_of_rust(
        "struct S { x: i32 }\n\
         fn f() -> i32 { S { x: 1 }.x }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![None]);
}

#[test]
fn tuple_await_scoped_outs_file_nothing() {
    // A tuple index is a position, not a name (`t.0`); `await` is its
    // own node; a scoped path (`foo::bar`) names no field. The `s.x`
    // control proves the fixture still parses as a function: its row
    // must be the only one filed.
    let accesses = accesses_of_rust(
        "struct S { x: i32 }\n\
         fn f(s: &S, t: (i32, i32)) -> i32 {\n\
         let _a = t.0;\n\
         let _w = s.await;\n\
         let _q = foo::bar();\n\
         s.x\n\
         }\n",
    );
    let mut names: Vec<&str> = accesses.iter().map(|a| a.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["x"], "accesses: {accesses:?}");
}

/// Raw identifiers file as written on both sides, so `s.r#type` files
/// `r#type` and joins the declared field of the same spelling.
#[test]
fn raw_identifier_files_as_written() {
    let accesses = accesses_of_rust(
        "struct S { r#type: i32 }\n\
         fn f(s: &S) -> i32 { s.r#type }\n",
    );
    assert_eq!(
        by_name(&accesses, "r#type"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "r#type"),
        vec![Some("S".to_string())]
    );
}

#[test]
fn rust_keywords_file_no_access() {
    // Keywords name no member: `s.type` and `s.self` file nothing.
    // The `s.x` control proves the fixture still parses as a
    // function: its row must be the only one filed.
    let accesses = accesses_of_rust(
        "struct S { x: i32 }\n\
         fn f(s: &S, v: i32) { s.x = v; let _a = s.type; let _b = s.self; }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Write, 2, "f".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
    let mut names: Vec<&str> = accesses.iter().map(|a| a.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["x"], "accesses: {accesses:?}");
}

/// Non-strict keywords file as written: the weak keyword `union` and
/// C keywords like `default` and `register` are legal Rust field
/// names, so only strict and reserved Rust keywords stay out.
#[test]
fn weak_keyword_fields_file_as_written() {
    let accesses = accesses_of_rust(
        "struct S { default: i32, union: i32, register: i32, x: i32 }\n\
         fn f(s: &S) -> i32 { s.default + s.union + s.register + s.x }\n",
    );
    for name in ["default", "union", "register", "x"] {
        assert_eq!(
            by_name(&accesses, name),
            vec![(AccessKind::Read, 2, "f".to_string())],
            "accesses: {accesses:?}"
        );
        assert_eq!(
            container_of(&accesses, name),
            vec![Some("S".to_string())],
            "accesses: {accesses:?}"
        );
    }
}

/// A scoped path names no field: `Box::new` files nothing.
#[test]
fn scoped_path_files_no_access() {
    let accesses = accesses_of_rust("fn f() { let _b = Box::new(1); }\n");
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

/// A receiver inside a nested function types from the narrowest scope:
/// without that the inner `s.y` files the outer function's `A`.
#[test]
fn nested_fn_receiver_types_from_narrowest_scope() {
    let accesses = accesses_of_rust(
        "struct A { x: i32 }\n\
         struct B { y: i32 }\n\
         fn outer(s: &A) -> i32 {\n\
         fn inner(s: &B) -> i32 { s.y }\n\
         s.x\n\
         }\n",
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Read, 4, "inner".to_string())]
    );
    assert_eq!(container_of(&accesses, "y"), vec![Some("B".to_string())]);
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 5, "outer".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("A".to_string())]);
}

/// `self` inside a nested impl types from the narrowest impl: without
/// that the inner `self.y` files the outer impl's `A`.
#[test]
fn nested_impl_self_types_from_narrowest_scope() {
    let accesses = accesses_of_rust(
        "struct A { x: i32 }\n\
         struct B { y: i32 }\n\
         impl A {\n\
         fn m(&self) -> i32 {\n\
         impl B { fn n(&self) -> i32 { self.y } }\n\
         self.x } }\n",
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Read, 5, "n".to_string())]
    );
    assert_eq!(container_of(&accesses, "y"), vec![Some("B".to_string())]);
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 6, "m".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("A".to_string())]);
}

/// The alias resolves only inside a function scope opened on
/// `function_item`: without that scope kind `t.x` files untyped.
#[test]
fn let_alias_types_through_function_scope() {
    let accesses = accesses_of_rust(
        "struct S { x: i32 }\n\
         fn go(s: &S) -> i32 { let t = s; t.x }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "go".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
}

fn git_run(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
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

/// The mixed tree: C rows hold four touches of `x` and two of `y`,
/// all typed `point`; C++ rows land beside them typed `Box`; Rust
/// rows land typed `S`; the Zig fixture files one row typed `S`;
/// the Python fixture files its one row typed `p.A`.
#[tokio::test]
async fn mixed_tree_rust_rows_typed_others_kept() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("point.c"),
        "struct point { int x; int y; };\n\
         int get_x(struct point *p) { return p->x; }\n\
         void set_y(struct point *p, int v) { p->y = v; }\n\
         int addr_x(struct point *p) { return &p->x != 0; }\n\
         void bump(struct point *p) { p->x++; }\n\
         int use_both(struct point *p) { return p->x + p->y; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("box.cpp"),
        "struct Box { int x; int y; };\n\
         int get(Box *p) { return p->x; }\n\
         void set(Box *p, int v) { p->y = v; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("r.rs"),
        "struct S {\n    x: i32,\n}\nfn go(s: &S) -> i32 {\n    s.x\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("z.zig"),
        "const S = struct {\n    x: u32,\n};\nfn go(s: S) u32 {\n    return s.x;\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("p.py"),
        "class A:\n    def go(self):\n        return self.x\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "mixed fixture"]);

    let git_sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    semcode::git_range::process_git_tree(
        repo,
        &git_sha,
        &[
            "c".to_string(),
            "cpp".to_string(),
            "rs".to_string(),
            "zig".to_string(),
            "py".to_string(),
        ],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    let all = db.find_data_accesses_by_name("x").await.unwrap();
    let in_file = |file: &str| {
        all.iter()
            .filter(|a| a.file_path.ends_with(file))
            .collect::<Vec<_>>()
    };
    // C rows: four touches of `x` and two of `y`, every one typed
    // `point`.
    assert_eq!(in_file("point.c").len(), 4, "C x rows: {all:?}");
    assert!(
        in_file("point.c")
            .iter()
            .all(|a| a.container_type.as_deref() == Some("point")),
        "C x containers: {all:?}"
    );
    // The C++ rows land beside them, typed through the container path.
    let boxed = db.find_data_accesses_by_container("Box").await.unwrap();
    assert_eq!(boxed.len(), 2, "both C++ touches typed Box: {boxed:?}");
    assert_eq!(in_file("box.cpp").len(), 1, "C++ x row: {all:?}");
    let y = db.find_data_accesses_by_name("y").await.unwrap();
    assert_eq!(
        y.iter()
            .filter(|a| a.file_path.ends_with("box.cpp"))
            .count(),
        1,
        "C++ y row: {y:?}"
    );
    let y_in_point: Vec<_> = y
        .iter()
        .filter(|a| a.file_path.ends_with("point.c"))
        .collect();
    assert_eq!(y_in_point.len(), 2, "C y rows: {y:?}");
    assert!(
        y_in_point
            .iter()
            .all(|a| a.container_type.as_deref() == Some("point")),
        "C y containers: {y:?}"
    );
    // The Rust row lands typed `S`.
    let rust_rows = in_file("r.rs");
    assert_eq!(rust_rows.len(), 1, "Rust x row: {all:?}");
    assert_eq!(
        rust_rows[0].container_type.as_deref(),
        Some("S"),
        "Rust x container: {all:?}"
    );
    // The same row answers the real `accesses <container> <name>` path.
    // (`S` names types in two files now, so the container query is
    // scoped to the Rust file.)
    let rust_by_container = db.find_data_accesses_by_container("S").await.unwrap();
    let rust_named: Vec<_> = rust_by_container
        .iter()
        .filter(|a| a.file_path.ends_with("r.rs"))
        .collect();
    assert_eq!(rust_named.len(), 1, "Rust S rows: {rust_by_container:?}");
    assert_eq!(
        rust_named[0].name, "x",
        "Rust S rows: {rust_by_container:?}"
    );
    // The Zig fixture files one row typed `S`; the Python fixture
    // files its one row typed `p.A`.
    let zig_rows = in_file("z.zig");
    assert_eq!(zig_rows.len(), 1, "Zig x row: {all:?}");
    assert_eq!(
        zig_rows[0].container_type.as_deref(),
        Some("S"),
        "Zig x container: {all:?}"
    );
    assert!(in_file("p.py").len() == 1, "Python x row: {all:?}");
    assert_eq!(
        in_file("p.py")[0].container_type.as_deref(),
        Some("p.A"),
        "Python x container: {all:?}"
    );
}
