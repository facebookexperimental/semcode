// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Zig member-access capture. Each test files its rows through the
// extractor; C, C++ and Rust rows land beside them, and the Python
// fixture files its one row typed `p.A`. C reference rows: four
// touches of x and two of y, all typed point.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, AccessKind, DataAccess, DatabaseManager, TreeSitterAnalyzer};

fn accesses_of_zig(source: &str) -> Vec<DataAccess> {
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    analyzer
        .analyze_source_with_metadata(source, Path::new("test.zig"), "testhash", None)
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
fn zig_read_write_addr_aug_classify() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32, y: i32, z: i32, w: i32 };\n\
         fn get(s: *S) i32 { return s.x; }\n\
         fn set(s: *S, v: i32) void { s.y = v; }\n\
         fn addr(s: *S) void { const p = &s.z; _ = p; }\n\
         fn bump(s: *S, v: i32) void { s.w += v; }\n",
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
        vec![(AccessKind::Addr, 4, "addr".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "w"),
        vec![(AccessKind::Write, 5, "bump".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
    assert_eq!(container_of(&accesses, "y"), vec![Some("S".to_string())]);
    assert_eq!(container_of(&accesses, "z"), vec![Some("S".to_string())]);
    assert_eq!(container_of(&accesses, "w"), vec![Some("S".to_string())]);
}

/// A parent-kind test alone would misfile the right-hand side: `s.y`
/// is the declaration's first named child (the write) while `t.x`
/// sits past that slot (a read).
#[test]
fn rhs_of_write_statement_stays_read() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32, y: i32 };\n\
         fn f(s: *S, t: S) void { s.y = t.x; }\n",
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Write, 2, "f".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
    assert_eq!(container_of(&accesses, "y"), vec![Some("S".to_string())]);
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
}

/// A destructure writes every target: `s.x, s.y = ...` files both as
/// writes, since both sit ahead of the declaration's `=`.
#[test]
fn destructure_targets_all_write() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32, y: i32 };\n\
         fn f(s: *S) void { s.x, s.y = .{ 1, 2 }; }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Write, 2, "f".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Write, 2, "f".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
    assert_eq!(container_of(&accesses, "y"), vec![Some("S".to_string())]);
}

/// C keywords are legal Zig field names, so only Zig's own keywords
/// filter: `s.default`, `s.int` and `s.static` file as reads typed S,
/// and so does `int` off `@typeInfo(S)`.
#[test]
fn c_keywords_file_as_zig_fields() {
    let accesses = accesses_of_zig(
        "const S = struct { default: i32, int: i32, static: i32 };\n\
         fn f(s: *S) i32 { return s.default + s.int + s.static + @typeInfo(S).int.bits; }\n",
    );
    for name in ["default", "static"] {
        assert_eq!(
            by_name(&accesses, name),
            vec![(AccessKind::Read, 2, "f".to_string())]
        );
        assert_eq!(container_of(&accesses, name), vec![Some("S".to_string())]);
    }
    // `int` files twice: off `s` (typed S) and off `@typeInfo(S)`.
    assert_eq!(
        by_name(&accesses, "int"),
        vec![
            (AccessKind::Read, 2, "f".to_string()),
            (AccessKind::Read, 2, "f".to_string())
        ]
    );
    assert_eq!(
        container_of(&accesses, "int"),
        vec![Some("S".to_string()), None]
    );
    assert_eq!(
        by_name(&accesses, "bits"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
}

/// `p.*` derefs pointer-to-S and `o.?` unwraps ?S: shedding the one
/// trailing marker types both receivers as S. Without the strip both
/// rows file untyped.
#[test]
fn deref_and_unwrap_receivers_type_through_strip() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32 };\n\
         fn f(p: *S, o: ?S) i32 { return p.*.x + o.?.x; }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![
            (AccessKind::Read, 2, "f".to_string()),
            (AccessKind::Read, 2, "f".to_string())
        ]
    );
    assert_eq!(
        container_of(&accesses, "x"),
        vec![Some("S".to_string()), Some("S".to_string())]
    );
}

/// A designator (`.x`) is a receiver-less access: the no-receiver
/// filter drops it by construction.
#[test]
fn designator_files_no_access() {
    let accesses = accesses_of_zig(
        "const T = struct { x: i32 };\n\
         fn f() void { const t = T{ .x = 1 }; _ = t; }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

/// `ns.Box{}` constructs the named type: the access holds the type,
/// not data, so it files nothing.
#[test]
fn constructed_type_files_no_access() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32 };\n\
         const ns = struct { pub const Box = struct { y: i32 }; };\n\
         fn f(s: *S) i32 { const b = ns.Box{}; _ = b; return s.x; }\n",
    );
    let mut names: Vec<&str> = accesses.iter().map(|a| a.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["x"], "accesses: {accesses:?}");
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
}

/// A type annotation holds no read at any depth: the namespaced
/// parameter and return types and the variable annotation file
/// nothing, and neither does the comptime length `[s.len]u8`, which
/// nests the value-shaped access `s.len` inside a type. The `s.x`
/// control proves the fixture still parses as a function: its row
/// must be the only one filed.
#[test]
fn type_annotations_file_no_access() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32, len: usize };\n\
         const ns = struct { pub const Box = struct { y: i32 }; };\n\
         fn g(a: ns.Box, s: *S) ns.Box {\n\
         var q: ns.Box = undefined;\n\
         var arr: [s.len]u8 = undefined;\n\
         _ = a;\n\
         _ = q;\n\
         _ = arr;\n\
         return s.x;\n\
         }\n",
    );
    let mut names: Vec<&str> = accesses.iter().map(|a| a.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["x"], "accesses: {accesses:?}");
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 9, "g".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
}

/// `@TypeOf` never evaluates its operand: an access inside files no
/// row. The trailing `s.x` control proves the fixture still parses
/// as a function.
#[test]
fn typeof_operand_files_no_access() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32 };\n\
         fn f(s: *S) void { const n = @sizeOf(@TypeOf(s.x)); _ = n; _ = s.x; }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
}

/// Receivers bound by `@import` stay reads: `std.debug.print` files
/// `debug` off `std` and `print` off `std.debug`, consistent with C
/// chain behavior. `@import` states no type, so both rows file with
/// a NULL container.
#[test]
fn import_bound_receivers_file_as_reads() {
    let accesses = accesses_of_zig(
        "const std = @import(\"std\");\n\
         fn f() void { std.debug.print(\"hi\", .{}); }\n",
    );
    let debug: Vec<&DataAccess> = accesses.iter().filter(|a| a.name == "debug").collect();
    assert_eq!(debug.len(), 1, "accesses: {accesses:?}");
    assert_eq!(debug[0].access, AccessKind::Read);
    assert_eq!(debug[0].receiver_expr.as_deref(), Some("std"));
    assert_eq!(debug[0].container_type, None);
    let print: Vec<&DataAccess> = accesses.iter().filter(|a| a.name == "print").collect();
    assert_eq!(print.len(), 1, "accesses: {accesses:?}");
    assert_eq!(print[0].access, AccessKind::Read);
    assert_eq!(print[0].receiver_expr.as_deref(), Some("std.debug"));
    assert_eq!(print[0].container_base_type.as_deref(), None);
}

/// A Zig fn-pointer field looks like a method call, so the syntax
/// cannot tell the two apart: call heads stay rows.
#[test]
fn method_head_files_as_read() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32, pub fn compute(self: *S, v: i32) i32 { return self.x + v; } };\n\
         fn f(s: *S) i32 { return s.compute(1); }\n",
    );
    assert_eq!(
        by_name(&accesses, "compute"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "compute"),
        vec![Some("S".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 1, "compute".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
}

#[test]
fn zig_chain_reads_inner_and_types_outer_through_base() {
    let accesses = accesses_of_zig(
        "const Inner = struct { v: i32 };\n\
         const Outer = struct { inner: Inner };\n\
         fn f(o: *Outer) i32 { return o.inner.v; }\n",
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

/// Quoted members file as written on both sides, so `s.@"error"`
/// files `@"error"` and joins the declared field of the same
/// spelling.
#[test]
fn quoted_member_files_as_written() {
    let accesses = accesses_of_zig(
        "const S = struct { @\"error\": i32 };\n\
         fn f(s: *S) i32 { return s.@\"error\"; }\n",
    );
    assert_eq!(
        by_name(&accesses, "@\"error\""),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "@\"error\""),
        vec![Some("S".to_string())]
    );
}

/// The `var` annotation types through the `function_declaration`
/// scope: without that scope kind `s.x` files untyped.
#[test]
fn var_local_types_through_function_scope() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32 };\n\
         fn f(q: *S) i32 { var s: *S = q; return s.x; }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
    assert_eq!(container_of(&accesses, "x"), vec![Some("S".to_string())]);
}

/// Test bodies attribute through the function list: the caller is the
/// test's name.
#[test]
fn test_body_attributes_to_test_name() {
    let accesses = accesses_of_zig(
        "const S = struct { x: i32 };\n\
         test \"reads x\" { var s: *S = undefined; _ = s.x; }\n",
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Read, 2, "\"reads x\"".to_string())]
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
/// rows land typed `S`; Zig rows land typed `S`; the Python fixture
/// files its one row typed `p.A`.
#[tokio::test]
async fn mixed_tree_zig_rows_typed_others_kept() {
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
    // The Zig row lands typed `S`.
    let zig_rows = in_file("z.zig");
    assert_eq!(zig_rows.len(), 1, "Zig x row: {all:?}");
    assert_eq!(
        zig_rows[0].container_type.as_deref(),
        Some("S"),
        "Zig x container: {all:?}"
    );
    // The same row answers the real `accesses <container> <name>` path.
    let zig_by_container = db.find_data_accesses_by_container("S").await.unwrap();
    let zig_named: Vec<_> = zig_by_container
        .iter()
        .filter(|a| a.file_path.ends_with("z.zig"))
        .collect();
    assert_eq!(zig_named.len(), 1, "Zig S rows: {zig_by_container:?}");
    assert_eq!(zig_named[0].name, "x", "Zig S rows: {zig_by_container:?}");
    // The Python fixture files its one row typed `p.A`.
    assert!(in_file("p.py").len() == 1, "Python x row: {all:?}");
    assert_eq!(
        in_file("p.py")[0].container_type.as_deref(),
        Some("p.A"),
        "Python x container: {all:?}"
    );
}
