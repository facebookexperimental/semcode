// SPDX-License-Identifier: MIT OR Apache-2.0
//
// C++ member-access capture. Each test files its rows through the
// extractor; the Rust and Zig fixtures file one row each beside
// them, and the Python fixture files its one row typed `p.A`. C
// reference rows: four touches
// of x and two of y, all typed point.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, AccessKind, DataAccess, DatabaseManager, TreeSitterAnalyzer};

fn accesses_of_cpp(source: &str) -> Vec<DataAccess> {
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    analyzer
        .analyze_source_with_metadata(source, Path::new("test.cpp"), "testhash", None)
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
fn cpp_read_write_addr_bump_classify() {
    let accesses = accesses_of_cpp(
        "struct Box { int x; int y; int z; int w; };\n\
         int get(Box *p) { return p->x; }\n\
         void set(Box *p, int v) { p->y = v; }\n\
         int addr(Box *p) { return &p->z != 0; }\n\
         void bump(Box *p) { p->w++; }\n",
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
    assert_eq!(container_of(&accesses, "x"), vec![Some("Box".to_string())]);
}

/// Without the `this` rule `this->m` files untyped: the container
/// assert pins the enclosing-class typing.
#[test]
fn this_types_from_enclosing_class() {
    let accesses = accesses_of_cpp(
        "struct Box { int m; void touch(); };\n\
         void Box::touch() { this->m = 1; }\n",
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![(AccessKind::Write, 2, "touch".to_string())]
    );
    assert_eq!(container_of(&accesses, "m"), vec![Some("Box".to_string())]);
}

/// In a namespace `this->m` takes the full owner path, `outer::Box`.
/// The `p->m` access through a parameter may file under the type as
/// written (`Box`) or the qualified one, so only `this` is pinned.
#[test]
fn namespaced_this_types_with_the_full_owner_path() {
    let accesses = accesses_of_cpp(
        "namespace outer {\n\
         struct Box { int m; void touch(); };\n\
         void Box::touch() { this->m = 1; }\n\
         void g(Box *p) { p->m = 2; }\n\
         }\n",
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![
            (AccessKind::Write, 3, "touch".to_string()),
            (AccessKind::Write, 4, "g".to_string())
        ]
    );
    let containers: Vec<_> = accesses
        .iter()
        .filter(|a| a.name == "m")
        .map(|a| (a.caller_name.as_str(), a.container_type.as_deref()))
        .collect();
    assert_eq!(
        containers[0],
        ("touch", Some("outer::Box")),
        "{containers:?}"
    );
    assert!(
        matches!(containers[1], ("g", Some("Box" | "outer::Box"))),
        "{containers:?}"
    );
}

/// Recording `field` text as-is would file `f<int>`: the bare-name
/// assert pins the template-member reduction.
#[test]
fn template_member_files_bare_name() {
    let accesses = accesses_of_cpp(
        "struct T { template <typename U> void f(U u); };\n\
         void tm(T &b) { b.f<int>(1); }\n",
    );
    assert_eq!(
        by_name(&accesses, "f"),
        vec![(AccessKind::Read, 2, "tm".to_string())]
    );
    assert!(
        accesses.iter().all(|a| a.name != "f<int>"),
        "template member files under its bare name: {accesses:?}"
    );
}

#[test]
fn method_head_files_as_read() {
    // A call head `c->run(1)` stays a Read: in a C header parsed as
    // C++, the same syntax is a call through a function-pointer field.
    let accesses = accesses_of_cpp(
        "struct Box { void run(int v); };\n\
         void call(Box *c) { c->run(1); }\n",
    );
    assert_eq!(
        by_name(&accesses, "run"),
        vec![(AccessKind::Read, 2, "call".to_string())]
    );
}

#[test]
fn cpp_chain_reads_inner_and_types_outer_through_base() {
    let accesses = accesses_of_cpp(
        "struct Box { int m; };\n\
         struct Holder { Box b; };\n\
         int chain(Holder *h) { return h->b.m; }\n",
    );
    assert_eq!(
        by_name(&accesses, "b"),
        vec![(AccessKind::Read, 3, "chain".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![(AccessKind::Read, 3, "chain".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "b"),
        vec![Some("Holder".to_string())]
    );
    let outer: Vec<&DataAccess> = accesses.iter().filter(|a| a.name == "m").collect();
    assert_eq!(outer.len(), 1);
    assert_eq!(outer[0].container_base_type.as_deref(), Some("Holder"));
    assert_eq!(outer[0].container_field.as_deref(), Some("b"));
}

/// Without the skip the walk would file a row for the operand: the
/// no-row assert pins the `sizeof` exclusion.
#[test]
fn sizeof_operand_files_no_access() {
    let accesses = accesses_of_cpp(
        "struct Box { int m; };\n\
         int sz(Box *p) { return sizeof(p->m); }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

/// Typing `auto` receivers would file `v.x` under `auto`: the None
/// assert pins the placeholder exclusion, and the qualified and
/// template spellings beside it pin the other two type arms.
#[test]
fn receiver_typing_qualified_template_auto() {
    let accesses = accesses_of_cpp(
        "namespace ns { struct Box { int x; }; }\n\
         template <typename T> struct Tmpl { T x; };\n\
         void typed(ns::Box a, Tmpl<int> b, auto v) {\n\
         \ta.x;\n\
         \tb.x;\n\
         \tv.x;\n\
         }\n",
    );
    let of = |receiver: &str| {
        accesses
            .iter()
            .find(|a| a.receiver_expr.as_deref() == Some(receiver))
            .unwrap_or_else(|| panic!("no access on {receiver}: {accesses:?}"))
            .container_type
            .clone()
    };
    assert_eq!(of("a"), Some("ns::Box".to_string()));
    assert_eq!(of("b"), Some("Tmpl".to_string()));
    assert_eq!(of("v"), None);
}

#[test]
fn static_implicit_delete_outs_file_nothing() {
    // Static data is a `qualified_identifier`: the grammar cannot tell a
    // class scope apart from a namespace scope, so the walk files none
    // of them. Implicit `this` (`m = v`) and `delete` have no
    // `field_expression` either.
    let accesses = accesses_of_cpp(
        "struct C { static int count; static void run(); int m; void set(int v); };\n\
         namespace ns { int g; }\n\
         int get_count() { return C::count; }\n\
         void do_run() { C::run(); }\n\
         int get_g() { return ns::g; }\n\
         void C::set(int v) { m = v; }\n\
         void del(C *p) { delete p; }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn qualified_member_files_leaf_name() {
    // `d->D::m` names `m`: the qualified name unwraps to its leaf.
    let accesses = accesses_of_cpp(
        "struct D { int m; };\n\
         void set(D *d) { d->D::m = 1; }\n",
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![(AccessKind::Write, 2, "set".to_string())]
    );
    assert_eq!(container_of(&accesses, "m"), vec![Some("D".to_string())]);
    assert!(
        accesses.iter().all(|a| a.name != "D::m"),
        "qualified member files under its leaf: {accesses:?}"
    );
}

#[test]
fn nested_qualified_files_leaf_name() {
    // `d->A::B::m` names `m`: each qualified level unwraps to its
    // `name` child until the leaf.
    let accesses = accesses_of_cpp(
        "struct A { struct B { int m; }; };\n\
         struct D : A::B {};\n\
         void set(D *d) { d->A::B::m = 1; }\n",
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![(AccessKind::Write, 3, "set".to_string())]
    );
    assert_eq!(container_of(&accesses, "m"), vec![Some("D".to_string())]);
    assert!(
        accesses.iter().all(|a| !a.name.contains("::")),
        "nested qualified member files under its leaf: {accesses:?}"
    );
}

#[test]
fn qualified_template_member_files_bare_name() {
    // `d->D::f<int>` names `f`: the qualified name unwraps to the
    // member template, which names its bare name.
    let accesses = accesses_of_cpp(
        "struct D { template <typename U> void f(U u); };\n\
         void tm(D *d) { d->D::f<int>(1); }\n",
    );
    assert_eq!(
        by_name(&accesses, "f"),
        vec![(AccessKind::Read, 2, "tm".to_string())]
    );
    assert_eq!(container_of(&accesses, "f"), vec![Some("D".to_string())]);
}

#[test]
fn qualified_dependent_template_files_bare_name() {
    // `d->D::template f<int>` names `f`: through the dependent name
    // to the member template to its bare name.
    let accesses = accesses_of_cpp(
        "struct D { template <typename U> void f(U u); };\n\
         void tm(D *d) { d->D::template f<int>(1); }\n",
    );
    assert_eq!(
        by_name(&accesses, "f"),
        vec![(AccessKind::Read, 2, "tm".to_string())]
    );
    assert_eq!(container_of(&accesses, "f"), vec![Some("D".to_string())]);
}

#[test]
fn dependent_template_files_bare_name() {
    // `t.template f<int>()` names `f`: the dependent name unwraps to
    // the member template it stands for.
    let accesses = accesses_of_cpp(
        "struct T { template <typename U> void f(U u); };\n\
         void tm(T &t) { t.template f<int>(); }\n",
    );
    assert_eq!(
        by_name(&accesses, "f"),
        vec![(AccessKind::Read, 2, "tm".to_string())]
    );
}

#[test]
fn destructor_call_files_no_access() {
    // `p->~Box()` runs the destructor: it names no data member.
    let accesses = accesses_of_cpp(
        "struct Box { ~Box(); };\n\
         void destroy(Box *p) { p->~Box(); }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn qualified_destructor_misparse_files_no_access() {
    // `d->D::~D()` misparses with the `~` as an `ERROR` child of the
    // qualified name: the leaf would be the class, not a member, so
    // the access files nothing.
    let accesses = accesses_of_cpp(
        "struct D { ~D(); };\n\
         void destroy(D *d) { d->D::~D(); }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn pointer_to_member_files_no_access() {
    // `p->*pm` and `b.*pm` name the pointer variable `pm`, not a
    // member: neither form files a row.
    let accesses = accesses_of_cpp(
        "struct Box { int m; };\n\
         int arrow(Box *p, int Box::*pm) { return p->*pm; }\n\
         int dot(Box b, int Box::*pm) { return b.*pm; }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn error_without_star_keeps_row() {
    // Only the misparsed `*` skips: an `ERROR` without one keeps its
    // row, so `p->@m` files `m`.
    let accesses = accesses_of_cpp(
        "struct Box { int m; };\n\
         int f(Box *p) { return p->@m; }\n",
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![(AccessKind::Read, 2, "f".to_string())]
    );
    assert_eq!(container_of(&accesses, "m"), vec![Some("Box".to_string())]);
}

#[test]
fn cpp_keywords_file_no_access() {
    // Keywords name no member: `p->this` and `p->new` file nothing.
    // The `p->m` control proves the fixture still parses as a
    // function: its row must be the only one filed.
    let accesses = accesses_of_cpp(
        "struct Box { int m; };\n\
         void f(Box *p, int v) { p->m = v; p->this; p->new = v; }\n",
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![(AccessKind::Write, 2, "f".to_string())]
    );
    assert_eq!(container_of(&accesses, "m"), vec![Some("Box".to_string())]);
    let mut names: Vec<&str> = accesses.iter().map(|a| a.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["m"], "accesses: {accesses:?}");
}

#[test]
fn decltype_operand_files_no_access() {
    // `decltype` never evaluates its operand: the member read inside
    // files nothing.
    let accesses = accesses_of_cpp(
        "struct Box { int m; };\n\
         void dm(Box *p) { decltype(p->m) v = 0; }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn noexcept_operand_files_no_access() {
    // `noexcept` never evaluates its operand: the member read inside
    // files nothing.
    let accesses = accesses_of_cpp(
        "struct Box { int n; };\n\
         bool nm(Box *p) { return noexcept(p->n); }\n",
    );
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn requires_body_files_no_access() {
    // A `requires` body never runs: the member read inside files nothing.
    let accesses =
        accesses_of_cpp("template <typename T> bool has_m() { return requires (T t) { t.m; }; }\n");
    assert!(accesses.is_empty(), "accesses: {accesses:?}");
}

#[test]
fn qualified_and_template_types_register_containers() {
    // The type-name arms are shared with registration capture: a
    // qualified or template container type names its container.
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    let analysis = analyzer
        .analyze_source_with_metadata(
            "namespace ns { struct ops2 { void (*run)(); }; }\n\
             template <typename T> struct tops { void (*run)(); };\n\
             void fn();\n\
             ns::ops2 g2 = { .run = fn };\n\
             tops<int> g3 = { .run = fn };\n",
            Path::new("test.cpp"),
            "testhash",
            None,
        )
        .unwrap();
    let containers: Vec<&str> = analysis
        .registrations
        .iter()
        .map(|registration| registration.container_type.as_str())
        .collect();
    assert!(
        containers.contains(&"ns::ops2"),
        "qualified container registers: {containers:?}"
    );
    assert!(
        containers.contains(&"tops"),
        "template container registers: {containers:?}"
    );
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
/// all typed `point`; C++ rows land beside them typed `Box`; the Rust
/// fixture files one row typed `S`; the Zig fixture files one row
/// typed `S`; the Python fixture files its one row typed `p.A`.
#[tokio::test]
async fn mixed_tree_cpp_rows_typed_others_zero() {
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
    // The Rust fixture files one row typed `S`; the Zig fixture
    // files one row typed `S`; the Python fixture files its one row
    // typed `p.A`.
    let rust_rows = in_file("r.rs");
    assert_eq!(rust_rows.len(), 1, "Rust x row: {all:?}");
    assert_eq!(
        rust_rows[0].container_type.as_deref(),
        Some("S"),
        "Rust x container: {all:?}"
    );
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
