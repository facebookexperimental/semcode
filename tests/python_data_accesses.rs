// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Python member-access capture. Each test files its rows through the
// extractor; the C, C++, Rust, and Zig fixtures file one row each
// beside them, and every language's suite carries a Python control
// asserting the exact rows the equivalent Python files.
use std::path::Path;

use semcode::{AccessKind, DataAccess, TreeSitterAnalyzer, EXTRACTION_REVISION_PYTHON};

fn accesses_of_py(source: &str) -> Vec<DataAccess> {
    let mut analyzer = TreeSitterAnalyzer::new().unwrap();
    analyzer
        .analyze_source_with_metadata(source, Path::new("test.py"), "testhash", None)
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

fn receiver_of(accesses: &[DataAccess], name: &str) -> Vec<Option<String>> {
    accesses
        .iter()
        .filter(|a| a.name == name)
        .map(|a| a.receiver_expr.clone())
        .collect()
}

/// Without the `self` rule `self.m` files untyped: the container
/// asserts pin the enclosing-class typing, and the write/read split
/// pins target-position classification.
#[test]
fn self_read_write_from_enclosing_class() {
    let accesses = accesses_of_py(
        "class Box:\n\
         \x20   def touch(self):\n\
         \x20       x = self.m\n\
         \x20       self.n = 1\n",
    );
    assert_eq!(
        by_name(&accesses, "m"),
        vec![(AccessKind::Read, 3, "touch".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "n"),
        vec![(AccessKind::Write, 4, "touch".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "m"),
        vec![Some("test.Box".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "n"),
        vec![Some("test.Box".to_string())]
    );
}

/// Destructuring targets write: tuple and list patterns climb to the
/// assignment's left, while the right-hand side still reads.
#[test]
fn destructuring_targets_write() {
    let accesses = accesses_of_py("self.a, self.b = p.q\n[self.c] = r.s\n");
    assert_eq!(
        by_name(&accesses, "a"),
        vec![(AccessKind::Write, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "b"),
        vec![(AccessKind::Write, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "c"),
        vec![(AccessKind::Write, 2, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "q"),
        vec![(AccessKind::Read, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "s"),
        vec![(AccessKind::Read, 2, String::new())]
    );
}

/// `del` removes the name: targets write, also under `list`, `tuple`,
/// parentheses, and a bare comma list.
#[test]
fn del_targets_write() {
    let accesses =
        accesses_of_py("del self.z\ndel [a.x]\ndel (b.y, c.z)\ndel (d.w)\ndel e.v, f.u\n");
    for (name, line) in [
        ("z", 1),
        ("x", 2),
        ("y", 3),
        ("z", 3),
        ("w", 4),
        ("v", 5),
        ("u", 5),
    ] {
        assert_eq!(
            by_name(&accesses, name)
                .iter()
                .find(|(_, l, _)| *l == line)
                .map(|(k, _, _)| *k),
            Some(AccessKind::Write),
            "del target {name} on line {line}"
        );
    }
}

/// `self.x += 1` writes `x` once: the compound form assigns its left
/// exactly like the plain form, with no extra read row.
#[test]
fn augassign_files_one_write() {
    let accesses = accesses_of_py("class B:\n\x20   def bump(self):\n\x20       self.x += 1\n");
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Write, 3, "bump".to_string())]
    );
}

/// A method call runs the method: `self.cb(1)` files nothing, while
/// the same attribute as an argument files its row. A parenthesized
/// head calls all the same.
#[test]
fn call_head_files_nothing() {
    let accesses = accesses_of_py("self.cb(1)\nprint(os.path.sep)\n(self.d)(2)\n(x.e)\n");
    assert!(accesses.iter().all(|a| a.name != "cb"));
    assert!(accesses.iter().all(|a| a.name != "d"));
    assert_eq!(
        by_name(&accesses, "sep"),
        vec![(AccessKind::Read, 2, String::new())]
    );
    assert_eq!(
        receiver_of(&accesses, "sep"),
        vec![Some("os.path".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "path"),
        vec![(AccessKind::Read, 2, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "e"),
        vec![(AccessKind::Read, 4, String::new())]
    );
}

/// The grammar misreads `type(self).f = v` as an alias statement: both
/// sides still file, the target as a write and the value as a read.
/// Real aliases file nothing, generic ones (`type X[T] = a.B[T]`)
/// included.
#[test]
fn misparsed_alias_files_both_sides() {
    let accesses = accesses_of_py(
        "type(self).fakesock = self.sock\ntype X = a.B\ntype Y[T] = a.C[T]\ntype Z[T: a.Gadget] = c.E\n",
    );
    assert_eq!(
        by_name(&accesses, "fakesock"),
        vec![(AccessKind::Write, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "sock"),
        vec![(AccessKind::Read, 1, String::new())]
    );
    assert!(accesses.iter().all(|a| a.name != "B"));
    assert!(accesses.iter().all(|a| a.name != "C"));
    assert!(accesses.iter().all(|a| a.name != "Gadget"));
    assert!(accesses.iter().all(|a| a.name != "E"));
}

/// A decorator's top expression is applied as a call: `@pkg.mod.deco`
/// files `mod` but not `deco`, and `@app.route("/x")` files nothing
/// while its string argument files nothing either.
#[test]
fn decorator_top_files_nothing_deeper_files() {
    let accesses = accesses_of_py("@pkg.mod.deco\n@app.route(\"/x\")\ndef g():\n\x20   pass\n");
    assert!(accesses.iter().all(|a| a.name != "deco"));
    assert!(accesses.iter().all(|a| a.name != "route"));
    assert_eq!(
        by_name(&accesses, "mod"),
        vec![(AccessKind::Read, 1, String::new())]
    );
}

/// Annotations name types, not data: `p: mod.Foo` files nothing, and
/// `a.b.c: T` reads `b` with no row for `c`.
#[test]
fn annotations_file_nothing_but_inner_reads() {
    let accesses = accesses_of_py("p: mod.Foo\na.b.c: T\nx: int\n");
    assert!(accesses.iter().all(|a| a.name != "Foo"));
    assert!(accesses.iter().all(|a| a.name != "c"));
    assert_eq!(
        by_name(&accesses, "b"),
        vec![(AccessKind::Read, 2, String::new())]
    );
}

/// An annotated assignment with a value writes once: `self.x: a.B = v`
/// files one write row for `x` and no row for the annotation.
#[test]
fn annotated_init_files_one_write() {
    let accesses = accesses_of_py("class B:\n\x20   def f(self):\n\x20       self.x: a.B = v\n");
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Write, 3, "f".to_string())]
    );
    assert!(accesses.iter().all(|a| a.name != "B"));
    assert_eq!(
        container_of(&accesses, "x"),
        vec![Some("test.B".to_string())]
    );
}

/// `with` aliases and `for` targets bind: both write, including through
/// tuples; the iterated value still reads.
#[test]
fn with_alias_and_for_target_write() {
    let accesses = accesses_of_py(
        "with open(p) as self.fh:\n\x20   pass\nfor (a.x, b.y) in q.w:\n\x20   pass\n",
    );
    assert_eq!(
        by_name(&accesses, "fh"),
        vec![(AccessKind::Write, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Write, 3, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Write, 3, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "w"),
        vec![(AccessKind::Read, 3, String::new())]
    );
}

/// The star binds to the first name of the chain: `*a.x` files as
/// `a.x` in target and index position alike, whatever surrounds the
/// star.
#[test]
fn starred_chain_files_inner() {
    let accesses = accesses_of_py(
        "(*a.x, b) = z\n[*a.x] = z\nx[*a.x] = 1\nx[1, *a.x] = 1\n[c.y, *a.x] = z\n[*a.x, *b.w] = z\n",
    );
    assert_eq!(by_name(&accesses, "x").len(), 6);
    assert_eq!(
        receiver_of(&accesses, "x"),
        vec![
            Some("a".to_string()),
            Some("a".to_string()),
            Some("a".to_string()),
            Some("a".to_string()),
            Some("a".to_string()),
            Some("a".to_string())
        ]
    );
    let kinds: Vec<AccessKind> = by_name(&accesses, "x").iter().map(|(k, _, _)| *k).collect();
    assert_eq!(
        kinds,
        vec![
            AccessKind::Write,
            AccessKind::Write,
            AccessKind::Read,
            AccessKind::Read,
            AccessKind::Write,
            AccessKind::Write
        ]
    );
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Write, 5, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "w"),
        vec![(AccessKind::Write, 6, String::new())]
    );
}

/// A with-as list target binds: `[*a.x, b]` writes through the star.
#[test]
fn with_as_list_target_writes() {
    let accesses =
        accesses_of_py("with f() as [*a.x, b]:\n\x20   pass\nwith g() as (c.y, d):\n\x20   pass\n");
    assert_eq!(
        by_name(&accesses, "x"),
        vec![(AccessKind::Write, 1, String::new())]
    );
    assert_eq!(receiver_of(&accesses, "x"), vec![Some("a".to_string())]);
    assert_eq!(
        by_name(&accesses, "y"),
        vec![(AccessKind::Write, 3, String::new())]
    );
}

/// A star on a longer chain files as the chain: `*a.b.c` reads and
/// writes `c` on `a.b`, and the inner `*a.b` reads `b` on `a`.
#[test]
fn deep_starred_chain_files_chain() {
    let accesses = accesses_of_py("y = [*a.b.c]\n[*a.b.c] = z\n");
    assert_eq!(
        by_name(&accesses, "c"),
        vec![
            (AccessKind::Read, 1, String::new()),
            (AccessKind::Write, 2, String::new())
        ]
    );
    assert_eq!(
        receiver_of(&accesses, "c"),
        vec![Some("a.b".to_string()), Some("a.b".to_string())]
    );
    assert_eq!(
        by_name(&accesses, "b"),
        vec![
            (AccessKind::Read, 1, String::new()),
            (AccessKind::Read, 2, String::new())
        ]
    );
    assert_eq!(
        receiver_of(&accesses, "b"),
        vec![Some("a".to_string()), Some("a".to_string())]
    );
}

/// Defaults evaluate in the enclosing scope: a body local shadowing a
/// global must not type the default, while the body itself still sees
/// the local.
#[test]
fn default_uses_enclosing_scope() {
    let accesses = accesses_of_py(
        "x = make_x()\ndef f(p=x.field):\n\x20   x: mod.C = other()\n\x20   return x.v\n",
    );
    assert_eq!(container_of(&accesses, "field"), vec![None]);
    assert_eq!(
        container_of(&accesses, "v"),
        vec![Some("mod.C".to_string())]
    );
}

/// A subscript reads its value and its index: `self.items[0]` reads
/// `items`, and an attribute index reads too. Deleting an entry reads
/// the container the same way: `del self.cache[k]` reads `cache`.
#[test]
fn subscript_value_and_index_read() {
    let accesses = accesses_of_py("self.items[p.v] = 1\ndel self.cache[k]\n");
    assert_eq!(
        by_name(&accesses, "items"),
        vec![(AccessKind::Read, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "v"),
        vec![(AccessKind::Read, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "cache"),
        vec![(AccessKind::Read, 2, String::new())]
    );
}

/// Soft keywords are legal attribute names: `obj.match` and `obj.type`
/// file rows like any other attribute.
#[test]
fn soft_keywords_file_rows() {
    let accesses = accesses_of_py("obj.match = obj.type\n");
    assert_eq!(
        by_name(&accesses, "match"),
        vec![(AccessKind::Write, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "type"),
        vec![(AccessKind::Read, 1, String::new())]
    );
}

/// C keywords are legal attribute names too: without the empty Python
/// filter, `obj.default` and `obj.case` would file nothing.
#[test]
fn c_keywords_file_rows() {
    let accesses = accesses_of_py("obj.default = obj.case\n");
    assert_eq!(
        by_name(&accesses, "default"),
        vec![(AccessKind::Write, 1, String::new())]
    );
    assert_eq!(
        by_name(&accesses, "case"),
        vec![(AccessKind::Read, 1, String::new())]
    );
}

/// An annotated parameter types its uses: `p: mod.Foo` types `p.v`,
/// while an unannotated parameter stays untyped.
#[test]
fn annotated_param_types_uses() {
    let accesses = accesses_of_py("def f(p: mod.Foo, q):\n\x20   a = p.v\n\x20   b = q.w\n");
    assert_eq!(
        container_of(&accesses, "v"),
        vec![Some("mod.Foo".to_string())]
    );
    assert_eq!(container_of(&accesses, "w"), vec![None]);
}

/// `*args` binds nothing even when annotated: the annotation describes
/// the packed items, not the tuple — while a plain annotated parameter
/// beside it still types.
#[test]
fn starred_params_bind_nothing() {
    let accesses =
        accesses_of_py("def f(a: mod.Foo, *args: str, **kw: float):\n\x20   x = args.v\n");
    assert!(accesses
        .iter()
        .all(|a| a.name != "str" && a.name != "float"));
    assert_eq!(container_of(&accesses, "v"), vec![None]);
}

/// `cls` in a classmethod and `self` in a plain method both name the
/// enclosing class; a staticmethod's first parameter is ordinary.
#[test]
fn classmethod_and_staticmethod_first_params() {
    let accesses = accesses_of_py(
        "class K:\n\
         \x20   @classmethod\n\
         \x20   def make(cls):\n\
         \x20       return cls.v\n\
         \x20   @staticmethod\n\
         \x20   def help(s):\n\
         \x20       return s.w\n",
    );
    assert_eq!(
        container_of(&accesses, "v"),
        vec![Some("test.K".to_string())]
    );
    assert_eq!(container_of(&accesses, "w"), vec![None]);
}

/// A first parameter spelled anything but `self` in a plain method is
/// not the instance: only the `self` spelling binds.
#[test]
fn non_self_first_param_binds_nothing() {
    let accesses = accesses_of_py("class K:\n\x20   def m(this):\n\x20       return this.v\n");
    assert_eq!(container_of(&accesses, "v"), vec![None]);
}

/// A `self` in a nested function is not the instance: only a method's
/// own `self` binds.
#[test]
fn nested_self_binds_nothing() {
    let accesses = accesses_of_py(
        "class K:\n\x20   def outer(self):\n\x20       def inner(self):\n\x20           return self.v\n",
    );
    assert_eq!(container_of(&accesses, "v"), vec![None]);
}

/// A `self` in a class defined in a function names the qualified
/// path, `test.f.<locals>.K`: the same spelling call edges use.
#[test]
fn local_class_self_uses_qualified_path() {
    let accesses = accesses_of_py(
        "def f():\n\x20   class K:\n\x20       def m(self):\n\x20           return self.v\n",
    );
    assert_eq!(
        by_name(&accesses, "v"),
        vec![(AccessKind::Read, 4, "m".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "v"),
        vec![Some("test.f.<locals>.K".to_string())]
    );
}

/// A default must not borrow its own not-yet-bound parameter: in
/// `def m(self, d=self.q)`, `q` is untyped even though `self` names
/// the class.
#[test]
fn own_param_default_untyped() {
    let accesses = accesses_of_py("class K:\n\x20   def m(self, d=self.q):\n\x20       return d\n");
    assert_eq!(container_of(&accesses, "q"), vec![None]);
}

/// `Any`, `object`, and a bare `Optional` name no class, qualified or
/// not — and quoted alike.
#[test]
fn synonym_annotations_bind_nothing() {
    let accesses = accesses_of_py(
        "import typing\n\
         from typing import Optional\n\
         def f(a: Any, b: object, c: Optional, d: typing.Any):\n\
         \x20   x = a.v\n\
         \x20   y = b.w\n\
         \x20   z = c.u\n\
         \x20   t = d.s\n\
         def g(e: \"Any\", h: \"typing.object\", i: \"Optional\", j: Optional[\"Any\"]):\n\
         \x20   x = e.v\n\
         \x20   y = h.w\n\
         \x20   z = i.u\n\
         \x20   t = j.s\n",
    );
    for name in ["v", "w", "u", "s"] {
        assert_eq!(
            container_of(&accesses, name),
            vec![None, None],
            "{name} untyped"
        );
    }
}

/// A name declared twice with different types stays untyped, and a
/// third declaration never revives it: the scope cannot say which one
/// a use refers to.
#[test]
fn conflicting_annotations_stay_untyped() {
    let accesses = accesses_of_py(
        "def f():\n\x20   x: mod.Alias = a()\n\x20   x: mod.B = b()\n\x20   x: mod.Alias = c()\n\x20   return x.v\n",
    );
    assert_eq!(container_of(&accesses, "v"), vec![None]);
}

/// An annotated local types its later uses: `x: Foo` binds `x` for the
/// rest of the body.
#[test]
fn annotated_local_types_uses() {
    let accesses = accesses_of_py("def f():\n\x20   x: mod.Foo = make()\n\x20   return x.v\n");
    assert_eq!(
        container_of(&accesses, "v"),
        vec![Some("mod.Foo".to_string())]
    );
}

/// `Optional[X]` strips to `X`: the annotation states one type.
/// Other subscripts state none.
#[test]
fn optional_strips_other_subscripts_untyped() {
    let accesses = accesses_of_py(
        "from typing import Optional\n\
         def f(a: typing.Optional[mod.Foo], b: list[mod.Bar]):\n\
         \x20   x = a.v\n\
         \x20   y = b.w\n\
         def g(c: Optional[mod.Baz], d: mod.Qux | None, e: mod.M | mod.N):\n\
         \x20   x = c.u\n\
         \x20   y = d.t\n\
         \x20   z = e.s\n",
    );
    assert_eq!(
        container_of(&accesses, "v"),
        vec![Some("mod.Foo".to_string())]
    );
    assert_eq!(container_of(&accesses, "w"), vec![None]);
    assert_eq!(
        container_of(&accesses, "u"),
        vec![Some("mod.Baz".to_string())]
    );
    assert_eq!(
        container_of(&accesses, "t"),
        vec![Some("mod.Qux".to_string())]
    );
    assert_eq!(container_of(&accesses, "s"), vec![None]);
}

/// A string annotation is a forward reference: `"Bar"` types by its
/// contents, while a string naming no plain or dotted path types
/// nothing.
#[test]
fn string_annotation_types_by_contents() {
    let accesses = accesses_of_py(
        "def f(a: \"mod.Bar\", b: \"list[mod.Foo]\"):\n\x20   x = a.v\n\x20   y = b.w\n",
    );
    assert_eq!(
        container_of(&accesses, "v"),
        vec![Some("mod.Bar".to_string())]
    );
    assert_eq!(container_of(&accesses, "w"), vec![None]);
}

/// Module-level names type nothing: a module name rebinds freely, so a
/// module-level receiver stays untyped even beside an annotation.
#[test]
fn module_level_receiver_untyped() {
    let accesses = accesses_of_py("x: mod.Foo = make()\ny = x.v\n");
    assert_eq!(container_of(&accesses, "v"), vec![None]);
}

/// A dotted receiver types through its base: `a.sub` with `a: Mod`
/// takes the base type itself, while `a.sub.v` records the base type
/// and the path read from it.
#[test]
fn dotted_receiver_records_base_and_field() {
    let accesses = accesses_of_py("def f(a: mod.Base):\n\x20   return a.sub.v\n");
    let sub: Vec<&DataAccess> = accesses.iter().filter(|a| a.name == "sub").collect();
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].container_type, Some("mod.Base".to_string()));
    assert_eq!(sub[0].container_base_type, None);
    let v: Vec<&DataAccess> = accesses.iter().filter(|a| a.name == "v").collect();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].container_type, None);
    assert_eq!(v[0].container_base_type, Some("mod.Base".to_string()));
    assert_eq!(v[0].container_field, Some("sub".to_string()));
}

fn git_run(repo: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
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

/// The query path on a Python tree: `show_data_accesses_to_writer`
/// lists the rows, and the container filter matches a bare name by
/// last segment and a dotted name by suffix — but never by infix.
#[tokio::test]
async fn show_command_filters_python_containers() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("n.py"),
        "class Outer:\n\
         \x20   class Inner:\n\
         \x20       def m(self):\n\
         \x20           return self.x\n\
         class Alias:\n\
         \x20   def go(self, p: mod.Foo):\n\
         \x20       return p.v\n\
         \x20   def h(self, q: Foo):\n\
         \x20       return q.z\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "python fixture"]);

    let git_sha = semcode::git::get_git_sha(repo).unwrap().unwrap();
    let db = std::sync::Arc::new(
        semcode::DatabaseManager::new(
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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    async fn show(
        db: &semcode::DatabaseManager,
        name: &str,
        container: Option<&str>,
        git_sha: &str,
    ) -> String {
        let mut out = Vec::new();
        semcode::callchain::show_data_accesses_to_writer(db, name, container, &mut out, git_sha)
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        // Owner and name paint separately, so strip ANSI before
        // matching `container::name`.
        let mut plain = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for c2 in chars.by_ref() {
                    if c2 == 'm' {
                        break;
                    }
                }
            } else {
                plain.push(c);
            }
        }
        plain
    }

    let text = show(&db, "x", None, &git_sha).await;
    assert!(text.contains(" in m"), "lists the caller:\n{text}");
    assert!(
        text.contains("n.Outer.Inner::x read at"),
        "lists the row:\n{text}"
    );

    // Bare `Inner` matches the last segment of `n.Outer.Inner`.
    let text = show(&db, "x", Some("Inner"), &git_sha).await;
    assert!(
        text.contains("n.Outer.Inner::x read at"),
        "bare matches last segment:\n{text}"
    );
    // Dotted `Outer.Inner` matches by suffix; `uter.Inner` must not.
    let text = show(&db, "x", Some("Outer.Inner"), &git_sha).await;
    assert!(
        text.contains("n.Outer.Inner::x read at"),
        "dotted matches suffix:\n{text}"
    );
    // A more qualified query meets a less qualified row too.
    let text = show(&db, "x", Some("n.Outer.Inner"), &git_sha).await;
    assert!(
        text.contains("n.Outer.Inner::x read at"),
        "qualified query meets stored row:\n{text}"
    );
    let text = show(&db, "x", Some("uter.Inner"), &git_sha).await;
    assert!(
        text.contains("no recorded access"),
        "infix matches nothing:\n{text}"
    );
    // Bare `Outer` is not the last segment, so it matches nothing, and
    // neither is the `n.Outer` prefix.
    let text = show(&db, "x", Some("Outer"), &git_sha).await;
    assert!(
        text.contains("no recorded access"),
        "non-last segment matches nothing:\n{text}"
    );
    let text = show(&db, "x", Some("n.Outer"), &git_sha).await;
    assert!(
        text.contains("no recorded access"),
        "prefix matches nothing:\n{text}"
    );

    // The annotated parameter's dotted type filters both ways too, and
    // `o.Foo` is an infix miss.
    let text = show(&db, "v", Some("Foo"), &git_sha).await;
    assert!(
        text.contains("mod.Foo::v read at"),
        "bare matches last segment:\n{text}"
    );
    let text = show(&db, "v", Some("mod.Foo"), &git_sha).await;
    assert!(
        text.contains("mod.Foo::v read at"),
        "dotted matches suffix:\n{text}"
    );
    let text = show(&db, "v", Some("o.Foo"), &git_sha).await;
    assert!(
        text.contains("no recorded access"),
        "infix matches nothing:\n{text}"
    );

    // Both ways: a row stored bare meets a qualified query, but an
    // unrelated name still misses.
    let text = show(&db, "z", Some("mod.Foo"), &git_sha).await;
    assert!(
        text.contains("Foo::z read at"),
        "qualified query meets bare row:\n{text}"
    );
    let text = show(&db, "z", Some("Bar"), &git_sha).await;
    assert!(
        text.contains("no recorded access"),
        "other names match nothing:\n{text}"
    );
}

/// A file read by an older Python extractor is re-read, and only it.
/// The forged record carries the old version string with its rows
/// deleted, so the re-read must refill them while the C file stays
/// current.
#[tokio::test]
async fn python_da_revision_bump_rereads_only_python() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("a.py"),
        "class Alias:\n\x20   def go(self):\n\x20       return self.x\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("point.c"),
        "struct point { int x; int y; };\n\
         int get_x(struct point *p) { return p->x; }\n\
         void set_y(struct point *p, int v) { p->y = v; }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "mixed fixture"]);

    let git_sha = semcode::git::get_git_sha(repo).unwrap().unwrap();
    let db = std::sync::Arc::new(
        semcode::DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let index = || {
        let db = db.clone();
        let git_sha = git_sha.clone();
        async move {
            semcode::git_range::process_git_tree(
                repo,
                &git_sha,
                &["py".to_string(), "c".to_string()],
                db,
                false,
                1,
                &[],
            )
            .await
            .unwrap();
        }
    };
    index().await;

    let py_rows = db.find_data_accesses_by_name("x").await.unwrap();
    assert_eq!(
        py_rows
            .iter()
            .filter(|a| a.file_path.ends_with("a.py"))
            .count(),
        1,
        "one Python row before the downgrade"
    );
    assert_eq!(
        py_rows
            .iter()
            .filter(|a| a.file_path.ends_with("point.c"))
            .count(),
        1,
        "one C row before the downgrade"
    );

    // Forge the previous revision so the record reads stale
    // and a.py re-indexes; point.c stays current throughout.
    let table = db
        .connection()
        .open_table("data_accesses")
        .execute()
        .await
        .unwrap();
    table.delete("file_path LIKE '%a.py'").await.unwrap();
    let records = db.get_all_processed_files().await.unwrap();
    let py_record = records
        .iter()
        .find(|r| r.file.ends_with("a.py"))
        .unwrap()
        .clone();
    let old_version = py_record.extractor_version.as_ref().unwrap().replace(
        &format!("+da.{}", EXTRACTION_REVISION_PYTHON),
        &format!("+da.{}", EXTRACTION_REVISION_PYTHON - 1),
    );
    assert_ne!(
        old_version,
        py_record.extractor_version.as_ref().unwrap().as_str(),
        "the forged version must differ or nothing is stale"
    );
    db.mark_files_processed(vec![semcode::ProcessedFileRecord {
        extractor_version: Some(old_version),
        ..py_record
    }])
    .await
    .unwrap();
    assert!(
        db.index_predates_reader().await.unwrap(),
        "the forged record reads stale"
    );

    index().await;

    let py_rows = db.find_data_accesses_by_name("x").await.unwrap();
    let py_file: Vec<_> = py_rows
        .iter()
        .filter(|a| a.file_path.ends_with("a.py"))
        .collect();
    assert_eq!(py_file.len(), 1, "the Python row is re-read: {py_rows:?}");
    assert_eq!(
        py_file[0].container_type.as_deref(),
        Some("a.Alias"),
        "re-read rows type normally: {py_rows:?}"
    );
    assert_eq!(
        py_rows
            .iter()
            .filter(|a| a.file_path.ends_with("point.c"))
            .count(),
        1,
        "the C row is not duplicated: {py_rows:?}"
    );
    let current = db.processed_by_this_extractor().await.unwrap();
    assert!(
        current.iter().any(|(_, file)| file.ends_with("a.py")),
        "a.py counts as read by this build again"
    );
    assert!(
        current.iter().any(|(_, file)| file.ends_with("point.c")),
        "point.c stays current throughout"
    );
    assert!(
        !db.index_predates_reader().await.unwrap(),
        "nothing reads stale after the re-read"
    );
}

/// Import bindings never surface as data-access containers: a
/// `module:`-prefixed path is an index-internal spelling, not a type.
#[test]
fn import_bindings_never_type_containers() {
    let accesses = accesses_of_py(
        "import os\n\
         import os.path as p\n\
         from m import helper\n\
         def f():\n\
         \x20    x = os.sep\n\
         \x20    y = p.sep\n\
         \x20    z = helper.sep\n\
         \x20    return x\n",
    );
    for access in &accesses {
        assert!(
            access
                .container_type
                .as_deref()
                .is_none_or(|ty| !ty.starts_with("module:")),
            "leaked container: {:?}",
            access.container_type
        );
    }
}

/// File-scope call heads: a module-level read homes at the empty caller, the same
/// home member-call dispatch rows use.
#[test]
fn file_scope_read_homes_empty_caller() {
    let accesses = accesses_of_py(
        "class C:\n\
         \x20   def __init__(self):\n\
         \x20       self.x = 1\n\
         c = C()\n\
         c.x\n",
    );
    let reads = by_name(&accesses, "x");
    assert!(
        reads
            .iter()
            .any(|(kind, _, caller)| matches!(kind, AccessKind::Read) && caller.is_empty()),
        "{reads:?}"
    );
}
