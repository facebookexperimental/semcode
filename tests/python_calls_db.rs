// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Python typed-receiver disambiguation end to end: two classes define
// `process`, and callers holding a `Widget` reach only `Widget.process`
// while callers holding a `Gadget` reach only `Gadget.process`. An
// untyped caller resolves neither exactly.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, DatabaseManager};

fn git_run(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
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

fn write_fixture(repo: &Path) {
    std::fs::write(
        repo.join("shapes.py"),
        "class Widget:\n\
         \x20   def process(self):\n\
         \x20       return 1\n\
         class Gadget:\n\
         \x20   def process(self):\n\
         \x20       return 2\n\
         def drive(w: Widget):\n\
         \x20   return w.process()\n\
         def drive_gadget(g: Gadget):\n\
         \x20   return g.process()\n\
         def drive_any(x):\n\
         \x20   return x.process()\n\
         class Maker:\n\
         \x20   def __init__(self):\n\
         \x20       self.made = Widget()\n\
         \x20   def build(self):\n\
         \x20       return self.made\n\
         \x20   def run(self):\n\
         \x20       return self.made.process()\n\
         def assemble():\n\
         \x20   maker = Maker()\n\
         \x20   return maker.build()\n",
    )
    .unwrap();
}

async fn index_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &["commit", "-q", "-m", "python typed receiver fixture"],
    );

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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

fn caller_names(callers: &[String]) -> Vec<&str> {
    let mut names: Vec<&str> = callers.iter().map(String::as_str).collect();
    names.sort();
    names
}

#[tokio::test]
async fn typed_receivers_disambiguate_same_named_methods() {
    let (_dir, db, git_sha) = index_fixture().await;

    // A `Widget` holder reaches only `Widget.process`. Edges record
    // qualified owners, so the query spells the module too — exactly
    // like C++.
    let callees = db
        .get_function_callees_git_aware("drive", &git_sha)
        .await
        .unwrap();
    assert_eq!(callees, vec!["process"], "{callees:?}");
    let callers = db
        .get_function_callers_git_aware("shapes.Widget::process", &git_sha)
        .await
        .unwrap();
    assert_eq!(caller_names(&callers), vec!["drive", "run"], "{callers:?}");

    // A `Gadget` holder reaches only `Gadget.process`.
    let callers = db
        .get_function_callers_git_aware("shapes.Gadget::process", &git_sha)
        .await
        .unwrap();
    assert_eq!(caller_names(&callers), vec!["drive_gadget"], "{callers:?}");

    // An untyped holder resolves neither exactly: no direct edge at
    // all, so the bare-name callers list it nowhere either.
    let callees = db
        .get_function_callees_git_aware("drive_any", &git_sha)
        .await
        .unwrap();
    assert!(callees.is_empty(), "{callees:?}");
    let callers = db
        .get_function_callers_git_aware("process", &git_sha)
        .await
        .unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["drive", "drive_gadget", "run"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn construction_reaches_init_and_typed_build() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `Maker()` keeps its bare edge beside the initializer one, and the
    // local it constructs types the `build` call after it.
    let callees = db
        .get_function_callees_git_aware("assemble", &git_sha)
        .await
        .unwrap();
    assert_eq!(callees, vec!["Maker", "__init__", "build"], "{callees:?}");

    // What `__init__` builds, `run` reads: the constructor's proof
    // crosses into another method through the instance.
    let callees = db
        .get_function_callees_git_aware("run", &git_sha)
        .await
        .unwrap();
    assert_eq!(callees, vec!["process"], "{callees:?}");
    let callers = db
        .get_function_callers_git_aware("shapes.Widget::process", &git_sha)
        .await
        .unwrap();
    assert!(callers.iter().any(|caller| caller == "run"), "{callers:?}");
}

/// A call-site owner spelling finds the module-qualified definition:
/// the edge says `Widget`, the row says `shapes.Widget`, and the dot
/// arm bridges the two. Without it the definition lookup misses and
/// the call chain ends at the spelling. The sibling class stays out.
#[tokio::test]
async fn as_written_owner_spelling_finds_qualified_definition() {
    let (_dir, db, git_sha) = index_fixture().await;

    let found = db
        .find_all_functions_git_aware("Widget::process", &git_sha)
        .await
        .unwrap();
    assert!(
        found
            .iter()
            .any(|f| f.qualifier.as_deref() == Some("shapes.Widget")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .all(|f| f.qualifier.as_deref() != Some("shapes.Gadget")),
        "{found:?}"
    );
}

/// A fully spelled owner finds only its module: `a.Helper` never
/// answers with `b.Helper`. The bare spelling stays ambiguous and
/// finds both.
#[tokio::test]
async fn fully_spelled_owner_finds_only_its_module() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("a.py"),
        "class Helper:\n\
         \x20   def run(self):\n\
         \x20       return 1\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("b.py"),
        "class Helper:\n\
         \x20   def run(self):\n\
         \x20       return 2\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "two helpers"]);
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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    let found = db
        .find_all_functions_git_aware("a.Helper::run", &git_sha)
        .await
        .unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].file_path.strip_suffix(".py").unwrap_or(""),
        "a",
        "{found:?}"
    );
    let found = db
        .find_all_functions_git_aware("b.Helper::run", &git_sha)
        .await
        .unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    let both = db
        .find_all_functions_git_aware("Helper::run", &git_sha)
        .await
        .unwrap();
    assert_eq!(both.len(), 2, "{both:?}");
}

fn dispatch_of_py(source: &str) -> Vec<(String, String)> {
    let mut analyzer = semcode::TreeSitterAnalyzer::new().unwrap();
    analyzer
        .analyze_source_with_metadata(source, std::path::Path::new("test.py"), "testhash", None)
        .unwrap()
        .dispatch_sites
        .into_iter()
        .map(|site| (site.member, site.caller_name))
        .collect()
}

/// A typed receiver leaves no dispatch row: the tagged edge carries
/// the call, so the weak member-name answer never appears beside it.
/// An untyped receiver keeps its row.
#[test]
fn typed_sites_skip_dispatch_untyped_keep_rows() {
    let rows = dispatch_of_py("def f(x: Foo, y):\n    x.m()\n    y.n()\n");
    assert!(rows.iter().all(|(member, _)| member != "m"), "{rows:?}");
    assert!(
        rows.iter()
            .any(|(member, caller)| member == "n" && caller == "f"),
        "{rows:?}"
    );
}

/// Owners that disagree keep the dispatch row: a `with`-copied
/// receiver and a container-invoked closure tag nothing, so the
/// member-name row stays where the qualified answers vanish.
#[test]
fn disputed_receivers_keep_dispatch_rows() {
    let rows = dispatch_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Suppress:\n\
         \x20   def __enter__(self):\n\
         \x20       return self\n\
         \x20   def __exit__(self, *a):\n\
         \x20       return True\n\
         def copied(skip):\n\
         \x20   x = C()\n\
         \x20   with Suppress():\n\
         \x20       if skip:\n\
         \x20           raise ValueError()\n\
         \x20       class x:\n\
         \x20           @staticmethod\n\
         \x20           def m():\n\
         \x20               pass\n\
         \x20   y = x\n\
         \x20   y.m()\n\
         def smuggled(x):\n\
         \x20   def inner():\n\
         \x20       return x.m()\n\
         \x20   a = inner\n\
         \x20   early = [a][0]()\n\
         \x20   class x:\n\
         \x20       @staticmethod\n\
         \x20       def m():\n\
         \x20           pass\n\
         \x20   return early, inner\n",
    );
    assert!(
        rows.iter()
            .any(|(member, caller)| member == "m" && caller == "copied"),
        "{rows:?}"
    );
    assert!(
        rows.iter()
            .any(|(member, caller)| member == "m" && caller == "inner"),
        "{rows:?}"
    );
}

/// A bare annotation proves nothing, so the member read keeps its
/// dispatch row: no qualified answer exists to carry the call.
#[test]
fn bare_annotation_keeps_dispatch_row() {
    let rows = dispatch_of_py(
        "class C:\n\
         \x20   def m(self):\n\
         \x20       pass\n\
         class Box:\n\
         \x20   h: C\n\
         def f(b):\n\
         \x20   return b.h.m()\n",
    );
    assert!(
        rows.iter()
            .any(|(member, caller)| member == "m" && caller == "f"),
        "{rows:?}"
    );
}

/// A `module_bare` row whose receiver names both a module and a
/// class (`pkg.K` is module pkg/K.py and any class K qualified
/// the same) fails closed at lookup instead of attributing the
/// call to the wrong definition. The collision-free control below
/// still resolves.
#[tokio::test]
async fn module_bare_ambiguous_owner_stays_silent() {
    async fn index_pkg(free_init: bool) -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git_run(repo, &["init", "-q"]);
        std::fs::create_dir(repo.join("pkg")).unwrap();
        let k_py = if free_init {
            "def __init__():\n\x20   return 0\n"
        } else {
            "X = 1\n"
        };
        std::fs::write(repo.join("pkg/K.py"), k_py).unwrap();
        std::fs::write(
            repo.join("pkg/__init__.py"),
            "class K:\n\x20   def __init__(self):\n\x20       return 1\nK()\n",
        )
        .unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "pkg collision fixture"]);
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
            &["py".to_string()],
            db.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();
        (dir, db, git_sha)
    }
    // Collision: the free `__init__` in pkg/K.py shares the
    // qualifier with the class init — no caller is reported.
    let (_dir, db, git_sha) = index_pkg(true).await;
    let callers = db
        .find_indirect_callers("pkg.K::__init__", &git_sha)
        .await
        .unwrap();
    assert!(callers.is_empty(), "{callers:?}");
    // Control: without the free function the same row resolves.
    let (_dir, db, git_sha) = index_pkg(false).await;
    let callers = db
        .find_indirect_callers("pkg.K::__init__", &git_sha)
        .await
        .unwrap();
    assert!(
        callers
            .iter()
            .any(|c| c.site_file.ends_with("__init__.py") && c.site_kind == "module_bare"),
        "{callers:?}"
    );
}

/// A constructor row names the class, never a same-spelled free
/// function: where the class has no explicit initializer, the
/// lone free match is dropped instead of misattributed.
#[tokio::test]
async fn module_bare_free_init_never_answers_construction() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir(repo.join("pkg")).unwrap();
    std::fs::write(repo.join("pkg/K.py"), "def __init__():\n\x20   return 0\n").unwrap();
    std::fs::write(
        repo.join("pkg/__init__.py"),
        "class K:\n\x20   x = 1\nK()\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "one-def collision fixture"]);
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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    let callers = db
        .find_indirect_callers("pkg.K::__init__", &git_sha)
        .await
        .unwrap();
    assert!(callers.is_empty(), "{callers:?}");
}

/// A from-imported `__init__` names the free function it spells:
/// the constructor rule only takes `file:class` rows, so the imported
/// call resolves where the construction stays silent.
#[tokio::test]
async fn module_bare_imported_init_resolves() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir(repo.join("pkg")).unwrap();
    std::fs::write(repo.join("pkg/K.py"), "def __init__():\n\x20   return 0\n").unwrap();
    std::fs::write(
        repo.join("main.py"),
        "from pkg.K import __init__ as boot\nboot()\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "imported init fixture"]);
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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    let callers = db
        .find_indirect_callers("pkg.K::__init__", &git_sha)
        .await
        .unwrap();
    assert!(
        callers
            .iter()
            .any(|c| c.site_file.ends_with("main.py") && c.member == "__init__"),
        "{callers:?}"
    );
}

/// A member read through a module import names the module's free
/// function: the constructor rule only takes `file:class` rows, so the
/// read resolves where a same-spelled construction stays silent.
#[tokio::test]
async fn module_member_init_through_module_resolves() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir(repo.join("pkg")).unwrap();
    std::fs::write(repo.join("pkg/K.py"), "def __init__():\n\x20   return 0\n").unwrap();
    std::fs::write(
        repo.join("main.py"),
        "import pkg.K as sub\nsub.__init__()\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "module member init fixture"]);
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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    let callers = db
        .find_indirect_callers("pkg.K::__init__", &git_sha)
        .await
        .unwrap();
    assert!(
        callers
            .iter()
            .any(|c| c.site_file.ends_with("main.py") && c.member == "__init__"),
        "{callers:?}"
    );
}

/// A stripped member row shares the ambiguity rule: where a free
/// function and a method share one qualifier, the file-scope call
/// reports no caller; without the free function it resolves.
#[tokio::test]
async fn stripped_member_row_ambiguous_owner_stays_silent() {
    async fn index_pkg(free_f: bool) -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git_run(repo, &["init", "-q"]);
        std::fs::create_dir(repo.join("pkg")).unwrap();
        let k_py = if free_f {
            "def f():\n\x20   return 0\n"
        } else {
            "X = 1\n"
        };
        std::fs::write(repo.join("pkg/K.py"), k_py).unwrap();
        std::fs::write(
            repo.join("pkg/__init__.py"),
            "class K:\n\x20   def f(self):\n\x20       return 1\n",
        )
        .unwrap();
        std::fs::write(repo.join("main.py"), "from pkg import K\nK.f()\n").unwrap();
        git_run(repo, &["add", "."]);
        git_run(repo, &["commit", "-q", "-m", "member collision fixture"]);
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
            &["py".to_string()],
            db.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();
        (dir, db, git_sha)
    }
    let (_dir, db, git_sha) = index_pkg(true).await;
    let callers = db
        .find_indirect_callers("pkg.K::f", &git_sha)
        .await
        .unwrap();
    assert!(callers.is_empty(), "{callers:?}");
    let (_dir, db, git_sha) = index_pkg(false).await;
    let callers = db
        .find_indirect_callers("pkg.K::f", &git_sha)
        .await
        .unwrap();
    assert!(
        callers
            .iter()
            .any(|c| c.site_file.ends_with("main.py") && c.member == "f"),
        "{callers:?}"
    );
}

async fn index_module_scope_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("helpermod.py"),
        "def run():\n\
         \x20   return 1\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("modscope.py"),
        "import helpermod\n\
         helpermod.run()\n\
         class K:\n\
         \x20   def __init__(self):\n\
         \x20       return 1\n\
         \x20   def km(self):\n\
         \x20       return 1\n\
         k = K()\n\
         k.km()\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &["commit", "-q", "-m", "python file-scope call fixture"],
    );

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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

/// The file-scope member call resolves through the stripped
/// receiver, and the same-file construction files a `module_bare`
/// `__init__` row. Function-row callers stay empty throughout
/// (dispatch rows never join them).
#[tokio::test]
async fn file_scope_member_call_resolves_and_bare_files_init_row() {
    let (_dir, db, git_sha) = index_module_scope_fixture().await;
    // The target resolves: the miss below is the receiver, not a
    // missing definition.
    let defs = db
        .find_all_functions_git_aware("helpermod::run", &git_sha)
        .await
        .unwrap();
    assert!(!defs.is_empty(), "helpermod.run must resolve");
    // Plumbing control: a same-file typed call at module scope does
    // surface, keyed by its site file and byte (`km` starts at 128
    // now that the fixture carries an `__init__`).
    let km = db
        .find_indirect_callers("modscope.K::km", &git_sha)
        .await
        .unwrap();
    assert!(
        km.iter()
            .any(|c| c.site_file.ends_with("modscope.py") && c.site_byte_start == 128),
        "positive control: {km:?}"
    );
    for spelling in ["helpermod::run", "run"] {
        // Function-row callers never hold the empty-caller site.
        let callers = db
            .get_function_callers_git_aware(spelling, &git_sha)
            .await
            .unwrap();
        assert!(callers.is_empty(), "{spelling}: {callers:?}");
        // Stored bytes start at the member name: `run` at 27. Both
        // the qualified and the bare spelling find the site now.
        let indirect = db.find_indirect_callers(spelling, &git_sha).await.unwrap();
        assert!(
            indirect
                .iter()
                .any(|c| c.site_file.ends_with("modscope.py") && c.site_byte_start == 27),
            "{spelling}: {indirect:?}"
        );
    }
    // `k = K()` files the init row under the class at file scope.
    let init = db
        .find_indirect_callers("modscope.K::__init__", &git_sha)
        .await
        .unwrap();
    let site = init
        .iter()
        .find(|c| c.site_file.ends_with("modscope.py") && c.site_byte_start == 122)
        .unwrap_or_else(|| panic!("init site: {init:?}"));
    assert_eq!(site.caller_name, "", "{site:?}");
    assert_eq!(site.member, "__init__", "{site:?}");
    assert_eq!(site.site_kind, "module_bare", "{site:?}");
}

/// Proof markers never answer a target query: the `file:` prefix is
/// no identifier in any indexed language, so a function named
/// `module` (or `from`, `class`, `def`) sees no file-scope rows
/// as its callers. Regression pin: bare markers in the target
/// column once joined every such row as `StatedAtSite`.
#[tokio::test]
async fn proof_markers_never_answer_target_queries() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir(repo.join("pkg")).unwrap();
    std::fs::write(repo.join("pkg/K.py"), "def __init__():\n\x20   return 0\n").unwrap();
    std::fs::write(repo.join("shapes.py"), "def module():\n\x20   return 1\n").unwrap();
    std::fs::write(
        repo.join("main.py"),
        "import pkg.K as sub\nsub.__init__()\nfrom pkg.K import __init__ as boot\nboot()\ndef helper():\n\x20   return 1\nhelper()\nclass Control:\n\x20   pass\nControl()\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "marker collision fixture"]);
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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    for query in ["module", "from", "class", "def"] {
        let callers = db.find_indirect_callers(query, &git_sha).await.unwrap();
        assert!(
            callers.iter().all(|c| !c.site_file.ends_with("main.py")),
            "{query}: {callers:?}"
        );
    }
}

/// Import reads of a free `__init__` resolve even where a class
/// spells a collision: the class lives in `pkg/__init__.py`, so a
/// member-spelled rule would keep only that file and drop the real
/// free function in `pkg/K.py`. The proof marker (not the spelling)
/// picks the rule, so both reads answer `pkg.K`'s free function.
#[tokio::test]
async fn module_bare_import_reads_survive_colliding_class() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir(repo.join("pkg")).unwrap();
    std::fs::write(repo.join("pkg/__init__.py"), "class K:\n\x20   pass\n").unwrap();
    std::fs::write(repo.join("pkg/K.py"), "def __init__():\n\x20   return 0\n").unwrap();
    std::fs::write(
        repo.join("main.py"),
        "import pkg.K as sub\nsub.__init__()\nfrom pkg.K import __init__ as boot\nboot()\ndef helper():\n\x20   return 1\nhelper()\nclass Control:\n\x20   pass\nControl()\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "colliding class fixture"]);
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
        &["py".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    let callers = db
        .find_indirect_callers("pkg.K::__init__", &git_sha)
        .await
        .unwrap();
    assert_eq!(
        callers
            .iter()
            .filter(|c| c.site_file.ends_with("main.py"))
            .count(),
        2,
        "{callers:?}"
    );
    assert!(
        callers
            .iter()
            .filter(|c| c.site_file.ends_with("main.py"))
            .all(|c| c.member == "__init__"),
        "{callers:?}"
    );
}
