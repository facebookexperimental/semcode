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

/// R5d-1: a module-level member call is missing from callers and
/// indirect callers. The dispatch row exists with an empty caller,
/// but the `module:` receiver matches no definition, so neither
/// query surfaces the site. R5d-2 inverts this pin.
#[tokio::test]
async fn file_scope_member_call_missing_from_callers() {
    let (_dir, db, git_sha) = index_module_scope_fixture().await;
    // The target resolves: the miss below is the receiver, not a
    // missing definition.
    let defs = db
        .find_all_functions_git_aware("helpermod::run", &git_sha)
        .await
        .unwrap();
    assert!(!defs.is_empty(), "helpermod.run must resolve");
    // Plumbing control: a same-file typed call at module scope does
    // surface, keyed by its site file and byte (`km` starts at 87).
    let km = db
        .find_indirect_callers("modscope.K::km", &git_sha)
        .await
        .unwrap();
    assert!(
        km.iter()
            .any(|c| c.site_file.ends_with("modscope.py") && c.site_byte_start == 87),
        "positive control: {km:?}"
    );
    for spelling in ["helpermod::run", "run"] {
        // Function-row callers never hold the empty-caller site.
        let callers = db
            .get_function_callers_git_aware(spelling, &git_sha)
            .await
            .unwrap();
        assert!(callers.is_empty(), "{spelling}: {callers:?}");
        // Stored bytes start at the member name: `run` at 27.
        let indirect = db.find_indirect_callers(spelling, &git_sha).await.unwrap();
        assert!(
            !indirect
                .iter()
                .any(|c| c.site_file.ends_with("modscope.py") && c.site_byte_start == 27),
            "{spelling}: {indirect:?}"
        );
    }
}
