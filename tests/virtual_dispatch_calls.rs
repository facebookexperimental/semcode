// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Virtual dispatch: a call through a pointer or a reference to a virtual
// method reaches the transitive override set, while an object receiver and
// an unproven form keep the static answer. The hierarchy is read from the
// recorded direct bases and the declaration bits at query time, never
// stored inherited.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, DatabaseManager};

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

fn write_fixture(repo: &Path) {
    // Base lives in its own header, the way a virtual interface does: the
    // declaration row carries the bit while the definition sits elsewhere.
    // Mid spells no virtual keyword at all, so only the join-time walk up
    // to Base can mark its method virtual.
    std::fs::write(
        repo.join("base.hpp"),
        "struct Base {\n\
         \tvirtual void v();\n\
         \tvoid w();\n\
         };\n\
         struct Unrelated {\n\
         \tvirtual void v() { (void)0; }\n\
         };\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("hierarchy.cpp"),
        "#include \"base.hpp\"\n\
         struct Mid : public Base {\n\
         \tvoid v();\n\
         \tvoid w();\n\
         };\n\
         struct Leaf : public Mid {\n\
         \tvoid v() override;\n\
         };\n\
         void Base::v() { (void)0; }\n\
         void Base::w() { (void)0; }\n\
         void Mid::v() { (void)0; }\n\
         void Mid::w() { (void)0; }\n\
         void Leaf::v() { (void)0; }\n\
         void vuser()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->v();\n\
         }\n\
         void muser()\n\
         {\n\
         \tMid *m = nullptr;\n\
         \tm->v();\n\
         }\n\
         void wuser()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->w();\n\
         }\n\
         void objuser()\n\
         {\n\
         \tLeaf l;\n\
         \tl.v();\n\
         }\n\
         void bobjuser()\n\
         {\n\
         \tBase b;\n\
         \tb.v();\n\
         }\n",
    )
    .unwrap();
}

async fn index_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "virtual dispatch fixture"]);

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
        &["cpp".to_string(), "hpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

fn caller_names(callers: &[semcode::IndirectCaller]) -> Vec<&str> {
    let mut names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    names.sort();
    names
}

// The override owners a bare-name answer reaches, as (caller, owner)
// pairs: a bare name aggregates the static rows across owners by design,
// so only an `Override` row evidencing another owner's definition shows
// an expansion happened.
fn override_owners(callers: &[semcode::IndirectCaller]) -> Vec<(&str, &str)> {
    let mut pairs: Vec<(&str, &str)> = callers
        .iter()
        .filter_map(|c| match &c.evidence {
            semcode::Evidence::Override { owner, .. } => {
                Some((c.caller_name.as_str(), owner.as_str()))
            }
            _ => None,
        })
        .collect();
    pairs.sort();
    pairs
}

// An overload set beside a virtual: `Base::v(int)` is virtual while
// `Base::v(double)` is not, and `y` gains an arity sibling. A call that
// statically reaches a non-virtual overload must keep the static answer
// even though the member name is virtual elsewhere on the chain.
fn write_overload_fixture(repo: &Path) {
    std::fs::write(
        repo.join("base.hpp"),
        "struct Base {\n\
         \tvirtual void v(int);\n\
         \tvoid v(double);\n\
         \tvirtual void y(int);\n\
         \tvirtual void z(int);\n\
         \tvirtual void c() const;\n\
         \tvirtual void r(int);\n\
         };\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("hierarchy.cpp"),
        "#include \"base.hpp\"\n\
         struct Mid : public Base {\n\
         \tvoid v(double);\n\
         \tvoid y(int, int);\n\
         };\n\
         struct Leaf : public Mid {\n\
         \tvoid v(double);\n\
         \tvoid y(int, int);\n\
         \tvoid z(double);\n\
         \tvoid c();\n\
         \tvoid r(const int);\n\
         };\n\
         void Base::v(int) { (void)0; }\n\
         void Base::v(double) { (void)0; }\n\
         void Base::y(int) { (void)0; }\n\
         void Base::z(int) { (void)0; }\n\
         void Base::c() const { (void)0; }\n\
         void Base::r(int) { (void)0; }\n\
         void Mid::v(double) { (void)0; }\n\
         void Mid::y(int, int) { (void)0; }\n\
         void Leaf::v(double) { (void)0; }\n\
         void Leaf::y(int, int) { (void)0; }\n\
         void Leaf::z(double) { (void)0; }\n\
         void Leaf::c() { (void)0; }\n\
         void Leaf::r(const int) { (void)0; }\n\
         int unknown();\n\
         void dbl_user()\n\
         {\n\
         \tMid *m = nullptr;\n\
         \tdouble d = 1.5;\n\
         \tm->v(d);\n\
         }\n\
         void two_user()\n\
         {\n\
         \tMid *m = nullptr;\n\
         \tm->y(1, 2);\n\
         }\n\
         void untyped_user()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->z(unknown());\n\
         }\n\
         void c_user()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->c();\n\
         }\n\
         void r_user()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->r(1);\n\
         }\n",
    )
    .unwrap();
}

async fn index_overload_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_overload_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &["commit", "-q", "-m", "virtual dispatch overload fixture"],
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
        &["cpp".to_string(), "hpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

// A const/non-const pair declared and defined out of line in one file:
// the declaration fold must not carry the `const` declaration's virtual
// bit onto the plain definition beside it. `b->c()` reaches the plain
// `Base::c` directly, so `Base::c` answers the caller and `Leaf::c`
// answers nothing.
fn write_same_file_fixture(repo: &Path) {
    std::fs::write(
        repo.join("same.cpp"),
        "struct Base {\n\
         \tvoid c();\n\
         \tvirtual void c() const;\n\
         };\n\
         struct Leaf : public Base {\n\
         \tvoid c();\n\
         };\n\
         void Base::c() { (void)0; }\n\
         void Base::c() const { (void)0; }\n\
         void Leaf::c() { (void)0; }\n\
         void nc_user()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->c();\n\
         }\n",
    )
    .unwrap();
}

async fn index_same_file_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_same_file_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &["commit", "-q", "-m", "virtual dispatch same-file fixture"],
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
        &["cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

#[tokio::test]
async fn base_lists_only_its_own_callers() {
    let (_dir, db, git_sha) = index_fixture().await;

    // The static receiver keeps its row, and the object receiver does too.
    // The indirect receivers of subclasses never reach up: a `Mid *` can
    // only observe `Mid` or below, so `muser` and the object caller stay
    // out. A join that expanded every indirect site to every override
    // would list them here.
    let callers = db.find_indirect_callers("Base::v", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["bobjuser", "vuser"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn mid_lists_its_static_and_base_indirect_callers() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `muser` calls through its own class, and `vuser` calls through the
    // base `Base *`, whose dynamic type may be `Mid`. The object caller
    // of `Leaf` stays out: an object has no dynamic type to observe.
    let callers = db.find_indirect_callers("Mid::v", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["muser", "vuser"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn leaf_gets_both_indirect_callers() {
    let (_dir, db, git_sha) = index_fixture().await;

    // Two hops down from `Base *`, one from `Mid *`: the transitive
    // closure walks both. The object caller of `Leaf` keeps its static
    // row, while the object caller of `Base` stays out. A join that
    // walked one hop only would miss `vuser` here.
    let callers = db.find_indirect_callers("Leaf::v", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["muser", "objuser", "vuser"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn sibling_with_the_same_member_gains_nothing() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `Unrelated::v` is virtual too, but no base edge joins it to the
    // hierarchy, so no call site reaches it. A join on the member name
    // alone would list every `v` caller here.
    let callers = db
        .find_indirect_callers("Unrelated::v", &git_sha)
        .await
        .unwrap();
    assert!(callers.is_empty(), "{callers:?}");
}

#[tokio::test]
async fn nonvirtual_method_gains_no_overrides() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `w` is virtual nowhere, so the indirect call keeps the static
    // answer under its own heading and reaches nothing through `Mid`.
    // A join that expanded on the receiver form alone would list
    // `wuser` under `Mid::w`.
    let callers = db.find_indirect_callers("Base::w", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["wuser"], "{callers:?}");
    let callers = db.find_indirect_callers("Mid::w", &git_sha).await.unwrap();
    assert!(callers.is_empty(), "{callers:?}");
}

#[tokio::test]
async fn object_receivers_keep_the_static_answer() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `bobjuser` holds a `Base` value: no dynamic type can show through
    // it, so it answers under `Base::v` and under nothing else, even
    // where the override set exists. Dropping the form check would join
    // it to `Mid::v` and `Leaf::v` beside the indirect callers.
    for query in ["Mid::v", "Leaf::v"] {
        let callers = db.find_indirect_callers(query, &git_sha).await.unwrap();
        assert!(
            !caller_names(&callers).contains(&"bobjuser"),
            "{query}: {callers:?}"
        );
    }
    // The mirror: an indirect caller of a subclass never answers under
    // the base heading.
    let callers = db.find_indirect_callers("Base::v", &git_sha).await.unwrap();
    assert!(!caller_names(&callers).contains(&"muser"), "{callers:?}");
}

#[tokio::test]
async fn removing_virtual_keeps_only_static_answers() {
    let (dir, db, git_sha) = index_fixture().await;
    let repo = dir.path();

    // Control: the full index joins both indirect callers to the override.
    let callers = db.find_indirect_callers("Leaf::v", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["muser", "objuser", "vuser"],
        "{callers:?}"
    );

    // Removing `virtual` from `Base::v` alone re-reads only its header:
    // the hierarchy file is unchanged and keeps its rows. Virtual-ness
    // inherited from the base must not survive on the rows the re-read
    // skips, so both indirect calls fall back to the static answer. A
    // stored inherited bit would keep listing `vuser` under `Leaf::v`
    // and `muser` under `Mid::v` past this edit.
    std::fs::write(
        repo.join("base.hpp"),
        "struct Base {\n\
         \tvoid v();\n\
         \tvoid w();\n\
         };\n\
         struct Unrelated {\n\
         \tvirtual void v() { (void)0; }\n\
         };\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "drop virtual from Base::v"]);
    let new_sha = git::get_git_sha(repo).unwrap().unwrap();
    semcode::git_range::process_git_tree(
        repo,
        &new_sha,
        &["cpp".to_string(), "hpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    let callers = db.find_indirect_callers("Base::v", &new_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["bobjuser", "vuser"],
        "{callers:?}"
    );
    let callers = db.find_indirect_callers("Mid::v", &new_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["muser"], "{callers:?}");
    let callers = db.find_indirect_callers("Leaf::v", &new_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["objuser"], "{callers:?}");
}

#[tokio::test]
async fn nonvirtual_overload_beside_a_virtual_keeps_the_static_answer() {
    let (_dir, db, git_sha) = index_overload_fixture().await;

    // `m->v(d)` reaches `Mid::v(double)`, which nothing declares virtual:
    // only `Base::v(int)` carries the bit. A join that decides by member
    // name expands to the subclass overload and lists `dbl_user` under
    // `Leaf::v` beside the static row.
    let callers = db.find_indirect_callers("Mid::v", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["dbl_user"], "{callers:?}");
    let callers = db.find_indirect_callers("Leaf::v", &git_sha).await.unwrap();
    assert!(caller_names(&callers).is_empty(), "{callers:?}");
}

#[tokio::test]
async fn nonvirtual_arity_sibling_of_a_virtual_keeps_the_static_answer() {
    let (_dir, db, git_sha) = index_overload_fixture().await;

    // `m->y(1, 2)` reaches `Mid::y(int, int)`; the virtual on the chain
    // is `Base::y(int)`, a different arity. Deciding by name alone joins
    // `two_user` to `Leaf::y(int, int)`, which it cannot reach.
    let callers = db.find_indirect_callers("Mid::y", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["two_user"], "{callers:?}");
    let callers = db.find_indirect_callers("Leaf::y", &git_sha).await.unwrap();
    assert!(caller_names(&callers).is_empty(), "{callers:?}");
}

#[tokio::test]
async fn untyped_call_does_not_reach_a_hiding_overload() {
    let (_dir, db, git_sha) = index_overload_fixture().await;

    // `b->z(unknown())` proves no argument type, but the definitions do:
    // `Leaf::z(double)` hides rather than overrides `Base::z(int)`, so
    // only the base answers. Comparing types only when the site is typed
    // admits the hiding overload on this call.
    let callers = db.find_indirect_callers("Base::z", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["untyped_user"], "{callers:?}");
    let callers = db.find_indirect_callers("Leaf::z", &git_sha).await.unwrap();
    assert!(caller_names(&callers).is_empty(), "{callers:?}");
}

#[tokio::test]
async fn const_mismatch_hides_rather_than_overrides() {
    let (_dir, db, git_sha) = index_overload_fixture().await;

    // `Leaf::c()` spells no `const`, so it hides `Base::c() const`
    // rather than overriding it: the indirect call keeps the static
    // answer under `Base::c` and reaches nothing under `Leaf::c`. A
    // join comparing parameter types only lists `c_user` under
    // `Leaf::c` as an override of `Base::c`.
    let callers = db.find_indirect_callers("Base::c", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["c_user"], "{callers:?}");
    let callers = db.find_indirect_callers("Leaf::c", &git_sha).await.unwrap();
    assert!(caller_names(&callers).is_empty(), "{callers:?}");
}

#[tokio::test]
async fn top_level_const_on_a_by_value_parameter_still_overrides() {
    let (_dir, db, git_sha) = index_overload_fixture().await;

    // A top-level `const` on a by-value parameter is not part of the
    // signature, so `Leaf::r(const int)` overrides `Base::r(int)` and
    // answers `r_user` beside the static row. A qualifier comparison
    // that read parameter spellings would hide it instead.
    let callers = db.find_indirect_callers("Base::r", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["r_user"], "{callers:?}");
    let callers = db.find_indirect_callers("Leaf::r", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["r_user"], "{callers:?}");
}

#[tokio::test]
async fn same_file_const_and_plain_bodies_keep_their_own_virtualness() {
    let (_dir, db, git_sha) = index_same_file_fixture().await;

    // The plain `Base::c` body is no override of anything: the virtual
    // bit belongs to the `const` declaration beside it, and the fold
    // carries it only onto the `const` body. A fold comparing parameter
    // types alone marks the plain body virtual too, and the join then
    // lists `nc_user` under `Leaf::c` as an override of `Base::c`.
    let callers = db.find_indirect_callers("Base::c", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["nc_user"], "{callers:?}");
    let callers = db.find_indirect_callers("Leaf::c", &git_sha).await.unwrap();
    assert!(caller_names(&callers).is_empty(), "{callers:?}");
}

// A const/plain pair in one file, inline bodies: the site records no
// receiver const-ness, so neither call can pick an overload. `pc_user`
// calls through a plain `B *`, which g++ sends to the non-virtual
// `B::c()` directly; expanding from the tree-first virtual row would
// list it under `L::c`, which it cannot reach. Losing `cc_user` under
// `L::c` is the accepted static floor: both calls keep their static
// row under `B::c` and nothing expands.
fn write_const_plain_fixture(repo: &Path) {
    std::fs::write(
        repo.join("main.cpp"),
        "struct B {\n\
         \tvirtual void c() const {}\n\
         \tvoid c() {}\n\
         };\n\
         struct L : public B {\n\
         \tvoid c() const override {}\n\
         };\n\
         void cc_user()\n\
         {\n\
         \tconst B *b = nullptr;\n\
         \tb->c();\n\
         }\n\
         void pc_user()\n\
         {\n\
         \tB *b = nullptr;\n\
         \tb->c();\n\
         }\n",
    )
    .unwrap();
}

async fn index_const_plain_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_const_plain_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &["commit", "-q", "-m", "virtual dispatch const/plain fixture"],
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
        &["cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

#[tokio::test]
async fn ambiguous_const_plain_pair_expands_nothing() {
    let (_dir, db, git_sha) = index_const_plain_fixture().await;

    // Both calls keep the static answer under `B::c`.
    let callers = db.find_indirect_callers("B::c", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["cc_user", "pc_user"],
        "{callers:?}"
    );
    // The pair is two shapes the site cannot pick between, so neither
    // call expands under `L::c`. A join expanding from the tree-first
    // row lists `pc_user` here as an override of `B::c`.
    let callers = db.find_indirect_callers("L::c", &git_sha).await.unwrap();
    assert!(callers.is_empty(), "{callers:?}");
    // A bare name aggregates the static rows under `B::c` and reaches no
    // override: the matching branch reads definition-only rows, and a
    // join deciding expansion from them alone lists both callers under
    // `L::c` here.
    let callers = db.find_indirect_callers("c", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["cc_user", "pc_user"],
        "{callers:?}"
    );
    assert!(override_owners(&callers).is_empty(), "{callers:?}");
}

// Same-count overloads with an unproven argument: `b->v(unknown())`
// proves no argument type, and g++ sends it to the plain
// `Base::v(double)` directly. The static row answers under `Base::v`,
// and nothing expands under `Leaf::v`, which only overrides the
// `int` overload.
fn write_untyped_overload_fixture(repo: &Path) {
    std::fs::write(
        repo.join("main.cpp"),
        "struct Base {\n\
         \tvirtual void v(int);\n\
         \tvoid v(double);\n\
         };\n\
         struct Leaf : public Base {\n\
         \tvoid v(int) override;\n\
         };\n\
         void Base::v(int) { (void)0; }\n\
         void Base::v(double) { (void)0; }\n\
         void Leaf::v(int) { (void)0; }\n\
         double unknown();\n\
         void untyped_user()\n\
         {\n\
         \tBase *b = nullptr;\n\
         \tb->v(unknown());\n\
         }\n",
    )
    .unwrap();
}

async fn index_untyped_overload_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_untyped_overload_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &[
            "commit",
            "-q",
            "-m",
            "virtual dispatch untyped overload fixture",
        ],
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
        &["cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

#[tokio::test]
async fn untyped_call_between_same_count_overloads_expands_nothing() {
    let (_dir, db, git_sha) = index_untyped_overload_fixture().await;

    // The static row answers under `Base::v`.
    let callers = db.find_indirect_callers("Base::v", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["untyped_user"], "{callers:?}");
    // The `int`/`double` pair is two shapes the untyped site cannot pick
    // between, so nothing expands under `Leaf::v`. A join expanding
    // from the tree-first row lists `untyped_user` here as an override
    // of `Base::v`.
    let callers = db.find_indirect_callers("Leaf::v", &git_sha).await.unwrap();
    assert!(callers.is_empty(), "{callers:?}");
}

// A body-less overload beside a virtual: `B::c()` is declared but never
// defined, while `B::c() const` has an inline body and `L` overrides the
// `const` shape. g++ sends `pc_user`'s call through a plain `B *`
// directly to the plain overload, so the pair is two shapes the site
// cannot pick between and only the static rows under `B::c` survive.
// Losing `cc_user` under `L::c` is the accepted static floor. A fold
// keyed on parameter types alone drops the declaration row, and the
// join then lists both callers under `L::c` as overrides of `B::c`.
fn write_body_less_plain_fixture(repo: &Path) {
    std::fs::write(
        repo.join("main.cpp"),
        "struct B {\n\
         \tvirtual void c() const {}\n\
         \tvoid c();\n\
         };\n\
         struct L : public B {\n\
         \tvoid c() const override {}\n\
         };\n\
         void cc_user()\n\
         {\n\
         \tconst B *b = nullptr;\n\
         \tb->c();\n\
         }\n\
         void pc_user()\n\
         {\n\
         \tB *b = nullptr;\n\
         \tb->c();\n\
         }\n",
    )
    .unwrap();
}

async fn index_body_less_plain_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_body_less_plain_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &[
            "commit",
            "-q",
            "-m",
            "virtual dispatch body-less overload fixture",
        ],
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
        &["cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

#[tokio::test]
async fn body_less_plain_overload_qualified_expands_nothing() {
    let (_dir, db, git_sha) = index_body_less_plain_fixture().await;

    // Both calls keep the static answer under `B::c`.
    let callers = db.find_indirect_callers("B::c", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["cc_user", "pc_user"],
        "{callers:?}"
    );
    // The declaration without a body is a second shape the sites cannot
    // pick between, so nothing expands under `L::c`.
    let callers = db.find_indirect_callers("L::c", &git_sha).await.unwrap();
    assert!(callers.is_empty(), "{callers:?}");
}

#[tokio::test]
async fn body_less_plain_overload_bare_lists_no_overrides() {
    let (_dir, db, git_sha) = index_body_less_plain_fixture().await;

    // A bare name aggregates the static rows under `B::c`; the matching
    // branch reads definition-only rows, so deciding expansion from them
    // alone lists both callers under `L::c` as overrides of `B::c`.
    let callers = db.find_indirect_callers("c", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["cc_user", "pc_user"],
        "{callers:?}"
    );
    assert!(override_owners(&callers).is_empty(), "{callers:?}");
}

// The same body-less pair split across a header and a source file, so no
// fold is involved: the declarations live in `b.hpp` while only the
// `const` bodies are defined in `b.cpp`. The bare query still reaches
// two shapes the sites cannot pick between, so it keeps the static rows
// under `B::c` and lists no `L::c` override.
fn write_split_body_less_plain_fixture(repo: &Path) {
    std::fs::write(
        repo.join("b.hpp"),
        "struct B {\n\
         \tvirtual void c() const;\n\
         \tvoid c();\n\
         };\n\
         struct L : public B {\n\
         \tvoid c() const override;\n\
         };\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("b.cpp"),
        "#include \"b.hpp\"\n\
         void B::c() const {}\n\
         void L::c() const {}\n\
         void cc_user()\n\
         {\n\
         \tconst B *b = nullptr;\n\
         \tb->c();\n\
         }\n\
         void pc_user()\n\
         {\n\
         \tB *b = nullptr;\n\
         \tb->c();\n\
         }\n",
    )
    .unwrap();
}

async fn index_split_body_less_plain_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String)
{
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_split_body_less_plain_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &[
            "commit",
            "-q",
            "-m",
            "virtual dispatch split body-less fixture",
        ],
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
        &["cpp".to_string(), "hpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

#[tokio::test]
async fn split_body_less_plain_overload_bare_lists_no_overrides() {
    let (_dir, db, git_sha) = index_split_body_less_plain_fixture().await;

    // Both calls keep the static answer under `B::c`.
    let callers = db.find_indirect_callers("B::c", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["cc_user", "pc_user"],
        "{callers:?}"
    );
    // A bare name aggregates the static rows under `B::c`; with nothing
    // folded, only the declaration-row check keeps the `L::c` overrides
    // out.
    let callers = db.find_indirect_callers("c", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["cc_user", "pc_user"],
        "{callers:?}"
    );
    assert!(override_owners(&callers).is_empty(), "{callers:?}");
}
