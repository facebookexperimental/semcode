// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Explicit operator calls in member position name no definition, so
// the index records no row and no edge for them: `a.operator=(b)`
// and `a.operator+(b)` reach no callee, `y.operator Foo()` stores
// no member site, and `x.operator int()` stores no row while the
// `take_int` call around it keeps its edge. A qualified spelling
// (`A::operator=(o)`) keeps its edge; it is out of scope here. The
// plain member beside them is the control: its row pins member,
// receiver, targets, and line.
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
    std::fs::write(
        repo.join("op.cpp"),
        "struct Foo {};\n\
         struct C2 {\n\
         \toperator Foo();\n\
         };\n\
         struct C {\n\
         \toperator int();\n\
         };\n\
         void take_int(int v) { (void)v; }\n\
         struct T {\n\
         \tvoid plain();\n\
         };\n\
         void T::plain() {}\n\
         struct A {};\n\
         struct B {};\n\
         void asg_explicit()\n\
         {\n\
         \tA a;\n\
         \tB b;\n\
         \ta.operator=(b);\n\
         }\n\
         void plus_explicit()\n\
         {\n\
         \tA a;\n\
         \tB b;\n\
         \ta.operator+(b);\n\
         }\n\
         void cf()\n\
         {\n\
         \tC2 y;\n\
         \ty.operator Foo();\n\
         }\n\
         void conv_explicit()\n\
         {\n\
         \tC x;\n\
         \ttake_int(x.operator int());\n\
         }\n\
         void ctl()\n\
         {\n\
         \tT t;\n\
         \tt.plain();\n\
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
    git_run(
        repo,
        &["commit", "-q", "-m", "explicit operator call fixture"],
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
async fn explicit_assignment_records_no_bare_edge() {
    let (_dir, db, git_sha) = index_fixture().await;

    // An explicit operator call reaches no callee: `a.operator=(b)`
    // names the receiver, not a function, so the caller lists no `a`
    // edge. The `operator+` spelling takes the same edge path, so it
    // lists none either; either one catches an edge stored as written.
    for caller in ["asg_explicit", "plus_explicit"] {
        let callees = db
            .get_function_callees_git_aware(caller, &git_sha)
            .await
            .unwrap();
        assert!(
            !callees.iter().any(|name| name == "a"),
            "{caller}: {callees:?}"
        );
    }
}

#[tokio::test]
async fn explicit_conversion_stores_no_member_site() {
    let (_dir, db, _git_sha) = index_fixture().await;

    // A conversion call stores no row for the spelled type:
    // `y.operator Foo()` reaches no definition. The stored rows are
    // read back directly: a row stored for the spelling would join
    // nothing, and this catches one stored as written.
    let sites = db.find_dispatch_sites_by_caller("cf").await.unwrap();
    assert!(sites.iter().all(|site| site.member != "Foo"), "{sites:?}");
}

#[tokio::test]
async fn int_conversion_stays_silent_and_outer_call_survives() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `x.operator int()` stores no row, and the outer `take_int`
    // call beside it keeps its edge, which pins the removal to the
    // operator spelling instead of the enclosing call.
    let sites = db
        .find_dispatch_sites_by_caller("conv_explicit")
        .await
        .unwrap();
    assert!(sites.is_empty(), "{sites:?}");
    let callees = db
        .get_function_callees_git_aware("conv_explicit", &git_sha)
        .await
        .unwrap();
    assert!(callees.iter().any(|name| name == "take_int"), "{callees:?}");
}

#[tokio::test]
async fn the_plain_member_site_is_the_control() {
    let (_dir, db, git_sha) = index_fixture().await;

    // The plain arm is the control: its row pins member, receiver,
    // targets, and line.
    let resolved = db
        .resolve_dispatches_in(&["ctl".to_string()], &git_sha)
        .await
        .unwrap();
    let rows = resolved.get("ctl").cloned().unwrap_or_default();
    let plain = rows
        .iter()
        .find(|row| row.member == "plain")
        .unwrap_or_else(|| panic!("plain site missing: {rows:?}"));
    assert_eq!(plain.targets, vec!["T::plain"], "{rows:?}");
    assert_eq!(plain.receiver_expr, "t", "{rows:?}");
    assert_eq!(plain.line, 40, "{rows:?}");
}
