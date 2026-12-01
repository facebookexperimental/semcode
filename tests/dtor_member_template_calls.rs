// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Destructor and member-template sites: a call through `~T` or `tf<int>`
// records the bare member the definition carries, so the receiver-type
// join reaches it with no join-side change. The plain member beside
// them is the control: its row keeps the same member, receiver,
// targets, and line.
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
        repo.join("oo.cpp"),
        "struct T {\n\
         \tvoid plain();\n\
         \ttemplate <typename U> void tf(U v);\n\
         \t~T();\n\
         };\n\
         void T::plain() {}\n\
         template <typename U> void T::tf(U v) { (void)v; }\n\
         T::~T() {}\n\
         void duser()\n\
         {\n\
         \tT t;\n\
         \tt.plain();\n\
         \tt.~T();\n\
         \tt.tf<int>(1);\n\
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
        &[
            "commit",
            "-q",
            "-m",
            "destructor and member-template fixture",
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

fn caller_names(callers: &[semcode::IndirectCaller]) -> Vec<&str> {
    let mut names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    names.sort();
    names
}

#[tokio::test]
async fn a_destructor_site_joins_the_destructor() {
    let (_dir, db, git_sha) = index_fixture().await;

    // A destructor call joins through the receiver type: `t.~T()`
    // reaches `T::~T` with caller `duser`.
    let callers = db.find_indirect_callers("T::~T", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["duser"], "{callers:?}");
}

#[tokio::test]
async fn a_member_template_site_joins_the_template() {
    let (_dir, db, git_sha) = index_fixture().await;

    // A member-template call joins through the receiver type:
    // `t.tf<int>(1)` reaches `T::tf` with caller `duser`.
    let callers = db.find_indirect_callers("T::tf", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["duser"], "{callers:?}");
}

#[tokio::test]
async fn stored_members_use_the_bare_name() {
    let (_dir, db, git_sha) = index_fixture().await;

    // The rows carry what the definitions carry (`~T`, `tf`): a spelled
    // row (`tf<int>`) would join nothing, so this pins the mutant that
    // stores the call as written.
    let resolved = db
        .resolve_dispatches_in(&["duser".to_string()], &git_sha)
        .await
        .unwrap();
    let mut rows = resolved.get("duser").cloned().unwrap_or_default();
    rows.sort_by(|a, b| a.member.cmp(&b.member));
    let members: Vec<&str> = rows.iter().map(|row| row.member.as_str()).collect();
    assert_eq!(members, vec!["plain", "tf", "~T"], "{rows:?}");
    let lines: Vec<u32> = rows.iter().map(|row| row.line).collect();
    assert_eq!(lines, vec![12, 14, 13], "{rows:?}");
    for row in &rows {
        assert_eq!(row.targets, vec![format!("T::{}", row.member)], "{rows:?}");
        assert!(row.typed_method, "{rows:?}");
        assert_eq!(row.receiver_expr, "t", "{rows:?}");
    }
}

#[tokio::test]
async fn the_plain_member_site_is_unchanged() {
    let (_dir, db, git_sha) = index_fixture().await;

    // The plain arm is the control: its row keeps the same member,
    // receiver, targets, and line.
    let resolved = db
        .resolve_dispatches_in(&["duser".to_string()], &git_sha)
        .await
        .unwrap();
    let rows = resolved.get("duser").cloned().unwrap_or_default();
    let plain = rows
        .iter()
        .find(|row| row.member == "plain")
        .unwrap_or_else(|| panic!("plain site missing: {rows:?}"));
    assert_eq!(plain.targets, vec!["T::plain"], "{rows:?}");
    assert_eq!(plain.receiver_expr, "t", "{rows:?}");
    assert_eq!(plain.line, 12, "{rows:?}");
}
