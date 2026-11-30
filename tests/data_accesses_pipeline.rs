// SPDX-License-Identifier: MIT OR Apache-2.0
//
// End to end: index a small tree, then count what landed in
// data_accesses. Extraction is unit tested in the analyzer; the thing
// that has to work is the whole path — tuple worker, batch merge,
// merge-insert — and only indexing real files exercises it.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, AccessKind, DataAccess, DatabaseManager};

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

/// One of each access kind, plus a second read of one field from another
/// function: six rows, four of them on `x`.
fn write_fixture(repo: &Path) {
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
}

async fn index_fixture(repo: &Path) -> Arc<DatabaseManager> {
    git_run(repo, &["init", "-q"]);
    write_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "fixture"]);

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
        &["c".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    db
}

async fn count(db: &DatabaseManager, filter: Option<String>) -> usize {
    let table = db
        .connection()
        .open_table("data_accesses")
        .execute()
        .await
        .unwrap();
    table.count_rows(filter).await.unwrap()
}

#[tokio::test]
async fn indexing_records_every_access() {
    let dir = tempfile::tempdir().unwrap();
    let db = index_fixture(dir.path()).await;

    assert_eq!(count(&db, None).await, 6, "one row per access");
    assert_eq!(
        count(&db, Some("name = 'x'".to_string())).await,
        4,
        "four touches of x"
    );
    assert_eq!(
        count(&db, Some("name = 'x' AND access = 'read'".to_string())).await,
        2,
        "x read from two functions"
    );
    assert_eq!(
        count(&db, Some("name = 'x' AND access = 'write'".to_string())).await,
        1,
        "x written once"
    );
    assert_eq!(
        count(&db, Some("name = 'x' AND access = 'addr'".to_string())).await,
        1,
        "x address-taken once"
    );
    assert_eq!(
        count(&db, Some("name = 'y'".to_string())).await,
        2,
        "y written once and read once"
    );
    assert_eq!(
        count(&db, Some("container_type = 'point'".to_string())).await,
        6,
        "every receiver typed from its parameter"
    );
}

#[tokio::test]
async fn reindexing_does_not_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let db = index_fixture(dir.path()).await;
    assert_eq!(count(&db, None).await, 6);

    // The same tree indexed again: the merge key holds, no second rows.
    let git_sha = git::get_git_sha(dir.path()).unwrap().unwrap();
    semcode::git_range::process_git_tree(
        dir.path(),
        &git_sha,
        &["c".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(count(&db, None).await, 6, "reindex merges, not doubles");
}

#[tokio::test]
async fn a_batch_holding_one_access_twice_still_inserts() {
    let dir = tempfile::tempdir().unwrap();
    let db = DatabaseManager::new(
        dir.path().join(".semcode.db").to_str().unwrap(),
        dir.path().to_string_lossy().into_owned(),
    )
    .await
    .unwrap();
    db.create_tables().await.unwrap();

    let site = || DataAccess {
        caller_name: "get_x".into(),
        file_path: "point.c".into(),
        git_file_hash: "abc123".into(),
        byte_start: 60,
        line: 2,
        name: "x".into(),
        container_type: Some("point".into()),
        container_base_type: None,
        container_field: None,
        access: AccessKind::Read,
        receiver_expr: Some("p".into()),
    };
    db.insert_data_accesses(vec![site()]).await.unwrap();
    db.insert_data_accesses(vec![site(), site()])
        .await
        .expect("a batch holding an existing access twice must still insert");
    assert_eq!(count(&db, None).await, 1, "same key twice stores once");
}
