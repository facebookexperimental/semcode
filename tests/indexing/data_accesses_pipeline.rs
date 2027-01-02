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

#[tokio::test]
async fn queries_answer_by_name_container_and_caller() {
    let dir = tempfile::tempdir().unwrap();
    let db = index_fixture(dir.path()).await;

    let by_name = db.find_data_accesses_by_name("x").await.unwrap();
    assert_eq!(by_name.len(), 4, "every touch of x, however typed");
    assert!(by_name.iter().all(|a| a.name == "x"), "name filter holds");

    let by_container = db.find_data_accesses_by_container("point").await.unwrap();
    assert_eq!(by_container.len(), 6, "every receiver typed point");

    let by_caller = db.find_data_accesses_by_caller("use_both").await.unwrap();
    assert_eq!(by_caller.len(), 2, "x and y read in use_both");
    assert!(
        by_caller.iter().all(|a| a.access == AccessKind::Read),
        "both are reads"
    );

    let missing = db.find_data_accesses_by_name("no_such_name").await.unwrap();
    assert!(missing.is_empty(), "unknown name finds nothing");
}

#[tokio::test]
async fn show_command_lists_every_touch() {
    let dir = tempfile::tempdir().unwrap();
    let db = index_fixture(dir.path()).await;
    let git_sha = git::get_git_sha(dir.path()).unwrap().unwrap();

    let mut out = Vec::new();
    semcode::callchain::show_data_accesses_to_writer(&db, "x", None, &mut out, &git_sha)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    for caller in ["get_x", "addr_x", "bump", "use_both"] {
        assert!(text.contains(caller), "lists {caller}:\n{text}");
    }
    for kind in ["read", "write", "addr"] {
        assert!(text.contains(kind), "shows {kind}:\n{text}");
    }

    let mut empty = Vec::new();
    semcode::callchain::show_data_accesses_to_writer(
        &db,
        "no_such_name",
        None,
        &mut empty,
        &git_sha,
    )
    .await
    .unwrap();
    let empty_text = String::from_utf8(empty).unwrap();
    assert!(
        empty_text.contains("no recorded access"),
        "empty answer says so:\n{empty_text}"
    );
}

#[tokio::test]
async fn show_command_honours_the_container_filter() {
    let dir = tempfile::tempdir().unwrap();
    let db = index_fixture(dir.path()).await;
    let git_sha = git::get_git_sha(dir.path()).unwrap().unwrap();

    // One more touch of `x`, through another container: same file and
    // commit so the revision filter keeps it, another byte offset so
    // the merge key treats it as its own row.
    let mut other = db.find_data_accesses_by_name("x").await.unwrap().remove(0);
    other.container_type = Some("other".to_string());
    other.byte_start += 1;
    other.line += 1;
    db.insert_data_accesses(vec![other]).await.unwrap();

    let mut out = Vec::new();
    semcode::callchain::show_data_accesses_to_writer(&db, "x", Some("other"), &mut out, &git_sha)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    // Same paint-boundary strip as below: owner and name paint separately.
    fn plain(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for c2 in chars.by_ref() {
                    if c2 == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }
    let text = plain(&text);
    assert!(
        text.contains("other::x"),
        "filtered answer names the container:\n{text}"
    );
    assert!(
        !text.contains("point::x"),
        "other containers are filtered out:\n{text}"
    );

    let mut both = Vec::new();
    semcode::callchain::show_data_accesses_to_writer(&db, "x", None, &mut both, &git_sha)
        .await
        .unwrap();
    let both_text = String::from_utf8(both).unwrap();
    let both_text = plain(&both_text);
    assert!(
        both_text.contains("other::x") && both_text.contains("point::x"),
        "no filter lists both:\n{both_text}"
    );
}

#[tokio::test]
async fn revision_filter_holds_back_later_rows() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "fixture"]);
    let first_sha = git::get_git_sha(repo).unwrap().unwrap();

    // A second commit adds one more touch of x.
    std::fs::write(
        repo.join("point.c"),
        "struct point { int x; int y; };\n\
         int get_x(struct point *p) { return p->x; }\n\
         void set_y(struct point *p, int v) { p->y = v; }\n\
         int addr_x(struct point *p) { return &p->x != 0; }\n\
         void bump(struct point *p) { p->x++; }\n\
         int use_both(struct point *p) { return p->x + p->y; }\n\
         int again(struct point *p) { return p->x; }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "one more touch"]);
    let second_sha = git::get_git_sha(repo).unwrap().unwrap();

    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    for sha in [&first_sha, &second_sha] {
        semcode::git_range::process_git_tree(
            repo,
            sha,
            &["c".to_string()],
            db.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();
    }

    let at_first = db
        .find_data_accesses_by_name_git_aware("x", &first_sha)
        .await
        .unwrap();
    assert_eq!(at_first.len(), 4, "first revision sees four touches");
    assert!(
        at_first.iter().all(|a| a.caller_name != "again"),
        "the later touch is held back"
    );

    let at_second = db
        .find_data_accesses_by_name_git_aware("x", &second_sha)
        .await
        .unwrap();
    assert_eq!(at_second.len(), 5, "second revision sees all five");
}

#[tokio::test]
async fn awkward_names_still_match() {
    // Quote-only escaping: backslash is literal in an equality filter,
    // so doubling it (the regexp_match rule) would match nothing.
    let dir = tempfile::tempdir().unwrap();
    let db = DatabaseManager::new(
        dir.path().join(".semcode.db").to_str().unwrap(),
        dir.path().to_string_lossy().into_owned(),
    )
    .await
    .unwrap();
    db.create_tables().await.unwrap();

    let site = |name: &str| DataAccess {
        caller_name: "f".into(),
        file_path: "a.c".into(),
        git_file_hash: "abc123".into(),
        byte_start: 10,
        line: 1,
        name: name.into(),
        container_type: None,
        container_base_type: None,
        container_field: None,
        access: AccessKind::Read,
        receiver_expr: Some("s".into()),
    };
    db.insert_data_accesses(vec![site("back\\slash"), site("o'brien")])
        .await
        .unwrap();

    let found = db.find_data_accesses_by_name("back\\slash").await.unwrap();
    assert_eq!(found.len(), 1, "backslash matches literally");
    let found = db.find_data_accesses_by_name("o'brien").await.unwrap();
    assert_eq!(found.len(), 1, "quote matches escaped");
}

/// One `tools/call` round trip against a scratch MCP server.
async fn mcp_tool_call(dir: &Path, id: u64, tool: &str, arguments: serde_json::Value) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::{ChildStdout, Command};
    use tokio::time::{sleep, timeout, Duration};

    async fn reply(lines: &mut tokio::io::Lines<BufReader<ChildStdout>>, id: u64) -> String {
        let tag = format!("\"id\":{id}");
        timeout(Duration::from_secs(60), async {
            loop {
                let line = lines.next_line().await.unwrap().unwrap();
                if line.contains(&tag) {
                    return line;
                }
            }
        })
        .await
        .expect("no reply")
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_semcode-mcp"))
        .arg("--database")
        .arg(dir.join(".semcode.db"))
        .arg("--git-repo")
        .arg(dir)
        .current_dir(dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    // The rmcp server speaks a versioned protocol: shake hands first,
    // at a version old enough that tool calls carry no `_meta`.
    // Without this the server answers every call with invalid_params.
    let hello = serde_json::json!({
        "jsonrpc": "2.0", "id": 0, "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "data_accesses_pipeline", "version": "0"},
        }
    });
    stdin
        .write_all(format!("{hello}\n").as_bytes())
        .await
        .unwrap();
    let hello = reply(&mut lines, 0).await;
    assert!(!hello.contains("\"error\""), "{hello}");

    // Schema setup completes before serving. The background commit check
    // can still be underway when the first database-backed tool is called.
    timeout(Duration::from_secs(60), async {
        let probe = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "indexing_status", "arguments": {}}
        });
        loop {
            stdin
                .write_all(format!("{probe}\n").as_bytes())
                .await
                .unwrap();
            let status = reply(&mut lines, 1).await;
            if status.contains("Completed") {
                break;
            }
            assert!(!status.contains("Failed"), "{status}");
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("background index did not complete");
    let call = serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    });
    stdin
        .write_all(format!("{call}\n").as_bytes())
        .await
        .unwrap();
    reply(&mut lines, id).await
}

#[tokio::test]
async fn mcp_find_data_accesses_lists_every_touch() {
    let dir = tempfile::tempdir().unwrap();
    let _db = index_fixture(dir.path()).await;

    let reply = mcp_tool_call(
        dir.path(),
        7,
        "find_data_accesses",
        serde_json::json!({"name": "x"}),
    )
    .await;
    for caller in ["get_x", "addr_x", "bump", "use_both"] {
        assert!(reply.contains(caller), "lists {caller}:\n{reply}");
    }
    assert!(
        reply.contains("Finding accesses of data x"),
        "echoes the queried name:\n{reply}"
    );
}

#[tokio::test]
async fn mcp_find_data_accesses_unknown_arch_is_a_clean_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let _db = index_fixture(dir.path()).await;

    let reply = mcp_tool_call(
        dir.path(),
        8,
        "find_data_accesses",
        serde_json::json!({"name": "x", "scope": {"arch": "mips"}}),
    )
    .await;
    assert!(reply.contains("mips"), "echoes the bad arch:\n{reply}");
    assert!(
        reply.contains("architecture"),
        "says what is wrong:\n{reply}"
    );
}

#[tokio::test]
async fn mcp_find_data_accesses_empty_answer_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let _db = index_fixture(dir.path()).await;

    let reply = mcp_tool_call(
        dir.path(),
        9,
        "find_data_accesses",
        serde_json::json!({"name": "no_such_name"}),
    )
    .await;
    assert!(
        reply.contains("no recorded access"),
        "empty answer says so:\n{reply}"
    );
}

/// `find_data_accesses` over stdio answers Python rows too: the tool
/// path is language-neutral, and this pins it on a Python tree.
#[tokio::test]
async fn mcp_find_data_accesses_lists_python_touches() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("a.py"),
        "class A:\n    def go(self):\n        return self.x\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "python fixture"]);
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

    let reply = mcp_tool_call(
        dir.path(),
        10,
        "find_data_accesses",
        serde_json::json!({"name": "x"}),
    )
    .await;
    assert!(reply.contains("go"), "lists the caller:\n{reply}");
    assert!(
        reply.contains("Finding accesses of data x"),
        "echoes the queried name:\n{reply}"
    );
}
