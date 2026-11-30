// SPDX-License-Identifier: MIT OR Apache-2.0
//
// `file-funcs`: the definitions in one working-tree file as compact JSON.
//
// The command reads the file, never the index, but it still refuses a stale
// index like every other query: answering from bytes while the database
// behind them is older than the reader would bless half the picture.
use semcode::{git, DatabaseManager};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

fn git_run(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_PREFIX")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("SEMCODE_GIT_REPO")
        .env_remove("SEMCODE_DB")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Semcode Test")
        .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
        .env("GIT_COMMITTER_NAME", "Semcode Test")
        .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn semcode(repo: &Path, db: &Path, query: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_semcode"))
        .args([
            "--database",
            db.to_str().unwrap(),
            "--git-repo",
            repo.to_str().unwrap(),
            "-q",
            query,
        ])
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_PREFIX")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("SEMCODE_GIT_REPO")
        .env_remove("SEMCODE_DB")
        .output()
        .unwrap()
}

const FIXTURE: &str = "int file_top(void)\n\
{\n\
\treturn 1;\n\
}\n\
#ifdef CONFIG_A\n\
int guarded_fn(void)\n\
{\n\
\treturn 2;\n\
}\n\
#else\n\
int guarded_fn(void)\n\
{\n\
\treturn 3;\n\
}\n\
#endif\n\
int file_bottom(void)\n\
{\n\
\treturn 4;\n\
}\n";

async fn indexed_repo() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let repo: std::path::PathBuf = dir.path().into();
    git_run(&repo, &["init", "-q"]);
    std::fs::write(repo.join("sample.c"), FIXTURE).unwrap();
    std::fs::write(repo.join("empty.c"), "").unwrap();
    git_run(&repo, &["add", "."]);
    git_run(&repo, &["commit", "-q", "-m", "fixture"]);
    let sha = git::get_git_sha(&repo).unwrap().unwrap();

    let db_path = repo.join(".semcode.db");
    let db = Arc::new(
        DatabaseManager::new(
            db_path.to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    semcode::git_range::process_git_tree(&repo, &sha, &["c".to_string()], db, false, 1, &[])
        .await
        .unwrap();
    (dir, repo, db_path)
}

#[tokio::test]
async fn lists_definitions_with_spans_guards_and_hashes() {
    let (_dir, repo, db) = indexed_repo().await;

    let output = semcode(&repo, &db, "file-funcs sample.c");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        !stdout.trim_end().contains('\n'),
        "JSON must be one compact line, like the survey: {stdout:?}"
    );
    let value: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(value["file"], serde_json::json!("sample.c"));

    let functions = value["functions"].as_array().unwrap();
    let key: Vec<(&str, u32, u32, Option<&str>)> = functions
        .iter()
        .map(|f| {
            (
                f["name"].as_str().unwrap(),
                f["line_start"].as_u64().unwrap() as u32,
                f["line_end"].as_u64().unwrap() as u32,
                f["guard"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        key,
        vec![
            ("file_top", 1, 4, None),
            ("guarded_fn", 6, 9, Some("defined(CONFIG_A)")),
            ("guarded_fn", 11, 14, Some("!defined(CONFIG_A)")),
            ("file_bottom", 16, 19, None),
        ]
    );
    for f in functions {
        let object = f.as_object().unwrap();
        assert!(
            !object.contains_key("body"),
            "bodies stay out of the wire format: {f}"
        );
        assert!(
            object.contains_key("guard"),
            "every row carries guard, even null at file scope: {f}"
        );
        let hash = f["body_hash"].as_str().unwrap();
        assert_eq!(hash.len(), 64, "{f}");
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()), "{f}");
    }
}

#[tokio::test]
async fn joins_paths_with_spaces_like_the_survey() {
    let (_dir, repo, db) = indexed_repo().await;
    std::fs::create_dir_all(repo.join("my dir")).unwrap();
    std::fs::write(
        repo.join("my dir/spaced.c"),
        "int spaced_fn(void)\n{\n\treturn 0;\n}\n",
    )
    .unwrap();

    let output = semcode(&repo, &db, "file-funcs my dir/spaced.c");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8(output.stdout).unwrap().trim_end()).unwrap();
    assert_eq!(value["file"], serde_json::json!("my dir/spaced.c"));
    assert_eq!(
        value["functions"][0]["name"],
        serde_json::json!("spaced_fn")
    );
}

#[tokio::test]
async fn empty_file_yields_empty_functions() {
    let (_dir, repo, db) = indexed_repo().await;

    let output = semcode(&repo, &db, "file-funcs empty.c");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8(output.stdout).unwrap().trim_end()).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"file": "empty.c", "functions": []})
    );
}

#[tokio::test]
async fn assembly_bails_like_the_survey() {
    let (_dir, repo, db) = indexed_repo().await;
    std::fs::write(repo.join("entry.S"), "ENTRY(x)\n\tret\nEND(x)\n").unwrap();

    let output = semcode(&repo, &db, "file-funcs entry.S");
    assert_eq!(output.status.code(), Some(1), "assembly must refuse");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("unsupported"), "{stderr}");
}

#[tokio::test]
async fn stale_index_refuses_file_funcs_like_func() {
    // Refusal parity, not exemption: the command reads the file, never the
    // index, but it still goes through the stale gate, word for word.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("stale.db");
    {
        let db = DatabaseManager::new(
            db_path.to_str().unwrap(),
            dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();
        db.mark_files_processed(vec![semcode::ProcessedFileRecord {
            file: "fs/old.c".to_string(),
            git_sha: None,
            git_file_sha: "cafe1234".to_string(),
            extractor_version: None,
        }])
        .await
        .unwrap();
        assert!(db.index_predates_reader().await.unwrap());
    }

    let func = semcode(dir.path(), &db_path, "func some_fn");
    let file_funcs = semcode(dir.path(), &db_path, "file-funcs sample.c");
    assert_eq!(func.status.code(), Some(1));
    assert_eq!(file_funcs.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&func.stderr).contains("older semcode"),
        "must be the stale refusal: {}",
        String::from_utf8_lossy(&func.stderr)
    );
    assert_eq!(
        func.stderr, file_funcs.stderr,
        "the refusal is byte-identical across commands"
    );
}
