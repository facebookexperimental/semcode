// SPDX-License-Identifier: MIT OR Apache-2.0
//
// An answer that finds nothing says what was searched. The fixture defines
// `in_kernel` in a `.cu` file and installs `in_table` from an `.inc` table:
// an index built for `.c` and `.h` never reads either file, so "not found" is
// true of the index and false of the tree, and the answer has to say which.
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

async fn index_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("main.c"),
        "#include \"ops.h\"\n\
         int in_c(int x)\n\
         {\n\
         \treturn x + 1;\n\
         }\n\
         static const struct ops table[] = {\n\
         #include \"ops.inc\"\n\
         };\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("ops.h"),
        "struct ops { int (*fn)(int); };\n\
         int only_declared(int y);\n",
    )
    .unwrap();
    std::fs::write(repo.join("ops.inc"), "{ .fn = in_table },\n").unwrap();
    std::fs::write(
        repo.join("kernel.cu"),
        "__global__ void in_kernel(float *y) { y[0] = 1.0f; }\n",
    )
    .unwrap();
    std::fs::write(repo.join("README"), "fixture\n").unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "negative coverage fixture"]);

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
        &["c".to_string(), "h".to_string()],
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
async fn coverage_comes_from_the_recorded_build_and_the_tree() {
    let (_dir, db, sha) = index_fixture().await;
    let coverage = semcode::coverage::coverage_at(&db, &sha).await.unwrap();
    assert_eq!(coverage.extensions, vec!["c", "h"]);
    assert_eq!(coverage.with_indexed_extension, 2);
    assert_eq!(
        coverage.not_indexed,
        vec![
            ("".to_string(), 1),
            ("cu".to_string(), 1),
            ("inc".to_string(), 1),
        ]
    );
}

#[tokio::test]
async fn a_lookup_that_finds_nothing_says_what_was_searched() {
    let (_dir, db, sha) = index_fixture().await;

    // The positive control: the index does answer for what it read.
    let mut out = Vec::new();
    semcode::search::query_function_or_macro_to_writer(&db, "in_c", &sha, &mut out)
        .await
        .unwrap();
    let found = String::from_utf8_lossy(&out);
    assert!(!found.contains("Coverage at"), "{found}");

    let mut out = Vec::new();
    semcode::search::query_function_or_macro_to_writer(&db, "in_kernel", &sha, &mut out)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("No function 'in_kernel' found"), "{text}");
    assert!(text.contains("Coverage at"), "{text}");
    assert!(
        text.contains("3 tracked files have other extensions"),
        "{text}"
    );
    assert!(text.contains("1 .cu"), "{text}");

    let mut out = Vec::new();
    semcode::callchain::show_callers_to_writer(&db, "in_table", &mut out, false, &sha)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("Coverage at"), "{text}");
    assert!(text.contains("1 .inc"), "{text}");
}

// The grep answer says prototypes are searched: hold it to that.
#[tokio::test]
async fn the_body_grep_reads_prototypes_as_its_scope_line_says() {
    let (_dir, db, sha) = index_fixture().await;
    assert!(semcode::coverage::BODY_GREP_SCOPE.contains("prototypes included"));
    let (found, _) = db
        .grep_function_bodies_git_aware("only_declared", None, 0, &sha)
        .await
        .unwrap();
    assert!(
        found.iter().any(|f| f.file_path.ends_with("ops.h")),
        "{:?}",
        found.iter().map(|f| &f.file_path).collect::<Vec<_>>()
    );
}
