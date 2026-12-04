// SPDX-License-Identifier: MIT OR Apache-2.0

use semcode::{git, DatabaseManager};
use serde_json::{json, Value};
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::time::timeout;

fn scrub_git_env(cmd: &mut StdCommand) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&key);
        }
    }
}

fn scrub_git_env_tokio(cmd: &mut TokioCommand) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&key);
        }
    }
}

fn git_cmd(repo: &Path) -> StdCommand {
    let mut cmd = StdCommand::new("git");
    scrub_git_env(&mut cmd);
    cmd.current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Semcode Test")
        .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
        .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
        .env("GIT_COMMITTER_NAME", "Semcode Test")
        .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
        .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z");
    cmd
}

fn git_run(repo: &Path, args: &[&str]) {
    let status = git_cmd(repo).args(args).status().unwrap();
    assert!(status.success(), "git {args:?} failed");
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

async fn build_fixture_repo(repo: &Path) -> (Arc<DatabaseManager>, String) {
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir_all(repo.join("fs/xfs")).unwrap();
    std::fs::create_dir_all(repo.join("drivers/atm")).unwrap();
    std::fs::create_dir_all(repo.join("drivers/scsi")).unwrap();
    std::fs::create_dir_all(repo.join("include")).unwrap();

    std::fs::write(
        repo.join("fs/xfs/xfs_linux.h"),
        "#ifndef __XFS_LINUX_H__\n\
         #define __XFS_LINUX_H__\n\
         void xfs_assfail(const char *expr);\n\
         void xfs_inline_leaf(int v);\n\
         #define ASSERT(expr) do { if (!(expr)) xfs_assfail(#expr); } while (0)\n\
         static inline void xfs_inline_check(int v)\n\
         {\n\
             xfs_inline_leaf(v);\n\
         }\n\
         #endif\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("fs/xfs/xfs.h"),
        "#ifndef __XFS_H__\n\
         #define __XFS_H__\n\
         #include \"xfs_linux.h\"\n\
         #endif\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("fs/xfs/xfs_attr_item.c"),
        "#include \"xfs.h\"\n\
         void common_extern(void);\n\
         void xfs_fail_leaf(void) {}\n\
         void xfs_inline_leaf(int v) { (void)v; }\n\
         void xfs_assfail(const char *expr)\n\
         {\n\
             (void)expr;\n\
             xfs_fail_leaf();\n\
         }\n\
         void xfs_attr_defer_add(int v)\n\
         {\n\
             ASSERT(v > 0);\n\
             xfs_inline_check(v);\n\
             common_extern();\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("drivers/atm/fore200e.c"),
        "void printk(const char *s) { (void)s; }\n\
         void panic(const char *s) { (void)s; }\n\
         #define ASSERT(expr) do { if (!(expr)) { printk(\"bad\"); panic(\"fore\"); } } while (0)\n\
         int fore200e_init(int x)\n\
         {\n\
             ASSERT(x);\n\
             return 0;\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("drivers/scsi/other_assert.h"),
        "#define ASSERT(expr) do { if (!(expr)) scsi_panic(); } while (0)\n\
         static inline void xfs_inline_check(int v)\n\
         {\n\
             scsi_inline_leaf(v);\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("fs/common.c"),
        "void common_leaf(void) {}\n\
         void common_extern(void)\n\
         {\n\
             common_leaf();\n\
         }\n",
    )
    .unwrap();

    // Simulates `-include include/linux/kconfig.h` (not explicitly `#include`d).
    std::fs::create_dir_all(repo.join("include/linux")).unwrap();
    std::fs::write(
        repo.join("include/linux/kconfig.h"),
        "void kconfig_leaf(void);\n\
         #define FORCE_INCLUDED_CHECK(x) kconfig_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/force_inc_user.c"),
        "void kconfig_leaf(void) {}\n\
         void force_inc_caller(void)\n\
         {\n\
             FORCE_INCLUDED_CHECK(1);\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("fs/sub_a.c"),
        "void sub_a_leaf(void) {}\n\
         static void local_helper(void)\n\
         {\n\
             sub_a_leaf();\n\
         }\n\
         void sub_a_entry(void)\n\
         {\n\
             local_helper();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/sub_b.c"),
        "void sub_b_leaf(void) {}\n\
         static void local_helper(void)\n\
         {\n\
             sub_b_leaf();\n\
         }\n\
         void sub_b_entry(void)\n\
         {\n\
             local_helper();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/sub_c.c"),
        "void sub_c_entry(void)\n\
         {\n\
             local_helper();\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("include/mode_a.h"),
        "void mode_a_leaf(void);\n\
         void mode_a_inline_leaf(void);\n\
         #define MODE_DISPATCH() mode_a_leaf()\n\
         static inline void mode_inline(void)\n\
         {\n\
             mode_a_inline_leaf();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("include/mode_b.h"),
        "void mode_b_leaf(void);\n\
         void mode_b_inline_leaf(void);\n\
         #define MODE_DISPATCH() mode_b_leaf()\n\
         static inline void mode_inline(void)\n\
         {\n\
             mode_b_inline_leaf();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("include/mode_select.h"),
        "#ifdef CONFIG_MODE_A\n\
         #include <mode_a.h>\n\
         #else\n\
         #include <mode_b.h>\n\
         #endif\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/mode_user.c"),
        "#include <mode_select.h>\n\
         void mode_a_leaf(void) {}\n\
         void mode_b_leaf(void) {}\n\
         void mode_a_inline_leaf(void) {}\n\
         void mode_b_inline_leaf(void) {}\n\
         void mode_caller(void)\n\
         {\n\
             MODE_DISPATCH();\n\
             mode_inline();\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("fs/chain_a.c"),
        "void chain_b_entry(void);\n\
         static void step(void)\n\
         {\n\
             chain_b_entry();\n\
         }\n\
         void chain_a_entry(void)\n\
         {\n\
             step();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/chain_b.c"),
        "void chain_b_leaf(void) {}\n\
         static void step(void)\n\
         {\n\
             chain_b_leaf();\n\
         }\n\
         void chain_b_entry(void)\n\
         {\n\
             step();\n\
         }\n",
    )
    .unwrap();

    std::fs::create_dir_all(repo.join("mm")).unwrap();
    std::fs::create_dir_all(repo.join("arch/x86/include/asm")).unwrap();
    std::fs::create_dir_all(repo.join("arch/arm64/include/asm")).unwrap();
    std::fs::write(
        repo.join("arch/x86/include/asm/pgtable.h"),
        "void x86_pte_leaf(void);\n\
         static inline void set_ptes(void)\n\
         {\n\
             x86_pte_leaf();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("arch/arm64/include/asm/pgtable.h"),
        "void arm64_pte_leaf(void);\n\
         static inline void set_ptes(void)\n\
         {\n\
             arm64_pte_leaf();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("include/linux/pgtable.h"),
        "void generic_pte_leaf(void);\n\
         #ifndef set_ptes\n\
         static inline void set_ptes(void)\n\
         {\n\
             generic_pte_leaf();\n\
         }\n\
         #endif\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("mm/memory.c"),
        "#include <asm/pgtable.h>\n\
         #include <linux/pgtable.h>\n\
         void x86_pte_leaf(void) {}\n\
         void arm64_pte_leaf(void) {}\n\
         void generic_pte_leaf(void) {}\n\
         void copy_pte_range(void)\n\
         {\n\
             set_ptes();\n\
         }\n",
    )
    .unwrap();

    std::fs::create_dir_all(repo.join("lib")).unwrap();
    std::fs::write(
        repo.join("lib/decompress_impl.c"),
        "void impl_helper_leaf(void);\n\
         void impl_macro_leaf(void);\n\
         #define IMPL_MACRO() impl_macro_leaf()\n\
         static void impl_helper(void)\n\
         {\n\
             impl_helper_leaf();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("lib/other_impl.c"),
        "void other_impl_leaf(void) {}\n\
         #define IMPL_MACRO() other_impl_leaf()\n\
         static void impl_helper(void)\n\
         {\n\
             other_impl_leaf();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("lib/decompress_wrap.c"),
        "#include \"decompress_impl.c\"\n\
         void impl_helper_leaf(void) {}\n\
         void impl_macro_leaf(void) {}\n\
         void decompress_wrap(void)\n\
         {\n\
             impl_helper();\n\
             IMPL_MACRO();\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("include/linux/fortify_copy.h"),
        "void fortify_copy_impl(void);\n\
         #define copy_mem(d, s) fortify_copy_impl()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("lib/copy_mem.c"),
        "void raw_copy_leaf(void) {}\n\
         void fortify_copy_impl(void) {}\n\
         void copy_mem(void *d, void *s)\n\
         {\n\
             raw_copy_leaf();\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/copy_user.c"),
        "#include <linux/fortify_copy.h>\n\
         void copy_user(void *d, void *s)\n\
         {\n\
             copy_mem(d, s);\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/guarded_copy_user.c"),
        "#ifdef CONFIG_FORTIFY_SOURCE\n\
         #include <linux/fortify_copy.h>\n\
         #endif\n\
         void guarded_copy_user(void *d, void *s)\n\
         {\n\
             copy_mem(d, s);\n\
         }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("fs/computed_inc.c"),
        "#include \"xfs/xfs.h\"\n\
         #include DYNAMIC_HEADER\n\
         void computed_inc_caller(int v)\n\
         {\n\
             ASSERT(v > 0);\n\
         }\n",
    )
    .unwrap();

    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "TU callgraph fixture"]);
    git_run(repo, &["branch", "-M", "main"]);
    let sha = git::get_git_sha(repo).unwrap().unwrap();

    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.set_include_search_paths(semcode::IncludeSearchConfig {
        extra_roots: Vec::new(),
        profile: semcode::IncludeProfile::Linux,
    });
    db.create_tables().await.unwrap();
    let extensions = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &extensions, db.clone(), false, 1, &[])
        .await
        .unwrap();

    (db, sha)
}

fn run_cli_with_args(repo: &Path, extra_args: &[&str], query: &str) -> String {
    let mut cmd = StdCommand::new(env!("CARGO_BIN_EXE_semcode"));
    scrub_git_env(&mut cmd);
    let output = cmd
        .current_dir(repo)
        .args(["--database", ".semcode.db", "--git-repo", "."])
        .args(extra_args)
        .args(["-q", query])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "semcode CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    strip_ansi(&String::from_utf8(output.stdout).unwrap())
}

fn run_cli_callchain(repo: &Path, query: &str) -> String {
    run_cli_with_args(repo, &["--include-profile", "linux"], query)
}

async fn run_mcp_callchain(
    repo: &Path,
    function: &str,
    up_levels: u32,
    down_levels: u32,
) -> String {
    run_mcp_tool(
        repo,
        "find_callchain",
        json!({
            "name": function,
            "up_levels": up_levels,
            "down_levels": down_levels
        }),
    )
    .await
}

async fn run_mcp_tool(repo: &Path, tool_name: &str, arguments: Value) -> String {
    run_mcp_tool_with_args(repo, &["--include-profile", "linux"], tool_name, arguments).await
}

async fn run_mcp_tool_with_args(
    repo: &Path,
    extra_args: &[&str],
    tool_name: &str,
    arguments: Value,
) -> String {
    run_mcp_tools(repo, extra_args, &[(tool_name, arguments)])
        .await
        .pop()
        .unwrap()
}

async fn run_mcp_tools(repo: &Path, extra_args: &[&str], calls: &[(&str, Value)]) -> Vec<String> {
    let mut cmd = TokioCommand::new(env!("CARGO_BIN_EXE_semcode-mcp"));
    scrub_git_env_tokio(&mut cmd);
    let mut child = cmd
        .args(["--database", ".semcode.db", "--git-repo", "."])
        .args(extra_args)
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    // Drain stderr so a chatty server cannot fill the pipe and stall,
    // and keep it out of passing runs: failures below print it.
    let stderr = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut child_stderr = child.stderr.take().unwrap();
    let stderr_sink = stderr.clone();
    tokio::spawn(async move {
        let mut chunk = [0u8; 8192];
        while let Ok(n @ 1..) = child_stderr.read(&mut chunk).await {
            stderr_sink.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
    });
    fn captured(stderr: &std::sync::Mutex<Vec<u8>>) -> String {
        String::from_utf8_lossy(&stderr.lock().unwrap()).into_owned()
    }

    async fn read_response(
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        expected_id: u64,
        stderr: &std::sync::Mutex<Vec<u8>>,
    ) -> Value {
        let reply = timeout(Duration::from_secs(20), async {
            while let Some(line) = stdout.next_line().await.unwrap() {
                if let Ok(val) = serde_json::from_str::<Value>(&line) {
                    if val.get("id").and_then(Value::as_u64) == Some(expected_id) {
                        return Some(val);
                    }
                }
            }
            None
        })
        .await;
        match reply {
            Ok(Some(val)) => val,
            Ok(None) => panic!(
                "MCP server closed stdout before replying to id={expected_id}\nstderr:\n{}",
                captured(stderr)
            ),
            Err(_) => panic!(
                "timed out waiting for MCP reply to id={expected_id}\nstderr:\n{}",
                captured(stderr)
            ),
        }
    }

    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "tu-test", "version": "0.1"}
        }
    });
    stdin
        .write_all(format!("{init}\n").as_bytes())
        .await
        .unwrap();
    let _init_reply = read_response(&mut stdout, 1, &stderr).await;

    timeout(Duration::from_secs(20), async {
        let probe = json!({
            "jsonrpc": "2.0", "id": 0, "method": "tools/call",
            "params": {"name": "indexing_status", "arguments": {}}
        });
        loop {
            stdin
                .write_all(format!("{probe}\n").as_bytes())
                .await
                .unwrap();
            let reply = read_response(&mut stdout, 0, &stderr).await;
            let status = reply["result"]["content"][0]["text"].as_str().unwrap();
            if status.contains("Status: Completed") {
                break;
            }
            assert!(!status.contains("Status: Failed"), "{status}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("background index did not complete");

    let mut responses = Vec::with_capacity(calls.len());
    for (index, (tool_name, arguments)) in calls.iter().enumerate() {
        let id = index as u64 + 2;
        let call = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        });
        stdin
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        let reply = read_response(&mut stdout, id, &stderr).await;
        assert!(
            reply["error"].is_null(),
            "MCP {tool_name} returned error: {reply}\nstderr:\n{}",
            captured(&stderr)
        );
        responses.push(
            reply["result"]["content"][0]["text"]
                .as_str()
                .expect("MCP content[0].text")
                .to_string(),
        );
    }

    drop(stdin);
    let _ = timeout(Duration::from_secs(5), child.wait()).await;
    responses
}

fn forward_section_lines(output: &str) -> Vec<&str> {
    let mut lines = output.lines();
    let found = lines
        .by_ref()
        .any(|line| line.contains("=== Forward Chain"));
    assert!(found, "missing Forward Chain header in:\n{output}");
    lines.map(str::trim_end).filter(|l| !l.is_empty()).collect()
}

#[tokio::test]
async fn xfs_assert_resolves_through_transitive_include_and_excludes_fore200e() {
    let dir = tempfile::tempdir().unwrap();
    let (db, sha) = build_fixture_repo(dir.path()).await;

    let mut buf = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "xfs_attr_defer_add", &mut buf, &sha)
        .await
        .unwrap();
    let lib_text = strip_ansi(&String::from_utf8(buf).unwrap());

    assert!(lib_text.contains("fs/xfs/xfs_linux.h"), "{lib_text}");
    assert!(lib_text.contains("xfs_assfail"), "{lib_text}");
    assert!(lib_text.contains("xfs_fail_leaf"), "{lib_text}");
    assert!(lib_text.contains("xfs_inline_check"), "{lib_text}");
    assert!(lib_text.contains("xfs_inline_leaf"), "{lib_text}");
    assert!(lib_text.contains("common_extern"), "{lib_text}");
    assert!(lib_text.contains("common_leaf"), "{lib_text}");
    assert!(!lib_text.contains("fore200e.c"), "{lib_text}");
    assert!(!lib_text.contains("panic"), "{lib_text}");
    assert!(!lib_text.contains("printk"), "{lib_text}");
    assert!(!lib_text.contains("other_assert.h"), "{lib_text}");
    assert!(!lib_text.contains("scsi_panic"), "{lib_text}");
    assert!(!lib_text.contains("scsi_inline_leaf"), "{lib_text}");

    let cli_text = run_cli_callchain(dir.path(), "callchain xfs_attr_defer_add --up 1 --down 3");
    let mcp_text = run_mcp_callchain(dir.path(), "xfs_attr_defer_add", 1, 3).await;

    for (label, text) in [("CLI", &cli_text), ("MCP", &mcp_text)] {
        assert!(text.contains("fs/xfs/xfs_linux.h"), "{label}:\n{text}");
        assert!(text.contains("xfs_assfail"), "{label}:\n{text}");
        assert!(text.contains("xfs_inline_leaf"), "{label}:\n{text}");
        assert!(text.contains("common_leaf"), "{label}:\n{text}");
        assert!(!text.contains("fore200e.c"), "{label}:\n{text}");
        assert!(!text.contains("panic"), "{label}:\n{text}");
        assert!(!text.contains("printk"), "{label}:\n{text}");
        assert!(!text.contains("other_assert.h"), "{label}:\n{text}");
        assert!(!text.contains("scsi_inline_leaf"), "{label}:\n{text}");
    }
    assert_eq!(
        forward_section_lines(&cli_text),
        forward_section_lines(&mcp_text),
        "CLI and MCP forward chains diverged:\n--- CLI ---\n{cli_text}\n--- MCP ---\n{mcp_text}"
    );
}

#[tokio::test]
async fn fore200e_caller_resolves_its_own_private_assert() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, _sha) = build_fixture_repo(dir.path()).await;

    let cli_text = run_cli_callchain(dir.path(), "callchain fore200e_init --up 1 --down 3");
    let mcp_text = run_mcp_callchain(dir.path(), "fore200e_init", 1, 3).await;

    for (label, text) in [("CLI", &cli_text), ("MCP", &mcp_text)] {
        assert!(text.contains("drivers/atm/fore200e.c"), "{label}:\n{text}");
        assert!(text.contains("panic"), "{label}:\n{text}");
        assert!(text.contains("printk"), "{label}:\n{text}");
        assert!(!text.contains("fs/xfs/xfs_linux.h"), "{label}:\n{text}");
        assert!(!text.contains("xfs_assfail"), "{label}:\n{text}");
    }
    assert_eq!(
        forward_section_lines(&cli_text),
        forward_section_lines(&mcp_text),
        "CLI and MCP diverged for fore200e_init"
    );
}

#[tokio::test]
async fn unrelated_static_functions_never_cross_resolve() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, _sha) = build_fixture_repo(dir.path()).await;

    let a_mcp = run_mcp_callchain(dir.path(), "sub_a_entry", 0, 3).await;
    assert!(a_mcp.contains("fs/sub_a.c"), "{a_mcp}");
    assert!(a_mcp.contains("sub_a_leaf"), "{a_mcp}");
    assert!(!a_mcp.contains("fs/sub_b.c"), "{a_mcp}");
    assert!(!a_mcp.contains("sub_b_leaf"), "{a_mcp}");

    let b_mcp = run_mcp_callchain(dir.path(), "sub_b_entry", 0, 3).await;
    assert!(b_mcp.contains("fs/sub_b.c"), "{b_mcp}");
    assert!(b_mcp.contains("sub_b_leaf"), "{b_mcp}");
    assert!(!b_mcp.contains("fs/sub_a.c"), "{b_mcp}");
    assert!(!b_mcp.contains("sub_a_leaf"), "{b_mcp}");

    let c_cli = run_cli_callchain(dir.path(), "callchain sub_c_entry --up 1 --down 3");
    let c_mcp = run_mcp_callchain(dir.path(), "sub_c_entry", 1, 3).await;
    for (label, text) in [("CLI", &c_cli), ("MCP", &c_mcp)] {
        assert!(
            text.contains("not visible from fs/sub_c.c"),
            "{label}:\n{text}"
        );
        assert!(text.contains("fs/sub_a.c"), "{label}:\n{text}");
        assert!(text.contains("fs/sub_b.c"), "{label}:\n{text}");
        assert!(!text.contains("sub_a_leaf"), "{label}:\n{text}");
        assert!(!text.contains("sub_b_leaf"), "{label}:\n{text}");
    }
    assert_eq!(forward_section_lines(&c_cli), forward_section_lines(&c_mcp));
}

#[tokio::test]
async fn conditional_multi_header_ambiguity_stops_traversal_and_lists_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let (db, sha) = build_fixture_repo(dir.path()).await;

    let mut buf = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "mode_caller", &mut buf, &sha)
        .await
        .unwrap();
    let lib_text = strip_ansi(&String::from_utf8(buf).unwrap());
    let cli_text = run_cli_callchain(dir.path(), "callchain mode_caller --up 1 --down 3");
    let mcp_text = run_mcp_callchain(dir.path(), "mode_caller", 1, 3).await;

    for (label, text) in [("lib", &lib_text), ("CLI", &cli_text), ("MCP", &mcp_text)] {
        assert!(text.contains("[ambiguous:"), "{label}:\n{text}");
        assert!(text.contains("include/mode_a.h"), "{label}:\n{text}");
        assert!(text.contains("include/mode_b.h"), "{label}:\n{text}");
        assert!(!text.contains("mode_a_leaf"), "{label}:\n{text}");
        assert!(!text.contains("mode_b_leaf"), "{label}:\n{text}");
        assert!(!text.contains("mode_a_inline_leaf"), "{label}:\n{text}");
        assert!(!text.contains("mode_b_inline_leaf"), "{label}:\n{text}");
    }
    assert_eq!(
        forward_section_lines(&cli_text),
        forward_section_lines(&mcp_text)
    );
}

#[tokio::test]
async fn definition_identity_cycle_detection_does_not_collide_on_bare_name() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, _sha) = build_fixture_repo(dir.path()).await;

    // chain_a_entry -> step (fs/chain_a.c) -> chain_b_entry -> step (fs/chain_b.c) -> chain_b_leaf
    let cli_text = run_cli_callchain(dir.path(), "callchain chain_a_entry --up 1 --down 5");
    let mcp_text = run_mcp_callchain(dir.path(), "chain_a_entry", 1, 5).await;

    for (label, text) in [("CLI", &cli_text), ("MCP", &mcp_text)] {
        assert!(text.contains("fs/chain_a.c"), "{label}:\n{text}");
        assert!(text.contains("chain_b_entry"), "{label}:\n{text}");
        assert!(text.contains("fs/chain_b.c"), "{label}:\n{text}");
        assert!(text.contains("chain_b_leaf"), "{label}:\n{text}");
    }
    assert_eq!(
        forward_section_lines(&cli_text),
        forward_section_lines(&mcp_text)
    );
}

#[tokio::test]
async fn revision_scoping_and_working_copy_include_overlay_are_respected() {
    let dir = tempfile::tempdir().unwrap();
    let (db, sha_v1) = build_fixture_repo(dir.path()).await;

    std::fs::write(
        dir.path().join("fs/xfs/xfs_linux.h"),
        "#ifndef __XFS_LINUX_H__\n\
         #define __XFS_LINUX_H__\n\
         void xfs_assfail_v2(const char *expr);\n\
         void xfs_inline_leaf(int v);\n\
         #define ASSERT(expr) do { if (!(expr)) xfs_assfail_v2(#expr); } while (0)\n\
         static inline void xfs_inline_check(int v)\n\
         {\n\
             xfs_inline_leaf(v);\n\
         }\n\
         #endif\n",
    )
    .unwrap();
    git_run(dir.path(), &["add", "fs/xfs/xfs_linux.h"]);
    git_run(dir.path(), &["commit", "-q", "-m", "v2 assert"]);
    let sha_v2 = git::get_git_sha(dir.path()).unwrap().unwrap();
    let extensions = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(
        dir.path(),
        &sha_v2,
        &extensions,
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();

    let mut buf_v1 = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "xfs_attr_defer_add", &mut buf_v1, &sha_v1)
        .await
        .unwrap();
    let text_v1 = strip_ansi(&String::from_utf8(buf_v1).unwrap());
    assert!(text_v1.contains("xfs_assfail"), "{text_v1}");
    assert!(!text_v1.contains("xfs_assfail_v2"), "{text_v1}");

    let mut buf_v2 = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "xfs_attr_defer_add", &mut buf_v2, &sha_v2)
        .await
        .unwrap();
    let text_v2 = strip_ansi(&String::from_utf8(buf_v2).unwrap());
    assert!(text_v2.contains("xfs_assfail_v2"), "{text_v2}");

    std::fs::write(
        dir.path().join("fs/xfs/xfs_attr_item.c"),
        "#include \"../../drivers/scsi/other_assert.h\"\n\
         void common_extern(void);\n\
         void xfs_attr_defer_add(int v)\n\
         {\n\
             ASSERT(v > 0);\n\
             xfs_inline_check(v);\n\
             common_extern();\n\
         }\n",
    )
    .unwrap();
    db.note_repl_command();
    let mut buf_dirty = Vec::new();
    semcode::callchain::show_callchain_to_writer(
        &db,
        "xfs_attr_defer_add",
        &mut buf_dirty,
        &sha_v2,
    )
    .await
    .unwrap();
    let text_dirty = strip_ansi(&String::from_utf8(buf_dirty).unwrap());
    assert!(
        text_dirty.contains("drivers/scsi/other_assert.h"),
        "{text_dirty}"
    );
    assert!(text_dirty.contains("scsi_panic"), "{text_dirty}");
    assert!(!text_dirty.contains("fs/xfs/xfs_linux.h"), "{text_dirty}");
}

#[tokio::test]
async fn results_are_deterministic_across_independent_index_and_query_runs() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();

    let functions = [
        "xfs_attr_defer_add",
        "fore200e_init",
        "sub_c_entry",
        "mode_caller",
        "chain_a_entry",
    ];
    let calls = functions.map(|name| {
        (
            "find_callchain",
            json!({ "name": name, "up_levels": 0, "down_levels": 4 }),
        )
    });
    // Index one repo at a time: indexing does blocking work that would
    // stall the other repo's MCP session on this single-threaded test
    // runtime. The two MCP servers then answer concurrently; this task
    // only waits on their pipes.
    build_fixture_repo(dir1.path()).await;
    build_fixture_repo(dir2.path()).await;
    let args = ["--include-profile", "linux"];
    let (first, second) = tokio::join!(
        run_mcp_tools(dir1.path(), &args, &calls),
        run_mcp_tools(dir2.path(), &args, &calls)
    );
    for ((func, out1), out2) in functions.into_iter().zip(first).zip(second) {
        assert_eq!(
            out1, out2,
            "non-deterministic MCP callchain output for {func}"
        );
    }
}

#[tokio::test]
async fn find_calls_cli_and_mcp_apply_caller_aware_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let (db, sha) = build_fixture_repo(dir.path()).await;

    let mut cli_buf = Vec::new();
    semcode::callchain::show_callees_to_writer(&db, "xfs_attr_defer_add", &mut cli_buf, true, &sha)
        .await
        .unwrap();
    let cli_calls = strip_ansi(&String::from_utf8(cli_buf).unwrap());
    let mcp_calls = run_mcp_tool(
        dir.path(),
        "find_calls",
        json!({ "name": "xfs_attr_defer_add" }),
    )
    .await;

    for (label, text) in [("CLI", &cli_calls), ("MCP", &mcp_calls)] {
        assert!(text.contains("fs/xfs/xfs_linux.h"), "{label}:\n{text}");
        assert!(!text.contains("fore200e.c"), "{label}:\n{text}");
        assert!(!text.contains("other_assert.h"), "{label}:\n{text}");
    }

    let mcp_ambig = run_mcp_tool(dir.path(), "find_calls", json!({ "name": "mode_caller" })).await;
    assert!(mcp_ambig.contains("[ambiguous:"), "{mcp_ambig}");
    assert!(mcp_ambig.contains("include/mode_a.h"), "{mcp_ambig}");
    assert!(mcp_ambig.contains("include/mode_b.h"), "{mcp_ambig}");

    let mcp_unvis = run_mcp_tool(dir.path(), "find_calls", json!({ "name": "sub_c_entry" })).await;
    assert!(
        mcp_unvis.contains("not visible from fs/sub_c.c"),
        "{mcp_unvis}"
    );
}

#[tokio::test]
async fn force_included_single_header_resolves_conservatively_with_explicit_marker() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, _sha) = build_fixture_repo(dir.path()).await;

    // Simulates `-include`: no closure match, so single-header fallback runs with a caveat.
    let mcp_text = run_mcp_callchain(dir.path(), "force_inc_caller", 1, 3).await;
    assert!(mcp_text.contains("include/linux/kconfig.h"), "{mcp_text}");
    assert!(mcp_text.contains("[not in include closure;"), "{mcp_text}");
    assert!(mcp_text.contains("kconfig_leaf"), "{mcp_text}");

    let mcp_calls = run_mcp_tool(
        dir.path(),
        "find_calls",
        json!({ "name": "force_inc_caller" }),
    )
    .await;
    assert!(
        mcp_calls.contains("[not in include closure;"),
        "{mcp_calls}"
    );

    let xfs_text = run_mcp_callchain(dir.path(), "xfs_attr_defer_add", 1, 3).await;
    assert!(
        !xfs_text.contains("[not in include closure"),
        "proven include must not be marked as fallback:\n{xfs_text}"
    );
}

#[tokio::test]
async fn unpinned_asm_include_reports_ambiguity_and_pinned_arch_resolves_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, _sha) = build_fixture_repo(dir.path()).await;

    let unpinned_mcp = run_mcp_callchain(dir.path(), "copy_pte_range", 0, 3).await;
    let unpinned_cli = run_cli_callchain(dir.path(), "callchain copy_pte_range --up 0 --down 3");
    for (label, text) in [("MCP", &unpinned_mcp), ("CLI", &unpinned_cli)] {
        assert!(text.contains("[ambiguous:"), "{label}:\n{text}");
        assert!(
            text.contains("arch/x86/include/asm/pgtable.h"),
            "{label}:\n{text}"
        );
        assert!(
            text.contains("arch/arm64/include/asm/pgtable.h"),
            "{label}:\n{text}"
        );
        assert!(text.contains("include/linux/pgtable.h"), "{label}:\n{text}");
        assert!(!text.contains("generic_pte_leaf"), "{label}:\n{text}");
    }

    let x86_mcp = run_mcp_tool(
        dir.path(),
        "find_callchain",
        json!({
            "name": "copy_pte_range",
            "up_levels": 0,
            "down_levels": 3,
            "scope": { "arch": "x86" }
        }),
    )
    .await;
    let x86_cli = run_cli_callchain(
        dir.path(),
        "callchain copy_pte_range --arch x86 --up 0 --down 3",
    );
    let x86_calls_cli = run_cli_callchain(dir.path(), "calls -v --arch x86 copy_pte_range");
    for (label, text) in [("MCP", &x86_mcp), ("CLI", &x86_cli)] {
        assert!(
            text.contains("arch/x86/include/asm/pgtable.h"),
            "{label}:\n{text}"
        );
        assert!(
            text.contains("[arch x86 over 1 generic candidate]"),
            "arch-over-generic narrowing must be annotated explicitly ({label}):\n{text}"
        );
        assert!(text.contains("x86_pte_leaf"), "{label}:\n{text}");
        assert!(!text.contains("arm64_pte_leaf"), "{label}:\n{text}");
        assert!(!text.contains("generic_pte_leaf"), "{label}:\n{text}");
        assert!(
            !text.contains("[not in include closure"),
            "{label}:\n{text}"
        );
    }
    assert!(
        x86_calls_cli.contains("arch/x86/include/asm/pgtable.h"),
        "{x86_calls_cli}"
    );
    assert!(!x86_calls_cli.contains("arm64"), "{x86_calls_cli}");
}

#[tokio::test]
async fn included_c_file_static_helpers_and_macros_resolve_within_caller_tu() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, _sha) = build_fixture_repo(dir.path()).await;

    let mcp_text = run_mcp_callchain(dir.path(), "decompress_wrap", 0, 3).await;
    let cli_text = run_cli_callchain(dir.path(), "callchain decompress_wrap --up 0 --down 3");
    for (label, text) in [("MCP", &mcp_text), ("CLI", &cli_text)] {
        assert!(text.contains("lib/decompress_impl.c"), "{label}:\n{text}");
        assert!(text.contains("impl_helper_leaf"), "{label}:\n{text}");
        assert!(text.contains("impl_macro_leaf"), "{label}:\n{text}");
        assert!(!text.contains("lib/other_impl.c"), "{label}:\n{text}");
        assert!(!text.contains("other_impl_leaf"), "{label}:\n{text}");
        assert!(
            !text.contains("[not in include closure"),
            "{label}:\n{text}"
        );
    }
}

#[tokio::test]
async fn proven_unguarded_macro_shadows_c_function_but_guarded_include_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, _sha) = build_fixture_repo(dir.path()).await;

    let mcp_text = run_mcp_callchain(dir.path(), "copy_user", 0, 3).await;
    let cli_text = run_cli_callchain(dir.path(), "callchain copy_user --up 0 --down 3");
    for (label, text) in [("MCP", &mcp_text), ("CLI", &cli_text)] {
        assert!(
            text.contains("include/linux/fortify_copy.h"),
            "{label}:\n{text}"
        );
        assert!(text.contains("fortify_copy_impl"), "{label}:\n{text}");
        assert!(!text.contains("raw_copy_leaf"), "{label}:\n{text}");
        assert!(!text.contains("[ambiguous:"), "{label}:\n{text}");
    }

    let guarded_mcp = run_mcp_callchain(dir.path(), "guarded_copy_user", 0, 3).await;
    let guarded_cli = run_cli_callchain(dir.path(), "callchain guarded_copy_user --up 0 --down 3");
    for (label, text) in [("MCP", &guarded_mcp), ("CLI", &guarded_cli)] {
        assert!(text.contains("[ambiguous:"), "{label}:\n{text}");
        assert!(
            text.contains("include/linux/fortify_copy.h"),
            "{label}:\n{text}"
        );
        assert!(text.contains("lib/copy_mem.c"), "{label}:\n{text}");
        assert!(!text.contains("fortify_copy_impl"), "{label}:\n{text}");
    }
}

#[tokio::test]
async fn computed_include_marks_closure_incomplete_and_emits_explicit_caveat() {
    let dir = tempfile::tempdir().unwrap();
    let (db, sha) = build_fixture_repo(dir.path()).await;

    let caller = db
        .find_function_git_aware("computed_inc_caller", &sha)
        .await
        .unwrap()
        .unwrap();
    let ctx = semcode::CallerContext::from_root(&caller, semcode::domain::Context::Any);
    let closure = db.include_closure_for(&ctx, &sha).await.unwrap().unwrap();
    assert!(!closure.is_complete());
    assert_eq!(closure.computed_includes, 1);

    let mcp_text = run_mcp_callchain(dir.path(), "computed_inc_caller", 0, 3).await;
    assert!(mcp_text.contains("fs/xfs/xfs_linux.h"), "{mcp_text}");
    assert!(
        mcp_text.contains("[include closure incomplete: 1 computed"),
        "expected explicit computed-include caveat:\n{mcp_text}"
    );
}

#[tokio::test]
async fn parallel_indexing_serializes_file_includes_and_maintains_index() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let (_db_initial, sha) = build_fixture_repo(repo).await;

    let parallel_db_path = repo.join(".semcode-parallel.db");
    let db = Arc::new(
        DatabaseManager::new(
            parallel_db_path.to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let extensions = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &extensions, db.clone(), false, 4, &[])
        .await
        .unwrap();
    db.rebuild_indices().await.unwrap();
    db.compact_and_cleanup().await.unwrap();

    let manifest = db.git_manifest_cached(&sha).await.unwrap();
    let xfs_hash = manifest.hash_of("fs/xfs/xfs_attr_item.c").unwrap();
    let map = db
        .get_file_includes_batch(&[("fs/xfs/xfs_attr_item.c", xfs_hash.as_str())], &sha)
        .await
        .unwrap();
    let incs = map.get("fs/xfs/xfs_attr_item.c").unwrap();
    assert_eq!(
        incs.len(),
        1,
        "expected 1 deduplicated include, got {incs:?}"
    );
    assert_eq!(incs[0].target, "xfs.h");

    let mut out = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "xfs_attr_defer_add", &mut out, &sha)
        .await
        .unwrap();
    let text = strip_ansi(&String::from_utf8(out).unwrap());
    assert!(text.contains("fs/xfs/xfs_linux.h"), "{text}");
    assert!(text.contains("xfs_assfail"), "{text}");
    assert!(!text.contains("fore200e.c"), "{text}");
}

#[tokio::test]
async fn non_linux_c_repo_uses_strict_relative_includes_without_repo_root_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();

    git_run(repo, &["init", "-q"]);
    std::fs::create_dir_all(repo.join("src/app")).unwrap();
    std::fs::write(
        repo.join("trap.h"),
        "void root_trap_leaf(void) {}\n\
         #define TRAP() root_trap_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/app/local.h"),
        "void local_leaf(void) {}\n\
         #define LOCAL_OP() local_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/app/main.c"),
        "#include \"local.h\"\n\
         #include \"trap.h\"\n\
         void app_entry(void)\n\
         {\n\
             LOCAL_OP();\n\
             TRAP();\n\
         }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "generic C repo"]);
    git_run(repo, &["branch", "-M", "main"]);
    let sha = git::get_git_sha(repo).unwrap().unwrap();

    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let extensions = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &extensions, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let main_fn = db
        .find_function_git_aware("app_entry", &sha)
        .await
        .unwrap()
        .unwrap();
    let ctx = semcode::CallerContext::from_root(&main_fn, semcode::domain::Context::Any);
    let closure = db.include_closure_for(&ctx, &sha).await.unwrap().unwrap();
    assert!(closure.contains("src/app/local.h"));
    assert!(
        !closure.contains("trap.h"),
        "default C profile must NOT fall back to repo root for quoted includes"
    );

    match db
        .resolve_direct_callee(
            &semcode::CallEdge::Plain("LOCAL_OP".to_string()),
            &ctx,
            &sha,
        )
        .await
        .unwrap()
    {
        semcode::CalleeResolution::Resolved {
            primary, caveats, ..
        } => {
            assert_eq!(primary.file_path, "src/app/local.h");
            assert!(
                !caveats.contains(&semcode::ResolutionCaveat::NotInIncludeClosure),
                "proven relative include must not be marked NotInIncludeClosure: {caveats:?}"
            );
        }
        other => panic!("expected src/app/local.h, got {other:?}"),
    }

    match db
        .resolve_direct_callee(&semcode::CallEdge::Plain("TRAP".to_string()), &ctx, &sha)
        .await
        .unwrap()
    {
        semcode::CalleeResolution::Resolved {
            primary, caveats, ..
        } => {
            assert_eq!(primary.file_path, "trap.h");
            assert!(
                caveats.contains(&semcode::ResolutionCaveat::NotInIncludeClosure),
                "unproven repo-root header must be flagged NotInIncludeClosure: {caveats:?}"
            );
        }
        other => panic!("expected fallback to trap.h, got {other:?}"),
    }
}

#[tokio::test]
async fn explicit_include_path_cli_and_mcp_flags_control_angled_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();

    git_run(repo, &["init", "-q"]);
    std::fs::create_dir_all(repo.join("custom_inc/pkg")).unwrap();
    std::fs::create_dir_all(repo.join("other_inc/pkg")).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("custom_inc/pkg/api.h"),
        "void custom_leaf(void) {}\n#define PKG_CALL() custom_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("other_inc/pkg/api.h"),
        "void other_leaf(void) {}\n#define PKG_CALL() other_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/app.c"),
        "#include <pkg/api.h>\nvoid pkg_user(void) { PKG_CALL(); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "explicit include path"]);
    let sha = git::get_git_sha(repo).unwrap().unwrap();

    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let extensions = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &extensions, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let cli_default = run_cli_with_args(repo, &[], "callchain pkg_user --up 0 --down 3");
    let mcp_default = run_mcp_tool_with_args(
        repo,
        &[],
        "find_callchain",
        json!({ "name": "pkg_user", "up_levels": 0, "down_levels": 3 }),
    )
    .await;
    for (label, text) in [("CLI", &cli_default), ("MCP", &mcp_default)] {
        assert!(text.contains("[ambiguous:"), "{label}:\n{text}");
        assert!(text.contains("custom_inc/pkg/api.h"), "{label}:\n{text}");
        assert!(text.contains("other_inc/pkg/api.h"), "{label}:\n{text}");
    }

    let cli_explicit = run_cli_with_args(
        repo,
        &["--include-path", "custom_inc"],
        "callchain pkg_user --up 0 --down 3",
    );
    let mcp_explicit = run_mcp_tool_with_args(
        repo,
        &["--include-path", "custom_inc"],
        "find_callchain",
        json!({ "name": "pkg_user", "up_levels": 0, "down_levels": 3 }),
    )
    .await;
    for (label, text) in [("CLI", &cli_explicit), ("MCP", &mcp_explicit)] {
        assert!(text.contains("custom_inc/pkg/api.h"), "{label}:\n{text}");
        assert!(text.contains("custom_leaf"), "{label}:\n{text}");
        assert!(!text.contains("other_leaf"), "{label}:\n{text}");
        assert!(!text.contains("[ambiguous:"), "{label}:\n{text}");
    }
}

#[tokio::test]
async fn tree_builder_emits_truncation_marker_and_cache_invalidates_on_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();

    git_run(repo, &["init", "-q"]);
    std::fs::write(
        repo.join("h.h"),
        "void c1(void) {}\nvoid c2(void) {}\nvoid c3(void) {}\nvoid c4(void) {}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("main.c"),
        "#include \"h.h\"\n\
         void wide_caller(void) { c1(); c2(); c3(); c4(); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "truncation and cache"]);
    let sha = git::get_git_sha(repo).unwrap().unwrap();

    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();

    // Querying before indexing must not negative-cache an empty entry.
    let manifest = db.git_manifest_cached(&sha).await.unwrap();
    let main_hash = manifest.hash_of("main.c").unwrap();
    let before = db
        .get_file_includes_batch(&[("main.c", main_hash.as_str())], &sha)
        .await
        .unwrap();
    assert!(before.get("main.c").unwrap().is_empty());

    let extensions = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &extensions, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let after = db
        .get_file_includes_batch(&[("main.c", main_hash.as_str())], &sha)
        .await
        .unwrap();
    assert_eq!(after.get("main.c").unwrap().len(), 1);
    assert_eq!(after.get("main.c").unwrap()[0].target, "h.h");

    let root = db
        .find_function_git_aware("wide_caller", &sha)
        .await
        .unwrap()
        .unwrap();
    let arm = semcode::CalleeArm::from_function(root.clone());
    let tree = semcode::callchain::build_forward_callchain_for_root_with_limit(
        &db,
        &root,
        &[arm],
        2,
        2,
        &sha,
        semcode::domain::Context::Any,
    )
    .await
    .unwrap();
    assert_eq!(tree.children.len(), 2);
    assert_eq!(tree.truncated_children, 2);
    let mut rendered = Vec::new();
    semcode::callchain::print_callchain_tree_to_writer(&tree, 0, &mut rendered).unwrap();
    let text = strip_ansi(&String::from_utf8(rendered).unwrap());
    assert!(
        text.contains("... and 2 more"),
        "expected explicit truncation marker in tree output:\n{text}"
    );

    db.clear_all_data().await.unwrap();
    let after_wipe = db
        .get_file_includes_batch(&[("main.c", main_hash.as_str())], &sha)
        .await
        .unwrap();
    assert!(after_wipe.get("main.c").unwrap().is_empty());
}

#[tokio::test]
async fn lazy_dirty_include_edit_works_without_building_eager_workdir_index() {
    let dir = tempfile::tempdir().unwrap();
    let (_db, sha) = build_fixture_repo(dir.path()).await;

    std::fs::write(
        dir.path().join("fs/xfs/xfs_attr_item.c"),
        "#include \"../../drivers/scsi/other_assert.h\"\n\
         void common_extern(void);\n\
         void xfs_attr_defer_add(int v)\n\
         {\n\
             ASSERT(v > 0);\n\
             common_extern();\n\
         }\n",
    )
    .unwrap();

    let fresh_db = DatabaseManager::new(
        dir.path().join(".semcode.db").to_str().unwrap(),
        dir.path().to_string_lossy().into_owned(),
    )
    .await
    .unwrap();
    let rev_out = git_cmd(dir.path())
        .args(["rev-parse", "HEAD:fs/xfs/xfs_attr_item.c"])
        .output()
        .unwrap();
    assert!(rev_out.status.success());
    let committed_hash = String::from_utf8(rev_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    let includes = fresh_db
        .get_file_includes_batch(&[("fs/xfs/xfs_attr_item.c", committed_hash.as_str())], &sha)
        .await
        .unwrap();
    let list = includes.get("fs/xfs/xfs_attr_item.c").unwrap();
    assert!(
        list.iter()
            .any(|i| i.target == "../../drivers/scsi/other_assert.h"),
        "expected lazy reparse of edited file includes, got {list:?}"
    );
}

#[tokio::test]
async fn macro_lifetime_ordering_undef_and_header_macro_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    std::fs::write(
        repo.join("hdr_active.h"),
        "#ifndef _HDR_ACTIVE_H\n\
         #define _HDR_ACTIVE_H\n\
         void hdr_macro_leaf(void);\n\
         #define hdr_target() hdr_macro_leaf()\n\
         #endif\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("hdr_undef.h"),
        "void undef_macro_leaf(void);\n\
         #define undef_target() undef_macro_leaf()\n\
         #undef undef_target\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("hdr_after.h"),
        "void after_hdr_leaf(void);\n\
         #define after_inc_target() after_hdr_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("other.c"),
        "void hdr_macro_leaf(void) {}\n\
         void same_file_fn_leaf(void) {}\n\
         void later_macro_leaf(void) {}\n\
         void later_macro(void) {}\n\
         void eph_macro_leaf(void) {}\n\
         void ephemeral(void) {}\n\
         void undef_macro_leaf(void) {}\n\
         void undef_target(void) {}\n\
         void after_hdr_leaf(void) {}\n\
         void after_inc_target(void) {}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("a.c"),
        "#include \"hdr_active.h\"\n\
         #include \"hdr_undef.h\"\n\
         void same_file_fn_leaf(void);\n\
         static void hdr_target(void) { same_file_fn_leaf(); }\n\
         void call_hdr_active(void) { hdr_target(); }\n\
         void call_hdr_undef(void) { undef_target(); }\n\
         void call_before_define(void) { later_macro(); }\n\
         #define later_macro() later_macro_leaf()\n\
         void call_after_define(void) { later_macro(); }\n\
         #define ephemeral() eph_macro_leaf()\n\
         #undef ephemeral\n\
         void call_after_undef(void) { ephemeral(); }\n\
         void call_before_hdr_include(void) { after_inc_target(); }\n\
         #include \"hdr_after.h\"\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "macro lifetime fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let active = run_cli_with_args(repo, &[], "callchain call_hdr_active --up 0 --down 3");
    assert!(active.contains("hdr_active.h"), "{active}");
    assert!(active.contains("hdr_macro_leaf"), "{active}");
    assert!(!active.contains("same_file_fn_leaf"), "{active}");

    let after_def = run_cli_with_args(repo, &[], "callchain call_after_define --up 0 --down 3");
    assert!(after_def.contains("later_macro_leaf"), "{after_def}");
    assert!(!after_def.contains("[ambiguous:"), "{after_def}");

    let before_def = run_cli_with_args(repo, &[], "callchain call_before_define --up 0 --down 3");
    assert!(before_def.contains("[ambiguous:"), "{before_def}");
    assert!(!before_def.contains("later_macro_leaf"), "{before_def}");

    let after_undef = run_cli_with_args(repo, &[], "callchain call_after_undef --up 0 --down 3");
    assert!(after_undef.contains("[ambiguous:"), "{after_undef}");
    assert!(!after_undef.contains("eph_macro_leaf"), "{after_undef}");

    let hdr_undef = run_cli_with_args(repo, &[], "callchain call_hdr_undef --up 0 --down 3");
    assert!(hdr_undef.contains("[ambiguous:"), "{hdr_undef}");
    assert!(!hdr_undef.contains("undef_macro_leaf"), "{hdr_undef}");

    let before_inc = run_cli_with_args(
        repo,
        &[],
        "callchain call_before_hdr_include --up 0 --down 3",
    );
    assert!(before_inc.contains("[ambiguous:"), "{before_inc}");
    assert!(!before_inc.contains("after_hdr_leaf"), "{before_inc}");
}

#[tokio::test]
async fn lone_macro_requires_visibility_at_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    std::fs::write(
        repo.join("late.h"),
        "#define late_target() late_macro_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("caller.c"),
        "void late_target(void);\n\
         void undef_target(void);\n\
         void body_undef_target(void);\n\
         void late_macro_leaf(void) {}\n\
         void undef_macro_leaf(void) {}\n\
         void call_before_include(void) { late_target(); }\n\
         #include \"late.h\"\n\
         void call_after_include(void) { late_target(); }\n\
         #define undef_target() undef_macro_leaf()\n\
         void call_before_undef(void) { undef_target(); }\n\
         #undef undef_target\n\
         void call_after_undef(void) { undef_target(); }\n\
         #define body_undef_target() undef_macro_leaf()\n\
         void call_after_undef_in_body(void) {\n\
         #undef body_undef_target\n\
             body_undef_target();\n\
         }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "lone macro fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let caveat = "macro visibility at call unproven";
    let mut unmarked = Vec::new();
    for caller in [
        "call_before_include",
        "call_after_undef",
        "call_after_undef_in_body",
    ] {
        let output = run_cli_with_args(repo, &[], &format!("callchain {caller} --up 0 --down 3"));
        if !output.contains(caveat) {
            unmarked.push(output);
        }
    }
    assert!(unmarked.is_empty(), "{}", unmarked.join("\n"));

    for (caller, leaf) in [
        ("call_after_include", "late_macro_leaf"),
        ("call_before_undef", "undef_macro_leaf"),
    ] {
        let output = run_cli_with_args(repo, &[], &format!("callchain {caller} --up 0 --down 3"));
        assert!(output.contains(leaf), "{output}");
        assert!(!output.contains(caveat), "{output}");
    }
}

#[tokio::test]
async fn unindexed_included_file_marks_closure_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    std::fs::write(
        repo.join("hidden.h"),
        "void hidden_leaf(void);\n#define SECRET() hidden_leaf()\n",
    )
    .unwrap();
    // `.inc` is excluded from `exts`, so its includes are not indexed.
    std::fs::write(repo.join("table.inc"), "#include \"hidden.h\"\n").unwrap();
    std::fs::write(
        repo.join("local.h"),
        "void local_leaf(void);\n#define SECRET() local_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("main.c"),
        "#include \"table.inc\"\n\
         #include \"local.h\"\n\
         void local_leaf(void) {}\n\
         void hidden_leaf(void) {}\n\
         void main_fn(void) { SECRET(); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "unindexed inc fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let main_fn = db
        .find_function_git_aware("main_fn", &sha)
        .await
        .unwrap()
        .unwrap();
    let ctx = semcode::CallerContext::from_root(&main_fn, semcode::domain::Context::Any);
    let closure = db.include_closure_for(&ctx, &sha).await.unwrap().unwrap();
    assert!(!closure.is_complete(), "{closure:?}");
    assert_eq!(closure.unindexed_files, vec!["table.inc".to_string()]);

    let cli = run_cli_with_args(repo, &[], "callchain main_fn --up 0 --down 3");
    assert!(cli.contains("1 unindexed file"), "{cli}");
    assert!(cli.contains("local_leaf"), "{cli}");
}

#[tokio::test]
async fn forward_tree_enforces_node_budget_and_emits_truncation_notice() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    // 12-level diamond DAG (4096 paths > MAX_FORWARD_TREE_NODES).
    let mut src = String::from("void leaf(void) {}\n");
    for level in (1..=11).rev() {
        let next_a = if level == 11 {
            "leaf".to_string()
        } else {
            format!("d{}_a", level + 1)
        };
        let next_b = if level == 11 {
            "leaf".to_string()
        } else {
            format!("d{}_b", level + 1)
        };
        src.push_str(&format!(
            "void d{level}_a(void) {{ {next_a}(); {next_b}(); }}\n\
             void d{level}_b(void) {{ {next_a}(); {next_b}(); }}\n"
        ));
    }
    src.push_str("void d0(void) { d1_a(); d1_b(); }\n");
    std::fs::write(repo.join("dag.c"), src).unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "diamond dag fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let root = db
        .find_function_git_aware("d0", &sha)
        .await
        .unwrap()
        .unwrap();
    let arms = db.get_definition_arms(&root, &sha).await.unwrap();

    let tree = semcode::callchain::build_forward_callchain_for_root_with_limit(
        &db,
        &root,
        &arms,
        14,
        0,
        &sha,
        semcode::domain::Context::Any,
    )
    .await
    .unwrap();
    fn count_nodes(n: &semcode::callchain::CallNode) -> usize {
        1 + n.children.iter().map(count_nodes).sum::<usize>()
    }
    let total = count_nodes(&tree);
    assert!(
        total <= semcode::callchain::MAX_FORWARD_TREE_NODES + 5,
        "expected bounded tree, got {total} nodes"
    );
    let mut tree_buf = Vec::new();
    semcode::callchain::print_callchain_tree_to_writer(&tree, 0, &mut tree_buf).unwrap();
    let tree_text = strip_ansi(&String::from_utf8(tree_buf).unwrap());
    assert!(
        tree_text.contains(semcode::callchain::FORWARD_BUDGET_TRUNCATED_NOTE),
        "{tree_text}"
    );

    let mut num_buf = Vec::new();
    semcode::callchain::write_forward_callchain_with_limits(
        &db,
        &root,
        &arms,
        &[],
        &sha,
        semcode::callchain::ForwardChainOptions {
            down_levels: 14,
            calls_limit: 0,
            pin: semcode::domain::Context::Any,
            colored: false,
        },
        &mut num_buf,
    )
    .await
    .unwrap();
    let num_text = String::from_utf8(num_buf).unwrap();
    assert!(
        num_text.contains(semcode::callchain::FORWARD_BUDGET_TRUNCATED_NOTE),
        "{num_text}"
    );
}

#[tokio::test]
async fn include_next_root_continuation_and_absolute_path_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir_all(repo.join("inc/sub")).unwrap();
    std::fs::create_dir_all(repo.join("after")).unwrap();
    std::fs::create_dir_all(repo.join("opt")).unwrap();

    std::fs::write(repo.join("inc/sub/wrap.h"), "#include_next <pick.h>\n").unwrap();
    std::fs::write(
        repo.join("inc/sub/pick.h"),
        "void from_sub_leaf(void);\n#define PICK() from_sub_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("after/pick.h"),
        "void from_after_leaf(void);\n#define PICK() from_after_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("opt/fake.h"),
        "void fake_abs_leaf(void);\n#define ABS_MAC() fake_abs_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("main.c"),
        "#include <sub/wrap.h>\n\
         #include \"/opt/fake.h\"\n\
         void from_sub_leaf(void) {}\n\
         void from_after_leaf(void) {}\n\
         void fake_abs_leaf(void) {}\n\
         void entry_next(void) { PICK(); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "include_next and abs path"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let cli = run_cli_with_args(
        repo,
        &[
            "--include-path",
            "inc",
            "--include-path",
            "inc/sub",
            "--include-path",
            "after",
        ],
        "callchain entry_next --up 0 --down 3",
    );
    assert!(cli.contains("inc/sub/pick.h"), "{cli}");
    assert!(cli.contains("from_sub_leaf"), "{cli}");
    assert!(!cli.contains("from_after_leaf"), "{cli}");
    assert!(cli.contains("1 unresolved"), "{cli}");
}

#[tokio::test]
async fn included_c_non_static_preserves_tu_and_cycle_key_tracks_tu() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    std::fs::write(
        repo.join("impl.c"),
        "void impl_entry(void) { TU_PRIV(); }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tu.c"),
        "void tu_priv_leaf(void) {}\n\
         #define TU_PRIV() tu_priv_leaf()\n\
         #include \"impl.c\"\n\
         void tu_entry(void) { impl_entry(); }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("other.c"),
        "void wrong_leaf(void) {}\n\
         #define TU_PRIV() wrong_leaf()\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("shared.h"),
        "static inline void shared_fn(void) { tu_step(); }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("a.c"),
        "void b_entry(void);\n\
         static void tu_step(void) { b_entry(); }\n\
         #include \"shared.h\"\n\
         void a_entry(void) { shared_fn(); }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("b.c"),
        "void b_leaf(void) {}\n\
         static void tu_step(void) { b_leaf(); }\n\
         #include \"shared.h\"\n\
         void b_entry(void) { shared_fn(); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "item 6 and 7 fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let tu_cli = run_cli_with_args(repo, &[], "callchain tu_entry --up 0 --down 4");
    assert!(tu_cli.contains("impl.c"), "{tu_cli}");
    assert!(tu_cli.contains("tu_priv_leaf"), "{tu_cli}");
    assert!(!tu_cli.contains("wrong_leaf"), "{tu_cli}");

    // a_entry -> shared_fn (a.c) -> tu_step (a.c) -> b_entry -> shared_fn (b.c) -> tu_step (b.c) -> b_leaf
    let a_cli = run_cli_with_args(repo, &[], "callchain a_entry --up 0 --down 7");
    assert!(a_cli.contains("b_entry"), "{a_cli}");
    assert!(
        a_cli.contains("b_leaf"),
        "expected shared_fn re-entry in b.c TU to reach b_leaf:\n{a_cli}"
    );
}

#[tokio::test]
async fn multi_arm_root_resolves_each_arm_with_its_own_caller_context() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    std::fs::write(
        repo.join("other.c"),
        "void fn_pick_leaf(void) {}\n\
         void macro_pick_leaf(void) {}\n\
         void pick_fn(void) { fn_pick_leaf(); }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("arms.c"),
        "void pick_fn(void);\n\
         void macro_pick_leaf(void);\n\
         #ifdef ARM_A\n\
         void multi_root(void) { pick_fn(); }\n\
         #endif\n\
         #define pick_fn() macro_pick_leaf()\n\
         #ifndef ARM_A\n\
         void multi_root(void) { pick_fn(); }\n\
         #endif\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "multi arm root fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let cli_chain = run_cli_with_args(repo, &[], "callchain multi_root --up 0 --down 3");
    let mcp_chain = run_mcp_tool_with_args(
        repo,
        &[],
        "find_callchain",
        json!({"name": "multi_root", "up_levels": 0, "down_levels": 3}),
    )
    .await;
    for (label, text) in [("CLI callchain", &cli_chain), ("MCP callchain", &mcp_chain)] {
        assert!(text.contains("[from caller arm:"), "{label}:\n{text}");
        assert!(text.contains("macro_pick_leaf"), "{label}:\n{text}");
        assert!(text.contains("[ambiguous:"), "{label}:\n{text}");
    }

    let cli_calls = run_cli_with_args(repo, &[], "calls -v multi_root");
    assert!(cli_calls.contains("under defined(ARM_A)"), "{cli_calls}");
    assert!(cli_calls.contains("under !defined(ARM_A)"), "{cli_calls}");
    assert!(cli_calls.contains("macro (arms.c:"), "{cli_calls}");
    assert!(cli_calls.contains("[ambiguous:"), "{cli_calls}");

    let mcp_calls =
        run_mcp_tool_with_args(repo, &[], "find_calls", json!({"name": "multi_root"})).await;
    assert!(mcp_calls.contains("[from caller arm:"), "{mcp_calls}");
    assert!(mcp_calls.contains("macro (arms.c:"), "{mcp_calls}");
    assert!(mcp_calls.contains("[ambiguous:"), "{mcp_calls}");
}

#[tokio::test]
async fn same_file_cpp_overloads_never_follow_the_wrong_overload() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    std::fs::write(
        repo.join("over.cpp"),
        "void over0_leaf() {}\n\
         void over1_leaf() {}\n\
         void over() { over0_leaf(); }\n\
         void over(int x) { (void)x; over1_leaf(); }\n\
         void call_over() { over(1); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "cpp overloads fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["cpp".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let cli = run_cli_with_args(repo, &[], "callchain call_over --up 0 --down 3");
    assert!(cli.contains("call_over"), "{cli}");
    assert!(cli.contains("over"), "{cli}");
    assert!(!cli.contains("over0_leaf"), "{cli}");
}

#[tokio::test]
async fn forward_resolution_cache_invalidates_across_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);

    std::fs::write(repo.join("v1.c"), "void target_fn(void) {}\n").unwrap();
    std::fs::write(
        repo.join("caller.c"),
        "void target_fn(void);\nvoid caller_fn(void) { target_fn(); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "rev1"]);
    let sha1 = git::get_git_sha(repo).unwrap().unwrap();

    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string()];
    semcode::git_range::process_git_tree(repo, &sha1, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    std::fs::remove_file(repo.join("v1.c")).unwrap();
    std::fs::write(repo.join("v2.c"), "void target_fn(void) {}\n").unwrap();
    git_run(repo, &["add", "-A"]);
    git_run(repo, &["commit", "-q", "-m", "rev2"]);
    let sha2 = git::get_git_sha(repo).unwrap().unwrap();
    semcode::git_range::process_git_tree(repo, &sha2, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let caller = db
        .find_function_git_aware("caller_fn", &sha1)
        .await
        .unwrap()
        .unwrap();
    let ctx = semcode::CallerContext::from_root(&caller, semcode::domain::Context::Any);
    let edge = semcode::CallEdge::Plain("target_fn".to_string());
    let mut cache = semcode::ForwardResolutionCache::new();

    match db
        .resolve_direct_callee_cached(&edge, &ctx, &sha1, &mut cache)
        .await
        .unwrap()
    {
        semcode::CalleeResolution::Resolved { primary, .. } => {
            assert_eq!(primary.file_path, "v1.c");
        }
        other => panic!("expected v1.c at sha1, got {other:?}"),
    }

    match db
        .resolve_direct_callee_cached(&edge, &ctx, &sha2, &mut cache)
        .await
        .unwrap()
    {
        semcode::CalleeResolution::Resolved { primary, .. } => {
            assert_eq!(primary.file_path, "v2.c");
        }
        other => panic!("expected v2.c at sha2, got {other:?}"),
    }
}

#[tokio::test]
async fn header_root_expands_own_includes_with_explicit_partial_caveat() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir_all(repo.join("inc")).unwrap();
    std::fs::create_dir_all(repo.join("other")).unwrap();

    std::fs::write(
        repo.join("inc/b.h"),
        "void from_b_leaf(void);\n#define HDR_HELPER() from_b_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("inc/a.h"),
        "#include \"b.h\"\n\
         static inline void hdr_root(void) { HDR_HELPER(); }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("other/c.h"),
        "void from_c_leaf(void);\n#define HDR_HELPER() from_c_leaf()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("leaves.c"),
        "void from_b_leaf(void) {}\nvoid from_c_leaf(void) {}\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "header root fixture"]);

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    let cli = run_cli_with_args(repo, &[], "callchain hdr_root --up 0 --down 3");
    assert!(cli.contains("inc/b.h"), "{cli}");
    assert!(cli.contains("from_b_leaf"), "{cli}");
    assert!(!cli.contains("from_c_leaf"), "{cli}");
    assert!(
        cli.contains("started in header (enclosing TU unknown)"),
        "{cli}"
    );
}

#[tokio::test]
async fn incomplete_closure_with_only_external_arch_candidate_stays_ambiguous_until_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    std::fs::create_dir_all(repo.join("mm")).unwrap();
    std::fs::create_dir_all(repo.join("arch/alpha/include/asm")).unwrap();
    std::fs::create_dir_all(repo.join("arch/x86/include/asm")).unwrap();
    std::fs::create_dir_all(repo.join("arch/arm64/include/asm")).unwrap();

    // Mirrors Linux `pfn_pte`: `arch/alpha` uses `extern inline` (`is_static = false`),
    // while `arch/x86` and `arch/arm64` use `static inline` (`is_static = true`).
    std::fs::write(
        repo.join("arch/alpha/include/asm/pgtable.h"),
        "void alpha_pte_leaf(void);\n\
         extern inline int pfn_pte(int pfn) { alpha_pte_leaf(); return pfn; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("arch/x86/include/asm/pgtable.h"),
        "void x86_pte_leaf(void);\n\
         static inline int pfn_pte(int pfn) { x86_pte_leaf(); return pfn; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("arch/arm64/include/asm/pgtable.h"),
        "void arm64_pte_leaf(void);\n\
         static inline int pfn_pte(int pfn) { arm64_pte_leaf(); return pfn; }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("mm/memory.c"),
        "#include <asm/pgtable.h>\n\
         void alpha_pte_leaf(void) {}\n\
         void x86_pte_leaf(void) {}\n\
         void arm64_pte_leaf(void) {}\n\
         int copy_pte_range(int pfn) { return pfn_pte(pfn); }\n",
    )
    .unwrap();
    git_run(repo, &["add", "."]);
    git_run(
        repo,
        &["commit", "-q", "-m", "pfn_pte extern inline fixture"],
    );

    let sha = git::get_git_sha(repo).unwrap().unwrap();
    let db = Arc::new(
        DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap(),
    );
    db.create_tables().await.unwrap();
    let exts = ["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &sha, &exts, db.clone(), false, 1, &[])
        .await
        .unwrap();

    // Unpinned with `--include-profile linux`: `<asm/pgtable.h>` is unresolved
    // (closure incomplete) and `proven_tu_scoped` is empty -> MUST stay Ambiguous
    // across alpha/x86/arm64, NEVER silently resolve to arch/alpha!
    let unpinned_cli = run_cli_callchain(repo, "callchain copy_pte_range --up 0 --down 3");
    let unpinned_mcp = run_mcp_callchain(repo, "copy_pte_range", 0, 3).await;
    for (label, text) in [("CLI", &unpinned_cli), ("MCP", &unpinned_mcp)] {
        assert!(text.contains("[ambiguous:"), "{label}:\n{text}");
        assert!(
            text.contains("arch/alpha/include/asm/pgtable.h"),
            "{label}:\n{text}"
        );
        assert!(
            text.contains("arch/x86/include/asm/pgtable.h"),
            "{label}:\n{text}"
        );
        assert!(
            text.contains("arch/arm64/include/asm/pgtable.h"),
            "{label}:\n{text}"
        );
        assert!(!text.contains("alpha_pte_leaf"), "{label}:\n{text}");
    }

    // Pinned to x86: resolves cleanly to arch/x86/include/asm/pgtable.h.
    let pinned_cli = run_cli_callchain(repo, "callchain copy_pte_range --arch x86 --up 0 --down 3");
    let pinned_mcp = run_mcp_tool(
        repo,
        "find_callchain",
        json!({
            "name": "copy_pte_range",
            "up_levels": 0,
            "down_levels": 3,
            "scope": { "arch": "x86" }
        }),
    )
    .await;
    for (label, text) in [("CLI", &pinned_cli), ("MCP", &pinned_mcp)] {
        assert!(
            text.contains("arch/x86/include/asm/pgtable.h"),
            "{label}:\n{text}"
        );
        assert!(text.contains("x86_pte_leaf"), "{label}:\n{text}");
        assert!(!text.contains("alpha_pte_leaf"), "{label}:\n{text}");
        assert!(!text.contains("[ambiguous:"), "{label}:\n{text}");
    }
}
