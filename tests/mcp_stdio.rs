// SPDX-License-Identifier: MIT OR Apache-2.0

use serde_json::{json, Value};
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, Command};
use tokio::time::timeout;

/// How the client connects to the server's standard streams.
#[derive(Clone, Copy, Debug)]
enum Transport {
    /// Pipes, as Rust and Python clients spawn servers.
    Pipes,
    /// Unix socket pairs, as Node clients spawn servers.
    #[cfg(unix)]
    Sockets,
}

/// A `semcode-mcp` process driven through its standard streams.
struct Server {
    _dir: tempfile::TempDir,
    _cwd: Option<tempfile::TempDir>,
    child: Child,
    stdin: Option<Box<dyn AsyncWrite + Send + Unpin>>,
    stdout: Option<Lines<BufReader<Box<dyn AsyncRead + Send + Unpin>>>>,
}

/// One end of a socket pair for the child, the other for us.
#[cfg(unix)]
fn socket_pair() -> (OwnedFd, tokio::net::UnixStream) {
    let (child, ours) = std::os::unix::net::UnixStream::pair().unwrap();
    ours.set_nonblocking(true).unwrap();
    (
        child.into(),
        tokio::net::UnixStream::from_std(ours).unwrap(),
    )
}

impl Server {
    /// Serve an empty directory over pipes.
    fn start() -> Self {
        Self::start_in(tempfile::tempdir().unwrap(), Transport::Pipes)
    }

    /// Serve the repository and `.semcode.db` in `dir`.
    fn start_in(dir: tempfile::TempDir, transport: Transport) -> Self {
        Self::spawn(dir, None, transport)
    }

    /// Serve the repository and `.semcode.db` in `dir` from a working
    /// directory that is not a git repository.
    fn start_outside(dir: tempfile::TempDir) -> Self {
        Self::spawn(dir, Some(tempfile::tempdir().unwrap()), Transport::Pipes)
    }

    fn spawn(dir: tempfile::TempDir, cwd: Option<tempfile::TempDir>, transport: Transport) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_semcode-mcp"));
        command
            .arg("--database")
            .arg(dir.path())
            .arg("--git-repo")
            .arg(dir.path())
            .current_dir(cwd.as_ref().map_or(dir.path(), |cwd| cwd.path()))
            .kill_on_drop(true);
        isolated(command.as_std_mut());
        let (child, stdin, stdout): (
            Child,
            Box<dyn AsyncWrite + Send + Unpin>,
            Box<dyn AsyncRead + Send + Unpin>,
        ) = match transport {
            Transport::Pipes => {
                let mut child = command
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let stdin = child.stdin.take().unwrap();
                let stdout = child.stdout.take().unwrap();
                (child, Box::new(stdin), Box::new(stdout))
            }
            #[cfg(unix)]
            Transport::Sockets => {
                let (child_stdin, stdin) = socket_pair();
                let (child_stdout, stdout) = socket_pair();
                let child = command
                    .stdin(Stdio::from(child_stdin))
                    .stdout(Stdio::from(child_stdout))
                    .spawn()
                    .unwrap();
                (child, Box::new(stdin), Box::new(stdout))
            }
        };
        Self {
            _dir: dir,
            _cwd: cwd,
            child,
            stdin: Some(stdin),
            stdout: Some(BufReader::new(stdout).lines()),
        }
    }

    async fn send(&mut self, message: Value) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn receive(&mut self) -> Value {
        let line = timeout(
            Duration::from_secs(10),
            self.stdout.as_mut().unwrap().next_line(),
        )
        .await
        .expect("server did not respond")
        .unwrap()
        .expect("server closed its output");
        serde_json::from_str(&line).unwrap()
    }

    async fn request(&mut self, id: u32, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        let reply = self.receive().await;
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }

    async fn initialize(&mut self, version: &str) -> Value {
        let reply = self
            .request(
                0,
                "initialize",
                json!({
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp_stdio", "version": "0"}
                }),
            )
            .await;
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        reply
    }

    async fn exits(&mut self, why: &str) -> ExitStatus {
        timeout(Duration::from_secs(10), self.child.wait())
            .await
            .unwrap_or_else(|_| panic!("server hung after {why}"))
            .unwrap()
    }
}

/// Remove every inherited `GIT_*` variable, so a fixture process sees only
/// the repository and settings the test gives it.
fn isolated(command: &mut std::process::Command) -> &mut std::process::Command {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
    command
}

fn run(command: &mut std::process::Command) {
    let status = command.status().unwrap();
    assert!(status.success(), "{command:?} failed");
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Index `main`, then advance it while leaving the checkout at the indexed commit.
fn indexed_repo() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let git = |args: &[&str]| {
        let mut command = std::process::Command::new("git");
        isolated(&mut command)
            .args(args)
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Semcode Test")
            .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
            .env("GIT_COMMITTER_NAME", "Semcode Test")
            .env("GIT_COMMITTER_EMAIL", "semcode@example.com");
        command
    };
    std::fs::write(repo.join("main.c"), "int main(void)\n{\n\treturn 0;\n}\n").unwrap();
    run(&mut git(&["init", "-q", "--initial-branch=main"]));
    run(&mut git(&["add", "main.c"]));
    run(&mut git(&["commit", "-q", "-m", "init"]));
    let head = git(&["rev-parse", "HEAD"]).output().unwrap();
    assert!(head.status.success(), "git rev-parse HEAD failed");
    let indexed_commit = String::from_utf8(head.stdout).unwrap().trim().to_owned();
    run(isolated(&mut std::process::Command::new(env!(
        "CARGO_BIN_EXE_semcode-index"
    )))
    .arg("--source")
    .arg(repo)
    // The argument Server::start_in passes, so both name the same
    // database whatever SEMCODE_DB says.
    .arg("--database")
    .arg(repo)
    .args(["--branch", "main", "--update-branches"])
    .stdout(Stdio::null())
    .stderr(Stdio::null()));
    run(&mut git(&[
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "advance main",
    ]));
    run(&mut git(&["switch", "-q", "--detach", &indexed_commit]));
    (dir, indexed_commit)
}

/// A repository with one commit per subject, each changing `main.c`.
fn repo_with_commits(subjects: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let git = |args: &[&str]| {
        run(isolated(&mut std::process::Command::new("git"))
            .args(args)
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Semcode Test")
            .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
            .env("GIT_COMMITTER_NAME", "Semcode Test")
            .env("GIT_COMMITTER_EMAIL", "semcode@example.com"));
    };
    git(&["init", "-q", "--initial-branch=main"]);
    for (i, subject) in subjects.iter().enumerate() {
        std::fs::write(
            repo.join("main.c"),
            format!("int main(void)\n{{\n\treturn {i};\n}}\n"),
        )
        .unwrap();
        git(&["add", "main.c"]);
        git(&["commit", "-q", "-m", subject]);
    }
    dir
}

/// Run `semcode-index` on `repo` with `args`.
fn index(repo: &std::path::Path, args: &[&str]) {
    run(isolated(&mut std::process::Command::new(env!(
        "CARGO_BIN_EXE_semcode-index"
    )))
    .arg("--source")
    .arg(repo)
    // The argument Server::start_in passes, so both name the same
    // database whatever SEMCODE_DB says.
    .arg("--database")
    .arg(repo)
    .args(args)
    .stdout(Stdio::null())
    .stderr(Stdio::null()));
}

/// Call `tool` and return the text of its successful result.
async fn call_text(server: &mut Server, id: u32, tool: &str, arguments: Value) -> String {
    let reply = server
        .request(
            id,
            "tools/call",
            json!({"name": tool, "arguments": arguments}),
        )
        .await;
    assert!(reply.get("error").is_none(), "{reply}");
    assert_ne!(reply["result"]["isError"], true, "{reply}");
    reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn initialize_negotiates_the_client_version() {
    for version in ["2024-11-05", "2025-06-18"] {
        let mut server = Server::start();
        let reply = server.initialize(version).await;
        assert_eq!(reply["result"]["protocolVersion"], version, "{reply}");
        assert_eq!(reply["result"]["serverInfo"]["name"], "semcode-mcp");
        assert!(reply["result"]["capabilities"]["tools"].is_object());
        assert!(reply["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("# semcode usage guide"));
    }
}

#[tokio::test]
async fn lists_and_calls_list_branches() {
    let started_at = unix_now();
    let (repo, indexed_commit) = indexed_repo();
    let finished_at = unix_now();
    let mut server = Server::start_in(repo, Transport::Pipes);
    server.initialize("2025-06-18").await;

    let tools = server.request(1, "tools/list", json!({})).await;
    let list_branches = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "list_branches")
        .expect("list_branches is missing from tools/list");
    let output_schema = &list_branches["outputSchema"];
    assert_eq!(output_schema["required"], json!(["version", "branches"]));
    assert_eq!(output_schema["properties"]["version"]["const"], 1);
    let item_schema = &output_schema["properties"]["branches"]["items"];
    for field in ["name", "commit", "indexed_at"] {
        assert!(
            item_schema["required"]
                .as_array()
                .unwrap()
                .contains(&json!(field)),
            "{item_schema}"
        );
    }

    let reply = server
        .request(2, "tools/call", json!({"name": "list_branches"}))
        .await;
    assert!(reply.get("error").is_none(), "{reply}");
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("main ("), "{reply}");
    assert!(text.contains("Status: outdated"), "{reply}");
    let structured = &reply["result"]["structuredContent"];
    assert_eq!(structured["version"], 1, "{reply}");
    let branches = structured["branches"].as_array().unwrap();
    assert_eq!(branches.len(), 1, "{reply}");
    assert_eq!(branches[0]["name"], "main");
    assert_eq!(branches[0]["commit"], indexed_commit);
    let indexed_at = branches[0]["indexed_at"]
        .as_i64()
        .expect("indexed_at is an integer");
    assert!(
        (started_at..=finished_at).contains(&indexed_at),
        "indexed_at {indexed_at} is outside {started_at}..={finished_at}"
    );

    // End of input ends the server.
    server.stdin = None;
    assert!(server.exits("its input closed").await.success());
}

#[tokio::test]
async fn input_closed_before_initialize_is_a_clean_exit() {
    let mut server = Server::start();
    server.stdin = None;
    assert!(server.exits("its input closed").await.success());
}

#[tokio::test]
async fn server_exits_on_broken_stdout_with_stdin_still_open() {
    for transport in [
        Transport::Pipes,
        #[cfg(unix)]
        Transport::Sockets,
    ] {
        let mut server = Server::start_in(tempfile::tempdir().unwrap(), transport);
        server.initialize("2025-06-18").await;

        server.stdout = None;
        server
            .send(json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "indexing_status"}
            }))
            .await;
        let status = server
            .exits(&format!(
                "a tool response hit a broken {transport:?} stdout"
            ))
            .await;
        assert!(status.success(), "{transport:?}: {status}");
    }
}

#[tokio::test]
async fn find_commit_uses_git_repo_from_another_directory() {
    let repo = repo_with_commits(&["first change", "second change"]);
    index(repo.path(), &[]);
    let mut server = Server::start_outside(repo);
    server.initialize("2025-06-18").await;

    let text = call_text(&mut server, 1, "find_commit", json!({"git_ref": "HEAD"})).await;
    assert!(text.contains("second change"), "{text}");
}

#[tokio::test]
async fn find_commit_lists_range_commits_that_were_not_indexed() {
    let repo = repo_with_commits(&["first change", "second change", "third change"]);
    // Index the working tree only, not the commit range.
    index(repo.path(), &[]);
    let mut server = Server::start_in(repo, Transport::Pipes);
    server.initialize("2025-06-18").await;

    let text = call_text(
        &mut server,
        1,
        "find_commit",
        json!({"git_range": "HEAD~2..HEAD"}),
    )
    .await;
    assert!(text.contains("second change"), "{text}");
    assert!(text.contains("third change"), "{text}");
    assert!(!text.contains("first change"), "{text}");
}
