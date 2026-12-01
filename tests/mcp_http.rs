// SPDX-License-Identifier: MIT OR Apache-2.0

use reqwest::header::{ACCEPT, CONTENT_TYPE, HOST, ORIGIN};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde_json::{json, Value};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::timeout;

fn post(client: &Client, url: &str, message: Value) -> RequestBuilder {
    client
        .post(url)
        .header(ACCEPT, "application/json, text/event-stream")
        .header(CONTENT_TYPE, "application/json")
        .body(message.to_string())
}

async fn rpc_result(response: Response, id: u64) -> Value {
    let status = response.status();
    let is_stream = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    let body = response.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "request {id}: {body}");
    let message: Value = if is_stream {
        let data = body
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .find(|data| !data.trim().is_empty())
            .unwrap_or_else(|| panic!("missing SSE response in {body:?}"));
        serde_json::from_str(data)
            .unwrap_or_else(|error| panic!("invalid SSE in {body:?}: {error}"))
    } else {
        serde_json::from_str(&body).unwrap()
    };
    assert_eq!(message["id"], id, "{message}");
    assert!(message.get("error").is_none(), "{message}");
    message["result"].clone()
}

/// Starts `semcode-mcp --listen 127.0.0.1:0 ARGS` on an empty database and
/// waits for its URL.
async fn start_server(args: &[&str]) -> (Child, tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_semcode-mcp"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
    let mut server = command
        .args(["--listen", "127.0.0.1:0"])
        .args(args)
        .arg("--database")
        .arg(dir.path())
        .arg("--git-repo")
        .arg(dir.path())
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(server.stderr.take().unwrap()).lines();
    let url = timeout(Duration::from_secs(10), async {
        let mut output = Vec::new();
        while let Some(line) = stderr.next_line().await.unwrap() {
            if let Some(url) = line.strip_prefix("MCP server ready at ") {
                return url.to_owned();
            }
            output.push(line);
        }
        panic!("server exited before it was ready: {}", output.join("\n"));
    })
    .await
    .expect("server did not become ready");
    // A full stderr pipe must never stall the server.
    tokio::spawn(async move { while let Ok(Some(_)) = stderr.next_line().await {} });
    (server, dir, url)
}

fn client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

fn initialize(client: &Client, url: &str) -> RequestBuilder {
    post(
        client,
        url,
        json!({"jsonrpc": "2.0", "method": "initialize", "id": 1, "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "mcp_http", "version": "0"}
        }}),
    )
}

#[tokio::test]
async fn streamable_http_serves_legacy_and_stateless_clients() {
    const LEGACY_VERSION: &str = "2025-06-18";
    const STATELESS_VERSION: &str = "2026-07-28";
    const SESSION: &str = "mcp-session-id";
    const VERSION: &str = "mcp-protocol-version";
    const PROXY_HOST: &str = "mcp.example.test";
    const TRUSTED_ORIGIN: &str = "https://client.example.test:443";

    let (mut server, _dir, url) = start_server(&[
        "--http-allowed-host",
        PROXY_HOST,
        "--http-allowed-origin",
        TRUSTED_ORIGIN,
    ])
    .await;
    let client = client();

    for (header, untrusted) in [
        (HOST, "unexpected.test"),
        (ORIGIN, "https://unexpected.test"),
    ] {
        let response = initialize(&client, &url)
            .header(header, untrusted)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    let response = initialize(&client, &url)
        .header(HOST, PROXY_HOST)
        .header(ORIGIN, TRUSTED_ORIGIN)
        .send()
        .await
        .unwrap();
    assert!(response.headers()[CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let session = response.headers()[SESSION].clone();
    let initialized = rpc_result(response, 1).await;
    assert_eq!(initialized["protocolVersion"], LEGACY_VERSION);
    assert_eq!(initialized["serverInfo"]["name"], "semcode-mcp");

    let legacy_post = |message| {
        post(&client, &url, message)
            .header(SESSION, &session)
            .header(VERSION, LEGACY_VERSION)
    };
    let response = legacy_post(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(response.bytes().await.unwrap().is_empty());

    let response = client
        .get(&url)
        .header(ACCEPT, "text/event-stream")
        .header(SESSION, &session)
        .header(VERSION, LEGACY_VERSION)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers()[CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    drop(response);

    let response = legacy_post(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "indexing_status"}}))
    .send()
    .await
    .unwrap();
    let result = rpc_result(response, 2).await;
    assert!(result["content"][0]["text"].is_string(), "{result}");

    let response = post(
        &client,
        &url,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list",
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": STATELESS_VERSION,
            "io.modelcontextprotocol/clientInfo": {"name": "mcp_http", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {}
        }}}),
    )
    .header(VERSION, STATELESS_VERSION)
    .header("mcp-method", "tools/list")
    .send()
    .await
    .unwrap();
    assert!(!response.headers().contains_key(SESSION));
    let listed = rpc_result(response, 3).await;
    assert!(listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["name"] == "find_function"));

    let response = client
        .delete(&url)
        .header(SESSION, &session)
        .header(VERSION, LEGACY_VERSION)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    let response = legacy_post(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    server.kill().await.unwrap();
}

#[tokio::test]
async fn untrusted_origins_are_refused_without_an_allowlist() {
    let (mut server, _dir, url) = start_server(&[]).await;
    let client = client();

    let response = initialize(&client, &url)
        .header(ORIGIN, "https://unexpected.test")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = initialize(&client, &url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    server.kill().await.unwrap();
}

#[tokio::test]
async fn oversized_post_bodies_are_refused() {
    const LIMIT: usize = 16 * 1024 * 1024;

    let (mut server, _dir, url) = start_server(&[]).await;
    let response = post(&client(), &url, Value::Null)
        .body(vec![b' '; LIMIT + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    server.kill().await.unwrap();
}
