// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Overloads share a name and an owner, so no spelling of the name picks one.
// `name@file:line` does, and an answer about one overload says what it leaves
// out and how to ask for it.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, DatabaseManager};

const CART: &str = "\
struct Cart {
	void add(int id) { (void)id; }
	void add(int id, int count) { (void)id; (void)count; }
	void add(double weight) { (void)weight; }
	void clear() { }
};
void one() { Cart c; c.add(1); }
void two() { Cart c; c.add(1, 2); }
void more() { Cart c; c.add(3, 4); }
void heavy() { Cart c; c.add(1.5); }
void unknown() { Cart c; c.add(weigh()); }
int area(int side) { return side; }
int area(int w, int h) { return w * h; }
void room() { area(2, 3); }
struct Tray {
#ifdef WIDE
	void put(int id) { (void)id; }
#else
	void put(int id) { (void)id; }
#endif
};
void fill() { Tray t; t.put(1); }
";

const SLOT: &str = "\
pub struct Slot<T>(T);
impl Slot<u8> {
    pub fn put(&self) {}
}
impl Slot<u16> {
    pub fn put(&self, n: usize) { let _ = n; }
}
fn byte(s: &Slot<u8>) { s.put(); }
fn word(s: &Slot<u16>) { s.put(1); }
";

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
    std::fs::create_dir(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/cart.cpp"), CART).unwrap();
    std::fs::write(repo.join("src/slot.rs"), SLOT).unwrap();
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "overloads"]);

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
        &["cpp".to_string(), "rs".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, git_sha)
}

/// The text without its colors.
fn plain(text: Vec<u8>) -> String {
    let text = String::from_utf8(text).unwrap();
    let mut parts = text.split("\x1b[");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        out.push_str(part.split_once('m').map_or("", |(_, rest)| rest));
    }
    out
}

async fn callers_text(db: &DatabaseManager, name: &str, sha: &str) -> String {
    let mut out = Vec::new();
    semcode::callchain::show_callers_to_writer(db, name, &mut out, false, sha)
        .await
        .unwrap();
    plain(out)
}

/// The functions a callers answer lists with their call site.
fn listed(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.ends_with("[member_dot]") || line.ends_with("[member_arrow]"))
        .filter_map(|line| line.split_whitespace().nth(1))
        .collect()
}

#[tokio::test]
async fn an_answer_names_the_overloads_it_leaves_out() {
    let (_dir, db, sha) = index_fixture().await;

    let text = callers_text(&db, "Cart::add", &sha).await;
    assert_eq!(listed(&text), ["one", "unknown"], "{text}");
    assert!(
        text.contains("'callers Cart::add@src/cart.cpp:3' for (int, int): 2 call sites\n"),
        "{text}"
    );
    assert!(
        text.contains("'callers Cart::add@src/cart.cpp:4' for (double): 1 call site\n"),
        "{text}"
    );
    // `weigh()` may be an int or a double.
    assert!(
        text.contains("Undecided: 1 call site below fits another"),
        "{text}"
    );
}

#[tokio::test]
async fn each_overload_can_be_asked_for() {
    let (_dir, db, sha) = index_fixture().await;

    for (asked, callers) in [
        ("Cart::add@src/cart.cpp:2", vec!["one", "unknown"]),
        ("Cart::add@src/cart.cpp:3", vec!["more", "two"]),
        // A site the arguments do not decide is in the answer about each
        // overload it fits.
        ("Cart::add@src/cart.cpp:4", vec!["heavy", "unknown"]),
        // The end of the path is enough, and so is the bare name.
        ("add@cart.cpp:3", vec!["more", "two"]),
    ] {
        let text = callers_text(&db, asked, &sha).await;
        assert_eq!(listed(&text), callers, "{asked}\n{text}");
        assert!(text.contains("About: Cart::add("), "{text}");
        assert!(!text.contains("Ambiguous"), "{text}");
        assert!(
            text.contains("the callers of 2 other definitions"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_place_without_a_definition_says_where_they_are() {
    let (_dir, db, sha) = index_fixture().await;

    for asked in ["Cart::add@src/cart.cpp:5", "Cart::add@art.cpp:3"] {
        let text = callers_text(&db, asked, &sha).await;
        assert!(text.contains("no single definition at"), "{text}");
        assert!(text.contains("src/cart.cpp:3"), "{text}");
        assert!(!text.contains("No functions call"), "{text}");
    }
}

#[tokio::test]
async fn nothing_is_said_where_nothing_is_left_out() {
    let (_dir, db, sha) = index_fixture().await;

    // One definition, and two arms of one `#if`: no build has both.
    for asked in ["Cart::clear", "Tray::put"] {
        let text = callers_text(&db, asked, &sha).await;
        assert!(!text.contains("Not in this answer"), "{text}");
        assert!(!text.contains("Undecided"), "{text}");
    }
}

#[tokio::test]
async fn callers_known_by_name_alone_are_said_to_be_of_every_overload() {
    let (_dir, db, sha) = index_fixture().await;

    for asked in ["area", "area@cart.cpp:12", "area@cart.cpp:13"] {
        let text = callers_text(&db, asked, &sha).await;
        assert!(text.contains("1. room"), "{text}");
        assert!(
            text.contains("may call another overload of 'area'"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_chain_starts_at_the_overload_asked_for() {
    let (_dir, db, sha) = index_fixture().await;

    let mut out = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "Cart::add@src/cart.cpp:3", &mut out, &sha)
        .await
        .unwrap();
    let text = plain(out);
    assert!(text.contains("two (") && text.contains("more ("), "{text}");
    assert!(!text.contains("heavy ("), "{text}");
    assert!(
        text.contains("'callchain Cart::add@src/cart.cpp:4'"),
        "{text}"
    );
}

#[tokio::test]
async fn rust_definitions_of_one_name_are_told_apart_by_place_too() {
    let (_dir, db, sha) = index_fixture().await;

    let text = callers_text(&db, "Slot::put@src/slot.rs:3", &sha).await;
    assert_eq!(listed(&text), ["byte"], "{text}");
    let text = callers_text(&db, "Slot::put@src/slot.rs:6", &sha).await;
    assert_eq!(listed(&text), ["word"], "{text}");
}
