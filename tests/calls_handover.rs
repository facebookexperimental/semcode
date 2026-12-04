// SPDX-License-Identifier: MIT OR Apache-2.0
//
// `calls` macro handovers: a queried macro resolves at its live sites.
// Index small trees shaped like macro bodies that invoke a parameter,
// then check the `calls` rendering.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, DatabaseManager};

/// Output is written for a terminal, and the colour sequences sit between
/// the words a test wants to match.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        for c in chars.by_ref() {
            if c == 'm' {
                break;
            }
        }
    }
    out
}

fn git_run(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_PREFIX")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env("GIT_AUTHOR_NAME", "Semcode Test")
        .env("GIT_AUTHOR_EMAIL", "semcode@example.com")
        .env("GIT_COMMITTER_NAME", "Semcode Test")
        .env("GIT_COMMITTER_EMAIL", "semcode@example.com")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

/// A handing macro, a parameter-free macro, a mixed bare/expression
/// macro, a file-scope table macro, a direct-plus-handover macro, a
/// cycle pair, a dead-end forwarder chain, a 70-actual pack site, an
/// address-taken site, a two-header macro, and a function/macro name
/// collision.
fn write_fixture(repo: &Path) {
    std::fs::write(
        repo.join("macros.h"),
        "#define APPLY(f, x) f(x)\n\
         #define NOPARAM(x) ((x) + 0)\n\
         #define MIXED(f, x) f(x)\n\
         #define TABLE_ENTRY(name, fn) int name(void) { return fn(0); }\n\
         #define BOTH(f, x) target(x) + f(x)\n\
         #define C1(f, x) (f(x) + C2(f, x))\n\
         #define C2(f, x) C1(f, x)\n\
         #define TWOFN(f, x) f(x)\n\
         #define N1(f, x) N2(f, x)\n\
         #define N2(f, x) N3(f, x)\n\
         #define N3(f, x) N4(f, x)\n\
         #define N4(f, x) N5(f, x)\n\
         #define N5(f, x) N6(f, x)\n\
         #define N6(f, x) N7(f, x)\n\
         #define N7(f, x) N8(f, x)\n\
         #define N8(f, x) N9(f, x)\n\
         #define N9(f, x) (x)\n\
         #define OUTER(f, ...) INNER(f, __VA_ARGS__)\n\
         #define INNER(f, ...) f(__VA_ARGS__)\n\
         int target(int v);\n\
         int other(int v);\n",
    )
    .unwrap();
    std::fs::write(repo.join("other.h"), "#define TWOFN(f, x) (f)(x)\n").unwrap();
    let mut user = String::from(
        "#include \"macros.h\"\n\
         #include \"other.h\"\n\
         int target(int v) { return v + 1; }\n\
         int other(int v) { return v + 2; }\n\
         int user_fn(int v) { return APPLY(target, v); }\n\
         int other_fn(int v) { return APPLY(other, v); }\n\
         int mixed_bare(int v) { return MIXED(target, v); }\n\
         int mixed_expr(int v) { return MIXED((target), v); }\n\
         int noparam_user(int v) { return NOPARAM(v); }\n\
         TABLE_ENTRY(table_entry, target)\n\
         int both_user(int v) { return BOTH(other, v); }\n\
         int cyc_user(int v) { return C1(target, v) + C2(target, v); }\n\
         int two_user(int v) { return TWOFN(target, v); }\n\
         int deep_user(int v) { return N1(target, v); }\n\
         int wtarget(int v) { return v; }\n",
    );
    user.push_str("int wide_user(int v) { return OUTER(wtarget");
    for i in 1..=70 {
        user.push_str(&format!(", {i}"));
    }
    user.push_str("); }\n");
    user.push_str("int amp_user(int v) { return MIXED(&target, v); }\n");
    std::fs::write(repo.join("user.c"), user).unwrap();
    // One spelling, two meanings: a function and a macro that share a
    // name live in different files, so neither meaning may leak into
    // the other's answer.
    std::fs::write(
        repo.join("same.h"),
        "#define SAME(f, x) f(x)\nint starget(int v);\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("same.c"),
        "int other(int v);\nint SAME(int v) { return other(v); }\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("user2.c"),
        "#include \"same.h\"\n\
         int starget(int v) { return v; }\n\
         int same_user(int v) { return SAME(starget, v); }\n",
    )
    .unwrap();
}

async fn index_repo(repo: &Path) -> (Arc<DatabaseManager>, String) {
    git_run(repo, &["init", "-q"]);
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "fixture"]);
    let git_sha = git::get_git_sha(repo).unwrap().unwrap();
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
    (db, git_sha)
}

async fn calls_text(db: &DatabaseManager, name: &str, sha: &str) -> String {
    let mut out = Vec::new();
    semcode::callchain::show_callees_to_writer(db, name, &mut out, false, sha)
        .await
        .unwrap();
    plain(&String::from_utf8(out).unwrap())
}

async fn fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    write_fixture(dir.path());
    let (db, sha) = index_repo(dir.path()).await;
    (dir, db, sha)
}

/// The probe shape: `calls APPLY` names `target` with its live site.
#[tokio::test]
async fn calls_macro_resolves_at_live_site() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "APPLY", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(text.contains("target (user.c:5)"), "{text}");
    assert!(text.contains("via APPLY"), "{text}");
    // The empty-answer gate counts legs: no "doesn't call" line.
    assert!(!text.contains("doesn't call any other functions"), "{text}");
}

/// No function actual anywhere: the empty answer stays, no section
/// renders.
#[tokio::test]
async fn calls_macro_without_function_actuals_keeps_empty_answer() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "NOPARAM", &sha).await;
    assert!(!text.contains("=== Via Macros ==="), "{text}");
    assert!(text.contains("doesn't call any other functions"), "{text}");
}

/// A bare function and an expression through one parameter: the leg
/// renders, the expression site yields no leg, and the "Note:" line
/// warns about it.
#[tokio::test]
async fn calls_macro_mixed_bare_and_expression() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "MIXED", &sha).await;
    assert!(text.contains("target (user.c:7)"), "{text}");
    assert!(!text.contains("(user.c:8)"), "{text}");
    assert!(
        text.contains("the index can reduce to a function name"),
        "{text}"
    );
}

/// An address-taken actual reduces to its function: the leg renders.
#[tokio::test]
async fn calls_macro_address_taken_actual_renders() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "MIXED", &sha).await;
    assert!(text.contains("target (user.c:17)"), "{text}");
}

/// File-scope sites hand functions into tables too.
#[tokio::test]
async fn calls_macro_file_scope_site() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "TABLE_ENTRY", &sha).await;
    assert!(text.contains("target (user.c:10)"), "{text}");
}

/// One section for a macro defined in two headers, with both
/// definition blocks after it. Legs credit the first definition
/// (macros.h:8) although the later include (other.h:1) is live at the
/// site: definitions are picked per build, but sites still count
/// across them.
#[tokio::test]
async fn calls_macro_two_definitions() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "TWOFN", &sha).await;
    assert_eq!(text.matches("=== Via Macros ===").count(), 1, "{text}");
    let section = text.find("=== Via Macros ===").expect("section");
    let after = &text[section..];
    assert!(after.contains("\n  macros.h:8"), "{text}");
    assert!(after.contains("\n  other.h:1"), "{text}");
    assert!(after.contains("via TWOFN (macros.h:8"), "{text}");
    assert_eq!(after.matches("calls nothing").count(), 2, "{text}");
}

/// Order pinned: Unresolved, handover section, Direct, Info absent.
#[tokio::test]
async fn calls_macro_section_order() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "BOTH", &sha).await;
    let unresolved = text.find("Unresolved:").expect("note");
    let section = text.find("=== Via Macros ===").expect("section");
    let direct = text.find("Direct Callees").expect("direct");
    assert!(unresolved < section && section < direct, "{text}");
    assert!(text.contains("other (user.c:11)"), "{text}");
    assert!(!text.contains("doesn't call any other functions"), "{text}");
}

/// A plain function query renders no handover section.
#[tokio::test]
async fn calls_plain_function_has_no_handover_section() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "user_fn", &sha).await;
    assert!(!text.contains("=== Via Macros ==="), "{text}");
    assert!(text.contains("APPLY"), "{text}");
}

/// A two-macro forwarder cycle back through the caller cuts with its
/// own marker: legs render, the cycle is named, no work limit claimed.
#[tokio::test]
async fn calls_macro_cycle_marks_not_work_limit() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "C1", &sha).await;
    assert!(text.contains("target (user.c:12)"), "{text}");
    assert!(text.contains("macro cycle"), "{text}");
    assert!(!text.contains("work limit"), "{text}");
}

/// Sixty-five live sites page the display with an exact total: the
/// backstop cuts only the walk's own list, so no leg-limit marker fires
/// here and no work limit is claimed.
#[tokio::test]
async fn calls_macro_many_sites_show_exact_total() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("many.h"),
        "#define APPLY65(f, x) f(x)\nint mtarget(int v);\n",
    )
    .unwrap();
    let mut body = String::from("#include \"many.h\"\nint mtarget(int v) { return v; }\n");
    for i in 0..65 {
        body.push_str(&format!(
            "int muser{i}(int v) {{ return APPLY65(mtarget, v); }}\n"
        ));
    }
    std::fs::write(dir.path().join("user.c"), body).unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "APPLY65", &sha).await;
    assert!(text.contains("showing 10 of 65"), "{text}");
    assert!(!text.contains("leg limit"), "{text}");
    assert!(!text.contains("work limit"), "{text}");
}

/// Eleven live sites cut only the display page: the showing line
/// stands alone, with no truncation marker at all.
#[tokio::test]
async fn calls_macro_display_cap_only_shows_line() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("eleven.h"),
        "#define APPLY11(f, x) f(x)\nint etarget(int v);\n",
    )
    .unwrap();
    let mut body = String::from("#include \"eleven.h\"\nint etarget(int v) { return v; }\n");
    for i in 0..11 {
        body.push_str(&format!(
            "int euser{i}(int v) {{ return APPLY11(etarget, v); }}\n"
        ));
    }
    std::fs::write(dir.path().join("user.c"), body).unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "APPLY11", &sha).await;
    assert!(text.contains("showing 10 of 11"), "{text}");
    assert!(!text.contains("truncated"), "{text}");
}

/// Repeats split by a differing parameter still count once: two calls
/// sharing a line interleave legs the walk's own order leaves apart,
/// so sixteen walk legs collapse to twelve unique, with no cut marker.
#[tokio::test]
async fn calls_macro_split_duplicates_count_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("dup.h"),
        "#define M2(a, z) (a(0) + z(0))\nint t(int v);\nint x(int v);\n",
    )
    .unwrap();
    let mut body = String::from(
        "#include \"dup.h\"\nint t(int v) { return v; }\nint x(int v) { return -v; }\n",
    );
    for i in 0..4 {
        body.push_str(&format!(
            "int duser{i}(int v) {{ return M2(t, t) + M2(t, x); }}\n"
        ));
    }
    std::fs::write(dir.path().join("user.c"), body).unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "M2", &sha).await;
    assert!(text.contains("showing 10 of 12"), "{text}");
    assert!(!text.contains("truncated"), "{text}");
}

/// Eighty-four walk legs collapse to sixty-three unique, deduped past
/// the backstop: no leg-limit marker fires and the total is exact.
#[tokio::test]
async fn calls_macro_deduped_count_skips_leg_cap() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("dup.h"),
        "#define M2(a, z) (a(0) + z(0))\nint t(int v);\nint x(int v);\n",
    )
    .unwrap();
    let mut body = String::from(
        "#include \"dup.h\"\nint t(int v) { return v; }\nint x(int v) { return -v; }\n",
    );
    for i in 0..21 {
        body.push_str(&format!(
            "int duser{i}(int v) {{ return M2(t, t) + M2(t, x); }}\n"
        ));
    }
    std::fs::write(dir.path().join("user.c"), body).unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "M2", &sha).await;
    assert!(text.contains("showing 10 of 63"), "{text}");
    assert!(!text.contains("truncated"), "{text}");
}

/// Sites passing only unresolvable expressions still get an answer: no
/// leg renders, but the "Note:" line does, and the empty answer stays
/// away.
#[tokio::test]
async fn calls_macro_expression_only_sites_warn_without_legs() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("expr.h"),
        "#define EXPR(f, x) f(x)\nint target(int v);\nenum { K = 1 };\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("user.c"),
        "#include \"expr.h\"\nint target(int v) { return v; }\nint euser(int v) { return EXPR((target), v); }\nint kuser(int v) { return EXPR((target), K); }\n",
    )
    .unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "EXPR", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(
        text.contains("the index can reduce to a function name"),
        "{text}"
    );
    assert!(!text.contains("via "), "{text}");
    assert!(!text.contains("doesn't call any other functions"), "{text}");
}

/// Known false warning, pinned: a dropped-slot site warns alone
/// although its actual resolves. The live-site list checks scope and
/// preprocessing only; coverage rejects the dropped slot. A later fix
/// flips this test on purpose.
#[tokio::test]
async fn calls_macro_dropped_only_site_warns() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("drop.h"),
        "#define EXPR(f, x) f(x)\n#define DROP(a) 0\nint target(int v);\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("user.c"),
        "#include \"drop.h\"\nint target(int v) { return v; }\nint duser(int v) { return DROP(EXPR(target, 1)); }\n",
    )
    .unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "EXPR", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(
        text.contains("the index can reduce to a function name"),
        "{text}"
    );
    assert!(!text.contains("via "), "{text}");
    assert!(!text.contains("doesn't call any other functions"), "{text}");
}

/// A site under `#if 0` never runs: no legs, no note, the empty answer
/// stays.
#[tokio::test]
async fn calls_macro_dead_sites_stay_silent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("dead.h"),
        "#define DEXPR(f, x) f(x)\nint target(int v);\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("user.c"),
        "#include \"dead.h\"\nint target(int v) { return v; }\n#if 0\nint duser(int v) { return DEXPR(target, v); }\n#endif\n",
    )
    .unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "DEXPR", &sha).await;
    assert!(!text.contains("=== Via Macros ==="), "{text}");
    assert!(text.contains("doesn't call any other functions"), "{text}");
}

/// An identifier at a slot no parameter invokes does not cover the
/// site: the only recorded row sits at the wrong position, so the
/// note still renders.
#[tokio::test]
async fn calls_macro_wrong_slot_identifier_warns() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("expr.h"),
        "#define EXPR(f, x) f(x)\nint target(int v);\nenum { K = 1 };\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("user.c"),
        "#include \"expr.h\"\nint target(int v) { return v; }\nint kuser(int v) { return EXPR((target), K); }\n",
    )
    .unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "EXPR", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(
        text.contains("the index can reduce to a function name"),
        "{text}"
    );
    assert!(!text.contains("via "), "{text}");
    assert!(!text.contains("doesn't call any other functions"), "{text}");
}

/// Two invocations sharing one line stay distinct: the dropped call's
/// recorded row covers only its own invocation, so the live
/// expression-only invocation beside it still warns.
#[tokio::test]
async fn calls_macro_same_line_mixed_sites_warn() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("drop.h"),
        "#define EXPR(f, x) f(x)\n#define DROP(a) 0\nint target(int v);\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("user.c"),
        "#include \"drop.h\"\nint target(int v) { return v; }\nint u(int v) { return DROP(EXPR(target, 1)) + EXPR((target), v); }\n",
    )
    .unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    let text = calls_text(&db, "EXPR", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(
        text.contains("the index can reduce to a function name"),
        "{text}"
    );
    assert!(!text.contains("via "), "{text}");
    assert!(!text.contains("doesn't call any other functions"), "{text}");
}

/// A stale committed row does not silence the note: the committed site
/// passed a plain function, but the dirty file passes only an
/// expression, so the note renders alone.
#[tokio::test]
async fn calls_macro_stale_rows_do_not_silence_note() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("expr.h"),
        "#define EXPR(f, x) f(x)\nint target(int v);\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("user.c"),
        "#include \"expr.h\"\nint target(int v) { return v; }\nint euser(int v) { return EXPR(target, v); }\n",
    )
    .unwrap();
    let (db, sha) = index_repo(dir.path()).await;
    // Dirty the site after indexing: the committed row still names
    // `target`, but the live text passes only `(target)`.
    std::fs::write(
        dir.path().join("user.c"),
        "#include \"expr.h\"\nint target(int v) { return v; }\nint euser(int v) { return EXPR((target), v); }\n",
    )
    .unwrap();
    let text = calls_text(&db, "EXPR", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(
        text.contains("the index can reduce to a function name"),
        "{text}"
    );
    assert!(!text.contains("via "), "{text}");
    assert!(!text.contains("doesn't call any other functions"), "{text}");
}

/// Running out of work anywhere while proving live sites marks the
/// handover section. Sweeps every remaining budget up to a complete
/// run on the small fixture, so each charge point trips once.
#[tokio::test]
async fn calls_macro_budget_trip_marks_work_limit() {
    use semcode::callchain::write_macro_handover_with_snapshot;
    use semcode::domain::Context;
    use semcode::WORK_LIMIT_CLASSIFIED;

    let (_dir, db, sha) = fixture().await;
    let marker = "forward legs truncated by work limit; counts are lower bounds";
    let render = |remaining: usize| {
        let db = db.clone();
        let sha = sha.clone();
        async move {
            let snapshot = semcode::snapshot_for(&db, &sha).await.unwrap();
            snapshot.budget.borrow_mut().classified = WORK_LIMIT_CLASSIFIED - remaining;
            let mut out = Vec::new();
            let shown = write_macro_handover_with_snapshot(
                &db,
                &snapshot,
                "APPLY",
                Context::Any,
                &mut out,
                false,
            )
            .await
            .unwrap();
            let text = String::from_utf8(out).unwrap();
            (shown, text, snapshot.exhausted(), snapshot.classified())
        }
    };

    // A complete run: its cost bounds the sweep, and the real `calls`
    // entry point renders exactly this section.
    let (shown, full, exhausted, used) = render(WORK_LIMIT_CLASSIFIED).await;
    assert!(shown && !exhausted, "{full}");
    assert!(
        full.contains("via APPLY") && !full.contains(marker),
        "{full}"
    );
    assert!(
        calls_text(&db, "APPLY", &sha).await.contains(&full),
        "{full}"
    );
    let cost = used;
    assert!(cost > 0);

    for remaining in 0..=cost {
        let (shown, text, exhausted, _) = render(remaining).await;
        assert!(shown, "section dropped at remaining={remaining}: {text}");
        assert!(text.contains("=== Via Macros ==="), "{text}");
        assert_eq!(
            text.contains(marker),
            exhausted,
            "remaining={remaining}: {text}"
        );
    }
    // One short of a complete run must trip and mark.
    let (_, text, exhausted, _) = render(cost).await;
    assert!(exhausted && text.contains(marker), "{text}");
}

/// Nine nested forwarders end where nothing invokes the parameter:
/// the direct list names the next macro down, and no handover section
/// renders legs the walk never proved.
#[tokio::test]
async fn calls_macro_dead_end_forwarder_stays_silent() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "N1", &sha).await;
    assert!(text.contains("Direct Callees"), "{text}");
    assert!(text.contains("N2"), "{text}");
    assert!(!text.contains("=== Via Macros ==="), "{text}");
}

/// A pack forwarded through another macro resolves along the chain,
/// with no truncation marker: the seventy literals leave one recorded
/// actual, far short of the 65th-actual rule.
#[tokio::test]
async fn calls_macro_pack_forwarding_resolves_chain() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "OUTER", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(text.contains("wtarget (user.c:16)"), "{text}");
    assert!(text.contains("→ INNER"), "{text}");
    assert!(!text.contains("truncated"), "{text}");
}

/// One spelling, two meanings: the CLI answers every definition, so
/// the function's direct list and the macro's section render together.
#[tokio::test]
async fn calls_macro_function_name_collision_answers_both_meanings() {
    let (_dir, db, sha) = fixture().await;
    let text = calls_text(&db, "SAME", &sha).await;
    assert!(text.contains("=== Via Macros ==="), "{text}");
    assert!(text.contains("starget (user2.c:3)"), "{text}");
    assert!(text.contains("1. other"), "{text}");
}

/// One `find_calls` round trip against a scratch MCP server.
async fn mcp_find_calls(dir: &Path, id: u64, arguments: serde_json::Value) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::Command;
    use tokio::time::{timeout, Duration};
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
            "clientInfo": {"name": "calls_handover", "version": "0"},
        }
    });
    stdin
        .write_all(format!("{hello}\n").as_bytes())
        .await
        .unwrap();
    loop {
        let line = timeout(Duration::from_secs(60), lines.next_line())
            .await
            .expect("no reply")
            .unwrap()
            .unwrap();
        if line.contains("\"id\":0") {
            assert!(!line.contains("\"error\""), "{line}");
            break;
        }
    }
    // The server re-checks the index in the background on spawn and
    // refuses queries while that runs: poll indexing_status until it
    // reports completion instead of racing the first query against it.
    // (A fresh server that is still checking answers "currently being
    // indexed", which used to flake this test on loaded runners.)
    let ready_tag = "\"id\":\"ready\"";
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let probe = serde_json::json!({
            "jsonrpc": "2.0", "id": "ready", "method": "tools/call",
            "params": {"name": "indexing_status", "arguments": {}}
        });
        stdin
            .write_all(format!("{probe}\n").as_bytes())
            .await
            .unwrap();
        let last_status: String;
        loop {
            let line = timeout(Duration::from_secs(60), lines.next_line())
                .await
                .expect("no reply")
                .unwrap()
                .unwrap();
            if line.contains(ready_tag) {
                last_status = line;
                break;
            }
        }
        if last_status.contains("Completed") {
            break;
        }
        assert!(
            !last_status.contains("Failed"),
            "server index failed: {last_status}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "server still indexing after 60s: {last_status}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let tool = serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": "find_calls", "arguments": arguments}
    });
    stdin
        .write_all(format!("{tool}\n").as_bytes())
        .await
        .unwrap();
    // The server emits log notifications before the tool result: read
    // until the reply carrying our id arrives.
    let id_tag = format!("\"id\":{id}");
    loop {
        let line = timeout(Duration::from_secs(60), lines.next_line())
            .await
            .expect("no reply")
            .unwrap()
            .unwrap();
        if line.contains(&id_tag) {
            return line;
        }
    }
}

/// The MCP mirror answers through `find_calls` with the same section,
/// and the leg-aware gate keeps the empty answer away.
#[tokio::test]
async fn mcp_find_calls_macro_handover() {
    let dir = tempfile::tempdir().unwrap();
    write_fixture(dir.path());
    let (_db, _sha) = index_repo(dir.path()).await;
    let reply = mcp_find_calls(dir.path(), 7, serde_json::json!({"name": "APPLY"})).await;
    assert!(reply.contains("Via Macros"), "{reply}");
    assert!(reply.contains("target"), "{reply}");
    assert!(
        !reply.contains("doesn't call any other functions"),
        "{reply}"
    );
}

/// The MCP mirror orders the section before the direct list.
#[tokio::test]
async fn mcp_find_calls_macro_section_order() {
    let dir = tempfile::tempdir().unwrap();
    write_fixture(dir.path());
    let (_db, _sha) = index_repo(dir.path()).await;
    let reply = mcp_find_calls(dir.path(), 7, serde_json::json!({"name": "BOTH"})).await;
    let section = reply.find("Via Macros").expect("section");
    let direct = reply.find("Direct Calls").expect("direct");
    assert!(section < direct, "{reply}");
}

/// One spelling, two meanings through MCP: the resolver picks the
/// function, so the answer carries its label and direct list, never
/// the macro's section.
#[tokio::test]
async fn mcp_find_calls_name_collision_answers_one_meaning() {
    let dir = tempfile::tempdir().unwrap();
    write_fixture(dir.path());
    let (_db, _sha) = index_repo(dir.path()).await;
    let reply = mcp_find_calls(dir.path(), 7, serde_json::json!({"name": "SAME"})).await;
    assert!(reply.contains("Function 'SAME'"), "{reply}");
    assert!(!reply.contains("Via Macros"), "{reply}");
    assert!(reply.contains("Direct Calls"), "{reply}");
}

/// A scope selects definitions: the x86 macro resolves under an x86
/// scope, the arm64-only name refuses with its actual location, and it
/// resolves unscoped. Roots, sites, and proofs all answer about the
/// requested build; unscoped, the picked definition's build rules.
#[tokio::test]
async fn mcp_find_calls_macro_scope() {
    let dir = tempfile::tempdir().unwrap();
    for (arch, mac, target) in [("x86", "X86MAC", "xtarget"), ("arm64", "ARMMAC", "atarget")] {
        let arch_dir = dir.path().join("arch").join(arch);
        std::fs::create_dir_all(&arch_dir).unwrap();
        std::fs::write(arch_dir.join("m.h"), format!("#define {mac}(f, x) f(x)\n")).unwrap();
        std::fs::write(
            arch_dir.join("u.c"),
            format!(
                "#include \"m.h\"\n\
                 int {target}(int v) {{ return v; }}\n\
                 int user(int v) {{ return {mac}({target}, v); }}\n"
            ),
        )
        .unwrap();
    }
    let (_db, _sha) = index_repo(dir.path()).await;
    let scoped = mcp_find_calls(
        dir.path(),
        7,
        serde_json::json!({"name": "X86MAC", "scope": {"arch": "x86"}}),
    )
    .await;
    assert!(scoped.contains("Via Macros"), "{scoped}");
    assert!(scoped.contains("xtarget"), "{scoped}");
    assert!(
        !scoped.contains("doesn't call any other functions"),
        "{scoped}"
    );
    let hidden = mcp_find_calls(
        dir.path(),
        8,
        serde_json::json!({"name": "ARMMAC", "scope": {"arch": "x86"}}),
    )
    .await;
    assert!(!hidden.contains("Via Macros"), "{hidden}");
    assert!(
        hidden.contains("no definition in the kernel build for x86"),
        "{hidden}"
    );
    assert!(hidden.contains("arch/arm64/m.h"), "{hidden}");
    let unscoped = mcp_find_calls(dir.path(), 9, serde_json::json!({"name": "ARMMAC"})).await;
    assert!(unscoped.contains("Via Macros"), "{unscoped}");
    assert!(unscoped.contains("atarget"), "{unscoped}");
}

/// A scope walks only its own roots: the arm64 definition forwards
/// through an inner macro, but under an x86 scope its nested chain
/// must not leak into the answer.
#[tokio::test]
async fn mcp_find_calls_macro_scope_nested() {
    let dir = tempfile::tempdir().unwrap();
    for arch in ["x86", "arm64"] {
        std::fs::create_dir_all(dir.path().join("arch").join(arch)).unwrap();
    }
    std::fs::write(
        dir.path().join("arch").join("x86").join("n.h"),
        "#define SHD(f, x) f(x)\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("arch").join("x86").join("u.c"),
        "#include \"n.h\"\nint xtarget(int v) { return v; }\nint user(int v) { return SHD(xtarget, v); }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("arch").join("arm64").join("n.h"),
        "#define SHD(f, x) INNER(f, x)\n#define INNER(f, x) f(x)\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("arch").join("arm64").join("u.c"),
        "#include \"n.h\"\nint atarget(int v) { return v; }\nint user(int v) { return SHD(atarget, v); }\n",
    )
    .unwrap();
    let (_db, _sha) = index_repo(dir.path()).await;
    let scoped = mcp_find_calls(
        dir.path(),
        7,
        serde_json::json!({"name": "SHD", "scope": {"arch": "x86"}}),
    )
    .await;
    assert!(scoped.contains("Via Macros"), "{scoped}");
    assert!(scoped.contains("xtarget"), "{scoped}");
    assert!(!scoped.contains("atarget"), "{scoped}");
}

/// A pinned query ignores out-of-build cycles: the arm64 site enters no
/// walk under an x86 scope, so neither legs nor a cycle marker leak in.
#[tokio::test]
async fn mcp_find_calls_scoped_query_ignores_out_of_build_cycle() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("c.h"),
        "#define C1(f, x) C2(f, x)\n#define C2(f, x) C1(f, x)\nint at(int v);\nint bt(int v);\n",
    )
    .unwrap();
    for arch in ["x86", "arm64"] {
        std::fs::create_dir_all(dir.path().join("arch").join(arch)).unwrap();
    }
    std::fs::write(
        dir.path().join("arch").join("x86").join("u.c"),
        "int xother(int v) { return v; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("arch").join("arm64").join("u.c"),
        "#include \"c.h\"\nint at(int v) { return v; }\nint bt(int v) { return v; }\nint user1(int v) { return C1(at, v); }\nint user2(int v) { return C2(bt, v); }\n",
    )
    .unwrap();
    let (_db, _sha) = index_repo(dir.path()).await;
    let scoped = mcp_find_calls(
        dir.path(),
        7,
        serde_json::json!({"name": "C1", "scope": {"arch": "x86"}}),
    )
    .await;
    assert!(!scoped.contains("Via Macros"), "{scoped}");
    assert!(!scoped.contains("cycle"), "{scoped}");
    assert!(scoped.contains("C2"), "{scoped}");
}

/// A dirtied foreign macro body spends no scoped budget: the overlay
/// body path skips other builds' files before reading them, so an x86
/// query over thousands of dirty arm64 body calls stays silent with no
/// work-limit marker. Unscoped, the concrete half of the same dirt
/// hands a real function through the path.
#[tokio::test]
async fn mcp_find_calls_scoped_query_ignores_dirty_foreign_body() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("d.h"),
        "#define D(f, x) f(x)\nint at(int v);\n",
    )
    .unwrap();
    for arch in ["x86", "arm64"] {
        std::fs::create_dir_all(dir.path().join("arch").join(arch)).unwrap();
    }
    std::fs::write(
        dir.path().join("arch").join("x86").join("u.c"),
        "int xother(int v) { return v; }\n",
    )
    .unwrap();
    let arm = dir.path().join("arch").join("arm64").join("u.c");
    std::fs::write(
        &arm,
        "#include \"d.h\"\nint at(int v) { return v; }\nint keep(int v) { return v; }\n",
    )
    .unwrap();
    let (_db, _sha) = index_repo(dir.path()).await;
    // Dirty the arm64 file after indexing: wrapper macros with no
    // committed row hand actuals to the overlay path. Two thousand
    // bodies hand a parameter through (the budget driver: resolving it
    // spends the proofs); five hundred hand the real function `at`, so
    // the unscoped run below proves the path engages with a genuine leg.
    // (One body with thousands of calls nests a single expression deep
    // enough to overflow the query stack; shallow bodies spend the same
    // budget without it.)
    let mut dirty = String::from(
        "#include \"d.h\"\nint at(int v) { return v; }\nint keep(int v) { return v; }\n",
    );
    for i in 0..2000 {
        use std::fmt::Write as _;
        writeln!(dirty, "#define W{i}(f, x) D(f, x)").unwrap();
    }
    for i in 0..500 {
        use std::fmt::Write as _;
        writeln!(dirty, "#define V{i}(x) D(at, x)").unwrap();
    }
    std::fs::write(&arm, dirty).unwrap();
    let unscoped = mcp_find_calls(dir.path(), 8, serde_json::json!({"name": "D"})).await;
    assert!(unscoped.contains("at (arch/arm64/u.c:"), "{unscoped}");
    assert!(unscoped.contains("work limit"), "{unscoped}");
    let scoped = mcp_find_calls(
        dir.path(),
        9,
        serde_json::json!({"name": "D", "scope": {"arch": "x86"}}),
    )
    .await;
    // The echo proves a real silent answer, not an error reply: a
    // server-side panic still carries our id and would pass the
    // absence checks below.
    assert!(
        scoped.contains("Finding all functions called by"),
        "{scoped}"
    );
    assert!(
        scoped.contains("doesn't call any other functions"),
        "{scoped}"
    );
    assert!(!scoped.contains("Via Macros"), "{scoped}");
    assert!(!scoped.contains("work limit"), "{scoped}");
}

/// A pinned query warns about no other build's sites: the generic
/// macro's only site is arm-only and unresolvable, so under an x86
/// scope the answer stays silent.
#[tokio::test]
async fn mcp_find_calls_macro_scope_filters_probe_sites() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("gen.h"), "#define GEN(f, x) f(x)\n").unwrap();
    for arch in ["x86", "arm64"] {
        std::fs::create_dir_all(dir.path().join("arch").join(arch)).unwrap();
    }
    // An x86 file with no GEN call: the x86 axis exists, but the macro
    // has no site there.
    std::fs::write(
        dir.path().join("arch").join("x86").join("u.c"),
        "int xother(int v) { return v; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("arch").join("arm64").join("u.c"),
        "#include \"gen.h\"\nint at(int v) { return v; }\nint user(int v) { return GEN((at), v); }\n",
    )
    .unwrap();
    let (_db, _sha) = index_repo(dir.path()).await;
    let scoped = mcp_find_calls(
        dir.path(),
        7,
        serde_json::json!({"name": "GEN", "scope": {"arch": "x86"}}),
    )
    .await;
    assert!(!scoped.contains("Via Macros"), "{scoped}");
    assert!(
        scoped.contains("doesn't call any other functions"),
        "{scoped}"
    );
    // Unscoped, the arm-only site warns: the fixture is live, the scope
    // is what silences it.
    let unscoped = mcp_find_calls(dir.path(), 8, serde_json::json!({"name": "GEN"})).await;
    assert!(unscoped.contains("Via Macros"), "{unscoped}");
}

/// Out-of-build sites cost a scoped query nothing: nine thousand
/// arm64-only sites stay uncharged under an x86 scope, so the answer
/// stays silent with no work-limit marker.
#[tokio::test]
async fn mcp_find_calls_scoped_query_ignores_out_of_build_sites() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("gen.h"),
        "#define GENM(f, x) f(x)\nint atarget(int v);\n",
    )
    .unwrap();
    for arch in ["x86", "arm64"] {
        std::fs::create_dir_all(dir.path().join("arch").join(arch)).unwrap();
    }
    std::fs::write(
        dir.path().join("arch").join("x86").join("u.c"),
        "int xother(int v) { return v; }\n",
    )
    .unwrap();
    let mut body = String::from("#include \"gen.h\"\nint atarget(int v) { return v; }\n");
    for i in 0..9000 {
        body.push_str(&format!(
            "int auser{i}(int v) {{ return GENM(atarget, v); }}\n"
        ));
    }
    std::fs::write(dir.path().join("arch").join("arm64").join("u.c"), body).unwrap();
    let (_db, _sha) = index_repo(dir.path()).await;
    let scoped = mcp_find_calls(
        dir.path(),
        7,
        serde_json::json!({"name": "GENM", "scope": {"arch": "x86"}}),
    )
    .await;
    assert!(!scoped.contains("Via Macros"), "{scoped}");
    assert!(!scoped.contains("work limit"), "{scoped}");
    assert!(
        scoped.contains("doesn't call any other functions"),
        "{scoped}"
    );
}
