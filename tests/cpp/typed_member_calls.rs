// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Typed-member join: a site whose receiver type names an owner reaches
// that owner's member, even where nothing was ever installed in it.
// Inherent methods have no registration rows, so the slot join finds
// nothing; the functions table holds the definition under a qualifier
// the receiver type addresses. The reverse direction lists the callers;
// the forward direction lists the same rows under Dispatches.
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
        repo.join("widget.cpp"),
        "struct Widget {\n\
         \tvoid process(int v) { (void)v; }\n\
         \tvoid process(int a, int b) { (void)a; (void)b; }\n\
         };\n\
         struct Gadget {\n\
         \tvoid process(int v) { (void)v; }\n\
         };\n\
         struct Flip {\n\
         \tvoid run(int a, int b) { (void)a; (void)b; }\n\
         \tvoid run(int v) { (void)v; }\n\
         };\n\
         void driver()\n\
         {\n\
         \tWidget w;\n\
         \tw.process(1, 2);\n\
         }\n\
         void one()\n\
         {\n\
         \tWidget w;\n\
         \tw.process(1);\n\
         }\n\
         void gad()\n\
         {\n\
         \tGadget g;\n\
         \tg.process(1);\n\
         }\n\
         void fdriver()\n\
         {\n\
         \tFlip f;\n\
         \tf.run(1, 2);\n\
         }\n\
         void fone()\n\
         {\n\
         \tFlip f;\n\
         \tf.run(1);\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("virt.cpp"),
        "struct Base {\n\
         \tvirtual void v() {}\n\
         };\n\
         struct Derived : Base {\n\
         \tvoid v() override {}\n\
         };\n\
         void vuser(Base *b)\n\
         {\n\
         \tb->v();\n\
         }\n",
    )
    .unwrap();

    // Three owners define process_afc but only Nav's is ever called with
    // a typed receiver. The untyped caller beside them has to stay
    // untyped: `auto` keeps the site untyped, while a template parameter
    // stores its own name as the type.
    std::fs::write(
        repo.join("afc.cpp"),
        "struct Script {\n\
         \tvoid process_afc() {}\n\
         };\n\
         struct Wefax {\n\
         \tvoid process_afc() {}\n\
         };\n\
         struct Nav {\n\
         \tvoid process_afc() {}\n\
         };\n\
         Nav make_nav();\n\
         void typed_user()\n\
         {\n\
         \tNav n;\n\
         \tn.process_afc();\n\
         }\n\
         void param_user(Nav &p)\n\
         {\n\
         \tp.process_afc();\n\
         }\n\
         void auto_user()\n\
         {\n\
         \tauto x = make_nav();\n\
         \tx.process_afc();\n\
         }\n\
         template <typename T>\n\
         void tmpl_user(T &x)\n\
         {\n\
         \tx.process_afc();\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("door.cpp"),
        "struct Hinge {\n\
         \tvoid turn() {}\n\
         };\n\
         struct Latch {\n\
         \tvoid lift() {}\n\
         };\n\
         struct Door {\n\
         \tvoid open(Hinge &hinge);\n\
         };\n\
         struct Lid {\n\
         \tvoid open(Latch &latch);\n\
         };\n\
         void Door::open(Hinge &hinge)\n\
         {\n\
         \thinge.turn();\n\
         }\n\
         void Lid::open(Latch &latch)\n\
         {\n\
         \tlatch.lift();\n\
         }\n\
         namespace car {\n\
         struct Key { int cut; };\n\
         }\n\
         namespace house {\n\
         struct Key { int teeth; };\n\
         }\n",
    )
    .unwrap();

    std::fs::write(
        repo.join("shapes.rs"),
        "pub trait Tr {\n\
         \tfn tm(&self) -> i32;\n\
         }\n\
         pub struct S;\n\
         impl Tr for S {\n\
         \tfn tm(&self) -> i32 {\n\
         \t\t1\n\
         \t}\n\
         }\n\
         impl S {\n\
         \tfn im(&self) -> i32 {\n\
         \t\t2\n\
         \t}\n\
         }\n\
         pub fn ruser(s: S) -> i32 {\n\
         \ts.tm() + s.im()\n\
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
    git_run(repo, &["commit", "-q", "-m", "typed member fixture"]);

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

fn caller_names(callers: &[semcode::IndirectCaller]) -> Vec<&str> {
    let mut names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    names.sort();
    names
}

#[tokio::test]
async fn an_overload_answer_lists_only_the_same_arity_caller() {
    let (_dir, db, git_sha) = index_fixture().await;

    // driver passes two arguments, so its site joins the two-argument
    // overload; the answer is about the one-argument overload, which one
    // reaches with one. Dropping the count rejoins by rank, so this also
    // pins the arity-blind mutant: uncounted, the answer would list driver
    // beside one.
    let callers = db
        .find_indirect_callers("Widget::process", &git_sha)
        .await
        .unwrap();
    assert_eq!(caller_names(&callers), vec!["one"], "{callers:?}");
}

#[tokio::test]
async fn reverse_display_scopes_overload_rows_to_the_answered_definition() {
    let (_dir, db, git_sha) = index_fixture().await;

    let mut output = Vec::new();
    semcode::callchain::show_callers_to_writer(
        &db,
        "Widget::process",
        &mut output,
        false,
        &git_sha,
    )
    .await
    .unwrap();
    let output = plain(&String::from_utf8(output).unwrap());
    // one's one-argument site reaches the answered overload, so the
    // reverse display lists it as a definition with its receiver type
    // matching ...
    assert!(
        output.contains("one")
            && output.contains("defined in Widget::process at")
            && output.contains("(receiver type matches)"),
        "same-arity caller missing from reverse display:\n{output}"
    );
    assert!(
        !output.contains("driver"),
        "other overload's caller listed:\n{output}"
    );
    // ... but the answer still says which overload it is about, and that
    // wording names the arguments, not the file or the configuration.
    assert!(
        output.contains("widget.cpp:2") && output.contains("Which overload"),
        "answer lost its overload note:\n{output}"
    );
}

#[tokio::test]
async fn reverse_chain_scopes_overload_rows_to_the_answered_definition() {
    let (_dir, db, git_sha) = index_fixture().await;

    // one's site reaches the one-argument overload, so under the
    // one-argument heading the reverse chain lists one and not driver.
    let mut output = Vec::new();
    let summary = semcode::callchain::write_indirect_reverse_chain(
        &db,
        "Widget::process",
        &git_sha,
        2,
        10,
        &mut output,
    )
    .await
    .unwrap();
    let output = plain(&String::from_utf8(output).unwrap());
    assert!(
        output.contains("one") && output.contains("calls Widget::process"),
        "same-arity caller missing from reverse chain:\n{output}"
    );
    assert!(
        !output.contains("driver"),
        "other overload's caller listed:\n{output}"
    );
    assert_eq!(summary.direct_shown, 1, "{summary:?}");
    assert_eq!(summary.shown, 1, "{summary:?}");

    // The full chain carries the same section: one reaches the answered
    // definition, and nothing else does.
    let mut chain = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "Widget::process", &mut chain, &git_sha)
        .await
        .unwrap();
    let chain = plain(&String::from_utf8(chain).unwrap());
    assert!(
        chain.contains("one") && chain.contains("calls Widget::process"),
        "same-arity caller missing from call chain:\n{chain}"
    );
    assert!(
        !chain.contains("driver") && !chain.contains("isolated"),
        "other overload's caller listed, or the reached chain reads isolated:\n{chain}"
    );
}

#[tokio::test]
async fn a_typed_member_call_reaches_the_receivers_method() {
    let (_dir, db, git_sha) = index_fixture().await;

    // Gadget defines process once, so its typed caller lists with no
    // overload scoping in play.
    let callers = db
        .find_indirect_callers("Gadget::process", &git_sha)
        .await
        .unwrap();
    assert_eq!(caller_names(&callers), vec!["gad"], "{callers:?}");
    assert!(
        callers.iter().all(|c| c.evidence.is_type_matched()),
        "{callers:?}"
    );
}

#[tokio::test]
async fn reverse_display_lists_the_typed_caller() {
    let (_dir, db, git_sha) = index_fixture().await;

    let mut output = Vec::new();
    semcode::callchain::show_callers_to_writer(
        &db,
        "Gadget::process",
        &mut output,
        false,
        &git_sha,
    )
    .await
    .unwrap();
    let output = plain(&String::from_utf8(output).unwrap());
    assert!(
        output.contains("gad") && output.contains("receiver type matches"),
        "typed caller missing from reverse display:\n{output}"
    );
    // A direct method call is a definition, never an installation: the
    // row reads as one, and nothing here borrows the slot wording.
    assert!(
        output.contains("defined in Gadget::process at")
            && output.contains("(receiver type matches)"),
        "typed row does not read as a definition:\n{output}"
    );
    assert!(
        !output.contains("installed in") && !output.contains("function pointer"),
        "typed row borrows slot wording:\n{output}"
    );
}

#[tokio::test]
async fn reverse_chain_lists_the_typed_caller_as_a_direct_call() {
    let (_dir, db, git_sha) = index_fixture().await;

    let mut output = Vec::new();
    let summary = semcode::callchain::write_indirect_reverse_chain(
        &db,
        "Gadget::process",
        &git_sha,
        2,
        10,
        &mut output,
    )
    .await
    .unwrap();
    let output = plain(&String::from_utf8(output).unwrap());
    assert!(
        output.contains("gad") && output.contains("calls Gadget::process"),
        "typed caller missing from reverse chain:\n{output}"
    );
    // A direct method call is not a dispatch: neither the pointer header
    // nor its verb may cover this row.
    assert!(
        !output.contains("function pointer")
            && !output.contains("Function Pointer")
            && !output.contains("dispatches")
            && !output.contains("Dispatching")
            && !output.contains("installed in"),
        "typed row borrows slot wording:\n{output}"
    );
    assert_eq!(summary.direct_shown, 1, "{summary:?}");
    assert_eq!(summary.shown, 1, "{summary:?}");

    // The full chain carries the same section, and its summary counts the
    // row as a direct call rather than a dispatch.
    let mut chain = Vec::new();
    semcode::callchain::show_callchain_to_writer(&db, "Gadget::process", &mut chain, &git_sha)
        .await
        .unwrap();
    let chain = plain(&String::from_utf8(chain).unwrap());
    assert!(
        chain.contains("calls Gadget::process"),
        "typed caller missing from call chain:\n{chain}"
    );
    assert!(
        !chain.contains("Function Pointer")
            && !chain.contains("function pointer")
            && !chain.contains("dispatch")
            && !chain.contains("Dispatching")
            && !chain.contains("installed in"),
        "call chain borrows slot wording:\n{chain}"
    );
}

#[tokio::test]
async fn a_two_argument_first_overload_answers_its_own_caller() {
    let (_dir, db, git_sha) = index_fixture().await;

    // Flip lists the two-argument overload first, so the answer is about
    // it: fdriver's two-argument site joins it while fone's one-argument
    // site joins the other overload. Without the count both sites rejoin
    // by rank, so this also pins the arity-blind mutant.
    let callers = db
        .find_indirect_callers("Flip::run", &git_sha)
        .await
        .unwrap();
    assert_eq!(caller_names(&callers), vec!["fdriver"], "{callers:?}");
}

#[tokio::test]
async fn a_bare_name_aggregates_every_owners_typed_callers() {
    let (_dir, db, git_sha) = index_fixture().await;

    // The bare name answers for every owner that writes it: Nav's two
    // typed callers stay listed even though the answer is about Script's
    // definition. An owner-blind scoping would drop them with the
    // other-overload rows.
    let callers = db
        .find_indirect_callers("process_afc", &git_sha)
        .await
        .unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["param_user", "typed_user"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn a_bare_overload_answer_keeps_the_other_overloads_caller() {
    let (_dir, db, git_sha) = index_fixture().await;

    // Bare `process` spans Widget and Gadget, so the answer aggregates
    // across both owners: driver's two-argument site stays listed even
    // though the answer is about Widget's one-argument overload.
    let callers = db.find_indirect_callers("process", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["driver", "gad", "one"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn an_indirect_receiver_joins_the_overriding_method() {
    let (_dir, db, git_sha) = index_fixture().await;

    // The receiver is `Base *b` and `v` is virtual, so the call may
    // dispatch to `Derived::v`: the override set answers it. An object
    // receiver would keep the static answer instead.
    let callers = db
        .find_indirect_callers("Derived::v", &git_sha)
        .await
        .unwrap();
    assert!(caller_names(&callers).contains(&"vuser"), "{callers:?}");

    // Positive control: the same site does reach the method it names.
    let callers = db.find_indirect_callers("Base::v", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["vuser"], "{callers:?}");
}

#[tokio::test]
async fn only_typed_sites_join_the_typed_method() {
    let (_dir, db, git_sha) = index_fixture().await;

    // Nav's method answers its two typed callers: neither the untyped
    // `auto` site beside them nor the template-parameter site joins.
    let callers = db
        .find_indirect_callers("Nav::process_afc", &git_sha)
        .await
        .unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["param_user", "typed_user"],
        "{callers:?}"
    );

    // Nobody calls Wefax's with a Wefax receiver: without the qualifier
    // check it would gain the typed callers, without the typed-only rule
    // it would gain the untyped one.
    let callers = db
        .find_indirect_callers("Wefax::process_afc", &git_sha)
        .await
        .unwrap();
    assert!(callers.is_empty(), "{callers:?}");
}

#[tokio::test]
async fn a_trait_site_answers_once() {
    let (_dir, db, git_sha) = index_fixture().await;

    // ruser already answers through the trait row; the typed join must
    // not add a second row for the same site.
    let callers = db.find_indirect_callers("tm", &git_sha).await.unwrap();
    let names: Vec<_> = callers.iter().map(|c| c.caller_name.as_str()).collect();
    assert_eq!(names, vec!["ruser"], "{callers:?}");

    // The join runs on the halves rule: the stored trait-impl owner
    // addresses the receiver type, so the receiver meets its method.
    let defs = db
        .find_all_functions_git_aware("tm", &git_sha)
        .await
        .unwrap();
    let implementor = defs
        .iter()
        .find(|func| {
            func.qualifier
                .as_deref()
                .is_some_and(|q| q.contains(" as "))
        })
        .unwrap_or_else(|| panic!("no trait-impl owner stored: {defs:?}"));
    let qualifier = implementor.qualifier.as_deref().unwrap();
    assert!(
        qualifier.contains("S") && qualifier.contains("Tr"),
        "{qualifier:?} names neither the type nor the trait"
    );
}

#[tokio::test]
async fn an_inherent_rust_method_answers_through_the_receiver() {
    let (_dir, db, git_sha) = index_fixture().await;

    let callers = db.find_indirect_callers("S::im", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["ruser"], "{callers:?}");
}

#[tokio::test]
async fn forward_dispatch_joins_the_typed_site() {
    let (_dir, db, git_sha) = index_fixture().await;

    // driver names Widget::process through a typed receiver only: no
    // direct edge carries it, and the slot holds no row for it, so the
    // one row below is the receiver-type join's own.
    let resolved = db
        .resolve_dispatches_in(&["driver".to_string()], &git_sha)
        .await
        .unwrap();
    let rows = resolved.get("driver").expect("typed site joins nothing");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].member, "process", "{rows:?}");
    assert_eq!(rows[0].targets, vec!["Widget::process"], "{rows:?}");
    assert!(rows[0].typed_method, "{rows:?}");
}

#[tokio::test]
async fn forward_dispatch_pins_the_owner_and_spares_the_untyped() {
    let (_dir, db, git_sha) = index_fixture().await;

    // typed_user's receiver is Nav, while Script and Wefax define the
    // same member beside it: only Nav's definition joins.
    let resolved = db
        .resolve_dispatches_in(&["typed_user".to_string()], &git_sha)
        .await
        .unwrap();
    let rows = resolved
        .get("typed_user")
        .expect("typed site joins nothing");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].targets, vec!["Nav::process_afc"], "{rows:?}");

    // auto's type is unknown and T names no owner in the tree: a join
    // by member alone would hand both callers Nav's method.
    for caller in ["auto_user", "tmpl_user"] {
        let resolved = db
            .resolve_dispatches_in(&[caller.to_string()], &git_sha)
            .await
            .unwrap();
        assert!(!resolved.contains_key(caller), "{caller}: {resolved:?}");
    }
}

#[tokio::test]
async fn forward_dispatch_lists_the_rust_trait_and_inherent_targets() {
    let (_dir, db, git_sha) = index_fixture().await;

    // ruser's two sites take the typed path together: tm through the
    // trait impl's owner, im through the inherent one.
    let resolved = db
        .resolve_dispatches_in(&["ruser".to_string()], &git_sha)
        .await
        .unwrap();
    let rows = resolved.get("ruser").expect("typed sites join nothing");
    assert_eq!(rows.len(), 2, "{rows:?}");
    let inherent = rows
        .iter()
        .find(|row| row.member == "im")
        .expect("{rows:?}");
    assert_eq!(inherent.targets, vec!["shapes::S::im"], "{rows:?}");
    let through_trait = rows
        .iter()
        .find(|row| row.member == "tm")
        .expect("{rows:?}");
    assert_eq!(
        through_trait.targets,
        vec!["shapes::<S as Tr>::tm"],
        "{rows:?}"
    );
    assert!(rows.iter().all(|row| row.typed_method), "{rows:?}");
}

async fn forward_text(db: &DatabaseManager, name: &str, sha: &str) -> String {
    let mut out = Vec::new();
    semcode::callchain::show_callees_to_writer(db, name, &mut out, false, sha)
        .await
        .unwrap();
    plain(&String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn calls_lists_the_typed_target_under_dispatches() {
    let (_dir, db, git_sha) = index_fixture().await;

    // driver calls nothing by name: the definition below arrives only
    // through the Dispatches section.
    let text = forward_text(&db, "driver", &git_sha).await;
    assert!(text.contains("=== Dispatches ==="), "{text}");
    assert!(text.contains("Widget::process"), "{text}");
    assert!(!text.contains("doesn't call any other"), "{text}");

    let text = forward_text(&db, "ruser", &git_sha).await;
    assert!(text.contains("=== Dispatches ==="), "{text}");
    assert!(text.contains("shapes::S::im"), "{text}");
    assert!(text.contains("shapes::<S as Tr>::tm"), "{text}");
}

#[tokio::test]
async fn calls_of_an_untyped_only_caller_lists_no_dispatches() {
    let (_dir, db, git_sha) = index_fixture().await;

    // auto_user's only member site states no receiver type, so no row
    // joins it: the direct callee lists alone, with no section below.
    let text = forward_text(&db, "auto_user", &git_sha).await;
    assert!(text.contains("make_nav"), "{text}");
    assert!(!text.contains("Dispatches"), "{text}");
}

#[tokio::test]
async fn calls_of_a_qualified_method_lists_its_own_dispatches() {
    let (_dir, db, git_sha) = index_fixture().await;

    // Two owners define `open`, each through another part. Asked about one,
    // the answer is what that body calls: not nothing, and not the other's.
    for (name, reached, other) in [
        ("Door::open", "Hinge::turn", "Latch::lift"),
        ("Lid::open", "Latch::lift", "Hinge::turn"),
    ] {
        let text = forward_text(&db, name, &git_sha).await;
        assert!(text.contains(reached), "{name}: {text}");
        assert!(!text.contains(other), "{name}: {text}");
        assert!(!text.contains("doesn't call any other"), "{name}: {text}");
    }

    // Asked by the bare name, each definition is listed with its own.
    let text = forward_text(&db, "open", &git_sha).await;
    let (door, lid) = text.split_once("Lid::open at").expect(&text);
    assert!(door.contains("reaches Hinge::turn"), "{text}");
    assert!(!door.contains("Latch::lift"), "{text}");
    assert!(lid.contains("reaches Latch::lift"), "{text}");
    assert!(!text.contains("calls nothing"), "{text}");

    // The bare name is about every `open`, as before.
    let resolved = db
        .resolve_dispatches_in(&["open".to_string()], &git_sha)
        .await
        .unwrap();
    assert_eq!(resolved["open"].len(), 2, "{resolved:?}");
}

#[tokio::test]
async fn a_type_is_found_by_its_owner_and_name() {
    let (_dir, db, git_sha) = index_fixture().await;

    for (name, members) in [
        ("Key", vec!["cut", "teeth"]),
        ("car::Key", vec!["cut"]),
        ("house::Key", vec!["teeth"]),
        ("boat::Key", vec![]),
    ] {
        let types = db.find_types_git_aware(name, &git_sha).await.unwrap();
        let found: Vec<&str> = types
            .iter()
            .flat_map(|ty| &ty.members)
            .map(|field| field.name.as_str())
            .collect();
        assert_eq!(found, members, "{name}");
    }

    let mut out = Vec::new();
    semcode::search::query_type_or_typedef_to_writer(&db, "car::Key", &git_sha, &mut out)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("car::Key"), "{text}");
}
