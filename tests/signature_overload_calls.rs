// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Same-signature overloads: a site whose every argument the calling
// function proves joins the overload those types spell, while an
// unproven or inexact list keeps the count-only answer. The reverse
// answer lists only the callers of the definition it is about in
// both cases.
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

fn write_fixture(repo: &Path) {
    std::fs::write(
        repo.join("overload.cpp"),
        "struct Ov {\n\
         \tvoid p(int x) { (void)x; }\n\
         \tvoid p(double x) { (void)x; }\n\
         };\n\
         void ov_int()\n\
         {\n\
         \tOv o;\n\
         \to.p(1);\n\
         }\n\
         void ov_double()\n\
         {\n\
         \tOv o;\n\
         \to.p(1.5);\n\
         }\n\
         void ov_ident()\n\
         {\n\
         \tOv o;\n\
         \tint n = 1;\n\
         \to.p(n);\n\
         }\n\
         void ov_float()\n\
         {\n\
         \tOv o;\n\
         \to.p(1.5f);\n\
         }\n\
         void ov_unknown()\n\
         {\n\
         \tOv o;\n\
         \to.p(next());\n\
         }\n\
         struct Wp {\n\
         \tvoid p(double x) { (void)x; }\n\
         \tvoid p(int x) { (void)x; }\n\
         };\n\
         void wp_double()\n\
         {\n\
         \tWp w;\n\
         \tw.p(1.5);\n\
         }\n\
         void wp_int()\n\
         {\n\
         \tWp w;\n\
         \tw.p(1);\n\
         }\n\
         void wp_identd()\n\
         {\n\
         \tWp w;\n\
         \tdouble d = 1.5;\n\
         \tw.p(d);\n\
         }\n\
         void wp_identi()\n\
         {\n\
         \tWp w;\n\
         \tint n = 1;\n\
         \tw.p(n);\n\
         }\n\
         struct Q {\n\
         \tvoid q(int x) { (void)x; }\n\
         \tvoid q(const char *s) { (void)s; }\n\
         };\n\
         void q_num()\n\
         {\n\
         \tQ v;\n\
         \tv.q(1);\n\
         }\n\
         void q_str()\n\
         {\n\
         \tQ v;\n\
         \tv.q(\"s\");\n\
         }\n\
         struct Num {\n\
         \tint v;\n\
         };\n\
         struct Pp {\n\
         \tvoid p(Num *x) { (void)x; }\n\
         \tvoid p(Num x) { (void)x; }\n\
         };\n\
         void pp_ptr()\n\
         {\n\
         \tPp o;\n\
         \tNum *np = 0;\n\
         \to.p(np);\n\
         }\n\
         void pp_arr()\n\
         {\n\
         \tPp o;\n\
         \tNum arr[2];\n\
         \to.p(arr);\n\
         }\n\
         void pp_val()\n\
         {\n\
         \tPp o;\n\
         \tNum v;\n\
         \to.p(v);\n\
         }\n\
         struct Mf {\n\
         \tvoid p(int x) { (void)x; }\n\
         \tvoid p(double x) { (void)x; }\n\
         };\n\
         struct Holder {\n\
         \tint len;\n\
         \tvoid resize(double len);\n\
         \tvoid use();\n\
         };\n\
         void Holder::use()\n\
         {\n\
         \tMf m;\n\
         \tm.p(len);\n\
         }\n\
         enum E { en };\n\
         void proto_h(double en);\n\
         struct Ek {\n\
         \tvoid p(int x) { (void)x; }\n\
         \tvoid p(double x) { (void)x; }\n\
         };\n\
         void ek_enum()\n\
         {\n\
         \tEk k;\n\
         \tk.p(en);\n\
         }\n\
         enum E2 { en2 };\n\
         void proto_h2(double other);\n\
         struct Ek2 {\n\
         \tvoid p(int x) { (void)x; }\n\
         \tvoid p(double x) { (void)x; }\n\
         };\n\
         void ek2_enum()\n\
         {\n\
         \tEk2 k;\n\
         \tk.p(en2);\n\
         }\n\
         int lam;\n\
         struct Lb {\n\
         \tvoid p(int x) { (void)x; }\n\
         \tvoid p(double x) { (void)x; }\n\
         };\n\
         void lb_lambda()\n\
         {\n\
         \tLb o;\n\
         \tauto f = [](double lam) { (void)lam; };\n\
         \t(void)f;\n\
         \to.p(lam);\n\
         }\n\
         int bpv;\n\
         struct Bp {\n\
         \tvoid p(int x) { (void)x; }\n\
         \tvoid p(double x) { (void)x; }\n\
         };\n\
         void bp_block()\n\
         {\n\
         \tBp o;\n\
         \tvoid bproto(double bpv);\n\
         \to.p(bpv);\n\
         }\n\
         int lsv;\n\
         struct Ls {\n\
         \tvoid p(int x) { (void)x; }\n\
         \tvoid p(double x) { (void)x; }\n\
         };\n\
         void ls_local()\n\
         {\n\
         \tstruct L { void g(double lsv); };\n\
         \tLs o;\n\
         \to.p(lsv);\n\
         }\n\
         struct Lq {\n\
         \tvoid p(double x) { (void)x; }\n\
         \tvoid p(int x) { (void)x; }\n\
         };\n\
         void lq_shadow()\n\
         {\n\
         \tint z = 1;\n\
         \t(void)z;\n\
         \tauto f = [](double z) { Lq o; o.p(z); };\n\
         \t(void)f;\n\
         }\n\
         struct Lc {\n\
         \tvoid p(double x) { (void)x; }\n\
         \tvoid p(int x) { (void)x; }\n\
         };\n\
         void lc_outer()\n\
         {\n\
         \tint z = 1;\n\
         \t(void)z;\n\
         \tstruct L { void g(double z) { Lc o; o.p(z); } };\n\
         }\n\
         ",
    )
    .unwrap();
}

async fn index_fixture() -> (tempfile::TempDir, Arc<DatabaseManager>, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git_run(repo, &["init", "-q"]);
    write_fixture(repo);
    git_run(repo, &["add", "."]);
    git_run(repo, &["commit", "-q", "-m", "same-signature fixture"]);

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
        &["cpp".to_string()],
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
async fn int_first_overload_lists_only_its_typed_callers() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `1` and the declared `int n` both read `int`, so those sites join
    // the first overload; the `double` caller joins the second. The
    // `float` and unproven callers match no overload exactly, so they
    // keep the count answer and stay under this heading. Dropping the
    // type comparison rejoins every same-count site here, so this also
    // pins the arity-blind mutant.
    let callers = db.find_indirect_callers("Ov::p", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["ov_float", "ov_ident", "ov_int", "ov_unknown"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn double_first_overload_lists_only_its_typed_callers() {
    let (_dir, db, git_sha) = index_fixture().await;

    // The mirror order: `1.5` and the declared `double d` read `double`,
    // so the answer about the first overload lists only its own two
    // callers. The `int` literal and the declared `int n` read `int`
    // and join the second overload instead: if identifiers stayed
    // unproven, `wp_identi` would fall back under this heading.
    let callers = db.find_indirect_callers("Wp::p", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["wp_double", "wp_identd"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn string_literal_joins_the_decay_target() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `"s"` reads `const char *`, the decayed spelling the second
    // overload carries, so the answer about the first overload lists
    // only the `int` caller.
    let callers = db.find_indirect_callers("Q::q", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["q_num"], "{callers:?}");
}

#[tokio::test]
async fn resolved_but_inexact_argument_keeps_the_count_answer() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `1.5f` reads `float`, which neither overload spells, so the site
    // keeps the count answer and stays under the first heading. A join
    // that narrowed to nothing would list it nowhere.
    let callers = db.find_indirect_callers("Ov::p", &git_sha).await.unwrap();
    assert!(
        caller_names(&callers).contains(&"ov_float"),
        "inexact call fell out of the count answer: {callers:?}"
    );
}

#[tokio::test]
async fn unproven_argument_keeps_the_count_answer() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `next()` names nothing the file declares, so the site carries no
    // types and keeps the count answer under the first heading. A join
    // that narrowed on unknown types would list it nowhere.
    let callers = db.find_indirect_callers("Ov::p", &git_sha).await.unwrap();
    assert!(
        caller_names(&callers).contains(&"ov_unknown"),
        "unproven call fell out of the count answer: {callers:?}"
    );
}

#[tokio::test]
async fn pointer_and_array_arguments_keep_the_count_answer() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `Num *np` and `Num arr[2]` declare a pointer and an array, so the
    // calls prove nothing and keep the count answer under the first
    // heading. A lookup that read the pointee type would join both to
    // the second overload and list them nowhere here, while the bare
    // `Num v` still joins the second overload and stays out.
    let callers = db.find_indirect_callers("Pp::p", &git_sha).await.unwrap();
    assert_eq!(
        caller_names(&callers),
        vec!["pp_arr", "pp_ptr"],
        "{callers:?}"
    );
}

#[tokio::test]
async fn member_field_behind_a_prototype_parameter_keeps_the_count_answer() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `use` passes the member `int len`, which its own function never
    // declares; a file-scope prototype spells another `len` as `double`.
    // Reading that prototype type would join the call to the `p(double)`
    // overload and list `use` nowhere here. Leaving the name unproven
    // keeps the count answer, so `use` stays under the first heading.
    // A guard: it passes on the parent too, where every site takes the
    // count answer.
    let callers = db.find_indirect_callers("Mf::p", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["use"], "{callers:?}");
}

#[tokio::test]
async fn enum_constant_behind_a_prototype_parameter_keeps_the_count_answer() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `ek_enum` passes the enum constant `en`, which no function
    // declares; a file-scope prototype spells another `en` as `double`.
    // Reading that prototype type would join the call to the `p(double)`
    // overload and list `ek_enum` nowhere here, while the control
    // `ek2_enum` passes `en2`, whose prototype spells no competing
    // type, and stays either way. A guard: both pass on the parent
    // too, where every site takes the count answer.
    let callers = db.find_indirect_callers("Ek::p", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["ek_enum"], "{callers:?}");
    let callers = db.find_indirect_callers("Ek2::p", &git_sha).await.unwrap();
    assert_eq!(caller_names(&callers), vec!["ek2_enum"], "{callers:?}");
}

#[tokio::test]
async fn nested_parameter_lists_do_not_type_the_enclosing_call() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `lb_lambda` passes the global `int lam`, but a lambda parameter
    // spells another `lam` as `double`; `bp_block` hides its global
    // behind a block-scope prototype's parameter, and `ls_local`
    // behind a local class member's parameter. Reading those nested
    // lists would join each call to the `p(double)` overload and list
    // it nowhere here. Leaving nested scopes unproven keeps the count
    // answer, so each caller stays under the first heading. Guards:
    // all three fail where a nested parameter list types the call,
    // and pass on the parent too, where every site takes the count
    // answer.
    for (query, caller) in [
        ("Lb::p", "lb_lambda"),
        ("Bp::p", "bp_block"),
        ("Ls::p", "ls_local"),
    ] {
        let callers = db.find_indirect_callers(query, &git_sha).await.unwrap();
        assert_eq!(caller_names(&callers), vec![caller], "{query}: {callers:?}");
    }
}

#[tokio::test]
async fn shadowed_outer_local_reads_the_inner_scope() {
    let (_dir, db, git_sha) = index_fixture().await;

    // `lq_shadow` declares an outer `int z` a lambda parameter shadows
    // as `double`, and `lc_outer` an outer `int z` a local class
    // member's parameter shadows as `double`. The call inside the
    // nested scope reads the inner type and joins the `p(double)`
    // overload, so each caller stays under the first heading. Reading
    // the outermost scope instead would join the `p(int)` overload and
    // list the caller nowhere here. Guards: both fail where the site
    // reads the outermost scope, and pass on the parent too, where
    // every site takes the count answer.
    for (query, caller) in [("Lq::p", "lq_shadow"), ("Lc::p", "g")] {
        let callers = db.find_indirect_callers(query, &git_sha).await.unwrap();
        assert_eq!(caller_names(&callers), vec![caller], "{query}: {callers:?}");
    }
}
