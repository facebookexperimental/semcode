// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Python MRO method resolution at lookup: a tagged member call whose
// owner defines no such method walks the owner's MRO in order, and
// the first ancestor defining it wins. Anything dynamic on the way
// answers unknown and stays unknown; once the walk engages, the
// bare name never answers; hidden stays hidden.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::domain::{domain_of, Context};
use semcode::{git, CallEdge, CalleeResolution, CallerContext, DatabaseManager};

fn git_run(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(repo)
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
    std::fs::create_dir_all(repo.join("tools")).unwrap();
    std::fs::create_dir_all(repo.join("scripts")).unwrap();
    std::fs::create_dir_all(repo.join("pkg")).unwrap();
    std::fs::create_dir_all(repo.join("z")).unwrap();
    std::fs::create_dir_all(repo.join("a")).unwrap();
    std::fs::create_dir_all(repo.join("b")).unwrap();
    // Twin modules for the mapping tie: `mid.O` addresses both,
    // and neither file outranks the other.
    std::fs::write(
        repo.join("a/mid.py"),
        "class O:\n\x20   def m(self):\n\x20       return 'a'\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("b/mid.py"),
        "class O:\n\x20   def m(self):\n\x20       return 'b'\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("shapes.py"),
        "class Base:\n\
         \x20   def m(self):\n\
         \x20       return 'base'\n\
         \x20   def only_base(self):\n\
         \x20       return 1\n\
         class Child(Base):\n\
         \x20   def go_single(self):\n\
         \x20       return self.m()\n\
         class OverrideChild(Base):\n\
         \x20   def m(self):\n\
         \x20       return 'child'\n\
         \x20   def go_override(self):\n\
         \x20       return self.m()\n\
         class Alias:\n\
         \x20   def m(self):\n\
         \x20       return 'a'\n\
         class B1(Alias):\n\
         \x20   pass\n\
         class B2(Alias):\n\
         \x20   pass\n\
         class Gadget(B1, B2):\n\
         \x20   def go_diamond(self):\n\
         \x20       return self.m()\n\
         class E1:\n\
         \x20   def m(self):\n\
         \x20       return 'e1'\n\
         class E2:\n\
         \x20   def m(self):\n\
         \x20       return 'e2'\n\
         class DE(E2, E1):\n\
         \x20   def go_de(self):\n\
         \x20       return self.m()\n\
         class C4(Xabsent2, B1):\n\
         \x20   def go_4(self):\n\
         \x20       return self.m()\n\
         class O(pkg.mod.C):\n\
         \x20   def go_oc(self):\n\
         \x20       return self.m()\n\
         class TieUser(mid.O):\n\
         \x20   def go_tie(self):\n\
         \x20       return self.m()\n\
         class StaleTailed(B1, xfile.X):\n\
         \x20   def go_dx(self):\n\
         \x20       return self.m()\n\
         class AbsentFirst(B1, Yabsent):\n\
         \x20   def go_dy(self):\n\
         \x20       return self.m()\n\
         class Empty:\n\
         \x20   pass\n\
         class Heir(Empty):\n\
         \x20   def go_empty(self):\n\
         \x20       return self.gone()\n\
         class Orphan(Missing):\n\
         \x20   def go_orphan(self):\n\
         \x20       return self.m()\n\
         class Plain(object):\n\
         \x20   def go_plain(self):\n\
         \x20       return self.m()\n\
         class Twice:\n\
         \x20   def m(self):\n\
         \x20       return 1\n\
         \x20   def m(self):\n\
         \x20       return 2\n\
         class UsesTwice(Twice):\n\
         \x20   def go_twice(self):\n\
         \x20       return self.m()\n\
         class Xc:\n\
         \x20   def m(self):\n\
         \x20       return 'x'\n\
         class Yc:\n\
         \x20   def m(self):\n\
         \x20       return 'y'\n\
         class Ac(Xc, Yc):\n\
         \x20   pass\n\
         class Bc(Yc, Xc):\n\
         \x20   pass\n\
         class Cc(Ac, Bc):\n\
         \x20   def go_conflict(self):\n\
         \x20       return self.m()\n\
         class Outer:\n\
         \x20   class M:\n\
         \x20       def m(self):\n\
         \x20           return 'same'\n\
         \x20   class Other(M):\n\
         \x20       def go_nested(self):\n\
         \x20           return self.m()\n\
         import helper_mod\n\
         class UsesHelper:\n\
         \x20   def __init__(self):\n\
         \x20       self.h = helper_mod\n\
         \x20   def go_mod(self):\n\
         \x20       return self.h.do()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("other.py"),
        "class Missing:\n\
         \x20   def m(self):\n\
         \x20       return 'twin'\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("xfile.py"),
        "class X:\n\
         \x20   pass\n\
         class UsesX(X):\n\
         \x20   pass\n",
    )
    .unwrap();
    std::fs::write(repo.join("helper_mod.py"), "def do():\n\x20   return 1\n").unwrap();
    std::fs::write(repo.join("pkg/mod.py"), "class C:\n\x20   pass\n").unwrap();
    // Nested twin of `pkg.mod.C`: mapping-ineligible (not
    // module-level) but fetch-visible through suffix matching —
    // the corpus `tokenize.Untokenizer` shape.
    std::fs::write(
        repo.join("z/pkg.py"),
        "class mod:\n\
         \x20   class C:\n\
         \x20       def m(self):\n\
         \x20           return 'twin'\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tools/app.py"),
        "class App(impl.CrossBase):\n\
         \x20   def go_nv(self):\n\
         \x20       return self.m()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("scripts/impl.py"),
        "class CrossBase:\n\
         \x20   def m(self):\n\
         \x20       return 'cross'\n\
         class Sub(CrossBase):\n\
         \x20   def go_host(self):\n\
         \x20       return self.m()\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("native.cpp"),
        "namespace ns {\n\
         struct CppB { void m() {} };\n\
         struct CppC : public CppB {};\n\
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
    git_run(repo, &["commit", "-q", "-m", "python mro fixture"]);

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
    semcode::git_range::process_git_tree(
        repo,
        &sha,
        &["py".to_string(), "cpp".to_string()],
        db.clone(),
        false,
        1,
        &[],
    )
    .await
    .unwrap();
    (dir, db, sha)
}

async fn caller_ctx(
    db: &DatabaseManager,
    sha: &str,
    caller: &str,
    domain: Context,
) -> CallerContext {
    let func = db
        .find_function_git_aware(caller, sha)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no caller {caller}"));
    CallerContext::from_root(&func, domain)
}

async fn resolve(
    db: &DatabaseManager,
    sha: &str,
    caller: &str,
    edge: CallEdge,
    domain: Context,
) -> CalleeResolution {
    let ctx = caller_ctx(db, sha, caller, domain).await;
    db.resolve_direct_callee(&edge, &ctx, sha).await.unwrap()
}

fn resolved_primary(resolution: &CalleeResolution) -> (&str, Option<&str>) {
    match resolution {
        CalleeResolution::Resolved { primary, .. } => {
            (primary.name.as_str(), primary.qualifier.as_deref())
        }
        other => panic!("expected Resolved, got {other:?}"),
    }
}

/// Single inheritance: the call the child never defines reaches
/// the parent's method through the walk.
#[tokio::test]
async fn single_inheritance_resolves() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_single",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Child".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.Base")),
        "{resolution:?}"
    );
}

/// The child defining the method answers from the owner attempt;
/// the walk never runs.
#[tokio::test]
async fn child_override_wins() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_override",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.OverrideChild".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.OverrideChild")),
        "{resolution:?}"
    );
}

/// A good diamond linearizes depth-first: the shared ancestor
/// answers once.
#[tokio::test]
async fn diamond_order_resolves() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_diamond",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Gadget".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.Alias")),
        "{resolution:?}"
    );
}

/// Nobody on the MRO defines the member: exhausted, unknown.
#[tokio::test]
async fn member_nowhere_unknown() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_empty",
        CallEdge::Tagged {
            call: "gone".to_string(),
            owner: "shapes.Heir".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "{resolution:?}"
    );
}

/// An absent base stops the scan: `Missing` names no indexed class
/// (its same-named twin in `other.py` is not same-file
/// addressable), so nothing past it answers — not even the twin.
#[tokio::test]
async fn unknown_base_first_stops_scan() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_orphan",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Orphan".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "twin must not answer: {resolution:?}"
    );
}

/// An explicit `object` base ends the hierarchy: unknown, with the
/// bare spelling suppressed (at base it would answer `Alias.m`).
#[tokio::test]
async fn object_base_stops_with_suppression() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_plain",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Plain".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "bare must not answer once engaged: {resolution:?}"
    );
}

/// A conflicting hierarchy (`Cc` over swapped orders) abandons the
/// walk: any order is wrong, so no decoy answers.
#[tokio::test]
async fn conflicting_hierarchy_unknown() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_conflict",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Cc".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "conflict must abandon, decoys silent: {resolution:?}"
    );
}

/// Two visible definers under one qualifier stay ambiguous: no
/// twin ever resolves alone.
#[tokio::test]
async fn visible_twin_suppression_ambiguous() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_twice",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.UsesTwice".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Ambiguous { .. }),
        "twin must not resolve: {resolution:?}"
    );
}

/// A nested same-file base answers from its scope: the enclosing
/// `Outer.M` wins without consulting foreign modules.
#[tokio::test]
async fn nested_same_file_base_resolves() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_nested",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Outer.Other".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.Outer.M")),
        "{resolution:?}"
    );
}

/// A module spelling is not a class: the edge falls through and
/// the bare member answers exactly as at base.
#[tokio::test]
async fn module_owner_falls_through() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_mod",
        CallEdge::Tagged {
            call: "do".to_string(),
            owner: "helper_mod".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("do", Some("helper_mod")),
        "bare must answer as at base: {resolution:?}"
    );
}

/// A subscripted owner strips to its class: `Child[T]` engages as
/// `Child`.
#[tokio::test]
async fn subscripted_owner_strips_and_resolves() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_single",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Child[T]".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.Base")),
        "{resolution:?}"
    );
}

/// A hidden true definer breaks `NotVisible`: the caller in
/// `tools/` cannot see `scripts/`, but the definition exists —
/// the `Any` control below proves it. If Python ever proves
/// single-domain, this pin still runs as documentation of the
/// hidden leg.
#[tokio::test]
async fn hidden_definer_breaks_not_visible() {
    let (_dir, db, sha) = index_fixture().await;
    let tools = Context::In(domain_of("tools/app.py"));
    let resolution = resolve(
        &db,
        &sha,
        "go_nv",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "tools.app.App".to_string(),
        },
        tools,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::NotVisible { .. }),
        "hidden must win, never continue: {resolution:?}"
    );
    // Control from inside the definer's own program: the same walk
    // resolves, proving the definition exists and only the domain
    // hides it. (`from_root` always pins the caller's own domain,
    // so the control needs its own caller on the scripts side.)
    let control = resolve(
        &db,
        &sha,
        "go_host",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "scripts.impl.Sub".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&control),
        ("m", Some("scripts.impl.CrossBase")),
        "control must resolve cross-program: {control:?}"
    );
}

/// C++ never engages: a namespaced class with base rows resolves
/// exactly as at base (owner miss, bare hit).
#[tokio::test]
async fn cpp_class_with_bases_not_engaged() {
    let (_dir, db, sha) = index_fixture().await;
    let func = db
        .find_function_git_aware("drive_cpp_fallback", &sha)
        .await
        .unwrap();
    assert!(func.is_none(), "fixture has no cpp caller; edge is manual");
    let ctx = CallerContext {
        caller_name: "drive_cpp".to_string(),
        caller_file: "native.cpp".to_string(),
        caller_line_start: 1,
        caller_line_end: 1,
        caller_is_macro: false,
        tu_file: None,
        domain: Context::Any,
        arch_explicitly_pinned: false,
    };
    let resolution = db
        .resolve_direct_callee(
            &CallEdge::Tagged {
                call: "m".to_string(),
                owner: "ns::CppC".to_string(),
            },
            &ctx,
            &sha,
        )
        .await
        .unwrap();
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("ns::CppB")),
        "C++ must resolve as at base: {resolution:?}"
    );
}

/// An absent base after a known subtree constrains nothing: `Yabsent`
/// names nothing, so the walk still reaches `Alias.m` through `B1`. The
/// pair with the pin below documents the expanded/unexpanded
/// boundary: absence is transparent, a refused expansion blocks.
#[tokio::test]
async fn absent_base_after_known_subtree_resolves() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_dy",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.AbsentFirst".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.Alias")),
        "{resolution:?}"
    );
}

/// A mapped base whose file this build never re-read blocks the
/// walk: `xfile.X` proves nothing about its parents, so `Alias.m`
/// past it stays unknown. The fresh-index control above resolves.
#[tokio::test]
async fn unexpanded_tail_stops_scan() {
    let (_dir, db, sha) = index_fixture().await;
    let mut records = db.get_all_processed_files().await.unwrap();
    let stale = records
        .iter_mut()
        .find(|record| record.file.ends_with("xfile.py"))
        .expect("xfile.py recorded");
    stale.extractor_version = stale
        .extractor_version
        .clone()
        .map(|version| version.replace("+da.3", "+da.2"));
    db.mark_files_processed(records).await.unwrap();
    let resolution = resolve(
        &db,
        &sha,
        "go_dx",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.StaleTailed".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "stale chain must block past itself: {resolution:?}"
    );
}

/// The same hierarchy on a fresh index reaches `Alias.m` through `B1`:
/// the forge above is what flips it, not the shape.
#[tokio::test]
async fn cross_file_base_resolves_when_current() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_dx",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.StaleTailed".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.Alias")),
        "{resolution:?}"
    );
}

/// The owner split falls on the last dot outside brackets: a
/// subscripted leaf survives whole for the later strip.
#[test]
fn split_python_owner_respects_brackets() {
    use semcode::{split_python_owner, strip_subscript_head};
    assert_eq!(
        split_python_owner("pkg.mod.C[T]"),
        Some(("pkg.mod", "C[T]"))
    );
    assert_eq!(split_python_owner("pkg.mod.C"), Some(("pkg.mod", "C")));
    assert_eq!(split_python_owner("C"), None);
    assert_eq!(split_python_owner("pkg.C[T"), None);
    assert_eq!(strip_subscript_head("Base[T]"), Some("Base"));
    assert_eq!(strip_subscript_head("mod.Base[T]"), Some("mod.Base"));
    assert_eq!(strip_subscript_head("C[A[B]]"), Some("C"));
    assert_eq!(strip_subscript_head("C[A][B]"), Some("C[A]"));
    assert_eq!(strip_subscript_head("C[A"), Some("C[A"));
    assert_eq!(strip_subscript_head("C]"), None);
    assert_eq!(strip_subscript_head("plain"), Some("plain"));
}

/// Clause order decides: the first base's method wins over the
/// second's, even against alphabetical order. An ordinal shuffle
/// would answer `E1.m`.
#[tokio::test]
async fn order_respects_clause() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_de",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.DE".to_string(),
        },
        Context::Any,
    )
    .await;
    assert_eq!(
        resolved_primary(&resolution),
        ("m", Some("shapes.E2")),
        "{resolution:?}"
    );
}

/// An absent FIRST base stops the scan even with a known subtree
/// behind it: `Xabsent2` is unexpanded-transparent in the merge,
/// but the scan never walks past it to `Alias.m`.
#[tokio::test]
async fn absent_first_base_with_known_subtree_stops() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_4",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.C4".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "scan must stop at the unknown: {resolution:?}"
    );
}

/// A suffix twin never answers: `z.pkg.mod.C.m` suffix-matches the
/// `pkg.mod.C::m` fetch, but only the exact qualifier defines —
/// and it defines nothing. The corpus `tokenize.Untokenizer`
/// pair is this shape.
#[tokio::test]
async fn suffix_twin_never_answers() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_oc",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.O".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "twin must not misprove: {resolution:?}"
    );
}

/// A stale owner falls through: the gate refuses, the attempts run
/// as at base, and the bare spelling answers ambiguously. The walk
/// never engages on a file this build never re-read.
#[tokio::test]
async fn stale_owner_falls_through_to_bare() {
    let (_dir, db, sha) = index_fixture().await;
    let mut records = db.get_all_processed_files().await.unwrap();
    let stale = records
        .iter_mut()
        .find(|record| record.file.ends_with("shapes.py"))
        .expect("shapes.py recorded");
    stale.extractor_version = stale
        .extractor_version
        .clone()
        .map(|version| version.replace("+da.3", "+da.2"));
    db.mark_files_processed(records).await.unwrap();
    let resolution = resolve(
        &db,
        &sha,
        "go_single",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Child".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Ambiguous { .. }),
        "bare must run as at base: {resolution:?}"
    );
}

/// Permuted rows for one child read opaque: planting a second
/// ordinaling over `Gadget` contradicts the extracted one, so the walk
/// abandons instead of picking an order. Same-bases-permuted
/// redefinitions collapse undetectably — a stated residual.
#[tokio::test]
async fn redefinition_permuted_opaque() {
    let (_dir, db, sha) = index_fixture().await;
    let hash = db
        .git_manifest_cached(&sha)
        .await
        .unwrap()
        .hash_of("shapes.py")
        .expect("shapes.py in manifest");
    db.insert_base_classes(vec![
        semcode::BaseClass {
            child: "shapes.Gadget".to_string(),
            base: "shapes.B2".to_string(),
            ordinal: Some(0),
            file_path: "shapes.py".to_string(),
            git_file_hash: hash.clone(),
        },
        semcode::BaseClass {
            child: "shapes.Gadget".to_string(),
            base: "shapes.Alias".to_string(),
            ordinal: Some(1),
            file_path: "shapes.py".to_string(),
            git_file_hash: hash,
        },
    ])
    .await
    .unwrap();
    let resolution = resolve(
        &db,
        &sha,
        "go_diamond",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.Gadget".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "contradicted rows must abandon: {resolution:?}"
    );
}

/// A cross-file mapping tie stops unknown: `mid.O` addresses two
/// module-level twins and neither outranks the other, so the walk
/// takes neither instead of picking a winner.
#[tokio::test]
async fn cross_file_tie_stops_unknown() {
    let (_dir, db, sha) = index_fixture().await;
    let resolution = resolve(
        &db,
        &sha,
        "go_tie",
        CallEdge::Tagged {
            call: "m".to_string(),
            owner: "shapes.TieUser".to_string(),
        },
        Context::Any,
    )
    .await;
    assert!(
        matches!(resolution, CalleeResolution::Unresolved),
        "tie must stop, not twin-answer: {resolution:?}"
    );
}
