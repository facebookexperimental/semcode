// SPDX-License-Identifier: MIT OR Apache-2.0
//
// `.h` is the header extension of C and C++ both. Every `.h` used to be read
// as C, so in a C++ tree a header function in a namespace, or one taking a
// reference, did not parse, and a lookup answered that it does not exist.
// A header is now read as C++ when its code uses C++, and as C otherwise: a
// C header whose names are C++ keywords (`new`, `this`, `class`) and whose
// C++ sits under `#ifdef __cplusplus` stays C, as before.
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use semcode::{git, header_extractor_version, DatabaseManager};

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
    // A C header, written to be included from C++ too: C++ keywords as names,
    // a typedef, inline asm, and the C++ only under `#ifdef __cplusplus`.
    std::fs::write(
        repo.join("shapes.h"),
        "#ifndef SHAPES_H\n\
         #define SHAPES_H\n\
         #ifdef __cplusplus\n\
         extern \"C\" {\n\
         #endif\n\
         typedef struct Box {\n\
         \tint w, h;\n\
         } Box;\n\
         struct class_entry {\n\
         \tconst char *class;\n\
         \tint new;\n\
         };\n\
         static inline int box_cmp(const Box *a, const Box *b)\n\
         {\n\
         \treturn a->w * a->h - b->w * b->h;\n\
         }\n\
         static inline struct class_entry *find_class(struct class_entry *new, int n)\n\
         {\n\
         \tstruct class_entry *this = new;\n\
         \tasm volatile(\"\" ::: \"memory\");\n\
         \treturn this + n;\n\
         }\n\
         #ifdef __cplusplus\n\
         }\n\
         namespace shapes {\n\
         inline int cmp(const Box &a, const Box &b) { return box_cmp(&a, &b); }\n\
         }\n\
         #endif\n\
         #endif\n",
    )
    .unwrap();
    // A C++ header, shaped like the one that was missed: a namespace, and
    // functions taking a const reference and a default argument.
    std::fs::write(
        repo.join("geom.h"),
        "#pragma once\n\
         #include \"shapes.h\"\n\
         namespace geom {\n\
         typedef int (*AreaFn)(const Box &b);\n\
         using Scale = int;\n\
         inline int area(const Box &b, int scale = 1)\n\
         {\n\
         \treturn b.w * b.h * scale;\n\
         }\n\
         inline int perimeter(const Box &b)\n\
         {\n\
         \treturn 2 * (b.w + b.h);\n\
         }\n\
         inline int footprint(const Box &b)\n\
         {\n\
         \treturn area(b) + perimeter(b);\n\
         }\n\
         }  // namespace geom\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("shapes.c"),
        "#include \"shapes.h\"\n\
         int shape_order(const Box *a, const Box *b)\n\
         {\n\
         \treturn box_cmp(a, b);\n\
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
    git_run(repo, &["commit", "-q", "-m", "c and c++ headers"]);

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
    let extensions = vec!["c".to_string(), "h".to_string()];
    semcode::git_range::process_git_tree(repo, &git_sha, &extensions, db.clone(), false, 1, &[])
        .await
        .unwrap();
    (dir, db, git_sha)
}

#[tokio::test]
async fn functions_in_a_cpp_header_are_found_with_their_calls() {
    let (_dir, db, sha) = index_fixture().await;
    for name in ["area", "perimeter", "footprint"] {
        let found = db
            .find_function_git_aware(name, &sha)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{name} not indexed"));
        assert_eq!(found.file_path, "geom.h", "{name}");
    }

    let mut callers = db
        .get_function_callers_git_aware("area", &sha)
        .await
        .unwrap();
    callers.sort();
    assert_eq!(callers, ["footprint"]);

    let mut out = Vec::new();
    semcode::callchain::show_callees_to_writer(&db, "footprint", &mut out, false, &sha)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("area"), "{text}");
    assert!(text.contains("perimeter"), "{text}");
}

#[tokio::test]
async fn typedefs_and_aliases_in_a_cpp_header_answer_type() {
    // A header read as C++ keeps the typedefs a C reading found, and its
    // `using` aliases are typedefs too.
    let (_dir, db, sha) = index_fixture().await;
    for name in ["AreaFn", "Scale"] {
        let typedef = db.find_typedef_git_aware(name, &sha).await.unwrap();
        assert!(
            typedef.as_ref().is_some_and(|t| t.file_path == "geom.h"),
            "{name}: {typedef:?}"
        );
        let mut out = Vec::new();
        semcode::search::query_type_or_typedef_to_writer(&db, name, &sha, &mut out)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("geom.h"), "{text}");
        assert!(!text.contains("No type or typedef"), "{text}");
    }
}

#[tokio::test]
async fn a_c_header_with_cpp_keywords_for_names_stays_c() {
    let (_dir, db, sha) = index_fixture().await;
    for name in ["box_cmp", "find_class"] {
        let found = db
            .find_function_git_aware(name, &sha)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{name} not indexed"));
        assert_eq!(found.file_path, "shapes.h", "{name}");
    }
    let callers = db
        .get_function_callers_git_aware("box_cmp", &sha)
        .await
        .unwrap();
    assert!(callers.iter().any(|c| c == "shape_order"), "{callers:?}");

    // Typedefs are read on the C path: the header did not move to C++.
    let typedef = db.find_typedef_git_aware("Box", &sha).await.unwrap();
    assert!(
        typedef.as_ref().is_some_and(|t| t.file_path == "shapes.h"),
        "{typedef:?}"
    );
}

#[tokio::test]
async fn every_header_records_the_header_rule_version() {
    // Which grammar read a header depends on its text, which the staleness
    // checks do not read: both headers record the one header version, and
    // the index is current.
    let (_dir, db, _sha) = index_fixture().await;
    let current = db.processed_by_this_extractor().await.unwrap();
    for file in ["shapes.h", "geom.h", "shapes.c"] {
        assert!(
            current.iter().any(|(_, path)| path == file),
            "{file} not current: {current:?}"
        );
    }
    assert!(!db.index_predates_reader().await.unwrap());
    assert!(header_extractor_version().contains("+h."));
}

#[test]
fn a_header_is_cpp_when_its_code_is() {
    use semcode::Language;
    let read = |text: &str| Language::from_source(Path::new("x.h"), text, false);
    assert_eq!(read("namespace a { int f(void); }\n"), Some(Language::Cpp));
    assert_eq!(read("int f(const T &x);\n"), Some(Language::Cpp));
    assert_eq!(read("int f(int new, int class);\n"), Some(Language::C));
    assert_eq!(
        read("#ifdef __cplusplus\nnamespace a {}\n#endif\n"),
        Some(Language::C)
    );
    // The text decides for `.h` only, and every header is C++ when the index
    // says so.
    let cpp_text = "namespace a {}\n";
    assert_eq!(
        Language::from_source(Path::new("x.c"), cpp_text, false),
        Some(Language::C)
    );
    assert_eq!(
        Language::from_source(Path::new("x.hpp"), "int f(int new);\n", false),
        Some(Language::Cpp)
    );
    assert_eq!(
        Language::from_source(Path::new("x.h"), "int f(int x);\n", true),
        Some(Language::Cpp)
    );
}
