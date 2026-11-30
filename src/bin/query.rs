// SPDX-License-Identifier: MIT OR Apache-2.0
mod query_impl;

use anyhow::Result;
use clap::Parser;
use rustyline::DefaultEditor;
use semcode::{process_database_path, DatabaseManager};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

use query_impl::commands::handle_command;
use semcode::display::print_welcome_message_with_model;

#[derive(Parser, Debug)]
#[command(name = "semcode")]
#[command(about = "Query the semantic code database", long_about = None)]
struct Args {
    /// Path to database directory or parent directory containing .semcode.db (default: search current directory)
    #[arg(short, long)]
    database: Option<String>,

    /// Path to the git repository for git-aware queries
    #[arg(long, env = "SEMCODE_GIT_REPO", default_value = ".")]
    git_repo: String,

    /// Path to local model directory (for semantic search)
    #[arg(long, value_name = "PATH")]
    model_path: Option<String>,

    /// Query code at a specific branch instead of current HEAD
    /// Example: --branch main
    #[arg(long, value_name = "BRANCH")]
    branch: Option<String>,

    /// Execute a query and exit (non-interactive mode)
    /// Example: -q "lore -f user@example.com -b keyword"
    #[arg(short = 'q', long = "query", value_name = "QUERY")]
    query: Option<String>,

    /// Parse a diff file and output per-hunk JSON with types, callers, and calls.
    /// Reads from stdin if no file is specified.
    #[arg(long, value_name = "FILE")]
    diffinfo: Option<Option<String>>,

    /// Control callstack depth for --diffinfo: UP/DOWN levels (e.g., 2/3).
    /// UP = how many caller levels, DOWN = how many callee levels.
    /// Default: 1/1 (direct callers and callees only).
    #[arg(long, value_name = "UP/DOWN", requires = "diffinfo")]
    depth: Option<String>,

    /// Disable working directory overlay (only query committed code)
    #[arg(long)]
    git_only: bool,

    /// Rebuild the index in place when it was written by an older semcode,
    /// instead of refusing. Reads the whole tree, which takes as long as
    /// indexing it did, and writes to the database.
    #[arg(long)]
    reindex_if_stale: bool,

    /// Additional repo-relative `#include` search root(s) for callgraph
    /// disambiguation (repeatable, e.g. `--include-path include --include-path include/uapi`)
    #[arg(long = "include-path", value_name = "DIR")]
    include_paths: Vec<String>,

    /// Explicit `#include` search profile (`default` = quoted relative only;
    /// `linux` = Linux Kbuild `arch/<arch>/include`, `include`, `include/uapi`)
    #[arg(
        long = "include-profile",
        value_name = "PROFILE",
        default_value = "default"
    )]
    include_profile: semcode::IncludeProfile,
}

/// What to do about an index written before this build.
///
/// Answering from it is the one thing not on the list. It holds whatever the
/// older extractor knew, so a query returns fewer callers, fewer
/// registrations, no receiver types — an answer shaped exactly like a real
/// one. Refusing costs a command; answering costs the reader's trust in every
/// answer they already acted on.
async fn refuse_or_rebuild_stale_index(
    db_manager: &Arc<DatabaseManager>,
    database_path: &str,
    git_repo: &str,
    rebuild: bool,
) -> Result<()> {
    if !db_manager.index_predates_reader().await? {
        return Ok(());
    }

    let written_by = db_manager.stored_schema_version().await?.unwrap_or(0);
    let current = semcode::SCHEMA_VERSION;

    if !rebuild {
        // The command has to be one the reader can paste, so the paths are
        // absolute: the database is often given relative to a directory the
        // reader is not standing in.
        let tree = std::fs::canonicalize(git_repo)
            .unwrap_or_else(|_| std::path::PathBuf::from(git_repo))
            .display()
            .to_string();
        let database = std::path::Path::new(database_path)
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok())
            .map(|parent| parent.display().to_string())
            .unwrap_or_else(|| tree.clone());

        anyhow::bail!(
            "{}",
            [
                format!(
                    "this index was written by an older semcode (version {written_by}; \
                     this build writes {current})."
                ),
                "It does not hold everything this build extracts, so answers from it would"
                    .to_string(),
                "be incomplete without saying so.".to_string(),
                String::new(),
                "Rebuild it with:".to_string(),
                String::new(),
                format!("    semcode-index -s {tree} -d {database}"),
                String::new(),
                "or pass --reindex-if-stale to rebuild it now.".to_string(),
            ]
            .join("\n")
        );
    }

    // Whichever tree the caller pointed at is the one that gets indexed, and
    // it need not be the one the index was built from. That is why this is
    // asked for rather than done by default.
    // Rebuild with the options the index records. An index too old to record
    // them gets the indexer's defaults, said out loud: rebuilding a `c,h`
    // index as `c,h,rs` is not what the reader asked for, and finding that
    // out from the output beats finding it out from a wrong answer later.
    let recorded = db_manager.recorded_index_options().await?;
    if recorded.is_none() {
        println!(
            "Index does not record how it was built; using defaults ({}, macros indexed)",
            semcode::file_extensions::default_extensions_string()
        );
    }
    let (extensions, no_macros) = stale_rebuild_options(recorded);

    println!(
        "Index was written by an older semcode: reading {git_repo} again \
         with extensions [{}]{}",
        extensions.join(","),
        if no_macros { ", macros skipped" } else { "" }
    );
    let repo = gix::discover(git_repo).map_err(|e| anyhow::anyhow!("not a git repository: {e}"))?;
    let head = repo.head_commit()?.id().to_string();

    semcode::git_range::process_git_tree(
        &std::path::PathBuf::from(git_repo),
        &head,
        &extensions,
        db_manager.clone(),
        no_macros,
        2,
        &[],
    )
    .await
}

/// Check if the current commit needs indexing and perform incremental indexing if needed
async fn index_current_commit_if_needed(
    db_manager: Arc<DatabaseManager>,
    git_repo: &str,
) -> Result<()> {
    // Get current git SHA
    let git_sha = match semcode::git::get_git_sha(git_repo)? {
        Some(sha) => sha,
        None => {
            info!("Not in a git repository, skipping auto-indexing");
            return Ok(());
        }
    };

    info!("Current commit: {}", git_sha);

    let repo_path = PathBuf::from(git_repo);

    // Quick check: look at files changed in the current commit.
    // One shared decision: run with the recorded options (or every
    // supported extension when the index records none); skip only when
    // an indexable change exists and all of it is indexed. An empty
    // change list still runs: the range walks HEAD's whole manifest, so
    // a tip with nothing new still picks up files a missed run left
    // behind. A metadata read error propagates: without readable
    // options the index cannot be trusted.
    let (extensions_vec, no_macros) =
        match semcode::git::get_changed_files(&repo_path, "HEAD~1", "HEAD") {
            Ok(changed_files) => {
                match semcode::git_range::startup_decision(&db_manager, &changed_files).await? {
                    semcode::git_range::StartupDecision::Skip => {
                        info!("Index already covers the current commit, skipping auto-indexing");
                        return Ok(());
                    }
                    semcode::git_range::StartupDecision::Run {
                        extensions,
                        no_macros,
                    } => {
                        info!("Indexing current commit...");
                        (extensions, no_macros)
                    }
                }
            }
            Err(e) => {
                // Failed to get changed files (might be initial commit, root commit, etc.)
                info!("Could not get changed files ({}), will check all files", e);
                semcode::git_range::incremental_options(&db_manager).await?
            }
        };

    // Index the current commit
    println!("Checking for files to index...");

    let git_range = format!("{}^..{}", git_sha, git_sha);

    match semcode::git_range::process_git_range(
        &repo_path,
        &git_range,
        &extensions_vec,
        db_manager.clone(),
        no_macros,
        4, // db_threads
        &[],
    )
    .await
    {
        Ok(_) => {
            println!("Indexing complete");
        }
        Err(e) => {
            // If git range processing fails (e.g., root commit with no parent), just warn
            tracing::warn!("Auto-indexing skipped: {}", e);
        }
    }

    Ok(())
}

/// Walk a chain index (caller or callee) up to `depth` levels from `start`.
/// Returns a flat JSON array when depth=1, or a nested array of arrays when depth>1.
/// Each level contains only newly-discovered functions (cycle-safe).
fn collect_chain_levels(
    start: &str,
    depth: usize,
    index: &std::collections::HashMap<String, Vec<String>>,
) -> serde_json::Value {
    if depth == 0 {
        return serde_json::json!([]);
    }

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    seen.insert(start.to_string());
    let mut current_names = vec![start.to_string()];
    let mut levels: Vec<Vec<String>> = Vec::new();

    for _ in 0..depth {
        let mut next_level = Vec::new();
        for name in &current_names {
            if let Some(related) = index.get(name) {
                for r in related {
                    if seen.insert(r.clone()) {
                        next_level.push(r.clone());
                    }
                }
            }
        }
        next_level.sort();
        next_level.dedup();
        if next_level.is_empty() {
            break;
        }
        levels.push(next_level.clone());
        current_names = next_level;
    }

    if depth == 1 {
        // Flat array for backwards compatibility
        serde_json::json!(levels.into_iter().next().unwrap_or_default())
    } else {
        serde_json::json!(levels)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Suppress ORT verbose logging
    std::env::set_var("ORT_LOG_LEVEL", "ERROR");

    // Note: model2vec-rs handles threading internally, no manual configuration needed

    // Initialize tracing with SEMCODE_DEBUG environment variable support
    semcode::logging::init_tracing();

    let args = Args::parse();

    // Process database path with search order: 1) -d flag, 2) current directory
    let database_path = process_database_path(args.database.as_deref(), None);

    info!("Connecting to database: {}", database_path);

    // Connect to database
    let db_manager = Arc::new(DatabaseManager::new(&database_path, args.git_repo.clone()).await?);
    db_manager.set_git_only(args.git_only);
    db_manager.set_include_search_paths(semcode::IncludeSearchConfig {
        extra_roots: args.include_paths.clone(),
        profile: args.include_profile,
    });

    // Ensure tables exist
    db_manager.create_tables().await?;

    refuse_or_rebuild_stale_index(
        &db_manager,
        &database_path,
        &args.git_repo,
        args.reindex_if_stale,
    )
    .await?;

    // Handle --diffinfo flag: process diff and exit
    if let Some(file_path) = args.diffinfo {
        // Parse --depth UP/DOWN (default: 1/1)
        let (up_depth, down_depth) = if let Some(ref depth_str) = args.depth {
            let parts: Vec<&str> = depth_str.split('/').collect();
            if parts.len() != 2 {
                eprintln!("Error: --depth must be in UP/DOWN format (e.g., 2/3)");
                std::process::exit(1);
            }
            let up: usize = parts[0].parse().unwrap_or_else(|_| {
                eprintln!("Error: invalid UP value in --depth: {}", parts[0]);
                std::process::exit(1);
            });
            let down: usize = parts[1].parse().unwrap_or_else(|_| {
                eprintln!("Error: invalid DOWN value in --depth: {}", parts[1]);
                std::process::exit(1);
            });
            (up, down)
        } else {
            (1, 1)
        };

        // Get git SHA
        let git_sha = semcode::git::get_git_sha(&args.git_repo)?
            .unwrap_or_else(|| "0000000000000000000000000000000000000000".to_string());

        // Read diff content
        let diff_content = if let Some(ref path) = file_path {
            // Resolve path (handle ~ expansion)
            let expanded_path = if let Some(stripped) = path.strip_prefix("~/") {
                if let Some(home_dir) = std::env::var_os("HOME") {
                    std::path::Path::new(&home_dir)
                        .join(stripped)
                        .to_string_lossy()
                        .to_string()
                } else {
                    path.to_string()
                }
            } else {
                path.to_string()
            };

            std::fs::read_to_string(&expanded_path)?
        } else {
            // Read from stdin
            let mut content = String::new();
            std::io::stdin().read_to_string(&mut content)?;
            content
        };

        // Parse the diff to extract all modified functions, types, macros
        let parse_result = semcode::diffdump::parse_unified_diff(&diff_content)?;

        // Generate git manifest ONCE for all lookups (fast)
        let git_manifest = db_manager.generate_git_manifest(&git_sha).await?;

        // Build caller index ONCE with one table scan (instead of N LIKE queries)
        // This maps callee -> [callers], used for walking UP the callstack
        let caller_index = db_manager
            .build_caller_index_with_manifest(&git_manifest)
            .await?;

        // Build callee index from the same data: caller -> [callees]
        // This is the reverse of caller_index, used for walking DOWN the callstack
        let callee_index = {
            let mut idx: std::collections::HashMap<String, Vec<String>> =
                std::collections::HashMap::new();
            for (callee, callers) in &caller_index {
                for caller in callers {
                    idx.entry(caller.clone()).or_default().push(callee.clone());
                }
            }
            idx
        };

        // Collect all modified functions with their info
        let mut functions_info = Vec::new();
        let mut sorted_functions: Vec<_> = parse_result.modified_functions.iter().collect();
        sorted_functions.sort();

        for func_name in sorted_functions {
            // Get types directly without fetching body (very fast)
            let types = db_manager
                .get_function_types_with_manifest(func_name, &git_manifest)
                .await
                .unwrap_or_default();

            // Walk UP the callstack to collect callers at each level
            let callers = collect_chain_levels(func_name, up_depth, &caller_index);

            // Get direct calls from the diff parsing and database
            let mut direct_calls: Vec<String> = parse_result
                .function_calls
                .get(func_name)
                .map(|set| {
                    let mut v: Vec<_> = set
                        .iter()
                        .filter(|call| *call != func_name) // Exclude self-references
                        .cloned()
                        .collect();
                    v.sort();
                    v
                })
                .unwrap_or_default();

            // Also try to get calls from database and merge
            let calls_from_db = db_manager
                .get_function_callees_with_manifest(func_name, &git_manifest)
                .await
                .unwrap_or_default();

            // Merge database calls into diff calls (avoiding duplicates)
            for call in calls_from_db {
                if !direct_calls.contains(&call) {
                    direct_calls.push(call);
                }
            }
            direct_calls.sort();

            // Walk DOWN the callstack using the callee index
            let calls = if down_depth <= 1 {
                serde_json::json!(direct_calls)
            } else {
                // Use direct_calls as level 1, then walk deeper via callee_index
                let mut levels: Vec<serde_json::Value> = Vec::new();
                let mut current_level = direct_calls.clone();
                let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
                seen.insert(func_name.to_string());

                for _ in 0..down_depth {
                    // Deduplicate against already-seen functions
                    current_level.retain(|f| seen.insert(f.clone()));
                    current_level.sort();
                    if current_level.is_empty() {
                        break;
                    }
                    levels.push(serde_json::json!(current_level));

                    // Collect the next level from callee_index
                    let mut next_level = Vec::new();
                    for f in &current_level {
                        if let Some(callees) = callee_index.get(f) {
                            for callee in callees {
                                if !next_level.contains(callee) {
                                    next_level.push(callee.clone());
                                }
                            }
                        }
                    }
                    current_level = next_level;
                }

                serde_json::json!(levels)
            };

            let mut func_info = serde_json::Map::new();
            func_info.insert("name".to_string(), serde_json::json!(func_name));
            func_info.insert("types".to_string(), serde_json::json!(types));
            func_info.insert("callers".to_string(), callers);
            func_info.insert("calls".to_string(), calls);
            functions_info.push(serde_json::Value::Object(func_info));
        }

        // Build output JSON
        let mut output = serde_json::Map::new();

        // Modified functions with database info
        output.insert(
            "modified_functions".to_string(),
            serde_json::json!(functions_info),
        );

        // Modified types (sorted)
        let mut sorted_types: Vec<_> = parse_result.modified_types.iter().collect();
        sorted_types.sort();
        output.insert(
            "modified_types".to_string(),
            serde_json::json!(sorted_types),
        );

        // Modified macros (sorted)
        let mut sorted_macros: Vec<_> = parse_result.modified_macros.iter().collect();
        sorted_macros.sort();
        output.insert(
            "modified_macros".to_string(),
            serde_json::json!(sorted_macros),
        );

        println!("{}", serde_json::to_string_pretty(&output)?);

        return Ok(());
    }

    // Handle -q/--query option: execute a single query and exit
    if let Some(query_str) = &args.query {
        // Parse the query string using shell-like parsing (handles quoted strings)
        let parts_owned = match shlex::split(query_str) {
            Some(parts) => parts,
            None => {
                eprintln!("Error: Invalid query syntax (unclosed quotes?)");
                std::process::exit(1);
            }
        };

        if parts_owned.is_empty() {
            eprintln!("Error: Empty query");
            std::process::exit(1);
        }

        // Convert to Vec<&str> for handle_command
        let parts: Vec<&str> = parts_owned.iter().map(|s| s.as_str()).collect();

        // Execute the command
        match handle_command(
            &parts,
            &db_manager,
            &args.git_repo,
            &args.model_path,
            &args.branch,
        )
        .await
        {
            Ok(_) => return Ok(()),
            Err(e) => {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
    }

    // Perform incremental indexing if needed
    if let Err(e) = index_current_commit_if_needed(db_manager.clone(), &args.git_repo).await {
        eprintln!("Warning: Auto-indexing failed: {}", e);
    }

    // Show available tables
    let tables = db_manager.list_tables().await?;

    // Print welcome message
    print_welcome_message_with_model(&database_path, &tables, args.model_path.as_deref());

    // Create readline editor
    let mut rl = DefaultEditor::new()?;

    loop {
        let readline = rl.readline("semcode> ");

        match readline {
            Ok(line) => {
                let line = line.trim();

                if line.is_empty() {
                    continue;
                }

                // Add to history
                let _ = rl.add_history_entry(line);

                // Parse command using shell-like parsing (handles quoted strings)
                let parts_owned = match shlex::split(line) {
                    Some(parts) => parts,
                    None => {
                        println!("Error: Invalid command syntax (unclosed quotes?)");
                        continue;
                    }
                };

                if parts_owned.is_empty() {
                    continue;
                }

                // Convert to Vec<&str> for handle_command
                let parts: Vec<&str> = parts_owned.iter().map(|s| s.as_str()).collect();

                // A new top-level command: let the working-copy overlay (if
                // one already exists) know it may be due for a freshness
                // check, so an edit made since the last command becomes
                // visible to whichever query in this one first needs it,
                // without re-checking on every workdir-consuming call this
                // single command makes internally.
                db_manager.note_repl_command();

                // Handle command and check if we should exit
                if handle_command(
                    &parts,
                    &db_manager,
                    &args.git_repo,
                    &args.model_path,
                    &args.branch,
                )
                .await?
                {
                    break;
                }
            }
            Err(rustyline::error::ReadlineError::Interrupted) => {
                println!("^C");
                continue;
            }
            Err(rustyline::error::ReadlineError::Eof) => {
                println!("^D");
                break;
            }
            Err(err) => {
                println!("Error: {err:?}");
                break;
            }
        }
    }

    Ok(())
}

/// Extensions for a stale rebuild: recorded options win when present —
/// an explicit opt-out stays opted out — and an index too old to record
/// them gets the indexer's current defaults, said out loud at the call
/// site. A recorded list never gains a new language on its own: an old
/// default-built index picks up `.S` through a fresh index, not a
/// rebuild, so the rebuild never answers a wider question than the build
/// the reader asked for.
fn stale_rebuild_options(recorded: Option<(Vec<String>, bool)>) -> (Vec<String>, bool) {
    recorded.unwrap_or_else(|| (semcode::file_extensions::default_extensions(), false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::env;

    #[tokio::test]
    async fn incremental_run_keeps_recorded_options() {
        // Recorded options win — extensions and the macro opt-out — and
        // only an index too old to record them gets every supported one.
        // Against the shared helper, through a real database.
        let dir = tempfile::tempdir().unwrap();
        let db = semcode::DatabaseManager::new(
            dir.path().join("t.db").to_str().unwrap(),
            dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();
        db.record_index_build(&["c".to_string()], true, false)
            .await
            .unwrap();
        assert_eq!(
            semcode::git_range::incremental_options(&db).await.unwrap(),
            (vec!["c".to_string()], true)
        );

        let fresh = semcode::DatabaseManager::new(
            dir.path().join("f.db").to_str().unwrap(),
            dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        fresh.create_tables().await.unwrap();
        let (extensions, no_macros) = semcode::git_range::incremental_options(&fresh)
            .await
            .unwrap();
        assert_eq!(extensions, semcode::file_extensions::supported_extensions());
        assert!(!no_macros);
    }

    #[test]
    fn stale_rebuild_keeps_recorded_extensions() {
        // Recorded options win — an explicit opt-out stays opted out,
        // and an old default-built index rebuilds as built, gaining no
        // new language on its own. Only an index too old to record them
        // gets the current defaults.
        let recorded = Some((vec!["c".to_string(), "h".to_string()], true));
        assert_eq!(
            stale_rebuild_options(recorded),
            (vec!["c".to_string(), "h".to_string()], true)
        );
        let (extensions, no_macros) = stale_rebuild_options(None);
        assert_eq!(extensions, semcode::file_extensions::default_extensions());
        assert!(!no_macros);
    }

    /// An opted-out file neither triggers a run nor feeds one: built
    /// for C only, a HEAD adding a `.S` file must leave it out of the
    /// index even when a C file in the same HEAD runs the indexer.
    #[tokio::test]
    async fn opted_out_file_neither_triggers_nor_feeds() {
        use std::process::Command;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let git = |args: &[&str]| {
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
        };
        git(&["init", "-q"]);
        std::fs::write(repo.join("a.c"), "int keep_fn(void)\n{\n\treturn 1;\n}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "v1"]);
        let sha1 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();
        semcode::git_range::process_git_tree(
            repo,
            &sha1,
            &["c".to_string()],
            db_manager.clone(),
            true,
            1,
            &[],
        )
        .await
        .unwrap();

        std::fs::create_dir_all(repo.join("drivers")).unwrap();
        std::fs::write(repo.join("b.c"), "int new_fn(void)\n{\n\treturn 2;\n}\n").unwrap();
        std::fs::write(
            repo.join("drivers/opt.S"),
            "ENTRY(optout_fn)\n\tjmp keep_fn\nEND(optout_fn)\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "v2 adds c and S"]);
        let sha2 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        index_current_commit_if_needed(db_manager.clone(), repo.to_str().unwrap())
            .await
            .unwrap();

        // The C file in the same HEAD ran the indexer...
        assert!(
            db_manager
                .find_function_git_aware("new_fn", &sha2)
                .await
                .unwrap()
                .is_some(),
            "new_fn must index"
        );
        // ...while the opted-out `.S` file fed it nothing.
        assert!(
            db_manager
                .find_function_git_aware("optout_fn", &sha2)
                .await
                .unwrap()
                .is_none(),
            "opted-out .S must stay out of the index"
        );
    }

    /// An empty HEAD over a fresh index still indexes: the range walks
    /// commit trees, not just the diff, so skipping on "no changes"
    /// would leave a fresh database empty.
    #[tokio::test]
    async fn empty_head_over_fresh_index_still_indexes() {
        use std::process::Command;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let git = |args: &[&str]| {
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
        };
        git(&["init", "-q"]);
        std::fs::write(repo.join("a.c"), "int keep_fn(void)\n{\n\treturn 1;\n}\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "v1"]);
        git(&["commit", "-q", "--allow-empty", "-m", "v2 empty"]);
        let sha = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();

        index_current_commit_if_needed(db_manager.clone(), repo.to_str().unwrap())
            .await
            .unwrap();

        assert!(
            db_manager
                .find_function_git_aware("keep_fn", &sha)
                .await
                .unwrap()
                .is_some(),
            "empty HEAD must not leave a fresh index empty"
        );
    }

    /// A rename-only HEAD through interactive startup: the destination
    /// indexes even though its blob did not change, and the trigger sees
    /// renames (the range API alone would not exercise either path).
    #[tokio::test]
    async fn rename_only_head_indexes_through_startup() {
        use std::process::Command;
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let git = |args: &[&str]| {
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
        };
        git(&["init", "-q"]);
        std::fs::write(
            repo.join("old.c"),
            "int moved_fn(void)\n{\n\treturn 1;\n}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "v1"]);
        let sha1 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        let db_manager = Arc::new(
            semcode::DatabaseManager::new(
                repo.join("t.db").to_str().unwrap(),
                repo.to_string_lossy().into_owned(),
            )
            .await
            .unwrap(),
        );
        db_manager.create_tables().await.unwrap();
        semcode::git_range::process_git_tree(
            repo,
            &sha1,
            &semcode::file_extensions::default_extensions(),
            db_manager.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();

        git(&["mv", "old.c", "new.c"]);
        git(&["commit", "-q", "-m", "v2 rename"]);
        let sha2 = semcode::git::get_git_sha(repo).unwrap().unwrap();

        index_current_commit_if_needed(db_manager.clone(), repo.to_str().unwrap())
            .await
            .unwrap();

        let blob = String::from_utf8(
            Command::new("git")
                .args(["rev-parse", &format!("{sha2}:new.c")])
                .current_dir(repo)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert!(
            db_manager
                .is_file_processed_at_path(&blob, "new.c")
                .await
                .unwrap(),
            "renamed destination must record as processed"
        );
        let found = db_manager
            .find_function_git_aware("moved_fn", &sha2)
            .await
            .unwrap()
            .expect("moved_fn must resolve at the new SHA");
        assert_eq!(found.file_path, "new.c");
    }

    // Combined into a single test so the three cases don't race on the
    // process-wide SEMCODE_GIT_REPO env var when cargo runs tests in parallel.
    #[test]
    fn test_git_repo_arg_env_default() {
        let key = "SEMCODE_GIT_REPO";

        env::set_var(key, "/tmp/test_repo");
        let args = Args::try_parse_from(["query"]).unwrap();
        assert_eq!(args.git_repo, "/tmp/test_repo");

        env::set_var(key, "/tmp/env_repo");
        let args = Args::try_parse_from(["query", "--git-repo", "/tmp/arg_repo"]).unwrap();
        assert_eq!(args.git_repo, "/tmp/arg_repo");

        env::remove_var(key);
        let args = Args::try_parse_from(["query"]).unwrap();
        assert_eq!(args.git_repo, ".");
    }
}
