// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::git::walk_tree_at_commit_with_repo;
use crate::indexer::{
    counted_problem, join_failed, list_shas_in_range, plural, process_commits_pipeline, recv_shared,
};
use crate::types::{ArgumentFunction, GlobalVariable};
use crate::{
    DatabaseManager, DispatchSite, FunctionInfo, GitFileEntry, GitFileManifestEntry,
    ProcessedFileRecord, Registration, TreeSitterAnalyzer, TypeInfo,
};
use anyhow::Result;
use dashmap::DashSet;
use indicatif::{ProgressBar, ProgressStyle};
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, PoisonError};
use std::thread;
use tracing::{error, info};

struct GitFileTuple {
    file_path: PathBuf,
    file_sha: String,
    object_id: gix::ObjectId,
    /// The commit this file was read from. Recorded with the file, because it
    /// is the only place that knows: a range run reads many commits, and a
    /// row cannot say which tree it belongs to afterwards.
    commit_sha: String,
}

/// Results from processing git file tuples (for database insertion batches)
#[derive(Debug, Default, Clone)]
struct GitTupleResults {
    functions: Vec<FunctionInfo>,
    types: Vec<TypeInfo>,
    dispatch_sites: Vec<DispatchSite>,
    data_accesses: Vec<crate::types::DataAccess>,
    registrations: Vec<Registration>,
    argument_functions: Vec<ArgumentFunction>,
    unresolved_edges: Vec<crate::types::UnresolvedEdge>,
    globals: Vec<GlobalVariable>,
    file_includes: Vec<crate::types::FileInclude>,
    base_classes: Vec<crate::types::BaseClass>,
    python_reexports: Vec<crate::types::PythonReexport>,
    python_class_attrs: Vec<crate::types::PythonClassAttr>,
    processed_files: Vec<ProcessedFileRecord>,
    files_processed: usize,
}

impl GitTupleResults {
    fn merge(&mut self, other: GitTupleResults) {
        // Destructured, not field-by-field: a new fact table that nobody
        // extends here is data silently dropped, so it must fail to compile.
        let GitTupleResults {
            functions,
            types,
            dispatch_sites,
            data_accesses,
            registrations,
            argument_functions,
            unresolved_edges,
            globals,
            file_includes,
            base_classes,
            python_reexports,
            python_class_attrs,
            processed_files,
            files_processed,
        } = other;
        self.functions.extend(functions);
        self.types.extend(types);
        self.dispatch_sites.extend(dispatch_sites);
        self.data_accesses.extend(data_accesses);
        self.registrations.extend(registrations);
        self.argument_functions.extend(argument_functions);
        self.unresolved_edges.extend(unresolved_edges);
        self.globals.extend(globals);
        self.file_includes.extend(file_includes);
        self.base_classes.extend(base_classes);
        self.python_reexports.extend(python_reexports);
        self.python_class_attrs.extend(python_class_attrs);
        self.processed_files.extend(processed_files);
        self.files_processed += files_processed;
    }
}

/// Context for tuple worker threads
struct TupleWorkerContext {
    worker_id: usize,
    shared_tuple_rx: Arc<std::sync::Mutex<mpsc::Receiver<GitFileTuple>>>,
    result_tx: mpsc::SyncSender<GitTupleResults>,
    /// The pipeline's one object store, shared with its generators and
    /// every other worker (see `stream_git_file_tuples_batch`).
    repo: gix::ThreadSafeRepository,
    source_root: PathBuf,
    no_macros: bool,
    processed_count: Arc<AtomicUsize>,
    batches_sent: Arc<AtomicUsize>,
    /// Files this run could not read, so the run fails instead of marking
    /// the branch current without them.
    unread_files: Arc<AtomicUsize>,
    accumulate_lock: Arc<std::sync::Mutex<()>>,
}

/// Configuration for streaming git tuples processing
struct StreamingConfig {
    repo_path: PathBuf,
    git_range: String,
    extensions: Vec<String>,
    source_root: PathBuf,
    /// Repo-relative path prefixes bounding enumeration. Empty = whole tree.
    scope_prefixes: Vec<String>,
    no_macros: bool,
    processed_files: Arc<HashSet<(String, String)>>,
    num_workers: usize,
    db_manager: Arc<DatabaseManager>,
    num_inserters: usize,
}

/// Generator send counts, shared across the range pipeline's generator
/// threads and read back into the run stats at join time.
#[derive(Clone, Default)]
struct SendCounters {
    sent: Arc<AtomicUsize>,
    filtered_processed: Arc<AtomicUsize>,
    filtered_sent: Arc<AtomicUsize>,
}

/// Depth of the extract-to-insert result channel, shared by both streaming
/// pipelines below. Each queued batch parks full function bodies for its
/// whole file window, so the depth is fixed instead of scaling with the
/// extractor count. A blocked worker still holds the finished batch it
/// cannot send, so the depth bounds only the queue: with W workers, a depth
/// of two and two inserters, up to W + 2 + 2 body-heavy batches sit in
/// flight at once.
const RESULT_CHANNEL_DEPTH: usize = 2;

/// Most tuple workers a range or tree run starts. A worker parses its
/// batch on the whole rayon pool, so a few workers keep every CPU busy;
/// more only add finished batches waiting on the result channel.
const MAX_TUPLE_WORKERS: usize = 8;

/// Tuple workers for a range or tree run on a host with `cpus` CPUs.
fn tuple_workers(cpus: usize) -> usize {
    cpus.clamp(1, MAX_TUPLE_WORKERS)
}

/// Statistics from processing git file tuples (lightweight, no accumulated data)
#[derive(Debug, Default, Clone)]
struct GitTupleStats {
    files_processed: usize,
    functions_count: usize,
    types_count: usize,
    /// Batches whose facts or mark were not all stored, counting the batch
    /// a panicked inserter held, and the files they left unmarked.
    failed_batches: usize,
    failed_files: usize,
    /// Files a worker could not read.
    unread_files: usize,
    /// Generators that failed or panicked and workers that stopped early or
    /// panicked. Either leaves files nobody counted unread.
    failed_threads: usize,
    /// Files the generators handed to workers, and files they skipped as
    /// already processed or already sent. Surfaced so a rerun can assert
    /// it sent nothing.
    sent_files: usize,
    filtered_already_processed: usize,
    filtered_already_sent: usize,
}

impl GitTupleStats {
    /// The run's error if any file was not read or stored. The run otherwise
    /// looks complete -- the branch would be marked current -- and only a
    /// later run over the same files reads them again.
    fn incomplete_error(&self) -> Result<()> {
        match self.incomplete_summary() {
            Some(summary) => anyhow::bail!("{summary}; indexing again reads them"),
            None => Ok(()),
        }
    }

    /// What the run left undone, for the summary and the error, or `None`
    /// when it finished.
    fn incomplete_summary(&self) -> Option<String> {
        let mut problems: Vec<_> = [
            counted_problem(
                self.failed_threads,
                "pipeline thread",
                "pipeline threads",
                "failed",
            ),
            counted_problem(self.unread_files, "file", "files", "could not be read"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if self.failed_batches > 0 {
            problems.push(format!(
                "{} ({}) {} not stored",
                plural(self.failed_batches, "batch", "batches"),
                plural(self.failed_files, "file", "files"),
                if self.failed_batches == 1 {
                    "was"
                } else {
                    "were"
                }
            ));
        }
        (!problems.is_empty()).then(|| problems.join(", "))
    }
}

/// A repo-relative path prefix bounding enumeration scope.
///
/// Returns `Ok(None)` when the directory is the repo root itself (no bound
/// needed) and `Err(())` when an absolute path lies outside the repository.
/// Relative paths resolve against the repo root. Matching is by whole path
/// segment (trailing `/` enforced), so `kernel` never matches `kernel-foo`.
fn as_prefix(workdir: &std::path::Path, dir: &std::path::Path) -> Result<Option<String>, ()> {
    let rel = if dir.is_absolute() {
        dir.strip_prefix(workdir).map_err(|_| ())?
    } else {
        dir
    };
    let mut s = rel.to_string_lossy().replace('\\', "/");
    s = s.trim_matches('/').to_string();
    if s.is_empty() || s == "." {
        return Ok(None);
    }
    s.push('/');
    Ok(Some(s))
}

/// Repo-relative path prefixes bounding enumeration scope.
///
/// A source directory below the repo root contributes its own prefix; each
/// `--include` dir contributes one more. An empty result means the whole
/// tree is in scope.
fn scope_prefixes(
    workdir: &std::path::Path,
    source_root: &std::path::Path,
    includes: &[std::path::PathBuf],
) -> Vec<String> {
    let mut prefixes = Vec::new();
    if let Ok(Some(p)) = as_prefix(workdir, source_root) {
        prefixes.push(p);
    }
    for dir in includes {
        match as_prefix(workdir, dir) {
            Ok(Some(p)) => prefixes.push(p),
            Ok(None) => {}
            Err(()) => tracing::warn!(
                "Ignoring --include outside the repository: {}",
                dir.display()
            ),
        }
    }
    prefixes
}

/// True when the repo-relative path falls under any scope prefix.
/// No prefixes means the whole tree is in scope.
fn path_in_scope(relative_path: &str, prefixes: &[String]) -> bool {
    prefixes.is_empty() || prefixes.iter().any(|p| relative_path.starts_with(p))
}
/// Get manifest of files from a specific git commit with a reused repository reference
/// This version avoids repeated repository discovery for better performance
fn get_git_commit_manifest_with_repo(
    repo: &gix::Repository,
    git_sha: &str,
    extensions: &[String],
    scope_prefixes: &[String],
) -> Result<Vec<GitFileManifestEntry>> {
    let mut manifest = Vec::new();

    // Use shared tree traversal utility with extension filtering (with repo reuse)
    walk_tree_at_commit_with_repo(repo, git_sha, |relative_path, object_id| {
        // Skip files outside the requested scope (source subdir, --include dirs)
        if !path_in_scope(relative_path, scope_prefixes) {
            return Ok(());
        }
        // Check if file has one of the target extensions
        if let Some(ext) = std::path::Path::new(relative_path).extension() {
            if extensions.contains(&ext.to_string_lossy().to_string()) {
                manifest.push(GitFileManifestEntry {
                    relative_path: relative_path.into(),
                    object_id: *object_id,
                });
            }
        }
        Ok(())
    })?;

    Ok(manifest)
}

/// Load a specific file from git using its object ID and write to a temporary file
fn load_git_file_to_temp(
    repo: &gix::Repository,
    object_id: gix::ObjectId,
    file_stem: &str,
) -> Result<PathBuf> {
    let object = repo.find_object(object_id)?;
    let mut blob = object.try_into_blob()?;
    let blob_data = blob.take_data();

    // Create temp file with a meaningful prefix
    let temp_file = tempfile::Builder::new()
        .prefix(&format!("semcode_git_{file_stem}_"))
        .tempfile()?;

    // Write blob content to temp file
    let (mut temp_file, temp_path) = temp_file.keep()?;
    temp_file.write_all(&blob_data)?;
    temp_file.flush()?;

    Ok(temp_path)
}

/// Stream git file tuples to a channel from a subset of commits (producer)
///
/// `repo` is the pipeline's one object store, shared by every generator and
/// worker. Each store maps the pack files on its own, and `VmRSS` counts a
/// mapped page once per mapping, so a store per thread counts the
/// repository's packs once per thread.
#[allow(clippy::too_many_arguments)]
fn stream_git_file_tuples_batch(
    generator_id: usize,
    repo: gix::ThreadSafeRepository,
    commit_batch: Vec<String>,
    extensions: Vec<String>,
    tuple_tx: mpsc::Sender<GitFileTuple>,
    processed_files: Arc<HashSet<(String, String)>>,
    sent_in_this_run: Arc<DashSet<(String, String)>>,
    scope_prefixes: Vec<String>,
    send_counters: SendCounters,
) -> Result<()> {
    let repo = repo.to_thread_local();

    let mut total_files = 0;
    let mut sent_files = 0;
    let mut filtered_already_processed = 0;
    let mut filtered_already_sent = 0;

    for commit_sha in commit_batch.iter() {
        // Get all files from this commit using reused repo handle
        let manifest =
            get_git_commit_manifest_with_repo(&repo, commit_sha, &extensions, &scope_prefixes)?;

        for manifest_entry in manifest {
            let file_sha = manifest_entry.object_id.to_string();
            total_files += 1;

            // Filter out files already processed in database. The key is
            // (blob, path): analysis can read the path (the assembly arch
            // gate does), so a moved file re-analyzes even when its blob
            // did not change. Rows for the old path stay in the store,
            // but the manifest admits only the queried revision's (path,
            // hash) pairs, so they answer no query asked at a newer SHA.
            // One key serves both checks below: identical copies must
            // both read, or the loser's rows depend on enumeration
            // order — and queries match rows on (name, path, hash), so
            // one row per path is the correct state. A second identical
            // run writes nothing new: every pair records as processed.
            let pair_key = (
                file_sha.clone(),
                manifest_entry.relative_path.to_string_lossy().to_string(),
            );
            if processed_files.contains(&pair_key) {
                filtered_already_processed += 1;
                send_counters
                    .filtered_processed
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            // Filter out files already sent in this run (lock-free with DashSet).
            if !sent_in_this_run.insert(pair_key) {
                // File already sent by another generator
                filtered_already_sent += 1;
                send_counters.filtered_sent.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            let tuple = GitFileTuple {
                file_path: manifest_entry.relative_path.clone(),
                file_sha: file_sha.clone(),
                object_id: manifest_entry.object_id,
                commit_sha: commit_sha.to_string(),
            };

            // Send tuple to channel - if channel is closed, workers are done
            if tuple_tx.send(tuple).is_err() {
                break;
            }
            sent_files += 1;
            send_counters.sent.fetch_add(1, Ordering::Relaxed);
        }
    }

    tracing::info!(
        "Generator {} finished: {} total files, {} sent, {} filtered (already processed), {} filtered (duplicate)",
        generator_id,
        total_files,
        sent_files,
        filtered_already_processed,
        filtered_already_sent
    );

    Ok(())
}

// Mapping extraction functions removed - now using embedded calls/types columns

/// Process a single git file tuple and extract functions/types/macros (with repo reuse)
///
/// An error means the file could not be read -- its object is missing or the
/// temp copy failed -- and the run must fail so a later run reads it again.
/// `Ok(None)` is a file that was read but cannot be analyzed (an unsupported
/// extension, a failed parse): reading it again gives the same answer, so it
/// is skipped rather than failing every run.
fn process_git_file_tuple_with_repo(
    tuple: &GitFileTuple,
    repo: &gix::Repository,
    source_root: &std::path::Path,
    no_macros: bool,
) -> Result<Option<GitTupleResults>> {
    // Load git file content to temp file using the reused repo
    let file_stem = tuple
        .file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("gitfile");

    let temp_path = load_git_file_to_temp(repo, tuple.object_id, file_stem)?;

    // Create temp GitFileEntry for cleanup
    let git_file = GitFileEntry {
        relative_path: tuple.file_path.clone(),
        blob_id: tuple.file_sha.clone(),
        temp_file_path: temp_path,
    };

    // Read source code and analyze. A file that is not UTF-8 (a Latin-1
    // comment, say) is still source: decode it lossily rather than drop it.
    let source_bytes = std::fs::read(&git_file.temp_file_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read temp file {}: {}",
            git_file.temp_file_path.display(),
            e
        )
    })?;
    let source_code = String::from_utf8_lossy(&source_bytes);

    // Each thread needs its own TreeSitter analyzer
    let mut ts_analyzer = crate::measure!("analyzer_new", TreeSitterAnalyzer::new())
        .map_err(|e| anyhow::anyhow!("Failed to create TreeSitter analyzer: {}", e))?;

    let analysis_result = crate::measure!(
        "analyze_file",
        ts_analyzer.analyze_source_with_metadata(
            &source_code,
            &tuple.file_path,
            &tuple.file_sha,
            Some(source_root),
        )
    );

    // Cleanup temp file before checking results
    if let Err(e) = git_file.cleanup() {
        tracing::warn!(
            "Failed to cleanup temp file {}: {}",
            git_file.temp_file_path.display(),
            e
        );
    }

    // Check analysis results
    let analysis = match analysis_result {
        Ok(analysis) => analysis,
        Err(e) => {
            tracing::warn!("Skipping {}: {e:#}", tuple.file_path.display());
            return Ok(None);
        }
    };
    let (
        mut functions,
        types,
        dispatch_sites,
        data_accesses,
        registrations,
        argument_functions,
        unresolved_edges,
        globals,
        file_includes,
        base_classes,
        python_reexports,
        python_class_attrs,
    ) = (
        analysis.functions,
        analysis.types,
        analysis.dispatch_sites,
        analysis.data_accesses,
        analysis.registrations,
        analysis.argument_functions,
        analysis.unresolved_edges,
        analysis.globals,
        analysis.includes,
        analysis.base_classes,
        analysis.python_reexports,
        analysis.python_class_attrs,
    );
    let macros = analysis.macros;

    // Macros are now stored as functions - combine them
    if !no_macros {
        functions.extend(macros);
    }

    // Function-type and type-type mapping extraction removed - now using embedded columns
    // Call relationships are now embedded in function/macro JSON columns

    // Track this file as processed
    let processed_file_record = ProcessedFileRecord {
        file: tuple.file_path.to_string_lossy().to_string(),
        git_sha: Some(tuple.commit_sha.clone()),
        git_file_sha: tuple.file_sha.clone(),
        // The version of the language that read the file, so a grammar bump
        // re-reads only its language. Headers record the language they were
        // read as, which is what makes flipping the routing rescan them.
        extractor_version: Some(crate::extractor_version_for_file(
            &tuple.file_path,
            ts_analyzer.headers_as_cpp(),
        )),
    };

    let results = GitTupleResults {
        functions,
        types,
        dispatch_sites,
        data_accesses,
        registrations,
        argument_functions,
        unresolved_edges,
        globals,
        file_includes,
        base_classes,
        python_reexports,
        python_class_attrs,
        processed_files: vec![processed_file_record],
        files_processed: 1,
    };

    Ok(Some(results))
}

/// Worker function that processes tuples from a shared channel and sends batches to inserters
///
/// A file that fails to read is counted in `unread_files` and the worker
/// goes on. An error means the worker stopped early and the files it would
/// have read went uncounted, so the caller fails the run.
///
/// Both locks guard nothing a panic can leave half-written (`()` and a
/// receiver), so a lock poisoned by a panicked worker is taken anyway: that
/// panic already fails the run, and stopping here too would only count it
/// twice.
fn tuple_worker_shared(ctx: TupleWorkerContext) -> Result<()> {
    let thread_safe_repo = &ctx.repo;

    // Files per insert batch. Each batch holds full function bodies for
    // every file in its window (about 94 MB of bodies per 512-file batch),
    // so a smaller window bounds the transient peak behind the inserters.
    // Batching is a pipeline detail only -- dedup is per file and every
    // fact merge is idempotent -- so the smaller window cannot change
    // indexed output.
    const DB_BATCH_SIZE: usize = 512;

    loop {
        // Step 1: Acquire lock to ensure only one worker accumulates at a time
        let _guard = ctx
            .accumulate_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        // Step 2: Accumulate tuples until we have DB_BATCH_SIZE files
        let mut tuples_to_process = Vec::new();

        'accumulate: loop {
            // Keep accumulating until we have DB_BATCH_SIZE files
            if tuples_to_process.len() >= DB_BATCH_SIZE {
                break 'accumulate;
            }

            // Get next tuple with blocking receive
            // Blocking receive - wait for work
            let tuple = ctx
                .shared_tuple_rx
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv();

            match tuple {
                Ok(t) => {
                    tuples_to_process.push(t);
                }
                Err(_) => {
                    // Channel closed
                    if tuples_to_process.is_empty() {
                        // No files at all - exit worker
                        tracing::debug!(
                            "Worker {} exiting: channel closed, no files accumulated",
                            ctx.worker_id
                        );
                        return Ok(());
                    }
                    // Have some files - process them even if < DB_BATCH_SIZE
                    tracing::info!(
                        "Worker {} processing final batch: {} files (channel closed)",
                        ctx.worker_id,
                        tuples_to_process.len()
                    );
                    break 'accumulate;
                }
            }
        }

        // Step 3: Release lock so next worker can start accumulating
        drop(_guard);

        // Step 4: Process exactly DB_BATCH_SIZE files IN PARALLEL using rayon
        // Share the thread-safe repository across all Rayon threads
        let mut batch = GitTupleResults::default();
        let tuples_to_process_now: Vec<_> = tuples_to_process
            .drain(..DB_BATCH_SIZE.min(tuples_to_process.len()))
            .collect();

        // Process files in parallel using rayon with shared thread-safe repo
        // Each Rayon worker thread converts it to a thread-local handle once
        use rayon::prelude::*;

        let processed_count_clone = ctx.processed_count.clone();
        let results: Vec<Result<Option<GitTupleResults>>> = tuples_to_process_now
            .par_iter()
            .map_init(
                || {
                    // Initialize: convert thread-safe repo to thread-local once per Rayon worker thread
                    thread_safe_repo.to_thread_local()
                },
                |thread_local_repo, tuple| {
                    // Process each file using the thread-local repo handle
                    let result = process_git_file_tuple_with_repo(
                        tuple,
                        thread_local_repo,
                        &ctx.source_root,
                        ctx.no_macros,
                    );

                    // Update progress counter immediately after processing each file
                    if result.is_ok() {
                        processed_count_clone.fetch_add(1, Ordering::Relaxed);
                    }

                    result
                },
            )
            .collect();

        // Merge all successful results
        for result in results {
            match result {
                Ok(Some(tuple_result)) => {
                    batch.merge(tuple_result);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::error!("Worker {} failed to read file: {e:#}", ctx.worker_id);
                    ctx.unread_files.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // Step 3: Send the batch (always exactly DB_BATCH_SIZE files)
        if batch.files_processed > 0 {
            ctx.batches_sent.fetch_add(1, Ordering::Relaxed);
            ctx.result_tx.send(batch).map_err(|_| {
                anyhow::anyhow!(
                    "Worker {} failed to send batch (channel closed)",
                    ctx.worker_id
                )
            })?;
        }
    }
}

/// Insert one batch of facts, then mark its files processed.
///
/// Both streaming inserters commit through here, so exactly one place
/// decides when a file counts as read. The mark goes last, and only if
/// every fact table accepted its rows: a file marked processed is never
/// read again, so a mark written beside a failed insert is facts the index
/// silently lacks. Every fact store merges on its key, so leaving a
/// half-inserted batch unmarked heals where the next run re-reads the same
/// blob at the same path and the failure does not repeat: the merge then
/// completes what the failed run wrote. Three shapes escape that -- a blob
/// read at a new path, a failure that fails the same way every run, a run
/// whose input never contains the blob -- and those stay holes until the
/// run learns to retry per file. The run reports them as unstored files,
/// so they are not silent.
///
/// A failed mark is the same shape: the facts are in, the file is not
/// marked, the next run re-reads it and the merges change nothing.
///
/// Returns the run's count of stored batches, this one included, when
/// every fact table and the mark were stored, and `None` otherwise, so the
/// run can report the files it left unmarked instead of claiming success.
/// The caller runs the periodic optimization with that count.
async fn insert_batch_and_mark(
    db: &DatabaseManager,
    batch: GitTupleResults,
    inserter_id: usize,
    functions_counter: &AtomicUsize,
    types_counter: &AtomicUsize,
    batches_inserted_counter: &AtomicUsize,
) -> Option<usize> {
    let _perf = crate::perf_monitor::perf_guard("db_insert_batch");
    // Exhaustive: a new fact table must be inserted and checked here, not
    // silently left out of the batch the mark commits.
    let GitTupleResults {
        functions,
        types,
        dispatch_sites,
        data_accesses,
        registrations,
        argument_functions,
        unresolved_edges,
        globals,
        file_includes,
        base_classes,
        python_reexports,
        python_class_attrs,
        processed_files,
        files_processed: _,
    } = batch;
    let func_count = functions.len();
    let type_count = types.len();

    // Every fact table in parallel. processed_files is not among them: the
    // mark is the batch's commit record, and a commit record written beside
    // a failed insert is how a file gets skipped with its facts missing.
    let (
        func_result,
        type_result,
        dispatch_result,
        data_access_result,
        registration_result,
        argument_function_result,
        unresolved_edge_result,
        global_result,
        file_include_result,
        base_class_result,
        python_reexport_result,
        python_class_attr_result,
    ) = tokio::join!(
        async {
            if !functions.is_empty() {
                db.insert_functions(functions).await
            } else {
                Ok(())
            }
        },
        async {
            if !types.is_empty() {
                db.insert_types(types).await
            } else {
                Ok(())
            }
        },
        async {
            if !dispatch_sites.is_empty() {
                db.insert_dispatch_sites(dispatch_sites).await
            } else {
                Ok(())
            }
        },
        async {
            if !data_accesses.is_empty() {
                db.insert_data_accesses(data_accesses).await
            } else {
                Ok(())
            }
        },
        async {
            if !registrations.is_empty() {
                db.insert_registrations(registrations).await
            } else {
                Ok(())
            }
        },
        async {
            if !argument_functions.is_empty() {
                db.insert_argument_functions(argument_functions).await
            } else {
                Ok(())
            }
        },
        async {
            if !unresolved_edges.is_empty() {
                db.insert_unresolved_edges(unresolved_edges).await
            } else {
                Ok(())
            }
        },
        async {
            if !globals.is_empty() {
                db.insert_globals(globals).await
            } else {
                Ok(())
            }
        },
        async {
            if !file_includes.is_empty() {
                db.insert_file_includes(file_includes).await
            } else {
                Ok(())
            }
        },
        async {
            if !base_classes.is_empty() {
                db.insert_base_classes(base_classes).await
            } else {
                Ok(())
            }
        },
        async {
            if !python_reexports.is_empty() {
                db.insert_python_reexports(python_reexports).await
            } else {
                Ok(())
            }
        },
        async {
            if !python_class_attrs.is_empty() {
                db.insert_python_class_attrs(python_class_attrs).await
            } else {
                Ok(())
            }
        },
    );

    // Check results and update counters
    let mut insertion_successful = true;
    if let Err(e) = func_result {
        error!("Inserter {} failed to insert functions: {}", inserter_id, e);
        insertion_successful = false;
    } else {
        functions_counter.fetch_add(func_count, Ordering::Relaxed);
    }
    if let Err(e) = type_result {
        error!("Inserter {} failed to insert types: {}", inserter_id, e);
        insertion_successful = false;
    } else {
        types_counter.fetch_add(type_count, Ordering::Relaxed);
    }
    if let Err(e) = dispatch_result {
        error!(
            "Inserter {} failed to insert dispatch sites: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = data_access_result {
        error!(
            "Inserter {} failed to insert data accesses: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = registration_result {
        error!(
            "Inserter {} failed to insert registrations: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = argument_function_result {
        error!(
            "Inserter {} failed to insert argument functions: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = unresolved_edge_result {
        error!(
            "Inserter {} failed to insert unresolved edges: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = global_result {
        error!("Inserter {} failed to insert globals: {}", inserter_id, e);
        insertion_successful = false;
    }
    if let Err(e) = file_include_result {
        error!(
            "Inserter {} failed to insert file includes: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = base_class_result {
        error!(
            "Inserter {} failed to insert base classes: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = python_reexport_result {
        error!(
            "Inserter {} failed to insert Python re-exports: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }
    if let Err(e) = python_class_attr_result {
        error!(
            "Inserter {} failed to insert Python class attrs: {}",
            inserter_id, e
        );
        insertion_successful = false;
    }

    // Only a batch whose facts all landed may claim its files. A file left
    // unmarked is re-read next run; a file marked beside missing facts is
    // skipped with the hole in place.
    if insertion_successful && !processed_files.is_empty() {
        if let Err(e) = db.mark_files_processed(processed_files).await {
            error!(
                "Inserter {} failed to insert processed_files: {}",
                inserter_id, e
            );
            insertion_successful = false;
        }
    }
    // Note: not tracking processed_files_count in a counter since it's not displayed

    // Only increment batches_inserted if insertion was successful
    insertion_successful.then(|| batches_inserted_counter.fetch_add(1, Ordering::Relaxed) + 1)
}

/// Process git file tuples using streaming pipeline with database inserters
async fn process_git_tuples_streaming(config: StreamingConfig) -> Result<GitTupleStats> {
    use std::sync::Mutex;

    // First, get all commits in the range
    let repo = gix::discover(&config.repo_path)
        .map_err(|e| anyhow::anyhow!("Not in a git repository: {}", e))?;
    let commit_shas = list_shas_in_range(&repo, &config.git_range)?;

    // Handle empty commit range early - return empty stats
    if commit_shas.is_empty() {
        return Ok(GitTupleStats::default());
    }

    // Determine number of generator threads (up to 32, but not more than commits)
    let max_generators = std::cmp::min(num_cpus::get(), 32);
    let num_generators = std::cmp::min(max_generators, commit_shas.len()).max(1);

    // Split commits into chunks for each generator
    let chunk_size = commit_shas.len().div_ceil(num_generators);
    let commit_chunks: Vec<Vec<String>> = commit_shas
        .chunks(chunk_size)
        .map(|chunk| chunk.to_vec())
        .collect();

    // Create progress bar for file processing (indeterminate since we don't know total files)
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] Processing git commits: {pos} files processed - {msg}"
        ).unwrap()
        .progress_chars("⠁⠂⠄⡀⢀⠠⠐⠈ ")
    );
    pb.set_message(format!(
        "{} commits, {} generators, {} workers",
        commit_shas.len(),
        num_generators,
        config.num_workers
    ));

    // Create channels with backpressure
    let (tuple_tx, tuple_rx) = mpsc::channel::<GitFileTuple>();
    // Fixed small depth: each queued batch parks full function bodies, so the
    // channel must not grow with the worker count (see RESULT_CHANNEL_DEPTH).
    let (result_tx, result_rx) = mpsc::sync_channel::<GitTupleResults>(RESULT_CHANNEL_DEPTH);
    tracing::info!(
        "Result channel size: {} (fixed bound, {} workers)",
        RESULT_CHANNEL_DEPTH,
        config.num_workers
    );

    // Wrap receivers for shared access
    let shared_tuple_rx = Arc::new(Mutex::new(tuple_rx));
    let shared_result_rx = Arc::new(Mutex::new(result_rx));

    // Shared progress counters
    let processed_count = Arc::new(AtomicUsize::new(0));
    let inserted_functions = Arc::new(AtomicUsize::new(0));
    let inserted_types = Arc::new(AtomicUsize::new(0));
    let batches_sent = Arc::new(AtomicUsize::new(0));
    let batches_inserted = Arc::new(AtomicUsize::new(0));
    let failed_batches = Arc::new(AtomicUsize::new(0));
    let failed_files = Arc::new(AtomicUsize::new(0));
    let unread_files = Arc::new(AtomicUsize::new(0));

    // Shared deduplication set across all generators (lock-free)
    let sent_in_this_run = Arc::new(DashSet::new());

    // Shared send counts, read back into the run stats at join time.
    let send_counters = SendCounters::default();

    // Spawn progress updater thread
    let pb_clone = pb.clone();
    let processed_clone = processed_count.clone();
    let functions_clone = inserted_functions.clone();
    let types_clone = inserted_types.clone();
    let batches_sent_clone = batches_sent.clone();
    let batches_inserted_clone = batches_inserted.clone();
    let progress_thread = std::thread::spawn(move || {
        loop {
            let files = processed_clone.load(Ordering::Relaxed);
            let funcs = functions_clone.load(Ordering::Relaxed);
            let types = types_clone.load(Ordering::Relaxed);
            let sent = batches_sent_clone.load(Ordering::Relaxed);
            let inserted = batches_inserted_clone.load(Ordering::Relaxed);
            let pending = sent.saturating_sub(inserted);

            pb_clone.set_position(files as u64);
            pb_clone.set_message(format!(
                "{} funcs, {} types | {} batches pending",
                funcs, types, pending
            ));

            // Check if we should exit
            if pb_clone.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    });

    // One object store for every generator and worker of the pipeline.
    let repo = repo.into_sync();

    // Spawn generator threads
    let mut generator_handles = Vec::new();
    for (generator_id, commit_chunk) in commit_chunks.into_iter().enumerate() {
        let generator_repo = repo.clone();
        let generator_extensions = config.extensions.clone();
        let generator_tuple_tx = tuple_tx.clone();
        let generator_processed_files = config.processed_files.clone();
        let generator_sent_in_run = sent_in_this_run.clone();
        let generator_scope = config.scope_prefixes.clone();
        let generator_counters = send_counters.clone();

        let handle = thread::spawn(move || {
            stream_git_file_tuples_batch(
                generator_id,
                generator_repo,
                commit_chunk,
                generator_extensions,
                generator_tuple_tx,
                generator_processed_files,
                generator_sent_in_run,
                generator_scope,
                generator_counters,
            )
        });
        generator_handles.push(handle);
    }

    // Close the original tuple sender (generators have clones)
    drop(tuple_tx);

    // Use a mutex as a simple semaphore to control worker batch filling
    // Only one worker can accumulate files at a time to ensure sequential batches
    let accumulate_lock = Arc::new(std::sync::Mutex::new(()));

    // Spawn worker threads
    let mut worker_handles = Vec::new();
    for worker_id in 0..config.num_workers {
        let ctx = TupleWorkerContext {
            worker_id,
            shared_tuple_rx: shared_tuple_rx.clone(),
            result_tx: result_tx.clone(),
            repo: repo.clone(),
            source_root: config.source_root.clone(),
            no_macros: config.no_macros,
            processed_count: processed_count.clone(),
            batches_sent: batches_sent.clone(),
            unread_files: unread_files.clone(),
            accumulate_lock: accumulate_lock.clone(),
        };

        let handle = thread::spawn(move || tuple_worker_shared(ctx));
        worker_handles.push(handle);
    }

    // Close the original result sender (workers have clones)
    drop(result_tx);

    // Spawn database inserter tasks (configurable via --db-threads)
    let mut inserter_handles = Vec::new();

    // Shared flag to coordinate periodic optimization checks
    // Only one inserter should check at a time to avoid redundant checks
    let last_optimization_check = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));

    for inserter_id in 0..config.num_inserters {
        let db_manager_clone = Arc::clone(&config.db_manager);
        let result_rx_clone = shared_result_rx.clone();
        let functions_counter = inserted_functions.clone();
        let types_counter = inserted_types.clone();
        let batches_inserted_counter = batches_inserted.clone();
        let failed_batches_counter = failed_batches.clone();
        let failed_files_counter = failed_files.clone();
        let optimization_check_timer = last_optimization_check.clone();
        // Files of the batch this inserter is storing, so a panic that
        // loses the batch is counted with them.
        let in_flight_files = Arc::new(AtomicUsize::new(0));
        let in_flight = in_flight_files.clone();

        let handle = tokio::spawn(async move {
            loop {
                // Get next batch from shared receiver
                let batch = recv_shared(&result_rx_clone, |rx| rx.recv())
                    .await
                    .expect("inserter receiver lock poisoned");

                match batch {
                    Ok(batch) => {
                        let files = batch.processed_files.len();
                        in_flight.store(files, Ordering::Relaxed);
                        let stored = insert_batch_and_mark(
                            &db_manager_clone,
                            batch,
                            inserter_id,
                            &functions_counter,
                            &types_counter,
                            &batches_inserted_counter,
                        )
                        .await;
                        // Marked or failed: a panic from here on loses no
                        // batch.
                        in_flight.store(0, Ordering::Relaxed);
                        match stored {
                            Some(total_batches) => {
                                crate::indexer::check_and_optimize_if_needed(
                                    &db_manager_clone,
                                    inserter_id,
                                    total_batches,
                                    &optimization_check_timer,
                                )
                                .await;
                            }
                            None => {
                                failed_batches_counter.fetch_add(1, Ordering::Relaxed);
                                failed_files_counter.fetch_add(files, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(_) => break, // Channel closed, exit task
                }
            }
        });

        inserter_handles.push((handle, in_flight_files));
    }

    // Wait for all generators, then all workers, to complete
    let failed_threads =
        join_failed("Generator", generator_handles) + join_failed("Worker", worker_handles);

    // Wait for all inserter tasks to finish
    for (inserter_id, (handle, in_flight_files)) in inserter_handles.into_iter().enumerate() {
        if let Err(e) = handle.await {
            tracing::error!("Inserter {} task failed: {:?}", inserter_id, e);
            failed_batches.fetch_add(1, Ordering::Relaxed);
            failed_files.fetch_add(in_flight_files.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    // Collect final statistics
    let stats = GitTupleStats {
        files_processed: processed_count.load(Ordering::Relaxed),
        functions_count: inserted_functions.load(Ordering::Relaxed),
        types_count: inserted_types.load(Ordering::Relaxed),
        failed_batches: failed_batches.load(Ordering::Relaxed),
        failed_files: failed_files.load(Ordering::Relaxed),
        unread_files: unread_files.load(Ordering::Relaxed),
        failed_threads,
        sent_files: send_counters.sent.load(Ordering::Relaxed),
        filtered_already_processed: send_counters.filtered_processed.load(Ordering::Relaxed),
        filtered_already_sent: send_counters.filtered_sent.load(Ordering::Relaxed),
    };

    // Finish progress bar
    pb.finish_with_message(format!(
        "Complete: {} files, {} functions, {} types",
        stats.files_processed, stats.functions_count, stats.types_count
    ));
    progress_thread.join().unwrap();

    Ok(stats)
}

/// Configuration for streaming tree-based processing (single commit snapshot)
struct TreeStreamingConfig {
    repo_path: PathBuf,
    commit_sha: String,
    extensions: Vec<String>,
    source_root: PathBuf,
    /// Repo-relative path prefixes bounding enumeration. Empty = whole tree.
    scope_prefixes: Vec<String>,
    no_macros: bool,
    processed_files: Arc<HashSet<(String, String)>>,
    num_workers: usize,
    db_manager: Arc<DatabaseManager>,
    num_inserters: usize,
}

/// Stream git file tuples from a tree at a specific commit (producer for tree-based indexing)
fn stream_tree_file_tuples(
    repo: gix::ThreadSafeRepository,
    commit_sha: String,
    extensions: Vec<String>,
    tuple_tx: mpsc::Sender<GitFileTuple>,
    processed_files: Arc<HashSet<(String, String)>>,
    scope_prefixes: Vec<String>,
) -> Result<usize> {
    let mut sent_files = 0;
    let mut filtered_already_processed = 0;

    // Walk the tree at the commit and send tuples for matching files
    let repo = repo.to_thread_local();
    walk_tree_at_commit_with_repo(&repo, &commit_sha, |relative_path, object_id| {
        // Skip files outside the requested scope (source subdir, --include dirs)
        if !path_in_scope(relative_path, &scope_prefixes) {
            return Ok(());
        }
        // Check if file has one of the target extensions
        let path = std::path::Path::new(relative_path);
        let ext_matches = path
            .extension()
            .map(|ext| extensions.contains(&ext.to_string_lossy().to_string()))
            .unwrap_or(false);

        if !ext_matches {
            return Ok(());
        }

        let file_sha = object_id.to_string();

        // Filter out files already processed in database, keyed by (blob,
        // path) as above: a moved file re-analyzes under its new path.
        if processed_files.contains(&(file_sha.clone(), relative_path.to_string())) {
            filtered_already_processed += 1;
            return Ok(());
        }

        let tuple = GitFileTuple {
            file_path: PathBuf::from(relative_path),
            file_sha,
            object_id: *object_id,
            commit_sha: commit_sha.clone(),
        };

        // Send tuple to channel - if channel is closed, workers are done
        if tuple_tx.send(tuple).is_ok() {
            sent_files += 1;
        }

        Ok(())
    })?;

    tracing::info!(
        "Tree walk complete: {} files sent, {} filtered (already processed)",
        sent_files,
        filtered_already_processed
    );

    Ok(sent_files)
}

/// Process git tree at a specific commit using streaming pipeline
/// Unlike process_git_range which walks commits, this walks the tree snapshot
async fn process_git_tree_streaming(config: TreeStreamingConfig) -> Result<GitTupleStats> {
    use std::sync::Mutex;

    // One object store for the generator and every worker of the pipeline
    // (see `stream_git_file_tuples_batch`).
    let repo = gix::discover(&config.repo_path)
        .map_err(|e| anyhow::anyhow!("Not in a git repository: {}", e))?
        .into_sync();

    // Create progress bar for file processing
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] Processing tree: {pos} files processed - {msg}",
        )
        .unwrap()
        .progress_chars("⠁⠂⠄⡀⢀⠠⠐⠈ "),
    );
    pb.set_message(format!("{} workers", config.num_workers));

    // Create channels with backpressure
    let (tuple_tx, tuple_rx) = mpsc::channel::<GitFileTuple>();
    // Fixed small depth: each queued batch parks full function bodies, so the
    // channel must not grow with the worker count (see RESULT_CHANNEL_DEPTH).
    let (result_tx, result_rx) = mpsc::sync_channel::<GitTupleResults>(RESULT_CHANNEL_DEPTH);

    // Wrap receivers for shared access
    let shared_tuple_rx = Arc::new(Mutex::new(tuple_rx));
    let shared_result_rx = Arc::new(Mutex::new(result_rx));

    // Shared progress counters
    let processed_count = Arc::new(AtomicUsize::new(0));
    let inserted_functions = Arc::new(AtomicUsize::new(0));
    let inserted_types = Arc::new(AtomicUsize::new(0));
    let batches_sent = Arc::new(AtomicUsize::new(0));
    let batches_inserted = Arc::new(AtomicUsize::new(0));
    let failed_batches = Arc::new(AtomicUsize::new(0));
    let failed_files = Arc::new(AtomicUsize::new(0));
    let unread_files = Arc::new(AtomicUsize::new(0));

    // Spawn progress updater thread
    let pb_clone = pb.clone();
    let processed_clone = processed_count.clone();
    let functions_clone = inserted_functions.clone();
    let types_clone = inserted_types.clone();
    let batches_sent_clone = batches_sent.clone();
    let batches_inserted_clone = batches_inserted.clone();
    let progress_thread = std::thread::spawn(move || loop {
        let files = processed_clone.load(Ordering::Relaxed);
        let funcs = functions_clone.load(Ordering::Relaxed);
        let types = types_clone.load(Ordering::Relaxed);
        let sent = batches_sent_clone.load(Ordering::Relaxed);
        let inserted = batches_inserted_clone.load(Ordering::Relaxed);
        let pending = sent.saturating_sub(inserted);

        pb_clone.set_position(files as u64);
        pb_clone.set_message(format!(
            "{} funcs, {} types | {} batches pending",
            funcs, types, pending
        ));

        if pb_clone.is_finished() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    });

    // Spawn single generator thread that walks the tree
    let generator_repo = repo.clone();
    let generator_commit_sha = config.commit_sha.clone();
    let generator_extensions = config.extensions.clone();
    let generator_processed_files = config.processed_files.clone();
    let generator_scope = config.scope_prefixes.clone();

    let generator_handle = thread::spawn(move || {
        stream_tree_file_tuples(
            generator_repo,
            generator_commit_sha,
            generator_extensions,
            tuple_tx,
            generator_processed_files,
            generator_scope,
        )
    });

    // Use a mutex as a simple semaphore to control worker batch filling
    let accumulate_lock = Arc::new(std::sync::Mutex::new(()));

    // Spawn worker threads (reuse existing tuple_worker_shared)
    let mut worker_handles = Vec::new();
    for worker_id in 0..config.num_workers {
        let ctx = TupleWorkerContext {
            worker_id,
            shared_tuple_rx: shared_tuple_rx.clone(),
            result_tx: result_tx.clone(),
            repo: repo.clone(),
            source_root: config.source_root.clone(),
            no_macros: config.no_macros,
            processed_count: processed_count.clone(),
            batches_sent: batches_sent.clone(),
            unread_files: unread_files.clone(),
            accumulate_lock: accumulate_lock.clone(),
        };

        let handle = thread::spawn(move || tuple_worker_shared(ctx));
        worker_handles.push(handle);
    }

    // Close the original result sender (workers have clones)
    drop(result_tx);

    // Spawn database inserter tasks
    let mut inserter_handles = Vec::new();
    let last_optimization_check = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));

    for inserter_id in 0..config.num_inserters {
        let db_manager_clone = Arc::clone(&config.db_manager);
        let result_rx_clone = shared_result_rx.clone();
        let functions_counter = inserted_functions.clone();
        let types_counter = inserted_types.clone();
        let batches_inserted_counter = batches_inserted.clone();
        let failed_batches_counter = failed_batches.clone();
        let failed_files_counter = failed_files.clone();
        let optimization_check_timer = last_optimization_check.clone();
        // Files of the batch this inserter is storing, so a panic that
        // loses the batch is counted with them.
        let in_flight_files = Arc::new(AtomicUsize::new(0));
        let in_flight = in_flight_files.clone();

        let handle = tokio::spawn(async move {
            loop {
                let batch = recv_shared(&result_rx_clone, |rx| rx.recv())
                    .await
                    .expect("inserter receiver lock poisoned");

                match batch {
                    Ok(batch) => {
                        let files = batch.processed_files.len();
                        in_flight.store(files, Ordering::Relaxed);
                        let stored = insert_batch_and_mark(
                            &db_manager_clone,
                            batch,
                            inserter_id,
                            &functions_counter,
                            &types_counter,
                            &batches_inserted_counter,
                        )
                        .await;
                        // Marked or failed: a panic from here on loses no
                        // batch.
                        in_flight.store(0, Ordering::Relaxed);
                        match stored {
                            Some(total_batches) => {
                                crate::indexer::check_and_optimize_if_needed(
                                    &db_manager_clone,
                                    inserter_id,
                                    total_batches,
                                    &optimization_check_timer,
                                )
                                .await;
                            }
                            None => {
                                failed_batches_counter.fetch_add(1, Ordering::Relaxed);
                                failed_files_counter.fetch_add(files, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        inserter_handles.push((handle, in_flight_files));
    }

    // Wait for the generator, then all workers, to complete
    let failed_threads =
        join_failed("Tree generator", [generator_handle]) + join_failed("Worker", worker_handles);

    // Wait for all inserter tasks to finish
    for (inserter_id, (handle, in_flight_files)) in inserter_handles.into_iter().enumerate() {
        if let Err(e) = handle.await {
            tracing::error!("Inserter {} task failed: {:?}", inserter_id, e);
            failed_batches.fetch_add(1, Ordering::Relaxed);
            failed_files.fetch_add(in_flight_files.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    // Collect final statistics
    let stats = GitTupleStats {
        files_processed: processed_count.load(Ordering::Relaxed),
        functions_count: inserted_functions.load(Ordering::Relaxed),
        types_count: inserted_types.load(Ordering::Relaxed),
        failed_batches: failed_batches.load(Ordering::Relaxed),
        failed_files: failed_files.load(Ordering::Relaxed),
        unread_files: unread_files.load(Ordering::Relaxed),
        failed_threads,
        // The tree generator does not count sends: only the range path
        // reports them.
        sent_files: 0,
        filtered_already_processed: 0,
        filtered_already_sent: 0,
    };

    pb.finish_with_message(format!(
        "Complete: {} files, {} functions, {} types",
        stats.files_processed, stats.functions_count, stats.types_count
    ));
    progress_thread.join().unwrap();

    Ok(stats)
}

/// Process git tree at a specific commit (snapshot-based indexing)
/// This indexes all files at the commit without walking commit history.
/// Use this for initial branch indexing instead of process_git_range.
pub async fn process_git_tree(
    repo_path: &std::path::Path,
    commit_sha: &str,
    extensions: &[String],
    db_manager: Arc<DatabaseManager>,
    no_macros: bool,
    db_threads: usize,
    includes: &[std::path::PathBuf],
) -> Result<()> {
    info!(
        "Processing git tree at {} using streaming pipeline",
        &commit_sha[..8.min(commit_sha.len())]
    );

    let start_time = std::time::Instant::now();

    // Get already processed files from database for deduplication. A row
    // written by an older extractor does not qualify: the file has not
    // changed, the reading of it has, so it is absent from this set and gets
    // read again on its own account.
    info!("Loading processed files from database for deduplication");
    let processed_files: HashSet<(String, String)> = crate::measure!(
        "phase_load_processed_files",
        db_manager.processed_by_this_extractor().await?
    );

    info!(
        "Found {} already processed files in database",
        processed_files.len()
    );
    let processed_files = Arc::new(processed_files);

    // Bound enumeration to the requested source subdir / --include dirs.
    let scope: Vec<String> = match gix::discover(repo_path)
        .ok()
        .and_then(|repo| repo.workdir().map(|p| p.to_path_buf()))
    {
        Some(workdir) => scope_prefixes(&workdir, repo_path, includes),
        None => Vec::new(),
    };
    if scope.is_empty() {
        info!("Index scope: whole tree");
    } else {
        info!("Index scope restricted to: {}", scope.join(", "));
    }

    // Determine number of workers
    let num_workers = tuple_workers(num_cpus::get());
    info!(
        "Starting tree streaming pipeline with {} worker threads",
        num_workers
    );

    // Process tree using streaming pipeline
    let processing_start = std::time::Instant::now();
    let config = TreeStreamingConfig {
        repo_path: repo_path.to_path_buf(),
        commit_sha: commit_sha.to_string(),
        extensions: extensions.to_vec(),
        source_root: repo_path.to_path_buf(),
        scope_prefixes: scope,
        no_macros,
        processed_files,
        num_workers,
        db_manager: db_manager.clone(),
        num_inserters: db_threads,
    };
    let stats = crate::measure!(
        "phase_file_pipeline",
        process_git_tree_streaming(config).await?
    );

    let processing_time = processing_start.elapsed();

    info!(
        "Tree pipeline completed in {:.1}s: {} files, {} functions, {} types",
        processing_time.as_secs_f64(),
        stats.files_processed,
        stats.functions_count,
        stats.types_count
    );

    let total_time = start_time.elapsed();

    if let Some(summary) = stats.incomplete_summary() {
        println!("\n=== Git Tree Indexing Incomplete ===");
        println!("{summary}");
    } else {
        println!("\n=== Git Tree Indexing Complete ===");
    }
    println!("Total time: {:.1}s", total_time.as_secs_f64());
    println!("Files processed: {}", stats.files_processed);
    println!("Functions indexed: {}", stats.functions_count);
    println!("Types indexed: {}", stats.types_count);

    // Check if optimization is needed
    match db_manager.check_fragmentation_health().await {
        Ok((needs_optimization, message)) => {
            if needs_optimization {
                println!("\n{}", message);
                match crate::measure!(
                    "phase_optimize_database",
                    db_manager.optimize_database().await
                ) {
                    Ok(_) => println!("Database optimization completed successfully"),
                    Err(e) => error!("Failed to optimize database: {}", e),
                }
            } else {
                println!("\n{}", message);
            }
        }
        Err(e) => {
            error!("Failed to check database health: {}", e);
        }
    }

    // The edge index must exist after data lands, whether or not the
    // health check wanted a full optimization pass.
    if let Err(e) = crate::measure!(
        "phase_call_edges_index",
        db_manager.ensure_call_edges_index().await
    ) {
        error!("Failed to ensure call_edges index: {}", e);
    }
    db_manager.ensure_type_reference_indices().await?;

    // A file that was not read or not stored is missing from the index, so
    // the coverage records below would claim a tree this run did not finish.
    stats.incomplete_error()?;

    // The whole tree has been read with this build, so a file still recorded
    // against an older extractor is content the tree no longer holds. Left in
    // place it keeps the index answering "older than this build" for ever, so
    // re-indexing never clears the refusal it is meant to clear.
    match db_manager.forget_older_processed_files().await {
        Ok(0) => {}
        Ok(forgotten) => info!("Forgot {forgotten} files read by an older extractor"),
        Err(e) => error!("Failed to forget files read by an older extractor: {e}"),
    }

    // The index now holds what this version writes, for the extensions it was
    // told to read. Recorded last: an interrupted run leaves the older version
    // in place and is re-read next time. Reading every header as C++ is not
    // configurable yet: the analyzer reads each `.h` as C or C++ by its text
    // (headers_as_cpp defaults to false and nothing sets it), so the record
    // pins false, the same value the row versions consult. When the option
    // is wired, plumb that value to both the analyzer and this record.
    let headers_as_cpp = false;
    db_manager
        .record_index_build(extensions, no_macros, headers_as_cpp)
        .await?;

    // The whole tree at this commit has been read, so record which commit it
    // was. Written last, after record_index_build, so an interrupted run
    // cannot claim coverage it did not finish.
    let tree_sha = gix::discover(repo_path)
        .ok()
        .and_then(|repo| {
            crate::git::resolve_to_commit(&repo, commit_sha)
                .ok()
                .map(|c| c.id().to_string())
        })
        .unwrap_or_else(|| commit_sha.to_string());
    if let Err(e) = db_manager.record_tree_sha(&tree_sha).await {
        tracing::warn!("Failed to record index:tree_sha {}: {}", tree_sha, e);
    }

    Ok(())
}

/// What one `process_git_range` run handed to its workers: files sent
/// vs files skipped as already processed or already sent in this run.
/// A second identical run writes nothing new: every pair recorded as
/// processed on the first.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RangeStats {
    pub sent: usize,
    pub filtered_already_processed: usize,
    pub filtered_already_sent: usize,
}

/// Resolve what an incremental run reads with: the recorded build
/// options win when present, otherwise every supported extension with
/// macros on. Pure core shared by `incremental_options` and
/// `startup_decision`, so the default lives in one place. (The stale
/// rebuild's fallback is the indexer's defaults instead: an index too
/// old to record its build predates the current toolchain.)
pub fn resolve_options(recorded: &Option<(Vec<String>, bool)>) -> (Vec<String>, bool) {
    match recorded {
        Some((extensions, no_macros)) => (extensions.clone(), *no_macros),
        None => (crate::file_extensions::supported_extensions(), false),
    }
}

/// Options for an incremental run; see `resolve_options`.
pub async fn incremental_options(db_manager: &DatabaseManager) -> Result<(Vec<String>, bool)> {
    Ok(resolve_options(&db_manager.recorded_index_options().await?))
}

/// Changed files that can trigger or feed an incremental run: added,
/// modified, or renamed, carrying a new blob, with an extension the index
/// reads. Renames count by their destination: analysis reads the path, so
/// the old path's rows are another revision's business. The extension
/// filter is the recorded build options when the index has them — the
/// same exact match the range path uses — so an explicit opt-out neither
/// triggers a run nor feeds one.
pub fn indexable_changes<'a>(
    changed_files: &'a [crate::git::ChangedFile],
    recorded_extensions: &Option<Vec<String>>,
) -> Vec<&'a crate::git::ChangedFile> {
    changed_files
        .iter()
        .filter(|cf| {
            matches!(
                cf.change_type,
                crate::git::ChangeType::Added
                    | crate::git::ChangeType::Modified
                    | crate::git::ChangeType::Renamed
            ) && cf.new_file_hash.is_some()
                && match recorded_extensions {
                    Some(extensions) => std::path::Path::new(&cf.path)
                        .extension()
                        .is_some_and(|ext| extensions.contains(&ext.to_string_lossy().to_string())),
                    None => crate::file_extensions::is_supported_for_analysis(&cf.path),
                }
        })
        .collect()
}

/// What an interactive or background startup should do about HEAD.
pub enum StartupDecision {
    /// Coverage is known and nothing is pending: stay out.
    Skip,
    /// Index HEAD with these options.
    Run {
        extensions: Vec<String>,
        no_macros: bool,
    },
}

/// One shared startup decision for the interactive and MCP entry
/// points: the recorded build options are read once and feed both the
/// trigger and the run, and a read error propagates instead of
/// defaulting to every extension with macros on. An empty change list
/// is unknown, not nothing-to-do: the range walks HEAD's whole
/// manifest, so a tip with nothing new still picks up files a missed
/// run left behind (a Makefile-only HEAD after an unindexed C change).
/// Skip only when there is at least one indexable change and all of
/// indexed; the pair filter makes an already-covered tree write
/// nothing new.
pub async fn startup_decision(
    db_manager: &DatabaseManager,
    changed_files: &[crate::git::ChangedFile],
) -> Result<StartupDecision> {
    let recorded = db_manager.recorded_index_options().await?;
    let (extensions, no_macros) = resolve_options(&recorded);
    let filter = recorded.map(|(extensions, _)| extensions);
    let changes = indexable_changes(changed_files, &filter);
    if changes.is_empty() {
        return Ok(StartupDecision::Run {
            extensions,
            no_macros,
        });
    }
    if first_pending_change(db_manager, &changes).await?.is_some() {
        return Ok(StartupDecision::Run {
            extensions,
            no_macros,
        });
    }
    Ok(StartupDecision::Skip)
}

/// The first changed file not yet indexed at its path, if any: a move
/// re-analyzes under the new path even when its blob did not change.
/// One targeted query per file up to a handful of files; above that a
/// single pairs load wins (each targeted query opens the table, ~1 ms
/// a file against ~30 ms for the whole load — the break-even sits near
/// 32 files on a kernel-sized index).
pub async fn first_pending_change(
    db_manager: &DatabaseManager,
    changes: &[&crate::git::ChangedFile],
) -> Result<Option<(String, String)>> {
    if changes.len() > 32 {
        let pairs = db_manager.get_processed_file_pairs().await?;
        return Ok(changes.iter().find_map(|cf| {
            cf.new_file_hash.as_ref().and_then(|hash| {
                let key = (cf.path.clone(), hash.clone());
                (!pairs.contains(&key)).then_some(key)
            })
        }));
    }
    for cf in changes {
        if let Some(new_hash) = &cf.new_file_hash {
            if !db_manager
                .is_file_processed_at_path(new_hash, &cf.path)
                .await?
            {
                return Ok(Some((cf.path.clone(), new_hash.clone())));
            }
        }
    }
    Ok(None)
}

/// Process git range using streaming file tuple pipeline
/// This is the shared implementation used by semcode-index, query, and MCP tools
pub async fn process_git_range(
    repo_path: &PathBuf,
    git_range: &str,
    extensions: &[String],
    db_manager: Arc<DatabaseManager>,
    no_macros: bool,
    db_threads: usize,
    includes: &[std::path::PathBuf],
) -> Result<RangeStats> {
    info!(
        "Processing git range {} using streaming file tuple pipeline",
        git_range
    );

    let start_time = std::time::Instant::now();

    // Step 1: Get already processed files from database for deduplication. As
    // in the tree path, a row written by an older extractor does not count as
    // processed: the file has not changed, the reading of it has.
    info!("Loading processed files from database for deduplication");
    let processed_files: HashSet<(String, String)> = crate::measure!(
        "phase_load_processed_files",
        db_manager.processed_by_this_extractor().await?
    );

    info!(
        "Found {} already processed files in database",
        processed_files.len()
    );
    let processed_files = Arc::new(processed_files);

    // Step 1.5: Extract and store git commit metadata using optimized streaming pipeline
    info!("Extracting git commit metadata for range: {}", git_range);
    let commit_extraction_start = std::time::Instant::now();

    // Open repository and get list of commits in range
    let repo =
        gix::discover(repo_path).map_err(|e| anyhow::anyhow!("Not in a git repository: {}", e))?;

    // Bound enumeration to the requested source subdir / --include dirs.
    // Without bounds every run walks the whole repo tree at HEAD.
    let scope: Vec<String> = match repo.workdir() {
        Some(workdir) => scope_prefixes(workdir, repo_path, includes),
        None => Vec::new(),
    };
    if scope.is_empty() {
        info!("Index scope: whole tree");
    } else {
        info!("Index scope restricted to: {}", scope.join(", "));
    }
    let commit_shas = list_shas_in_range(&repo, git_range)?;
    let commit_count = commit_shas.len();
    // The pipelines below open a store each; this one is done.
    drop(repo);

    if !commit_shas.is_empty() {
        info!(
            "Checking for {} commits already in database...",
            commit_count
        );

        // Get existing commits from database to avoid reprocessing
        let existing_commits: HashSet<String> = {
            let all_commits = db_manager.get_all_git_commits().await?;
            all_commits.into_iter().map(|c| c.git_sha).collect()
        };

        // Filter out commits that are already in the database
        let new_commit_shas: Vec<String> = commit_shas
            .into_iter()
            .filter(|sha| !existing_commits.contains(sha))
            .collect();

        let already_indexed = commit_count - new_commit_shas.len();
        if already_indexed > 0 {
            info!(
                "{} commits already indexed, processing {} new commits",
                already_indexed,
                new_commit_shas.len()
            );
        } else {
            info!("Processing all {} new commits", new_commit_shas.len());
        }

        if !new_commit_shas.is_empty() {
            // Use the optimized streaming pipeline from --commits mode
            // This provides: pre-filtering, streaming, parallel workers, parallel DB insertion
            let batch_size = 100;
            let num_workers = num_cpus::get();

            crate::measure!(
                "phase_commit_metadata",
                process_commits_pipeline(
                    repo_path,
                    new_commit_shas,
                    db_manager.clone(),
                    batch_size,
                    num_workers,
                    existing_commits,
                    db_threads,
                )
                .await?
            );

            info!(
                "Total commit metadata extraction time: {:.1}s",
                commit_extraction_start.elapsed().as_secs_f64()
            );
        } else {
            info!("All commits in range are already indexed!");
        }
    } else {
        info!("No commits found in range");
    }

    // Step 2: Determine number of workers
    let num_workers = tuple_workers(num_cpus::get());
    info!(
        "Starting streaming pipeline with up to 32 generator threads and {} worker threads",
        num_workers
    );

    // Step 3: Process tuples using streaming pipeline with database inserters
    let processing_start = std::time::Instant::now();
    let config = StreamingConfig {
        repo_path: repo_path.clone(),
        git_range: git_range.to_string(),
        extensions: extensions.to_vec(),
        source_root: repo_path.clone(),
        scope_prefixes: scope,
        no_macros,
        processed_files,
        num_workers,
        db_manager: db_manager.clone(),
        num_inserters: db_threads,
    };
    let stats = crate::measure!(
        "phase_file_pipeline",
        process_git_tuples_streaming(config).await?
    );

    let processing_time = processing_start.elapsed();

    info!(
        "Streaming pipeline completed in {:.1}s: {} files, {} functions, {} types (inserted throughout processing)",
        processing_time.as_secs_f64(),
        stats.files_processed,
        stats.functions_count,
        stats.types_count
    );

    // Database insertion happened throughout processing via streaming inserters
    // No batch insertion needed here!

    let total_time = start_time.elapsed();

    if let Some(summary) = stats.incomplete_summary() {
        info!("\n=== Git Range Pipeline Incomplete ===");
        info!("{summary}");
    } else {
        info!("\n=== Git Range Pipeline Complete ===");
    }
    info!("Total time: {:.1}s", total_time.as_secs_f64());
    info!("Commits indexed: {commit_count}");
    info!("Files processed: {}", stats.files_processed);
    info!("Functions indexed: {}", stats.functions_count);
    info!("Types indexed: {}", stats.types_count);

    // Check if optimization is needed after git range indexing
    match db_manager.check_fragmentation_health().await {
        Ok((needs_optimization, message)) => {
            if needs_optimization {
                info!("\n{}", message);
                match crate::measure!(
                    "phase_optimize_database",
                    db_manager.optimize_database().await
                ) {
                    Ok(_) => info!("Database optimization completed successfully"),
                    Err(e) => error!("Failed to optimize database: {}", e),
                }
            } else {
                info!("\n{}", message);
            }
        }
        Err(e) => {
            error!("Failed to check database health: {}", e);
        }
    }

    // The edge index must exist after data lands, whether or not the
    // health check wanted a full optimization pass.
    if let Err(e) = crate::measure!(
        "phase_call_edges_index",
        db_manager.ensure_call_edges_index().await
    ) {
        error!("Failed to ensure call_edges index: {}", e);
    }
    db_manager.ensure_type_reference_indices().await?;

    // Do not write a database version. Part of the database was updated here,
    // but other parts could have been written by an older version of semcode.

    stats.incomplete_error().map(|()| RangeStats {
        sent: stats.sent_files,
        filtered_already_processed: stats.filtered_already_processed,
        filtered_already_sent: stats.filtered_already_sent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn decision_db(
        dir: &tempfile::TempDir,
        name: &str,
        recorded: Option<(Vec<String>, bool)>,
    ) -> crate::DatabaseManager {
        let db = crate::DatabaseManager::new(
            dir.path().join(name).to_str().unwrap(),
            dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();
        if let Some((extensions, no_macros)) = recorded {
            db.record_index_build(&extensions, no_macros, false)
                .await
                .unwrap();
        }
        db
    }

    #[tokio::test]
    async fn startup_decision_runs_on_unknown() {
        // An empty change list is unknown, not nothing-to-do: the range
        // walks HEAD's whole manifest, so a tip with nothing new still
        // picks up files a missed run left behind.
        let dir = tempfile::tempdir().unwrap();
        let run_db = decision_db(&dir, "run.db", None).await;
        match startup_decision(&run_db, &[]).await.unwrap() {
            StartupDecision::Run {
                extensions,
                no_macros,
            } => {
                assert_eq!(extensions, crate::file_extensions::supported_extensions());
                assert!(!no_macros);
            }
            StartupDecision::Skip => panic!("fresh index with empty HEAD must run"),
        }
        let skip_db = decision_db(&dir, "skip.db", Some((vec!["c".to_string()], true))).await;
        match startup_decision(&skip_db, &[]).await.unwrap() {
            StartupDecision::Run { .. } => {}
            StartupDecision::Skip => panic!("recorded build with empty HEAD must run"),
        }
    }

    #[tokio::test]
    async fn startup_decision_looks_past_the_first_change() {
        // A first-only check would stop here: the first change is
        // indexed, the second is not, so the decision must still run.
        let dir = tempfile::tempdir().unwrap();
        let db = decision_db(&dir, "past.db", Some((vec!["c".to_string()], false))).await;
        db.mark_files_processed(vec![crate::ProcessedFileRecord {
            file: "a.c".to_string(),
            git_sha: None,
            git_file_sha: "blob-a".to_string(),
            extractor_version: None,
        }])
        .await
        .unwrap();
        let files = ["a.c", "b.c"]
            .into_iter()
            .map(|path| crate::git::ChangedFile {
                path: path.to_string(),
                old_file_hash: None,
                new_file_hash: Some(if path == "a.c" {
                    "blob-a".to_string()
                } else {
                    "blob-b".to_string()
                }),
                change_type: crate::git::ChangeType::Modified,
            })
            .collect::<Vec<_>>();
        match startup_decision(&db, &files).await.unwrap() {
            StartupDecision::Run { .. } => {}
            StartupDecision::Skip => panic!("a pending second change must run"),
        }
    }

    #[tokio::test]
    async fn first_pending_change_scales_past_32_files() {
        // Above 32 files the check loads the pairs table once instead of
        // querying per file: both paths must agree on the first gap, and
        // on nothing pending once the gap is marked too. 32 itself still
        // takes the per-file path.
        let dir = tempfile::tempdir().unwrap();
        let db = decision_db(&dir, "many.db", None).await;
        for count in [32usize, 40] {
            let gap = count - 1;
            let records = (0..count)
                .filter(|i| *i != gap)
                .map(|i| crate::ProcessedFileRecord {
                    file: format!("f{i}.c"),
                    git_sha: None,
                    git_file_sha: format!("blob{i}"),
                    extractor_version: None,
                })
                .collect::<Vec<_>>();
            db.mark_files_processed(records).await.unwrap();
            let files = (0..count)
                .map(|i| crate::git::ChangedFile {
                    path: format!("f{i}.c"),
                    old_file_hash: None,
                    new_file_hash: Some(format!("blob{i}")),
                    change_type: crate::git::ChangeType::Modified,
                })
                .collect::<Vec<_>>();
            let refs = files.iter().collect::<Vec<_>>();
            assert_eq!(
                first_pending_change(&db, &refs).await.unwrap(),
                Some((format!("f{gap}.c"), format!("blob{gap}")))
            );
            db.mark_files_processed(vec![crate::ProcessedFileRecord {
                file: format!("f{gap}.c"),
                git_sha: None,
                git_file_sha: format!("blob{gap}"),
                extractor_version: None,
            }])
            .await
            .unwrap();
            assert_eq!(first_pending_change(&db, &refs).await.unwrap(), None);
        }
    }

    #[test]
    fn indexable_changes_honors_recorded_options() {
        // The trigger filter is the recorded build options when the index
        // has them: an opted-out extension neither triggers a run nor
        // feeds one. Renames count by destination; deletions never do.
        let changed = |path: &str, change_type: crate::git::ChangeType| crate::git::ChangedFile {
            path: path.to_string(),
            old_file_hash: None,
            new_file_hash: Some("abc123".to_string()),
            change_type,
        };
        let files = vec![
            changed("a.py", crate::git::ChangeType::Added),
            changed("b.c", crate::git::ChangeType::Modified),
            changed("c.S", crate::git::ChangeType::Renamed),
            crate::git::ChangedFile {
                path: "d.c".to_string(),
                old_file_hash: Some("abc123".to_string()),
                new_file_hash: None,
                change_type: crate::git::ChangeType::Deleted,
            },
        ];
        let paths = |changes: Vec<&crate::git::ChangedFile>| {
            changes
                .into_iter()
                .map(|cf| cf.path.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            paths(indexable_changes(&files, &Some(vec!["c".to_string()]))),
            vec!["b.c".to_string()]
        );
        assert_eq!(
            paths(indexable_changes(&files, &None)),
            vec!["a.py".to_string(), "b.c".to_string(), "c.S".to_string()]
        );
    }

    fn test_batch() -> GitTupleResults {
        GitTupleResults {
            functions: vec![FunctionInfo {
                name: "marked_only_on_success".to_string(),
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                line_start: 1,
                line_end: 3,
                return_type: "int".to_string(),
                parameters: Vec::new(),
                body: "int marked_only_on_success(void) { return 0; }".to_string(),
                calls: None,
                types: None,
                guard: None,
                qualifier: None,
                is_static: false,
                is_virtual: false,
                method_qualifiers: None,
            }],
            types: vec![TypeInfo {
                name: "a_struct".to_string(),
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                line_start: 5,
                kind: "struct".to_string(),
                size: None,
                members: Vec::new(),
                definition: "struct a_struct { int x; };".to_string(),
                types: None,
                qualifier: None,
            }],
            dispatch_sites: vec![DispatchSite {
                caller_name: "marked_only_on_success".to_string(),
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                byte_start: 10,
                line: 2,
                member: "read".to_string(),
                receiver_expr: Some("fop".to_string()),
                receiver_type: None,
                receiver_base_type: None,
                receiver_field: None,
                receiver_bound: None,
                arity: None,
                arg_types: None,
                kind: crate::types::DispatchKind::MemberArrow,
                target: None,
                receiver_form: None,
            }],
            data_accesses: vec![crate::types::DataAccess {
                caller_name: "marked_only_on_success".to_string(),
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                byte_start: 20,
                line: 2,
                name: "x".to_string(),
                container_type: Some("a_struct".to_string()),
                container_base_type: None,
                container_field: None,
                access: crate::types::AccessKind::Read,
                receiver_expr: Some("s".to_string()),
            }],
            registrations: vec![Registration {
                container_type: "file_operations".to_string(),
                member: "read".to_string(),
                target: "marked_only_on_success".to_string(),
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                byte_start: 40,
                line: 8,
                enclosing_function: String::new(),
                kind: crate::types::RegistrationKind::DesignatedInit,
                container_base_type: None,
                container_field: None,
            }],
            argument_functions: vec![ArgumentFunction {
                target: "marked_only_on_success".to_string(),
                callee: "register".to_string(),
                argument_index: 0,
                taken_address: false,
                subject_type: None,
                subject_member: None,
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                byte_start: 60,
                line: 10,
                enclosing_function: "setup".to_string(),
            }],
            unresolved_edges: vec![crate::types::UnresolvedEdge {
                name: "marked_only_on_success".to_string(),
                direction: "out".to_string(),
                kind: "c:macro_parameter_call".to_string(),
                evidence: "CALLBACK".to_string(),
                locations: vec![crate::types::EdgeLocation {
                    role: "invocation".to_string(),
                    file_path: "a.c".to_string(),
                    line: 12,
                }],
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                line: 12,
            }],
            globals: vec![GlobalVariable {
                name: "a_global".to_string(),
                type_name: "a_struct".to_string(),
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                line: 4,
            }],
            file_includes: vec![crate::types::FileInclude {
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
                line: 1,
                target: "a.h".to_string(),
                is_system: false,
                is_next: false,
                is_computed: false,
                is_guarded: false,
            }],
            base_classes: vec![crate::types::BaseClass {
                child: "a_struct".to_string(),
                base: "base_struct".to_string(),
                ordinal: Some(0),
                file_path: "a.c".to_string(),
                git_file_hash: "abc123".to_string(),
            }],
            python_reexports: Vec::new(),
            python_class_attrs: Vec::new(),
            processed_files: vec![ProcessedFileRecord {
                file: "a.c".to_string(),
                git_sha: None,
                git_file_sha: "abc123".to_string(),
                extractor_version: Some(crate::extractor_version(crate::Language::C)),
            }],
            files_processed: 1,
        }
    }

    fn test_counters() -> (AtomicUsize, AtomicUsize, AtomicUsize) {
        (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        )
    }

    async fn test_db() -> (tempfile::TempDir, DatabaseManager) {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(
            temp_dir.path().to_str().unwrap(),
            temp_dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();
        (temp_dir, db)
    }

    /// A batch whose facts did not all land must not mark its files: a
    /// marked file is never read again, so the mark used to run beside the
    /// fact inserts and a failed insert left a hole the next run skipped.
    /// Every fact table takes a turn being the broken one, so each table's
    /// result check is exercised and none can be dropped silently.
    #[tokio::test]
    async fn a_failed_fact_table_leaves_its_files_unmarked() {
        for table in [
            "functions",
            "types",
            "dispatch_sites",
            "data_accesses",
            "registrations",
            "argument_functions",
            "unresolved_edges",
            "globals",
            "file_includes",
            "base_classes",
        ] {
            let (_dir, db) = test_db().await;
            db.connection().drop_table(table, &[]).await.unwrap();

            let (functions, types_count, batches) = test_counters();
            assert!(
                insert_batch_and_mark(&db, test_batch(), 0, &functions, &types_count, &batches)
                    .await
                    .is_none(),
                "{table} failing must report the batch as not stored"
            );
            assert!(
                !db.is_file_processed("abc123").await.unwrap(),
                "{table} failing must leave the file unmarked"
            );
            assert_eq!(batches.load(Ordering::Relaxed), 0);

            db.create_tables().await.unwrap();
            assert!(
                insert_batch_and_mark(&db, test_batch(), 0, &functions, &types_count, &batches)
                    .await
                    == Some(1),
                "{table} healed must report the batch as stored"
            );
            assert!(
                db.is_file_processed("abc123").await.unwrap(),
                "{table} healed must mark the file"
            );
            assert_eq!(batches.load(Ordering::Relaxed), 1);
        }
    }

    /// The retry a failed batch leaves behind merges onto the landed rows
    /// instead of doubling them.
    #[tokio::test]
    async fn a_retried_batch_merges_onto_its_rows() {
        let (_dir, db) = test_db().await;
        let (functions, types_count, batches) = test_counters();
        for _ in 0..2 {
            insert_batch_and_mark(&db, test_batch(), 0, &functions, &types_count, &batches).await;
        }
        let found = db.get_all_functions_metadata_only().await.unwrap();
        assert_eq!(found.len(), 1);
        let landed_types = db.get_all_types_metadata_only().await.unwrap();
        assert_eq!(landed_types.len(), 1);
    }

    /// A mark that fails after every fact landed still leaves the file
    /// unread, so the batch is reported as not stored.
    #[tokio::test]
    async fn insert_batch_and_mark_reports_a_failed_mark() {
        let (_dir, db) = test_db().await;
        db.connection()
            .drop_table("processed_files", &[])
            .await
            .unwrap();
        let (functions, types_count, batches) = test_counters();
        let stored =
            insert_batch_and_mark(&db, test_batch(), 0, &functions, &types_count, &batches).await;
        assert_eq!(stored, None);
        assert_eq!(batches.load(Ordering::Relaxed), 0);
    }

    fn git(repo: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(repo)
            // Do not inherit developer's git configuration.
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    }

    /// A tree or range run that could not store a batch fails, names the
    /// unstored files, and records no tree coverage. Once the database
    /// accepts the batch, the same runs succeed.
    #[tokio::test]
    async fn a_run_with_an_unstored_batch_fails() {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo = repo_dir.path().to_path_buf();
        git(&repo, &["init", "-q"]);
        std::fs::write(
            repo.join("a.c"),
            "struct a_struct { int x; };\nint a_function(void)\n{\n\treturn 0;\n}\n",
        )
        .unwrap();
        git(&repo, &["add", "a.c"]);
        git(&repo, &["commit", "-q", "-m", "a"]);
        let head = crate::git::get_git_sha(&repo).unwrap().unwrap();
        let extensions = crate::file_extensions::default_extensions();

        let (_db_dir, db) = test_db().await;
        let db = Arc::new(db);
        db.connection().drop_table("types", &[]).await.unwrap();

        let err = process_git_tree(&repo, &head, &extensions, db.clone(), false, 1, &[])
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("1 batch (1 file) was not stored"),
            "{err}"
        );
        assert_eq!(db.recorded_tree_sha().await.unwrap(), None);

        let err = process_git_range(&repo, "HEAD", &extensions, db.clone(), false, 1, &[])
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("1 batch (1 file) was not stored"),
            "{err}"
        );

        db.create_tables().await.unwrap();
        process_git_range(&repo, "HEAD", &extensions, db.clone(), false, 1, &[])
            .await
            .unwrap();
        process_git_tree(&repo, &head, &extensions, db.clone(), false, 1, &[])
            .await
            .unwrap();
        assert_eq!(db.recorded_tree_sha().await.unwrap(), Some(head));
    }

    /// A one-commit repository holding a.c, with the loose object `spec`
    /// names (`HEAD:a.c`, `HEAD^{tree}`) deleted, and the commit's sha.
    fn repo_missing_object(spec: &str) -> (tempfile::TempDir, String) {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo = repo_dir.path();
        git(repo, &["init", "-q"]);
        std::fs::write(
            repo.join("a.c"),
            "int a_function(void)\n{\n\treturn 0;\n}\n",
        )
        .unwrap();
        git(repo, &["add", "a.c"]);
        git(repo, &["commit", "-q", "-m", "a"]);
        let head = crate::git::get_git_sha(repo).unwrap().unwrap();
        let object = gix::open(repo)
            .unwrap()
            .rev_parse_single(spec)
            .unwrap()
            .detach()
            .to_string();
        std::fs::remove_file(
            repo.join(".git/objects")
                .join(&object[..2])
                .join(&object[2..]),
        )
        .unwrap();
        (repo_dir, head)
    }

    /// A tree or range run fails, and records no tree coverage, when a worker
    /// cannot read a file (the blob is gone) or a generator cannot list the
    /// files (the tree is gone). Either used to be logged and the run
    /// reported success, so the branch was marked current without the files.
    #[tokio::test]
    async fn a_run_that_cannot_read_its_files_fails() {
        let extensions = crate::file_extensions::default_extensions();
        for (spec, expected) in [
            ("HEAD:a.c", "1 file could not be read"),
            ("HEAD^{tree}", "1 pipeline thread failed"),
        ] {
            let (repo_dir, head) = repo_missing_object(spec);
            let repo = repo_dir.path().to_path_buf();

            let (_db_dir, db) = test_db().await;
            let db = Arc::new(db);
            let err = process_git_tree(&repo, &head, &extensions, db.clone(), false, 1, &[])
                .await
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{spec}: {err}");
            assert_eq!(db.recorded_tree_sha().await.unwrap(), None, "{spec}");

            let (_db_dir, db) = test_db().await;
            let db = Arc::new(db);
            let err = process_git_range(&repo, "HEAD", &extensions, db.clone(), false, 1, &[])
                .await
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{spec}: {err}");
        }
    }

    /// A file the pipeline reads but cannot analyze does not fail the run:
    /// reading it again gives the same answer, so failing would leave the
    /// branch stuck for good. A non-UTF-8 source file is decoded lossily and
    /// indexed; a file with no grammar (here `.txt`) is skipped.
    #[tokio::test]
    async fn a_run_with_files_it_cannot_analyze_succeeds() {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo = repo_dir.path().to_path_buf();
        git(&repo, &["init", "-q"]);
        // A Latin-1 comment: valid C, but not UTF-8.
        std::fs::write(
            repo.join("a.c"),
            b"/* caf\xe9 */\nint a_function(void)\n{\n\treturn 0;\n}\n",
        )
        .unwrap();
        std::fs::write(repo.join("notes.txt"), "not source\n").unwrap();
        git(&repo, &["add", "a.c", "notes.txt"]);
        git(&repo, &["commit", "-q", "-m", "a"]);
        let head = crate::git::get_git_sha(&repo).unwrap().unwrap();
        let extensions = vec!["c".to_string(), "txt".to_string()];

        let (_db_dir, db) = test_db().await;
        let db = Arc::new(db);
        process_git_tree(&repo, &head, &extensions, db.clone(), false, 1, &[])
            .await
            .unwrap();
        assert_eq!(db.recorded_tree_sha().await.unwrap(), Some(head));
        let names: Vec<_> = db
            .get_all_functions_metadata_only()
            .await
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, ["a_function"]);

        let (_db_dir, db) = test_db().await;
        let db = Arc::new(db);
        process_git_range(&repo, "HEAD", &extensions, db.clone(), false, 1, &[])
            .await
            .unwrap();
    }

    #[test]
    fn scope_prefixes_empty_for_repo_root() {
        let workdir = std::path::Path::new("/repo");
        let source = std::path::Path::new("/repo");
        let out = scope_prefixes(workdir, source, &[]);
        assert!(out.is_empty());
        assert!(path_in_scope("kernel/sched/core.c", &out));
    }

    #[test]
    fn scope_prefixes_source_subdir() {
        let workdir = std::path::Path::new("/repo");
        let source = std::path::Path::new("/repo/rust/macros");
        let out = scope_prefixes(workdir, source, &[]);
        assert_eq!(out, vec!["rust/macros/".to_string()]);
        assert!(path_in_scope("rust/macros/lib.rs", &out));
        assert!(!path_in_scope("rust/kernel/lib.rs", &out));
        assert!(!path_in_scope("rust/macros-extra/lib.rs", &out));
    }

    #[test]
    fn scope_prefixes_includes_union_with_source() {
        use std::path::PathBuf;
        let workdir = std::path::Path::new("/repo");
        let source = std::path::Path::new("/repo");
        let includes = vec![PathBuf::from("/repo/rust/kernel")];
        let out = scope_prefixes(workdir, source, &includes);
        assert_eq!(out, vec!["rust/kernel/".to_string()]);
        assert!(path_in_scope("rust/kernel/lib.rs", &out));
        assert!(!path_in_scope("rust/macros/lib.rs", &out));
    }

    #[test]
    fn scope_prefixes_relative_include_resolves_at_root() {
        use std::path::PathBuf;
        let workdir = std::path::Path::new("/repo");
        let source = std::path::Path::new("/repo");
        let includes = vec![PathBuf::from("rust/uapi")];
        let out = scope_prefixes(workdir, source, &includes);
        assert_eq!(out, vec!["rust/uapi/".to_string()]);
    }

    #[test]
    fn scope_prefixes_outside_repo_ignored() {
        use std::path::PathBuf;
        let workdir = std::path::Path::new("/repo");
        let source = std::path::Path::new("/repo");
        let includes = vec![PathBuf::from("/elsewhere/x")];
        let out = scope_prefixes(workdir, source, &includes);
        assert!(out.is_empty());
    }

    /// The generators and workers read objects only through the store they
    /// are handed. A thread that opened a store of its own would map the
    /// repository's packs a second time, and the handed store's pack would
    /// stay unopened.
    #[test]
    fn generators_and_workers_read_through_the_store_they_are_handed() {
        let (dir, commits) = crate::git::packed_test_repo();
        let open_packs =
            |repo: &gix::ThreadSafeRepository| repo.objects.metrics().open_reachable_packs;

        let generator_repo = gix::discover(dir.path()).unwrap().into_sync();
        let (tuple_tx, tuple_rx) = mpsc::channel();
        stream_git_file_tuples_batch(
            0,
            generator_repo.clone(),
            commits,
            vec!["c".to_string()],
            tuple_tx,
            Arc::new(HashSet::new()),
            Arc::new(DashSet::new()),
            Vec::new(),
            SendCounters::default(),
        )
        .unwrap();
        assert_eq!(open_packs(&generator_repo), 1);

        // A second store of the same repository, untouched by the generator.
        let worker_repo = gix::discover(dir.path()).unwrap().into_sync();
        assert_eq!(open_packs(&worker_repo), 0);

        let shared_tuple_rx = Arc::new(std::sync::Mutex::new(tuple_rx));
        let (result_tx, result_rx) = mpsc::sync_channel(16);
        let processed_count = Arc::new(AtomicUsize::new(0));
        let batches_sent = Arc::new(AtomicUsize::new(0));
        let unread_files = Arc::new(AtomicUsize::new(0));
        let accumulate_lock = Arc::new(std::sync::Mutex::new(()));
        let workers: Vec<_> = (0..4)
            .map(|worker_id| {
                let ctx = TupleWorkerContext {
                    worker_id,
                    shared_tuple_rx: shared_tuple_rx.clone(),
                    result_tx: result_tx.clone(),
                    repo: worker_repo.clone(),
                    source_root: dir.path().to_path_buf(),
                    no_macros: false,
                    processed_count: processed_count.clone(),
                    batches_sent: batches_sent.clone(),
                    unread_files: unread_files.clone(),
                    accumulate_lock: accumulate_lock.clone(),
                };
                thread::spawn(move || tuple_worker_shared(ctx))
            })
            .collect();
        drop(result_tx);
        for worker in workers {
            worker.join().unwrap().unwrap();
        }

        // a.c at both commits and b.c: three blobs, each read once.
        let files: usize = result_rx.iter().map(|batch| batch.files_processed).sum();
        assert_eq!(files, 3);
        assert_eq!(processed_count.load(Ordering::Relaxed), 3);
        assert_eq!(unread_files.load(Ordering::Relaxed), 0);
        assert_eq!(open_packs(&worker_repo), 1);
    }

    /// The tree walker reads through the store it is handed, like the range
    /// generators.
    #[test]
    fn tree_walker_reads_through_the_store_it_is_handed() {
        let (dir, commits) = crate::git::packed_test_repo();
        let repo = gix::discover(dir.path()).unwrap().into_sync();
        assert_eq!(repo.objects.metrics().open_reachable_packs, 0);

        let (tuple_tx, tuple_rx) = mpsc::channel();
        let sent = stream_tree_file_tuples(
            repo.clone(),
            commits[1].clone(),
            vec!["c".to_string()],
            tuple_tx,
            Arc::new(HashSet::new()),
            Vec::new(),
        )
        .unwrap();
        let mut paths: Vec<_> = tuple_rx.iter().map(|t| t.file_path).collect();
        paths.sort();
        assert_eq!(sent, 2);
        assert_eq!(paths, [PathBuf::from("a.c"), PathBuf::from("b.c")]);
        assert_eq!(repo.objects.metrics().open_reachable_packs, 1);
    }
}
