// SPDX-License-Identifier: MIT OR Apache-2.0
//! In-memory index of uncommitted working directory changes.
//!
//! This module detects files that differ from the HEAD commit (modified, new, or deleted)
//! and analyzes them with tree-sitter to produce an in-memory overlay of functions, types,
//! and macros. The overlay can be composed with database lookups to query uncommitted state.
//!
//! Incremental rebuilds use mtime + file size to skip re-analyzing files that haven't
//! changed since the last build, making repeated queries in interactive mode fast.

use anyhow::Result;
use gix::bstr::ByteSlice;
use rayon::prelude::*;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::SystemTime;

use crate::file_extensions::is_supported_for_analysis;
use crate::hash::compute_blake3_hash;
use crate::treesitter_analyzer::TreeSitterAnalyzer;
use crate::types::{FileInclude, FunctionInfo, TypeInfo};

/// Cached stat metadata + analysis results for a single dirty file.
#[derive(Clone)]
struct FileCacheEntry {
    /// File modification time (seconds since epoch)
    mtime_secs: u64,
    /// File modification time (nanoseconds component)
    mtime_nanos: u32,
    /// File size in bytes
    size: u64,
    /// Blake3 content hash (used as git_file_hash in the manifest)
    content_hash: String,
    /// Extracted functions
    functions: Vec<FunctionInfo>,
    /// Extracted types
    types: Vec<TypeInfo>,
    /// Extracted macros (stored as FunctionInfo)
    macros: Vec<FunctionInfo>,
    /// `None` if parsing failed, so callers fall back to committed rows instead of empty includes.
    includes: Option<Vec<FileInclude>>,
}

/// In-memory index of functions, types, and macros extracted from uncommitted working
/// directory changes. Built by scanning dirty files and analyzing them with tree-sitter.
pub struct WorkdirIndex {
    /// Functions from dirty files, keyed by name (lowercase for case-insensitive lookup)
    functions: HashMap<String, Vec<FunctionInfo>>,
    /// Types from dirty files, keyed by name (lowercase)
    types: HashMap<String, Vec<TypeInfo>>,
    /// Macros from dirty files, keyed by name (lowercase)
    macros: HashMap<String, Vec<FunctionInfo>>,
    /// Dirty file manifest: relative file_path -> blake3 content hash
    dirty_manifest: HashMap<String, String>,
    /// Files tracked in HEAD but deleted in the working directory
    deleted_files: HashSet<String>,
    /// Per-file cache of stat metadata + analysis results, for incremental rebuilds
    file_cache: HashMap<String, FileCacheEntry>,
    /// HEAD commit SHA at the time of the last build (to detect when HEAD changes)
    head_sha: Option<String>,
}

/// What comparing a tracked file's lstat with the git index says about it.
enum StatCheck {
    /// Unchanged since it was staged, and staged as HEAD has it.
    Clean,
    /// Not on disk.
    Missing,
    /// The content has to be checked. `racy` when the stat matched but is too
    /// recent to be trusted.
    MaybeDirty { racy: bool },
}

/// What reading a file the stat pass could not clear says about it.
enum ContentCheck {
    /// Missing, or not text.
    Unreadable,
    /// Unchanged since the previous build of the overlay.
    Cached,
    /// The content is HEAD's.
    Clean,
    Dirty {
        meta: std::fs::Metadata,
        content: String,
    },
}

impl WorkdirIndex {
    /// Build a WorkdirIndex by scanning the working directory for uncommitted changes.
    ///
    /// Equivalent to `build_incremental(repo_path, None)`.
    pub fn build(repo_path: &Path) -> Result<Self> {
        Self::build_incremental(repo_path, None)
    }

    /// Build a WorkdirIndex, reusing cached analysis results from a previous index
    /// for files whose mtime and size haven't changed.
    ///
    /// If `previous` is `None` or HEAD has changed since the previous build, all dirty
    /// files are re-analyzed from scratch.
    pub fn build_incremental(repo_path: &Path, previous: Option<&WorkdirIndex>) -> Result<Self> {
        let total_start = std::time::Instant::now();

        let t = std::time::Instant::now();
        let repo = gix::discover(repo_path)?;
        let workdir = repo
            .workdir()
            .ok_or_else(|| anyhow::anyhow!("Cannot index bare repository"))?
            .to_path_buf();
        tracing::info!("workdir: gix discover: {:?}", t.elapsed());

        // Get current HEAD SHA
        let t = std::time::Instant::now();
        let current_head_sha = repo.head_commit().ok().map(|c| c.id().to_string());
        tracing::info!("workdir: head commit: {:?}", t.elapsed());

        // Determine if the previous cache is valid (HEAD hasn't changed)
        let prev_cache: Option<&HashMap<String, FileCacheEntry>> = previous.and_then(|prev| {
            if prev.head_sha == current_head_sha {
                Some(&prev.file_cache)
            } else {
                None
            }
        });
        tracing::info!(
            "workdir: cache valid: {}, cached files: {}",
            prev_cache.is_some(),
            prev_cache.map_or(0, |c| c.len())
        );

        // Read git index for stat-based fast path (like `git status`)
        let t = std::time::Instant::now();
        let git_index = repo.open_index()?;
        let index_timestamp = git_index.timestamp();
        let stat_options = repo.stat_options()?;
        tracing::info!("workdir: read git index: {:?}", t.elapsed());

        // HEAD's blobs, relative_path -> git blob OID, for supported files
        // (used to detect staged-but-not-committed changes). Like `git
        // status`, skip the tree walk when the index's cached root tree says
        // that the index holds exactly HEAD's tree: git and gix invalidate
        // that record on every staged change.
        let t = std::time::Instant::now();
        let head_tree = repo.head_commit().ok().and_then(|c| c.tree().ok());
        let index_is_head = !git_index.is_sparse()
            && git_index
                .tree()
                .zip(head_tree.as_ref())
                .is_some_and(|(cached, head)| cached.num_entries.is_some() && cached.id == head.id);
        let mut head_oids: HashMap<String, gix::ObjectId> = HashMap::new();
        if let Some(tree) = head_tree.filter(|_| !index_is_head) {
            use gix::traverse::tree::Recorder;
            let mut recorder = Recorder::default();
            if tree.traverse().breadthfirst(&mut recorder).is_ok() {
                for entry in &recorder.records {
                    if entry.mode.is_blob() {
                        let path = entry.filepath.to_str_lossy();
                        if is_supported_for_analysis(&path) {
                            head_oids.insert(path.to_string(), entry.oid);
                        }
                    }
                }
            }
        }
        tracing::info!(
            "workdir: HEAD tree (same as index: {}, {} supported files walked): {:?}",
            index_is_head,
            head_oids.len(),
            t.elapsed()
        );

        // Tracked files with supported extensions, in index order. Each
        // takes its HEAD blob out of `head_oids`, which is left holding the
        // files HEAD has and the index does not.
        struct TrackedFile<'a> {
            path: &'a str,
            stat: gix::index::entry::Stat,
            oid: gix::ObjectId,
            head_oid: Option<gix::ObjectId>,
        }
        let t = std::time::Instant::now();
        let mut tracked: Vec<TrackedFile> = Vec::new();
        // Committed links are not files to parse: the indexer skips
        // non-blob entries, so the overlay must too. Keyed on the index
        // mode, not the workdir file kind: on a core.symlinks=false
        // checkout the link is a plain text file, and only the mode says
        // it is a link. Recorded separately so a regular file committed
        // over a link still counts as new content below.
        let mut link_paths: Vec<&str> = Vec::new();
        for entry in git_index.entries() {
            let Ok(path) = std::str::from_utf8(entry.path_in(git_index.path_backing())) else {
                continue;
            };
            if !is_supported_for_analysis(path) {
                continue;
            }
            if entry.mode == gix::index::entry::Mode::SYMLINK {
                link_paths.push(path);
                continue;
            }
            // An unmerged path has one entry per stage, side by side: the
            // last one stands for the file.
            if let Some(last) = tracked.last_mut().filter(|last| last.path == path) {
                last.stat = entry.stat;
                last.oid = entry.id;
                continue;
            }
            let head_oid = if index_is_head {
                // A submodule is not a blob, whatever its name ends in.
                (!entry.mode.is_submodule()).then_some(entry.id)
            } else {
                head_oids.remove(path)
            };
            tracked.push(TrackedFile {
                path,
                stat: entry.stat,
                oid: entry.id,
                head_oid,
            });
        }
        tracing::info!(
            "workdir: {} tracked supported files: {:?}",
            tracked.len(),
            t.elapsed()
        );

        // Classify tracked files using stat-based fast path.
        // Only iterate files in the index — no directory walk needed.
        let mut dirty_files_to_analyze: Vec<(String, std::path::PathBuf)> = Vec::new();
        let mut deleted_files: HashSet<String> = HashSet::new();
        let mut dirty_manifest: HashMap<String, String> = HashMap::new();
        let mut file_cache: HashMap<String, FileCacheEntry> = HashMap::new();

        // Aggregated symbol maps
        let mut functions: HashMap<String, Vec<FunctionInfo>> = HashMap::new();
        let mut types: HashMap<String, Vec<TypeInfo>> = HashMap::new();
        let mut macros: HashMap<String, Vec<FunctionInfo>> = HashMap::new();

        let t = std::time::Instant::now();
        let mut cache_hits = 0usize;
        let mut files_read = 0usize;
        let mut tracked_hash_dirty = 0usize;
        let mut tracked_hash_clean = 0usize;

        // Fast path first: a no-follow lstat is all a clean file costs, and
        // one per tracked file adds up, so they run in parallel. The target
        // stat and the content read wait for a file the fast path did not
        // clear.
        let check_stat = |file: &TrackedFile| -> Result<StatCheck> {
            let gix_meta =
                match gix::index::fs::Metadata::from_path_no_follow(&workdir.join(file.path)) {
                    Ok(m) => m,
                    Err(_) => return Ok(StatCheck::Missing),
                };
            let workdir_stat = gix::index::entry::Stat::from_fs(&gix_meta)?;
            let matches_index = file.stat.matches(&workdir_stat, stat_options);
            // A stat match at the index timestamp can hide a same-size edit.
            let racy = matches_index && workdir_stat.is_racy(index_timestamp, stat_options);
            if matches_index && !racy && file.head_oid == Some(file.oid) {
                return Ok(StatCheck::Clean);
            }
            Ok(StatCheck::MaybeDirty { racy })
        };
        let unclean: Vec<(&TrackedFile, StatCheck)> = tracked
            .par_iter()
            .map(|file| Ok((file, check_stat(file)?)))
            .filter(|checked| !matches!(checked, Ok((_, StatCheck::Clean))))
            .collect::<Result<_>>()?;
        let stat_clean = tracked.len() - unclean.len();

        // Every file is unclean when the stats in the git index are stale, as
        // in a copied checkout, so read and hash them in parallel. Only dirty
        // content is kept.
        let object_hash = repo.object_hash();
        let check_content = |(file, check): &(&TrackedFile, StatCheck)| -> ContentCheck {
            let StatCheck::MaybeDirty { racy } = *check else {
                return ContentCheck::Unreadable; // File doesn't exist on disk (deleted)
            };
            let abs_path = workdir.join(file.path);

            // Slow path: the entry may be dirty, so stat the target now
            // for the cache keys.
            let Ok(meta) = std::fs::metadata(&abs_path) else {
                return ContentCheck::Unreadable;
            };
            let (mtime_secs, mtime_nanos) = mtime_from_metadata(&meta);

            // A racy stat match needs a content check even if the cache matches.
            if let Some(cached) = prev_cache.and_then(|c| c.get(file.path)) {
                if !racy
                    && cached.mtime_secs == mtime_secs
                    && cached.mtime_nanos == mtime_nanos
                    && cached.size == meta.len()
                {
                    return ContentCheck::Cached;
                }
            }

            // Need to read and check this file
            let Ok(content) = std::fs::read_to_string(&abs_path) else {
                return ContentCheck::Unreadable;
            };

            // Compare content hash against HEAD OID directly. A file in the
            // index but not in HEAD is staged and new.
            let is_clean = file.head_oid.is_some_and(|head_oid| {
                gix::objs::compute_hash(object_hash, gix::object::Kind::Blob, content.as_bytes())
                    .is_ok_and(|workdir_oid| workdir_oid == head_oid)
            });
            if is_clean {
                ContentCheck::Clean
            } else {
                ContentCheck::Dirty { meta, content }
            }
        };
        let checked: Vec<ContentCheck> = unclean.par_iter().map(check_content).collect();

        for ((file, _), check) in unclean.iter().zip(checked) {
            let rel_path = file.path;
            match check {
                ContentCheck::Unreadable => {}
                ContentCheck::Cached => {
                    // File unchanged since last workdir build — reuse cached results
                    let Some(cached) = prev_cache.and_then(|c| c.get(rel_path)) else {
                        continue;
                    };
                    dirty_manifest.insert(rel_path.to_string(), cached.content_hash.clone());
                    insert_symbols(
                        &cached.functions,
                        &cached.types,
                        &cached.macros,
                        &mut functions,
                        &mut types,
                        &mut macros,
                    );
                    file_cache.insert(rel_path.to_string(), cached.clone());
                    cache_hits += 1;
                }
                ContentCheck::Clean => {
                    files_read += 1;
                    tracked_hash_clean += 1;
                }
                ContentCheck::Dirty { meta, content } => {
                    files_read += 1;
                    if file.head_oid.is_some() {
                        tracked_hash_dirty += 1;
                    }
                    mark_dirty_file(
                        rel_path,
                        &workdir.join(rel_path),
                        &meta,
                        content,
                        &mut dirty_manifest,
                        &mut dirty_files_to_analyze,
                        &mut file_cache,
                    );
                }
            }
        }

        // A committed link replaced by a regular file is new content under
        // a path the DB never held: the index walk above skips links, so
        // check the workdir kind directly. A link still a link is clean;
        // a missing one removes nothing the DB held.
        for rel_path in &link_paths {
            let abs_path = workdir.join(rel_path);
            let is_regular = std::fs::symlink_metadata(&abs_path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            if !is_regular {
                continue;
            }
            let meta = match std::fs::metadata(&abs_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let content = match std::fs::read_to_string(&abs_path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            files_read += 1;
            mark_dirty_file(
                rel_path,
                &abs_path,
                &meta,
                content,
                &mut dirty_manifest,
                &mut dirty_files_to_analyze,
                &mut file_cache,
            );
        }
        tracing::info!(
            "workdir: classify files: {:?} (stat_clean={}, cache_hits={}, files_read={}, hash_dirty={}, hash_clean={}, dirty={})",
            t.elapsed(),
            stat_clean,
            cache_hits,
            files_read,
            tracked_hash_dirty,
            tracked_hash_clean,
            dirty_files_to_analyze.len()
        );

        // Check for deleted files (in HEAD but not on disk). A file the stat
        // pass found clean is on disk.
        let t = std::time::Instant::now();
        let unclean_in_head = unclean
            .iter()
            .filter(|(file, _)| file.head_oid.is_some())
            .map(|(file, _)| file.path);
        for rel_path in unclean_in_head.chain(head_oids.keys().map(String::as_str)) {
            if !workdir.join(rel_path).exists() {
                deleted_files.insert(rel_path.to_string());
            }
        }
        tracing::info!(
            "workdir: deleted files check ({} deleted): {:?}",
            deleted_files.len(),
            t.elapsed()
        );

        // Analyze dirty files that weren't served from cache
        let t = std::time::Instant::now();
        let mut analyzer = TreeSitterAnalyzer::new()?;
        let source_root = Some(workdir.as_path());

        for (rel_path, abs_path) in &dirty_files_to_analyze {
            let content = match std::fs::read_to_string(abs_path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let content_hash = dirty_manifest
                .get(rel_path)
                .expect("dirty file must have a manifest entry");
            let file_path = Path::new(rel_path);

            match analyzer.analyze_source_with_metadata(
                &content,
                file_path,
                content_hash,
                source_root,
            ) {
                Ok(analysis) => {
                    let (file_functions, file_types, file_macros, file_includes) = (
                        analysis.functions,
                        analysis.types,
                        analysis.macros,
                        analysis.includes,
                    );
                    // Update the cache entry with analysis results
                    if let Some(entry) = file_cache.get_mut(rel_path) {
                        entry.functions = file_functions.clone();
                        entry.types = file_types.clone();
                        entry.macros = file_macros.clone();
                        entry.includes = Some(file_includes);
                    }
                    insert_symbols(
                        &file_functions,
                        &file_types,
                        &file_macros,
                        &mut functions,
                        &mut types,
                        &mut macros,
                    );
                }
                Err(e) => {
                    tracing::warn!("Failed to analyze dirty file {}: {}", rel_path, e);
                }
            }
        }
        tracing::info!(
            "workdir: tree-sitter analysis ({} files): {:?}",
            dirty_files_to_analyze.len(),
            t.elapsed()
        );

        tracing::info!("workdir: total build time: {:?}", total_start.elapsed());

        Ok(Self {
            functions,
            types,
            macros,
            dirty_manifest,
            deleted_files,
            file_cache,
            head_sha: current_head_sha,
        })
    }

    /// Produce a merged manifest combining a HEAD manifest with working directory overrides.
    ///
    /// - Modified/new files: use the blake3 content hash from the dirty manifest
    /// - Deleted files: removed from the result
    /// - Clean files: pass through from `head_manifest` unchanged
    pub fn merged_manifest(
        &self,
        head_manifest: &HashMap<String, String>,
    ) -> HashMap<String, String> {
        let mut merged = head_manifest.clone();

        // Remove deleted files
        for path in &self.deleted_files {
            merged.remove(path);
        }

        // Override with dirty file hashes
        for (path, hash) in &self.dirty_manifest {
            merged.insert(path.clone(), hash.clone());
        }

        merged
    }

    /// Find a function by exact name in the working directory overlay.
    /// Returns the best match if multiple definitions exist (prefers .c over .h, longer body).
    pub fn find_function(&self, name: &str) -> Option<&FunctionInfo> {
        let key = name.to_lowercase();
        // Check functions first, then macros
        self.functions
            .get(&key)
            .and_then(|v| Self::best_function(v))
            .or_else(|| self.macros.get(&key).and_then(|v| Self::best_function(v)))
    }

    /// Find all functions matching a name (exact, case-insensitive).
    /// Includes both functions and macros.
    pub fn find_all_functions(&self, name: &str) -> Vec<&FunctionInfo> {
        let key = name.to_lowercase();
        let mut results: Vec<&FunctionInfo> = Vec::new();
        if let Some(funcs) = self.functions.get(&key) {
            results.extend(funcs.iter());
        }
        if let Some(macs) = self.macros.get(&key) {
            results.extend(macs.iter());
        }
        results
    }

    /// Find functions matching a regex pattern.
    pub fn find_functions_regex(&self, pattern: &str) -> Vec<&FunctionInfo> {
        let re = match Regex::new(&format!("(?i){}", pattern)) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        let mut results = Vec::new();
        for (name, funcs) in &self.functions {
            if re.is_match(name) {
                results.extend(funcs.iter());
            }
        }
        for (name, macs) in &self.macros {
            if re.is_match(name) {
                results.extend(macs.iter());
            }
        }
        results
    }

    /// Find a type by exact name in the working directory overlay.
    pub fn find_type(&self, name: &str) -> Option<&TypeInfo> {
        let key = name.to_lowercase();
        self.types.get(&key).and_then(|v| v.first())
    }

    /// Find all types matching a name (exact, case-insensitive).
    pub fn find_all_types(&self, name: &str) -> Vec<&TypeInfo> {
        let key = name.to_lowercase();
        self.types
            .get(&key)
            .map_or(Vec::new(), |v| v.iter().collect())
    }

    /// Find types matching a regex pattern.
    pub fn find_types_regex(&self, pattern: &str) -> Vec<&TypeInfo> {
        let re = match Regex::new(&format!("(?i){}", pattern)) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        let mut results = Vec::new();
        for (name, tys) in &self.types {
            if re.is_match(name) {
                results.extend(tys.iter());
            }
        }
        results
    }

    /// Count distinct dirty-worktree entities that call or reference target names.
    pub fn distinct_reference_counts(
        &self,
        function_names: &HashSet<String>,
        type_names: &HashSet<String>,
    ) -> (HashMap<String, usize>, HashMap<String, usize>) {
        let mut function_counts = HashMap::new();
        let mut type_counts = HashMap::new();

        for function in self
            .functions
            .values()
            .chain(self.macros.values())
            .flatten()
        {
            if let Some(calls) = &function.calls {
                // A plain and a tagged edge can share a callee name
                // (`helper()` beside `self.helper()`); the function still
                // counts once, as the database side does.
                let targets: HashSet<&str> = calls
                    .iter()
                    .map(|edge| edge.callee())
                    .filter(|name| function_names.contains(*name))
                    .collect();
                for target in targets {
                    *function_counts.entry(target.to_string()).or_default() += 1;
                }
            }
            if let Some(types) = &function.types {
                for target in types.iter().filter(|name| type_names.contains(*name)) {
                    *type_counts.entry(target.clone()).or_default() += 1;
                }
            }
        }
        for ty in self.types.values().flatten() {
            if let Some(types) = &ty.types {
                for target in types.iter().filter(|name| type_names.contains(*name)) {
                    *type_counts.entry(target.clone()).or_default() += 1;
                }
            }
        }

        (function_counts, type_counts)
    }

    /// Grep function bodies with a regex pattern, optionally filtering by file path.
    pub fn grep_functions(&self, pattern: &str, path_pattern: Option<&str>) -> Vec<&FunctionInfo> {
        self.grep_functions_iter(pattern, path_pattern)
            .into_iter()
            .flatten()
            .collect()
    }

    pub(crate) fn grep_functions_iter(
        &self,
        pattern: &str,
        path_pattern: Option<&str>,
    ) -> Option<impl Iterator<Item = &FunctionInfo>> {
        let body_re = Regex::new(&format!("(?i){}", pattern)).ok()?;
        let path_re = path_pattern.and_then(|p| Regex::new(&format!("(?i){}", p)).ok());
        Some(self.all_functions_iter().filter(move |func| {
            path_re
                .as_ref()
                .is_none_or(|re| re.is_match(&func.file_path))
                && body_re.is_match(&func.body)
        }))
    }

    /// Find functions in dirty files that call the given function name.
    pub fn find_callers(&self, name: &str) -> Vec<&FunctionInfo> {
        let target = name.to_lowercase();
        let (bare, owner_path) = crate::types::split_callee_edge(name);
        let mut results = Vec::new();
        let all_funcs = self.functions.values().chain(self.macros.values());
        for funcs in all_funcs {
            for func in funcs {
                if let Some(ref calls) = func.calls {
                    if calls.iter().any(|c| {
                        // Verbatim spelling, exactly as before.
                        c.callee().to_lowercase() == target
                            // A qualified query also matches a tagged edge
                            // whose owner the path names.
                            || c.owner().is_some_and(|owner| {
                                owner_path.is_some_and(|path| {
                                    c.callee() == bare
                                        && crate::types::qualifier_matches_path(owner, path)
                                })
                            })
                    }) {
                        results.push(func);
                    }
                }
            }
        }
        results
    }

    /// Get the callees of a function in the dirty overlay.
    pub fn find_callees(&self, name: &str) -> Option<Vec<String>> {
        self.find_function(name).and_then(|f| {
            f.calls.clone().map(|calls| {
                calls
                    .into_iter()
                    .map(|edge| edge.callee().to_string())
                    .collect()
            })
        })
    }

    /// Every macro row stored for one file: the dirty-file scope source.
    /// A dirty file's `#define`/`#undef` intervals cannot be rescanned (the
    /// overlay keeps rows, not text), so each overlay macro row stands as
    /// its own single-interval scope.
    pub(crate) fn file_macros(&self, file_path: &str) -> Vec<&FunctionInfo> {
        self.macros
            .values()
            .flatten()
            .filter(|row| row.file_path == file_path)
            .collect()
    }

    /// Every file the overlay holds rows for: the dirty set at this
    /// snapshot. Handover re-derivation walks these files' macro bodies.
    pub(crate) fn dirty_files(&self) -> Vec<String> {
        self.dirty_manifest.keys().cloned().collect()
    }

    /// Check if a file path has uncommitted changes.
    pub fn is_dirty(&self, file_path: &str) -> bool {
        self.dirty_manifest.contains_key(file_path)
    }

    /// Check if a file was deleted in the working directory.
    pub fn is_deleted(&self, file_path: &str) -> bool {
        self.deleted_files.contains(file_path)
    }

    /// Returns true if no dirty files were detected.
    pub fn is_empty(&self) -> bool {
        self.dirty_manifest.is_empty() && self.deleted_files.is_empty()
    }

    /// The commit HEAD named when this overlay was built. Its dirty and
    /// deleted paths are relative to that commit and to no other.
    pub fn head_sha(&self) -> Option<&str> {
        self.head_sha.as_deref()
    }

    /// Whether this overlay was built with `sha` checked out.
    pub fn built_at(&self, sha: &str) -> bool {
        self.head_sha() == Some(sha)
    }

    /// Number of dirty files indexed.
    pub fn dirty_file_count(&self) -> usize {
        self.dirty_manifest.len()
    }

    /// Number of deleted files detected.
    pub fn deleted_file_count(&self) -> usize {
        self.deleted_files.len()
    }

    /// Number of functions (including macros) in the overlay.
    pub fn function_count(&self) -> usize {
        self.functions.values().map(|v| v.len()).sum::<usize>()
            + self.macros.values().map(|v| v.len()).sum::<usize>()
    }

    /// Number of types in the overlay.
    pub fn type_count(&self) -> usize {
        self.types.values().map(|v| v.len()).sum::<usize>()
    }

    /// Get the set of file paths that are dirty (modified or new).
    pub fn dirty_file_paths(&self) -> &HashMap<String, String> {
        &self.dirty_manifest
    }

    /// Returns `#include` directives for a dirty file, or `None` if clean or unparsed.
    pub fn includes_for_file(&self, file_path: &str) -> Option<&[FileInclude]> {
        self.file_cache
            .get(file_path)
            .and_then(|entry| entry.includes.as_deref())
    }

    /// Get the set of deleted file paths.
    pub fn deleted_file_paths(&self) -> &HashSet<String> {
        &self.deleted_files
    }

    /// Paths modified, staged, or deleted in the working copy.
    pub fn overlaid_paths(&self) -> HashSet<String> {
        self.dirty_manifest
            .keys()
            .chain(&self.deleted_files)
            .cloned()
            .collect()
    }

    /// Iterator over all functions and macros in the overlay.
    pub fn all_functions_iter(&self) -> impl Iterator<Item = &FunctionInfo> {
        self.functions
            .values()
            .flatten()
            .chain(self.macros.values().flatten())
    }

    /// Iterator over all types in the overlay.
    pub fn all_types_iter(&self) -> impl Iterator<Item = &TypeInfo> {
        self.types.values().flatten()
    }

    // --- Private helpers ---

    /// Select the best function from multiple matches (prefers .c over .h, longer body).
    fn best_function(matches: &[FunctionInfo]) -> Option<&FunctionInfo> {
        if matches.is_empty() {
            return None;
        }
        if matches.len() == 1 {
            return Some(&matches[0]);
        }
        matches.iter().max_by(|a, b| {
            let a_is_source = a.file_path.ends_with(".c");
            let b_is_source = b.file_path.ends_with(".c");
            if a_is_source != b_is_source {
                return a_is_source.cmp(&b_is_source);
            }
            a.body.len().cmp(&b.body.len())
        })
    }
}

/// Extract mtime as (seconds, nanoseconds) from file metadata.
fn mtime_from_metadata(meta: &std::fs::Metadata) -> (u64, u32) {
    match meta.modified() {
        Ok(mtime) => match mtime.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => (d.as_secs(), d.subsec_nanos()),
            Err(_) => (0, 0),
        },
        Err(_) => (0, 0),
    }
}

/// Record one dirty file: manifest entry, analyze-list slot and an empty
/// cache entry the analysis pass fills in. Shared by the index walk and
/// the committed-link typechange check so both classify identically.
#[allow(clippy::too_many_arguments)]
fn mark_dirty_file(
    rel_path: &str,
    abs_path: &std::path::Path,
    meta: &std::fs::Metadata,
    content: String,
    dirty_manifest: &mut HashMap<String, String>,
    dirty_files_to_analyze: &mut Vec<(String, std::path::PathBuf)>,
    file_cache: &mut HashMap<String, FileCacheEntry>,
) {
    let (mtime_secs, mtime_nanos) = mtime_from_metadata(meta);
    let size = meta.len();
    let content_hash = compute_blake3_hash(&content);
    dirty_manifest.insert(rel_path.to_string(), content_hash.clone());
    dirty_files_to_analyze.push((rel_path.to_string(), abs_path.to_path_buf()));
    file_cache.insert(
        rel_path.to_string(),
        FileCacheEntry {
            mtime_secs,
            mtime_nanos,
            size,
            content_hash,
            functions: Vec::new(),
            types: Vec::new(),
            macros: Vec::new(),
            includes: None,
        },
    );
}

/// Insert analysis results into the aggregated symbol maps.
fn insert_symbols(
    file_functions: &[FunctionInfo],
    file_types: &[TypeInfo],
    file_macros: &[FunctionInfo],
    functions: &mut HashMap<String, Vec<FunctionInfo>>,
    types: &mut HashMap<String, Vec<TypeInfo>>,
    macros: &mut HashMap<String, Vec<FunctionInfo>>,
) {
    for func in file_functions {
        functions
            .entry(func.name.to_lowercase())
            .or_default()
            .push(func.clone());
    }
    for ty in file_types {
        types
            .entry(ty.name.to_lowercase())
            .or_default()
            .push(ty.clone());
    }
    for mac in file_macros {
        macros
            .entry(mac.name.to_lowercase())
            .or_default()
            .push(mac.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Stage and commit everything, without inheriting the developer's git
    /// configuration. Mirrors what create_test_repo does for its first commit.
    fn git_commit(repo_path: &std::path::Path, message: &str) {
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(repo_path)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", message])
            .current_dir(repo_path)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .unwrap();
    }

    /// Helper to create a git repo in a temp directory with an initial commit
    fn create_test_repo() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmpdir = tempfile::tempdir().unwrap();
        let repo_path = tmpdir.path().to_path_buf();

        // Initialize a git repo using gix
        let _repo = gix::init(&repo_path).unwrap();

        // Create a C source file
        let src_path = repo_path.join("test.c");
        fs::write(
            &src_path,
            r#"
#include <stdio.h>

int add(int a, int b) {
    return a + b;
}

void hello(void) {
    printf("hello\n");
}
"#,
        )
        .unwrap();

        // Create a header file
        let hdr_path = repo_path.join("test.h");
        fs::write(
            &hdr_path,
            r#"
#ifndef TEST_H
#define TEST_H

int add(int a, int b);
void hello(void);

#endif
"#,
        )
        .unwrap();

        // Stage and commit using git CLI (gix commit API is complex)
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&repo_path)
            // Do not inherit developer's git configuration.
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "initial"])
            .current_dir(&repo_path)
            // Do not inherit developer's git configuration.
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .unwrap();

        (tmpdir, repo_path)
    }

    #[test]
    fn test_clean_repo_produces_empty_index() {
        let (_tmpdir, repo_path) = create_test_repo();
        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert!(index.is_empty());
        assert_eq!(index.function_count(), 0);
        assert_eq!(index.type_count(), 0);
    }

    #[test]
    fn test_modified_file_detected() {
        let (_tmpdir, repo_path) = create_test_repo();

        // Modify test.c
        fs::write(
            repo_path.join("test.c"),
            r#"
#include <stdio.h>

int add(int a, int b) {
    return a + b + 1;  // modified
}

int subtract(int a, int b) {
    return a - b;
}

void hello(void) {
    printf("hello world\n");
}
"#,
        )
        .unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert!(!index.is_empty());
        assert!(index.is_dirty("test.c"));
        assert!(!index.is_dirty("test.h"));
        assert!(!index.is_deleted("test.c"));

        // Should find the new subtract function
        assert!(index.find_function("subtract").is_some());
        // Should find the modified add function
        assert!(index.find_function("add").is_some());
    }

    #[test]
    fn test_new_file_detected() {
        let (_tmpdir, repo_path) = create_test_repo();

        // Add a new file and stage it (git add) so it appears in the index
        fs::write(
            repo_path.join("new.c"),
            r#"
int multiply(int a, int b) {
    return a * b;
}
"#,
        )
        .unwrap();
        std::process::Command::new("git")
            .args(["add", "new.c"])
            .current_dir(&repo_path)
            // Do not inherit developer's git configuration.
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert!(!index.is_empty());
        assert!(index.is_dirty("new.c"));
        assert!(index.find_function("multiply").is_some());
    }

    /// The index can hold a whole, valid tree that is not HEAD's: after a
    /// soft reset every file matches the index, and what HEAD lacks shows
    /// only against HEAD's own tree.
    #[test]
    fn a_soft_reset_leaves_the_commit_dirty() {
        let (_tmpdir, repo_path) = create_test_repo();
        fs::write(
            repo_path.join("test.c"),
            "int subtract(int a, int b) { return a - b; }\n",
        )
        .unwrap();
        fs::remove_file(repo_path.join("test.h")).unwrap();
        git_commit(&repo_path, "second");
        assert!(WorkdirIndex::build(&repo_path).unwrap().is_empty());

        let status = std::process::Command::new("git")
            .args(["reset", "--soft", "HEAD~1"])
            .current_dir(&repo_path)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .status()
            .unwrap();
        assert!(status.success());

        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert!(index.is_dirty("test.c"));
        assert!(index.find_function("subtract").is_some());
        assert!(index.is_deleted("test.h"));
    }

    #[test]
    fn test_deleted_file_detected() {
        let (_tmpdir, repo_path) = create_test_repo();

        // Delete test.c
        fs::remove_file(repo_path.join("test.c")).unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert!(!index.is_empty());
        assert!(index.is_deleted("test.c"));
        assert!(!index.is_dirty("test.c"));
    }

    #[cfg(unix)]
    #[test]
    fn a_committed_symlink_is_not_a_dirty_file() {
        // A committed symlink is not a file to parse: the index reader
        // skips non-blob entries, so the overlay must too. Before the
        // skip, the link fell into the "staged new file" branch and was
        // re-parsed on every build.
        let (_tmpdir, repo_path) = create_test_repo();
        std::os::unix::fs::symlink("test.c", repo_path.join("link.c")).unwrap();
        git_commit(&repo_path, "add link");

        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert_eq!(
            index.dirty_file_count(),
            0,
            "a committed link is clean, not parsed"
        );
        assert!(!index.is_dirty("link.c"));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_replaced_by_a_link_is_dirty() {
        // Typechange file -> link: the workdir no longer holds the
        // committed content, so the overlay must re-read it.
        let (_tmpdir, repo_path) = create_test_repo();
        fs::remove_file(repo_path.join("test.c")).unwrap();
        std::os::unix::fs::symlink("test.h", repo_path.join("test.c")).unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert!(index.is_dirty("test.c"), "a link over a file is a change");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_replaced_by_a_file_is_dirty() {
        // Typechange link -> file: new content under a path the DB never
        // held has to be read, even though committed links are skipped.
        let (_tmpdir, repo_path) = create_test_repo();
        std::os::unix::fs::symlink("test.c", repo_path.join("link.c")).unwrap();
        git_commit(&repo_path, "add link");
        fs::remove_file(repo_path.join("link.c")).unwrap();
        fs::write(repo_path.join("link.c"), "int fresh(void) { return 1; }\n").unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        assert!(
            index.is_dirty("link.c"),
            "a file over a link is new content"
        );
        assert!(index.find_function("fresh").is_some());
    }

    #[test]
    fn test_merged_manifest() {
        let (_tmpdir, repo_path) = create_test_repo();

        // Modify test.c and stage a new file
        fs::write(
            repo_path.join("test.c"),
            "int changed(void) { return 1; }\n",
        )
        .unwrap();
        fs::write(
            repo_path.join("new.c"),
            "int new_func(void) { return 2; }\n",
        )
        .unwrap();
        std::process::Command::new("git")
            .args(["add", "new.c"])
            .current_dir(&repo_path)
            // Do not inherit developer's git configuration.
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();

        // Create a fake HEAD manifest
        let mut head_manifest = HashMap::new();
        head_manifest.insert("test.c".to_string(), "abc123".to_string());
        head_manifest.insert("test.h".to_string(), "def456".to_string());

        let merged = index.merged_manifest(&head_manifest);

        // test.c should have the dirty hash, not the HEAD hash
        assert_ne!(merged.get("test.c").unwrap(), "abc123");
        // test.h should be unchanged
        assert_eq!(merged.get("test.h").unwrap(), "def456");
        // new.c should be added (it's staged)
        assert!(merged.contains_key("new.c"));
    }

    #[test]
    fn test_find_callers_in_overlay() {
        let (_tmpdir, repo_path) = create_test_repo();

        fs::write(
            repo_path.join("test.c"),
            r#"
int add(int a, int b) {
    return a + b;
}

int compute(int x) {
    return add(x, 1);
}
"#,
        )
        .unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        let callers = index.find_callers("add");
        assert!(!callers.is_empty());
        assert!(callers.iter().any(|f| f.name == "compute"));
    }

    #[test]
    fn test_distinct_reference_counts_counts_each_caller_once() {
        let (_tmpdir, repo_path) = create_test_repo();

        fs::write(repo_path.join("lib.rs"), "pub fn target() {}\n").unwrap();
        git_commit(&repo_path, "add lib.rs");

        // `caller_one` calls `target` both bare and through `self`, which
        // records a plain and a tagged edge with the same callee name.
        fs::write(
            repo_path.join("lib.rs"),
            r#"
pub struct Widget;

pub fn target() {}

impl Widget {
    pub fn target(&self) {}

    pub fn caller_one(&self) {
        target();
        self.target();
    }
}

pub fn caller_two() {
    target();
}
"#,
        )
        .unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        let caller_one = index
            .functions
            .values()
            .flatten()
            .find(|f| f.name == "caller_one")
            .expect("caller_one indexed");
        let callees: Vec<&str> = caller_one
            .calls
            .iter()
            .flatten()
            .map(|edge| edge.callee())
            .collect();
        assert_eq!(callees, ["target", "target"], "setup: two edges, one name");

        let targets: HashSet<String> = ["target".to_string()].into_iter().collect();
        let (function_counts, _) = index.distinct_reference_counts(&targets, &HashSet::new());
        assert_eq!(function_counts.get("target"), Some(&2));
    }

    #[test]
    fn test_grep_functions() {
        let (_tmpdir, repo_path) = create_test_repo();

        fs::write(
            repo_path.join("test.c"),
            r#"
int special_value(void) {
    return 42;
}

int other(void) {
    return 0;
}
"#,
        )
        .unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        let results = index.grep_functions("42", None);
        assert!(!results.is_empty());
        assert!(results.iter().any(|f| f.name == "special_value"));
        // "other" should not match
        assert!(!results.iter().any(|f| f.name == "other"));
    }

    #[test]
    fn test_regex_search() {
        let (_tmpdir, repo_path) = create_test_repo();

        fs::write(
            repo_path.join("test.c"),
            r#"
int foo_bar(void) { return 1; }
int foo_baz(void) { return 2; }
int unrelated(void) { return 3; }
"#,
        )
        .unwrap();

        let index = WorkdirIndex::build(&repo_path).unwrap();
        let results = index.find_functions_regex("foo_.*");
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_incremental_reuses_cache() {
        let (_tmpdir, repo_path) = create_test_repo();

        // Modify test.c
        fs::write(
            repo_path.join("test.c"),
            r#"
int modified_func(void) { return 42; }
"#,
        )
        .unwrap();

        // First build
        let index1 = WorkdirIndex::build(&repo_path).unwrap();
        assert!(index1.find_function("modified_func").is_some());
        assert_eq!(index1.dirty_file_count(), 1);

        // Second build (incremental) — file hasn't changed, should reuse cache
        let index2 = WorkdirIndex::build_incremental(&repo_path, Some(&index1)).unwrap();
        assert!(index2.find_function("modified_func").is_some());
        assert_eq!(index2.dirty_file_count(), 1);

        // Modify the file again
        fs::write(
            repo_path.join("test.c"),
            r#"
int another_func(void) { return 99; }
"#,
        )
        .unwrap();

        // Third build (incremental) — file changed, should re-analyze
        let index3 = WorkdirIndex::build_incremental(&repo_path, Some(&index2)).unwrap();
        assert!(index3.find_function("another_func").is_some());
        assert!(index3.find_function("modified_func").is_none());
    }
}
