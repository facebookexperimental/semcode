// SPDX-License-Identifier: MIT OR Apache-2.0

use super::DatabaseManager;
use crate::database::{functions::FunctionMetadata, get_column};
use crate::types::FunctionInfo;
use anyhow::Result;
use arrow::array::{StringArray, UInt64Array};
use arrow::record_batch::RecordBatch;
use futures::TryStreamExt;
use lancedb::query::{ExecutableQuery, QueryBase, QueryExecutionOptions, Select};
use lancedb::Table;
use std::collections::{HashMap, HashSet};
use std::path::Path;

const HASH_WINDOW: usize = 500;
const CONTENT_SCAN_ROWS: u32 = 1024;
const FUNCTION_SCAN_ROWS: u32 = 128;

struct RevisionTree {
    repo: gix::ThreadSafeRepository,
    tree_id: gix::ObjectId,
}

impl RevisionTree {
    fn resolve(repo_path: &str, revision: &str) -> Result<Self> {
        let repo = gix::discover(repo_path)?;
        let tree_id = crate::git::resolve_to_commit(&repo, revision)?
            .tree()?
            .id()
            .detach();
        Ok(Self {
            repo: repo.into_sync(),
            tree_id,
        })
    }
}

enum GrepRevision {
    AnyRevision,
    Pinned(Box<RevisionTree>),
    // A failed lookup must not turn a revision-scoped grep into a search of all rows.
    Unresolved,
}

impl GrepRevision {
    fn resolve(repo_path: &str, revision: Option<&str>) -> Self {
        let Some(revision) = revision else {
            return Self::AnyRevision;
        };
        match RevisionTree::resolve(repo_path, revision) {
            Ok(tree) => Self::Pinned(Box::new(tree)),
            Err(error) => {
                tracing::error!("Failed to resolve grep revision {revision}: {error:#}");
                Self::Unresolved
            }
        }
    }
}

struct LimitedGrep<'a> {
    remaining: usize,
    selected: Vec<FunctionMetadata>,
    selected_ids: HashSet<u64>,
    overlaid: HashSet<String>,
    path_regex: Option<&'a regex::Regex>,
    revision: GrepRevision,
}

impl LimitedGrep<'_> {
    fn consume(&mut self, db: &DatabaseManager, batch: &RecordBatch) -> Result<bool> {
        let paths = get_column::<StringArray>(batch, "file_path")?;
        let hashes = get_column::<StringArray>(batch, "git_file_hash")?;
        let ids = get_column::<UInt64Array>(batch, "_rowid")?;
        let pinned = match &self.revision {
            GrepRevision::AnyRevision => None,
            GrepRevision::Pinned(revision) => Some(revision),
            // The scan still reads every batch and checks its columns.
            GrepRevision::Unresolved => return Ok(false),
        };
        let repo = pinned.map(|revision| revision.repo.to_thread_local());
        let tree = pinned
            .zip(repo.as_ref())
            .and_then(|(revision, repo)| repo.find_tree(revision.tree_id).ok());
        let mut path_hashes = HashMap::new();
        for (row, id) in ids.values().iter().copied().enumerate() {
            let path = paths.value(row);
            if self.selected_ids.contains(&id)
                || self.overlaid.contains(path)
                || self.path_regex.is_some_and(|re| !re.is_match(path))
            {
                continue;
            }
            if pinned.is_some() {
                let expected = path_hashes.entry(path).or_insert_with(|| {
                    tree.as_ref()?
                        .lookup_entry_by_path(Path::new(path))
                        .ok()
                        .flatten()
                        .map(|entry| entry.object_id().to_string())
                });
                if expected.as_deref() != Some(hashes.value(row)) {
                    continue;
                }
            }
            match db
                .function_store
                .extract_function_metadata_from_batch(batch, row)
            {
                Ok(Some(meta)) => {
                    if self.selected.len() == self.remaining {
                        return Ok(true);
                    }
                    self.selected.push(meta);
                    // A legacy content shard can contain the same hash in multiple
                    // windows. Dedup physical rows, not functions sharing a body.
                    self.selected_ids.insert(id);
                }
                Ok(None) => {}
                Err(e) => tracing::warn!("Skipping row {row} in batch: {e}"),
            }
        }
        Ok(false)
    }

    async fn scan_hashes(
        &mut self,
        db: &DatabaseManager,
        table: &Table,
        hashes: &HashSet<String>,
    ) -> Result<bool> {
        let list = hashes
            .iter()
            .map(|hash| format!("'{}'", hash.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");
        let mut batches = table
            .query()
            .with_row_id()
            .only_if(format!("body_hash IN ({list})"))
            .execute_with_options(scan_options(FUNCTION_SCAN_ROWS))
            .await?;
        while let Some(batch) = batches.try_next().await? {
            if self.consume(db, &batch)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn scan(&mut self, db: &DatabaseManager, pattern: &str, window: usize) -> Result<bool> {
        let filter = format!("regexp_like(content, '{}')", pattern.replace('\'', "''"));
        let mut functions = None;
        let mut hashes = HashSet::new();
        for shard in 0..16u8 {
            let table = db
                .connection
                .open_table(format!("content_{shard}"))
                .execute()
                .await?;
            let mut batches = table
                .query()
                .select(Select::columns(&["blake3_hash"]))
                .only_if(&filter)
                .execute_with_options(scan_options(CONTENT_SCAN_ROWS))
                .await?;
            while let Some(batch) = batches.try_next().await? {
                for hash in get_column::<StringArray>(&batch, "blake3_hash")?
                    .iter()
                    .flatten()
                {
                    hashes.insert(hash.to_owned());
                    if hashes.len() == window
                        && self.scan_window(db, &mut functions, &mut hashes).await?
                    {
                        return Ok(true);
                    }
                }
            }
        }
        // Sparse matches should share one functions query across shards rather
        // than paying for a separate scan at each shard boundary.
        if hashes.is_empty() {
            return Ok(false);
        }
        self.scan_window(db, &mut functions, &mut hashes).await
    }

    async fn scan_window(
        &mut self,
        db: &DatabaseManager,
        functions: &mut Option<Table>,
        hashes: &mut HashSet<String>,
    ) -> Result<bool> {
        // A single table handle keeps row IDs meaningful across windows.
        let table = match functions {
            Some(table) => table,
            None => functions.insert(db.connection.open_table("functions").execute().await?),
        };
        let extra = self.scan_hashes(db, table, hashes).await?;
        hashes.clear();
        Ok(extra)
    }
}

fn scan_options(rows: u32) -> QueryExecutionOptions {
    let mut options = QueryExecutionOptions::default();
    options.max_batch_length = rows;
    options
}

impl DatabaseManager {
    pub(super) async fn grep_function_bodies_limited(
        &self,
        pattern: &str,
        path_pattern: Option<&str>,
        path_regex: Option<&regex::Regex>,
        limit: usize,
        git_sha: Option<&str>,
    ) -> Result<(Vec<FunctionInfo>, bool)> {
        self.grep_body_windows(
            pattern,
            path_pattern,
            path_regex,
            limit,
            git_sha,
            HASH_WINDOW,
        )
        .await
    }

    pub(super) async fn grep_body_windows(
        &self,
        pattern: &str,
        path_pattern: Option<&str>,
        path_regex: Option<&regex::Regex>,
        limit: usize,
        git_sha: Option<&str>,
        window: usize,
    ) -> Result<(Vec<FunctionInfo>, bool)> {
        let (mut results, overlaid, overlay_extra) = git_sha
            .map(|sha| {
                self.with_workdir(sha, |workdir| {
                    let mut matches = workdir
                        .grep_functions_iter(pattern, path_pattern)
                        .into_iter()
                        .flatten();
                    let selected = matches.by_ref().take(limit).cloned().collect::<Vec<_>>();
                    (selected, workdir.overlaid_paths(), matches.next().is_some())
                })
            })
            .unwrap_or_default();
        let revision = GrepRevision::resolve(&self.git_repo_path, git_sha);
        let mut search = LimitedGrep {
            remaining: limit - results.len(),
            selected: Vec::new(),
            selected_ids: HashSet::new(),
            overlaid,
            path_regex,
            revision,
        };
        // Even an overflowing overlay must not mask an invalid DB regex.
        let db_extra = search.scan(self, pattern, window).await?;
        results.extend(
            self.function_store
                .load_function_bodies(search.selected)
                .await?,
        );
        Ok((results, overlay_extra || db_extra))
    }
}
