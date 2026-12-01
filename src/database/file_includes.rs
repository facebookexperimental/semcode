// SPDX-License-Identifier: MIT OR Apache-2.0

use anyhow::Result;
use arrow::array::{
    Array, ArrayRef, BooleanArray, BooleanBuilder, RecordBatch, RecordBatchIterator, StringArray,
    StringBuilder, UInt32Array, UInt32Builder,
};
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::query::{ExecutableQuery, QueryBase};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::database::get_column;
use crate::types::FileInclude;

/// Serializes `file_includes` upserts across parallel inserter workers so
/// concurrent `merge_insert` calls do not conflict or write duplicate rows.
static FILE_INCLUDES_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

pub struct FileIncludeStore {
    connection: Connection,
}

impl FileIncludeStore {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    pub async fn insert_batch(&self, includes: Vec<FileInclude>) -> Result<()> {
        if includes.is_empty() {
            return Ok(());
        }
        let includes = crate::database::one_row_per_key(includes, |row| {
            (
                row.file_path.clone(),
                row.git_file_hash.clone(),
                row.line,
                row.target.clone(),
                row.is_system,
                row.is_next,
                row.is_computed,
                row.is_guarded,
            )
        });

        let _guard = FILE_INCLUDES_LOCK.lock().await;
        let table = self
            .connection
            .open_table("file_includes")
            .execute()
            .await?;

        let mut file_path = StringBuilder::new();
        let mut git_file_hash = StringBuilder::new();
        let mut line = UInt32Builder::new();
        let mut target = StringBuilder::new();
        let mut is_system = BooleanBuilder::new();
        let mut is_next = BooleanBuilder::new();
        let mut is_computed = BooleanBuilder::new();
        let mut is_guarded = BooleanBuilder::new();
        for inc in &includes {
            file_path.append_value(&inc.file_path);
            git_file_hash.append_value(&inc.git_file_hash);
            line.append_value(inc.line);
            target.append_value(&inc.target);
            is_system.append_value(inc.is_system);
            is_next.append_value(inc.is_next);
            is_computed.append_value(inc.is_computed);
            is_guarded.append_value(inc.is_guarded);
        }

        let batch = RecordBatch::try_from_iter(vec![
            ("file_path", Arc::new(file_path.finish()) as ArrayRef),
            (
                "git_file_hash",
                Arc::new(git_file_hash.finish()) as ArrayRef,
            ),
            ("line", Arc::new(line.finish()) as ArrayRef),
            ("target", Arc::new(target.finish()) as ArrayRef),
            ("is_system", Arc::new(is_system.finish()) as ArrayRef),
            ("is_next", Arc::new(is_next.finish()) as ArrayRef),
            ("is_computed", Arc::new(is_computed.finish()) as ArrayRef),
            ("is_guarded", Arc::new(is_guarded.finish()) as ArrayRef),
        ])?;

        let mut merge_insert = table.merge_insert(&[
            "file_path",
            "git_file_hash",
            "line",
            "target",
            "is_system",
            "is_next",
            "is_computed",
            "is_guarded",
        ]);
        merge_insert
            .when_matched_update_all(None)
            .when_not_matched_insert_all();
        let schema = batch.schema();
        merge_insert
            .execute(Box::new(RecordBatchIterator::new(vec![Ok(batch)], schema)))
            .await?;
        Ok(())
    }

    /// Fetch includes for `(file_path, git_file_hash)` pairs. Pushes both columns
    /// into the LanceDB filter to avoid scanning older revisions.
    pub async fn get_for_files(
        &self,
        files: &[(&str, &str)],
    ) -> Result<HashMap<String, Vec<FileInclude>>> {
        if files.is_empty() {
            return Ok(HashMap::new());
        }
        let table = self
            .connection
            .open_table("file_includes")
            .execute()
            .await?;

        let expected: HashMap<&str, &str> = files.iter().copied().collect();
        let mut out: HashMap<String, Vec<FileInclude>> = HashMap::new();

        for chunk in files.chunks(32) {
            let clauses: Vec<String> = chunk
                .iter()
                .map(|(path, hash)| {
                    format!(
                        "(file_path = '{}' AND git_file_hash = '{}')",
                        path.replace('\'', "''"),
                        hash.replace('\'', "''"),
                    )
                })
                .collect();
            let filter = clauses.join(" OR ");
            let batches = table
                .query()
                .only_if(filter)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            for batch in &batches {
                let file_paths = get_column::<StringArray>(batch, "file_path")?;
                let hashes = get_column::<StringArray>(batch, "git_file_hash")?;
                let lines = get_column::<UInt32Array>(batch, "line")?;
                let targets = get_column::<StringArray>(batch, "target")?;
                let is_systems = get_column::<BooleanArray>(batch, "is_system")?;
                let is_nexts = get_column::<BooleanArray>(batch, "is_next")?;
                let is_computeds = get_column::<BooleanArray>(batch, "is_computed")?;
                let is_guardeds = get_column::<BooleanArray>(batch, "is_guarded")?;
                for row in 0..batch.num_rows() {
                    let fp = file_paths.value(row);
                    let hash = hashes.value(row);
                    if expected.get(fp).copied() != Some(hash) {
                        continue;
                    }
                    out.entry(fp.to_string()).or_default().push(FileInclude {
                        file_path: fp.to_string(),
                        git_file_hash: hash.to_string(),
                        line: if lines.is_null(row) {
                            0
                        } else {
                            lines.value(row)
                        },
                        target: targets.value(row).to_string(),
                        is_system: !is_systems.is_null(row) && is_systems.value(row),
                        is_next: !is_nexts.is_null(row) && is_nexts.value(row),
                        is_computed: !is_computeds.is_null(row) && is_computeds.value(row),
                        is_guarded: !is_guardeds.is_null(row) && is_guardeds.value(row),
                    });
                }
            }
        }

        for list in out.values_mut() {
            list.sort_by(|a, b| {
                a.line
                    .cmp(&b.line)
                    .then(a.target.cmp(&b.target))
                    .then(a.is_system.cmp(&b.is_system))
                    .then(a.is_next.cmp(&b.is_next))
                    .then(a.is_computed.cmp(&b.is_computed))
                    .then(a.is_guarded.cmp(&b.is_guarded))
            });
            list.dedup();
        }
        Ok(out)
    }
}
