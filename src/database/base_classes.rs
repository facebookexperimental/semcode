// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Storage for direct base classes: one row per `class Child : ... Base`
// edge, as the file spells it. The transitive closure is walked at query
// time, so this holds only what each file proves about its own classes.
use anyhow::Result;
use arrow::array::{ArrayRef, RecordBatch, RecordBatchIterator, StringBuilder};
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::query::ExecutableQuery;
use std::sync::Arc;

use crate::database::get_column;
use crate::types::BaseClass;

pub struct BaseClassStore {
    connection: Connection,
}

impl BaseClassStore {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    /// Insert base-class edges, replacing any already recorded for the same
    /// edge. An edge is identified by the classes it joins and where it
    /// was read, so reindexing unchanged content stores the same rows
    /// again rather than duplicating them.
    pub async fn insert_batch(&self, rows: Vec<BaseClass>) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        // A batch spanning commits holds the same file at the same hash twice,
        // and merge_insert refuses a batch with two source rows for one target.
        let rows = crate::database::one_row_per_key(rows, |row| {
            (
                row.child.clone(),
                row.base.clone(),
                row.file_path.clone(),
                row.git_file_hash.clone(),
            )
        });

        let table = self.connection.open_table("base_classes").execute().await?;

        let mut child = StringBuilder::new();
        let mut base = StringBuilder::new();
        let mut file_path = StringBuilder::new();
        let mut git_file_hash = StringBuilder::new();

        for row in &rows {
            child.append_value(&row.child);
            base.append_value(&row.base);
            file_path.append_value(&row.file_path);
            git_file_hash.append_value(&row.git_file_hash);
        }

        let batch = RecordBatch::try_from_iter(vec![
            ("child", Arc::new(child.finish()) as ArrayRef),
            ("base", Arc::new(base.finish()) as ArrayRef),
            ("file_path", Arc::new(file_path.finish()) as ArrayRef),
            (
                "git_file_hash",
                Arc::new(git_file_hash.finish()) as ArrayRef,
            ),
        ])?;

        let mut merge_insert = table.merge_insert(&["child", "base", "file_path", "git_file_hash"]);
        merge_insert
            .when_matched_update_all(None)
            .when_not_matched_insert_all();
        let schema = batch.schema();
        merge_insert
            .execute(Box::new(RecordBatchIterator::new(vec![Ok(batch)], schema)))
            .await?;

        Ok(())
    }

    /// Every recorded edge. The table holds one row per inheritance edge,
    /// so this is small; the hierarchy walk reads it once and filters to
    /// the revision in memory, since the two sides spell classes
    /// differently and per-step equality would miss.
    pub async fn get_all(&self) -> Result<Vec<BaseClass>> {
        let table = self.connection.open_table("base_classes").execute().await?;
        let batches: Vec<RecordBatch> = table.query().execute().await?.try_collect().await?;

        let mut rows = Vec::new();
        for batch in &batches {
            for row in 0..batch.num_rows() {
                rows.push(Self::row_from_batch(batch, row)?);
            }
        }

        Ok(rows)
    }

    fn row_from_batch(batch: &RecordBatch, row: usize) -> Result<BaseClass> {
        use arrow::array::StringArray;

        let text = |name: &str| -> Result<String> {
            Ok(get_column::<StringArray>(batch, name)?
                .value(row)
                .to_string())
        };

        Ok(BaseClass {
            child: text("child")?,
            base: text("base")?,
            file_path: text("file_path")?,
            git_file_hash: text("git_file_hash")?,
        })
    }
}
