// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Storage for Python class-body assignment names: one row per
// (class, name) bound by assignment rather than `def`. The MRO
// scan stops opaque at these instead of walking past them to an
// ancestor the runtime would never reach.
use anyhow::Result;
use arrow::array::{ArrayRef, RecordBatch, RecordBatchIterator, StringBuilder};
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::query::ExecutableQuery;
use std::sync::Arc;

use crate::database::get_column;
use crate::types::PythonClassAttr;

pub struct PythonClassAttrStore {
    connection: Connection,
}

impl PythonClassAttrStore {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    /// Insert assignment names, replacing any already recorded for
    /// the same binding. Identified by the class, the name, and
    /// where it was read.
    pub async fn insert_batch(&self, rows: Vec<PythonClassAttr>) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let rows = crate::database::one_row_per_key(rows, |row| {
            (
                row.class_dotted.clone(),
                row.name.clone(),
                row.file_path.clone(),
                row.git_file_hash.clone(),
            )
        });

        let table = self
            .connection
            .open_table("python_class_attrs")
            .execute()
            .await?;

        let mut class_dotted = StringBuilder::new();
        let mut name = StringBuilder::new();
        let mut file_path = StringBuilder::new();
        let mut git_file_hash = StringBuilder::new();

        for row in &rows {
            class_dotted.append_value(&row.class_dotted);
            name.append_value(&row.name);
            file_path.append_value(&row.file_path);
            git_file_hash.append_value(&row.git_file_hash);
        }

        let batch = RecordBatch::try_from_iter(vec![
            ("class_dotted", Arc::new(class_dotted.finish()) as ArrayRef),
            ("name", Arc::new(name.finish()) as ArrayRef),
            ("file_path", Arc::new(file_path.finish()) as ArrayRef),
            (
                "git_file_hash",
                Arc::new(git_file_hash.finish()) as ArrayRef,
            ),
        ])?;

        let mut merge_insert =
            table.merge_insert(&["class_dotted", "name", "file_path", "git_file_hash"]);
        merge_insert
            .when_matched_update_all(None)
            .when_not_matched_insert_all();
        let schema = batch.schema();
        merge_insert
            .execute(Box::new(RecordBatchIterator::new(vec![Ok(batch)], schema)))
            .await?;

        Ok(())
    }

    /// Every recorded name. Small like the base rows; the walk
    /// reads it once and filters to the revision in memory.
    pub async fn get_all(&self) -> Result<Vec<PythonClassAttr>> {
        let table = self
            .connection
            .open_table("python_class_attrs")
            .execute()
            .await?;
        let batches: Vec<RecordBatch> = table.query().execute().await?.try_collect().await?;

        let mut rows = Vec::new();
        for batch in &batches {
            for row in 0..batch.num_rows() {
                rows.push(Self::row_from_batch(batch, row)?);
            }
        }

        Ok(rows)
    }

    fn row_from_batch(batch: &RecordBatch, row: usize) -> Result<PythonClassAttr> {
        use arrow::array::StringArray;

        let text = |name: &str| -> Result<String> {
            Ok(get_column::<StringArray>(batch, name)?
                .value(row)
                .to_string())
        };

        Ok(PythonClassAttr {
            class_dotted: text("class_dotted")?,
            name: text("name")?,
            file_path: text("file_path")?,
            git_file_hash: text("git_file_hash")?,
        })
    }
}
