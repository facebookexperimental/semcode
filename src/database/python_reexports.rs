// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Storage for Python package re-exports: one row per name an
// `__init__.py` binds through a relative from-import. Only
// singleton bindings are recorded (the extractor drops a name
// bound to two sources), so the MRO walk chases these one hop
// without guessing.
use anyhow::Result;
use arrow::array::{ArrayRef, RecordBatch, RecordBatchIterator, StringBuilder};
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::query::ExecutableQuery;
use std::sync::Arc;

use crate::database::get_column;
use crate::types::PythonReexport;

pub struct PythonReexportStore {
    connection: Connection,
}

impl PythonReexportStore {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    /// Insert re-export edges, replacing any already recorded for
    /// the same binding. A binding is identified by the module,
    /// the name, and where it was read.
    pub async fn insert_batch(&self, rows: Vec<PythonReexport>) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let rows = crate::database::one_row_per_key(rows, |row| {
            (
                row.module.clone(),
                row.name.clone(),
                row.file_path.clone(),
                row.git_file_hash.clone(),
            )
        });

        let table = self
            .connection
            .open_table("python_reexports")
            .execute()
            .await?;

        let mut module = StringBuilder::new();
        let mut name = StringBuilder::new();
        let mut source_module = StringBuilder::new();
        let mut source_name = StringBuilder::new();
        let mut file_path = StringBuilder::new();
        let mut git_file_hash = StringBuilder::new();

        for row in &rows {
            module.append_value(&row.module);
            name.append_value(&row.name);
            source_module.append_value(&row.source_module);
            source_name.append_value(&row.source_name);
            file_path.append_value(&row.file_path);
            git_file_hash.append_value(&row.git_file_hash);
        }

        let batch = RecordBatch::try_from_iter(vec![
            ("module", Arc::new(module.finish()) as ArrayRef),
            ("name", Arc::new(name.finish()) as ArrayRef),
            (
                "source_module",
                Arc::new(source_module.finish()) as ArrayRef,
            ),
            ("source_name", Arc::new(source_name.finish()) as ArrayRef),
            ("file_path", Arc::new(file_path.finish()) as ArrayRef),
            (
                "git_file_hash",
                Arc::new(git_file_hash.finish()) as ArrayRef,
            ),
        ])?;

        let mut merge_insert =
            table.merge_insert(&["module", "name", "file_path", "git_file_hash"]);
        merge_insert
            .when_matched_update_all(None)
            .when_not_matched_insert_all();
        let schema = batch.schema();
        merge_insert
            .execute(Box::new(RecordBatchIterator::new(vec![Ok(batch)], schema)))
            .await?;

        Ok(())
    }

    /// Every recorded binding. Small like the base rows; the walk
    /// reads it once and filters to the revision in memory.
    pub async fn get_all(&self) -> Result<Vec<PythonReexport>> {
        let table = self
            .connection
            .open_table("python_reexports")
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

    fn row_from_batch(batch: &RecordBatch, row: usize) -> Result<PythonReexport> {
        use arrow::array::StringArray;

        let text = |name: &str| -> Result<String> {
            Ok(get_column::<StringArray>(batch, name)?
                .value(row)
                .to_string())
        };

        Ok(PythonReexport {
            module: text("module")?,
            name: text("name")?,
            source_module: text("source_module")?,
            source_name: text("source_name")?,
            file_path: text("file_path")?,
            git_file_hash: text("git_file_hash")?,
        })
    }
}
