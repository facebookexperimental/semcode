// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Storage for data accesses on structs: every `s->tag` in C, with how it
// is touched (read, written, address-taken) and what the containing file
// proves about the receiver's type. Owning structs resolve at query time
// against the types table, the dispatch-sites join pattern.
use anyhow::Result;
use arrow::array::{ArrayRef, Int64Builder, RecordBatch, RecordBatchIterator, StringBuilder};
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::query::{ExecutableQuery, QueryBase};
use std::sync::Arc;

use crate::database::get_column;
use crate::types::DataAccess;

pub struct DataAccessStore {
    connection: Connection,
}

impl DataAccessStore {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    /// Insert data accesses, replacing any already recorded for the same
    /// site. A site is identified by where it is and what it names, so
    /// reindexing unchanged content stores the same rows again rather
    /// than duplicating them.
    pub async fn insert_batch(&self, accesses: Vec<DataAccess>) -> Result<()> {
        if accesses.is_empty() {
            return Ok(());
        }
        // A batch spanning commits holds the same file at the same hash twice,
        // and merge_insert refuses a batch with two source rows for one target.
        let accesses = crate::database::one_row_per_key(accesses, |access| {
            (
                access.file_path.clone(),
                access.git_file_hash.clone(),
                access.byte_start,
                access.name.clone(),
            )
        });

        let table = self
            .connection
            .open_table("data_accesses")
            .execute()
            .await?;

        let mut caller = StringBuilder::new();
        let mut file_path = StringBuilder::new();
        let mut git_file_hash = StringBuilder::new();
        let mut byte_start = Int64Builder::new();
        let mut line = Int64Builder::new();
        let mut name = StringBuilder::new();
        let mut container_type = StringBuilder::new();
        let mut container_base_type = StringBuilder::new();
        let mut container_field = StringBuilder::new();
        let mut access = StringBuilder::new();
        let mut receiver_expr = StringBuilder::new();

        for site in &accesses {
            caller.append_value(&site.caller_name);
            file_path.append_value(&site.file_path);
            git_file_hash.append_value(&site.git_file_hash);
            byte_start.append_value(site.byte_start as i64);
            line.append_value(site.line as i64);
            name.append_value(&site.name);
            container_type.append_option(site.container_type.as_deref());
            container_base_type.append_option(site.container_base_type.as_deref());
            container_field.append_option(site.container_field.as_deref());
            access.append_value(site.access.as_str());
            receiver_expr.append_option(site.receiver_expr.as_deref());
        }

        let batch = RecordBatch::try_from_iter(vec![
            ("caller_name", Arc::new(caller.finish()) as ArrayRef),
            ("file_path", Arc::new(file_path.finish()) as ArrayRef),
            (
                "git_file_hash",
                Arc::new(git_file_hash.finish()) as ArrayRef,
            ),
            ("byte_start", Arc::new(byte_start.finish()) as ArrayRef),
            ("line", Arc::new(line.finish()) as ArrayRef),
            ("name", Arc::new(name.finish()) as ArrayRef),
            (
                "container_type",
                Arc::new(container_type.finish()) as ArrayRef,
            ),
            (
                "container_base_type",
                Arc::new(container_base_type.finish()) as ArrayRef,
            ),
            (
                "container_field",
                Arc::new(container_field.finish()) as ArrayRef,
            ),
            ("access", Arc::new(access.finish()) as ArrayRef),
            (
                "receiver_expr",
                Arc::new(receiver_expr.finish()) as ArrayRef,
            ),
        ])?;

        let mut merge_insert =
            table.merge_insert(&["file_path", "git_file_hash", "byte_start", "name"]);
        merge_insert
            .when_matched_update_all(None)
            .when_not_matched_insert_all();
        let schema = batch.schema();
        merge_insert
            .execute(Box::new(RecordBatchIterator::new(vec![Ok(batch)], schema)))
            .await?;

        Ok(())
    }

    pub async fn find_by_name(&self, name: &str) -> Result<Vec<DataAccess>> {
        self.find_where("name", name).await
    }

    /// Every access through a receiver the file types as the named struct.
    /// Untyped receivers join nothing: the row records only what its file
    /// proves, and guessing an owner would invent accesses.
    pub async fn find_by_container(&self, container: &str) -> Result<Vec<DataAccess>> {
        self.find_where("container_type", container).await
    }

    pub async fn find_by_caller(&self, caller_name: &str) -> Result<Vec<DataAccess>> {
        self.find_where("caller_name", caller_name).await
    }

    async fn find_where(&self, column: &str, value: &str) -> Result<Vec<DataAccess>> {
        let table = self
            .connection
            .open_table("data_accesses")
            .execute()
            .await?;
        // Equality, not regexp_match: backslash is literal here, so only
        // the quote is escaped, as in the dispatch-sites and
        // argument-functions stores.
        let escaped = value.replace('\'', "''");
        let batches: Vec<RecordBatch> = table
            .query()
            .only_if(format!("{column} = '{escaped}'"))
            .execute()
            .await?
            .try_collect()
            .await?;

        let mut accesses = Vec::new();
        for batch in &batches {
            for row in 0..batch.num_rows() {
                accesses.push(Self::access_from_batch(batch, row)?);
            }
        }

        Ok(accesses)
    }

    fn access_from_batch(batch: &RecordBatch, row: usize) -> Result<DataAccess> {
        use arrow::array::{Array, Int64Array, StringArray};

        use crate::types::AccessKind;

        let text = |name: &str| -> Result<String> {
            Ok(get_column::<StringArray>(batch, name)?
                .value(row)
                .to_string())
        };
        let optional_text = |name: &str| -> Result<Option<String>> {
            let column = get_column::<StringArray>(batch, name)?;
            Ok(if column.is_null(row) {
                None
            } else {
                Some(column.value(row).to_string())
            })
        };

        let access_text = text("access")?;
        let access = AccessKind::from_column_value(&access_text)
            .ok_or_else(|| anyhow::anyhow!("unknown access kind '{access_text}'"))?;

        Ok(DataAccess {
            caller_name: text("caller_name")?,
            file_path: text("file_path")?,
            git_file_hash: text("git_file_hash")?,
            byte_start: get_column::<Int64Array>(batch, "byte_start")?.value(row) as u64,
            line: get_column::<Int64Array>(batch, "line")?.value(row) as u32,
            name: text("name")?,
            container_type: optional_text("container_type")?,
            container_base_type: optional_text("container_base_type")?,
            container_field: optional_text("container_field")?,
            access,
            receiver_expr: optional_text("receiver_expr")?,
        })
    }
}
