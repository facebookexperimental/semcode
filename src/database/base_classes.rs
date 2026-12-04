// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Storage for direct base classes: one row per `class Child : ... Base`
// edge, as the file spells it. The transitive closure is walked at query
// time, so this holds only what each file proves about its own classes.
use anyhow::Result;
use arrow::array::{
    Array, ArrayRef, Int64Builder, RecordBatch, RecordBatchIterator, StringBuilder,
};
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
        let mut ordinal = Int64Builder::new();
        let mut file_path = StringBuilder::new();
        let mut git_file_hash = StringBuilder::new();

        for row in &rows {
            child.append_value(&row.child);
            base.append_value(&row.base);
            match row.ordinal {
                Some(position) => ordinal.append_value(position),
                None => ordinal.append_null(),
            }
            file_path.append_value(&row.file_path);
            git_file_hash.append_value(&row.git_file_hash);
        }

        let batch = RecordBatch::try_from_iter(vec![
            ("child", Arc::new(child.finish()) as ArrayRef),
            ("base", Arc::new(base.finish()) as ArrayRef),
            ("ordinal", Arc::new(ordinal.finish()) as ArrayRef),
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
        // Rows written before ordinals existed read back null, which
        // is why the column stays nullable: the walk treats those
        // rows as unordered rather than misordering them at zero. A
        // table predating the column reads the same way.
        let ordinal = batch
            .column_by_name("ordinal")
            .and_then(|column| column.as_any().downcast_ref::<arrow::array::Int64Array>())
            .and_then(|array| {
                if array.is_null(row) {
                    None
                } else {
                    Some(array.value(row))
                }
            });

        Ok(BaseClass {
            child: text("child")?,
            base: text("base")?,
            ordinal,
            file_path: text("file_path")?,
            git_file_hash: text("git_file_hash")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow::array::{Int64Array, StringArray};
    use arrow::datatypes::{DataType, Field, Schema};

    fn batch_with_ordinal() -> RecordBatch {
        let schema = Arc::new(Schema::new(vec![
            Field::new("child", DataType::Utf8, false),
            Field::new("base", DataType::Utf8, false),
            Field::new("ordinal", DataType::Int64, true),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
        ]));
        RecordBatch::try_new(
            schema,
            vec![
                Arc::new(StringArray::from(vec!["C", "C"])) as ArrayRef,
                Arc::new(StringArray::from(vec!["B", "M"])) as ArrayRef,
                Arc::new(Int64Array::from(vec![Some(0), None])) as ArrayRef,
                Arc::new(StringArray::from(vec!["f.py", "f.py"])) as ArrayRef,
                Arc::new(StringArray::from(vec!["h", "h"])) as ArrayRef,
            ],
        )
        .unwrap()
    }

    #[test]
    fn row_reads_ordinal_and_null() {
        let batch = batch_with_ordinal();
        let first = BaseClassStore::row_from_batch(&batch, 0).unwrap();
        assert_eq!(first.ordinal, Some(0));
        // A null reads back unordered, never as zero: zero would
        // misorder a pre-ordinal row ahead of a real first base.
        let second = BaseClassStore::row_from_batch(&batch, 1).unwrap();
        assert_eq!(second.ordinal, None);
    }

    #[test]
    fn row_missing_ordinal_column_reads_none() {
        let schema = Arc::new(Schema::new(vec![
            Field::new("child", DataType::Utf8, false),
            Field::new("base", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
        ]));
        let batch = RecordBatch::try_new(
            schema,
            vec![
                Arc::new(StringArray::from(vec!["C"])) as ArrayRef,
                Arc::new(StringArray::from(vec!["B"])) as ArrayRef,
                Arc::new(StringArray::from(vec!["f.py"])) as ArrayRef,
                Arc::new(StringArray::from(vec!["h"])) as ArrayRef,
            ],
        )
        .unwrap();
        let row = BaseClassStore::row_from_batch(&batch, 0).unwrap();
        assert_eq!(row.ordinal, None);
    }
}
