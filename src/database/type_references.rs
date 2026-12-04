// SPDX-License-Identifier: MIT OR Apache-2.0
use anyhow::Result;
use arrow::array::{Int64Array, Int64Builder, StringArray, StringBuilder};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::{RecordBatch, RecordBatchIterator};
use futures::TryStreamExt;
use lancedb::arrow::{SendableRecordBatchStream, SimpleRecordBatchStream};
use lancedb::index::{scalar::BTreeIndexBuilder, Index};
use lancedb::query::{ColumnOrdering, ExecutableQuery, Query, QueryBase, Select};
use lancedb::table::OptimizeAction;
use lancedb::{Connection, Table};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::Mutex;

use super::get_column;

pub(super) const TABLE: &str = "type_references";
const COLUMNS: [&str; 6] = [
    "referenced_type",
    "referrer_kind",
    "referrer_name",
    "file_path",
    "line",
    "git_file_hash",
];
static WRITE_LOCK: Mutex<()> = Mutex::const_new(());

#[derive(Clone, Copy)]
pub(super) enum ReferrerKind {
    Function,
    Type,
}

impl ReferrerKind {
    fn source(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Function => ("functions", "line_start", "function"),
            Self::Type => ("types", "line", "type"),
        }
    }
}

pub(super) struct TypeReferenceStore {
    connection: Connection,
}

impl TypeReferenceStore {
    pub(super) fn new(connection: Connection) -> Self {
        Self { connection }
    }

    pub(super) async fn create(&self) -> Result<Table> {
        Ok(self
            .connection
            .create_empty_table(TABLE, schema())
            .execute()
            .await?)
    }

    pub(super) async fn backfill(&self, table: &Table) -> Result<()> {
        for kind in [ReferrerKind::Function, ReferrerKind::Type] {
            table
                .add(self.references(kind, "types IS NOT NULL").await?)
                .execute()
                .await?;
        }
        Ok(())
    }

    pub(super) async fn sync_for_versions(
        &self,
        kind: ReferrerKind,
        versions: HashSet<(String, String)>,
    ) -> Result<()> {
        if versions.is_empty() {
            return Ok(());
        }

        let _guard = WRITE_LOCK.lock().await;
        // The hash contains no colon, so the combined key matches exact
        // file versions even if paths contain colons.
        let hashes: HashSet<&str> = versions.iter().map(|(_, hash)| hash.as_str()).collect();
        let hashes = sql_list(hashes);
        let keys = sql_list(versions.iter().map(|(path, hash)| format!("{hash}:{path}")));
        let scope = format!(
            "git_file_hash IN ({hashes}) AND concat(git_file_hash, ':', file_path) IN ({keys})"
        );
        let batches: Vec<RecordBatch> = self
            .references(kind, &format!("types IS NOT NULL AND {scope}"))
            .await?
            .try_collect()
            .await?;
        let table = self.open().await?;
        let (_, _, kind) = kind.source();
        let scope = format!("referrer_kind = '{kind}' AND {scope}");
        if table.count_rows(Some(scope.clone())).await? == 0 {
            if !batches.is_empty() {
                table.add(batches).execute().await?;
            }
        } else if batches.is_empty() {
            table.delete(&scope).await?;
        } else {
            // Replace changed references in a single commit so a survey
            // cannot read a version between its deletion and reinsertion.
            let mut merge = table.merge_insert(&COLUMNS);
            merge
                .when_not_matched_insert_all()
                .when_not_matched_by_source_delete(Some(scope));
            let input = RecordBatchIterator::new(batches.into_iter().map(Ok), schema());
            merge.execute(Box::new(input)).await?;
        }
        Ok(())
    }

    pub(super) async fn query(&self, targets: &HashSet<String>) -> Result<Query> {
        let names = sql_list(targets);
        Ok(self
            .open()
            .await?
            .query()
            .only_if(format!("referenced_type IN ({names})")))
    }

    pub(super) async fn ensure_indices(&self) -> Result<()> {
        let table = self.open().await?;
        if table.count_rows(None).await? == 0 {
            return Ok(());
        }
        let indices = table.list_indices().await?;
        for column in ["referenced_type", "git_file_hash"] {
            if !indices.iter().any(|index| index.columns == [column]) {
                table
                    .create_index(&[column], Index::BTree(BTreeIndexBuilder::default()))
                    .execute()
                    .await?;
            }
        }
        table
            .optimize(OptimizeAction::Index(Default::default()))
            .await?;
        Ok(())
    }

    async fn open(&self) -> Result<Table> {
        Ok(self.connection.open_table(TABLE).execute().await?)
    }

    async fn references(
        &self,
        kind: ReferrerKind,
        filter: &str,
    ) -> Result<SendableRecordBatchStream> {
        let (table, line, _) = kind.source();
        // Group equal referrers across guards, qualifiers and record batches.
        let order = ["file_path", "git_file_hash", line, "name"]
            .map(|name| ColumnOrdering::asc_nulls_first(name.to_string()));
        let mut previous = None;
        let mut seen = HashSet::new();
        let stream = self
            .connection
            .open_table(table)
            .execute()
            .await?
            .query()
            .only_if(filter)
            .select(Select::columns(&[
                "name",
                "file_path",
                line,
                "git_file_hash",
                "types",
            ]))
            .order_by(Some(order.to_vec()))
            .execute()
            .await?
            .and_then(move |batch| {
                let mut rows = ReferenceBatch::default();
                let result =
                    visit_references(kind, &batch, |target, kind, name, path, line, hash| {
                        if previous.as_ref().is_none_or(
                            |(p, h, l, n): &(String, String, i64, String)| {
                                (p.as_str(), h.as_str(), *l, n.as_str()) != (path, hash, line, name)
                            },
                        ) {
                            previous =
                                Some((path.to_owned(), hash.to_owned(), line, name.to_owned()));
                            seen.clear();
                        }
                        if seen.insert(target.to_owned()) {
                            rows.push(target, kind, name, path, line, hash);
                        }
                    })
                    .and_then(|()| rows.finish());
                std::future::ready(result.map_err(|error| lancedb::Error::External {
                    source: error.into(),
                }))
            })
            .try_filter(|batch| std::future::ready(batch.num_rows() != 0));
        Ok(Box::pin(SimpleRecordBatchStream {
            schema: schema(),
            stream,
        }))
    }
}

fn sql_list(values: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    values
        .into_iter()
        .map(|value| format!("'{}'", value.as_ref().replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(", ")
}

fn schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("referenced_type", DataType::Utf8, false),
        Field::new("referrer_kind", DataType::Utf8, false),
        Field::new("referrer_name", DataType::Utf8, false),
        Field::new("file_path", DataType::Utf8, false),
        Field::new("line", DataType::Int64, false),
        Field::new("git_file_hash", DataType::Utf8, false),
    ]))
}

fn visit_references(
    kind: ReferrerKind,
    batch: &RecordBatch,
    mut visit: impl FnMut(&str, &str, &str, &str, i64, &str),
) -> Result<()> {
    let (_, line, kind) = kind.source();
    let names: &StringArray = get_column(batch, "name")?;
    let paths: &StringArray = get_column(batch, "file_path")?;
    let lines: &Int64Array = get_column(batch, line)?;
    let hashes: &StringArray = get_column(batch, "git_file_hash")?;
    let types: &StringArray = get_column(batch, "types")?;
    for (row, types) in types.iter().enumerate() {
        // Match the original scan's treatment of invalid relationship lists.
        if let Some(Ok(targets)) = types.map(serde_json::from_str::<Vec<String>>) {
            for target in targets {
                visit(
                    &target,
                    kind,
                    names.value(row),
                    paths.value(row),
                    lines.value(row),
                    hashes.value(row),
                );
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct ReferenceBatch {
    types: StringBuilder,
    kinds: StringBuilder,
    names: StringBuilder,
    paths: StringBuilder,
    lines: Int64Builder,
    hashes: StringBuilder,
}

impl ReferenceBatch {
    fn push(&mut self, target: &str, kind: &str, name: &str, path: &str, line: i64, hash: &str) {
        self.types.append_value(target);
        self.kinds.append_value(kind);
        self.names.append_value(name);
        self.paths.append_value(path);
        self.lines.append_value(line);
        self.hashes.append_value(hash);
    }

    fn finish(mut self) -> Result<RecordBatch> {
        Ok(RecordBatch::try_new(
            schema(),
            vec![
                Arc::new(self.types.finish()),
                Arc::new(self.kinds.finish()),
                Arc::new(self.names.finish()),
                Arc::new(self.paths.finish()),
                Arc::new(self.lines.finish()),
                Arc::new(self.hashes.finish()),
            ],
        )?)
    }
}
