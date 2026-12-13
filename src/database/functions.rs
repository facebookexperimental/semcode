// SPDX-License-Identifier: MIT OR Apache-2.0
use anyhow::Result;
use arrow::array::{
    Array, ArrayRef, BooleanBuilder, Int64Builder, RecordBatch, RecordBatchIterator, StringArray,
    StringBuilder,
};
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::query::{ExecutableQuery, QueryBase};
use std::collections::HashMap;
use std::sync::Arc;

use crate::database::connection::OPTIMAL_BATCH_SIZE;
use crate::database::content::ContentStore;
use crate::database::get_column;
use crate::types::{FunctionInfo, ParameterInfo};

#[derive(Debug, Clone)]
pub(crate) struct FunctionMetadata {
    pub name: String,
    pub file_path: String,
    pub git_file_hash: String,
    pub line_start: u32,
    pub line_end: u32,
    pub return_type: String,
    pub parameters: Vec<ParameterInfo>,
    pub body_hash: Option<String>,
    pub calls: Option<Vec<crate::types::CallEdge>>,
    pub types: Option<Vec<String>>,
    /// The preprocessor arm holding this definition, as the file writes it.
    /// `None` at file scope. Stored as `""`, never null: the column is part
    /// of the merge key and a null key drops the row.
    pub guard: Option<String>,
    /// The entity owning this definition. `None` where the name stands
    /// alone. Stored as `""`, never null, for the same reason as `guard`.
    pub qualifier: Option<String>,
    /// True for C/C++ functions with internal linkage.
    pub is_static: bool,
    /// True where the declaration spells the method virtual. Stored
    /// nullable; a missing column or a null reads as non-virtual.
    pub is_virtual: bool,
    /// The method's trailing cv and ref qualifiers, canonicalised
    /// (`"const &"`), `Some("")` where a C++ method spells none, `None`
    /// where the row is not a C++ method or predates the column. Stored
    /// nullable; a missing column or a null never matches a spelled
    /// qualifier, which keeps the static answer for old rows.
    pub method_qualifiers: Option<String>,
}

pub struct FunctionStore {
    connection: Connection,
    content_store: ContentStore,
}

/// Keep one row per merge key.
///
/// A file can define the same name twice — the same static inline under two
/// preprocessor branches, or a macro defined once per configuration — and the
/// extractor records both. Merging a batch that holds two rows for one key is
/// rejected outright by lance, which fails the whole batch and loses every
/// function in it, so the choice has to be made here. The first definition in
/// the file wins, which is stable across runs.
///
/// The key is the row's merge key: two arms of one name are two rows, not a
/// duplicate, and so are two owners of one name. The extractor keeps one
/// row per name per arm per owner, so several routinely arrive together.
fn one_per_key(functions: &[FunctionInfo]) -> Vec<FunctionInfo> {
    let mut seen = std::collections::HashSet::new();
    let mut kept = Vec::with_capacity(functions.len());
    for function in functions {
        if seen.insert(function.merge_key()) {
            kept.push(function.clone());
        }
    }

    if kept.len() != functions.len() {
        tracing::debug!(
            "dropped {} duplicate definitions within one batch",
            functions.len() - kept.len()
        );
    }

    kept
}

impl FunctionStore {
    pub fn new(connection: Connection) -> Self {
        let content_store = ContentStore::new(connection.clone());
        Self {
            connection,
            content_store,
        }
    }

    pub async fn insert_batch(&self, functions: Vec<FunctionInfo>) -> Result<()> {
        if functions.is_empty() {
            return Ok(());
        }
        // A batch spanning commits holds the same file at the same hash twice,
        // and merge_insert refuses a batch with two source rows for one target.
        let functions = crate::database::one_row_per_key(functions, |row| row.merge_key());

        // Check for extremely large functions that might cause issues
        let max_body_size = 10 * 1024 * 1024; // 10MB limit per function
        let filtered_functions: Vec<FunctionInfo> = functions
            .into_iter()
            .map(|mut func| {
                if func.body.len() > max_body_size {
                    tracing::warn!(
                        "Function {} has very large body ({} bytes), truncating to {}MB",
                        func.name,
                        func.body.len(),
                        max_body_size / 1024 / 1024
                    );
                    func.body.truncate(max_body_size);
                }
                func
            })
            .collect();

        let table = self.connection.open_table("functions").execute().await?;

        // Process in optimal batch sizes
        let filtered_functions = one_per_key(&filtered_functions);
        for chunk in filtered_functions.chunks(OPTIMAL_BATCH_SIZE) {
            self.insert_chunk(&table, chunk).await?;
        }

        Ok(())
    }

    pub async fn insert_metadata_only(&self, functions: Vec<FunctionInfo>) -> Result<()> {
        if functions.is_empty() {
            return Ok(());
        }
        // A batch spanning commits holds the same file at the same hash twice,
        // and merge_insert refuses a batch with two source rows for one target.
        let functions = crate::database::one_row_per_key(functions, |row| row.merge_key());

        let table = self.connection.open_table("functions").execute().await?;

        // Process in optimal batch sizes
        let functions = one_per_key(&functions);
        for chunk in functions.chunks(OPTIMAL_BATCH_SIZE) {
            self.insert_metadata_chunk(&table, chunk).await?;
        }

        Ok(())
    }

    async fn insert_chunk(
        &self,
        table: &lancedb::table::Table,
        functions: &[FunctionInfo],
    ) -> Result<()> {
        // First, store function bodies in content table and collect their hashes
        let mut content_items = Vec::new();
        for func in functions {
            if !func.body.is_empty() {
                content_items.push(crate::database::content::ContentInfo {
                    blake3_hash: crate::hash::compute_blake3_hash(&func.body),
                    content: func.body.clone(),
                });
            }
        }

        // Bodies upsert through the content store, which dedups within a
        // batch and merges on blake3_hash.
        if !content_items.is_empty() {
            self.content_store.insert_batch(content_items).await?;
        }

        // Build arrow arrays
        let mut name_builder = StringBuilder::new();
        let mut file_path_builder = StringBuilder::new();
        let mut line_start_builder = Int64Builder::new();
        let mut line_end_builder = Int64Builder::new();
        let mut return_type_builder = StringBuilder::new();
        let mut parameters_builder = StringBuilder::new();
        let mut calls_builder = StringBuilder::new();
        let mut types_builder = StringBuilder::new();
        let mut guard_builder = StringBuilder::new();
        let mut qualifier_builder = StringBuilder::new();
        let mut is_static_builder = BooleanBuilder::new();
        let mut is_virtual_builder = arrow::array::BooleanBuilder::new();
        let mut method_qualifiers_builder = StringBuilder::new();

        for func in functions {
            name_builder.append_value(&func.name);
            file_path_builder.append_value(&func.file_path);
            guard_builder.append_value(func.guard.as_deref().unwrap_or_default());
            qualifier_builder.append_value(func.qualifier.as_deref().unwrap_or_default());
            is_static_builder.append_value(func.is_static);

            line_start_builder.append_value(func.line_start as i64);
            line_end_builder.append_value(func.line_end as i64);
            return_type_builder.append_value(&func.return_type);
            parameters_builder.append_value(serde_json::to_string(&func.parameters)?);

            // Serialize calls and types to JSON strings (nullable)
            if let Some(ref calls) = func.calls {
                calls_builder.append_value(serde_json::to_string(calls)?);
            } else {
                calls_builder.append_null();
            }

            if let Some(ref types) = func.types {
                types_builder.append_value(serde_json::to_string(types)?);
            } else {
                types_builder.append_null();
            }

            is_virtual_builder.append_value(func.is_virtual);
            if let Some(ref qualifiers) = func.method_qualifiers {
                method_qualifiers_builder.append_value(qualifiers);
            } else {
                method_qualifiers_builder.append_null();
            }
        }

        // Create body_hash StringArray (nullable for empty bodies)
        let mut body_hash_builder = StringBuilder::new();
        for func in functions {
            if func.body.is_empty() {
                body_hash_builder.append_null();
            } else {
                body_hash_builder.append_value(crate::hash::compute_blake3_hash(&func.body));
            }
        }
        let body_hash_array = body_hash_builder.finish();

        // Create git_file_hash StringArray (non-nullable)
        let mut git_file_hash_builder = StringBuilder::new();
        for func in functions {
            git_file_hash_builder.append_value(&func.git_file_hash);
        }
        let git_file_hash_array = git_file_hash_builder.finish();

        let batch = RecordBatch::try_from_iter(vec![
            ("name", Arc::new(name_builder.finish()) as ArrayRef),
            (
                "file_path",
                Arc::new(file_path_builder.finish()) as ArrayRef,
            ),
            ("git_file_hash", Arc::new(git_file_hash_array) as ArrayRef),
            (
                "line_start",
                Arc::new(line_start_builder.finish()) as ArrayRef,
            ),
            ("line_end", Arc::new(line_end_builder.finish()) as ArrayRef),
            (
                "return_type",
                Arc::new(return_type_builder.finish()) as ArrayRef,
            ),
            (
                "parameters",
                Arc::new(parameters_builder.finish()) as ArrayRef,
            ),
            ("body_hash", Arc::new(body_hash_array) as ArrayRef),
            ("calls", Arc::new(calls_builder.finish()) as ArrayRef),
            ("types", Arc::new(types_builder.finish()) as ArrayRef),
            ("guard", Arc::new(guard_builder.finish()) as ArrayRef),
            (
                "qualifier",
                Arc::new(qualifier_builder.finish()) as ArrayRef,
            ),
            (
                "is_static",
                Arc::new(is_static_builder.finish()) as ArrayRef,
            ),
            (
                "is_virtual",
                Arc::new(is_virtual_builder.finish()) as ArrayRef,
            ),
            (
                "method_qualifiers",
                Arc::new(method_qualifiers_builder.finish()) as ArrayRef,
            ),
        ])?;

        // Use merge_insert to handle duplicates
        let mut merge_insert = table.merge_insert(&[
            "name",
            "file_path",
            "git_file_hash",
            "guard",
            "qualifier",
            "line_start",
        ]);
        merge_insert
            .when_matched_update_all(None) // Update existing rows (prevents duplicates)
            .when_not_matched_insert_all(); // Insert new rows
        let schema = batch.schema();
        let batch_reader = RecordBatchIterator::new(vec![Ok(batch)], schema);
        merge_insert.execute(Box::new(batch_reader)).await?;

        Ok(())
    }

    async fn insert_metadata_chunk(
        &self,
        table: &lancedb::table::Table,
        functions: &[FunctionInfo],
    ) -> Result<()> {
        // Skip content storage, just build metadata arrays
        let mut name_builder = StringBuilder::new();
        let mut file_path_builder = StringBuilder::new();
        let mut line_start_builder = arrow::array::Int64Builder::new();
        let mut line_end_builder = arrow::array::Int64Builder::new();
        let mut return_type_builder = StringBuilder::new();
        let mut parameters_builder = StringBuilder::new();
        let mut calls_builder = StringBuilder::new();
        let mut types_builder = StringBuilder::new();
        let mut guard_builder = StringBuilder::new();
        let mut qualifier_builder = StringBuilder::new();
        let mut is_static_builder = BooleanBuilder::new();
        let mut is_virtual_builder = arrow::array::BooleanBuilder::new();
        let mut method_qualifiers_builder = StringBuilder::new();

        for func in functions {
            name_builder.append_value(&func.name);
            file_path_builder.append_value(&func.file_path);
            line_start_builder.append_value(func.line_start as i64);
            line_end_builder.append_value(func.line_end as i64);
            return_type_builder.append_value(&func.return_type);

            // Serialize parameters to JSON
            let parameters_json = serde_json::to_string(&func.parameters).unwrap_or_default();
            parameters_builder.append_value(&parameters_json);

            // Handle calls and types as JSON arrays
            let calls_json = func
                .calls
                .as_ref()
                .map(|calls| serde_json::to_string(calls).unwrap_or_default())
                .unwrap_or_default();
            calls_builder.append_value(&calls_json);

            let types_json = func
                .types
                .as_ref()
                .map(|types| serde_json::to_string(types).unwrap_or_default())
                .unwrap_or_default();
            types_builder.append_value(&types_json);
            guard_builder.append_value(func.guard.as_deref().unwrap_or_default());
            qualifier_builder.append_value(func.qualifier.as_deref().unwrap_or_default());
            is_static_builder.append_value(func.is_static);
            is_virtual_builder.append_value(func.is_virtual);
            if let Some(ref qualifiers) = func.method_qualifiers {
                method_qualifiers_builder.append_value(qualifiers);
            } else {
                method_qualifiers_builder.append_null();
            }
        }

        // Create body_hash StringArray (non-nullable for metadata-only)
        let mut body_hash_builder = StringBuilder::new();
        for func in functions {
            if !func.body.is_empty() {
                body_hash_builder.append_value(crate::hash::compute_blake3_hash(&func.body));
            } else {
                body_hash_builder.append_value(""); // Empty hash for empty body
            }
        }
        let body_hash_array = body_hash_builder.finish();

        // Create git_file_hash StringArray (non-nullable)
        let mut git_file_hash_builder = StringBuilder::new();
        for func in functions {
            git_file_hash_builder.append_value(&func.git_file_hash);
        }
        let git_file_hash_array = git_file_hash_builder.finish();

        let batch = RecordBatch::try_from_iter(vec![
            ("name", Arc::new(name_builder.finish()) as ArrayRef),
            (
                "file_path",
                Arc::new(file_path_builder.finish()) as ArrayRef,
            ),
            ("git_file_hash", Arc::new(git_file_hash_array) as ArrayRef),
            (
                "line_start",
                Arc::new(line_start_builder.finish()) as ArrayRef,
            ),
            ("line_end", Arc::new(line_end_builder.finish()) as ArrayRef),
            (
                "return_type",
                Arc::new(return_type_builder.finish()) as ArrayRef,
            ),
            (
                "parameters",
                Arc::new(parameters_builder.finish()) as ArrayRef,
            ),
            ("body_hash", Arc::new(body_hash_array) as ArrayRef),
            ("calls", Arc::new(calls_builder.finish()) as ArrayRef),
            ("types", Arc::new(types_builder.finish()) as ArrayRef),
            ("guard", Arc::new(guard_builder.finish()) as ArrayRef),
            (
                "qualifier",
                Arc::new(qualifier_builder.finish()) as ArrayRef,
            ),
            (
                "is_static",
                Arc::new(is_static_builder.finish()) as ArrayRef,
            ),
            (
                "is_virtual",
                Arc::new(is_virtual_builder.finish()) as ArrayRef,
            ),
            (
                "method_qualifiers",
                Arc::new(method_qualifiers_builder.finish()) as ArrayRef,
            ),
        ])?;

        // Use merge_insert to handle duplicates
        let mut merge_insert = table.merge_insert(&[
            "name",
            "file_path",
            "git_file_hash",
            "guard",
            "qualifier",
            "line_start",
        ]);
        merge_insert
            .when_matched_update_all(None) // Update existing rows (prevents duplicates)
            .when_not_matched_insert_all(); // Insert new rows
        let schema = batch.schema();
        let batch_reader = RecordBatchIterator::new(vec![Ok(batch)], schema);
        merge_insert.execute(Box::new(batch_reader)).await?;

        Ok(())
    }

    pub async fn find_all_by_name(&self, name: &str) -> Result<Vec<FunctionInfo>> {
        let table = self.connection.open_table("functions").execute().await?;
        let escaped_name = name.replace("'", "''");

        let results = table
            .query()
            .only_if(format!("name = '{escaped_name}'"))
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        if results.is_empty() || results[0].num_rows() == 0 {
            return Ok(Vec::new());
        }

        let candidates = self.extract_functions_from_batches(&results).await?;

        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        // Filter and prioritize: prefer definitions over declarations
        let mut definitions = Vec::new();
        let mut declarations = Vec::new();

        for func in candidates {
            // Classify as definition or declaration
            let span = func.line_end.saturating_sub(func.line_start);
            let has_body = func.body.len() > 100 && span > 0; // Simple heuristic

            if has_body {
                definitions.push(func);
            } else {
                declarations.push(func);
            }
        }

        // Return definitions if we have any, otherwise return declarations
        if !definitions.is_empty() {
            Ok(definitions)
        } else {
            Ok(declarations)
        }
    }

    /// Find ALL functions by name without any filtering - needed for git-aware lookups
    pub async fn find_all_by_name_unfiltered(&self, name: &str) -> Result<Vec<FunctionInfo>> {
        let table = self.connection.open_table("functions").execute().await?;
        let escaped_name = name.replace("'", "''");

        let results = table
            .query()
            .only_if(format!("name = '{escaped_name}'"))
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let all_functions = self.extract_functions_from_batches(&results).await?;

        Ok(all_functions)
    }

    /// Every row of a name in one file at one blob: one per preprocessor arm.
    ///
    /// A file can define a name once per configuration -- `_cond_resched()`
    /// four times in `sched.h` -- and each arm is its own row. Returning the
    /// first match answered every lookup with whichever arm the table
    /// happened to return, and hid the others.
    pub async fn find_all_by_name_file_and_hash(
        &self,
        name: &str,
        file_path: &str,
        git_file_hash: &str,
    ) -> Result<Vec<FunctionInfo>> {
        let table = self.connection.open_table("functions").execute().await?;
        let escaped_name = name.replace("'", "''");
        let escaped_file_path = file_path.replace("'", "''");
        let escaped_hash = git_file_hash.replace("'", "''");

        // Filter on the blob in the query, so bodies are fetched only for
        // this file version and not for every version the index holds.
        let results = table
            .query()
            .only_if(format!(
                "name = '{escaped_name}' AND file_path = '{escaped_file_path}' \
                 AND git_file_hash = '{escaped_hash}'"
            ))
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut arms = self.extract_functions_from_batches(&results).await?;
        arms.sort_by_key(|f| f.line_start);
        Ok(arms)
    }

    /// Return one group per candidate file version, in candidate order.
    /// Each candidate path appears once, as resolved by the revision manifest.
    pub(crate) async fn find_all_by_name_and_file_versions(
        &self,
        name: &str,
        files: &[(&str, &str)],
    ) -> Result<Vec<Vec<FunctionInfo>>> {
        match files {
            [] => return Ok(Vec::new()),
            [(path, hash)] => {
                return Ok(vec![
                    self.find_all_by_name_file_and_hash(name, path, hash)
                        .await?,
                ]);
            }
            _ => {}
        }

        const FILES_PER_QUERY: usize = 800;
        let table = self.connection.open_table("functions").execute().await?;
        let escaped_name = name.replace('\'', "''");
        let mut matches = Vec::with_capacity(files.len());
        for chunk in files.chunks(FILES_PER_QUERY) {
            let hashes: Vec<_> = chunk
                .iter()
                .map(|(_, hash)| format!("'{}'", hash.replace('\'', "''")))
                .collect();
            let file_versions: Vec<_> = chunk
                .iter()
                .map(|(path, hash)| {
                    format!(
                        "'{}:{}'",
                        hash.replace('\'', "''"),
                        path.replace('\'', "''")
                    )
                })
                .collect();

            // Use the name and blob indexes, then refine to exact path/blob
            // pairs before hydrating bodies. Git blob IDs contain no colon.
            let results = table
                .query()
                .only_if(format!(
                    "name = '{escaped_name}' AND git_file_hash IN ({}) \
                     AND (git_file_hash || ':' || file_path) IN ({})",
                    hashes.join(", "),
                    file_versions.join(", ")
                ))
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            let slots: HashMap<_, _> = chunk
                .iter()
                .copied()
                .enumerate()
                .map(|(index, candidate)| (candidate, index))
                .collect();
            let mut groups = vec![Vec::new(); chunk.len()];
            for function in self.extract_functions_from_batches(&results).await? {
                let key = (function.file_path.as_str(), function.git_file_hash.as_str());
                let &index = slots.get(&key).ok_or_else(|| {
                    anyhow::anyhow!(
                        "Unexpected file version in function lookup: {:?} at {}",
                        key.0,
                        key.1
                    )
                })?;
                groups[index].push(function);
            }
            for group in &mut groups {
                group.sort_by_key(|f| f.line_start);
            }
            matches.extend(groups);
        }

        Ok(matches)
    }

    pub async fn get_all(&self) -> Result<Vec<FunctionInfo>> {
        // Use optimized bulk retrieval for better performance
        self.get_all_bulk_optimized().await
    }

    /// Count all functions without resolving content - much faster for counts
    pub async fn count_all(&self) -> Result<usize> {
        let table = self.connection.open_table("functions").execute().await?;
        Ok(table.count_rows(None).await?)
    }

    /// Get all functions without resolving content hashes - much faster for dumps
    pub async fn get_all_metadata_only(&self) -> Result<Vec<FunctionInfo>> {
        let table = self.connection.open_table("functions").execute().await?;
        let mut all_functions = Vec::new();
        let batch_size = 10000;
        let mut offset = 0;

        loop {
            let results = table
                .query()
                .limit(batch_size)
                .offset(offset)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            if results.is_empty() {
                break;
            }

            for batch in &results {
                for i in 0..batch.num_rows() {
                    if let Ok(Some(func_data)) = self.extract_function_metadata_from_batch(batch, i)
                    {
                        // Create FunctionInfo with hash placeholder instead of resolving content
                        let body = match func_data.body_hash {
                            Some(ref hash) => format!("[blake3:{}]", hex::encode(hash)),
                            None => String::new(),
                        };

                        all_functions.push(FunctionInfo {
                            name: func_data.name,
                            file_path: func_data.file_path,
                            git_file_hash: func_data.git_file_hash,
                            line_start: func_data.line_start,
                            line_end: func_data.line_end,
                            return_type: func_data.return_type,
                            parameters: func_data.parameters,
                            body,
                            calls: func_data.calls,
                            types: func_data.types,
                            guard: func_data.guard.clone(),
                            qualifier: func_data.qualifier.clone(),
                            is_static: func_data.is_static,
                            is_virtual: func_data.is_virtual,
                            method_qualifiers: func_data.method_qualifiers.clone(),
                        });
                    }
                }
            }

            offset += batch_size;
            let total_rows: usize = results.iter().map(|b| b.num_rows()).sum();
            if total_rows < batch_size {
                break;
            }
        }

        Ok(all_functions)
    }

    /// Optimized bulk retrieval that minimizes content table queries
    pub async fn get_all_bulk_optimized(&self) -> Result<Vec<FunctionInfo>> {
        let table = self.connection.open_table("functions").execute().await?;
        let mut all_function_data = Vec::new();
        let mut all_body_hashes = std::collections::HashSet::new();
        let batch_size = 10000;
        let mut offset = 0;

        // Step 1: Fetch all function metadata and collect unique body hashes
        loop {
            let results = table
                .query()
                .limit(batch_size)
                .offset(offset)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            if results.is_empty() {
                break;
            }

            for batch in &results {
                for i in 0..batch.num_rows() {
                    if let Ok(Some(func_data)) = self.extract_function_metadata_from_batch(batch, i)
                    {
                        // Collect body hash if not null
                        if let Some(ref body_hash) = func_data.body_hash {
                            all_body_hashes.insert(body_hash.clone());
                        }
                        all_function_data.push(func_data);
                    }
                }
            }

            offset += batch_size;
            let total_rows: usize = results.iter().map(|b| b.num_rows()).sum();
            if total_rows < batch_size {
                break;
            }
        }

        // Step 2: Bulk fetch all content for the collected hashes
        let content_map = if !all_body_hashes.is_empty() {
            let hash_vec: Vec<String> = all_body_hashes.into_iter().collect();
            self.bulk_get_content(&hash_vec).await?
        } else {
            std::collections::HashMap::new()
        };

        // Step 3: Reconstruct FunctionInfo objects with content
        let mut all_functions = Vec::new();
        for func_data in all_function_data {
            let body = match func_data.body_hash {
                Some(hash) => content_map.get(&hash).cloned().unwrap_or_default(),
                None => String::new(),
            };

            all_functions.push(FunctionInfo {
                name: func_data.name,
                file_path: func_data.file_path,
                git_file_hash: func_data.git_file_hash,
                line_start: func_data.line_start,
                line_end: func_data.line_end,
                return_type: func_data.return_type,
                parameters: func_data.parameters,
                body,
                calls: func_data.calls,
                types: func_data.types,
                guard: func_data.guard.clone(),
                qualifier: func_data.qualifier.clone(),
                is_static: func_data.is_static,
                is_virtual: func_data.is_virtual,
                method_qualifiers: func_data.method_qualifiers.clone(),
            });
        }

        Ok(all_functions)
    }

    /// Extract function metadata from batch without content lookup
    pub(crate) fn extract_function_metadata_from_batch(
        &self,
        batch: &RecordBatch,
        row: usize,
    ) -> Result<Option<FunctionMetadata>> {
        let mut metadata = self.search_metadata(batch, row)?;
        let calls_array = get_column::<StringArray>(batch, "calls")?;
        let types_array = get_column::<StringArray>(batch, "types")?;
        // Parse calls and types from JSON (they're nullable)
        metadata.calls = if calls_array.is_null(row) {
            None
        } else {
            Some(crate::database::parse_call_edges(calls_array.value(row))?)
        };

        metadata.types = if types_array.is_null(row) {
            None
        } else {
            serde_json::from_str::<Vec<String>>(types_array.value(row)).ok()
        };

        Ok(Some(metadata))
    }

    pub(crate) fn search_metadata(
        &self,
        batch: &RecordBatch,
        row: usize,
    ) -> Result<FunctionMetadata> {
        let name_array = get_column::<StringArray>(batch, "name")?;
        let file_path_array = get_column::<StringArray>(batch, "file_path")?;
        let git_file_hash_array = get_column::<StringArray>(batch, "git_file_hash")?;
        let line_start_array = get_column::<arrow::array::Int64Array>(batch, "line_start")?;
        let line_end_array = get_column::<arrow::array::Int64Array>(batch, "line_end")?;
        let return_type_array = get_column::<StringArray>(batch, "return_type")?;
        let parameters_array = get_column::<StringArray>(batch, "parameters")?;
        let body_hash_array = get_column::<StringArray>(batch, "body_hash")?;
        // Stored as `""`, never null: the column is part of the merge key.
        // Tolerate a missing column for batches built before it existed.
        let guard = batch
            .column_by_name("guard")
            .and_then(|column| column.as_any().downcast_ref::<StringArray>())
            .map(|array| array.value(row).to_string())
            .filter(|guard| !guard.is_empty());
        let qualifier = batch
            .column_by_name("qualifier")
            .and_then(|column| column.as_any().downcast_ref::<StringArray>())
            .map(|array| array.value(row).to_string())
            .filter(|qualifier| !qualifier.is_empty());
        // A table predating the column has none, and a null reads as
        // non-virtual: both take the static answer.
        let is_virtual = batch
            .column_by_name("is_virtual")
            .and_then(|column| column.as_any().downcast_ref::<arrow::array::BooleanArray>())
            .map(|array| !array.is_null(row) && array.value(row))
            .unwrap_or(false);
        // A row predating the qualifier column, and a null in it, both
        // read as unknown: neither matches a spelled qualifier, so both
        // keep the static answer the same way a null receiver form does.
        let method_qualifiers = batch
            .column_by_name("method_qualifiers")
            .and_then(|column| column.as_any().downcast_ref::<StringArray>())
            .and_then(|array| {
                if array.is_null(row) {
                    None
                } else {
                    Some(array.value(row).to_string())
                }
            });

        let is_static = crate::database::bool_column(batch, row, "is_static");

        let parameters: Vec<ParameterInfo> =
            serde_json::from_str::<Vec<ParameterInfo>>(parameters_array.value(row))?;

        // Get body hash if not null
        let body_hash = if body_hash_array.is_null(row) {
            None
        } else {
            Some(body_hash_array.value(row).to_string())
        };

        Ok(FunctionMetadata {
            name: name_array.value(row).to_string(),
            file_path: file_path_array.value(row).to_string(),
            git_file_hash: git_file_hash_array.value(row).to_string(),
            line_start: line_start_array.value(row) as u32,
            line_end: line_end_array.value(row) as u32,
            return_type: return_type_array.value(row).to_string(),
            parameters,
            body_hash,
            calls: None,
            types: None,
            guard,
            qualifier,
            is_static,
            is_virtual,
            method_qualifiers,
        })
    }

    /// Bulk fetch content for multiple hashes
    pub async fn bulk_get_content(
        &self,
        hashes: &[String],
    ) -> Result<std::collections::HashMap<String, String>> {
        self.content_store.get_content_bulk(hashes).await
    }

    /// Extract all functions from a slice of batches using bulk content lookup.
    pub async fn extract_functions_from_batches(
        &self,
        batches: &[RecordBatch],
    ) -> Result<Vec<FunctionInfo>> {
        let mut all_metadata = Vec::new();

        for batch in batches {
            for i in 0..batch.num_rows() {
                match self.extract_function_metadata_from_batch(batch, i) {
                    Ok(Some(meta)) => all_metadata.push(meta),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("Skipping row {i} in batch: {e}");
                    }
                }
            }
        }

        self.load_function_bodies(all_metadata).await
    }

    /// Fetch the bodies for the given metadata rows in bulk, preserving row order.
    pub(crate) async fn load_function_bodies(
        &self,
        metadata: Vec<FunctionMetadata>,
    ) -> Result<Vec<FunctionInfo>> {
        const BODY_BATCH_SIZE: usize = 2048;
        let mut functions = Vec::with_capacity(metadata.len());
        let mut rows = metadata.into_iter();
        while !rows.as_slice().is_empty() {
            let hashes = rows
                .as_slice()
                .iter()
                .take(BODY_BATCH_SIZE)
                .filter_map(|meta| meta.body_hash.clone())
                .collect();
            let bodies = self.fetch_bodies_for_hashes(hashes).await?;
            functions.extend(
                rows.by_ref()
                    .take(BODY_BATCH_SIZE)
                    .map(|meta| Self::metadata_into_function(meta, &bodies)),
            );
        }
        Ok(functions)
    }

    /// Get functions by a list of names (batch lookup) - optimized to minimize content
    /// queries. A name maps to every definition carrying it, since C statics in different
    /// files, and same-named definitions generally, are distinct functions.
    pub async fn get_by_names(
        &self,
        names: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<FunctionInfo>>> {
        if names.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        let (all_function_data, all_body_hashes) = self.fetch_metadata_by_names(names).await?;
        let content_map = self.fetch_bodies_for_hashes(all_body_hashes).await?;

        let mut result: std::collections::HashMap<String, Vec<FunctionInfo>> =
            std::collections::HashMap::new();
        for func_data in all_function_data {
            let name = func_data.name.clone();
            result
                .entry(name)
                .or_default()
                .push(Self::metadata_into_function(func_data, &content_map));
        }

        Ok(result)
    }

    /// Metadata-first batched read for macro classification: one batched
    /// metadata read per frontier, with bodies bulk-fetched only for rows
    /// passing the empty-return-type filter. A full `get_by_names` would
    /// bulk-fetch every body on the frontier; a `callers printk` frontier
    /// is thousands of names, almost all functions.
    pub(crate) async fn macro_candidates_by_names(
        &self,
        names: &[String],
    ) -> Result<Vec<FunctionInfo>> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let (all_function_data, _) = self.fetch_metadata_by_names(names).await?;
        let candidates: Vec<FunctionMetadata> = all_function_data
            .into_iter()
            .filter(|func_data| func_data.return_type.is_empty())
            .collect();
        let mut body_hashes = std::collections::HashSet::new();
        for func_data in &candidates {
            if let Some(ref body_hash) = func_data.body_hash {
                body_hashes.insert(body_hash.clone());
            }
        }
        let content_map = self.fetch_bodies_for_hashes(body_hashes).await?;
        Ok(candidates
            .into_iter()
            .map(|func_data| Self::metadata_into_function(func_data, &content_map))
            .collect())
    }

    /// Build a `name IN (...)` filter for one chunk of names.
    fn name_in_filter(names: &[String]) -> String {
        let name_list = names
            .iter()
            .map(|name| format!("'{}'", name.replace("'", "''")))
            .collect::<Vec<_>>()
            .join(",");

        format!("name IN ({name_list})")
    }

    /// Fetch metadata for every row whose name is in `names`, along with the
    /// set of body hashes those rows reference.
    async fn fetch_metadata_by_names(
        &self,
        names: &[String],
    ) -> Result<(Vec<FunctionMetadata>, std::collections::HashSet<String>)> {
        let table = self.connection.open_table("functions").execute().await?;
        let mut all_function_data = Vec::new();
        let mut all_body_hashes = std::collections::HashSet::new();

        for chunk in names.chunks(100) {
            let results = table
                .query()
                .only_if(Self::name_in_filter(chunk))
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            for batch in &results {
                for i in 0..batch.num_rows() {
                    if let Ok(Some(func_data)) = self.extract_function_metadata_from_batch(batch, i)
                    {
                        if let Some(ref body_hash) = func_data.body_hash {
                            all_body_hashes.insert(body_hash.clone());
                        }
                        all_function_data.push(func_data);
                    }
                }
            }
        }

        Ok((all_function_data, all_body_hashes))
    }

    /// Bulk fetch the bodies for a set of content hashes.
    async fn fetch_bodies_for_hashes(
        &self,
        hashes: std::collections::HashSet<String>,
    ) -> Result<std::collections::HashMap<String, String>> {
        if hashes.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        let hash_vec: Vec<String> = hashes.into_iter().collect();
        self.bulk_get_content(&hash_vec).await
    }

    /// Attach the body to one metadata row.
    fn metadata_into_function(
        func_data: FunctionMetadata,
        content_map: &std::collections::HashMap<String, String>,
    ) -> FunctionInfo {
        let body = match func_data.body_hash {
            Some(hash) => content_map.get(&hash).cloned().unwrap_or_default(),
            None => String::new(),
        };

        FunctionInfo {
            name: func_data.name,
            file_path: func_data.file_path,
            git_file_hash: func_data.git_file_hash,
            line_start: func_data.line_start,
            line_end: func_data.line_end,
            return_type: func_data.return_type,
            parameters: func_data.parameters,
            body,
            calls: func_data.calls,
            types: func_data.types,
            guard: func_data.guard.clone(),
            qualifier: func_data.qualifier.clone(),
            is_static: func_data.is_static,
            is_virtual: func_data.is_virtual,
            method_qualifiers: func_data.method_qualifiers,
        }
    }
}
