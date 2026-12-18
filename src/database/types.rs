// SPDX-License-Identifier: MIT OR Apache-2.0
use anyhow::Result;
use arrow::array::{
    Array, ArrayRef, Int64Builder, RecordBatch, RecordBatchIterator, StringArray, StringBuilder,
};
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::query::{ExecutableQuery, QueryBase};
use std::sync::Arc;

use crate::database::connection::OPTIMAL_BATCH_SIZE;
use crate::database::content::ContentStore;
use crate::types::{FieldInfo, TypeInfo, TypedefInfo};

#[derive(Debug, Clone)]
struct TypeMetadata {
    pub name: String,
    pub file_path: String,
    pub git_file_hash: String,
    pub line_start: u32,
    pub kind: String,
    pub size: Option<u64>,
    pub members: Vec<FieldInfo>,
    pub definition_hash: Option<String>,
    pub types: Option<Vec<String>>,
    /// The entity owning this type. Stored as `""`, never null: the column
    /// is part of the merge key.
    pub qualifier: Option<String>,
}

pub struct TypeStore {
    connection: Connection,
    content_store: ContentStore,
}

/// Keep one row per merge key, for the same reason `functions` does: a batch
/// carrying two rows for one key is rejected whole, and a file can define the
/// same type twice under two preprocessor branches. Not seen on a Linux tree,
/// where the collision that does happen is in `functions`, but the failure is
/// the same shape and costs the whole batch.
fn one_type_per_key(types: &[TypeInfo]) -> Vec<TypeInfo> {
    let mut seen = std::collections::HashSet::new();
    let mut kept = Vec::with_capacity(types.len());
    for type_info in types {
        let key = (
            type_info.name.clone(),
            type_info.kind.clone(),
            type_info.file_path.clone(),
            type_info.git_file_hash.clone(),
            type_info.qualifier.clone(),
        );
        if seen.insert(key) {
            kept.push(type_info.clone());
        }
    }

    kept
}

impl TypeStore {
    pub fn new(connection: Connection) -> Self {
        let content_store = ContentStore::new(connection.clone());
        Self {
            connection,
            content_store,
        }
    }

    pub async fn insert_batch(&self, types: Vec<TypeInfo>) -> Result<()> {
        if types.is_empty() {
            return Ok(());
        }

        let max_definition_size = 10 * 1024 * 1024; // 10MB limit
        let filtered_types: Vec<TypeInfo> = types
            .into_iter()
            .map(|mut type_info| {
                if type_info.definition.len() > max_definition_size {
                    tracing::warn!(
                        "Type {} has very large definition ({} bytes), truncating",
                        type_info.name,
                        type_info.definition.len()
                    );
                    type_info.definition.truncate(max_definition_size);
                }
                type_info
            })
            .collect();

        let table = self.connection.open_table("types").execute().await?;

        // Process in optimal batch sizes
        let filtered_types = one_type_per_key(&filtered_types);
        for chunk in filtered_types.chunks(OPTIMAL_BATCH_SIZE) {
            self.insert_chunk(&table, chunk).await?;
        }

        Ok(())
    }

    pub async fn insert_metadata_only(&self, types: Vec<TypeInfo>) -> Result<()> {
        if types.is_empty() {
            return Ok(());
        }

        let table = self.connection.open_table("types").execute().await?;

        // Process in optimal batch sizes
        let types = one_type_per_key(&types);
        for chunk in types.chunks(OPTIMAL_BATCH_SIZE) {
            self.insert_metadata_chunk(&table, chunk).await?;
        }

        Ok(())
    }

    async fn insert_chunk(&self, table: &lancedb::table::Table, types: &[TypeInfo]) -> Result<()> {
        // First, store type definitions in content table and collect their hashes
        let mut content_items = Vec::new();
        for type_info in types {
            if !type_info.definition.is_empty() {
                content_items.push(crate::database::content::ContentInfo {
                    blake3_hash: crate::hash::compute_blake3_hash(&type_info.definition),
                    content: type_info.definition.clone(),
                });
            }
        }

        // Store content items without deduplication (for performance testing)
        if !content_items.is_empty() {
            self.content_store.insert_batch(content_items).await?;
        }

        let mut name_builder = StringBuilder::new();
        let mut file_path_builder = StringBuilder::new();
        let mut line_builder = Int64Builder::new();
        let mut kind_builder = StringBuilder::new();
        let mut size_builder = Int64Builder::new();
        let mut fields_builder = StringBuilder::new();
        let mut types_builder = StringBuilder::new();
        let mut qualifier_builder = StringBuilder::new();

        for type_info in types {
            name_builder.append_value(&type_info.name);
            file_path_builder.append_value(&type_info.file_path);

            line_builder.append_value(type_info.line_start as i64);
            kind_builder.append_value(&type_info.kind);
            qualifier_builder.append_value(type_info.qualifier.as_deref().unwrap_or_default());

            if let Some(size) = type_info.size {
                size_builder.append_value(size as i64);
            } else {
                size_builder.append_null();
            }

            fields_builder.append_value(serde_json::to_string(&type_info.members)?);

            // Serialize types to JSON strings (nullable)
            if let Some(ref types_list) = type_info.types {
                types_builder.append_value(serde_json::to_string(types_list)?);
            } else {
                types_builder.append_null();
            }
        }

        // Create definition_hash strings (nullable for empty definitions) - unused, keeping for documentation
        let _definition_hash_strings: Vec<Option<String>> = types
            .iter()
            .map(|type_info| {
                if type_info.definition.is_empty() {
                    None
                } else {
                    Some(crate::hash::compute_blake3_hash(&type_info.definition))
                }
            })
            .collect();

        let mut definition_hash_builder = StringBuilder::new();
        for item in types {
            if item.definition.is_empty() {
                definition_hash_builder.append_null();
            } else {
                definition_hash_builder
                    .append_value(crate::hash::compute_blake3_hash(&item.definition));
            }
        }
        let definition_hash_array = definition_hash_builder.finish();

        let mut git_file_hash_builder = StringBuilder::new();
        for item in types {
            git_file_hash_builder.append_value(&item.git_file_hash);
        }
        let git_file_hash_array = git_file_hash_builder.finish();

        let batch = RecordBatch::try_from_iter(vec![
            ("name", Arc::new(name_builder.finish()) as ArrayRef),
            (
                "file_path",
                Arc::new(file_path_builder.finish()) as ArrayRef,
            ),
            ("git_file_hash", Arc::new(git_file_hash_array) as ArrayRef),
            ("line", Arc::new(line_builder.finish()) as ArrayRef),
            ("kind", Arc::new(kind_builder.finish()) as ArrayRef),
            ("size", Arc::new(size_builder.finish()) as ArrayRef),
            ("fields", Arc::new(fields_builder.finish()) as ArrayRef),
            (
                "definition_hash",
                Arc::new(definition_hash_array) as ArrayRef,
            ),
            ("types", Arc::new(types_builder.finish()) as ArrayRef),
            (
                "qualifier",
                Arc::new(qualifier_builder.finish()) as ArrayRef,
            ),
        ])?;

        // Use merge_insert to handle duplicates
        let mut merge_insert =
            table.merge_insert(&["name", "kind", "file_path", "git_file_hash", "qualifier"]);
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
        types: &[TypeInfo],
    ) -> Result<()> {
        // Skip content storage, just build metadata arrays
        let mut name_builder = StringBuilder::new();
        let mut file_path_builder = StringBuilder::new();
        let mut line_builder = Int64Builder::new();
        let mut kind_builder = StringBuilder::new();
        let mut size_builder = Int64Builder::new();
        let mut fields_builder = StringBuilder::new();
        let mut types_builder = StringBuilder::new();
        let mut qualifier_builder = StringBuilder::new();

        for type_info in types {
            name_builder.append_value(&type_info.name);
            file_path_builder.append_value(&type_info.file_path);
            line_builder.append_value(type_info.line_start as i64);
            kind_builder.append_value(&type_info.kind);
            qualifier_builder.append_value(type_info.qualifier.as_deref().unwrap_or_default());
            size_builder.append_value(type_info.size.unwrap_or(0) as i64);
            // Serialize members to JSON
            let fields_json = serde_json::to_string(&type_info.members).unwrap_or_default();
            fields_builder.append_value(&fields_json);

            // Handle types as JSON array
            let types_json = type_info
                .types
                .as_ref()
                .map(|ts| serde_json::to_string(ts).unwrap_or_default())
                .unwrap_or_default();
            types_builder.append_value(&types_json);
        }

        let mut definition_hash_builder = StringBuilder::new();
        for item in types {
            if !item.definition.is_empty() {
                definition_hash_builder
                    .append_value(crate::hash::compute_blake3_hash(&item.definition));
            } else {
                definition_hash_builder.append_value(""); // Empty hash for empty definition
            }
        }
        let definition_hash_array = definition_hash_builder.finish();

        let mut git_file_hash_builder = StringBuilder::new();
        for item in types {
            git_file_hash_builder.append_value(&item.git_file_hash);
        }
        let git_file_hash_array = git_file_hash_builder.finish();

        let batch = RecordBatch::try_from_iter(vec![
            ("name", Arc::new(name_builder.finish()) as ArrayRef),
            (
                "file_path",
                Arc::new(file_path_builder.finish()) as ArrayRef,
            ),
            ("git_file_hash", Arc::new(git_file_hash_array) as ArrayRef),
            ("line", Arc::new(line_builder.finish()) as ArrayRef),
            ("kind", Arc::new(kind_builder.finish()) as ArrayRef),
            ("size", Arc::new(size_builder.finish()) as ArrayRef),
            ("fields", Arc::new(fields_builder.finish()) as ArrayRef),
            (
                "definition_hash",
                Arc::new(definition_hash_array) as ArrayRef,
            ),
            ("types", Arc::new(types_builder.finish()) as ArrayRef),
            (
                "qualifier",
                Arc::new(qualifier_builder.finish()) as ArrayRef,
            ),
        ])?;

        // Use merge_insert to handle duplicates
        let mut merge_insert =
            table.merge_insert(&["name", "kind", "file_path", "git_file_hash", "qualifier"]);
        merge_insert
            .when_matched_update_all(None) // Update existing rows (prevents duplicates)
            .when_not_matched_insert_all(); // Insert new rows
        let schema = batch.schema();
        let batch_reader = RecordBatchIterator::new(vec![Ok(batch)], schema);
        merge_insert.execute(Box::new(batch_reader)).await?;

        Ok(())
    }

    pub async fn find_by_name(&self, name: &str) -> Result<Option<TypeInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let escaped_name = name.replace("'", "''");

        let results = table
            .query()
            .only_if(format!("name = '{escaped_name}'"))
            .limit(1)
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        if results.is_empty() || results[0].num_rows() == 0 {
            return Ok(None);
        }

        let batch = &results[0];
        self.extract_type_from_batch(batch, 0).await
    }

    /// Every definition of a type name, not just the first one stored.
    ///
    /// A tree holds several `struct file`: the kernel's, one in a tool, one
    /// in a test. `find_by_name` answers with whichever row comes back first,
    /// which is fine for showing a definition and wrong for deciding what a
    /// field is declared as. A caller that needs the answer to be true has to
    /// see all of them.
    pub async fn find_all_by_name(&self, name: &str) -> Result<Vec<TypeInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let escaped_name = name.replace("'", "''");

        let results = table
            .query()
            .only_if(format!("name = '{escaped_name}'"))
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut found = Vec::new();
        for batch in &results {
            for row in 0..batch.num_rows() {
                if let Some(type_info) = self.extract_type_from_batch(batch, row).await? {
                    found.push(type_info);
                }
            }
        }

        Ok(found)
    }

    pub async fn exists(&self, name: &str, kind: &str, file_path: &str) -> Result<bool> {
        let table = self.connection.open_table("types").execute().await?;
        let escaped_name = name.replace("'", "''");
        let escaped_kind = kind.replace("'", "''");
        let escaped_path = file_path.replace("'", "''");

        let results = table
            .query()
            .only_if(format!(
                "name = '{escaped_name}' AND kind = '{escaped_kind}' AND file_path = '{escaped_path}'"
            ))
            .limit(1)
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        Ok(!results.is_empty() && results[0].num_rows() > 0)
    }

    pub async fn get_all(&self) -> Result<Vec<TypeInfo>> {
        // Use optimized bulk retrieval for better performance
        self.get_all_bulk_optimized().await
    }

    /// Get all types without resolving content hashes - much faster for dumps
    pub async fn get_all_metadata_only(&self) -> Result<Vec<TypeInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let mut all_types = Vec::new();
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
                    if let Ok(Some(type_data)) = self.extract_type_metadata_from_batch(batch, i) {
                        // Create TypeInfo with hash placeholder instead of resolving content
                        let definition = match type_data.definition_hash {
                            Some(ref hash) => format!("[blake3:{}]", hex::encode(hash)),
                            None => String::new(),
                        };

                        all_types.push(TypeInfo {
                            name: type_data.name,
                            file_path: type_data.file_path,
                            git_file_hash: type_data.git_file_hash,
                            line_start: type_data.line_start,
                            kind: type_data.kind,
                            size: type_data.size,
                            members: type_data.members,
                            definition,
                            types: type_data.types,
                            qualifier: type_data.qualifier.clone(),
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

        Ok(all_types)
    }

    /// Count all types without resolving content - much faster for counts
    pub async fn count_all(&self) -> Result<usize> {
        let table = self.connection.open_table("types").execute().await?;
        Ok(table.count_rows(None).await?)
    }

    /// Optimized bulk retrieval that minimizes content table queries
    pub async fn get_all_bulk_optimized(&self) -> Result<Vec<TypeInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let mut all_type_data = Vec::new();
        let mut all_definition_hashes = std::collections::HashSet::new();
        let batch_size = 10000;
        let mut offset = 0;

        // Step 1: Fetch all type metadata and collect unique definition hashes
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
                    if let Ok(Some(type_data)) = self.extract_type_metadata_from_batch(batch, i) {
                        // Collect definition hash if not null
                        if let Some(ref definition_hash) = type_data.definition_hash {
                            all_definition_hashes.insert(definition_hash.clone());
                        }
                        all_type_data.push(type_data);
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
        let content_map = if !all_definition_hashes.is_empty() {
            let hash_vec: Vec<String> = all_definition_hashes.into_iter().collect();
            self.bulk_get_content(&hash_vec).await?
        } else {
            std::collections::HashMap::new()
        };

        // Step 3: Reconstruct TypeInfo objects with content
        let mut all_types = Vec::new();
        for type_data in all_type_data {
            let definition = match type_data.definition_hash {
                Some(hash) => content_map.get(&hash).cloned().unwrap_or_default(),
                None => String::new(),
            };

            all_types.push(TypeInfo {
                name: type_data.name,
                file_path: type_data.file_path,
                git_file_hash: type_data.git_file_hash,
                line_start: type_data.line_start,
                kind: type_data.kind,
                size: type_data.size,
                members: type_data.members,
                definition,
                types: type_data.types,
                qualifier: type_data.qualifier.clone(),
            });
        }

        Ok(all_types)
    }

    /// Extract type metadata from batch without content lookup
    fn extract_type_metadata_from_batch(
        &self,
        batch: &RecordBatch,
        row: usize,
    ) -> Result<Option<TypeMetadata>> {
        let name_array = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let file_path_array = batch
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let git_file_hash_array = batch
            .column(2)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let line_array = batch
            .column(3)
            .as_any()
            .downcast_ref::<arrow::array::Int64Array>()
            .unwrap();
        let kind_array = batch
            .column(4)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let size_array = batch
            .column(5)
            .as_any()
            .downcast_ref::<arrow::array::Int64Array>()
            .unwrap();
        let fields_array = batch
            .column(6)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let definition_hash_array = batch
            .column(7)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let types_array = batch
            .column(8)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();

        let fields: Vec<FieldInfo> = serde_json::from_str(fields_array.value(row))?;
        let size = if size_array.is_null(row) {
            None
        } else {
            Some(size_array.value(row) as u64)
        };

        // Get definition hash if not null
        let definition_hash = if definition_hash_array.is_null(row) {
            None
        } else {
            Some(definition_hash_array.value(row).to_string())
        };

        // Parse types from JSON (nullable)
        let types = if types_array.is_null(row) {
            None
        } else {
            serde_json::from_str::<Vec<String>>(types_array.value(row)).ok()
        };

        Ok(Some(TypeMetadata {
            name: name_array.value(row).to_string(),
            file_path: file_path_array.value(row).to_string(),
            git_file_hash: git_file_hash_array.value(row).to_string(),
            line_start: line_array.value(row) as u32,
            kind: kind_array.value(row).to_string(),
            size,
            members: fields,
            definition_hash,
            types,
            qualifier: crate::database::optional_string_column(batch, row, "qualifier"),
        }))
    }

    /// Bulk fetch content for multiple hashes
    async fn bulk_get_content(
        &self,
        hashes: &[String],
    ) -> Result<std::collections::HashMap<String, String>> {
        self.content_store.get_content_bulk(hashes).await
    }

    /// Get types by a list of names (batch lookup) - optimized to minimize content queries
    pub async fn get_by_names(
        &self,
        names: &[String],
    ) -> Result<std::collections::HashMap<String, TypeInfo>> {
        if names.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        let table = self.connection.open_table("types").execute().await?;
        let mut all_type_data = Vec::new();
        let mut all_definition_hashes = std::collections::HashSet::new();

        // Step 1: Fetch all type metadata and collect unique definition hashes
        for chunk in names.chunks(100) {
            let name_list = chunk
                .iter()
                .map(|name| format!("'{}'", name.replace("'", "''")))
                .collect::<Vec<_>>()
                .join(",");

            let filter = format!("name IN ({name_list})");

            let results = table
                .query()
                .only_if(filter)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            for batch in &results {
                for i in 0..batch.num_rows() {
                    if let Ok(Some(type_data)) = self.extract_type_metadata_from_batch(batch, i) {
                        // Collect definition hash if not null
                        if let Some(ref definition_hash) = type_data.definition_hash {
                            all_definition_hashes.insert(definition_hash.clone());
                        }
                        all_type_data.push(type_data);
                    }
                }
            }
        }

        // Step 2: Bulk fetch all content for the collected hashes
        let content_map = if !all_definition_hashes.is_empty() {
            let hash_vec: Vec<String> = all_definition_hashes.into_iter().collect();
            self.bulk_get_content(&hash_vec).await?
        } else {
            std::collections::HashMap::new()
        };

        // Step 3: Reconstruct TypeInfo objects with content
        let mut result = std::collections::HashMap::new();
        for type_data in all_type_data {
            let definition = match type_data.definition_hash {
                Some(hash) => content_map.get(&hash).cloned().unwrap_or_default(),
                None => String::new(),
            };

            let type_info = TypeInfo {
                name: type_data.name.clone(),
                file_path: type_data.file_path,
                git_file_hash: type_data.git_file_hash,
                line_start: type_data.line_start,
                kind: type_data.kind,
                size: type_data.size,
                members: type_data.members,
                definition,
                types: type_data.types,
                qualifier: type_data.qualifier.clone(),
            };

            result.insert(type_data.name, type_info);
        }

        Ok(result)
    }

    pub async fn find_by_file_versions(
        &self,
        name: &str,
        files: &[(String, String)],
    ) -> Result<Vec<TypeInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let mut types = Vec::new();
        let name = name.replace("'", "''");
        for chunk in files.chunks(100) {
            let versions = super::file_versions_filter(chunk);
            let filter = format!("{versions} AND name = '{name}'");
            let results = table
                .query()
                .only_if(filter)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            for batch in &results {
                for i in 0..batch.num_rows() {
                    if let Some(type_info) = self.extract_type_from_batch(batch, i).await? {
                        types.push(type_info);
                    }
                }
            }
        }

        Ok(types)
    }

    pub async fn extract_type_from_batch(
        &self,
        batch: &RecordBatch,
        row: usize,
    ) -> Result<Option<TypeInfo>> {
        let name_array = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let file_path_array = batch
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let git_file_hash_array = batch
            .column(2)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let line_array = batch
            .column(3)
            .as_any()
            .downcast_ref::<arrow::array::Int64Array>()
            .unwrap();
        let kind_array = batch
            .column(4)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let size_array = batch
            .column(5)
            .as_any()
            .downcast_ref::<arrow::array::Int64Array>()
            .unwrap();
        let fields_array = batch
            .column(6)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let definition_hash_array = batch
            .column(7)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let types_array = batch
            .column(8)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();

        let fields: Vec<FieldInfo> = serde_json::from_str(fields_array.value(row))?;
        let size = if size_array.is_null(row) {
            None
        } else {
            Some(size_array.value(row) as u64)
        };

        // Get type definition from content table using hash (if not null)
        let definition = if definition_hash_array.is_null(row) {
            String::new() // Empty definition for null hash
        } else {
            let definition_hash = definition_hash_array.value(row);
            match self.content_store.get_content(definition_hash).await? {
                Some(content) => content,
                None => {
                    tracing::warn!(
                        "Definition content not found for hash: {}",
                        definition_hash.to_string()
                    );
                    String::new() // Fallback to empty definition if content not found
                }
            }
        };

        // Parse types from JSON (nullable)
        let types = if types_array.is_null(row) {
            None
        } else {
            serde_json::from_str::<Vec<String>>(types_array.value(row)).ok()
        };

        Ok(Some(TypeInfo {
            name: name_array.value(row).to_string(),
            file_path: file_path_array.value(row).to_string(),
            git_file_hash: git_file_hash_array.value(row).to_string(),
            line_start: line_array.value(row) as u32,
            kind: kind_array.value(row).to_string(),
            size,
            members: fields,
            definition,
            types,
            qualifier: crate::database::optional_string_column(batch, row, "qualifier"),
        }))
    }
}

pub struct TypedefStore {
    connection: Connection,
}

impl TypedefStore {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    pub async fn insert_batch(&self, typedefs: Vec<TypedefInfo>) -> Result<()> {
        if typedefs.is_empty() {
            return Ok(());
        }

        // Convert TypedefInfo to TypeInfo with kind="typedef"
        let types: Vec<TypeInfo> = typedefs
            .into_iter()
            .map(|typedef| {
                let full_definition = format!(
                    "// Underlying type: {}\n{}",
                    typedef.underlying_type.replace(['\r', '\n'], " "),
                    typedef.definition
                );

                TypeInfo {
                    name: typedef.name,
                    file_path: typedef.file_path,
                    git_file_hash: typedef.git_file_hash,
                    line_start: typedef.line_start,
                    kind: "typedef".to_string(),
                    size: None,
                    members: Vec::new(),
                    definition: full_definition,
                    types: None, // Typedefs don't reference other types directly
                    qualifier: None,
                }
            })
            .collect();

        // Use TypeStore to insert these as types
        let type_store = TypeStore::new(self.connection.clone());
        type_store.insert_batch(types).await?;

        Ok(())
    }

    pub async fn find_by_name(&self, name: &str) -> Result<Option<TypedefInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let escaped_name = name.replace("'", "''");

        let results = table
            .query()
            .only_if(format!("name = '{escaped_name}' AND kind = 'typedef'"))
            .limit(1)
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        if results.is_empty() || results[0].num_rows() == 0 {
            return Ok(None);
        }

        let batch = &results[0];
        self.extract_typedef_from_batch(batch, 0).await
    }

    pub async fn exists(&self, name: &str, file_path: &str) -> Result<bool> {
        let table = self.connection.open_table("types").execute().await?;
        let escaped_name = name.replace("'", "''");
        let escaped_path = file_path.replace("'", "''");

        let results = table
            .query()
            .only_if(format!(
                "name = '{escaped_name}' AND file_path = '{escaped_path}' AND kind = 'typedef'"
            ))
            .limit(1)
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        Ok(!results.is_empty() && results[0].num_rows() > 0)
    }

    pub async fn get_all(&self) -> Result<Vec<TypedefInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let mut all_typedefs = Vec::new();
        let batch_size = 10000;
        let mut offset = 0;

        loop {
            let results = table
                .query()
                .only_if("kind = 'typedef'")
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
                    if let Ok(Some(typedef)) = self.extract_typedef_from_batch(batch, i).await {
                        all_typedefs.push(typedef);
                    }
                }
            }

            offset += batch_size;
            let total_rows: usize = results.iter().map(|b| b.num_rows()).sum();
            if total_rows < batch_size {
                break;
            }
        }

        Ok(all_typedefs)
    }

    /// Count all typedefs without resolving content - much faster for counts
    pub async fn count_all(&self) -> Result<usize> {
        let table = self.connection.open_table("types").execute().await?;
        Ok(table
            .count_rows(Some("kind = 'typedef'".to_string()))
            .await?)
    }

    /// Get typedefs by a list of names (batch lookup)
    pub async fn get_by_names(
        &self,
        names: &[String],
    ) -> Result<std::collections::HashMap<String, TypedefInfo>> {
        if names.is_empty() {
            return Ok(std::collections::HashMap::new());
        }

        let table = self.connection.open_table("types").execute().await?;
        let mut result = std::collections::HashMap::new();

        // Process in smaller batches to avoid query size limits
        for chunk in names.chunks(100) {
            let name_list = chunk
                .iter()
                .map(|name| format!("'{}'", name.replace("'", "''")))
                .collect::<Vec<_>>()
                .join(",");

            let filter = format!("name IN ({name_list}) AND kind = 'typedef'");

            let results = table
                .query()
                .only_if(filter)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            for batch in &results {
                for i in 0..batch.num_rows() {
                    if let Ok(Some(typedef_info)) = self.extract_typedef_from_batch(batch, i).await
                    {
                        result.insert(typedef_info.name.clone(), typedef_info);
                    }
                }
            }
        }

        Ok(result)
    }

    pub async fn find_by_file_versions(
        &self,
        name: &str,
        files: &[(String, String)],
    ) -> Result<Vec<TypedefInfo>> {
        let table = self.connection.open_table("types").execute().await?;
        let mut typedefs = Vec::new();
        let name = name.replace("'", "''");
        for chunk in files.chunks(100) {
            let versions = super::file_versions_filter(chunk);
            let filter = format!("{versions} AND name = '{name}' AND kind = 'typedef'");
            let results = table
                .query()
                .only_if(filter)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            for batch in &results {
                for i in 0..batch.num_rows() {
                    if let Some(typedef) = self.extract_typedef_from_batch(batch, i).await? {
                        typedefs.push(typedef);
                    }
                }
            }
        }

        Ok(typedefs)
    }

    async fn extract_typedef_from_batch(
        &self,
        batch: &RecordBatch,
        row: usize,
    ) -> Result<Option<TypedefInfo>> {
        let name_array = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let file_path_array = batch
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let git_file_hash_array = batch
            .column(2)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let line_array = batch
            .column(3)
            .as_any()
            .downcast_ref::<arrow::array::Int64Array>()
            .unwrap();
        // Column 4 is 'kind', column 5 is 'size', column 6 is 'fields', column 7 is 'definition_hash'
        let definition_hash_array = batch
            .column(7)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();

        // Get definition from content table using hash (if not null)
        let definition = if definition_hash_array.is_null(row) {
            String::new() // Empty definition for null hash
        } else {
            let definition_hash = definition_hash_array.value(row);
            // Create a type store to access the content store
            let type_store = TypeStore::new(self.connection.clone());
            match type_store
                .content_store
                .get_content(definition_hash)
                .await?
            {
                Some(content) => content,
                None => {
                    tracing::warn!(
                        "Definition content not found for hash: {}",
                        definition_hash.to_string()
                    );
                    String::new() // Fallback to empty definition if content not found
                }
            }
        };

        let (underlying_type, definition) = decode_typedef(definition);

        Ok(Some(TypedefInfo {
            name: name_array.value(row).to_string(),
            file_path: file_path_array.value(row).to_string(),
            git_file_hash: git_file_hash_array.value(row).to_string(),
            line_start: line_array.value(row) as u32,
            underlying_type,
            definition,
        }))
    }
}

pub(super) fn decode_typedef(definition: String) -> (String, String) {
    let Some(text) = definition.strip_prefix("// Underlying type: ") else {
        return ("unknown".into(), definition);
    };
    // Rows written before the header was collapsed to one line can carry a
    // multi-line underlying type, so the declaration starts at the line
    // beginning with `typedef`. A one-line header is followed directly by
    // the declaration.
    let first_newline = text.find('\n');
    let next_line = first_newline.map_or("", |offset| &text[offset + 1..]);
    let split = if next_line.starts_with("typedef") || next_line.starts_with("using") {
        first_newline
    } else {
        text.find("\ntypedef").or(first_newline)
    };
    match split {
        Some(offset) => (
            text[..offset]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            text[offset + 1..].into(),
        ),
        None => ("unknown".into(), definition),
    }
}

#[test]
fn legacy_multiline_typedef_keeps_the_original_declaration() {
    let declaration = "typedef struct {\n    int n;\n} Metric;";
    let stored = format!("// Underlying type: struct {{\n    int n;\n}}\n{declaration}");
    let (underlying, source) = decode_typedef(stored);
    assert_eq!(underlying, "struct { int n; }");
    assert_eq!(source, declaration);
}

#[test]
fn using_alias_keeps_a_nested_typedef_in_its_declaration() {
    let declaration = "using Foo = struct {\ntypedef int T;\nT x;\n};";
    let stored = format!("// Underlying type: struct {{ typedef int T; T x; }}\n{declaration}");
    let (underlying, source) = decode_typedef(stored);
    assert_eq!(underlying, "struct { typedef int T; T x; }");
    assert_eq!(source, declaration);
}
