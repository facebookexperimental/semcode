// SPDX-License-Identifier: MIT OR Apache-2.0
use anyhow::{Context, Result};
use arrow::array::{Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::{RecordBatch, RecordBatchIterator};
use futures::{stream, StreamExt, TryStreamExt};
use lancedb::connection::Connection;
use lancedb::index::{scalar::BTreeIndexBuilder, scalar::FtsIndexBuilder, Index as LanceIndex};
use lancedb::query::{ExecutableQuery, QueryBase, Select};
use lancedb::table::{CompactionOptions, OptimizeAction, OptimizeOptions};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::type_references::{TypeReferenceStore, TABLE as TYPE_REFERENCES_TABLE};

/// Outcome of a single table optimization operation.
pub enum OptimizeOutcome {
    /// Table was successfully optimized (all operations completed)
    Optimized,
    /// Table was skipped (e.g., too few rows to benefit)
    Skipped,
    /// Optimization was attempted but one or more operations failed
    PartialFailure,
}

/// Bumped when the meaning of stored data changes, not merely its shape: a
/// reader that does not understand a version must refuse rather than guess.
///
/// 2: dispatch sites and registrations, receiver types, calls and facts from
///    macro bodies. An index written by version 1 holds none of them for a
///    file it has already seen.
/// 3: `receiver_field` holds the whole path of fields a receiver reads, not
///    only the first, so `a->b->c->m()` resolves. A version 2 row holds one
///    field where this reads a path.
/// 4: a registration can be recorded before its container type is known,
///    carrying the base and field path instead. A version 3 index has no
///    such rows at all: it dropped those registrations.
/// 9: a call in a macro body to one of the macro's own parameters is recorded
///    as an unresolved edge naming the parameter, instead of as a call to a
///    name no function has. A version 8 index holds the wrong edge.
/// 10: a `guard` column on `functions` and `object_macros` records the
///    preprocessor arm a definition sits under, and the merge key includes
///    it, so two arms of one name coexist. A version 9 index holds one row
///    per name and cannot tell the arms apart.
/// 11: a `qualifier` column on `functions` records the entity owning a
///    definition (`module::Type` for a Rust method), and the merge key
///    includes it, so ten owners of one name coexist. A version 10 index
///    holds one row per name per arm and cannot tell the owners apart.
/// 12: `line_start` joins the `functions` merge key, so overloads, property
///    pairs and same-name definitions under different guards coexist, and
///    `types` gains a `qualifier` column in its merge key, so one file's
///    `ns1::Box` and `ns2::Box` coexist. A version 11 index holds one row
///    per name per arm per owner and cannot tell same-key definitions
///    apart.
/// 13: a `call_edges` table holds one row per parsed call edge, so reverse
///    lookup is an indexed equality on `callee` instead of a full-column
///    LIKE scan over serialized calls JSON. A version 12 index has no such
///    table; it backfills from the functions rows on first open.
/// 14: `dispatch_sites` gains a nullable `receiver_bound` column carrying
///    the trait bound of a receiver typed as a generic parameter (`x: T`
///    with `T: Display` records `Display`), which the trait join reads. A
///    version 13 index has no such column; it backfills as null.
/// 15: `dispatch_sites` gains a nullable `arity` column carrying how many
///    arguments the call passes, which the member join reads to prefer the
///    same-count overload. A version 14 index has no such column, and no
///    stored row holds the count, so those files are read again.
/// 16: a `data_accesses` table holds one row per data access on a
///    struct (`s->tag`: name, access kind, site, and what the file proves
///    about the receiver), so asking for every access of some data is an
///    indexed equality on `name`. Existing indexes gain the table empty;
///    files fill it as the extractor bump re-reads them.
/// 17: `functions` adds non-nullable `is_static` (C/C++ internal linkage),
///    and `file_includes` stores per-file `#include` directives.
/// 18: `dispatch_sites` gains a nullable `arg_types` column carrying the
///    type of each argument, which the member join reads to prefer the
///    same-signature overload. A version 17 index has no such column;
///    its rows gain nulls, which take the count-only answer, so no file
///    is read again and the extractor version stays put.
/// 19: `functions` gains a nullable `is_virtual` flag set where the
///    declaration spells the method virtual, a nullable
///    `method_qualifiers` column carrying the method's trailing cv and
///    ref qualifiers, `dispatch_sites` gains a
///    nullable `receiver_form` column carrying whether the receiver is
///    declared by value or through a pointer or a reference, and a new
///    `base_classes` table holds each class's direct bases. The member
///    join reads all four to expand a virtual call to its override set.
///    A version 18 index has none of them: old rows gain nulls in place
///    and keep the static answer, and the base table starts empty. New
///    rows fill every column as the extractor bump (13) re-reads the
///    files, so an old index needs re-extraction for dispatch answers.
/// 20: a backfilled `type_references` table indexes names referenced by
///     functions and type definitions for file surveys.
pub const SCHEMA_VERSION: u32 = 20;

pub struct SchemaManager {
    connection: Connection,
}

impl SchemaManager {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    pub async fn create_all_tables(&self) -> Result<()> {
        let table_names = self.connection.table_names().execute().await?;

        // Whether the processed records prove old rows are in the tables,
        // decided before the migration below empties them: an Int64 column
        // (or a missing one) with rows in it proves the index predates
        // per-language versions, and after the migration that evidence is
        // an empty table, which proves nothing.
        let written_version = self.stored_schema_version().await?;
        let stale_before = match written_version {
            Some(written) if written >= 19 => false,
            _ => self.has_stale_processed_rows().await?,
        };

        if !table_names.iter().any(|n| n == "functions") {
            self.create_functions_table().await?;
        } else {
            // The merge key names `guard` and `qualifier`, and v17 adds
            // `is_static`: a table without any of them rejects inserts, so
            // recreate it cleanly.
            self.recreate_without_columns("functions", &["guard", "qualifier", "is_static"])
                .await?;
            // A version 18 table holds every column above but no virtual
            // flag. Dropping the table would strand those rows until the
            // re-read reaches them, so the column is added with nulls
            // instead, which read as non-virtual and keep the static
            // answer.
            self.add_is_virtual_column().await?;
            // The same table predates the qualifier column too, which the
            // same version bump adds: a null never matches a spelled
            // qualifier, so old rows keep the static answer here as well.
            self.add_method_qualifiers_column().await?;
        }

        if !table_names.iter().any(|n| n == "types") {
            self.create_types_table().await?;
        } else {
            self.recreate_without_columns("types", &["qualifier"])
                .await?;
        }

        if !table_names.iter().any(|n| n == "vectors") {
            self.create_vectors_table().await?;
        }

        if !table_names.iter().any(|n| n == "processed_files") {
            self.create_processed_files_table().await?;
        } else {
            self.migrate_processed_files_table().await?;
        }

        if !table_names.iter().any(|n| n == "symbol_filename") {
            self.create_symbol_filename_table().await?;
        }

        if !table_names.iter().any(|n| n == "dispatch_sites") {
            self.create_dispatch_sites_table().await?;
        } else {
            self.recreate_without_columns(
                "dispatch_sites",
                &[
                    "receiver_base_type",
                    "receiver_field",
                    "receiver_bound",
                    "arity",
                ],
            )
            .await?;
            // A version 17 table holds every column above but no argument
            // types. Dropping the table would strand those rows: nothing
            // re-reads their files, so the column is added with nulls
            // instead, which take the count-only answer.
            self.add_arg_types_column().await?;
            // A version 18 table holds every column above but no receiver
            // form. The rows stay for the same reason, with nulls that
            // take the static answer.
            self.add_receiver_form_column().await?;
        }

        if !table_names.iter().any(|n| n == "registrations") {
            self.create_registrations_table().await?;
        } else {
            self.recreate_without_columns(
                "registrations",
                &["container_base_type", "container_field"],
            )
            .await?;
        }

        if !table_names.iter().any(|n| n == "globals") {
            self.create_globals_table().await?;
        }

        if !table_names.iter().any(|n| n == "file_includes") {
            self.create_file_includes_table().await?;
        }

        if !table_names.iter().any(|n| n == "argument_functions") {
            self.create_argument_functions_table().await?;
        }

        if !table_names.iter().any(|n| n == "unresolved_edges") {
            self.create_unresolved_edges_table().await?;
        }

        // New in version 16: no migration, only creation. Existing
        // indexes gain an empty table that fills as the extractor
        // bump re-reads their files.
        if !table_names.iter().any(|n| n == "data_accesses") {
            self.create_data_accesses_table().await?;
        }

        // New in version 19: no migration, only creation. Existing
        // indexes gain an empty table that fills as the extractor
        // bump re-reads their files.
        if !table_names.iter().any(|n| n == "python_reexports") {
            self.create_python_reexports_table().await?;
        }
        if !table_names.iter().any(|n| n == "python_class_attrs") {
            self.create_python_class_attrs_table().await?;
        }
        if !table_names.iter().any(|n| n == "base_classes") {
            self.create_base_classes_table().await?;
        } else {
            // The ordinal column postdates the table: old rows gain
            // nulls in place, which read back as unordered rather
            // than misordering at zero.
            self.add_ordinal_column().await?;
        }

        if !table_names.iter().any(|n| n == "call_edges") {
            self.create_call_edges_table().await?;
            // Indexes written before this table existed get their edges
            // rebuilt from the functions rows once, here, where the
            // creation is known. Fresh indexes write edges inline and
            // never enter this branch.
            if table_names.iter().any(|n| n == "functions") {
                let functions = self.connection.open_table("functions").execute().await?;
                if functions.count_rows(None).await? > 0 {
                    let store =
                        crate::database::call_edges::CallEdgeStore::new(self.connection.clone());
                    let n = store.backfill_from_functions().await?;
                    tracing::info!("Backfilled {n} call edges from functions rows");
                    self.ensure_call_edges_index().await?;
                }
            }
        }

        if !table_names.iter().any(|n| n == "object_macros") {
            self.create_object_macros_table().await?;
        } else {
            self.recreate_without_columns("object_macros", &["guard"])
                .await?;
        }

        if !table_names.iter().any(|n| n == "schema_meta") {
            // Write the version only after schema upgrades succeed.
            self.create_schema_meta_table().await?;
        }

        // Through v19, older source rows could require recreation because
        // their merge keys had changed. A stale processed record proves
        // those rows need replacing and the file will be read again.
        if written_version.unwrap_or(0) < 19
            && (stale_before || self.has_stale_processed_rows().await?)
        {
            tracing::info!(
                "index written by version {written_version:?} predates 19: starting functions and types again"
            );
            self.recreate_table("functions").await?;
            self.recreate_table("types").await?;
        }

        let upgrade = written_version.unwrap_or(0) < SCHEMA_VERSION;
        let has_type_references = table_names.iter().any(|n| n == TYPE_REFERENCES_TABLE);
        if upgrade || !has_type_references {
            // A table left by interrupted setup may be incomplete.
            if has_type_references {
                self.connection
                    .drop_table(TYPE_REFERENCES_TABLE, &[])
                    .await?;
            }
            let store = TypeReferenceStore::new(self.connection.clone());
            let table = store.create().await?;
            if table_names.iter().any(|n| n == "functions" || n == "types") {
                tracing::info!("Backfilling type references from functions and types");
                store.backfill(&table).await?;
                store.ensure_indices().await?;
            }
        }
        if !table_names.iter().any(|n| n == "git_commits") {
            self.create_git_commits_table().await?;
        }

        if !table_names.iter().any(|n| n == "commit_vectors") {
            self.create_commit_vectors_table().await?;
        }

        if !table_names.iter().any(|n| n == "lore") {
            self.create_lore_table().await?;
        } else {
            self.migrate_lore_table().await?;
        }

        if !table_names.iter().any(|n| n == "lore_indexed_commits") {
            self.create_lore_indexed_commits_table().await?;
        }

        if !table_names.iter().any(|n| n == "lore_vectors") {
            self.create_lore_vectors_table().await?;
        }

        if !table_names.iter().any(|n| n == "indexed_branches") {
            self.create_indexed_branches_table().await?;
        }

        // Check and create content shard tables (content_0 through content_15)
        self.create_content_shard_tables().await?;

        if upgrade {
            self.set_schema_version().await?;
        }

        Ok(())
    }

    pub async fn create_functions_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("name", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false), // Git hash of file content as hex string
            Field::new("line_start", DataType::Int64, false),
            Field::new("line_end", DataType::Int64, false),
            Field::new("return_type", DataType::Utf8, false),
            Field::new("parameters", DataType::Utf8, false),
            Field::new("body_hash", DataType::Utf8, true), // Blake3 hash referencing content table as hex string (nullable for empty bodies)
            Field::new("calls", DataType::Utf8, true), // JSON array of function names called by this function
            Field::new("types", DataType::Utf8, true), // JSON array of type names used by this function
            // The preprocessor arm this definition sits under, as the file
            // writes it. Empty where no conditional holds it, which is most
            // rows. Non-nullable: it is part of the merge key, and a null
            // key column matches nothing, so the row would be dropped.
            Field::new("guard", DataType::Utf8, false),
            // The entity owning this definition, `module::Type` for a Rust
            // method. Empty where the name stands alone, which is every C
            // row. Non-nullable: part of the merge key, and existing column
            // order is frozen — readers in search.rs index earlier columns
            // positionally.
            Field::new("qualifier", DataType::Utf8, false),
            // C/C++ internal linkage; appended last to preserve positional column indices.
            Field::new("is_static", DataType::Boolean, false),
            // True where the declaration spells the method virtual. Nullable
            // and off the merge key, so an older row keeps a null and reads
            // as non-virtual, which takes the static answer.
            Field::new("is_virtual", DataType::Boolean, true),
            // The method's trailing cv and ref qualifiers, canonicalised.
            // Nullable and off the merge key, so an older row keeps a null
            // and never matches a spelled qualifier, which takes the
            // static answer.
            Field::new("method_qualifiers", DataType::Utf8, true),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("functions", vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    /// Calls that dispatch through a value: `ops->read(...)` and friends. The
    /// candidate targets are resolved by joining against the functions
    /// installed in that slot, so only what the containing file proves is
    /// stored here.
    pub async fn create_dispatch_sites_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            // Empty when the site is not inside a function at all: Python
            // module level and class bodies, C++ and Rust static
            // initializers. Empty rather than null, because that is what the
            // extractor writes and what every reader expects; file_path and
            // line always locate the site either way.
            Field::new("caller_name", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            // Byte offset of the site: unique within a file, stable across a
            // reindex of unchanged content, so a re-merge is idempotent.
            Field::new("byte_start", DataType::Int64, false),
            Field::new("line", DataType::Int64, false),
            Field::new("member", DataType::Utf8, false),
            Field::new("receiver_expr", DataType::Utf8, true),
            Field::new("receiver_type", DataType::Utf8, true),
            Field::new("receiver_base_type", DataType::Utf8, true),
            Field::new("receiver_field", DataType::Utf8, true),
            // Bound of a generic-parameter receiver. Nullable and off
            // the merge key, so a null keeps its row.
            Field::new("receiver_bound", DataType::Utf8, true),
            // How many arguments the call passes. Nullable and off the
            // merge key for the same reason: old rows re-read with a
            // count merge against the same site.
            Field::new("arity", DataType::Int64, true),
            // The type of each argument, as JSON. Nullable and off the
            // merge key for the same reason: old rows keep a null and
            // take the count-only answer.
            Field::new("arg_types", DataType::Utf8, true),
            // Whether the receiver is declared by value or through a
            // pointer or a reference. Nullable and off the merge key for
            // the same reason: old rows keep a null and take the static
            // answer.
            Field::new("receiver_form", DataType::Utf8, true),
            Field::new("kind", DataType::Utf8, false),
            // Part of the merge key, so it carries "" rather than null: a
            // null key column matches nothing and the row is dropped.
            Field::new("target", DataType::Utf8, false),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        let table = self
            .connection
            .create_table("dispatch_sites", vec![empty_batch])
            .execute()
            .await?;

        // Indices belong with the table, not in create_scalar_indices(): that
        // one returns as soon as the database holds rows, so anything added
        // there reaches neither an existing index nor a fresh one, which
        // fills before it runs.
        for (columns, what) in [
            (["member"], "BTree index on dispatch_sites.member"),
            (["target"], "BTree index on dispatch_sites.target"),
            (["caller_name"], "BTree index on dispatch_sites.caller_name"),
        ] {
            self.try_create_index(&table, &columns, what).await;
        }

        Ok(())
    }

    /// Data accesses on structs: `s->tag` with how it is touched and
    /// what the containing file proves about the receiver. Owning
    /// structs resolve at query time against the types table.
    pub async fn create_data_accesses_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            // Empty when the access is not inside a function at all:
            // static initializers. Empty rather than null, because that
            // is what the extractor writes and what every reader
            // expects; file_path and line always locate the site.
            Field::new("caller_name", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            // Byte offset of the accessed name: unique within a
            // file, stable across a reindex of unchanged content, so
            // a re-merge is idempotent. Two accesses of one name on
            // one line still differ here.
            Field::new("byte_start", DataType::Int64, false),
            Field::new("line", DataType::Int64, false),
            // Part of the merge key, so it carries a name rather than
            // null: a null key column matches nothing and the row is
            // dropped. Empty names are skipped by the extractor.
            Field::new("name", DataType::Utf8, false),
            Field::new("container_type", DataType::Utf8, true),
            Field::new("container_base_type", DataType::Utf8, true),
            Field::new("container_field", DataType::Utf8, true),
            Field::new("access", DataType::Utf8, false),
            Field::new("receiver_expr", DataType::Utf8, true),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        let table = self
            .connection
            .create_table("data_accesses", vec![empty_batch])
            .execute()
            .await?;

        // Indices belong with the table, not in create_scalar_indices(): that
        // one returns as soon as the database holds rows, so anything added
        // there reaches neither an existing index nor a fresh one, which
        // fills before it runs.
        for (columns, what) in [
            (["name"], "BTree index on data_accesses.name"),
            (
                ["container_type"],
                "BTree index on data_accesses.container_type",
            ),
            (["caller_name"], "BTree index on data_accesses.caller_name"),
        ] {
            self.try_create_index(&table, &columns, what).await;
        }

        Ok(())
    }

    /// Package re-exports: which `__init__.py` binds which name
    /// to which submodule member. The MRO walk chases these one
    /// hop, exact-named, unique target only.
    pub async fn create_python_reexports_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            // Dotted module of the `__init__.py` (e.g. `unittest`).
            Field::new("module", DataType::Utf8, false),
            // The bound local name (the alias when `as` renames).
            Field::new("name", DataType::Utf8, false),
            // The submodule the name comes from.
            Field::new("source_module", DataType::Utf8, false),
            // The name inside the source module.
            Field::new("source_name", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        let table = self
            .connection
            .create_table("python_reexports", vec![empty_batch])
            .execute()
            .await?;

        for (columns, what) in [(
            ["module", "name"],
            "BTree index on python_reexports.module,name",
        )] {
            self.try_create_index(&table, &columns, what).await;
        }

        Ok(())
    }

    /// Class-body assignment names: which class binds which name
    /// outside any `def`. The MRO scan stops opaque at these.
    pub async fn create_python_class_attrs_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            // The class in its qualified spelling.
            Field::new("class_dotted", DataType::Utf8, false),
            // The assigned name.
            Field::new("name", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        let table = self
            .connection
            .create_table("python_class_attrs", vec![empty_batch])
            .execute()
            .await?;

        for (columns, what) in [(
            ["class_dotted", "name"],
            "BTree index on python_class_attrs.class_dotted,name",
        )] {
            self.try_create_index(&table, &columns, what).await;
        }

        Ok(())
    }

    /// One direct base per row: which class names which base, as written.
    /// The transitive closure is walked at query time, so this holds only
    /// what each file proves about its own classes.
    pub async fn create_base_classes_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            // The class naming the base, in its qualified spelling.
            Field::new("child", DataType::Utf8, false),
            // The base as written in the base clause. Part of the merge
            // key with the file: a null key column matches nothing, and
            // the extractor never records an empty base.
            Field::new("base", DataType::Utf8, false),
            // Position in the base clause, 0-based. Nullable so rows
            // written before ordinals existed keep reading back null.
            Field::new("ordinal", DataType::Int64, true),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        let table = self
            .connection
            .create_table("base_classes", vec![empty_batch])
            .execute()
            .await?;

        // Indices belong with the table, not in create_scalar_indices(): that
        // one returns as soon as the database holds rows, so anything added
        // there reaches neither an existing index nor a fresh one, which
        // fills before it runs.
        for (columns, what) in [
            (["child"], "BTree index on base_classes.child"),
            (["base"], "BTree index on base_classes.base"),
        ] {
            self.try_create_index(&table, &columns, what).await;
        }

        Ok(())
    }

    /// Functions installed in struct members: `.read = my_read`. Resolution
    /// joins these against the members dispatch sites go through.
    /// Object-like macros that can stand where a member name would.
    ///
    /// `struct { ... } __packed;` parses the same as `struct { ... } lru_gen;`,
    /// so reading a declaration means knowing what the identifier expands to,
    /// and the expansion is written in another file. Kept with the expansion
    /// beside the name: the question is asked of the whole set at once, and
    /// answering it from the functions table means fetching 159,455 macro
    /// bodies out of the content store — 118,218 file opens for one `type`.
    async fn create_object_macros_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("name", DataType::Utf8, false),
            // What the macro stands for: an attribute outright, or the name of
            // another macro that leads to one.
            Field::new("expansion", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            // Same arm rule as `functions.guard`: the condition holding this
            // definition, empty at file scope. Last for the same reason —
            // `ObjectMacroStore::all` reads this table positionally.
            Field::new("guard", DataType::Utf8, false),
        ]));

        self.connection
            .create_table("object_macros", vec![RecordBatch::new_empty(schema)])
            .execute()
            .await?;

        Ok(())
    }

    pub async fn create_globals_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("name", DataType::Utf8, false),
            Field::new("type_name", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            Field::new("line", DataType::Int64, false),
        ]));

        let table = self
            .connection
            .create_table("globals", vec![RecordBatch::new_empty(schema)])
            .execute()
            .await?;

        // Typing a receiver asks for one name.
        table
            .create_index(&["name"], lancedb::index::Index::Auto)
            .execute()
            .await
            .ok();

        Ok(())
    }

    pub async fn create_file_includes_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            Field::new("line", DataType::UInt32, false),
            Field::new("target", DataType::Utf8, false),
            Field::new("is_system", DataType::Boolean, false),
            Field::new("is_next", DataType::Boolean, false),
            Field::new("is_computed", DataType::Boolean, false),
            Field::new("is_guarded", DataType::Boolean, false),
        ]));

        let _table = self
            .connection
            .create_table("file_includes", vec![RecordBatch::new_empty(schema)])
            .execute()
            .await?;

        Ok(())
    }

    pub async fn ensure_file_includes_index(&self) -> Result<()> {
        let table = self
            .connection
            .open_table("file_includes")
            .execute()
            .await?;
        self.try_create_index(
            &table,
            &["file_path"],
            "BTree index on file_includes.file_path",
        )
        .await;
        Ok(())
    }

    pub async fn create_argument_functions_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("target", DataType::Utf8, false),
            // A macro and a function look the same at a call, so what the
            // callee does with the argument is decided against the functions
            // table rather than stored here.
            Field::new("callee", DataType::Utf8, false),
            Field::new("argument_index", DataType::Int64, false),
            Field::new("taken_address", DataType::Boolean, false),
            // The object the function is attached to, where the call names
            // one. Absent where the file does not declare the base's type.
            Field::new("subject_type", DataType::Utf8, true),
            Field::new("subject_member", DataType::Utf8, true),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            Field::new("byte_start", DataType::Int64, false),
            Field::new("line", DataType::Int64, false),
            // Empty at file scope.
            Field::new("enclosing_function", DataType::Utf8, false),
        ]));

        let table = self
            .connection
            .create_table("argument_functions", vec![RecordBatch::new_empty(schema)])
            .execute()
            .await?;

        // Asking what a function was handed to filters on the target; asking
        // what a registrar receives filters on the callee.
        for column in ["target", "callee"] {
            table
                .create_index(&[column], lancedb::index::Index::Auto)
                .execute()
                .await
                .ok();
        }

        Ok(())
    }

    /// Edges the index cannot record, and where to look for the other side.
    pub async fn create_unresolved_edges_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            // The end of the edge that is known.
            Field::new("name", DataType::Utf8, false),
            // "in" or "out", from that end.
            Field::new("direction", DataType::Utf8, false),
            // The mechanism, namespaced by language. An open string: the
            // vocabulary differs per language even where the row shape does
            // not.
            Field::new("kind", DataType::Utf8, false),
            // What the source writes where the name would be.
            Field::new("evidence", DataType::Utf8, false),
            // Every place worth looking, as JSON [{role, file_path, line}].
            // A list because a macro needs its definition and its invocation,
            // and a hardware gate needs the table that installs it as well as
            // the stub. The first is duplicated below, since a JSON list
            // carries no index.
            Field::new("locations", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            Field::new("line", DataType::Int64, false),
        ]));

        let table = self
            .connection
            .create_table("unresolved_edges", vec![RecordBatch::new_empty(schema)])
            .execute()
            .await?;

        // Asked from either end of a search: what is unresolved about this
        // name, and which mechanism accounts for how many.
        for column in ["name", "kind"] {
            table
                .create_index(&[column], lancedb::index::Index::Auto)
                .execute()
                .await
                .ok();
        }

        Ok(())
    }

    pub async fn create_call_edges_table(&self) -> Result<()> {
        // One row per parsed call edge. `callee` is the indexed lookup key
        // for reverse search; `owner` is empty for plain edges. `caller_line`
        // keeps overloads in one file distinct so one edge row matches one
        // function row exactly. `caller_file_hash` lets readers apply the
        // same manifest check the LIKE path applies, so rows from older file
        // versions stay invisible without a delete.
        let schema = Arc::new(Schema::new(vec![
            Field::new("caller_name", DataType::Utf8, false),
            Field::new("caller_file", DataType::Utf8, false),
            Field::new("caller_line", DataType::Int64, false),
            Field::new("caller_file_hash", DataType::Utf8, false),
            Field::new("callee", DataType::Utf8, false),
            Field::new("owner", DataType::Utf8, false),
            Field::new("kind", DataType::Utf8, false),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("call_edges", vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    /// BTree on `callee` for indexed reverse lookup. Built after data
    /// lands — never on the empty table — because a Lance scalar index
    /// does not cover rows added later. Rebuilding over existing data is
    /// the same call; an up-to-date index reports success immediately.
    pub async fn ensure_call_edges_index(&self) -> Result<()> {
        let table = self.connection.open_table("call_edges").execute().await?;
        self.try_create_index(&table, &["callee"], "BTree index on call_edges.callee")
            .await;
        Ok(())
    }

    pub async fn create_registrations_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("container_type", DataType::Utf8, false),
            // For `base->field->member = f`: what the file proves about the
            // base, and the path read from it. The container itself is
            // whatever that field is declared as, which lives with the base's
            // struct, so resolution finishes the job.
            Field::new("container_base_type", DataType::Utf8, true),
            Field::new("container_field", DataType::Utf8, true),
            Field::new("member", DataType::Utf8, false),
            Field::new("target", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false),
            Field::new("byte_start", DataType::Int64, false),
            Field::new("line", DataType::Int64, false),
            // Empty at file scope, which is where most ops tables live.
            Field::new("enclosing_function", DataType::Utf8, false),
            Field::new("kind", DataType::Utf8, false),
        ]));

        let table = self
            .connection
            .create_table("registrations", vec![RecordBatch::new_empty(schema)])
            .execute()
            .await?;

        // Every resolution query filters on one of these three: the target
        // when asking where a function is installed, the member when joining
        // dispatch sites, the container type when asking what implements a
        // slot.
        for (columns, what) in [
            (["target"], "BTree index on registrations.target"),
            (["member"], "BTree index on registrations.member"),
            (
                ["container_type"],
                "BTree index on registrations.container_type",
            ),
        ] {
            self.try_create_index(&table, &columns, what).await;
        }

        Ok(())
    }

    /// The version the index was written by, or `None` when the table
    /// predates versioning entirely.
    ///
    /// Which rows were indexed under which rules is a separate question, and
    /// a mark on the database cannot answer it: indexing is per file, so a
    /// database can hold a feature's column while most of its rows predate
    /// the feature. `processed_files.extractor_version` answers that one, per
    /// file, and is what decides whether a file is read again.
    pub async fn stored_schema_version(&self) -> Result<Option<u32>> {
        Ok(self
            .meta_value("schema_version")
            .await?
            .and_then(|value| value.parse().ok()))
    }

    /// Record that the index now holds what this version writes, and how it
    /// was built.
    ///
    /// The options matter as much as the version: an index built for `c,h`
    /// does not hold what one built for `c,h,rs` holds, and rebuilding it
    /// with different options silently changes what a query can find.
    pub async fn set_index_build(
        &self,
        extensions: &[String],
        no_macros: bool,
        headers_as_cpp: bool,
    ) -> Result<()> {
        let table = self.connection.open_table("schema_meta").execute().await?;
        let keys = [
            "schema_version",
            "index:extensions",
            "index:macros",
            "index:headers_as_cpp",
        ];
        for key in keys {
            table
                .delete(&format!("key = '{key}'"))
                .await
                .with_context(|| format!("clearing {key}"))?;
        }

        let values = [
            SCHEMA_VERSION.to_string(),
            extensions.join(","),
            if no_macros { "skipped" } else { "indexed" }.to_string(),
            if headers_as_cpp { "true" } else { "false" }.to_string(),
        ];

        let schema = Arc::new(Schema::new(vec![
            Field::new("key", DataType::Utf8, false),
            Field::new("value", DataType::Utf8, false),
        ]));
        let batch = RecordBatch::try_new(
            schema,
            vec![
                Arc::new(arrow::array::StringArray::from(keys.to_vec())) as arrow::array::ArrayRef,
                Arc::new(arrow::array::StringArray::from(values.to_vec()))
                    as arrow::array::ArrayRef,
            ],
        )?;
        table.add(vec![batch]).execute().await?;

        Ok(())
    }

    /// Record the commit whose tree was read in full. Written last at
    /// the end of a full tree read, so an interrupted run cannot claim it.
    /// A new key in `schema_meta`, not a new column, so no migration.
    pub async fn set_tree_sha(&self, sha: &str) -> Result<()> {
        let table = self.connection.open_table("schema_meta").execute().await?;
        table
            .delete("key = 'index:tree_sha'")
            .await
            .context("clearing index:tree_sha")?;
        let schema = std::sync::Arc::new(arrow::datatypes::Schema::new(vec![
            arrow::datatypes::Field::new("key", arrow::datatypes::DataType::Utf8, false),
            arrow::datatypes::Field::new("value", arrow::datatypes::DataType::Utf8, false),
        ]));
        let batch = arrow::record_batch::RecordBatch::try_new(
            schema,
            vec![
                std::sync::Arc::new(arrow::array::StringArray::from(vec!["index:tree_sha"]))
                    as arrow::array::ArrayRef,
                std::sync::Arc::new(arrow::array::StringArray::from(vec![sha]))
                    as arrow::array::ArrayRef,
            ],
        )?;
        table.add(vec![batch]).execute().await?;
        Ok(())
    }

    /// Forget the recorded build: options and tree coverage. Called beside
    /// every data wipe: a wipe with a record claims a build that no longer
    /// exists, and the next run would inherit options the wiped rows never
    /// held. The schema version stays: forgetting is not migrating.
    pub async fn forget_recorded_build(&self) -> Result<()> {
        let keys = [
            "index:extensions",
            "index:macros",
            "index:headers_as_cpp",
            "index:tree_sha",
        ];
        // A missing table reads as no record everywhere else; match that
        // here so a wipe of a half-built database still succeeds. Only
        // absence is tolerated: a real I/O error stays loud, or a wipe
        // could report success with the record intact.
        let names = self.connection.table_names().execute().await?;
        let Some(table) =
            super::open_table_if_present(&self.connection, &names, "schema_meta").await?
        else {
            return Ok(());
        };
        for key in keys {
            table
                .delete(&format!("key = '{key}'"))
                .await
                .with_context(|| format!("forgetting {key}"))?;
        }
        Ok(())
    }

    /// Record that the index now holds what this version writes, after a
    /// migration that dropped what an older one wrote. A new key in
    /// `schema_meta`, not a new column, so no migration.
    pub async fn set_schema_version(&self) -> Result<()> {
        let table = self.connection.open_table("schema_meta").execute().await?;
        let schema = std::sync::Arc::new(arrow::datatypes::Schema::new(vec![
            arrow::datatypes::Field::new("key", arrow::datatypes::DataType::Utf8, false),
            arrow::datatypes::Field::new("value", arrow::datatypes::DataType::Utf8, false),
        ]));
        let batch = arrow::record_batch::RecordBatch::try_new(
            schema.clone(),
            vec![
                std::sync::Arc::new(arrow::array::StringArray::from(vec!["schema_version"]))
                    as arrow::array::ArrayRef,
                std::sync::Arc::new(arrow::array::StringArray::from(vec![
                    SCHEMA_VERSION.to_string()
                ])) as arrow::array::ArrayRef,
            ],
        )?;
        let mut merge = table.merge_insert(&["key"]);
        merge
            .when_matched_update_all(None)
            .when_not_matched_insert_all();
        merge
            .execute(Box::new(RecordBatchIterator::new([Ok(batch)], schema)))
            .await?;
        Ok(())
    }

    /// Whether any processed record names an extractor older than this
    /// build. Those files are re-read on their own account, so their rows
    /// prove old content is in the tables. A table that predates the column
    /// entirely is stale by the same token: every row in it was written by
    /// an unknown older extractor.
    async fn has_stale_processed_rows(&self) -> Result<bool> {
        if !self
            .connection
            .table_names()
            .execute()
            .await?
            .iter()
            .any(|name| name == "processed_files")
        {
            return Ok(false);
        }
        Ok(self.processed_file_staleness().await?.unwrap_or(false))
    }

    /// Whether any processed file has a mismatched extractor, or `None`
    /// when the table has no processed files.
    pub(super) async fn processed_file_staleness(&self) -> Result<Option<bool>> {
        let table = self
            .connection
            .open_table("processed_files")
            .execute()
            .await?;
        let schema = table.schema().await?;
        let version_type = schema
            .field_with_name("extractor_version")
            .ok()
            .map(Field::data_type);
        if version_type != Some(&DataType::Utf8) {
            // Every row without a per-language version predates the reader.
            return Ok((table.count_rows(None).await? > 0).then_some(true));
        }

        let mut batches = table
            .query()
            .select(Select::columns(&["file", "extractor_version"]))
            .execute()
            .await?
            .try_filter(|batch| futures::future::ready(batch.num_rows() != 0));
        let Some(mut batch) = batches.try_next().await? else {
            return Ok(None);
        };
        let headers_as_cpp = self.recorded_headers_as_cpp().await?.unwrap_or(false);
        let mut expected_versions: HashMap<OsString, String> = HashMap::new();
        loop {
            let files = batch
                .column_by_name("file")
                .and_then(|column| column.as_any().downcast_ref::<StringArray>())
                .context("processed_files.file must be a string column")?;
            let versions = batch
                .column_by_name("extractor_version")
                .and_then(|column| column.as_any().downcast_ref::<StringArray>())
                .context("processed_files.extractor_version must be a string column")?;
            for (file, version) in files.iter().zip(versions.iter()) {
                let file = file.context("processed_files.file must be non-null")?;
                // The same spelling the indexer records
                // (extractor_version_for_file): a hand-rolled lookup here
                // drifts from the writer whenever a new path class (like
                // the asm scanner's `N+asm-M`) appears on one side only.
                // It reads nothing but the extension, and every query runs
                // this over every file, so ask once per extension.
                let path = Path::new(file);
                let extension = path.extension().unwrap_or_default();
                if !expected_versions.contains_key(extension) {
                    expected_versions.insert(
                        extension.to_owned(),
                        crate::extractor_version_for_file(path, headers_as_cpp),
                    );
                }
                let expected = &expected_versions[extension];
                if version != Some(expected.as_str()) {
                    return Ok(Some(true));
                }
            }
            let Some(next) = batches.try_next().await? else {
                return Ok(Some(false));
            };
            batch = next;
        }
    }

    pub(super) async fn recorded_headers_as_cpp(&self) -> Result<Option<bool>> {
        Ok(self
            .meta_value("index:headers_as_cpp")
            .await?
            .map(|value| value == "true"))
    }

    /// The value recorded under a key, absent when the index does not say.
    pub async fn meta_value(&self, key: &str) -> Result<Option<String>> {
        let names = self.connection.table_names().execute().await?;
        let Some(table) =
            super::open_table_if_present(&self.connection, &names, "schema_meta").await?
        else {
            return Ok(None);
        };

        let escaped = key.replace('\'', "''");
        let batches: Vec<arrow::record_batch::RecordBatch> = table
            .query()
            .only_if(format!("key = '{escaped}'"))
            .execute()
            .await?
            .try_collect()
            .await?;

        for batch in &batches {
            let Some(values) = batch
                .column_by_name("value")
                .and_then(|c| c.as_any().downcast_ref::<arrow::array::StringArray>())
            else {
                continue;
            };
            for row in 0..values.len() {
                if values.is_valid(row) {
                    return Ok(Some(values.value(row).to_string()));
                }
            }
        }

        Ok(None)
    }

    async fn create_schema_meta_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("key", DataType::Utf8, false),
            Field::new("value", DataType::Utf8, false),
        ]));

        let table = self
            .connection
            .create_table("schema_meta", vec![RecordBatch::new_empty(schema.clone())])
            .execute()
            .await?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .to_string();
        let keys = vec!["created"];
        let values = vec![now];

        let batch = RecordBatch::try_new(
            schema,
            vec![
                Arc::new(arrow::array::StringArray::from(keys)) as arrow::array::ArrayRef,
                Arc::new(arrow::array::StringArray::from(values)) as arrow::array::ArrayRef,
            ],
        )?;
        table.add(vec![batch]).execute().await?;

        Ok(())
    }

    pub async fn create_types_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("name", DataType::Utf8, false),
            Field::new("file_path", DataType::Utf8, false),
            Field::new("git_file_hash", DataType::Utf8, false), // Git hash of file content as hex string
            Field::new("line", DataType::Int64, false),
            Field::new("kind", DataType::Utf8, false),
            Field::new("size", DataType::Int64, true),
            Field::new("fields", DataType::Utf8, false),
            Field::new("definition_hash", DataType::Utf8, true), // Blake3 hash referencing content table as hex string (nullable for empty definitions)
            Field::new("types", DataType::Utf8, true), // JSON array of type names referenced by this type
            // The entity owning this type, in the language's own spelling
            // (`ns` for `ns::Box`). Empty where nothing owns it, which is
            // every C row. Non-nullable and last: part of the merge key, and
            // existing column order is frozen -- readers index this table
            // positionally, so a new column is appended and read by name.
            Field::new("qualifier", DataType::Utf8, false),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("types", vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    async fn create_vectors_table(&self) -> Result<()> {
        // Create vectors table with 256 dimensions
        let schema = Arc::new(Schema::new(vec![
            Field::new("content_hash", DataType::Utf8, false), // Blake3 content hash as hex string
            Field::new(
                "vector",
                DataType::FixedSizeList(Arc::new(Field::new("item", DataType::Float32, true)), 256),
                false, // Non-nullable - we only store entries that have vectors
            ),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("vectors", vec![empty_batch])
            .execute()
            .await?;

        tracing::info!("Created vectors table with 256 dimensions");
        Ok(())
    }

    async fn create_commit_vectors_table(&self) -> Result<()> {
        // Create commit_vectors table with 256 dimensions
        let schema = Arc::new(Schema::new(vec![
            Field::new("git_commit_sha", DataType::Utf8, false), // Git commit SHA
            Field::new(
                "vector",
                DataType::FixedSizeList(Arc::new(Field::new("item", DataType::Float32, true)), 256),
                false, // Non-nullable - we only store entries that have vectors
            ),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("commit_vectors", vec![empty_batch])
            .execute()
            .await?;

        tracing::info!("Created commit_vectors table with 256 dimensions");
        Ok(())
    }

    async fn create_lore_vectors_table(&self) -> Result<()> {
        // Create lore_vectors table with 256 dimensions, indexed by message_id
        let schema = Arc::new(Schema::new(vec![
            Field::new("message_id", DataType::Utf8, false), // Email message-id
            Field::new(
                "vector",
                DataType::FixedSizeList(Arc::new(Field::new("item", DataType::Float32, true)), 256),
                false, // Non-nullable - we only store entries that have vectors
            ),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("lore_vectors", vec![empty_batch])
            .execute()
            .await?;

        tracing::info!("Created lore_vectors table with 256 dimensions");
        Ok(())
    }

    async fn create_processed_files_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("file", DataType::Utf8, false),   // File path
            Field::new("git_sha", DataType::Utf8, true), // Current git head SHA as hex string (nullable)
            Field::new("git_file_sha", DataType::Utf8, false), // SHA of specific file content as hex string
            // Which extractor read this file. Unchanged content is skipped on
            // a later run, which is right only when the reading would produce
            // what it produced before; after the extractor learns something,
            // the row is stale even though the file is not. The version names
            // the language that read the file, so a grammar bump re-reads
            // only its language.
            Field::new("extractor_version", DataType::Utf8, true),
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("processed_files", vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    /// Give an older `processed_files` table the column that says which
    /// extractor read each file, by starting it again.
    ///
    /// The rows cannot be carried over because there is nothing to carry them
    /// to: a row written before the column existed was written by an unknown
    /// older extractor, which is exactly the state that must not be trusted
    /// to skip a file. Dropping them costs one re-read of a tree that was
    /// going to be re-read anyway.
    ///
    /// Without this the column is missing on every database that predates it,
    /// so nothing can record a version and nothing can read one back: the
    /// index would report itself stale forever, and re-indexing would never
    /// settle it.
    async fn migrate_processed_files_table(&self) -> Result<()> {
        self.recreate_without_columns("processed_files", &["extractor_version"])
            .await?;
        let table = self
            .connection
            .open_table("processed_files")
            .execute()
            .await?;
        let still_integers = table
            .schema()
            .await?
            .fields()
            .iter()
            .filter(|f| f.name() == "extractor_version")
            .all(|f| *f.data_type() != DataType::Utf8);
        if still_integers {
            tracing::info!(
                "processed_files extractor_version predates language versions: starting the table again"
            );
            self.recreate_table("processed_files").await?;
        }
        Ok(())
    }

    /// Start a table again when this build writes columns it does not have.
    ///
    /// Creating tables only creates the ones that are missing, so a column
    /// added to a table definition never reaches a database that already has
    /// that table: every insert then fails with a schema mismatch, and the
    /// index cannot be repaired by re-indexing, which is the one thing a user
    /// will try.
    ///
    /// Dropping is safe for these tables because every row in them is derived
    /// from a file, and the schema version that goes with a column change
    /// makes each file be read again.
    async fn recreate_without_columns(&self, name: &str, columns: &[&str]) -> Result<()> {
        let table = self.connection.open_table(name).execute().await?;
        let schema = table.schema().await?;
        let missing: Vec<&str> = columns
            .iter()
            .copied()
            .filter(|column| !schema.fields().iter().any(|f| f.name() == column))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }

        tracing::info!("{name} predates {missing:?}: starting the table again");
        self.recreate_table(name).await
    }

    /// Add the `arg_types` column to a `dispatch_sites` table that predates
    /// it, leaving the rows in place with nulls. A null takes the
    /// count-only answer, so files are not re-read for it and the
    /// extractor version stays put: new and changed files fill the
    /// column as they are read.
    async fn add_arg_types_column(&self) -> Result<()> {
        let table = self
            .connection
            .open_table("dispatch_sites")
            .execute()
            .await?;
        if table
            .schema()
            .await?
            .fields()
            .iter()
            .any(|f| f.name() == "arg_types")
        {
            return Ok(());
        }
        tracing::info!("dispatch_sites predates [\"arg_types\"]: adding the column with nulls");
        table
            .add_columns()
            .transform(lancedb::table::NewColumnTransform::AllNulls(Arc::new(
                Schema::new(vec![Field::new("arg_types", DataType::Utf8, true)]),
            )))
            .execute()
            .await?;
        Ok(())
    }

    /// Add the `receiver_form` column to a `dispatch_sites` table that
    /// predates it, leaving the rows in place with nulls. A null takes the
    /// static answer: new and changed files fill the column as they are
    /// read.
    async fn add_receiver_form_column(&self) -> Result<()> {
        let table = self
            .connection
            .open_table("dispatch_sites")
            .execute()
            .await?;
        if table
            .schema()
            .await?
            .fields()
            .iter()
            .any(|f| f.name() == "receiver_form")
        {
            return Ok(());
        }
        tracing::info!("dispatch_sites predates [\"receiver_form\"]: adding the column with nulls");
        table
            .add_columns()
            .transform(lancedb::table::NewColumnTransform::AllNulls(Arc::new(
                Schema::new(vec![Field::new("receiver_form", DataType::Utf8, true)]),
            )))
            .execute()
            .await?;
        Ok(())
    }

    /// Add the `is_virtual` column to a `functions` table that predates
    /// it, leaving the rows in place with nulls. A null reads as
    /// non-virtual and takes the static answer: new and changed files
    /// fill the column as they are read.
    async fn add_is_virtual_column(&self) -> Result<()> {
        let table = self.connection.open_table("functions").execute().await?;
        if table
            .schema()
            .await?
            .fields()
            .iter()
            .any(|f| f.name() == "is_virtual")
        {
            return Ok(());
        }
        tracing::info!("functions predates [\"is_virtual\"]: adding the column with nulls");
        table
            .add_columns()
            .transform(lancedb::table::NewColumnTransform::AllNulls(Arc::new(
                Schema::new(vec![Field::new("is_virtual", DataType::Boolean, true)]),
            )))
            .execute()
            .await?;
        Ok(())
    }

    /// Add the `method_qualifiers` column to a `functions` table that
    /// predates it, leaving the rows in place with nulls. A null never
    /// matches a spelled qualifier and takes the static answer: new and
    /// changed files fill the column as they are read.
    async fn add_method_qualifiers_column(&self) -> Result<()> {
        let table = self.connection.open_table("functions").execute().await?;
        if table
            .schema()
            .await?
            .fields()
            .iter()
            .any(|f| f.name() == "method_qualifiers")
        {
            return Ok(());
        }
        tracing::info!("functions predates [\"method_qualifiers\"]: adding the column with nulls");
        table
            .add_columns()
            .transform(lancedb::table::NewColumnTransform::AllNulls(Arc::new(
                Schema::new(vec![Field::new("method_qualifiers", DataType::Utf8, true)]),
            )))
            .execute()
            .await?;
        Ok(())
    }

    /// Add the `ordinal` column to a `base_classes` table that predates
    /// it, leaving the rows in place with nulls. A null reads back as
    /// unordered: old C++ rows predate clause-order recording, and the
    /// Python walk treats them as unordered rather than misordering
    /// them at zero. New and changed files fill the column as the
    /// extractor revisions re-read them.
    async fn add_ordinal_column(&self) -> Result<()> {
        let table = self.connection.open_table("base_classes").execute().await?;
        if table
            .schema()
            .await?
            .fields()
            .iter()
            .any(|f| f.name() == "ordinal")
        {
            return Ok(());
        }
        tracing::info!("base_classes predates [\"ordinal\"]: adding the column with nulls");
        table
            .add_columns()
            .transform(lancedb::table::NewColumnTransform::AllNulls(Arc::new(
                Schema::new(vec![Field::new("ordinal", DataType::Int64, true)]),
            )))
            .execute()
            .await?;
        Ok(())
    }

    /// Drop a table and create it again empty, so rows an older build wrote
    /// cannot be merged with what this one writes.
    ///
    /// Dropping is safe for these tables because every row in them is
    /// derived from a file, and the schema version that goes with a column
    /// change makes each file be read again.
    async fn recreate_table(&self, name: &str) -> Result<()> {
        self.connection.drop_table(name, &[]).await?;
        match name {
            "processed_files" => self.create_processed_files_table().await,
            "functions" => self.create_functions_table().await,
            "types" => self.create_types_table().await,
            "object_macros" => self.create_object_macros_table().await,
            "argument_functions" => self.create_argument_functions_table().await,
            "globals" => self.create_globals_table().await,
            "file_includes" => self.create_file_includes_table().await,
            "registrations" => self.create_registrations_table().await,
            "dispatch_sites" => self.create_dispatch_sites_table().await,
            "data_accesses" => self.create_data_accesses_table().await,
            "base_classes" => self.create_base_classes_table().await,
            other => Err(anyhow::anyhow!("no way to recreate {other}")),
        }?;

        // A branch recorded as indexed is skipped while its tip does not
        // move, and its functions were in the table just dropped: it has to
        // be read again, not trusted.
        if name == "functions" {
            if let Ok(branches) = self
                .connection
                .open_table("indexed_branches")
                .execute()
                .await
            {
                branches.delete("1=1").await?;
            }
        }
        Ok(())
    }

    async fn create_symbol_filename_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("symbol", DataType::Utf8, false), // Symbol name (function, macro, type, or typedef)
            Field::new("filename", DataType::Utf8, false), // File path where symbol is defined
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("symbol_filename", vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    async fn create_git_commits_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("git_sha", DataType::Utf8, false), // Commit SHA
            Field::new("parent_sha", DataType::Utf8, false), // Parent commit SHAs (JSON array)
            Field::new("author", DataType::Utf8, false),  // Author name and email
            Field::new("subject", DataType::Utf8, false), // Single line commit title
            Field::new("message", DataType::Utf8, false), // Full commit message
            Field::new("tags", DataType::Utf8, false),    // JSON object of tags
            Field::new("diff", DataType::Utf8, false),    // Full unified diff
            Field::new("symbols", DataType::Utf8, false), // JSON array of changed symbols
            Field::new("files", DataType::Utf8, false),   // JSON array of changed files
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("git_commits", vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    async fn create_lore_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("git_commit_sha", DataType::Utf8, false), // Git commit SHA containing this email
            Field::new("from", DataType::Utf8, false),           // From header in the email
            Field::new("date", DataType::Utf8, false),           // Date field (RFC 2822 format)
            Field::new("date_timestamp", DataType::Int64, false), // Unix timestamp for efficient date filtering
            Field::new("message_id", DataType::Utf8, false),      // Message-ID header
            Field::new("in_reply_to", DataType::Utf8, true),      // In-Reply-To header (nullable)
            Field::new("subject", DataType::Utf8, false),         // Subject line
            Field::new("references", DataType::Utf8, true), // Full list of references (nullable)
            Field::new("recipients", DataType::Utf8, false), // Full list of cc/to recipients
            Field::new("body", DataType::Utf8, false), // Email body (everything after first blank line)
            Field::new("symbols", DataType::Utf8, false), // JSON array of symbols referenced in email
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("lore", vec![empty_batch])
            .execute()
            .await?;

        tracing::info!("Created lore table for email archive indexing");
        Ok(())
    }

    /// Migrate an existing lore table to the current schema.
    async fn migrate_lore_table(&self) -> Result<()> {
        let table = self.connection.open_table("lore").execute().await?;
        let schema = table.schema().await?;

        // Drop the "headers" column if it exists; individual header
        // fields are stored in their own columns and reconstructed
        // on demand for MBOX output.
        if schema.column_with_name("headers").is_some() {
            tracing::info!("Migrating lore table: dropping 'headers' column");
            table.drop_columns(&["headers"]).await?;

            // drop_columns() is a schema-only operation; old data
            // fragments still carry the headers bytes on disk.
            // Compact to rewrite fragments without the column,
            // then prune to delete the stale files.
            tracing::info!("Compacting lore table to reclaim space");
            match Self::optimize_single_table(&self.connection, "lore").await? {
                OptimizeOutcome::Optimized => {
                    tracing::info!("Lore table migration complete");
                }
                OptimizeOutcome::Skipped => {
                    tracing::info!("Lore table compaction skipped (preserving FTS indices)");
                }
                OptimizeOutcome::PartialFailure => {
                    tracing::warn!("Lore table compaction partially failed");
                }
            }
        }

        // Add the date_timestamp column if missing. Databases created
        // before this column was introduced have a 10-column schema;
        // merge_insert of 11-column batches silently fails, causing
        // new emails to be skipped while their commit SHAs are still
        // recorded as indexed.
        if schema.column_with_name("date_timestamp").is_none() {
            tracing::info!("Migrating lore table: adding 'date_timestamp' column");
            table
                .add_columns()
                .transform(lancedb::table::NewColumnTransform::SqlExpressions(vec![(
                    "date_timestamp".into(),
                    "CAST(0 AS BIGINT)".into(),
                )]))
                .execute()
                .await?;

            // Purge lore_indexed_commits so that previously-skipped
            // emails are re-examined on the next --lore refresh.
            self.reconcile_lore_indexed_commits().await?;
        }

        Ok(())
    }

    /// Remove entries from lore_indexed_commits whose git_commit_sha
    /// does not appear in the lore table.  This recovers from the
    /// schema-mismatch bug where SHAs were recorded as indexed but the
    /// corresponding emails were never stored.
    async fn reconcile_lore_indexed_commits(&self) -> Result<()> {
        let lore = self.connection.open_table("lore").execute().await?;
        let idx = self
            .connection
            .open_table("lore_indexed_commits")
            .execute()
            .await?;

        // Collect the set of SHAs actually present in the lore table.
        let lore_stream = lore
            .query()
            .select(lancedb::query::Select::Columns(vec![
                "git_commit_sha".to_string()
            ]))
            .execute()
            .await?;
        let lore_batches: Vec<_> = lore_stream.try_collect().await?;

        let mut lore_shas = std::collections::HashSet::new();
        for batch in &lore_batches {
            if let Some(col) = batch.column_by_name("git_commit_sha") {
                if let Some(arr) = col.as_any().downcast_ref::<arrow::array::StringArray>() {
                    for i in 0..arr.len() {
                        lore_shas.insert(arr.value(i).to_string());
                    }
                }
            }
        }

        // Collect SHAs from lore_indexed_commits.
        let idx_stream = idx
            .query()
            .select(lancedb::query::Select::Columns(vec![
                "git_commit_sha".to_string()
            ]))
            .execute()
            .await?;
        let idx_batches: Vec<_> = idx_stream.try_collect().await?;

        let mut orphaned: Vec<String> = Vec::new();
        for batch in &idx_batches {
            if let Some(col) = batch.column_by_name("git_commit_sha") {
                if let Some(arr) = col.as_any().downcast_ref::<arrow::array::StringArray>() {
                    for i in 0..arr.len() {
                        let sha = arr.value(i);
                        if !lore_shas.contains(sha) {
                            orphaned.push(sha.to_string());
                        }
                    }
                }
            }
        }

        if orphaned.is_empty() {
            tracing::info!("reconcile_lore_indexed_commits: no orphaned entries");
            return Ok(());
        }

        tracing::info!(
            "reconcile_lore_indexed_commits: removing {} orphaned entries",
            orphaned.len()
        );

        // Delete in chunks to avoid oversized SQL predicates.
        for chunk in orphaned.chunks(500) {
            let placeholders: Vec<String> = chunk
                .iter()
                .map(|s| format!("'{}'", s.replace('\'', "''")))
                .collect();
            let predicate = format!("git_commit_sha IN ({})", placeholders.join(", "));
            idx.delete(&predicate).await?;
        }

        tracing::info!("reconcile_lore_indexed_commits: done");
        Ok(())
    }

    async fn create_lore_indexed_commits_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![Field::new(
            "git_commit_sha",
            DataType::Utf8,
            false,
        )]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("lore_indexed_commits", vec![empty_batch])
            .execute()
            .await?;

        tracing::info!("Created lore_indexed_commits table");
        Ok(())
    }

    async fn create_indexed_branches_table(&self) -> Result<()> {
        use crate::database::branches::IndexedBranchStore;

        let schema = IndexedBranchStore::get_schema();
        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("indexed_branches", vec![empty_batch])
            .execute()
            .await?;

        tracing::info!("Created indexed_branches table for multi-branch support");
        Ok(())
    }

    async fn create_content_table(&self) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("blake3_hash", DataType::Utf8, false), // Blake3 hash of content as hex string
            Field::new("content", DataType::Utf8, false), // The actual content (function body, etc.)
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table("content", vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    /// Create all 16 content shard tables (content_0 through content_15)
    async fn create_content_shard_tables(&self) -> Result<()> {
        let table_names = self.connection.table_names().execute().await?;
        let schema = Arc::new(Schema::new(vec![
            Field::new("blake3_hash", DataType::Utf8, false), // Blake3 hash of content as hex string
            Field::new("content", DataType::Utf8, false), // The actual content (function body, etc.)
        ]));

        // Create each shard table if it doesn't exist
        for shard in 0..16u8 {
            let table_name = format!("content_{shard}");

            if !table_names.iter().any(|n| n == &table_name) {
                let empty_batch = RecordBatch::new_empty(schema.clone());

                self.connection
                    .create_table(&table_name, vec![empty_batch])
                    .execute()
                    .await?;

                tracing::info!("Created content shard table: {}", table_name);
            }
        }

        Ok(())
    }

    pub async fn create_scalar_indices(&self) -> Result<()> {
        let table_names = self.connection.table_names().execute().await?;

        // Check if database already has data (skip index creation if it does - likely already indexed)
        // This significantly speeds up startup time from 12+ seconds to milliseconds
        // Check both functions and lore tables
        if let Ok(table) = self.connection.open_table("functions").execute().await {
            if let Ok(count) = table.count_rows(None).await {
                if count > 100 {
                    tracing::debug!(
                        "Skipping index creation - functions table has {} rows (likely already indexed)",
                        count
                    );
                    return Ok(());
                }
            }
        }

        if let Ok(table) = self.connection.open_table("lore").execute().await {
            if let Ok(count) = table.count_rows(None).await {
                if count > 100 {
                    tracing::debug!(
                        "Skipping index creation - lore table has {} rows (likely already indexed)",
                        count
                    );
                    return Ok(());
                }
            }
        }

        tracing::info!("Creating database indices (first time or small database)...");

        // Create indices for functions table
        if table_names.iter().any(|n| n == "functions") {
            let table = self.connection.open_table("functions").execute().await?;

            // Index on name for exact matches
            self.try_create_index(&table, &["name"], "BTree index on functions.name")
                .await;

            // Index on git_file_hash for content-based lookups
            self.try_create_index(
                &table,
                &["git_file_hash"],
                "BTree index on functions.git_file_hash",
            )
            .await;

            // Index on file_path for file-based queries
            self.try_create_index(&table, &["file_path"], "BTree index on functions.file_path")
                .await;

            // Index on body_hash for content reference lookups
            self.try_create_index(&table, &["body_hash"], "BTree index on functions.body_hash")
                .await;

            // Index on line_start for line-based queries and sorting
            self.try_create_index(
                &table,
                &["line_start"],
                "BTree index on functions.line_start",
            )
            .await;

            // Index on line_end for range-based queries
            self.try_create_index(&table, &["line_end"], "BTree index on functions.line_end")
                .await;

            // Composite index for duplicate checking with content hash
            self.try_create_index(
                &table,
                &["name", "git_file_hash"],
                "Composite index on functions.(name,git_file_hash)",
            )
            .await;
        }

        // Create indices for types table
        if table_names.iter().any(|n| n == "types") {
            let table = self.connection.open_table("types").execute().await?;

            // Index on name
            self.try_create_index(&table, &["name"], "BTree index on types.name")
                .await;

            // Index on git_file_hash for content-based lookups
            self.try_create_index(
                &table,
                &["git_file_hash"],
                "BTree index on types.git_file_hash",
            )
            .await;

            // Index on kind
            self.try_create_index(&table, &["kind"], "BTree index on types.kind")
                .await;

            // Index on file_path for file-based queries
            self.try_create_index(&table, &["file_path"], "BTree index on types.file_path")
                .await;

            // Index on definition_hash for content reference lookups
            self.try_create_index(
                &table,
                &["definition_hash"],
                "BTree index on types.definition_hash",
            )
            .await;

            // Composite index for duplicate checking with content hash
            self.try_create_index(
                &table,
                &["name", "kind", "git_file_hash"],
                "Composite index on types.(name,kind,git_file_hash)",
            )
            .await;
        }

        // Create indices for vectors table
        if table_names.iter().any(|n| n == "vectors") {
            let table = self.connection.open_table("vectors").execute().await?;

            // Primary index on content_hash for fast lookups
            self.try_create_index(
                &table,
                &["content_hash"],
                "BTree index on vectors.content_hash",
            )
            .await;
        }

        // Create indices for commit_vectors table
        if table_names.iter().any(|n| n == "commit_vectors") {
            let table = self
                .connection
                .open_table("commit_vectors")
                .execute()
                .await?;

            // Primary index on git_commit_sha for fast lookups
            self.try_create_index(
                &table,
                &["git_commit_sha"],
                "BTree index on commit_vectors.git_commit_sha",
            )
            .await;
        }

        // Create indices for lore_vectors table
        if table_names.iter().any(|n| n == "lore_vectors") {
            let table = self.connection.open_table("lore_vectors").execute().await?;

            // Primary index on message_id for fast lookups
            self.try_create_index(
                &table,
                &["message_id"],
                "BTree index on lore_vectors.message_id",
            )
            .await;
        }

        // Create indices for lore table
        if table_names.iter().any(|n| n == "lore") {
            let table = self.connection.open_table("lore").execute().await?;

            // Index on message_id for fast lookups and joins
            self.try_create_index(&table, &["message_id"], "BTree index on lore.message_id")
                .await;

            // Index on from field for email sender queries
            self.try_create_index(&table, &["from"], "BTree index on lore.from")
                .await;

            // Index on subject for subject-based searches
            self.try_create_index(&table, &["subject"], "BTree index on lore.subject")
                .await;

            // Index on git_commit_sha for commit-based lookups
            self.try_create_index(
                &table,
                &["git_commit_sha"],
                "BTree index on lore.git_commit_sha",
            )
            .await;

            // Index on date for chronological queries
            self.try_create_index(&table, &["date"], "BTree index on lore.date")
                .await;

            // Index on in_reply_to for threading queries
            self.try_create_index(&table, &["in_reply_to"], "BTree index on lore.in_reply_to")
                .await;

            // Index on references for threading
            self.try_create_index(&table, &["references"], "BTree index on lore.references")
                .await;

            // Note: FTS indices for lore table are created separately after data is inserted
            // via create_lore_fts_indices() - see process_lore_commits_pipeline completion
            // BTree indices on body, recipients, and symbols removed - FTS indices used instead
        }

        // Create indices for processed_files table
        if table_names.iter().any(|n| n == "processed_files") {
            let table = self
                .connection
                .open_table("processed_files")
                .execute()
                .await?;

            // Index on file for file-based lookups
            self.try_create_index(&table, &["file"], "BTree index on processed_files.file")
                .await;

            // Index on git_sha for git commit-based lookups
            self.try_create_index(
                &table,
                &["git_sha"],
                "BTree index on processed_files.git_sha",
            )
            .await;

            // Index on git_file_sha for file content-based lookups
            self.try_create_index(
                &table,
                &["git_file_sha"],
                "BTree index on processed_files.git_file_sha",
            )
            .await;

            // Composite index for efficient file + git_sha lookups
            self.try_create_index(
                &table,
                &["file", "git_sha"],
                "Composite index on processed_files.(file,git_sha)",
            )
            .await;
        }

        // Create indices for symbol_filename table
        if table_names.iter().any(|n| n == "symbol_filename") {
            let table = self
                .connection
                .open_table("symbol_filename")
                .execute()
                .await?;

            // Index on symbol for symbol name-based lookups
            self.try_create_index(&table, &["symbol"], "BTree index on symbol_filename.symbol")
                .await;

            // Index on filename for file-based lookups
            self.try_create_index(
                &table,
                &["filename"],
                "BTree index on symbol_filename.filename",
            )
            .await;

            // Composite index on (symbol, filename) for fast deduplication
            self.try_create_index(
                &table,
                &["symbol", "filename"],
                "Composite index on symbol_filename.(symbol,filename)",
            )
            .await;
        }

        // Create indices for git_commits table
        if table_names.iter().any(|n| n == "git_commits") {
            let table = self.connection.open_table("git_commits").execute().await?;

            // Index on git_sha for commit lookups
            self.try_create_index(&table, &["git_sha"], "BTree index on git_commits.git_sha")
                .await;

            // Index on parent_sha for parent commit lookups
            self.try_create_index(
                &table,
                &["parent_sha"],
                "BTree index on git_commits.parent_sha",
            )
            .await;

            // Index on author for author-based queries
            self.try_create_index(&table, &["author"], "BTree index on git_commits.author")
                .await;

            // Index on subject for subject searches
            self.try_create_index(&table, &["subject"], "BTree index on git_commits.subject")
                .await;
        }

        // Create indices for lore table
        if table_names.iter().any(|n| n == "lore") {
            let table = self.connection.open_table("lore").execute().await?;

            // Index on git_commit_sha for commit-based queries
            self.try_create_index(
                &table,
                &["git_commit_sha"],
                "BTree index on lore.git_commit_sha",
            )
            .await;

            // Index on message_id for unique message lookups
            self.try_create_index(&table, &["message_id"], "BTree index on lore.message_id")
                .await;

            // Index on from for sender-based queries
            self.try_create_index(&table, &["from"], "BTree index on lore.from")
                .await;

            // Index on date for date-based queries and sorting
            self.try_create_index(&table, &["date"], "BTree index on lore.date")
                .await;

            // Index on in_reply_to for threading
            self.try_create_index(&table, &["in_reply_to"], "BTree index on lore.in_reply_to")
                .await;

            // Index on subject for subject searches
            self.try_create_index(&table, &["subject"], "BTree index on lore.subject")
                .await;

            // Index on references for threading
            self.try_create_index(&table, &["references"], "BTree index on lore.references")
                .await;

            // Note: BTree indices on body, recipients, and symbols removed - FTS used instead
        }

        // Create indices for indexed_branches table
        if table_names.iter().any(|n| n == "indexed_branches") {
            let table = self
                .connection
                .open_table("indexed_branches")
                .execute()
                .await?;

            // Primary index on branch_name for fast branch lookups
            self.try_create_index(
                &table,
                &["branch_name"],
                "BTree index on indexed_branches.branch_name",
            )
            .await;

            // Index on tip_commit for finding branches at specific commits
            self.try_create_index(
                &table,
                &["tip_commit"],
                "BTree index on indexed_branches.tip_commit",
            )
            .await;

            // Index on remote for remote-based queries
            self.try_create_index(
                &table,
                &["remote"],
                "BTree index on indexed_branches.remote",
            )
            .await;
        }

        // Create indices for all content shard tables
        for shard in 0..16u8 {
            let table_name = format!("content_{shard}");
            if table_names.iter().any(|n| n == &table_name) {
                let table = self.connection.open_table(&table_name).execute().await?;

                // Primary index on blake3_hash for deduplication and fast lookups
                self.try_create_index(
                    &table,
                    &["blake3_hash"],
                    &format!("BTree index on {table_name}.blake3_hash"),
                )
                .await;
            }
        }

        Ok(())
    }

    async fn try_create_index(
        &self,
        table: &lancedb::table::Table,
        columns: &[&str],
        description: &str,
    ) {
        match table
            .create_index(columns, LanceIndex::BTree(BTreeIndexBuilder::default()))
            .execute()
            .await
        {
            Ok(_) => tracing::info!("Created {}", description),
            Err(e) => tracing::debug!("{} may already exist: {}", description, e),
        }
    }

    /// Drop and rebuild all FTS indices for the lore table from scratch.
    ///
    /// Intended for schema migrations and --clear rebuilds where the
    /// table structure has changed.  Normal incremental indexing should
    /// use ensure_lore_fts_indices() + optimize_lore_fts_indices().
    pub async fn create_lore_fts_indices(&self) -> Result<()> {
        let table = self.connection.open_table("lore").execute().await?;

        // Drop existing FTS indices before recreating them.
        // drop_index() removes the logical reference but leaves the
        // old directory under _indices/ as orphaned data; a prune
        // pass below reclaims that space.
        use lancedb::index::IndexType;
        let indices: Vec<lancedb::index::IndexConfig> =
            (table.list_indices().await).unwrap_or_default();
        let mut dropped = false;
        for idx in &indices {
            if idx.index_type == IndexType::FTS {
                tracing::info!("Dropping stale FTS index: {}", idx.name);
                if let Err(e) = table.drop_index(&idx.name).await {
                    tracing::warn!("Failed to drop FTS index {}: {}", idx.name, e);
                }
                dropped = true;
            }
        }

        Self::create_all_fts_indices(&table).await?;

        // Prune orphaned index data left behind by drop_index().
        if dropped {
            tracing::info!("Pruning orphaned index data from lore table...");
            Self::prune_old_versions(&table, "lore").await;
        }

        Ok(())
    }

    /// Create FTS indices only if they do not already exist.
    ///
    /// After the first full build, subsequent indexing runs call this
    /// to ensure the indices are present, then optimize_lore_fts_indices()
    /// to merge newly-inserted rows into the existing indices.
    pub async fn ensure_lore_fts_indices(&self) -> Result<()> {
        use lancedb::index::IndexType;
        let table = self.connection.open_table("lore").execute().await?;
        let indices: Vec<lancedb::index::IndexConfig> =
            (table.list_indices().await).unwrap_or_default();

        let fts_count = indices
            .iter()
            .filter(|idx| idx.index_type == IndexType::FTS)
            .count();

        // All 5 FTS indices present — nothing to do.
        if fts_count >= 5 {
            tracing::info!(
                "Lore FTS indices already present ({} indices), skipping creation",
                fts_count
            );
            return Ok(());
        }

        if fts_count > 0 {
            tracing::info!(
                "Only {} of 5 FTS indices present, rebuilding all",
                fts_count
            );
            // Drop the partial set so create_index does not collide.
            for idx in &indices {
                if idx.index_type == IndexType::FTS {
                    let _ = table.drop_index(&idx.name).await;
                }
            }
        } else {
            tracing::info!("No FTS indices found, creating initial set");
        }

        Self::create_all_fts_indices(&table).await
    }

    /// Merge newly-inserted rows into existing lore FTS indices.
    ///
    /// LanceDB's native FTS engine serves unindexed rows via a
    /// brute-force fallback at query time, so queries remain correct
    /// even before this call.  Running optimize merges those rows
    /// into the inverted index structure, eliminating the scan cost.
    ///
    /// Returns false, after printing why, if it skipped the merge.
    pub async fn optimize_lore_fts_indices(&self) -> Result<bool> {
        // Guard against running on a table with a large _indices/
        // backlog.  lance/index/append.rs opens every delta fragment
        // for a column before merging any, so peak memory scales
        // linearly with the number of fragments per column.  On
        // memory-constrained systems a backlog in the thousands
        // drives semcode-index into swap and gets it OOM-killed.
        // Query correctness is preserved regardless: unindexed rows
        // still fall back to a brute-force scan.
        //
        // Count only non-empty entries: pruning old versions deletes a
        // superseded index's files but leaves its directory behind.
        // Those empty directories accumulate, one per FTS and BTree
        // index each lore run; they cost a directory entry each and
        // nothing else.  What stays non-empty is the current set of
        // indices plus the BTree indices that compact_lore_tables()
        // superseded earlier in this run, which the next run prunes.
        const MAX_LORE_INDEX_FRAGMENTS: usize = 100;
        let uri = self.connection.uri();
        let indices_dir = std::path::Path::new(uri)
            .join("lore.lance")
            .join("_indices");
        if let Ok(rd) = std::fs::read_dir(&indices_dir) {
            let count = rd
                .filter_map(|entry| entry.ok())
                .filter(|entry| {
                    std::fs::read_dir(entry.path())
                        .map(|mut files| files.next().is_some())
                        .unwrap_or(true)
                })
                .count();
            if count > MAX_LORE_INDEX_FRAGMENTS {
                eprintln!(
                    "Warning: Skipping lore FTS index optimization: \
                     {} _indices/ fragments exceeds {} threshold. \
                     Queries remain correct via brute-force fallback. \
                     Rebuild the lore table on a larger host to recover.",
                    count, MAX_LORE_INDEX_FRAGMENTS
                );
                return Ok(false);
            }
        }

        use lancedb::index::IndexType;

        let table = self.connection.open_table("lore").execute().await?;
        let fts_index_names: Vec<String> = table
            .list_indices()
            .await?
            .into_iter()
            .filter(|index| index.index_type == IndexType::FTS)
            .map(|index| index.name)
            .collect();

        if fts_index_names.is_empty() {
            eprintln!("Warning: Skipping lore FTS index optimization: no FTS indices found");
            return Ok(false);
        }

        let start_time = std::time::Instant::now();

        tracing::info!(
            "Optimizing {} lore FTS indices (incremental merge)...",
            fts_index_names.len()
        );
        table
            .optimize(OptimizeAction::Index(
                OptimizeOptions::new().index_names(fts_index_names),
            ))
            .await?;

        let elapsed = start_time.elapsed();
        tracing::info!(
            "Lore FTS index optimization completed in {:.1}s",
            elapsed.as_secs_f64()
        );
        Ok(true)
    }

    /// Shared helper: create all 5 FTS indices on an already-opened table.
    async fn create_all_fts_indices(table: &lancedb::table::Table) -> Result<()> {
        let start_time = std::time::Instant::now();
        tracing::info!(
            "Creating 5 FTS indices for lore table (from, subject, body, recipients, symbols)..."
        );

        tokio::join!(
            Self::create_one_fts_index(table, &["from"], "FTS index on lore.from"),
            Self::create_one_fts_index(table, &["subject"], "FTS index on lore.subject"),
            Self::create_one_fts_index(table, &["body"], "FTS index on lore.body"),
            Self::create_one_fts_index(table, &["recipients"], "FTS index on lore.recipients"),
            Self::create_one_fts_index(table, &["symbols"], "FTS index on lore.symbols"),
        );

        let elapsed = start_time.elapsed();
        tracing::info!(
            "Completed creating 5 FTS indices in {:.1}s",
            elapsed.as_secs_f64()
        );
        Ok(())
    }

    /// Create a single FTS index on the given columns.
    async fn create_one_fts_index(
        table: &lancedb::table::Table,
        columns: &[&str],
        description: &str,
    ) {
        let fts_config = FtsIndexBuilder::default()
            .with_position(false)
            .base_tokenizer("simple".to_string())
            .lower_case(true)
            .stem(false)
            .remove_stop_words(false)
            .ascii_folding(true)
            .max_token_length(Some(100));

        tracing::info!("Starting {}", description);
        match table
            .create_index(columns, LanceIndex::FTS(fts_config))
            .execute()
            .await
        {
            Ok(_) => tracing::info!("Completed {}", description),
            Err(e) => tracing::warn!("Failed to create {}: {}", description, e),
        }
    }

    pub async fn rebuild_indices(&self) -> Result<()> {
        // Rebuild vector index if needed
        let table_names = self.connection.table_names().execute().await?;

        // Check if we have vectors to index in the separate vectors table
        if table_names.iter().any(|n| n == "vectors") {
            let vectors_table = self.connection.open_table("vectors").execute().await?;

            let vector_count = vectors_table
                .query()
                .limit(1)
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?
                .iter()
                .map(|batch| batch.num_rows())
                .sum::<usize>();

            if vector_count > 0 {
                tracing::info!(
                    "Found {} vectors, vector index creation is handled separately",
                    vector_count
                );
                // Vector index creation is handled separately by VectorSearchManager
            }
        }

        // Ensure scalar indices exist
        self.create_scalar_indices().await?;

        // The edge table's callee index is built after data lands, not with
        // the other scalar indices: those skip when the database already
        // holds rows, which is exactly when a new edge table needs its
        // index. Re-creating over an existing index reports it already
        // exists; this runs at index end, not per query.
        if table_names.iter().any(|n| n == "call_edges") {
            self.ensure_call_edges_index().await?;
        }
        if table_names.iter().any(|n| n == TYPE_REFERENCES_TABLE) {
            TypeReferenceStore::new(self.connection.clone())
                .ensure_indices()
                .await?;
        }
        if table_names.iter().any(|n| n == "file_includes") {
            self.ensure_file_includes_index().await?;
        }

        Ok(())
    }

    pub async fn optimize_tables(&self) -> Result<()> {
        // LanceDB handles optimization automatically
        tracing::info!("Database optimization is handled automatically by LanceDB");
        Ok(())
    }

    pub async fn compact_and_cleanup(&self) -> Result<()> {
        tracing::info!("Running database compaction and cleanup...");

        let table_names = self.connection.table_names().execute().await?;

        let mut tables_to_compact: Vec<String> = vec![
            "functions".to_string(),
            "types".to_string(),
            TYPE_REFERENCES_TABLE.to_string(),
            "vectors".to_string(),
            "commit_vectors".to_string(),
            "lore_vectors".to_string(),
            "processed_files".to_string(),
            "symbol_filename".to_string(),
            "file_includes".to_string(),
            "git_commits".to_string(),
            "lore".to_string(),
            "indexed_branches".to_string(),
            "lore_indexed_commits".to_string(),
        ];

        // Add all content shard tables
        for shard in 0..16u8 {
            tables_to_compact.push(format!("content_{shard}"));
        }

        // Filter to only existing tables
        let tables_to_compact: Vec<String> = tables_to_compact
            .into_iter()
            .filter(|name| table_names.iter().any(|n| n == name))
            .collect();

        let total_tables = tables_to_compact.len();
        let tables_optimized = Arc::new(AtomicUsize::new(0));
        let tables_skipped = Arc::new(AtomicUsize::new(0));
        let tables_failed = Arc::new(AtomicUsize::new(0));
        let tables_processed = Arc::new(AtomicUsize::new(0));

        // Process tables in parallel with bounded concurrency
        const PARALLEL_TABLES: usize = 8;

        stream::iter(tables_to_compact)
            .map(|table_name| {
                let connection = self.connection.clone();
                let optimized = Arc::clone(&tables_optimized);
                let skipped = Arc::clone(&tables_skipped);
                let failed = Arc::clone(&tables_failed);
                let processed = Arc::clone(&tables_processed);

                async move {
                    let result = Self::optimize_single_table(&connection, &table_name).await;
                    let done = processed.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::info!("Processed table {}/{}: {}", done, total_tables, table_name);
                    match result {
                        Ok(OptimizeOutcome::Optimized) => {
                            optimized.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(OptimizeOutcome::PartialFailure) => {
                            failed.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(OptimizeOutcome::Skipped) => {
                            skipped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            tracing::warn!("Failed to optimize table {}: {}", table_name, e);
                            failed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
            .buffer_unordered(PARALLEL_TABLES)
            .collect::<Vec<()>>()
            .await;

        let optimized = tables_optimized.load(Ordering::Relaxed);
        let skipped = tables_skipped.load(Ordering::Relaxed);
        let failed = tables_failed.load(Ordering::Relaxed);

        tracing::info!(
            "    Optimized {} tables{}{}",
            optimized,
            if skipped > 0 {
                format!(", {} skipped", skipped)
            } else {
                String::new()
            },
            if failed > 0 {
                format!(", {} failed", failed)
            } else {
                String::new()
            }
        );

        Ok(())
    }

    /// Compact only the tables modified by lore indexing.
    ///
    /// The full `compact_and_cleanup` method processes every table in
    /// the database, including code-index tables and content shards
    /// that a lore run never touches.  On memory-constrained systems
    /// the combined working set of those compactions triggers the OOM
    /// killer.  This method limits work to the lore tables and
    /// processes them sequentially to keep peak memory low.
    ///
    /// Returns false, after printing the problem, if any table failed.
    pub async fn compact_lore_tables(&self) -> Result<bool> {
        tracing::info!("Running compaction for lore tables...");

        let table_names = self.connection.table_names().execute().await?;
        let lore_tables = ["lore", "lore_indexed_commits", "lore_vectors"];

        // Print problems to stderr: the tracing warnings carrying the
        // details are filtered out below SEMCODE_DEBUG=warn, and a prune
        // that fails silently lets _indices/ grow until lore FTS updates
        // stop, as they did when lore was never pruned.
        let mut all_ok = true;
        for name in &lore_tables {
            if !table_names.iter().any(|n| n == name) {
                continue;
            }
            let outcome = if *name == "lore" {
                Self::maintain_lore_table(&self.connection).await
            } else {
                Self::optimize_single_table(&self.connection, name).await
            };
            match outcome {
                Ok(OptimizeOutcome::Optimized) => {
                    tracing::info!("Compacted table {}", name);
                }
                Ok(OptimizeOutcome::Skipped) => {
                    tracing::info!("Skipped table {} (too small)", name);
                }
                Ok(OptimizeOutcome::PartialFailure) => {
                    eprintln!(
                        "Warning: Partial failure compacting table {} \
                         (set SEMCODE_DEBUG=warn for details)",
                        name
                    );
                    all_ok = false;
                }
                Err(e) => {
                    eprintln!("Warning: Failed to compact table {}: {}", name, e);
                    all_ok = false;
                }
            }
        }

        Ok(all_ok)
    }

    /// Delete every version of `table` but the latest, along with the
    /// data and index files only those versions referenced.  Returns
    /// false if the prune failed.
    async fn prune_old_versions(table: &lancedb::table::Table, table_name: &str) -> bool {
        match table
            .optimize(OptimizeAction::Prune {
                older_than: Some(lancedb::table::Duration::try_seconds(0).expect("valid duration")),
                delete_unverified: Some(true),
                error_if_tagged_old_versions: Some(false),
            })
            .await
        {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(
                    "Failed to prune old versions from table {}: {}",
                    table_name,
                    e
                );
                false
            }
        }
    }

    /// Prune the lore table's old versions, merge its small fragments and
    /// rebuild the BTree indices on its non-nullable columns:
    /// optimize_single_table() skips lore entirely.
    ///
    /// Every lore run rewrites the FTS indices, and unless old versions
    /// are pruned the superseded copies stay under _indices/ until the
    /// count trips the guard in optimize_lore_fts_indices() and FTS
    /// updates stop for good.  Prune reads only each manifest's index
    /// metadata, not the index files.
    ///
    /// The prune runs first, so the fragments a compaction replaces and the
    /// BTree files the rebuild supersedes stay until the next run prunes
    /// them, and a query still reading them is not cut off.
    ///
    /// Only the lore run calls this, not optimize_database(): with
    /// delete_unverified set, a prune can delete files that another
    /// process writing to lore has not committed yet.  That also relies
    /// on lore runs not overlapping, e.g. as a systemd oneshot unit ensures.
    async fn maintain_lore_table(connection: &Connection) -> Result<OptimizeOutcome> {
        let table = connection.open_table("lore").execute().await?;
        let pruned = Self::prune_old_versions(&table, "lore").await;
        let compacted = Self::compact_lore_fragments(&table).await;
        let btrees_current = Self::rebuild_lore_btree_indices(&table).await;
        Ok(if pruned && compacted && btrees_current {
            OptimizeOutcome::Optimized
        } else {
            OptimizeOutcome::PartialFailure
        })
    }

    /// Rewrite the lore table's small fragments into fragments of up to
    /// LORE_TARGET_ROWS_PER_FRAGMENT rows once it has more than
    /// LORE_COMPACT_FRAGMENTS.  Each lore run appends a few fragments, and
    /// queries that scan lore pay per fragment.  Returns false, after
    /// logging why, on failure.
    ///
    /// Fragments at or above the target are not candidates, and lance
    /// 4.0.0 merges only fragments covered by the same set of indices, so
    /// a compaction rewrites the fragments appended since the last one and
    /// leaves an earlier compaction's output alone even when it is under
    /// the target: one leftover fragment per compaction.
    ///
    /// Index remapping is deferred: lance records the old-to-new fragment
    /// mapping in its fragment-reuse index and applies it when an index is
    /// read, instead of rewriting every index now, which is what costs
    /// memory on a table with large FTS indices.  The FTS update applies
    /// the mapping too, but lance 4.0.0's BTree update does not: it drops
    /// every row the index held in a rewritten fragment, while the index
    /// statistics still report full coverage.  The BTrees are rebuilt
    /// from the table as it is instead (rebuild_lore_btree_indices()), so
    /// the mapping does not concern them.  lance 4.0.0 never trims the
    /// fragment-reuse index, which gains a version of a few KB per
    /// compaction; the fragment threshold keeps that to one compaction
    /// every few hundred appended fragments.
    ///
    /// A table of nothing but small fragments, such as one built from
    /// scratch, is rewritten whole on its first compaction, one task per
    /// LORE_TARGET_ROWS_PER_FRAGMENT rows.  The tasks run one at a time:
    /// each one in flight adds to peak memory, and a compaction this
    /// large happens once per database.
    async fn compact_lore_fragments(table: &lancedb::table::Table) -> bool {
        const LORE_COMPACT_FRAGMENTS: usize = 256;
        const LORE_TARGET_ROWS_PER_FRAGMENT: usize = 150_000;
        const LORE_COMPACT_THREADS: usize = 1;

        let fragments = match table.stats().await {
            Ok(stats) => stats.fragment_stats.num_fragments,
            Err(e) => {
                tracing::warn!("Failed to read stats for table lore: {}", e);
                return false;
            }
        };
        if fragments <= LORE_COMPACT_FRAGMENTS {
            return true;
        }

        tracing::info!("Compacting lore table ({} fragments)...", fragments);
        let table = table.clone();
        Self::run_lore_task("compaction", async move {
            table
                .optimize(OptimizeAction::Compact {
                    options: CompactionOptions {
                        target_rows_per_fragment: LORE_TARGET_ROWS_PER_FRAGMENT,
                        defer_index_remap: true,
                        num_threads: Some(LORE_COMPACT_THREADS),
                        ..Default::default()
                    },
                    remap_options: None,
                })
                .await
        })
        .await
    }

    /// Run one maintenance step on the lore table and report whether it
    /// succeeded, logging why not.  The step runs as its own task: a lance
    /// panic would otherwise end semcode-index before the FTS update, on
    /// every run until the table is repaired by hand, and as a task it
    /// becomes a JoinError.  The next run's prune deletes the files an
    /// aborted step wrote.
    async fn run_lore_task<T, F>(what: &str, step: F) -> bool
    where
        T: Send + 'static,
        F: std::future::Future<Output = lancedb::Result<T>> + Send + 'static,
    {
        let start_time = std::time::Instant::now();
        match tokio::spawn(step).await {
            Ok(Ok(_)) => {
                tracing::info!(
                    "Lore {} completed in {:.1}s",
                    what,
                    start_time.elapsed().as_secs_f64()
                );
                true
            }
            Ok(Err(e)) => {
                tracing::warn!("Lore {} failed: {}", what, e);
                false
            }
            Err(e) => {
                tracing::warn!("Lore {} did not finish: {}", what, e);
                false
            }
        }
    }

    /// Build the lore table's BTree indices on non-nullable columns again
    /// from the whole table, under their existing names.  The BTrees are
    /// created at schema setup, usually on an empty table, and a lookup by
    /// message_id scans every row they do not cover.  Returns false, after
    /// logging why, on failure; a table without such indices has nothing
    /// to rebuild.
    ///
    /// A rebuild rather than lance's in-place update, which merges only
    /// new rows: a rebuild depends on nothing but the table as it is now,
    /// so no earlier failed run or rewrite of the table's fragments can
    /// leave rows out of the result.
    ///
    /// BTrees on nullable columns (in_reply_to, references) are left as
    /// they are: lance 4.0.0 writes a BTree over a nullable string column
    /// with enough rows into pages it cannot decode.  Reading the index
    /// back panics in lance-encoding, and so does any lookup that lands on
    /// a bad page.  Rebuilding them would replace a stale but readable
    /// index with an unreadable one.  Lift this once semcode moves to a
    /// lance whose writer reads back its own output.
    async fn rebuild_lore_btree_indices(table: &lancedb::table::Table) -> bool {
        use lancedb::index::IndexType;

        let (indices, schema) = match tokio::try_join!(table.list_indices(), table.schema()) {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!("Failed to read indices of table lore: {}", e);
                return false;
            }
        };
        let non_nullable = |column: &String| {
            schema
                .field_with_name(column)
                .is_ok_and(|field| !field.is_nullable())
        };
        let btrees: Vec<lancedb::index::IndexConfig> = indices
            .into_iter()
            .filter(|index| {
                index.index_type == IndexType::BTree && index.columns.iter().all(non_nullable)
            })
            .collect();
        if btrees.is_empty() {
            return true;
        }

        tracing::info!("Rebuilding {} lore BTree indices...", btrees.len());
        let table = table.clone();
        Self::run_lore_task("BTree index rebuild", async move {
            for index in btrees {
                table
                    .create_index(
                        &index.columns,
                        LanceIndex::BTree(BTreeIndexBuilder::default()),
                    )
                    .name(index.name)
                    .replace(true)
                    .execute()
                    .await?;
            }
            Ok(())
        })
        .await
    }

    /// Optimize a single table - runs compact, prune, and index operations
    ///
    /// Tables with fewer than 1000 rows are skipped since the overhead of
    /// optimization exceeds any benefit for small tables.
    async fn optimize_single_table(
        connection: &Connection,
        table_name: &str,
    ) -> Result<OptimizeOutcome> {
        // The lore table is indexed incrementally via
        // ensure_lore_fts_indices() + optimize_lore_fts_indices().
        // Running the generic optimize path here does no useful work
        // that those helpers have not already done, and for large
        // lore archives its Compact phase walks every delta index
        // fragment under _indices/, holding per-fragment state until
        // the operation completes.  On memory-constrained systems the
        // resident set grows into swap and the OOM killer terminates
        // semcode-index before compaction finishes, leaving fresh
        // delta fragments behind each time.  Skip the table entirely;
        // compact_lore_tables() prunes its old versions, compacts it
        // without remapping its indices and rebuilds the BTree indices on
        // its non-nullable columns.
        if table_name == "lore" {
            tracing::info!(
                "Skipping generic optimization for lore table \
                 (maintained by compact_lore_tables)"
            );
            return Ok(OptimizeOutcome::Skipped);
        }

        // Minimum row count for optimization to be worthwhile
        const MIN_ROWS_FOR_OPTIMIZATION: usize = 1000;

        let table = connection.open_table(table_name).execute().await?;

        let count = table.count_rows(None).await?;

        // Skip optimization for small tables - overhead exceeds benefit
        if count < MIN_ROWS_FOR_OPTIMIZATION {
            tracing::info!(
                "Skipping optimization for table {} ({} rows < {} threshold)",
                table_name,
                count,
                MIN_ROWS_FOR_OPTIMIZATION
            );
            return Ok(OptimizeOutcome::Skipped);
        }

        tracing::info!("Optimizing table {} ({} rows)", table_name, count);

        let mut success = true;

        // 1. Compact files.  Tables above MAX_COMPACT_FRAGMENTS are left
        // alone, as a guard against lance compaction spinning on thousands
        // of small fragments.  lore_indexed_commits is exempt: it holds one
        // 40-char SHA per row and no index, and a table of that shape
        // compacts in seconds at 3,660 fragments on lance 4.0.0.  A cold
        // lore build leaves it with one fragment per inserted batch, over a
        // thousand for a full archive set, so the guard would keep it
        // uncompacted.
        const MAX_COMPACT_FRAGMENTS: usize = 500;
        let fragment_limit_applies = table_name != "lore_indexed_commits";

        let should_compact = match table.stats().await {
            Ok(stats)
                if fragment_limit_applies
                    && stats.fragment_stats.num_fragments > MAX_COMPACT_FRAGMENTS =>
            {
                tracing::warn!(
                    "Skipping compaction for table {} \
                     ({} fragments exceeds {} limit -- \
                     rebuild with --clear to resolve)",
                    table_name,
                    stats.fragment_stats.num_fragments,
                    MAX_COMPACT_FRAGMENTS
                );
                // Not compacting is not success: the fragment count only
                // grows from here, and callers report the outcome.
                success = false;
                false
            }
            Ok(_) => true,
            Err(e) => {
                tracing::warn!("Failed to read stats for table {}: {}", table_name, e);
                true
            }
        };

        if should_compact {
            if let Err(e) = table
                .optimize(OptimizeAction::Compact {
                    options: Default::default(),
                    remap_options: None,
                })
                .await
            {
                tracing::warn!("Failed to compact table {}: {}", table_name, e);
                success = false;
            }
        }

        // 2. Prune ALL old versions
        if !Self::prune_old_versions(&table, table_name).await {
            success = false;
        }

        // 3. Optimize indices
        if let Err(e) = table
            .optimize(OptimizeAction::Index(Default::default()))
            .await
        {
            tracing::warn!("Failed to optimize indices for table {}: {}", table_name, e);
            success = false;
        }

        // 4. Checkout latest version to release old handles
        if let Err(e) = table.checkout_latest().await {
            tracing::warn!(
                "Failed to checkout latest version for table {}: {}",
                table_name,
                e
            );
        }

        Ok(if success {
            OptimizeOutcome::Optimized
        } else {
            OptimizeOutcome::PartialFailure
        })
    }

    /// Drop and recreate tables for maximum space savings
    /// This is more aggressive than compaction and guarantees space reclamation
    pub async fn drop_and_recreate_tables(&self) -> Result<()> {
        tracing::info!("Starting drop and recreate operation for space savings...");

        let table_names = self.connection.table_names().execute().await?;

        let mut tables_to_recreate = vec![
            "functions",
            "types",
            TYPE_REFERENCES_TABLE,
            "vectors",
            "commit_vectors",
            "lore_vectors",
            "processed_files",
            "symbol_filename",
            "git_commits",
            "lore",
            "indexed_branches",
            "lore_indexed_commits",
        ];

        // Add all content shard tables
        for shard in 0..16u8 {
            tables_to_recreate.push(Box::leak(format!("content_{shard}").into_boxed_str()));
        }

        for table_name in &tables_to_recreate {
            if table_names.iter().any(|n| n == table_name) {
                tracing::info!("Drop and recreate for table: {}", table_name);

                // Step 1: Export all data from the table
                let exported_data = self.export_table_data(table_name).await?;
                let row_count = exported_data.len();
                tracing::info!("Exported {} rows from table {}", row_count, table_name);

                if row_count == 0 {
                    tracing::info!("Table {} is empty, skipping drop/recreate", table_name);
                    continue;
                }

                // Step 2: Drop the table
                match self.connection.drop_table(table_name, &[]).await {
                    Ok(_) => {
                        tracing::info!("Successfully dropped table {}", table_name);
                    }
                    Err(e) => {
                        tracing::error!("Failed to drop table {}: {}", table_name, e);
                        return Err(e.into());
                    }
                }

                // Step 3: Recreate the table with fresh schema
                if *table_name == "vectors" {
                    // Always create vectors table with 256 dimensions
                    tracing::info!("Recreating vectors table with 256 dimensions");
                    match self.create_vectors_table().await {
                        Ok(_) => {
                            tracing::info!("Successfully recreated vectors table");
                        }
                        Err(e) => {
                            tracing::error!("Failed to recreate vectors table: {}", e);
                            return Err(e);
                        }
                    }
                } else if *table_name == "commit_vectors" {
                    // Always create commit_vectors table with 256 dimensions
                    tracing::info!("Recreating commit_vectors table with 256 dimensions");
                    match self.create_commit_vectors_table().await {
                        Ok(_) => {
                            tracing::info!("Successfully recreated commit_vectors table");
                        }
                        Err(e) => {
                            tracing::error!("Failed to recreate commit_vectors table: {}", e);
                            return Err(e);
                        }
                    }
                } else if *table_name == "lore_vectors" {
                    // Always create lore_vectors table with 256 dimensions
                    tracing::info!("Recreating lore_vectors table with 256 dimensions");
                    match self.create_lore_vectors_table().await {
                        Ok(_) => {
                            tracing::info!("Successfully recreated lore_vectors table");
                        }
                        Err(e) => {
                            tracing::error!("Failed to recreate lore_vectors table: {}", e);
                            return Err(e);
                        }
                    }
                } else {
                    // Normal table recreation
                    match self.create_table_by_name(table_name).await {
                        Ok(_) => {
                            tracing::info!("Successfully recreated table {}", table_name);
                        }
                        Err(e) => {
                            tracing::error!("Failed to recreate table {}: {}", table_name, e);
                            return Err(e);
                        }
                    }
                }

                // Step 4: Re-import the data
                match self.import_table_data(table_name, exported_data).await {
                    Ok(_) => {
                        tracing::info!(
                            "Successfully imported {} rows back to table {}",
                            row_count,
                            table_name
                        );
                    }
                    Err(e) => {
                        tracing::error!(
                            "Failed to import data back to table {}: {}",
                            table_name,
                            e
                        );
                        return Err(e);
                    }
                }

                tracing::info!(
                    "Drop and recreate complete for table {} ({} rows)",
                    table_name,
                    row_count
                );
            }
        }

        // Recreate indices after all tables are reconstructed
        tracing::info!("Recreating indices after drop/recreate...");
        self.create_scalar_indices().await?;
        if table_names.iter().any(|n| n == TYPE_REFERENCES_TABLE) {
            TypeReferenceStore::new(self.connection.clone())
                .ensure_indices()
                .await?;
        }

        // Recreate FTS indices for lore table if it has data
        if table_names.iter().any(|n| n == "lore") {
            tracing::info!("Recreating FTS indices for lore table...");
            if let Err(e) = self.create_lore_fts_indices().await {
                tracing::warn!("Failed to create lore FTS indices: {}", e);
            }
        }

        tracing::info!("Drop and recreate operation complete - maximum space reclaimed!");
        Ok(())
    }

    /// Export all data from a table to memory
    async fn export_table_data(&self, table_name: &str) -> Result<Vec<RecordBatch>> {
        let table = self.connection.open_table(table_name).execute().await?;

        // Query all data
        let stream = table.query().execute().await?;

        // Collect all batches
        let batches = stream.try_collect::<Vec<_>>().await?;
        Ok(batches)
    }

    /// Import data back into a table
    async fn import_table_data(&self, table_name: &str, batches: Vec<RecordBatch>) -> Result<()> {
        if batches.is_empty() {
            return Ok(());
        }

        let table = self.connection.open_table(table_name).execute().await?;

        // Add all batches at once
        table.add(batches).execute().await?;

        Ok(())
    }

    /// Create a specific table by name
    async fn create_table_by_name(&self, table_name: &str) -> Result<()> {
        match table_name {
            "functions" => self.create_functions_table().await,
            "types" => self.create_types_table().await,
            TYPE_REFERENCES_TABLE => TypeReferenceStore::new(self.connection.clone())
                .create()
                .await
                .map(|_| ()),
            "vectors" => self.create_vectors_table().await,
            "commit_vectors" => self.create_commit_vectors_table().await,
            "lore_vectors" => self.create_lore_vectors_table().await,
            "processed_files" => self.create_processed_files_table().await,
            "symbol_filename" => self.create_symbol_filename_table().await,
            "git_commits" => self.create_git_commits_table().await,
            "lore" => self.create_lore_table().await,
            "lore_indexed_commits" => self.create_lore_indexed_commits_table().await,
            "indexed_branches" => self.create_indexed_branches_table().await,
            "content" => self.create_content_table().await,
            name if name.starts_with("content_") => {
                // Handle content shard tables
                self.create_single_content_shard_table(name).await
            }
            _ => Err(anyhow::anyhow!("Unknown table name: {}", table_name)),
        }
    }

    /// Create a single content shard table
    async fn create_single_content_shard_table(&self, table_name: &str) -> Result<()> {
        let schema = Arc::new(Schema::new(vec![
            Field::new("blake3_hash", DataType::Utf8, false), // Blake3 hash of content as hex string
            Field::new("content", DataType::Utf8, false), // The actual content (function body, etc.)
        ]));

        let empty_batch = RecordBatch::new_empty(schema.clone());

        self.connection
            .create_table(table_name, vec![empty_batch])
            .execute()
            .await?;

        Ok(())
    }

    /// Drop and recreate a specific table
    pub async fn drop_and_recreate_table(&self, table_name: &str) -> Result<()> {
        tracing::info!("Drop and recreate for single table: {}", table_name);

        let table_names = self.connection.table_names().execute().await?;

        if !table_names.iter().any(|n| n == table_name) {
            return Err(anyhow::anyhow!("Table {} does not exist", table_name));
        }

        // Step 1: Export all data
        let exported_data = self.export_table_data(table_name).await?;
        let row_count = exported_data.len();
        tracing::info!("Exported {} rows from table {}", row_count, table_name);

        if row_count == 0 {
            tracing::info!("Table {} is empty, skipping drop/recreate", table_name);
            return Ok(());
        }

        // Step 2: Drop table
        self.connection.drop_table(table_name, &[]).await?;
        tracing::info!("Dropped table {}", table_name);

        // Step 3: Recreate table
        if table_name == "vectors" {
            // Always create vectors table with 256 dimensions
            tracing::info!("Recreating vectors table with 256 dimensions");
            self.create_vectors_table().await?;
            tracing::info!("Recreated vectors table");
        } else if table_name == "commit_vectors" {
            // Always create commit_vectors table with 256 dimensions
            tracing::info!("Recreating commit_vectors table with 256 dimensions");
            self.create_commit_vectors_table().await?;
            tracing::info!("Recreated commit_vectors table");
        } else if table_name == "lore_vectors" {
            // Always create lore_vectors table with 256 dimensions
            tracing::info!("Recreating lore_vectors table with 256 dimensions");
            self.create_lore_vectors_table().await?;
            tracing::info!("Recreated lore_vectors table");
        } else {
            // Normal table recreation
            self.create_table_by_name(table_name).await?;
            tracing::info!("Recreated table {}", table_name);
        }

        // Step 4: Import data
        self.import_table_data(table_name, exported_data).await?;
        tracing::info!("Imported {} rows back to table {}", row_count, table_name);

        // Step 5: Recreate indices for this table
        self.create_scalar_indices().await?;
        if table_name == TYPE_REFERENCES_TABLE {
            TypeReferenceStore::new(self.connection.clone())
                .ensure_indices()
                .await?;
        }

        // Step 6: Recreate FTS indices for lore table if applicable
        if table_name == "lore" {
            tracing::info!("Recreating FTS indices for lore table...");
            if let Err(e) = self.create_lore_fts_indices().await {
                tracing::warn!("Failed to create lore FTS indices: {}", e);
            }
        }

        tracing::info!("Drop and recreate complete for table {}", table_name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::DatabaseManager;
    use crate::types::LoreEmailInfo;
    use arrow::array::StringArray;
    use lancedb::connection::LanceFileVersion;
    use lancedb::database::listing::ListingDatabaseOptions;
    use lancedb::index::scalar::FullTextSearchQuery;
    use lancedb::index::IndexType;
    use lancedb::query::Select;

    async fn fresh_schema_manager() -> (tempfile::TempDir, SchemaManager) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("schema.lancedb");
        let options = ListingDatabaseOptions::builder()
            .data_storage_version(LanceFileVersion::V2_2)
            .build();
        let connection = lancedb::connect(db_path.to_str().unwrap())
            .database_options(&options)
            .execute()
            .await
            .unwrap();
        (dir, SchemaManager::new(connection))
    }

    /// A cold lore build appends one lore_indexed_commits fragment per
    /// batch.  600 two-row fragments put the table above
    /// MAX_COMPACT_FRAGMENTS and above MIN_ROWS_FOR_OPTIMIZATION, so the
    /// lore compaction has to compact it rather than skip it.  One write
    /// capped at two rows per file builds them all in a single commit.
    #[tokio::test]
    async fn lore_indexed_commits_compacts_above_the_fragment_limit() {
        const FRAGMENTS: usize = 600;
        const ROWS_PER_FRAGMENT: usize = 2;

        let (_dir, schema_manager) = fresh_schema_manager().await;
        schema_manager
            .create_lore_indexed_commits_table()
            .await
            .unwrap();
        let table = schema_manager
            .connection
            .open_table("lore_indexed_commits")
            .execute()
            .await
            .unwrap();
        let shas: Vec<String> = (0..FRAGMENTS * ROWS_PER_FRAGMENT)
            .map(|row| format!("{row:040x}"))
            .collect();
        let batch = RecordBatch::try_new(
            table.schema().await.unwrap(),
            vec![Arc::new(StringArray::from(shas))],
        )
        .unwrap();
        table
            .add(vec![batch])
            .write_options(lancedb::table::WriteOptions {
                lance_write_params: Some(lance::dataset::WriteParams {
                    max_rows_per_file: ROWS_PER_FRAGMENT,
                    max_rows_per_group: ROWS_PER_FRAGMENT,
                    mode: lance::dataset::WriteMode::Append,
                    ..Default::default()
                }),
            })
            .execute()
            .await
            .unwrap();
        let before = table.stats().await.unwrap().fragment_stats.num_fragments;
        assert_eq!(before, FRAGMENTS);

        assert!(schema_manager.compact_lore_tables().await.unwrap());

        table.checkout_latest().await.unwrap();
        let after = table.stats().await.unwrap().fragment_stats.num_fragments;
        assert!(after < 10, "{after} fragments left after compaction");
        assert_eq!(
            table.count_rows(None).await.unwrap(),
            FRAGMENTS * ROWS_PER_FRAGMENT
        );
    }

    /// BTrees on non-nullable columns that every lore database carries:
    /// each lore run brings them up to date.
    const UPDATED_BTREES: [&str; 3] = ["message_id_idx", "git_commit_sha_idx", "date_idx"];

    /// BTrees on nullable columns, which lance 4.0.0 cannot rewrite
    /// readably: lore runs leave them as they were created, on the empty
    /// table.
    const NULLABLE_BTREES: [&str; 2] = ["in_reply_to_idx", "references_idx"];

    async fn lore_database() -> (tempfile::TempDir, DatabaseManager) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("lore-btree.db");
        let db = DatabaseManager::new(db_path.to_str().unwrap(), String::new())
            .await
            .unwrap();
        db.create_tables().await.unwrap();
        (dir, db)
    }

    /// Emails `first..first + count`, every second one a reply.
    fn emails(first: usize, count: usize) -> Vec<LoreEmailInfo> {
        (first..first + count)
            .map(|i| LoreEmailInfo {
                git_commit_sha: format!("{i:040x}"),
                from: format!("Sender {i} <sender{i}@example.org>"),
                date: "Tue, 10 Nov 2026 12:00:00 +0000".to_string(),
                date_timestamp: 1_794_312_000 + i as i64,
                message_id: format!("<msg{i}@example.org>"),
                in_reply_to: (i % 2 == 1).then(|| format!("<msg{}@example.org>", i - 1)),
                subject: format!("[PATCH] change {i}"),
                references: (i % 2 == 1).then(|| format!("<msg{}@example.org>", i - 1)),
                recipients: "list@example.org".to_string(),
                body: format!("body {i} {}", if i % 3 == 0 { "needle" } else { "hay" }),
                symbols: Vec::new(),
            })
            .collect()
    }

    /// Inserts `batch` as a lore run does, against the message_ids already
    /// stored, and asserts that every email was stored.
    async fn insert_emails(db: &DatabaseManager, batch: &[LoreEmailInfo]) {
        let known_ids = std::sync::Mutex::new(db.get_lore_message_ids().await.unwrap());
        let outcome = db.insert_lore_emails(batch, &known_ids).await.unwrap();
        assert!(outcome.is_complete(), "emails not stored: {outcome:?}");
    }

    /// Every BTree index on lore as (name, indexed rows, unindexed rows).
    async fn btree_coverage(db: &DatabaseManager) -> Vec<(String, usize, usize)> {
        let table = db.connection().open_table("lore").execute().await.unwrap();
        let mut coverage = Vec::new();
        for index in table.list_indices().await.unwrap() {
            if index.index_type != IndexType::BTree {
                continue;
            }
            let stats = table.index_stats(&index.name).await.unwrap().unwrap();
            coverage.push((index.name, stats.num_indexed_rows, stats.num_unindexed_rows));
        }
        coverage.sort();
        coverage
    }

    /// Asserts that every BTree on a non-nullable column covers all `rows`
    /// and that the nullable-column BTrees still cover none.
    fn assert_covers(coverage: &[(String, usize, usize)], rows: usize) {
        for name in UPDATED_BTREES.iter().chain(&NULLABLE_BTREES) {
            assert!(
                coverage.iter().any(|(n, _, _)| n == name),
                "{name} missing from {coverage:?}"
            );
        }
        for (name, indexed, unindexed) in coverage {
            let expected = if NULLABLE_BTREES.contains(&name.as_str()) {
                (0, rows)
            } else {
                (rows, 0)
            };
            assert_eq!(
                (*indexed, *unindexed),
                expected,
                "{name}: indexed and unindexed rows"
            );
        }
    }

    #[tokio::test]
    async fn lore_btree_indices_cover_new_rows() {
        let (_dir, db) = lore_database().await;
        insert_emails(&db, &emails(0, 50)).await;

        assert!(db.compact_lore_tables().await.unwrap());

        assert_covers(&btree_coverage(&db).await, 50);
    }

    /// A later run, with the FTS indices in place as every run after the
    /// first has them: the BTrees take in the new rows and the FTS indices
    /// are left as they were.
    #[tokio::test]
    async fn lore_btree_indices_stay_current_across_runs() {
        let (_dir, db) = lore_database().await;
        insert_emails(&db, &emails(0, 50)).await;
        assert!(db.compact_lore_tables().await.unwrap());
        db.ensure_lore_fts_indices().await.unwrap();
        assert!(db.optimize_lore_fts_indices().await.unwrap());

        insert_emails(&db, &emails(50, 30)).await;
        assert!(db.compact_lore_tables().await.unwrap());

        assert_covers(&btree_coverage(&db).await, 80);
        let table = db.connection().open_table("lore").execute().await.unwrap();
        let mut fts = Vec::new();
        for index in table.list_indices().await.unwrap() {
            if index.index_type == IndexType::FTS {
                let stats = table.index_stats(&index.name).await.unwrap().unwrap();
                fts.push((index.columns, stats.num_indexed_rows));
            }
        }
        fts.sort();
        assert_eq!(
            fts,
            ["body", "from", "recipients", "subject", "symbols"]
                .map(|column| (vec![column.to_string()], 50))
                .to_vec()
        );
    }

    async fn lore_fragments(db: &DatabaseManager) -> usize {
        let table = db.connection().open_table("lore").execute().await.unwrap();
        table.stats().await.unwrap().fragment_stats.num_fragments
    }

    /// Adds emails `first..first + 2 * fragments` to lore as `fragments`
    /// fragments of two rows, the layout many small appends leave, in one
    /// commit, since an append per fragment makes the test slow.  The rows
    /// are built by insert_lore_emails() in a scratch database and copied
    /// over.
    async fn append_lore_fragments(db: &DatabaseManager, first: usize, fragments: usize) {
        let (_scratch_dir, scratch) = lore_database().await;
        insert_emails(&scratch, &emails(first, 2 * fragments)).await;
        let rows: Vec<RecordBatch> = scratch
            .connection()
            .open_table("lore")
            .execute()
            .await
            .unwrap()
            .query()
            .execute()
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();

        db.connection()
            .open_table("lore")
            .execute()
            .await
            .unwrap()
            .add(rows)
            .write_options(lancedb::table::WriteOptions {
                lance_write_params: Some(lance::dataset::WriteParams {
                    max_rows_per_file: 2,
                    max_rows_per_group: 2,
                    mode: lance::dataset::WriteMode::Append,
                    ..Default::default()
                }),
            })
            .execute()
            .await
            .unwrap();
    }

    /// Sorted message_ids of the emails whose body FTS matches `needle`.
    async fn needle_message_ids(db: &DatabaseManager) -> Vec<String> {
        let table = db.connection().open_table("lore").execute().await.unwrap();
        let query = FullTextSearchQuery::new("needle".to_string())
            .with_column("body".to_string())
            .unwrap();
        let batches: Vec<RecordBatch> = table
            .query()
            .full_text_search(query)
            .select(Select::columns(&["message_id"]))
            .limit(100_000)
            .execute()
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        let mut ids: Vec<String> = batches
            .iter()
            .flat_map(|batch| {
                let column = batch
                    .column_by_name("message_id")
                    .unwrap()
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .unwrap();
                (0..column.len()).map(|row| column.value(row).to_string())
            })
            .collect();
        ids.sort();
        ids
    }

    /// The message_ids `needle_message_ids()` must return once emails
    /// `0..count` are stored.
    fn expected_needles(count: usize) -> Vec<String> {
        let mut ids: Vec<String> = (0..count)
            .filter(|i| i % 3 == 0)
            .map(|i| format!("<msg{i}@example.org>"))
            .collect();
        ids.sort();
        ids
    }

    /// Above the fragment threshold the lore table is compacted, queries
    /// return the same rows through the indices built before it, and both
    /// kinds of index keep taking in new rows afterwards.
    #[tokio::test]
    async fn compact_lore_merges_small_fragments() {
        const FRAGMENTS: usize = 257;
        let (_dir, db) = lore_database().await;
        append_lore_fragments(&db, 0, FRAGMENTS).await;
        db.ensure_lore_fts_indices().await.unwrap();
        assert_eq!(lore_fragments(&db).await, FRAGMENTS);
        assert_eq!(
            needle_message_ids(&db).await,
            expected_needles(2 * FRAGMENTS)
        );

        assert!(db.compact_lore_tables().await.unwrap());

        assert!(lore_fragments(&db).await < 10);
        let table = db.connection().open_table("lore").execute().await.unwrap();
        assert_eq!(table.count_rows(None).await.unwrap(), 2 * FRAGMENTS);
        assert_eq!(
            needle_message_ids(&db).await,
            expected_needles(2 * FRAGMENTS)
        );
        assert_covers(&btree_coverage(&db).await, 2 * FRAGMENTS);
        let found = db
            .get_lore_email_by_message_id("<msg7@example.org>")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.subject, "[PATCH] change 7");

        insert_emails(&db, &emails(2 * FRAGMENTS, 10)).await;
        assert!(db.optimize_lore_fts_indices().await.unwrap());
        assert!(db.compact_lore_tables().await.unwrap());
        assert_eq!(
            needle_message_ids(&db).await,
            expected_needles(2 * FRAGMENTS + 10)
        );
        assert_covers(&btree_coverage(&db).await, 2 * FRAGMENTS + 10);
    }

    /// At or below the fragment threshold the lore table is not compacted,
    /// so a run adds no version to lance's fragment-reuse index.
    #[tokio::test]
    async fn compact_lore_leaves_few_fragments_alone() {
        let (_dir, db) = lore_database().await;
        append_lore_fragments(&db, 0, 256).await;
        assert_eq!(lore_fragments(&db).await, 256);

        assert!(db.compact_lore_tables().await.unwrap());

        assert_eq!(lore_fragments(&db).await, 256);
    }

    /// How many rows `column IN (values)` finds.  The column's BTree
    /// serves the lookup, so a row the index lost is not found.
    async fn rows_found(db: &DatabaseManager, column: &str, values: &[String]) -> usize {
        let list = values
            .iter()
            .map(|value| format!("'{value}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let table = db.connection().open_table("lore").execute().await.unwrap();
        let batches: Vec<RecordBatch> = table
            .query()
            .only_if(format!("{column} IN ({list})"))
            .select(Select::columns(&["message_id"]))
            .execute()
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        batches.iter().map(|batch| batch.num_rows()).sum()
    }

    /// Asserts that `message_id` and `git_commit_sha` lookups find each of
    /// emails `0..count` exactly once.
    async fn assert_lookups_find(db: &DatabaseManager, count: usize) {
        let ids: Vec<String> = (0..count)
            .map(|i| format!("<msg{i}@example.org>"))
            .collect();
        let shas: Vec<String> = (0..count).map(|i| format!("{i:040x}")).collect();
        assert_eq!(rows_found(db, "message_id", &ids).await, count);
        assert_eq!(rows_found(db, "git_commit_sha", &shas).await, count);
    }

    /// A compaction rewrites fragments the BTrees already index, as every
    /// compaction after a database's first does.  Lookups through the
    /// BTrees must still find those rows, in that run and the next.
    #[tokio::test]
    async fn compact_lore_keeps_indexed_rows_findable() {
        let (_dir, db) = lore_database().await;
        append_lore_fragments(&db, 0, 200).await;
        assert!(db.compact_lore_tables().await.unwrap());
        db.ensure_lore_fts_indices().await.unwrap();
        assert_covers(&btree_coverage(&db).await, 400);
        append_lore_fragments(&db, 400, 57).await;
        assert_eq!(lore_fragments(&db).await, 257);

        assert!(db.compact_lore_tables().await.unwrap());

        assert!(lore_fragments(&db).await < 10);
        assert_covers(&btree_coverage(&db).await, 514);
        assert_lookups_find(&db, 514).await;

        insert_emails(&db, &emails(514, 4)).await;
        assert!(db.optimize_lore_fts_indices().await.unwrap());
        assert!(db.compact_lore_tables().await.unwrap());

        assert_covers(&btree_coverage(&db).await, 518);
        assert_lookups_find(&db, 518).await;
        assert_eq!(needle_message_ids(&db).await, expected_needles(518));
    }
}
