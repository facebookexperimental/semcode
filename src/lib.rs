// SPDX-License-Identifier: MIT OR Apache-2.0
// Module declarations
pub mod asm;
mod csharp;
mod database;
pub mod database_utils;
pub mod date_utils;
pub mod domain;
pub mod file_extensions;
pub mod file_rows;
pub mod file_survey;
pub mod git;
pub mod git_range;
pub mod guard;
pub mod hash;
pub mod header_language;
pub mod indexer;
pub mod perf_monitor;
pub mod symbol_walkback;
pub mod text_utils;
mod treesitter_analyzer;
mod types;
mod vectorizer;
pub mod workdir;
pub mod worktree;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

// Query functionality modules
pub mod callchain;
pub mod coverage;
pub mod diffdump;
pub mod display;
pub mod lore_repack;
pub mod lore_writers;
pub mod pages;
pub mod search;

// Re-export the main types and structs
pub use database::callee_resolution::{
    format_candidate_sites, format_resolution_caveats, is_c_header_path, is_c_like_path,
    is_c_source_path, is_c_static_function, CalleeArm, CalleeResolution, CallerContext,
    DefinitionId, ForwardResolutionCache, ResolutionCaveat,
};
pub use database::include_graph::{
    IncludeClosure, IncludeProfile, IncludeSearchConfig, IncludeSearchPaths, UnresolvedInclude,
};
pub use database::macro_via::{
    call_actuals, call_arities, forward_closure, is_macro_row, macro_rows_for, reverse_closure,
    snapshot_for, CallerEdge, ResolvedActual, ReverseClosure, ViaBudget, ViaHop, ViaNode,
    ViaSnapshot, TRUNCATED_WORK_MARKER, WORK_LIMIT_CLASSIFIED,
};
pub use database::processed_files::ProcessedFileRecord;
pub use database::resolution::{Evidence, IndirectCaller};
pub use database::SCHEMA_VERSION;
pub use database::{DatabaseManager, LoreIdState, LoreInsertOutcome, TypeMatches};
pub use database_utils::process_database_path;
pub use git::{get_git_sha, get_git_sha_for_workdir};
pub use hash::{compute_content_hash, compute_file_hash};
pub use text_utils::preprocess_code;
pub use treesitter_analyzer::{
    extractor_version, extractor_version_for_file, extractor_versions, header_extractor_version,
    Language, ParameterFate, TreeSitterAnalyzer, EXTRACTION_REVISION_PYTHON, EXTRACTOR_VERSION,
};
pub use types::Handover;
pub use types::{
    path_is_other_program, path_language, qualified_name, row_defines_the_function,
    split_definition_place, split_python_owner, strip_subscript_head, under, AccessKind,
    ArgumentFunction, AskedFunction, BaseClass, CallEdge, ChosenDefinition, DataAccess,
    DefinitionPlace, DefinitionSite, DispatchKind, DispatchSite, EdgeLocation, FieldInfo,
    FileInclude, FunctionInfo, GitCommitInfo, GitFileEntry, GitFileManifestEntry,
    GlobalTypeRegistry, LoreEmailInfo, ParameterInfo, ReceiverForm, Registration, RegistrationKind,
    Resolution, Surface, TypeInfo, TypedefInfo, UnresolvedEdge,
};
pub use vectorizer::CodeVectorizer;
pub use workdir::WorkdirIndex;

// Re-export database types
pub use database::calls::CallRelationship;
pub use database::search::{FunctionMatch, LoreEmailFilters};

// Logging utilities
pub mod logging {
    use tracing_subscriber::EnvFilter;

    /// Initialize tracing with SEMCODE_DEBUG environment variable support
    /// This provides consistent logging configuration across all semcode binaries
    pub fn init_tracing() {
        let log_level = std::env::var("SEMCODE_DEBUG").unwrap_or_else(|_| "error".to_string());

        // Map common values to appropriate filter strings
        let filter_str = match log_level.as_str() {
            "0" | "off" | "none" => "error",
            "1" | "warn" => "warn",
            "2" | "info" => "info",
            "3" | "debug" => "debug",
            "4" | "trace" => "trace",
            // Allow custom filter strings like "semcode=debug,lancedb=warn"
            custom => custom,
        };

        // Check if SEMCODE_DEBUG contains specific module overrides
        let has_custom_modules = log_level.contains("ort=")
            || log_level.contains("lancedb=")
            || log_level.contains("lance=")
            || log_level.contains("lance_index=");

        let mut env_filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter_str));

        // Only add default noise-reduction directives if user hasn't specified custom ones
        if !has_custom_modules {
            env_filter = env_filter
                .add_directive("ort=error".parse().unwrap())
                .add_directive("lancedb=warn".parse().unwrap())
                .add_directive("lance=warn".parse().unwrap())
                .add_directive("lance_index=warn".parse().unwrap())
                .add_directive("lance::index::vector::builder=error".parse().unwrap()) // Suppress "empty partition" warnings during IVF index building
                .add_directive("DatasetRecordBatchStream=error".parse().unwrap());
        }

        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .init();
    }
}
