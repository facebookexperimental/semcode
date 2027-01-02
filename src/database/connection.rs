// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::CallRelationship;

#[path = "body_grep.rs"]
mod body_grep;
use anyhow::{Context, Result};
use arrow::array::{Array, StringArray};
use arrow::record_batch::RecordBatch;
use colored::*;
use futures::TryStreamExt;
use lancedb::connection::Connection;
use lancedb::connection::LanceFileVersion;
use lancedb::database::listing::ListingDatabaseOptions;
use lancedb::index::scalar::FullTextSearchQuery;
use lancedb::query::{ExecutableQuery, QueryBase, Select};

use crate::database::branches::IndexedBranchStore;
use crate::database::functions::FunctionStore;
use crate::database::lore_date::LoreDateFilter;
use crate::database::schema::SchemaManager;
use crate::database::search::{
    FunctionLocation, SearchManager, TypeSelection, VectorSearchManager,
};
use crate::database::symbol_filename::SymbolFilenameStore;
use crate::database::type_references::{
    ReferrerKind, TypeReferenceStore, TABLE as TYPE_REFERENCES_TABLE,
};
use crate::database::types::{TypeStore, TypedefStore};
// CallStore removed - call relationships are now embedded in function JSON columns
use crate::database::content::{ContentInfo, ContentStore};
use crate::database::processed_files::{ProcessedFileRecord, ProcessedFileStore};
use crate::database::vectors::VectorStore;
use crate::treesitter_analyzer::TreeSitterAnalyzer;
use crate::types::{
    AskedFunction, ChosenDefinition, DefinitionSite, FunctionInfo, ReceiverForm, Resolution,
    TypeInfo, TypedefInfo,
};
use crate::vectorizer::CodeVectorizer;
use crate::workdir::WorkdirIndex;
use crate::worktree::{WorkingCopy, WorkingCopyHashes};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

// Optimal batch size for LanceDB operations
pub const OPTIMAL_BATCH_SIZE: usize = 65536;

/// A revision's file manifest: path to blob id, shared because building one
/// walks the whole tree.
type GitManifest = std::sync::Arc<crate::database::resolution::RevisionPaths>;

/// Why a revision cannot account for a symbol. The answer is the same in all
/// three cases; the reason is what tells an index that does not have the tree
/// apart from a symbol that is not in it.
#[derive(Copy, Clone)]
enum Absent {
    /// The revision itself did not resolve, so no path could be looked up in
    /// it. Either the repository does not have that commit or git failed.
    RevisionUnknown,
    /// The files the symbol lives in are not in that tree.
    PathsNotInTree,
    /// The files are in the tree, holding content no indexed row has.
    ContentNotIndexed,
    /// At least one candidate file was edited or removed in the working tree.
    WorkingTreeChanged,
}

#[derive(Default)]
pub struct TypeMatches {
    pub types: Vec<TypeInfo>,
    pub typedefs: Vec<TypedefInfo>,
}

enum TypeCandidates {
    Found(Vec<TypeInfo>),
    Missing(Absent),
}

/// What naming the targets of one batch of C# calls has read so far.
#[derive(Default)]
struct CSharpMethods {
    types: Option<super::csharp::Types>,
    /// Every method of a name, those without a body included.
    named: HashMap<String, Vec<FunctionInfo>>,
}

impl CSharpMethods {
    /// The definitions a call reaches, for the forward answers: the one it
    /// names, then those that can stand in for it.
    fn targets(&self, site: &crate::types::DispatchSite, receiver: &str) -> Vec<String> {
        let mut targets = Vec::new();
        let (Some(types), Some(named)) = (&self.types, self.named.get(&site.member)) else {
            return targets;
        };
        for one in super::csharp::reached(site, receiver, named, named, types) {
            let target = crate::types::qualified_name(
                &one.definition.name,
                one.definition.qualifier.as_deref(),
            );
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        targets
    }
}

enum FunctionCandidates {
    Found(Vec<FunctionInfo>),
    Missing(Absent),
}

impl Absent {
    fn reason(self) -> &'static str {
        match self {
            Absent::RevisionUnknown => "the revision did not resolve",
            Absent::PathsNotInTree => "its files are not in that tree",
            Absent::ContentNotIndexed => "no indexed row holds the content that tree has",
            Absent::WorkingTreeChanged => "no definition remains in its working-tree files",
        }
    }
}

/// What a candidate file holds against the blob hash a query is checking it
/// against — the row's, or the tree's at the revision asked about. Answering
/// `Indexed` costs a stat; the other two cost a stat and a hash, of one file,
/// never a walk of files the query did not name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateFile {
    /// The disk holds exactly the expected hash: the indexed row is current.
    Indexed,
    /// The disk holds something else: an uncommitted edit on top of it.
    Edited,
    /// There is no file here any more.
    Deleted,
}

/// Where a name's rows do live, for the line that reports it absent.
///
/// A revision with no branch is normal: the index records commits it read,
/// and only some of them were branch tips.
fn describe_revisions(
    revisions: &[String],
    branches: &[crate::database::branches::IndexedBranchInfo],
) -> String {
    let revs: Vec<&str> = revisions
        .iter()
        .map(|r| &r[..r.len().min(12)])
        .take(4)
        .collect();
    let more = revisions.len().saturating_sub(revs.len());
    let at = if more > 0 {
        format!("{} and {} more", revs.join(", "), more)
    } else {
        revs.join(", ")
    };
    if branches.is_empty() {
        return format!("its rows are at {at}, on no indexed branch");
    }
    let names: Vec<&str> = branches.iter().map(|b| b.branch_name.as_str()).collect();
    format!("its rows are at {at}, on {}", names.join(", "))
}

/// The same, for an index that cannot name a revision: the files the rows
/// came from and the content they carry. `processed_files` holds a revision
/// only when the indexer was given one, so this is what most indexes can
/// say, and it is enough to tell a caller which tree to look in.
fn describe_files(places: &[(String, String)]) -> String {
    let mut seen = HashSet::new();
    let mut described = Vec::new();
    for (path, hash) in places {
        if !seen.insert(path) {
            continue;
        }
        if described.len() < 3 {
            described.push(format!("{path} (blob {})", &hash[..hash.len().min(12)]));
        }
    }
    if described.is_empty() {
        return "the index has no row for it".to_string();
    }
    let more = seen.len().saturating_sub(described.len());
    if more > 0 {
        format!("its rows are in {}, and {more} more", described.join(", "))
    } else {
        format!("its rows are in {}", described.join(", "))
    }
}

/// One line per absence, because an answer that is missing says nothing. An
/// unresolvable revision is the operator's problem and warns; a symbol that
/// is simply not in the tree is an answer and informs.
fn log_absence(kind: &str, name: &str, git_sha: &str, why: Absent, elsewhere: &str) {
    let reason = why.reason();
    match why {
        Absent::RevisionUnknown => {
            tracing::warn!("{kind} '{name}' is not answered for {git_sha}: {reason}; {elsewhere}")
        }
        _ => tracing::info!("{kind} '{name}' is not at {git_sha}: {reason}; {elsewhere}"),
    }
}

/// Queried name, revision, and the manifest's overlay stamp.
type CallerMemoKey = (String, String, Option<u64>);

const MAX_INCLUDE_CLOSURE_CACHE_ENTRIES: usize = 256;
const MAX_FILE_INCLUDES_CACHE_ENTRIES: usize = 8192;

type IncludeClosureKey = (String, Option<String>, Option<&'static str>);

#[derive(Default)]
struct IncludeClosureCache {
    revision: String,
    overlay_stamp: Option<u64>,
    entries:
        HashMap<IncludeClosureKey, std::sync::Arc<crate::database::include_graph::IncludeClosure>>,
}

impl IncludeClosureCache {
    fn clear(&mut self) {
        self.revision.clear();
        self.overlay_stamp = None;
        self.entries.clear();
    }

    fn get(
        &self,
        revision: &str,
        overlay_stamp: Option<u64>,
        key: &IncludeClosureKey,
    ) -> Option<std::sync::Arc<crate::database::include_graph::IncludeClosure>> {
        if self.revision == revision && self.overlay_stamp == overlay_stamp {
            self.entries.get(key).cloned()
        } else {
            None
        }
    }

    fn insert(
        &mut self,
        revision: &str,
        overlay_stamp: Option<u64>,
        key: IncludeClosureKey,
        value: std::sync::Arc<crate::database::include_graph::IncludeClosure>,
    ) {
        if self.revision != revision || self.overlay_stamp != overlay_stamp {
            self.revision = revision.to_string();
            self.overlay_stamp = overlay_stamp;
            self.entries.clear();
        } else if self.entries.len() >= MAX_INCLUDE_CLOSURE_CACHE_ENTRIES {
            self.entries.clear();
        }
        self.entries.insert(key, value);
    }
}

fn memo_key(name: &str, manifest: &crate::database::resolution::RevisionPaths) -> CallerMemoKey {
    (
        name.to_string(),
        manifest.revision().to_string(),
        manifest.overlay_stamp,
    )
}

/// The working-copy overlay and the build that produced it.
#[derive(Default)]
struct Workdir {
    /// Command generation and commit of the last build attempt, failed or
    /// not, so each command builds at most once per commit.
    built_for: Option<(u64, String)>,
    index: Option<WorkdirIndex>,
    /// Changes when `index` changes its commit or overlaid paths.
    stamp: u64,
}

/// Where a message_id stands in the duplicate check that the lore
/// inserters share (see DatabaseManager::insert_lore_emails()).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoreIdState {
    /// The email is in the lore table.
    Stored,
    /// A batch has claimed the id and its append has not finished.
    Pending,
}

/// The emails of a batch that DatabaseManager::insert_lore_emails() did
/// not store, by index into the batch.  Every other email of the batch is
/// in the lore table, either from this batch or from an earlier one.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LoreInsertOutcome {
    /// Emails whose append failed.  Their ids are released, so inserting
    /// them again tries the append again.
    pub failed: Vec<usize>,
    /// Emails whose id another inserter had pending.  Insert them again
    /// once that inserter has finished.
    pub deferred: Vec<usize>,
    /// Rows this call appended to the table.  Emails already in the
    /// table and copies of a message_id the batch holds more than once
    /// are not counted.
    pub appended: usize,
}

impl LoreInsertOutcome {
    /// Whether every email of the batch is stored.
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty() && self.deferred.is_empty()
    }

    /// The indices of every email not stored, failed or deferred.
    pub fn not_stored(&self) -> impl Iterator<Item = usize> + '_ {
        self.failed.iter().chain(&self.deferred).copied()
    }
}

pub struct DatabaseManager {
    connection: Connection,
    git_repo_path: String,
    function_store: FunctionStore,
    type_store: TypeStore,
    typedef_store: TypedefStore,
    search_manager: SearchManager,
    vector_search_manager: VectorSearchManager,
    schema_manager: SchemaManager,
    processed_file_store: ProcessedFileStore,
    content_store: ContentStore,
    dispatch_site_store: crate::database::dispatch_sites::DispatchSiteStore,
    data_access_store: crate::database::data_accesses::DataAccessStore,
    base_class_store: crate::database::base_classes::BaseClassStore,
    python_reexport_store: crate::database::python_reexports::PythonReexportStore,
    python_class_attr_store: crate::database::python_class_attrs::PythonClassAttrStore,
    registration_store: crate::database::registrations::RegistrationStore,
    argument_function_store: crate::database::argument_functions::ArgumentFunctionStore,
    unresolved_edge_store: crate::database::unresolved_edges::UnresolvedEdgeStore,
    call_edge_store: crate::database::call_edges::CallEdgeStore,
    type_reference_store: TypeReferenceStore,
    global_store: crate::database::globals::GlobalStore,
    file_include_store: crate::database::file_includes::FileIncludeStore,
    object_macro_store: crate::database::object_macros::ObjectMacroStore,
    symbol_filename_store: SymbolFilenameStore,
    branch_store: IndexedBranchStore,
    workdir_index: std::sync::RwLock<Workdir>,
    /// The last manifest generated, kept because a single query asks for the
    /// same revision several times. Building one walks the whole tree. Keyed
    /// by revision and by the overlay it applied.
    manifest_cache: std::sync::RwLock<Option<GitManifest>>,
    /// Identifiers that are compiler attributes, read once per process.
    attribute_names: std::sync::OnceLock<Arc<HashSet<String>>>,
    /// Whether the lore table carries the date_timestamp column,
    /// probed from the schema once per process.
    lore_has_date_timestamp: std::sync::OnceLock<bool>,
    /// Hashes of working-copy files a query has already looked at, memoised
    /// on (size, mtime) so a name asked about twice reads its file once.
    /// This is what a query stats instead of the working tree.
    working_copy: WorkingCopyHashes,
    /// Types parsed from edited candidates during the current command.
    edited_type_files: std::sync::RwLock<HashMap<String, (String, Vec<TypeInfo>)>>,
    /// Set when the caller has said it will not be editing: skip the
    /// per-candidate stat entirely and trust every row, the way `--git-only`
    /// always has.
    git_only: AtomicBool,
    /// Bumped once per top-level command (a REPL command, an MCP tool call,
    /// an LSP request), so `ensure_workdir_index_built` can tell "asked
    /// again within the command that just built this" (several `_git_aware`
    /// calls in one `func` — cheap, must stay a no-op) from "asked again in
    /// a later command" (the working copy or HEAD may have changed in
    /// between — must refresh). A one-shot caller (`-q`) never bumps it and
    /// builds the overlay once.
    workdir_command_generation: AtomicU64,
    /// Per-name caller/callee memo for one command: the reverse BFS, the
    /// relationship load and the indirect walks ask about the same names.
    /// Keyed by name, revision and the manifest's overlay stamp, and cleared
    /// by `note_repl_command`.
    callers_memo: std::sync::RwLock<HashMap<CallerMemoKey, Vec<(String, String)>>>,
    callees_memo: std::sync::RwLock<HashMap<CallerMemoKey, Vec<String>>>,
    include_closure_memo: std::sync::RwLock<IncludeClosureCache>,
    /// Content-addressed `(file_path, git_file_hash)` cache for shared headers.
    file_includes_cache:
        std::sync::RwLock<HashMap<(String, String), Vec<crate::types::FileInclude>>>,
    include_search_config: std::sync::RwLock<crate::database::include_graph::IncludeSearchConfig>,
    /// The git repo, opened once: `is_checked_out` below runs per file
    /// (every overlay read gates on it), and a fresh discover per call
    /// revalidates the pack index every time — minutes on caller
    /// listings with thousands of files. The cached fingerprint decides
    /// re-discovery, not correctness: branch switches, worktree swaps,
    /// and packed-refs rewrites change its files and re-open. Everyday
    /// commits rewrite a loose ref (neither HEAD nor packed-refs), which
    /// the fingerprint misses — but the fast path re-resolves HEAD
    /// through the shared handle on every call, and loose refs read
    /// live, so the answer stays current either way.
    git_repo: std::sync::RwLock<Option<(gix::ThreadSafeRepository, Vec<u8>)>>,
}

/// The URI to give lancedb for a local database path.
///
/// lancedb 0.27 sends every URI that starts with `db` to its LanceDB Cloud
/// client, not only `db://` ones, so a relative path such as `db/x` or
/// `dbdata/x` fails to open. Such a path is passed with a leading `./`,
/// which names the same directory and does not start with `db`. Every
/// other path passes unchanged. This can go once semcode's lancedb checks
/// for `db://`.
fn local_uri(path: &str) -> Cow<'_, str> {
    if path.starts_with("db") && !path.starts_with("db://") {
        Cow::Owned(format!("./{path}"))
    } else {
        Cow::Borrowed(path)
    }
}

/// Scopes every Python hierarchy ends in: `object` and the
/// enumerated builtins subclass nothing further, so a base naming
/// one stops both the merge and the scan.
const PYTHON_MRO_ROOTS: &[&str] = &[
    "object",
    "int",
    "str",
    "list",
    "dict",
    "tuple",
    "set",
    "frozenset",
    "Exception",
    "BaseException",
];

/// The engagement the MRO walk runs under: the owner class and the
/// file defining it. Decided upfront from gate facts, before any
/// attempt runs; the attempts list is truncated on it.
struct PythonMroEngagement {
    owner: String,
    owner_file: String,
}

/// The per-walk working state for the MRO walk: the revision
/// inputs plus the memoization the walk threads through. Bundles
/// the walk's parameters (arity) so no function takes eight.
struct PythonMroWalk<'s, 'c> {
    git_sha: &'s str,
    state: &'s crate::database::callee_resolution::PythonMroState,
    type_cache: HashMap<String, Vec<TypeInfo>>,
    memo: HashMap<String, Vec<crate::database::callee_resolution::PythonMroEntry>>,
    visiting: Vec<String>,
    candidates: &'c mut HashMap<String, Vec<FunctionInfo>>,
}

/// One spelled base, mapped to what it names: a class with its
/// defining file, or a marker. `Expanded` was looked up and
/// classified (absent, dynamic, a root): transparent in the merge,
/// stopping in the scan. `Unexpanded` failed even that (a gate
/// refused, or the spelling is corrupt): it blocks the merge past
/// itself.
/// Inputs to mapping one spelled base: the spelling plus the
/// child context it resolves against, the revision caches, and
/// the package re-export map.
struct PythonBaseQuery<'a> {
    spelling: &'a str,
    child_file: &'a str,
    child_head: &'a str,
    module: &'a str,
    git_sha: &'a str,
    type_cache: &'a mut HashMap<String, Vec<TypeInfo>>,
    reexports: &'a HashMap<(String, String), (String, String, String)>,
}

enum PythonBaseMapping {
    Known { dotted: String, file: String },
    Expanded,
    Unexpanded,
}

impl DatabaseManager {
    pub async fn new(db_path: &str, git_repo_path: String) -> Result<Self> {
        let database_options = ListingDatabaseOptions::builder()
            .data_storage_version(LanceFileVersion::V2_2)
            .build();
        let connection = lancedb::connect(&local_uri(db_path))
            .database_options(&database_options)
            .execute()
            .await?;

        Ok(Self {
            connection: connection.clone(),
            git_repo_path: git_repo_path.clone(),
            function_store: FunctionStore::new(connection.clone()),
            type_store: TypeStore::new(connection.clone()),
            typedef_store: TypedefStore::new(connection.clone()),
            search_manager: SearchManager::new(connection.clone(), git_repo_path),
            vector_search_manager: VectorSearchManager::new(connection.clone()),
            schema_manager: SchemaManager::new(connection.clone()),
            processed_file_store: ProcessedFileStore::new(connection.clone()),
            content_store: ContentStore::new(connection.clone()),
            dispatch_site_store: crate::database::dispatch_sites::DispatchSiteStore::new(
                connection.clone(),
            ),
            data_access_store: crate::database::data_accesses::DataAccessStore::new(
                connection.clone(),
            ),
            base_class_store: crate::database::base_classes::BaseClassStore::new(
                connection.clone(),
            ),
            python_reexport_store: crate::database::python_reexports::PythonReexportStore::new(
                connection.clone(),
            ),
            python_class_attr_store: crate::database::python_class_attrs::PythonClassAttrStore::new(
                connection.clone(),
            ),
            registration_store: crate::database::registrations::RegistrationStore::new(
                connection.clone(),
            ),
            argument_function_store:
                crate::database::argument_functions::ArgumentFunctionStore::new(connection.clone()),
            unresolved_edge_store: crate::database::unresolved_edges::UnresolvedEdgeStore::new(
                connection.clone(),
            ),
            call_edge_store: crate::database::call_edges::CallEdgeStore::new(connection.clone()),
            type_reference_store: TypeReferenceStore::new(connection.clone()),
            global_store: crate::database::globals::GlobalStore::new(connection.clone()),
            file_include_store: crate::database::file_includes::FileIncludeStore::new(
                connection.clone(),
            ),
            symbol_filename_store: SymbolFilenameStore::new(connection.clone()),
            object_macro_store: crate::database::object_macros::ObjectMacroStore::new(
                connection.clone(),
            ),
            branch_store: IndexedBranchStore::new(connection.clone()),
            workdir_index: std::sync::RwLock::default(),
            manifest_cache: std::sync::RwLock::new(None),
            attribute_names: std::sync::OnceLock::new(),
            lore_has_date_timestamp: std::sync::OnceLock::new(),
            working_copy: WorkingCopyHashes::new(),
            edited_type_files: std::sync::RwLock::new(HashMap::new()),
            git_only: AtomicBool::new(false),
            workdir_command_generation: AtomicU64::new(0),
            callers_memo: std::sync::RwLock::new(HashMap::new()),
            callees_memo: std::sync::RwLock::new(HashMap::new()),
            include_closure_memo: std::sync::RwLock::new(IncludeClosureCache::default()),
            file_includes_cache: std::sync::RwLock::new(HashMap::new()),
            include_search_config: std::sync::RwLock::new(
                crate::database::include_graph::IncludeSearchConfig::default(),
            ),
            git_repo: std::sync::RwLock::new(None),
        })
    }

    /// Mark the start of a new top-level command, so the next lookup that
    /// needs the working-copy overlay treats it as due for a freshness
    /// check instead of reusing whatever the previous command already built
    /// or refreshed — an edit made between two REPL commands becomes visible
    /// to the first overlay-consuming call in the next one. Call once per
    /// command read from the prompt, before dispatching it; calling it more
    /// than once for the same command only costs one extra refresh, calling
    /// it not at all builds the overlay once and reuses it (see
    /// `workdir_command_generation`'s doc comment).
    pub fn note_repl_command(&self) {
        self.workdir_command_generation
            .fetch_add(1, Ordering::Relaxed);
        self.callers_memo.write().unwrap().clear();
        self.callees_memo.write().unwrap().clear();
        self.include_closure_memo.write().unwrap().clear();
        self.edited_type_files.write().unwrap().clear();
        self.file_includes_cache.write().unwrap().clear();
    }

    pub fn set_include_search_paths(
        &self,
        config: crate::database::include_graph::IncludeSearchConfig,
    ) {
        *self.include_search_config.write().unwrap() = config;
        self.include_closure_memo.write().unwrap().clear();
        self.file_includes_cache.write().unwrap().clear();
    }

    /// Say the caller will not be editing: candidate files are trusted
    /// without a stat, and the working-tree overlay is never built, on-miss
    /// or otherwise. Matches the REPL's `--git-only`.
    pub fn set_git_only(&self, git_only: bool) {
        self.git_only.store(git_only, Ordering::Relaxed);
    }

    fn is_git_only(&self) -> bool {
        self.git_only.load(Ordering::Relaxed)
    }

    /// Whether `git_sha` is the commit currently checked out — the only
    /// relationship in which the working copy can answer for it. A query
    /// naming an explicit SHA or branch other than what is checked out has
    /// no such relationship: the file on disk is some other, unrelated
    /// version, and comparing it against a blob from that revision would
    /// manufacture an edit out of an unrelated diff — the wrong-branch
    /// answer this code exists to prevent, reappearing through the
    /// working-copy overlay instead of the index. A ref read, not a walk of
    /// anything, and cheap enough to ask every time rather than trust a
    /// caller to remember to say so.
    fn is_checked_out(&self, git_sha: &str) -> bool {
        if git_sha.is_empty() {
            return false;
        }
        self.cached_head_id().is_some_and(|head| head == git_sha)
    }

    /// The workdir's HEAD commit id through the shared repo handle:
    /// one discovery per process while the HEAD file's bytes are
    /// unchanged, a re-discovery on any workdir move. `None` where the
    /// repo does not open or HEAD does not resolve — callers treat that
    /// as not-checked-out, exactly as the per-call discover did.
    fn cached_head_id(&self) -> Option<String> {
        // Fast path under the read lock: same fingerprint, shared store,
        // so no discovery and no pack-index revalidation.
        {
            let guard = self.git_repo.read().unwrap();
            if let Some((repo, fingerprint)) = guard.as_ref() {
                if Self::git_fingerprint(&self.git_repo_path, repo.path()) == *fingerprint {
                    return repo
                        .to_thread_local()
                        .head_commit()
                        .ok()
                        .map(|c| c.id().to_string());
                }
            }
        }
        // Miss or workdir move: open without holding the lock (no worker
        // ever blocks on discovery I/O), then cache for the next call.
        let fresh = gix::ThreadSafeRepository::discover(&self.git_repo_path).ok()?;
        let fingerprint = Self::git_fingerprint(&self.git_repo_path, fresh.path());
        let head = fresh.to_thread_local().head_commit().ok()?.id().to_string();
        *self.git_repo.write().unwrap() = Some((fresh, fingerprint));
        Some(head)
    }

    /// Bytes that change on any workdir move: the workdir's `.git` entry
    /// (a linked-worktree swap rewrites the pointer file), the HEAD file
    /// (checkouts and commits rewrite it), and packed-refs (a ref rewrite
    /// that leaves HEAD's bytes alone still changes these). Linked
    /// worktrees keep packed-refs in the common dir — the worktree gitdir
    /// has none — so it is read through `commondir` there. All tiny
    /// reads; a missing file reads empty, a `.git` directory marks
    /// itself distinctly.
    fn git_fingerprint(repo_path: &str, git_dir: &std::path::Path) -> Vec<u8> {
        let dotgit = std::path::Path::new(repo_path).join(".git");
        let mut fp = match std::fs::read(&dotgit) {
            Ok(bytes) => bytes,
            Err(_) if dotgit.is_dir() => b"dir".to_vec(),
            Err(_) => Vec::new(),
        };
        fp.push(0);
        fp.extend(std::fs::read(git_dir.join("HEAD")).unwrap_or_default());
        fp.push(0);
        // The commondir pointer itself: retargeting it between stores
        // with identical packed-refs bytes resolves refs elsewhere, so
        // its bytes join the fingerprint (absent outside worktrees).
        fp.extend(std::fs::read(git_dir.join("commondir")).unwrap_or_default());
        fp.push(0);
        let packed_dir = std::fs::read_to_string(git_dir.join("commondir"))
            .map(|rel| git_dir.join(rel.trim()))
            .unwrap_or_else(|_| git_dir.to_path_buf());
        fp.extend(std::fs::read(packed_dir.join("packed-refs")).unwrap_or_default());
        fp
    }

    /// Whether the working-copy overlay may be consulted for a query naming
    /// `git_sha`: the caller has not opted out (`git_only`), and the working
    /// copy actually represents that revision.
    fn workdir_overlay_usable(&self, git_sha: &str) -> bool {
        !self.is_git_only() && self.is_checked_out(git_sha)
    }

    pub async fn list_tables(&self) -> Result<Vec<String>> {
        Ok(self.connection.table_names().execute().await?)
    }

    /// Whether `table` exists and holds at least one row.
    pub async fn table_has_rows(&self, table: &str) -> Result<bool> {
        let names = self.connection.table_names().execute().await?;
        match super::open_table_if_present(&self.connection, &names, table).await? {
            Some(table) => Ok(table.count_rows(None).await? > 0),
            None => Ok(false),
        }
    }

    /// The schema version the index was written by. `None` means it predates
    /// versioning, which for these purposes is older than anything.
    pub async fn stored_schema_version(&self) -> Result<Option<u32>> {
        self.schema_manager.stored_schema_version().await
    }

    /// (Blob, path) pairs this build's extractor has read, which is the
    /// set a later run may skip. A file read by an older extractor is
    /// missing from it even though the file itself has not changed, and
    /// so is a file read at another path: analysis can read the path
    /// (the assembly arch gate does), so a moved file re-analyzes even
    /// when its blob did not change.
    pub async fn processed_by_this_extractor(
        &self,
    ) -> Result<std::collections::HashSet<(String, String)>> {
        let headers_as_cpp = self.recorded_headers_as_cpp().await?.unwrap_or(false);
        Ok(self
            .get_all_processed_files()
            .await?
            .into_iter()
            .filter(|record| {
                record.extractor_version.as_deref()
                    == Some(
                        crate::extractor_version_for_file(
                            std::path::Path::new(&record.file),
                            headers_as_cpp,
                        )
                        .as_str(),
                    )
            })
            .map(|record| (record.git_file_sha, record.file))
            .collect())
    }

    /// True when any file in the index was read by an older extractor, so
    /// what is stored for it is not what a fresh index would hold.
    ///
    /// Asked of the files rather than of a mark on the database as a whole: a
    /// run over a commit range reads the files that commit touched and no
    /// others, and a database-wide mark would call the whole index current on
    /// the strength of those few.
    pub async fn index_predates_reader(&self) -> Result<bool> {
        if let Some(stale) = self.schema_manager.processed_file_staleness().await? {
            return Ok(stale);
        }

        // No files to ask, so fall back to the mark on the database: an index
        // holding rows from before that mark existed still predates this
        // build, and a fresh one does not.
        Ok(self.stored_schema_version().await?.unwrap_or(0) < crate::SCHEMA_VERSION)
    }

    /// Mark the index as holding what this build writes, with the options it
    /// was built with.
    /// Forget files an older extractor read, after this one has read the tree.
    pub async fn forget_older_processed_files(&self) -> Result<usize> {
        let headers_as_cpp = self.recorded_headers_as_cpp().await?.unwrap_or(false);
        self.processed_file_store
            .forget_not_current(|file| {
                crate::extractor_version_for_file(std::path::Path::new(file), headers_as_cpp)
            })
            .await
    }

    pub async fn record_index_build(
        &self,
        extensions: &[String],
        no_macros: bool,
        headers_as_cpp: bool,
    ) -> Result<()> {
        self.schema_manager
            .set_index_build(extensions, no_macros, headers_as_cpp)
            .await
    }

    /// How `.h` headers were routed when the index was built, if recorded.
    pub async fn recorded_headers_as_cpp(&self) -> Result<Option<bool>> {
        self.schema_manager.recorded_headers_as_cpp().await
    }

    pub async fn record_tree_sha(&self, sha: &str) -> Result<()> {
        self.schema_manager.set_tree_sha(sha).await
    }

    pub async fn recorded_tree_sha(&self) -> Result<Option<String>> {
        self.schema_manager.meta_value("index:tree_sha").await
    }

    /// Forget the recorded build beside a data wipe; see
    /// `SchemaManager::forget_recorded_build`.
    pub async fn forget_recorded_build(&self) -> Result<()> {
        self.schema_manager.forget_recorded_build().await
    }

    /// How the index was built: the extensions indexed, and whether macros
    /// were skipped. `None` when the index does not say, which is every index
    /// written before this was recorded.
    pub async fn recorded_index_options(&self) -> Result<Option<(Vec<String>, bool)>> {
        let Some(extensions) = self.schema_manager.meta_value("index:extensions").await? else {
            return Ok(None);
        };
        if extensions.is_empty() {
            return Ok(None);
        }

        let no_macros = self
            .schema_manager
            .meta_value("index:macros")
            .await?
            .map(|value| value == "skipped")
            .unwrap_or(false);

        Ok(Some((
            extensions.split(',').map(|e| e.to_string()).collect(),
            no_macros,
        )))
    }

    pub async fn create_tables(&self) -> Result<()> {
        self.schema_manager.create_all_tables().await?;
        self.schema_manager.create_scalar_indices().await?;
        Ok(())
    }

    /// Build the call_edges callee index after data lands. Called
    /// unconditionally at index end (fresh indexes skip the health-check
    /// optimization pass that would otherwise build it) and after
    /// backfill; re-creating over an existing index is a no-op.
    pub async fn ensure_call_edges_index(&self) -> Result<()> {
        self.schema_manager.ensure_call_edges_index().await
    }

    pub(crate) async fn ensure_type_reference_indices(&self) -> Result<()> {
        self.type_reference_store.ensure_indices().await
    }

    /// Set the working directory index for overlaying uncommitted changes on queries.
    /// When set, all `_git_aware` methods will automatically merge results from the
    /// working directory overlay with database results.
    pub fn set_workdir_index(&self, workdir: WorkdirIndex) {
        let mut slot = self.workdir_index.write().unwrap();
        slot.built_for = workdir.head_sha().map(|sha| {
            (
                self.workdir_command_generation.load(Ordering::Relaxed),
                sha.to_string(),
            )
        });
        Self::install_workdir(&mut slot, Some(workdir));
    }

    /// Check if a workdir index is set.
    pub fn has_workdir_index(&self) -> bool {
        self.workdir_index.read().unwrap().index.is_some()
    }

    /// Clear the working directory index. The next lookup rebuilds it.
    pub fn clear_workdir_index(&self) {
        self.take_workdir_index();
    }

    /// Take the working directory index out, leaving None in its place.
    /// Used to extract the previous index for incremental rebuilds. The next
    /// lookup rebuilds it.
    pub fn take_workdir_index(&self) -> Option<WorkdirIndex> {
        let mut slot = self.workdir_index.write().unwrap();
        slot.built_for = None;
        slot.index.take()
    }

    pub async fn clear_all_data(&self) -> Result<()> {
        // Forget the record first: a wipe with a record claims a build
        // that no longer exists. A failure here aborts before anything is
        // wiped; per-table opens below stay tolerant of absence while a
        // delete failure aborts loudly, and retrying the wipe converges,
        // so the next run rebuilds under current options instead of
        // inheriting stranded ones. The schema version stays: forgetting
        // is not migrating.
        self.forget_recorded_build().await?;

        // A wipe skips only tables that are not there: a table that
        // exists but will not open fails loudly instead of reporting a
        // wipe with rows left behind.
        let names = self.connection.table_names().execute().await?;

        // Delete all data from each main table
        for table_name in &[
            "functions",
            "types",
            "call_edges",
            TYPE_REFERENCES_TABLE,
            "vectors",
            "commit_vectors",
            "lore_vectors",
            "processed_files",
            "symbol_filename",
            "git_commits",
            "lore",
            "lore_indexed_commits",
            "indexed_branches",
            "file_includes",
            // Every expansion of a macro counts towards whether it names an
            // attribute, so a row left behind here outlives the definition.
            "object_macros",
        ] {
            let Some(table) = super::open_table_if_present(&self.connection, &names, table_name)
                .await
                .map_err(|e| anyhow::anyhow!("clearing {table_name}: {e}"))?
            else {
                continue;
            };
            table
                .delete("1=1")
                .await
                .map_err(|e| anyhow::anyhow!("clearing {table_name}: {e}"))?;
        }

        // Delete all data from content shard tables (content_0 through content_15)
        for shard in 0..16u8 {
            let table_name = format!("content_{shard}");
            let Some(table) = super::open_table_if_present(&self.connection, &names, &table_name)
                .await
                .map_err(|e| anyhow::anyhow!("clearing {table_name}: {e}"))?
            else {
                continue;
            };
            table
                .delete("1=1")
                .await
                .map_err(|e| anyhow::anyhow!("clearing {table_name}: {e}"))?;
        }

        self.callers_memo.write().unwrap().clear();
        self.callees_memo.write().unwrap().clear();
        self.include_closure_memo.write().unwrap().clear();
        self.file_includes_cache.write().unwrap().clear();

        Ok(())
    }

    /// Scan all tables for 100% duplicate entries and report statistics
    pub async fn scan_for_duplicates(&self) -> Result<()> {
        println!("{}", "=== Database Duplicate Scan ===".bold().green());
        println!("Scanning for entries where ALL columns are identical...\n");

        let tables_to_scan = [
            "functions",
            "types",
            "processed_files",
            "symbol_filename",
            "git_commits",
            "vectors", // Function vectors table
            "commit_vectors",
            "lore",
            "lore_vectors",
        ];

        // Scan main tables
        for table_name in &tables_to_scan {
            if let Ok(table) = self.connection.open_table(*table_name).execute().await {
                match self.scan_table_for_duplicates(table_name, &table).await {
                    Ok((total_rows, duplicate_groups, duplicate_count, examples)) => {
                        println!("{}", format!("=== {table_name} ===").bold().cyan());
                        println!("Total rows: {}", total_rows.to_string().yellow());

                        if duplicate_groups > 0 {
                            println!("Duplicate groups: {}", duplicate_groups.to_string().red());
                            println!(
                                "Total duplicate rows: {}",
                                duplicate_count.to_string().red()
                            );

                            // Debug the calculation
                            let percentage = duplicate_count as f64 / total_rows as f64 * 100.0;
                            println!("Duplicate percentage: {percentage:.2}%");

                            if !examples.is_empty() {
                                println!("\nExample duplicates (showing up to 5 groups):");
                                for (i, example) in examples.iter().enumerate().take(5) {
                                    println!(
                                        "  Group {}: {} identical rows",
                                        i + 1,
                                        example.len().to_string().yellow()
                                    );
                                    if let Some(first_row) = example.first() {
                                        println!("    Sample: {}", first_row.cyan());
                                    }
                                }
                            }
                        } else {
                            println!("{}", "No duplicates found ✓".green());
                        }
                        println!();
                    }
                    Err(e) => {
                        println!(
                            "{} Failed to scan table {}: {}",
                            "Error:".red(),
                            table_name,
                            e
                        );
                    }
                }
            } else {
                println!("{} Table {} not found", "Warning:".yellow(), table_name);
            }
        }

        // Scan content shard tables (content_0 through content_15)
        for shard in 0..16u8 {
            let table_name = format!("content_{shard}");
            if let Ok(table) = self.connection.open_table(&table_name).execute().await {
                match self.scan_table_for_duplicates(&table_name, &table).await {
                    Ok((total_rows, duplicate_groups, duplicate_count, examples)) => {
                        println!("{}", format!("=== {table_name} ===").bold().cyan());
                        println!("Total rows: {}", total_rows.to_string().yellow());

                        if duplicate_groups > 0 {
                            println!("Duplicate groups: {}", duplicate_groups.to_string().red());
                            println!(
                                "Total duplicate rows: {}",
                                duplicate_count.to_string().red()
                            );

                            let percentage = duplicate_count as f64 / total_rows as f64 * 100.0;
                            println!("Duplicate percentage: {percentage:.2}%");

                            if !examples.is_empty() {
                                println!("\nExample duplicates (showing up to 5 groups):");
                                for (i, example) in examples.iter().enumerate().take(5) {
                                    println!(
                                        "  Group {}: {} identical rows",
                                        i + 1,
                                        example.len().to_string().yellow()
                                    );
                                    if let Some(first_row) = example.first() {
                                        println!("    Sample: {}", first_row.cyan());
                                    }
                                }
                            }
                        } else {
                            println!("{}", "No duplicates found ✓".green());
                        }
                        println!();
                    }
                    Err(e) => {
                        println!(
                            "{} Failed to scan table {}: {}",
                            "Error:".red(),
                            table_name,
                            e
                        );
                    }
                }
            }
        }

        Ok(())
    }

    /// Scan a specific table for duplicates
    async fn scan_table_for_duplicates(
        &self,
        table_name: &str,
        table: &lancedb::Table,
    ) -> Result<(usize, usize, usize, Vec<Vec<String>>)> {
        use futures::TryStreamExt;
        use std::collections::HashMap;

        let results = table
            .query()
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;
        let mut row_counts: HashMap<String, usize> = HashMap::new();
        let mut row_examples: HashMap<String, String> = HashMap::new();
        let mut total_rows = 0;

        for batch in results {
            if batch.num_rows() == 0 {
                continue;
            }

            for row_idx in 0..batch.num_rows() {
                total_rows += 1;

                // Create a string representation of all columns for this row
                let row_signature = self.create_row_signature(&batch, row_idx, table_name)?;

                // Count occurrences and store example
                *row_counts.entry(row_signature.clone()).or_insert(0) += 1;
                row_examples
                    .entry(row_signature.clone())
                    .or_insert_with(|| {
                        self.create_readable_row_summary(&batch, row_idx, table_name)
                            .unwrap_or_default()
                    });
            }
        }

        // Find duplicates (count > 1)
        let mut duplicate_groups = 0;
        let mut total_duplicate_rows = 0;
        let mut examples = Vec::new();

        for (signature, count) in &row_counts {
            if *count > 1 {
                duplicate_groups += 1;
                total_duplicate_rows += count;

                // Create example entries for this duplicate group
                if examples.len() < 5 {
                    let example_description = row_examples.get(signature).unwrap_or(signature);
                    examples.push(vec![example_description.clone(); *count]);
                }
            }
        }

        Ok((total_rows, duplicate_groups, total_duplicate_rows, examples))
    }

    /// Create a unique signature for a row by concatenating all column values
    fn create_row_signature(
        &self,
        batch: &arrow::record_batch::RecordBatch,
        row_idx: usize,
        _table_name: &str,
    ) -> Result<String> {
        use arrow::array::Array;

        let mut signature_parts = Vec::new();

        for col_idx in 0..batch.num_columns() {
            let column = batch.column(col_idx);
            let value_str = match column.data_type() {
                arrow::datatypes::DataType::Utf8 => {
                    let string_array = column
                        .as_any()
                        .downcast_ref::<arrow::array::StringArray>()
                        .unwrap();
                    if string_array.is_null(row_idx) {
                        "NULL".to_string()
                    } else {
                        string_array.value(row_idx).to_string()
                    }
                }
                // FixedSizeBinary(32) case removed - all hashes now stored as Utf8 hex strings
                arrow::datatypes::DataType::UInt32 => {
                    let uint32_array = column
                        .as_any()
                        .downcast_ref::<arrow::array::UInt32Array>()
                        .unwrap();
                    if uint32_array.is_null(row_idx) {
                        "NULL".to_string()
                    } else {
                        uint32_array.value(row_idx).to_string()
                    }
                }
                arrow::datatypes::DataType::UInt64 => {
                    let uint64_array = column
                        .as_any()
                        .downcast_ref::<arrow::array::UInt64Array>()
                        .unwrap();
                    if uint64_array.is_null(row_idx) {
                        "NULL".to_string()
                    } else {
                        uint64_array.value(row_idx).to_string()
                    }
                }
                arrow::datatypes::DataType::Boolean => {
                    let bool_array = column
                        .as_any()
                        .downcast_ref::<arrow::array::BooleanArray>()
                        .unwrap();
                    if bool_array.is_null(row_idx) {
                        "NULL".to_string()
                    } else {
                        bool_array.value(row_idx).to_string()
                    }
                }
                arrow::datatypes::DataType::Float32 => {
                    let float32_array = column
                        .as_any()
                        .downcast_ref::<arrow::array::Float32Array>()
                        .unwrap();
                    if float32_array.is_null(row_idx) {
                        "NULL".to_string()
                    } else {
                        float32_array.value(row_idx).to_string()
                    }
                }
                _ => format!("UNSUPPORTED_TYPE_{}", column.data_type()),
            };
            signature_parts.push(value_str);
        }

        Ok(signature_parts.join("||"))
    }

    /// Create a human-readable summary of a row for examples
    fn create_readable_row_summary(
        &self,
        batch: &arrow::record_batch::RecordBatch,
        row_idx: usize,
        table_name: &str,
    ) -> Result<String> {
        use arrow::array::Array;

        match table_name {
            "functions" => {
                let name_array = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let file_path_array = batch
                    .column(1)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let git_hash_array = batch
                    .column(2)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                let name = if name_array.is_null(row_idx) {
                    "NULL"
                } else {
                    name_array.value(row_idx)
                };
                let file_path = if file_path_array.is_null(row_idx) {
                    "NULL"
                } else {
                    file_path_array.value(row_idx)
                };
                let git_hash = if git_hash_array.is_null(row_idx) {
                    "NULL".to_string()
                } else {
                    let hash_str = git_hash_array.value(row_idx);
                    if hash_str.len() >= 8 {
                        hash_str[..8].to_string()
                    } else {
                        hash_str.to_string()
                    }
                };

                Ok(format!("{name}() in {file_path} ({git_hash}...)"))
            }
            "types" => {
                let name_array = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let file_path_array = batch
                    .column(1)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let kind_array = batch
                    .column(4)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                let name = if name_array.is_null(row_idx) {
                    "NULL"
                } else {
                    name_array.value(row_idx)
                };
                let file_path = if file_path_array.is_null(row_idx) {
                    "NULL"
                } else {
                    file_path_array.value(row_idx)
                };
                let kind = if kind_array.is_null(row_idx) {
                    "NULL"
                } else {
                    kind_array.value(row_idx)
                };

                Ok(format!("{kind} {name} in {file_path}"))
            }
            _ => {
                // Generic format for other tables
                let first_col = batch.column(0);
                let first_value = match first_col.data_type() {
                    arrow::datatypes::DataType::Utf8 => {
                        let string_array = first_col
                            .as_any()
                            .downcast_ref::<arrow::array::StringArray>()
                            .unwrap();
                        if string_array.is_null(row_idx) {
                            "NULL".to_string()
                        } else {
                            string_array.value(row_idx).to_string()
                        }
                    }
                    _ => "...".to_string(),
                };
                Ok(format!("{table_name} row: {first_value}"))
            }
        }
    }

    pub async fn optimize_tables(&self) -> Result<()> {
        self.schema_manager.optimize_tables().await
    }

    pub async fn compact_and_cleanup(&self) -> Result<()> {
        self.schema_manager.compact_and_cleanup().await
    }

    /// Returns false, after printing the problem, if any table failed.
    pub async fn compact_lore_tables(&self) -> Result<bool> {
        self.schema_manager.compact_lore_tables().await
    }

    /// Drop and recreate all tables for maximum space savings
    pub async fn drop_and_recreate_tables(&self) -> Result<()> {
        self.schema_manager.drop_and_recreate_tables().await
    }

    /// Drop and rebuild all FTS indices for the lore table from scratch.
    pub async fn create_lore_fts_indices(&self) -> Result<()> {
        self.schema_manager.create_lore_fts_indices().await
    }

    /// Create FTS indices only if they do not already exist.
    pub async fn ensure_lore_fts_indices(&self) -> Result<()> {
        self.schema_manager.ensure_lore_fts_indices().await
    }

    /// Merge newly-inserted rows into existing lore FTS indices.
    /// Returns false, after printing why, if the merge was skipped.
    pub async fn optimize_lore_fts_indices(&self) -> Result<bool> {
        self.schema_manager.optimize_lore_fts_indices().await
    }

    /// Get lore table information including row count and indices
    pub async fn get_lore_table_info(&self) -> Result<String> {
        use std::fmt::Write;
        let mut output = String::new();

        let table = self.connection.open_table("lore").execute().await?;

        // Get row count
        let count = table.count_rows(None).await?;
        writeln!(&mut output, "Lore Table Information:")?;
        writeln!(&mut output, "  Total emails: {}", count)?;

        // List indices
        let indices = table.list_indices().await?;
        writeln!(&mut output, "\nIndices ({} total):", indices.len())?;

        for idx in &indices {
            writeln!(
                &mut output,
                "  - {} on {:?} (type: {:?})",
                idx.name, idx.columns, idx.index_type
            )?;
        }

        Ok(output)
    }

    /// Drop and recreate a specific table
    pub async fn drop_and_recreate_table(&self, table_name: &str) -> Result<()> {
        self.schema_manager
            .drop_and_recreate_table(table_name)
            .await
    }

    pub async fn rebuild_indices(&self) -> Result<()> {
        self.schema_manager.rebuild_indices().await
    }

    pub async fn create_vector_index(&self) -> Result<()> {
        self.vector_search_manager.create_vector_index().await
    }

    // Combined batch operations for optimal performance
    pub async fn insert_batch_combined(
        &self,
        mut functions: Vec<FunctionInfo>,
        types: Vec<TypeInfo>,
        macros: Vec<FunctionInfo>,
    ) -> Result<()> {
        // Macros are now stored as functions - combine them
        functions.extend(macros);
        // Step 1: Extract all content and combine into a single batch
        let mut all_content_items = Vec::new();

        // Extract function bodies
        for func in &functions {
            if !func.body.is_empty() {
                all_content_items.push(crate::database::content::ContentInfo {
                    blake3_hash: crate::hash::compute_blake3_hash(&func.body),
                    content: func.body.clone(),
                });
            }
        }

        // Extract type definitions
        for type_info in &types {
            if !type_info.definition.is_empty() {
                all_content_items.push(crate::database::content::ContentInfo {
                    blake3_hash: crate::hash::compute_blake3_hash(&type_info.definition),
                    content: type_info.definition.clone(),
                });
            }
        }

        // Note: Macros are now stored as functions, so no separate loop needed

        // Step 2: Extract symbol_filename pairs for all entities
        let mut symbol_filename_pairs = Vec::new();

        // Extract from functions
        for func in &functions {
            symbol_filename_pairs.push((func.name.clone(), func.file_path.clone()));
        }

        // Extract from types
        for type_info in &types {
            symbol_filename_pairs.push((type_info.name.clone(), type_info.file_path.clone()));
        }

        // An object-like macro is stored twice on purpose: as a function,
        // which is where a caller looks it up by name, and here with its
        // expansion beside it, which is what reading a declaration needs.
        let object_macros = Self::object_macros_among(&functions);

        // Step 3: Insert content and metadata in parallel
        let (content_result, func_result, type_result, symbol_filename_result) = tokio::join!(
            async {
                if !all_content_items.is_empty() {
                    self.content_store.insert_batch(all_content_items).await
                } else {
                    Ok(())
                }
            },
            async {
                if !functions.is_empty() {
                    self.store_functions(functions, true).await
                } else {
                    Ok(())
                }
            },
            async {
                if !types.is_empty() {
                    self.store_types(types, true).await
                } else {
                    Ok(())
                }
            },
            async {
                if !symbol_filename_pairs.is_empty() {
                    self.symbol_filename_store
                        .insert_batch(symbol_filename_pairs)
                        .await
                } else {
                    Ok(())
                }
            }
        );

        content_result?;
        func_result?;
        type_result?;
        symbol_filename_result?;
        self.object_macro_store.insert_batch(object_macros).await?;

        Ok(())
    }

    // Function operations
    /// Record dispatch sites: calls that go through a value rather than
    /// naming a function.
    pub async fn insert_dispatch_sites(
        &self,
        sites: Vec<crate::types::DispatchSite>,
    ) -> Result<()> {
        self.dispatch_site_store.insert_batch(sites).await
    }

    /// Record data accesses on structs.
    pub async fn insert_data_accesses(
        &self,
        accesses: Vec<crate::types::DataAccess>,
    ) -> Result<()> {
        self.data_access_store.insert_batch(accesses).await
    }

    /// Every access of the named data, however the receiver is typed.
    pub async fn find_data_accesses_by_name(
        &self,
        name: &str,
    ) -> Result<Vec<crate::types::DataAccess>> {
        self.data_access_store.find_by_name(name).await
    }

    /// Every access of the named data at a revision: rows whose file at
    /// its recorded hash is not in the revision's manifest are from another
    /// version of the tree. No chained resolution: the row carries its
    /// own receiver proof, so its own (file, hash) decides.
    pub async fn find_data_accesses_by_name_git_aware(
        &self,
        name: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::DataAccess>> {
        let manifest = self.git_manifest_cached(git_sha).await?;
        Ok(crate::database::resolution::at_revision(
            self.data_access_store.find_by_name(name).await?,
            &manifest,
            |a| (a.file_path.as_str(), a.git_file_hash.as_str()),
        ))
    }

    /// Every access through a receiver typed as the named struct.
    pub async fn find_data_accesses_by_container(
        &self,
        container: &str,
    ) -> Result<Vec<crate::types::DataAccess>> {
        self.data_access_store.find_by_container(container).await
    }

    /// Every access inside the named function.
    pub async fn find_data_accesses_by_caller(
        &self,
        caller_name: &str,
    ) -> Result<Vec<crate::types::DataAccess>> {
        self.data_access_store.find_by_caller(caller_name).await
    }

    /// Record direct base-class edges.
    pub async fn insert_base_classes(&self, rows: Vec<crate::types::BaseClass>) -> Result<()> {
        self.base_class_store.insert_batch(rows).await
    }

    /// Record package re-export bindings.
    pub async fn insert_python_reexports(
        &self,
        rows: Vec<crate::types::PythonReexport>,
    ) -> Result<()> {
        self.python_reexport_store.insert_batch(rows).await
    }

    /// Record class-body assignment names.
    pub async fn insert_python_class_attrs(
        &self,
        rows: Vec<crate::types::PythonClassAttr>,
    ) -> Result<()> {
        self.python_class_attr_store.insert_batch(rows).await
    }

    /// Record functions installed in struct members.
    pub async fn insert_registrations(
        &self,
        registrations: Vec<crate::types::Registration>,
    ) -> Result<()> {
        self.registration_store.insert_batch(registrations).await
    }

    /// Record file-scope variables of aggregate type.
    pub async fn insert_globals(&self, globals: Vec<crate::types::GlobalVariable>) -> Result<()> {
        self.global_store.insert_batch(globals).await
    }

    pub async fn insert_file_includes(
        &self,
        includes: Vec<crate::types::FileInclude>,
    ) -> Result<()> {
        if includes.is_empty() {
            return Ok(());
        }
        self.file_include_store.insert_batch(includes).await?;
        self.include_closure_memo.write().unwrap().clear();
        Ok(())
    }

    pub async fn get_file_includes_batch(
        &self,
        files: &[(&str, &str)],
        git_sha: &str,
    ) -> Result<HashMap<String, Vec<crate::types::FileInclude>>> {
        Ok(self
            .get_file_includes_with_coverage(files, git_sha)
            .await?
            .includes)
    }

    /// Fetch includes for `(file_path, git_file_hash)` pairs. Clean files with zero
    /// rows are checked against `processed_files` so unindexed files are marked in
    /// `unindexed` rather than treated as empty.
    async fn get_file_includes_with_coverage(
        &self,
        files: &[(&str, &str)],
        git_sha: &str,
    ) -> Result<crate::database::include_graph::FileIncludesBatch> {
        let mut out: HashMap<String, Vec<crate::types::FileInclude>> = HashMap::new();
        let mut unindexed: HashSet<String> = HashSet::new();
        let mut clean_candidates: Vec<(&str, &str)> = Vec::new();

        let overlay_active = self.read_workdir(git_sha, |w, _| {
            for &(path, hash) in files {
                if w.deleted_file_paths().contains(path) {
                    out.insert(path.to_string(), Vec::new());
                } else if let Some(overlay_includes) = w.includes_for_file(path) {
                    out.insert(path.to_string(), overlay_includes.to_vec());
                } else {
                    clean_candidates.push((path, hash));
                }
            }
            true
        });

        if !overlay_active {
            for &(path, hash) in files {
                match self.candidate_state(path, hash, git_sha) {
                    CandidateFile::Deleted => {
                        out.insert(path.to_string(), Vec::new());
                    }
                    CandidateFile::Edited => {
                        if let Some(analysis) = self.reparse_file(path) {
                            out.insert(path.to_string(), analysis.includes);
                        } else {
                            // Fall back to committed rows if reparsing the edited file fails.
                            clean_candidates.push((path, hash));
                        }
                    }
                    CandidateFile::Indexed => {
                        clean_candidates.push((path, hash));
                    }
                }
            }
        }

        let mut cache_misses: Vec<(&str, &str)> = Vec::new();
        if !clean_candidates.is_empty() {
            let cache = self.file_includes_cache.read().unwrap();
            for &(path, hash) in &clean_candidates {
                let key = (path.to_string(), hash.to_string());
                if let Some(cached) = cache.get(&key) {
                    out.insert(path.to_string(), cached.clone());
                } else {
                    cache_misses.push((path, hash));
                }
            }
        }

        if !cache_misses.is_empty() {
            let db_rows = self.file_include_store.get_for_files(&cache_misses).await?;
            let mut empty_misses: Vec<(&str, &str)> = Vec::new();
            {
                let mut cache = self.file_includes_cache.write().unwrap();
                if cache.len() + cache_misses.len() > MAX_FILE_INCLUDES_CACHE_ENTRIES {
                    cache.clear();
                }
                for &(path, hash) in &cache_misses {
                    let list = db_rows.get(path).cloned().unwrap_or_default();
                    if !list.is_empty() {
                        cache.insert((path.to_string(), hash.to_string()), list.clone());
                    } else {
                        empty_misses.push((path, hash));
                    }
                    out.insert(path.to_string(), list);
                }
            }

            if !empty_misses.is_empty() {
                let indexed = self
                    .processed_file_store
                    .get_indexed_paths(&empty_misses)
                    .await?;
                for &(path, _) in &empty_misses {
                    if !indexed.contains(path) {
                        unindexed.insert(path.to_string());
                    }
                }
            }
        }

        Ok(crate::database::include_graph::FileIncludesBatch {
            includes: out,
            unindexed,
        })
    }

    /// Record functions named as call arguments.
    pub async fn insert_argument_functions(
        &self,
        arguments: Vec<crate::types::ArgumentFunction>,
    ) -> Result<()> {
        self.argument_function_store.insert_batch(arguments).await
    }

    pub async fn insert_unresolved_edges(
        &self,
        edges: Vec<crate::types::UnresolvedEdge>,
    ) -> Result<()> {
        self.unresolved_edge_store.insert_batch(edges).await
    }

    /// What the index cannot say about this name, and where to look instead.
    pub async fn find_unresolved_edges_git_aware(
        &self,
        name: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::UnresolvedEdge>> {
        let edges = self.unresolved_edge_store.find_by_name(name).await?;
        let manifest = self.git_manifest_cached(git_sha).await?;
        if manifest.is_empty() {
            return Ok(edges);
        }
        Ok(edges
            .into_iter()
            .filter(|edge| {
                manifest
                    .hash_of(&edge.file_path)
                    .is_some_and(|hash| hash == edge.git_file_hash)
            })
            .collect())
    }

    /// Every call handed this name.
    pub async fn find_argument_functions_of(
        &self,
        target: &str,
    ) -> Result<Vec<crate::types::ArgumentFunction>> {
        self.argument_function_store.find_by_target(target).await
    }

    /// The dispatch sites written in a function, at a revision.
    ///
    /// A site records the bare name of the function it is in. `Box::open`
    /// therefore reads the sites filed under `open` and keeps those inside
    /// the definitions the owner addresses; asking for the qualified name
    /// itself finds none, which reads as a function that calls nothing.
    async fn dispatch_sites_in(
        &self,
        caller: &str,
        git_sha: &str,
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Vec<crate::types::DispatchSite>> {
        let (bare_name, owner) = crate::types::split_callee_edge(caller);
        let mut sites = crate::database::resolution::at_revision(
            self.dispatch_site_store.find_by_caller(bare_name).await?,
            manifest,
            |s| (s.file_path.as_str(), s.git_file_hash.as_str()),
        );
        if owner.is_some() && !sites.is_empty() {
            let definitions = self.find_all_functions_git_aware(caller, git_sha).await?;
            sites.retain(|site| {
                definitions.iter().any(|definition| {
                    definition.file_path == site.file_path
                        && (definition.line_start..=definition.line_end).contains(&site.line)
                })
            });
        }
        Ok(sites)
    }

    /// Everything installed in one member of one type, at a revision.
    /// What each dispatch inside these functions can reach.
    ///
    /// A call chain that stops at `file->f_op->read()` stops one lookup short
    /// of the answer: the site is recorded, the registrations are recorded,
    /// and joining them is what the chain needs to keep going.
    pub async fn resolve_dispatches_in(
        &self,
        callers: &[String],
        git_sha: &str,
    ) -> Result<std::collections::HashMap<String, Vec<crate::types::ResolvedDispatch>>> {
        use crate::database::resolution::at_revision;

        let manifest = self.git_manifest_cached(git_sha).await?;
        let mut resolved = std::collections::HashMap::new();
        // A slot is asked about once per function that dispatches through it,
        // and ops tables are shared: cache what each one holds.
        let mut slots: std::collections::HashMap<(String, String), Vec<String>> =
            std::collections::HashMap::new();
        // A typed member is looked up once per receiver type: the same site
        // shape recurs across the callers one chain passes through.
        let mut typed: std::collections::HashMap<(String, String), Vec<String>> =
            std::collections::HashMap::new();

        let mut csharp = CSharpMethods::default();

        for caller in callers {
            let mut sites = self.dispatch_sites_in(caller, git_sha, &manifest).await?;
            if sites.is_empty() {
                continue;
            }
            self.type_chained_receivers(&mut sites, &manifest).await?;
            self.type_global_receivers(&mut sites, &manifest).await?;

            self.read_csharp_methods(&sites, &manifest, &mut csharp)
                .await?;

            let mut dispatches = Vec::new();
            for site in sites {
                // An LSM hook site files under its slot, not a receiver:
                // the dispatch macro's first argument is the slot, and no
                // receiver fields are recorded. It joins the
                // implementations installed in static_calls_table under
                // its member, gated on the slot kind on both sides exactly
                // like the reverse join. A bound needs a receiver
                // expression, which these sites never carry, so the arms
                // below never see one; ordinary untyped sites still match
                // nothing.
                let lsm_macro = match site.kind {
                    crate::types::DispatchKind::LsmHookInt => Some("call_int_hook"),
                    crate::types::DispatchKind::LsmHookVoid => Some("call_void_hook"),
                    _ => None,
                };
                if let Some(macro_name) = lsm_macro {
                    let key = ("static_calls_table".to_string(), site.member.clone());
                    let targets = match slots.get(&key) {
                        Some(known) => known.clone(),
                        None => {
                            let mut targets: Vec<String> = at_revision(
                                self.registration_store
                                    .find_by_slot("static_calls_table", &site.member)
                                    .await?,
                                &manifest,
                                |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
                            )
                            .into_iter()
                            .filter(|registration| {
                                registration.kind == crate::types::RegistrationKind::LsmHook
                            })
                            .map(|registration| registration.target)
                            .collect();
                            targets.sort();
                            targets.dedup();
                            slots.insert(key, targets.clone());
                            targets
                        }
                    };
                    if targets.is_empty() {
                        continue;
                    }
                    dispatches.push(crate::types::ResolvedDispatch {
                        receiver_expr: macro_name.to_string(),
                        container_type: "static_calls_table".to_string(),
                        member: site.member.clone(),
                        file_path: site.file_path.clone(),
                        line: site.line,
                        targets,
                        lsm_kind: Some(site.kind),
                        typed_method: false,
                        handed_over: false,
                    });
                    continue;
                }
                // A bound-only site (a generic parameter's method) has no
                // receiver type to look a slot up by: it joins the trait
                // implementations of its member whose container the bound
                // names. Only where the receiver type is missing — a typed
                // site takes the slot path it always took.
                let (container_type, targets, typed_method) =
                    match (site.receiver_type.clone(), site.receiver_bound.clone()) {
                        (None, Some(bound)) => {
                            let mut targets: Vec<String> = at_revision(
                                self.registration_store
                                    .find_trait_impls_by_member(&site.member)
                                    .await?,
                                &manifest,
                                |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
                            )
                            .into_iter()
                            .filter(|registration| {
                                crate::types::each_bound(&bound).iter().any(|piece| {
                                    crate::types::trait_names_match(
                                        piece,
                                        &registration.container_type,
                                    )
                                })
                            })
                            .map(|registration| registration.target)
                            .collect();
                            targets.sort();
                            targets.dedup();
                            (bound, targets, false)
                        }
                        (Some(container_type), _) => {
                            // A site whose receiver type is unknown reaches
                            // every member of that name in the tree, which is
                            // not an answer a chain can follow. `callers`
                            // reports those as a count.
                            let key = (container_type.clone(), site.member.clone());
                            let targets = match slots.get(&key) {
                                Some(known) => known.clone(),
                                None => {
                                    let mut targets: Vec<String> = at_revision(
                                        self.registration_store
                                            .find_by_slot(&container_type, &site.member)
                                            .await?,
                                        &manifest,
                                        |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
                                    )
                                    .into_iter()
                                    .map(|registration| registration.target)
                                    .collect();
                                    targets.sort();
                                    targets.dedup();
                                    slots.insert(key, targets.clone());
                                    targets
                                }
                            };
                            // A typed site the slot holds nothing for still
                            // names its owner's member: inherent methods are
                            // never installed anywhere, so the slot lookup
                            // above finds no row for them. The owner check is
                            // the same rule qualified queries already use,
                            // and a site the slot answered keeps its row.
                            let (targets, typed_method) = if site.file_path.ends_with(".cs") {
                                (csharp.targets(&site, &container_type), true)
                            } else if targets.is_empty() {
                                (
                                    self.typed_method_targets(
                                        &site.member,
                                        &container_type,
                                        git_sha,
                                        &mut typed,
                                    )
                                    .await?,
                                    true,
                                )
                            } else {
                                (targets, false)
                            };
                            (container_type, targets, typed_method)
                        }
                        (None, None) => continue,
                    };

                if targets.is_empty() {
                    continue;
                }

                dispatches.push(crate::types::ResolvedDispatch {
                    receiver_expr: site.receiver_expr.clone().unwrap_or_default(),
                    container_type,
                    member: site.member.clone(),
                    file_path: site.file_path.clone(),
                    line: site.line,
                    targets,
                    lsm_kind: None,
                    typed_method,
                    handed_over: site.kind == crate::types::DispatchKind::MethodGroup,
                });
            }

            if !dispatches.is_empty() {
                dispatches.sort_by(|a, b| {
                    (&a.file_path, a.line, &a.member).cmp(&(&b.file_path, b.line, &b.member))
                });
                resolved.insert(caller.clone(), dispatches);
            }
        }

        Ok(resolved)
    }

    /// Give a registration recorded through a field the container type it
    /// was installed into.
    ///
    /// `s->s_shrink->scan_objects = f` knows `s` is a `struct super_block`
    /// and that the receiver reads `s_shrink`; what that field is declared as
    /// lives with struct super_block, so it is looked up here, where the
    /// whole tree's types are available. A row whose path cannot be resolved
    /// keeps an empty container and joins nothing, which is what it did
    /// before it was recorded at all.
    /// Drop table rows whose claim the typedef does not support.
    ///
    /// `static bfa_isr_func_t bfa_isrs[N] = { ... }` is a table only because
    /// `bfa_isr_func_t` is a typedef for a function pointer, and the file that
    /// declares the table does not say so. The extractor records the claim and
    /// the name; this is where it is checked, against the typedef the index
    /// holds. An array of enum constants declared the same way keeps no rows.
    async fn keep_verified_tables(
        &self,
        registrations: &mut Vec<crate::types::Registration>,
        git_sha: &str,
    ) -> Result<()> {
        let claimed: HashSet<String> = registrations
            .iter()
            .filter(|r| r.member == crate::types::ARRAY_ELEMENT_MEMBER)
            .filter_map(|r| r.container_base_type.clone())
            .collect();
        if claimed.is_empty() {
            return Ok(());
        }

        let mut points_at_a_function = HashMap::new();
        for name in claimed {
            // A registration explicitly names its table's typedef. Check
            // newly added headers too when no known file defines the alias.
            let verdict = self
                .find_typedef_git_aware(&name, git_sha)
                .await?
                .is_some_and(|alias| alias.underlying_type.contains("(*"));
            points_at_a_function.insert(name, verdict);
        }

        registrations.retain(|r| {
            let Some(claim) = r.container_base_type.as_deref() else {
                return true;
            };
            if r.member != crate::types::ARRAY_ELEMENT_MEMBER {
                return true;
            }
            points_at_a_function.get(claim).copied().unwrap_or(false)
        });

        Ok(())
    }

    async fn resolve_chained_registrations(
        &self,
        registrations: &mut [crate::types::Registration],
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<()> {
        let mut resolved: std::collections::HashMap<(String, String), Option<String>> =
            std::collections::HashMap::new();

        for registration in registrations.iter_mut() {
            if !registration.container_type.is_empty() {
                continue;
            }
            let (Some(base), Some(field)) = (
                registration.container_base_type.as_deref(),
                registration.container_field.as_deref(),
            ) else {
                continue;
            };

            let key = (base.to_string(), field.to_string());
            let container = match resolved.get(&key) {
                Some(known) => known.clone(),
                None => {
                    let mut current = Some(base.to_string());
                    for step in field.split('.') {
                        let Some(container_name) = current.take() else {
                            break;
                        };
                        current = self
                            .field_aggregate(&container_name, step, manifest)
                            .await?;
                    }
                    resolved.insert(key, current.clone());
                    current
                }
            };

            if let Some(container) = container {
                registration.container_type = container;
            }
        }

        Ok(())
    }

    /// What a field of a type is declared as, when every definition of that
    /// type at this revision agrees.
    ///
    /// A tree holds more than one `struct file`, and the types table holds
    /// each of them at every indexed commit. Disagreement means not enough is
    /// known, so the answer is nothing rather than one of the candidates.
    async fn field_aggregate(
        &self,
        container_name: &str,
        field: &str,
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Option<String>> {
        use crate::database::resolution::{aggregate_of, at_revision};

        let definitions = at_revision(
            self.type_store.find_all_by_name(container_name).await?,
            manifest,
            |t| (t.file_path.as_str(), t.git_file_hash.as_str()),
        );

        let mut agreed: Option<String> = None;
        for container in definitions {
            let Some(field_type) = container
                .members
                .iter()
                .find(|member| member.name == field)
                .and_then(|member| aggregate_of(&member.type_name))
            else {
                continue;
            };

            match &agreed {
                Some(known) if *known != field_type => return Ok(None),
                _ => agreed = Some(field_type),
            }
        }

        Ok(agreed)
    }

    pub async fn find_registrations_for_slot_git_aware(
        &self,
        container_type: &str,
        member: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::Registration>> {
        let manifest = self.git_manifest_cached(git_sha).await?;

        // Asking the store for the slot would miss every registration made
        // through a field, because those rows do not know their container
        // until it is resolved. Ask for this container's rows and the ones
        // that have yet to name theirs, resolve, then filter.
        let mut registrations = crate::database::resolution::at_revision(
            self.registration_store
                .find_by_data_for_container(container_type, member)
                .await?,
            &manifest,
            |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
        );
        self.resolve_chained_registrations(&mut registrations, &manifest)
            .await?;
        self.keep_verified_tables(&mut registrations, git_sha)
            .await?;
        registrations.retain(|r| r.container_type == container_type);

        // A module-qualified trait misses bare-stored rows, so trait
        // rows come in by member on a suffix match.
        let mut seen: std::collections::HashSet<_> = registrations
            .iter()
            .map(|r| {
                (
                    r.file_path.clone(),
                    r.git_file_hash.clone(),
                    r.byte_start,
                    r.target.clone(),
                )
            })
            .collect();
        let mut trait_rows = crate::database::resolution::at_revision(
            self.registration_store
                .find_trait_impls_by_member(member)
                .await?,
            &manifest,
            |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
        );
        self.resolve_chained_registrations(&mut trait_rows, &manifest)
            .await?;
        self.keep_verified_tables(&mut trait_rows, git_sha).await?;
        for row in trait_rows {
            let key = (
                row.file_path.clone(),
                row.git_file_hash.clone(),
                row.byte_start,
                row.target.clone(),
            );
            if seen.insert(key)
                && (crate::types::trait_container_matches_owner(
                    &row.container_type,
                    container_type,
                ) || crate::types::target_owner_matches(&row.target, container_type))
            {
                registrations.push(row);
            }
        }

        Ok(registrations)
    }

    pub async fn find_registrations_of_git_aware(
        &self,
        target: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::Registration>> {
        let manifest = self.git_manifest_cached(git_sha).await?;

        let mut registrations = crate::database::resolution::at_revision(
            self.registration_store.find_by_target(target).await?,
            &manifest,
            |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
        );
        self.resolve_chained_registrations(&mut registrations, &manifest)
            .await?;
        self.keep_verified_tables(&mut registrations, git_sha)
            .await?;

        Ok(registrations)
    }

    /// Every call handed this name, at a revision.
    ///
    /// A row records only that an argument named an identifier; the name
    /// belongs to a function if the functions table says so, which is what
    /// separates `request_irq(irq, nic_intr, ...)` from an enum constant that
    /// happens to sit in the same position.
    pub async fn find_argument_functions_of_git_aware(
        &self,
        target: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::ArgumentFunction>> {
        if self
            .find_function_git_aware(target, git_sha)
            .await?
            .is_none()
        {
            return Ok(Vec::new());
        }

        let manifest = self.git_manifest_cached(git_sha).await?;
        Ok(crate::database::resolution::at_revision(
            self.argument_function_store.find_by_target(target).await?,
            &manifest,
            |a| (a.file_path.as_str(), a.git_file_hash.as_str()),
        ))
    }

    /// Every recorded argument, for measurement.
    pub async fn all_argument_functions(&self) -> Result<Vec<crate::types::ArgumentFunction>> {
        self.argument_function_store.all().await
    }

    /// Whether a written type denotes a function pointer, following one
    /// typedef. `irq_handler_t` does; `unsigned int` does not.
    pub async fn type_is_function_pointer(&self, type_name: &str, git_sha: &str) -> Result<bool> {
        if type_name.contains("(*") {
            return Ok(true);
        }
        let bare = type_name
            .replace("const", " ")
            .replace('*', " ")
            .trim()
            .to_string();
        let Some(name) = bare.split_whitespace().next_back() else {
            return Ok(false);
        };
        let TypeCandidates::Found(rows) = self.type_candidates(name, git_sha).await? else {
            return Ok(false);
        };
        Ok(rows
            .into_iter()
            .find_map(TypeInfo::into_typedef)
            .is_some_and(|alias| alias.underlying_type.contains("(*")))
    }

    /// The aggregate a member of a type is declared as, at a revision.
    ///
    /// `inode::i_rcu` is an `rcu_head`, which is what says the head a
    /// callback was queued on belongs to that inode.
    pub async fn member_aggregate_git_aware(
        &self,
        container_type: &str,
        member: &str,
        git_sha: &str,
    ) -> Result<Option<String>> {
        let manifest = self.git_manifest_cached(git_sha).await?;
        self.field_aggregate(container_type, member, &manifest)
            .await
    }

    /// Where a call puts the function it is handed, per definition of the name.
    ///
    /// `request_irq(irq, nic_intr, ...)` installs nothing by itself: the
    /// wrapper hands its parameter to `request_threaded_irq`, which stores it
    /// in `irqaction::handler`. Follow that until a body stores the parameter
    /// in a member, and report the path taken, because a two-hop claim that
    /// reads like a one-hop fact is worse than no answer.
    ///
    /// Every definition of a name on the way is walked, and each hop carries
    /// the file and line its body was read from. One definition was walked
    /// before, chosen by a heuristic: `call_rcu` has three, and the claim
    /// `rcu_head::func` was read out of kernel/rcu/tree.c with nothing said
    /// about kernel/rcu/tiny.c, which reaches the same member by storing the
    /// parameter itself instead of handing it to `__call_rcu_common`. Which one
    /// a caller reaches is a configuration question this does not answer, so
    /// where definitions agree the claim is reported once and where they
    /// disagree both are returned rather than one of them.
    ///
    /// Bounded: a wrapper chain that has not reached a member within a few
    /// hops is not one, and a cycle must not spin.
    pub async fn follow_handed_parameter(
        &self,
        callee: &str,
        argument_index: u32,
        git_sha: &str,
    ) -> Result<Vec<(crate::types::Handover, usize)>> {
        const MAX_HOPS: usize = 4;
        // Two budgets, because they bound two different things. MAX_BRANCHES
        // bounds how many wrapper branches are followed, which is what stops a
        // body handing its parameter to a dozen calls from turning into a
        // search. MAX_DEFINITIONS bounds how many bodies are read, which is
        // what stops a name with seventeen definitions from being expensive.
        // Sharing one counter let the second eat the first: seventeen
        // definitions of one hop exhausted the branch budget, and a claim two
        // hops further on -- or a disagreement, the thing this reports --
        // silently stopped being found.
        const MAX_BRANCHES: usize = 32;
        const MAX_DEFINITIONS: usize = 256;

        let mut seen = std::collections::HashSet::new();
        let mut expanded: std::collections::HashSet<(String, u32)> =
            std::collections::HashSet::new();
        // Breadth first: a body often hands the same parameter to more than
        // one call, an error path among them, and the first is not the one
        // that registers.
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((callee.to_string(), argument_index, Vec::<String>::new()));
        let mut branches = 0usize;
        let mut definitions_read = 0usize;
        let mut claims: Vec<crate::types::Handover> = Vec::new();

        while let Some((current, index, path)) = queue.pop_front() {
            if path.len() >= MAX_HOPS
                || branches >= MAX_BRANCHES
                || definitions_read >= MAX_DEFINITIONS
            {
                continue;
            }
            branches += 1;
            // A name and a parameter index are expanded once. Forty
            // definitions of one wrapper enqueue the same next call forty
            // times, and this stops each of those forty pops from reading the
            // row for every definition of it again: 1,300 database lookups for
            // one claim, sixteen seconds of them. The per-definition check
            // below is still needed, for a name reached by two routes.
            if !expanded.insert((current.clone(), index)) {
                continue;
            }
            // Every definition of the name, not the one a heuristic prefers.
            // A definition keyed by its own file and line, so two definitions
            // of one name are two branches and not one.
            //
            // A missing name answers with no definitions rather than an error,
            // so `?` here reports a database failure and does not abandon the
            // walk for a hop the index has never seen.
            for function in self.find_all_functions_git_aware(&current, git_sha).await? {
                if definitions_read >= MAX_DEFINITIONS {
                    break;
                }
                definitions_read += 1;
                if !seen.insert((
                    current.clone(),
                    index,
                    function.file_path.clone(),
                    function.line_start,
                )) {
                    continue;
                }
                let Some(parameter) = function.parameters.get(index as usize) else {
                    continue;
                };
                if parameter.name.is_empty() {
                    continue;
                }
                // An integer handed into an integer member is not a function
                // being installed, and following it reports `nla_put_u32`
                // installing something in `nlattr::nla_type`. One definition
                // taking an integer there does not settle it for the rest, so
                // this drops the branch rather than the whole answer.
                if path.is_empty()
                    && !self
                        .type_is_function_pointer(&parameter.type_name, git_sha)
                        .await?
                {
                    continue;
                }

                let mut path = path.clone();
                // The file and line make the claim checkable. Without them a
                // reader cannot tell which of three definitions of `call_rcu`
                // the route was read from.
                path.push(format!(
                    "{current}({}) at {}:{}",
                    parameter.name, function.file_path, function.line_start
                ));

                let fates =
                    crate::TreeSitterAnalyzer::parameter_fate(&function.body, &parameter.name);
                let mut settled = false;
                for fate in &fates {
                    match fate {
                        crate::ParameterFate::StoredIn {
                            container_type,
                            member,
                        } if !container_type.is_empty() => {
                            claims.push(crate::types::Handover::StoredIn {
                                path: path.clone(),
                                container_type: container_type.clone(),
                                member: member.clone(),
                            });
                            settled = true;
                            break;
                        }
                        crate::ParameterFate::Invoked => {
                            claims.push(crate::types::Handover::Invoked { path: path.clone() });
                            settled = true;
                            break;
                        }
                        _ => {}
                    }
                }
                if settled {
                    continue;
                }
                for fate in &fates {
                    if let crate::ParameterFate::HandedOn {
                        callee,
                        argument_index,
                    } = fate
                    {
                        queue.push_back((callee.clone(), *argument_index, path.clone()));
                    }
                }
            }
        }

        // Two definitions reaching the same member by different routes are one
        // claim, and the shortest route is the one printed. That can be a route
        // through a definition few builds use -- `call_rcu` is reached in one
        // hop through kernel/rcu/tiny.c and in two through kernel/rcu/tree.c,
        // and tiny.c is printed -- so the route names its file and the count
        // says how many definitions agreed. Which one a build uses is a
        // configuration this does not know. Two definitions that reach
        // different members are two claims, which is the thing a single answer
        // used to hide.
        claims.sort_by_key(|claim| claim.path().len());
        let mut distinct: Vec<(crate::types::Handover, usize)> = Vec::new();
        for claim in claims {
            match distinct
                .iter_mut()
                .find(|(kept, _)| kept.same_conclusion_as(&claim))
            {
                // How many routes reached it is worth saying: a conclusion two
                // definitions agree on is stronger than one read out of a
                // single body, and only one of the routes gets printed.
                Some((_, agreeing)) => *agreeing += 1,
                None => distinct.push((claim, 1)),
            }
        }
        Ok(distinct)
    }

    /// Everything installed in one member of one type.
    pub async fn find_registrations_for_slot(
        &self,
        container_type: &str,
        member: &str,
    ) -> Result<Vec<crate::types::Registration>> {
        self.registration_store
            .find_by_slot(container_type, member)
            .await
    }

    /// Every place a function is installed.
    pub async fn find_registrations_of(
        &self,
        target: &str,
    ) -> Result<Vec<crate::types::Registration>> {
        self.registration_store.find_by_target(target).await
    }

    /// Everything installed under this data name, whatever the type.
    pub async fn find_registrations_by_data(
        &self,
        name: &str,
    ) -> Result<Vec<crate::types::Registration>> {
        self.registration_store.find_by_data(name).await
    }

    /// Call sites that can reach this function without naming it: a member
    /// call where the function is installed in that member, or a site that
    /// names it outright.
    ///
    /// Rows are filtered to the revision being queried, the same way function
    /// lookups are, so a registration removed in a later commit stops
    /// answering.
    pub async fn find_indirect_callers(
        &self,
        target: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::database::resolution::IndirectCaller>> {
        Ok(self
            .find_indirect_callers_about(target, None, git_sha)
            .await?
            .callers)
    }

    /// The same, about one definition of the name: the one the reader
    /// picked, or else the one a query for the name chooses. The definitions
    /// whose callers the answer leaves out come back with it.
    pub async fn find_indirect_callers_about(
        &self,
        target: &str,
        picked: Option<&FunctionInfo>,
        git_sha: &str,
    ) -> Result<crate::database::resolution::CallersAbout> {
        use crate::database::resolution::{
            at_revision, group_by_data, indirect_callers, CallersAbout, Evidence, OverloadTally,
        };

        let manifest = self.git_manifest_cached(git_sha).await?;

        let mut registrations = at_revision(
            self.registration_store.find_by_target(target).await?,
            &manifest,
            |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
        );
        // A trait-method query matches no target, so impl rows come in
        // by member for owners the query names, or all rows where the
        // query names no owner.
        let (member, owner) = crate::types::split_callee_edge(target);
        {
            let mut seen: std::collections::HashSet<_> = registrations
                .iter()
                .map(|r| {
                    (
                        r.file_path.clone(),
                        r.git_file_hash.clone(),
                        r.byte_start,
                        r.target.clone(),
                    )
                })
                .collect();
            for row in at_revision(
                self.registration_store
                    .find_trait_impls_by_member(member)
                    .await?,
                &manifest,
                |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
            ) {
                let key = (
                    row.file_path.clone(),
                    row.git_file_hash.clone(),
                    row.byte_start,
                    row.target.clone(),
                );
                if owner.is_none_or(|owner| {
                    crate::types::trait_container_matches_owner(&row.container_type, owner)
                        || crate::types::target_owner_matches(&row.target, owner)
                }) && seen.insert(key)
                {
                    registrations.push(row);
                }
            }
        }
        self.resolve_chained_registrations(&mut registrations, &manifest)
            .await?;
        self.keep_verified_tables(&mut registrations, git_sha)
            .await?;
        let stated = at_revision(
            self.dispatch_site_store.find_by_target(target).await?,
            &manifest,
            |s| (s.file_path.as_str(), s.git_file_hash.as_str()),
        );

        // Only the members the function is actually installed in matter.
        let mut sites = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for registration in &registrations {
            if !seen.insert(registration.member.clone()) {
                continue;
            }
            sites.extend(at_revision(
                self.dispatch_site_store
                    .find_by_data(&registration.member)
                    .await?,
                &manifest,
                |s| (s.file_path.as_str(), s.git_file_hash.as_str()),
            ));
        }

        self.type_chained_receivers(&mut sites, &manifest).await?;
        self.type_global_receivers(&mut sites, &manifest).await?;

        // A typed row is a direct call to the definition its evidence names.
        // Where the answer is about one overload of several same-file,
        // same-owner definitions, rows reaching the other overloads do not
        // belong under its heading: the call site records only the member
        // name, so listing them here says another overload's callers are
        // this one's. A bare name spanning several owners aggregates
        // across the definitions it addresses by design, so the scoping
        // stops there: each answer lists the callers of the definitions
        // it is about.
        let about = match picked {
            Some(function) => Some(function.clone()),
            None => self
                .find_function_with_manifest_reporting(
                    target,
                    &manifest,
                    crate::domain::Context::Any,
                )
                .await?
                .chosen()
                .filter(|chosen| !chosen.spans_owners())
                .map(|chosen| chosen.function),
        };
        let mut tally = OverloadTally::new(about.as_ref(), picked.is_some());

        let mut found = indirect_callers(&registrations, &group_by_data(sites), &stated);
        found.extend(
            self.typed_member_callers(member, target, &manifest, &found, git_sha, &mut tally)
                .await?,
        );
        found.sort_by(|a, b| {
            (
                &a.caller_name,
                &a.site_file,
                a.site_line,
                a.site_byte_start,
                &a.member,
                &a.site_kind,
            )
                .cmp(&(
                    &b.caller_name,
                    &b.site_file,
                    b.site_line,
                    b.site_byte_start,
                    &b.member,
                    &b.site_kind,
                ))
        });
        found.dedup();
        found.retain(|caller| match &caller.evidence {
            Evidence::TypedMethod {
                owner,
                definition_file,
                definition_line,
                ..
            }
            | Evidence::Override {
                owner,
                definition_file,
                definition_line,
                ..
            } => !tally.leaves_out(Some(owner), definition_file, *definition_line),
            Evidence::StatedAtSite | Evidence::Registered { .. } => true,
        });
        let (left_out, undecided) = tally.finish();
        Ok(CallersAbout {
            callers: found,
            left_out,
            undecided,
        })
    }

    /// Callers that reach an inherent method through its receiver's type.
    ///
    /// A site written `w.process(1)` records the receiver type `Widget`
    /// beside the member `process`, but nothing is ever installed in that
    /// member: inherent methods have no registration rows, so the join
    /// above finds nothing. A site whose receiver type names an owner
    /// joins that owner's member instead: the functions table stores the
    /// definition under a qualifier the receiver type addresses, checked
    /// with the same rule qualified queries already use.
    ///
    /// One row per site: a site the registration join already answered
    /// keeps its row, and several definitions matching one site still
    /// answer once. A site that states no receiver type joins nothing:
    /// member names alone over-match.
    async fn typed_member_callers(
        &self,
        member: &str,
        target: &str,
        manifest: &crate::database::resolution::RevisionPaths,
        answered: &[crate::database::resolution::IndirectCaller],
        git_sha: &str,
        tally: &mut crate::database::resolution::OverloadTally<'_>,
    ) -> Result<Vec<crate::database::resolution::IndirectCaller>> {
        use crate::database::resolution::{at_revision, Evidence, IndirectCaller};

        // The definitions the query addresses, owner-filtered the same way
        // the definition lookup filters them: a qualified query joins only
        // its owner's sites, a bare one joins every owner's.
        // A Rust receiver type is recorded without its arguments, so a call
        // on a `Slot<u16>` addresses `Slot<u8>::put` as well: where one of
        // them was picked, the others have to compete for the call.
        let target = match tally.picked() {
            Some(one) if one.file_path.ends_with(".rs") => member,
            _ => target,
        };
        let mut addressed = self.addressed_functions(target, git_sha, manifest).await?;
        addressed.retain(|func| func.qualifier.is_some());
        tally.define(&addressed);
        if addressed.is_empty() {
            return Ok(Vec::new());
        }

        let mut sites = at_revision(
            self.dispatch_site_store.find_by_data(member).await?,
            manifest,
            |s| (s.file_path.as_str(), s.git_file_hash.as_str()),
        );
        self.type_chained_receivers(&mut sites, manifest).await?;
        self.type_global_receivers(&mut sites, manifest).await?;

        // Sites the registration join already answered keep their row.
        type SiteKey = (String, String, u32, u64, String, String);
        let mut occupied: std::collections::HashSet<SiteKey> = answered
            .iter()
            .map(|caller| {
                (
                    caller.caller_name.clone(),
                    caller.site_file.clone(),
                    caller.site_line,
                    caller.site_byte_start,
                    caller.member.clone(),
                    caller.site_kind.clone(),
                )
            })
            .collect();

        // All rows carrying the member name, declarations included: the
        // virtual-ness check reads declaration rows a definition-only
        // lookup never returns, since `virtual` is usually spelled on the
        // in-class declaration while the definition sits in another file.
        let named = at_revision(
            self.function_store
                .find_all_by_name_unfiltered(member)
                .await?,
            manifest,
            |f| (f.file_path.as_str(), f.git_file_hash.as_str()),
        );
        // Every direct base edge at this revision. The two sides spell
        // classes differently (the child qualified, the base as written),
        // so per-step equality would miss, and the table holds one row per
        // edge: read once and walked in memory below.
        let bases = at_revision(self.base_class_store.get_all().await?, manifest, |r| {
            (r.file_path.as_str(), r.git_file_hash.as_str())
        });

        let mut found = Vec::new();
        let csharp = match sites.iter().any(|site| site.file_path.ends_with(".cs")) {
            true => self.csharp_types(manifest).await?,
            false => Default::default(),
        };
        let mut by_receiver = HashMap::new();
        for site in &sites {
            let Some(receiver_type) = site.receiver_type.as_deref() else {
                continue;
            };
            let key: SiteKey = (
                site.caller_name.clone(),
                site.file_path.clone(),
                site.line,
                site.byte_start,
                site.member.clone(),
                site.kind.as_str().to_string(),
            );
            if !occupied.insert(key.clone()) {
                continue;
            }
            // An overload set answers one member under one owner: match
            // the overload with the same argument count. Sites with no
            // count, and counts no overload has, fall back to the first
            // definition in the tree, so a default argument or a pack
            // still reaches.
            //
            // Compare each override against the overload the call would
            // statically reach: pick that reference from the definitions
            // the query is not about.
            if site.file_path.ends_with(".cs") {
                // Many calls of a common name are on few types.
                let reached = by_receiver
                    .entry((receiver_type, site.arity, site.receiver_form))
                    .or_insert_with(|| {
                        super::csharp::reached(site, receiver_type, &addressed, &named, &csharp)
                    });
                tally.count(reached.iter().map(|one| one.definition));
                found.extend(Self::csharp_callers(site, reached, tally));
                continue;
            }
            let matching: Vec<_> = Self::prefer_overload(
                addressed
                    .iter()
                    .filter(|func| {
                        func.qualifier.as_deref().is_some_and(|qualifier| {
                            crate::types::qualifier_matches_path(qualifier, receiver_type)
                        })
                    })
                    .collect(),
                site.arity,
                site.arg_types.as_deref(),
            );
            // A file-scope Python row proves its receiver at index
            // time, but the receiver may name a module and a class
            // sharing one dotted path (`pkg.K` is both module
            // pkg/K.py and a class K), and the row carries nothing
            // to break the tie. Where the join matches definitions
            // in more than one file, fail closed rather than
            // attribute the call to the wrong one. The strip opened
            // the same collision for member rows, so they share the
            // rule: those receivers are new answers, not predated
            // ones.
            let file_scope_py = site.caller_name.is_empty() && site.file_path.ends_with(".py");
            if file_scope_py
                && matching
                    .iter()
                    .map(|func| func.file_path.as_str())
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    > 1
            {
                continue;
            }
            // A constructor row names a class, never a module: the
            // row carries its proof kind, so only `file:class` rows
            // take this rule — a from-imported or module-read
            // `__init__` answers the free function it names. Keep only matches
            // in the class's own file, since a free function
            // elsewhere can share the spelling but never runs for a
            // construction. Where the class itself is not indexed,
            // the rule cannot locate it and stays out of the way.
            let mut matching = matching;
            if file_scope_py && site.target.as_deref() == Some("file:class") {
                if let Some((parent, leaf)) = receiver_type.rsplit_once('.') {
                    let mut class_files = std::collections::HashSet::new();
                    for class in self.find_types_git_aware(leaf, git_sha).await? {
                        if class.qualifier.as_deref() == Some(parent) {
                            class_files.insert(class.file_path);
                        }
                    }
                    if !class_files.is_empty() {
                        matching.retain(|func| class_files.contains(func.file_path.as_str()));
                        if matching.is_empty() {
                            continue;
                        }
                    }
                }
            }
            if matching.is_empty() && site.receiver_form != Some(ReceiverForm::Indirect) {
                continue;
            }
            // Whichever definition comes first in the tree, so the answer
            // does not change with the order rows come back in.
            matching
                .sort_by(|a, b| (&a.file_path, a.line_start).cmp(&(&b.file_path, b.line_start)));
            tally.count(matching.iter().copied());
            if !matching.is_empty() {
                let exemplar = tally.preferred(&matching).unwrap_or(matching[0]);
                found.push(IndirectCaller {
                    caller_name: site.caller_name.clone(),
                    site_file: site.file_path.clone(),
                    site_line: site.line,
                    site_byte_start: site.byte_start,
                    member: site.member.clone(),
                    site_kind: site.kind.as_str().to_string(),
                    evidence: Evidence::TypedMethod {
                        owner: exemplar
                            .qualifier
                            .clone()
                            .expect("typed join only keeps qualified definitions"),
                        definition_file: exemplar.file_path.clone(),
                        definition_line: exemplar.line_start,
                        definition_count: matching.len(),
                    },
                });
            }
            // A call through a pointer or a reference observes the dynamic
            // type, so where the statically reached method is virtual the
            // site also reaches the transitive override set. An object or
            // unproven receiver keeps the static answer above: no dynamic
            // type can show through it.
            if site.receiver_form != Some(ReceiverForm::Indirect) {
                continue;
            }
            // `matching` holds definitions only, so a declaration-only
            // overload never expands. Where more than one overload shape
            // remains, the site cannot pick one and the call keeps the
            // static answer.
            let Some(static_ref) = Self::statically_reached_definition(
                &named,
                &bases,
                receiver_type,
                site.arity,
                site.arg_types.as_deref(),
            ) else {
                continue;
            };
            if !Self::dispatch_is_virtual(&named, &bases, static_ref) {
                continue;
            }
            // Overrides of the overload the call reaches statically:
            // subclass definitions spelling the same parameters. The
            // answer lists each one separately, the way it lists the
            // static row.
            let mut overrides: Vec<&FunctionInfo> = addressed
                .iter()
                .filter(|func| {
                    func.qualifier.as_deref().is_some_and(|qualifier| {
                        !Self::class_spellings_match(qualifier, receiver_type)
                            && Self::is_transitive_subclass(&bases, receiver_type, qualifier)
                            && Self::overrides_signature(func, static_ref)
                    })
                })
                .collect();
            overrides
                .sort_by(|a, b| (&a.file_path, a.line_start).cmp(&(&b.file_path, b.line_start)));
            tally.count(overrides.iter().copied());
            // One row per override: the heading the query is about keeps
            // the row evidencing the definition it chose, the way the
            // static scoping below keeps the static row. The row carries
            // the statically reached owner with it, so the display can say
            // why the override answers instead of claiming a type match.
            type OverrideKey = (SiteKey, String, String, u32);
            let static_owner = static_ref
                .qualifier
                .clone()
                .expect("typed join only keeps qualified definitions");
            let mut override_done: std::collections::HashSet<OverrideKey> =
                std::collections::HashSet::new();
            for func in &overrides {
                let owner = func
                    .qualifier
                    .clone()
                    .expect("typed join only keeps qualified definitions");
                let definition_count = overrides
                    .iter()
                    .filter(|other| other.qualifier.as_deref() == Some(owner.as_str()))
                    .count();
                let override_key: OverrideKey = (
                    key.clone(),
                    owner.clone(),
                    func.file_path.clone(),
                    func.line_start,
                );
                if !override_done.insert(override_key) {
                    continue;
                }
                found.push(IndirectCaller {
                    caller_name: site.caller_name.clone(),
                    site_file: site.file_path.clone(),
                    site_line: site.line,
                    site_byte_start: site.byte_start,
                    member: site.member.clone(),
                    site_kind: site.kind.as_str().to_string(),
                    evidence: Evidence::Override {
                        owner,
                        definition_file: func.file_path.clone(),
                        definition_line: func.line_start,
                        definition_count,
                        static_owner: static_owner.clone(),
                    },
                });
            }
        }

        Ok(found)
    }

    /// Every definition a target names, the C# methods without a body
    /// included.
    async fn addressed_functions(
        &self,
        target: &str,
        git_sha: &str,
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Vec<FunctionInfo>> {
        let mut addressed = self.find_all_functions_git_aware(target, git_sha).await?;
        addressed.extend(
            self.csharp_declarations(target, manifest, &addressed)
                .await?,
        );
        Ok(addressed)
    }

    /// The C# methods a target names that have no body: a call on an
    /// interface is a call of the interface's method. One whose body is in
    /// `defined`, the other half of a partial method, is no second method.
    async fn csharp_declarations(
        &self,
        target: &str,
        manifest: &crate::database::resolution::RevisionPaths,
        defined: &[FunctionInfo],
    ) -> Result<Vec<FunctionInfo>> {
        let (member, owner) = crate::types::split_callee_edge(target);
        let mut declared = crate::database::resolution::at_revision(
            self.function_store
                .find_all_by_name_unfiltered(member)
                .await?,
            manifest,
            |f| (f.file_path.as_str(), f.git_file_hash.as_str()),
        );
        declared.retain(|function| {
            function.file_path.ends_with(".cs")
                && !crate::types::row_defines_the_function(&function.return_type, &function.body)
        });
        let declared = Self::declared_alone(declared, defined);
        Ok(Self::only_addressed_owner(declared, owner))
    }

    /// One row for the method a C# call names, and one for each that can
    /// stand in for it.
    fn csharp_callers(
        site: &crate::types::DispatchSite,
        reached: &[super::csharp::Reached],
        tally: &crate::database::resolution::OverloadTally<'_>,
    ) -> Vec<crate::database::resolution::IndirectCaller> {
        use crate::database::resolution::{Evidence, IndirectCaller};
        let count = |held: &Option<String>, owner: &Option<String>| {
            reached
                .iter()
                .filter(|other| {
                    other.stands_in_for == *held
                        && (held.is_none() || other.definition.qualifier == *owner)
                })
                .count()
        };
        // Several overloads that fit are one answer about one call: the one
        // asked about where it is among them.
        let named: Vec<&FunctionInfo> = reached
            .iter()
            .filter(|one| one.stands_in_for.is_none())
            .map(|one| one.definition)
            .collect();
        let answer = tally.preferred(&named).or(named.first().copied());
        let mut found: Vec<IndirectCaller> = Vec::new();
        for one in reached {
            let owner = one.definition.qualifier.clone().unwrap_or_default();
            let definition_file = one.definition.file_path.clone();
            let definition_line = one.definition.line_start;
            let definition_count = count(&one.stands_in_for, &one.definition.qualifier);
            let evidence = match &one.stands_in_for {
                None if !answer.is_some_and(|named| std::ptr::eq(named, one.definition)) => {
                    continue
                }
                None => Evidence::TypedMethod {
                    owner,
                    definition_file,
                    definition_line,
                    definition_count,
                },
                Some(held) => Evidence::Override {
                    owner,
                    definition_file,
                    definition_line,
                    definition_count,
                    static_owner: held.clone(),
                },
            };
            found.push(IndirectCaller {
                caller_name: site.caller_name.clone(),
                site_file: site.file_path.clone(),
                site_line: site.line,
                site_byte_start: site.byte_start,
                member: site.member.clone(),
                site_kind: site.kind.as_str().to_string(),
                evidence,
            });
        }
        found
    }

    /// Read what [`CSharpMethods::targets`] needs for these sites, in one
    /// query for all the names: a method calls dozens.
    async fn read_csharp_methods(
        &self,
        sites: &[crate::types::DispatchSite],
        manifest: &crate::database::resolution::RevisionPaths,
        known: &mut CSharpMethods,
    ) -> Result<()> {
        let mut names: Vec<String> = sites
            .iter()
            .filter(|site| site.file_path.ends_with(".cs") && site.receiver_type.is_some())
            .map(|site| site.member.clone())
            .filter(|name| !known.named.contains_key(name))
            .collect();
        names.sort();
        names.dedup();
        if names.is_empty() {
            return Ok(());
        }
        if known.types.is_none() {
            known.types = Some(self.csharp_types(manifest).await?);
        }
        let mut read = self.function_store.get_by_names(&names).await?;
        for name in names {
            let mut rows = crate::database::resolution::at_revision(
                read.remove(&name).unwrap_or_default(),
                manifest,
                |f| (f.file_path.as_str(), f.git_file_hash.as_str()),
            );
            rows.retain(|row| row.file_path.ends_with(".cs"));
            rows.sort_by(|a, b| (&a.file_path, a.line_start).cmp(&(&b.file_path, b.line_start)));
            let (mut methods, declared): (Vec<_>, Vec<_>) = rows.into_iter().partition(|row| {
                crate::types::row_defines_the_function(&row.return_type, &row.body)
            });
            methods.extend(Self::declared_alone(declared, &methods));
            known.named.insert(name, methods);
        }
        Ok(())
    }

    /// The methods without a body that have none elsewhere either: the half of
    /// a partial method that `defined` completes is no second method. An
    /// abstract overload beside one with a body is.
    fn declared_alone(
        mut declared: Vec<FunctionInfo>,
        defined: &[FunctionInfo],
    ) -> Vec<FunctionInfo> {
        declared.retain(|row| {
            row.qualifier.is_some()
                && !defined.iter().any(|other| {
                    other.qualifier == row.qualifier && super::csharp::same_parameters(other, row)
                })
        });
        declared
    }

    /// When every argument type is visible at a call site, match the
    /// exact function being called. If argument types are unknown,
    /// guess the called function, from among function overloads, by
    /// matching the number of arguments.
    fn prefer_overload<'a>(
        rows: Vec<&'a FunctionInfo>,
        arity: Option<u32>,
        arg_types: Option<&[String]>,
    ) -> Vec<&'a FunctionInfo> {
        let mut rows = rows;
        if let Some(wanted) = arity {
            let same_count: Vec<_> = rows
                .iter()
                .filter(|func| func.parameters.len() == wanted as usize)
                .copied()
                .collect();
            if !same_count.is_empty() {
                rows = same_count;
            }
        }
        if let Some(types) = arg_types {
            let same_signature: Vec<_> = rows
                .iter()
                .filter(|func| {
                    func.parameters.len() == types.len()
                        && func
                            .parameters
                            .iter()
                            .zip(types)
                            .all(|(param, wanted)| param.type_name == *wanted)
                })
                .copied()
                .collect();
            if !same_signature.is_empty() {
                rows = same_signature;
            }
        }
        rows
    }

    /// Whether the overload preference left a single shape: every row
    /// spells the same normalised parameter types with trailing
    /// qualifiers that compare equal. A const/plain pair, or same-count
    /// overloads an unproven argument cannot tell apart, leaves more than
    /// one shape; expanding from the tree-first row would follow an
    /// overload the call may not reach, so the site keeps the static
    /// answer instead. One row always agrees with itself.
    fn overload_shapes_agree(rows: &[&FunctionInfo]) -> bool {
        let Some((first, rest)) = rows.split_first() else {
            return false;
        };
        let wanted = crate::types::normalised_param_types(&first.parameters);
        rest.iter().all(|func| {
            crate::types::normalised_param_types(&func.parameters) == wanted
                && Self::same_method_qualifiers(func, first)
        })
    }

    /// The definition a call through the receiver would statically reach:
    /// the receiver's own rows for the member where it declares any,
    /// else the nearest ancestor's, each run through the overload
    /// preference the caller passes in. `None` where no class on the
    /// chain declares the member, so there is nothing to dispatch from,
    /// and where the preference leaves more than one shape at the first
    /// class declaring it, so the site cannot pick an overload.
    fn statically_reached_definition<'a>(
        named: &'a [FunctionInfo],
        bases: &[crate::types::BaseClass],
        receiver_type: &str,
        arity: Option<u32>,
        arg_types: Option<&[String]>,
    ) -> Option<&'a FunctionInfo> {
        let mut chain = vec![receiver_type.to_string()];
        chain.extend(Self::transitive_ancestors(bases, receiver_type));
        for class in chain {
            let rows: Vec<&FunctionInfo> = named
                .iter()
                .filter(|func| {
                    func.qualifier.as_deref().is_some_and(|qualifier| {
                        crate::types::qualifier_matches_path(qualifier, &class)
                    })
                })
                .collect();
            let mut rows = Self::prefer_overload(rows, arity, arg_types);
            if rows.is_empty() {
                continue;
            }
            // Where the preference leaves more than one shape, the site
            // cannot pick an overload, and an ancestor's row hides behind
            // this level's overloads: there is no static target to expand
            // from, so the call keeps the static answer.
            if !Self::overload_shapes_agree(&rows) {
                return None;
            }
            rows.sort_by(|a, b| (&a.file_path, a.line_start).cmp(&(&b.file_path, b.line_start)));
            return Some(rows[0]);
        }
        None
    }

    /// Whether two rows spell the same trailing qualifiers: both sides
    /// must spell them, so a null on either side never matches. Rows
    /// that predate the column read null, and so does a row whose
    /// declarator the extractor could not find; neither ever expands.
    fn same_method_qualifiers(first: &FunctionInfo, second: &FunctionInfo) -> bool {
        match (&first.method_qualifiers, &second.method_qualifiers) {
            (Some(first), Some(second)) => first == second,
            _ => false,
        }
    }

    /// Whether the statically reached method dispatches virtually: its own
    /// row spells it virtual, or an ancestor's row spells the same
    /// signature virtual. The name alone is not enough: an overload set
    /// can hold a virtual and a non-virtual side by side, and reaching
    /// the non-virtual one observes no dynamic type. The inheritance is
    /// derived here, at query time: storing it at extraction would leave
    /// a stale bit behind when only the base's file is re-read.
    ///
    /// The same signature means the same parameter types and the same
    /// trailing qualifiers: a `const` ancestor is not virtual for a call
    /// the static target reaches without it.
    fn dispatch_is_virtual(
        named: &[FunctionInfo],
        bases: &[crate::types::BaseClass],
        static_ref: &FunctionInfo,
    ) -> bool {
        if static_ref.is_virtual {
            return true;
        }
        let owner = static_ref.qualifier.as_deref().unwrap_or_default();
        let mut chain = vec![owner.to_string()];
        chain.extend(Self::transitive_ancestors(bases, owner));
        let wanted = crate::types::normalised_param_types(&static_ref.parameters);
        named.iter().any(|func| {
            func.is_virtual
                && crate::types::normalised_param_types(&func.parameters) == wanted
                && Self::same_method_qualifiers(func, static_ref)
                && func.qualifier.as_deref().is_some_and(|qualifier| {
                    chain
                        .iter()
                        .any(|class| crate::types::qualifier_matches_path(qualifier, class))
                })
        })
    }

    /// Whether an addressed definition overrides the statically reached
    /// one: the same normalised parameter types and the same trailing
    /// qualifiers. An overload with a different shape hides rather than
    /// overrides, so it never joins -- and whether it does depends only
    /// on the two definitions, never on what the call site proves. A
    /// top-level `const` on a by-value parameter is not part of the
    /// shape, so it still overrides; a `const` method qualifier is, so
    /// it hides instead. Both sides must spell their qualifiers: a null
    /// on either side hides too, so rows predating the column keep the
    /// static answer.
    fn overrides_signature(func: &FunctionInfo, static_ref: &FunctionInfo) -> bool {
        crate::types::normalised_param_types(&func.parameters)
            == crate::types::normalised_param_types(&static_ref.parameters)
            && Self::same_method_qualifiers(func, static_ref)
    }

    /// Whether two class spellings name the same class: the qualified
    /// rule both ways, so a base written bare meets a qualifier written
    /// with its namespaces (`Base` meets `ns::Base`). Suffix-only, so
    /// `XBase` never meets `Base`.
    fn class_spellings_match(first: &str, second: &str) -> bool {
        crate::types::qualifier_matches_path(first, second)
            || crate::types::qualifier_matches_path(second, first)
    }

    /// Every ancestor of the class, nearest first, walking the recorded
    /// direct bases transitively. Spellings meet loosely: the child is
    /// stored qualified while a base reads as written.
    fn transitive_ancestors(bases: &[crate::types::BaseClass], class: &str) -> Vec<String> {
        let mut ancestors = Vec::new();
        let mut seen = std::collections::HashSet::new();
        seen.insert(class.to_string());
        let mut stack = vec![class.to_string()];
        while let Some(current) = stack.pop() {
            for row in bases
                .iter()
                .filter(|row| Self::class_spellings_match(&row.child, &current))
            {
                if seen.insert(row.base.clone()) {
                    ancestors.push(row.base.clone());
                    stack.push(row.base.clone());
                }
            }
        }
        ancestors
    }

    /// Whether `class` is a transitive subclass of `receiver`, walking the
    /// recorded direct bases down. The receiver itself is not its own
    /// subclass: its rows answer statically above.
    fn is_transitive_subclass(
        bases: &[crate::types::BaseClass],
        receiver: &str,
        class: &str,
    ) -> bool {
        let mut seen = std::collections::HashSet::new();
        seen.insert(receiver.to_string());
        let mut stack = vec![receiver.to_string()];
        while let Some(current) = stack.pop() {
            for row in bases
                .iter()
                .filter(|row| Self::class_spellings_match(&row.base, &current))
            {
                if Self::class_spellings_match(&row.child, class) {
                    return true;
                }
                if seen.insert(row.child.clone()) {
                    stack.push(row.child.clone());
                }
            }
        }
        false
    }

    /// The definitions a typed site reaches through its receiver's type.
    ///
    /// The forward half of the typed-member join: a site whose receiver
    /// type names an owner reaches that owner's member, even where no
    /// registration row installs anything in it. The candidate fetch and
    /// the owner check run the same rule from the site's member and
    /// receiver type instead of from a queried name. A site stating no
    /// receiver type never reaches here, since member names alone
    /// over-match.
    async fn typed_method_targets(
        &self,
        member: &str,
        receiver_type: &str,
        git_sha: &str,
        cache: &mut std::collections::HashMap<(String, String), Vec<String>>,
    ) -> Result<Vec<String>> {
        let key = (member.to_string(), receiver_type.to_string());
        if let Some(known) = cache.get(&key) {
            return Ok(known.clone());
        }
        let mut joined: Vec<String> = self
            .find_all_functions_git_aware(member, git_sha)
            .await?
            .iter()
            .filter(|func| {
                func.qualifier.as_deref().is_some_and(|qualifier| {
                    crate::types::qualifier_matches_path(qualifier, receiver_type)
                })
            })
            .map(|func| {
                format!(
                    "{}::{}",
                    func.qualifier.as_deref().unwrap_or_default(),
                    member
                )
            })
            .collect();
        joined.sort();
        joined.dedup();
        cache.insert(key, joined.clone());
        Ok(joined)
    }

    /// Finish typing the receivers the analyzer could only half-type.
    ///
    /// A site written `file->f_op->read()` stored the type of `file` and the
    /// field `f_op`. What `f_op` is declared as lives with struct file, in a
    /// header the analyzer was not looking at, so the last hop happens here,
    /// where the whole tree's types are available.
    /// Type a receiver that names a file-scope variable declared elsewhere.
    ///
    /// `ppc_md.memory_block_size()` is written in a file that includes
    /// machdep.h rather than containing it, so the analyzer sees a plain name
    /// it cannot type. The declaration is in the index; the join happens here.
    ///
    /// A name declared with two different aggregates at one revision is left
    /// alone: filing a site under the wrong type joins it with the wrong
    /// registrations, which is worse than admitting the type is unknown.
    async fn type_global_receivers(
        &self,
        sites: &mut [crate::types::DispatchSite],
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<()> {
        let mut resolved: std::collections::HashMap<String, Option<String>> =
            std::collections::HashMap::new();

        for site in sites.iter_mut() {
            // C# has no file-scope variables, and its receivers are finished.
            if site.receiver_type.is_some()
                || site.receiver_base_type.is_some()
                || site.file_path.ends_with(".cs")
            {
                continue;
            }
            let Some(receiver) = site.receiver_expr.as_deref() else {
                continue;
            };
            let receiver = receiver.trim();
            if receiver.is_empty()
                || !receiver.chars().all(|c| c.is_alphanumeric() || c == '_')
                || receiver.chars().next().is_some_and(|c| c.is_numeric())
            {
                continue;
            }

            let type_name = match resolved.get(receiver) {
                Some(known) => known.clone(),
                None => {
                    let declarations = crate::database::resolution::at_revision(
                        self.global_store.find_by_name(receiver).await?,
                        manifest,
                        |global| (global.file_path.as_str(), global.git_file_hash.as_str()),
                    );
                    let mut types: Vec<String> = declarations
                        .into_iter()
                        .map(|global| global.type_name)
                        .collect();
                    types.sort();
                    types.dedup();
                    let answer = match types.len() {
                        1 => types.pop(),
                        _ => None,
                    };
                    resolved.insert(receiver.to_string(), answer.clone());
                    answer
                }
            };

            site.receiver_type = type_name;
        }

        Ok(())
    }

    async fn type_chained_receivers(
        &self,
        sites: &mut [crate::types::DispatchSite],
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<()> {
        let mut resolved: std::collections::HashMap<(String, String), Option<String>> =
            std::collections::HashMap::new();

        if sites.iter().any(|site| site.file_path.ends_with(".cs")) {
            let mut types = self.csharp_types(manifest).await?;
            let called = types.methods_called_by(sites);
            types.add_methods(crate::database::resolution::at_revision(
                self.function_store.signatures_by_names(&called).await?,
                manifest,
                |f| (f.file_path.as_str(), f.git_file_hash.as_str()),
            ));
            for site in sites.iter_mut() {
                if site.file_path.ends_with(".cs") {
                    site.receiver_type = types.receiver(site);
                }
            }
        }

        for site in sites.iter_mut() {
            if site.receiver_type.is_some() || site.file_path.ends_with(".cs") {
                continue;
            }
            let (Some(base), Some(field)) = (
                site.receiver_base_type.as_deref(),
                site.receiver_field.as_deref(),
            ) else {
                continue;
            };

            let key = (base.to_string(), field.to_string());
            let field_type = match resolved.get(&key) {
                Some(known) => known.clone(),
                None => {
                    // Walk the path one field at a time: `display->parent->dsb`
                    // needs the type of `parent` before the type of `dsb`.
                    let mut current = Some(base.to_string());
                    for step in field.split('.') {
                        let Some(container_name) = current.take() else {
                            break;
                        };
                        current = self
                            .field_aggregate(&container_name, step, manifest)
                            .await?;
                    }

                    resolved.insert(key, current.clone());
                    current
                }
            };

            site.receiver_type = field_type;
        }

        Ok(())
    }

    /// The C# types of a revision and what they derive from.
    async fn csharp_types(
        &self,
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<super::csharp::Types> {
        let rows = self.type_store.get_metadata(Some("file_path LIKE '%.cs'"));
        let mut types = super::csharp::Types::new(crate::database::resolution::at_revision(
            rows.await?,
            manifest,
            |t| (t.file_path.as_str(), t.git_file_hash.as_str()),
        ));
        types.add_bases(crate::database::resolution::at_revision(
            self.base_class_store.get_all().await?,
            manifest,
            |r| (r.file_path.as_str(), r.git_file_hash.as_str()),
        ));
        Ok(types)
    }

    /// Calls of a C# member of this name whose receiver no file types.
    ///
    /// `var order = Outside.Get(); order.Submit();` says nothing about `order` that
    /// this index can read, so the call is in no caller list. It may well be
    /// a call of the method asked about: an answer that leaves it out has to
    /// say so.
    ///
    /// An extension method is called on whatever converts to the type it
    /// extends. A call on a type the index holds no such method for may
    /// therefore be one of it too.
    pub async fn find_untyped_csharp_calls(
        &self,
        target: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::DispatchSite>> {
        let (member, _) = crate::types::split_callee_edge(target);
        let manifest = self.git_manifest_cached(git_sha).await?;
        let mut sites = crate::database::resolution::at_revision(
            self.dispatch_site_store.find_by_data(member).await?,
            &manifest,
            |s| (s.file_path.as_str(), s.git_file_hash.as_str()),
        );
        sites.retain(|site| site.file_path.ends_with(".cs") && site.member == member);
        self.type_chained_receivers(&mut sites, &manifest).await?;
        if sites.is_empty() {
            return Ok(sites);
        }
        let named = self.find_all_functions_git_aware(member, git_sha).await?;
        let addressed = self.find_all_functions_git_aware(target, git_sha).await?;
        let types = self.csharp_types(&manifest).await?;
        let mut by_receiver: HashMap<String, bool> = HashMap::new();
        sites.retain(|site| match site.receiver_type.as_deref() {
            None => true,
            Some(receiver) => match by_receiver.get(receiver) {
                Some(may) => *may,
                None => {
                    let may = super::csharp::may_reach(receiver, &addressed, &named, &types);
                    by_receiver.insert(receiver.to_string(), may);
                    may
                }
            },
        });
        sites.sort_by(|a, b| {
            (&a.file_path, a.line, a.byte_start).cmp(&(&b.file_path, b.line, b.byte_start))
        });
        Ok(sites)
    }

    /// The `::` spelling of a C# name asked for with dots, `Window.OnOpen`,
    /// where the index holds nothing under the name as it was asked.
    pub async fn csharp_spelling(&self, name: &str, git_sha: &str) -> Result<Option<String>> {
        let is_path = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '~');
        if !name.contains('.') || !name.chars().all(is_path) {
            return Ok(None);
        }
        let spelled = name.replace('.', "::");
        if crate::types::split_callee_edge(&spelled).1.is_none()
            || !self
                .find_all_functions_git_aware(name, git_sha)
                .await?
                .is_empty()
        {
            return Ok(None);
        }
        let manifest = self.git_manifest_cached(git_sha).await?;
        let known = self
            .find_all_functions_git_aware(&spelled, git_sha)
            .await?
            .iter()
            .any(|function| function.file_path.ends_with(".cs"))
            || self.csharp_types(&manifest).await?.has(&spelled);
        Ok(known.then_some(spelled))
    }

    /// The type that has a field or a property of this name, for a C# name
    /// with an owner.
    pub async fn csharp_owner_of_data(&self, name: &str, git_sha: &str) -> Result<Option<String>> {
        if crate::types::split_callee_edge(name).1.is_none() {
            return Ok(None);
        }
        let manifest = self.git_manifest_cached(git_sha).await?;
        let types = self.csharp_types(&manifest).await?;
        Ok(types.owner_of_data(name).map(str::to_string))
    }

    /// Calls written in a C# function that reach no definition in the index:
    /// a library's method, or a receiver whose type no file states.
    pub async fn find_unplaced_csharp_calls(
        &self,
        caller: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::DispatchSite>> {
        let manifest = self.git_manifest_cached(git_sha).await?;
        let mut sites = self.dispatch_sites_in(caller, git_sha, &manifest).await?;
        sites.retain(|site| site.file_path.ends_with(".cs"));
        if sites.is_empty() {
            return Ok(sites);
        }
        let placed = self
            .resolve_dispatches_in(&[caller.to_string()], git_sha)
            .await?;
        let placed: std::collections::HashSet<(&str, u32, &str, &str)> = placed
            .values()
            .flatten()
            .map(|site| {
                (
                    site.file_path.as_str(),
                    site.line,
                    site.receiver_expr.as_str(),
                    site.member.as_str(),
                )
            })
            .collect();
        sites.retain(|site| {
            !placed.contains(&(
                site.file_path.as_str(),
                site.line,
                site.receiver_expr.as_deref().unwrap_or_default(),
                site.member.as_str(),
            ))
        });
        sites.sort_by(|a, b| {
            (&a.file_path, a.line, a.byte_start).cmp(&(&b.file_path, b.line, b.byte_start))
        });
        Ok(sites)
    }

    /// Dispatch sites that go through the named data.
    pub async fn find_dispatch_sites_by_data(
        &self,
        name: &str,
    ) -> Result<Vec<crate::types::DispatchSite>> {
        self.dispatch_site_store.find_by_data(name).await
    }

    /// Dispatch sites inside the named function.
    pub async fn find_dispatch_sites_by_caller(
        &self,
        caller_name: &str,
    ) -> Result<Vec<crate::types::DispatchSite>> {
        self.dispatch_site_store.find_by_caller(caller_name).await
    }

    /// The object-like macros in a batch of extracted functions.
    ///
    /// A macro reaches the database as a function with no return type; an
    /// object-like one also has no parameters, and its body is the whole
    /// `#define`. The expansion is what follows the name — the alias or the
    /// attribute — and is the only part a declaration needs.
    fn object_macros_among(
        functions: &[FunctionInfo],
    ) -> Vec<crate::database::object_macros::ObjectMacro> {
        functions
            .iter()
            .filter(|f| f.return_type.is_empty() && f.parameters.is_empty())
            .filter_map(|f| {
                let directive = f.body.trim_start().strip_prefix('#')?.trim_start();
                if !directive.starts_with("define") {
                    return None;
                }
                let expansion = f.body.split_once(&f.name).map(|(_, rest)| rest.trim())?;
                Some(crate::database::object_macros::ObjectMacro {
                    name: f.name.clone(),
                    expansion: expansion.to_string(),
                    file_path: f.file_path.clone(),
                    git_file_hash: f.git_file_hash.clone(),
                    guard: f.guard.clone().unwrap_or_default(),
                })
            })
            .collect()
    }

    pub async fn insert_functions(&self, functions: Vec<FunctionInfo>) -> Result<()> {
        // Extract (symbol_name, filename) pairs for symbol_filename table
        let symbol_filename_pairs: Vec<(String, String)> = functions
            .iter()
            .map(|f| (f.name.clone(), f.file_path.clone()))
            .collect();
        let object_macros = Self::object_macros_among(&functions);

        self.store_functions(functions, false).await?;
        self.object_macro_store.insert_batch(object_macros).await?;

        // Insert into symbol_filename table
        self.symbol_filename_store
            .insert_batch(symbol_filename_pairs)
            .await?;

        Ok(())
    }

    // --- Workdir overlay helpers ---
    //
    // Two mechanisms, not one. `candidate_state` answers for a single named
    // file with a stat and, on a mismatch, a hash, which is what a
    // name-keyed answer runs on. The `workdir_*` helpers below it still consult a full
    // `WorkdirIndex`, built by walking every tracked file, for the queries a
    // name cannot bound in advance (regex, grep, callers) and for the
    // on-miss fallback (a symbol with no row at all). `ensure_workdir_index_built`
    // is what makes that walk lazy: the first of these helpers actually
    // consulted in a process builds it, once, instead of every command
    // building it whether asked for or not — and keeps it current across
    // the top-level commands of one REPL session rather than
    // freezing it at whatever the working tree held on that first build.

    /// Build the working-copy overlay for `git_sha` if nothing has this
    /// process yet, unless it is unusable for it (see
    /// `workdir_overlay_usable`); refresh it, at most once per top-level
    /// command (see `workdir_command_generation`'s doc comment), if it
    /// already exists. Read it through `with_workdir`.
    ///
    /// A naive "refresh whenever asked" is wrong here: a single `func`
    /// command calls both `get_function_callees_git_aware` and
    /// `get_function_callers_git_aware`, each of which reaches this through
    /// its own `workdir_find_*` helper, so an unconditional refresh would
    /// walk the tracked-file set twice for one command instead of once —
    /// measured while building this patch: 266,533 statx for `help; func
    /// alloc_super; help` against ~131,489 for a single build, because the
    /// second call inside the same `func` command refreshed instead of
    /// reusing. Gating on the command generation fixes that: every call
    /// within one command sees the same generation and reuses; the first
    /// call in the *next* command sees a new one and refreshes through
    /// `build_incremental`'s own cache (HEAD SHA plus per-file mtime/size,
    /// the mechanism `test_incremental_reuses_cache` in workdir.rs covers
    /// directly) — a stat of each tracked file, not a re-read or a re-parse
    /// of the ones that have not changed. A command that never touches this
    /// path (`help` on its own) still never pays either cost.
    fn ensure_workdir_index_built(&self, git_sha: &str) {
        if !self.workdir_overlay_usable(git_sha) {
            return;
        }
        let key = (
            self.workdir_command_generation.load(Ordering::Relaxed),
            git_sha.to_string(),
        );
        let (built, refreshing) = {
            let slot = self.workdir_index.read().unwrap();
            if slot.built_for.as_ref() == Some(&key) {
                return;
            }
            // Paths are relative to the commit an overlay was built at, so
            // only an overlay from `git_sha` may seed the incremental build.
            let prev = slot.index.as_ref().filter(|w| w.built_at(git_sha));
            (
                WorkdirIndex::build_incremental(Path::new(&self.git_repo_path), prev),
                prev.is_some(),
            )
        };
        let built = match built {
            Ok(workdir) => {
                tracing::info!(
                    "workdir: {} overlay: {} dirty, {} deleted, {} functions, {} types",
                    if refreshing {
                        "refreshed"
                    } else {
                        "built on demand"
                    },
                    workdir.dirty_file_count(),
                    workdir.deleted_file_count(),
                    workdir.function_count(),
                    workdir.type_count(),
                );
                Some(workdir)
            }
            Err(e) => {
                tracing::info!("workdir: could not build overlay: {e}");
                None
            }
        };
        let mut slot = self.workdir_index.write().unwrap();
        slot.built_for = Some(key);
        Self::install_workdir(&mut slot, built);
    }

    /// Install `index`, keeping the stamp when it overlays the same paths at
    /// the same commit, so manifests cached against it survive a refresh
    /// that found nothing changed.
    fn install_workdir(slot: &mut Workdir, index: Option<WorkdirIndex>) {
        let unchanged = match (&slot.index, &index) {
            (Some(old), Some(new)) => {
                old.head_sha() == new.head_sha()
                    && old.dirty_file_paths() == new.dirty_file_paths()
                    && old.deleted_file_paths() == new.deleted_file_paths()
            }
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            slot.stamp += 1;
        }
        slot.index = index;
    }

    /// Run `f` against the overlay and its stamp when it may answer for
    /// `git_sha`: not git-only, `git_sha` checked out, and the overlay built
    /// at `git_sha`. Otherwise return `R::default()`. Never builds.
    fn read_workdir<R: Default>(
        &self,
        git_sha: &str,
        f: impl FnOnce(&WorkdirIndex, u64) -> R,
    ) -> R {
        if !self.workdir_overlay_usable(git_sha) {
            return R::default();
        }
        let slot = self.workdir_index.read().unwrap();
        match &slot.index {
            Some(w) if w.built_at(git_sha) => f(w, slot.stamp),
            _ => R::default(),
        }
    }

    /// Build or refresh the overlay if due, then run `f` against it (see
    /// `read_workdir`).
    ///
    /// The default is "the overlay has nothing to say", never "the overlay
    /// says no": every caller treats it as a miss and falls through to the
    /// indexed rows (`None` callees, empty match and deletion sets).
    fn with_workdir<R: Default>(&self, git_sha: &str, f: impl FnOnce(&WorkdirIndex) -> R) -> R {
        self.ensure_workdir_index_built(git_sha);
        self.read_workdir(git_sha, |w, _| f(w))
    }

    /// Look up a function in the workdir overlay (if set).
    fn workdir_find_function(&self, name: &str, git_sha: &str) -> Option<FunctionInfo> {
        self.with_workdir(git_sha, |w| w.find_function(name).cloned())
    }

    /// Look up all functions matching a name in the workdir overlay.
    fn workdir_find_all_functions(&self, name: &str, git_sha: &str) -> Vec<FunctionInfo> {
        self.with_workdir(git_sha, |w| {
            w.find_all_functions(name).into_iter().cloned().collect()
        })
    }

    /// Find callers in the workdir overlay.
    fn workdir_find_callers(&self, name: &str, git_sha: &str) -> Vec<FunctionInfo> {
        self.with_workdir(git_sha, |w| {
            w.find_callers(name).into_iter().cloned().collect()
        })
    }

    /// Find callees in the workdir overlay.
    fn workdir_find_callees(&self, name: &str, git_sha: &str) -> Option<Vec<String>> {
        self.with_workdir(git_sha, |w| w.find_callees(name))
    }

    /// Query-time macro traversal (`macro_via`) reaches through these: the
    /// overlay's callers and rows by name, macros by file, and the repo path
    /// for blob reads.
    pub(crate) fn overlay_callers_of(&self, name: &str, git_sha: &str) -> Vec<FunctionInfo> {
        self.workdir_find_callers(name, git_sha)
    }

    pub(crate) fn overlay_rows_named(&self, name: &str, git_sha: &str) -> Vec<FunctionInfo> {
        self.workdir_find_all_functions(name, git_sha)
    }

    pub(crate) fn overlay_macros_in_file(
        &self,
        file_path: &str,
        git_sha: &str,
    ) -> Vec<FunctionInfo> {
        self.with_workdir(git_sha, |w| {
            w.file_macros(file_path).into_iter().cloned().collect()
        })
    }

    pub(crate) fn overlay_dirty_files(&self, git_sha: &str) -> Vec<String> {
        self.with_workdir(git_sha, WorkdirIndex::dirty_files)
    }

    pub(crate) fn repo_path(&self) -> &str {
        &self.git_repo_path
    }

    pub(crate) async fn macro_candidates(&self, names: &[String]) -> Result<Vec<FunctionInfo>> {
        self.function_store.macro_candidates_by_names(names).await
    }

    pub(crate) async fn argument_rows_for_callee(
        &self,
        callee: &str,
    ) -> Result<Vec<crate::types::ArgumentFunction>> {
        self.argument_function_store.find_by_callee(callee).await
    }

    pub(crate) async fn argument_rows_for_target(
        &self,
        target: &str,
    ) -> Result<Vec<crate::types::ArgumentFunction>> {
        self.argument_function_store.find_by_target(target).await
    }

    pub(crate) async fn dispatch_sites_for_caller(
        &self,
        caller: &str,
    ) -> Result<Vec<crate::types::DispatchSite>> {
        self.dispatch_site_store.find_by_caller(caller).await
    }

    /// Take matches and overlaid paths (modified or deleted) from the same overlay.
    fn search_workdir<T: Clone>(
        &self,
        git_sha: &str,
        search: impl FnOnce(&WorkdirIndex) -> Vec<&T>,
    ) -> (Vec<T>, HashSet<String>) {
        self.with_workdir(git_sha, |w| {
            (search(w).into_iter().cloned().collect(), w.overlaid_paths())
        })
    }

    fn merge_search_results<T>(
        mut local: Vec<T>,
        overlaid: &HashSet<String>,
        indexed: Vec<T>,
        path: impl Fn(&T) -> &str,
    ) -> Vec<T> {
        local.extend(
            indexed
                .into_iter()
                .filter(|row| !overlaid.contains(path(row))),
        );
        local
    }

    fn workdir_dirty_count(&self, git_sha: &str) -> usize {
        self.with_workdir(git_sha, |w| w.dirty_file_count())
    }

    /// What one candidate file — a path a query already named, with the blob
    /// hash its row (or the tree) says belongs there — currently holds. The
    /// primitive a common query runs on: a stat, and only on a
    /// mismatch a hash, of the handful of files a name-keyed lookup touches,
    /// never a walk of the tree the query did not ask about. `git_sha` gates
    /// it on `is_checked_out`: comparing the working copy against a blob
    /// from a revision it does not represent would answer for the wrong one.
    fn candidate_state(
        &self,
        file_path: &str,
        expected_hash: &str,
        git_sha: &str,
    ) -> CandidateFile {
        if !self.workdir_overlay_usable(git_sha) {
            return CandidateFile::Indexed;
        }
        let root = Path::new(&self.git_repo_path);
        if crate::worktree::has_symlink_parent(root, Path::new(file_path)) {
            return CandidateFile::Deleted;
        }
        let abs_path = root.join(file_path);
        match self.working_copy.compare(&abs_path, expected_hash) {
            Ok(WorkingCopy::Same) => CandidateFile::Indexed,
            Ok(WorkingCopy::Different) => CandidateFile::Edited,
            Ok(WorkingCopy::Absent) => CandidateFile::Deleted,
            Err(e) => {
                // A stat that fails for a reason other than "not found" (a
                // permission error, say) is not evidence the file changed;
                // trust the row rather than manufacture an edit or a
                // deletion from an I/O error.
                tracing::debug!("workdir: could not stat {file_path}: {e}");
                CandidateFile::Indexed
            }
        }
    }

    /// Read and parse one file from the working copy, hashed the same way a
    /// row's `git_file_hash` is — a git blob id, not the workdir index's
    /// internal blake3 — so the result is indistinguishable from a row to
    /// whatever compares it against one.
    fn reparse_file(&self, file_path: &str) -> Option<crate::treesitter_analyzer::FileAnalysis> {
        let abs_path = Path::new(&self.git_repo_path).join(file_path);
        let bytes = std::fs::read(&abs_path).ok()?;
        let hash = crate::worktree::blob_id(&bytes);
        let mut analyzer = TreeSitterAnalyzer::new().ok()?;
        let source_root = Some(Path::new(&self.git_repo_path));
        match analyzer.analyze_source_with_metadata(
            &String::from_utf8_lossy(&bytes),
            Path::new(file_path),
            &hash,
            source_root,
        ) {
            Ok(analysis) => Some(analysis),
            Err(e) => {
                tracing::info!("workdir: failed to re-parse {file_path}: {e}");
                None
            }
        }
    }

    /// The functions and macros named `name` in one edited candidate file —
    /// the answer for `CandidateFile::Edited`, without building an index over
    /// anything the query did not name.
    fn reparse_functions(&self, file_path: &str, name: &str) -> Vec<FunctionInfo> {
        let Some(analysis) = self.reparse_file(file_path) else {
            return Vec::new();
        };
        analysis
            .functions
            .into_iter()
            .chain(analysis.macros)
            .filter(|f| f.name.eq_ignore_ascii_case(name))
            .collect()
    }

    /// The answer when the requested revision cannot be mapped onto the files
    /// a symbol lives in: the paths do not exist at that revision, the
    /// revision itself does not resolve, or no row carries the content the
    /// revision holds.
    ///
    /// All three say the same thing — the index cannot show the symbol is in
    /// the tree that was named — so all three answer that it is not there.
    /// Where its rows do live is logged, from the revisions the index recorded
    /// for their content.
    async fn function_not_at_revision(
        &self,
        name: &str,
        git_sha: &str,
        why: Absent,
    ) -> Result<Option<FunctionInfo>> {
        // On-miss scan: a symbol that exists only in an edited file has no
        // row in the index and no candidate path from symbol_filename. The
        // eager overlay already answers this before the manifest is built, but
        // an absence after the manifest has to answer it too, or an edit
        // would be invisible once the overlay is no longer built eagerly. Scan the overlay here — 197,179 stat calls become a
        // lookup in a HashMap that is already in memory, ~0.01ms for the four
        // files a typical query touches against 1.10s for the scan it replaces.
        if let Some(func) = self.workdir_find_function(name, git_sha) {
            let dirty = self.workdir_dirty_count(git_sha);
            tracing::info!(
                "function '{name}' is not in the index at {git_sha}: {}; but {dirty} dirty file(s) have it — answering from the working tree",
                why.reason()
            );
            return Ok(Some(func));
        }
        self.log_absent_function(name, git_sha, why).await;
        Ok(None)
    }

    /// The same, for a lookup that returns every match rather than one.
    async fn functions_not_at_revision(
        &self,
        name: &str,
        git_sha: &str,
        why: Absent,
    ) -> Result<Vec<FunctionInfo>> {
        let workdir_matches = self.workdir_find_all_functions(name, git_sha);
        if !workdir_matches.is_empty() {
            let dirty = self.workdir_dirty_count(git_sha);
            tracing::info!(
                "function '{name}' is not in the index at {git_sha}: {}; but {dirty} dirty file(s) have {} match(es) — answering from the working tree",
                why.reason(),
                workdir_matches.len()
            );
            return Ok(self.filter_implementations_only(workdir_matches));
        }
        self.log_absent_function(name, git_sha, why).await;
        Ok(Vec::new())
    }

    /// Report a function absent at a revision, naming the revisions its rows
    /// were indexed at, or the files they came from when the index recorded no
    /// revision for their content.
    async fn log_absent_function(&self, name: &str, git_sha: &str, why: Absent) {
        let elsewhere = match self.symbol_revisions(name).await {
            Ok((revisions, branches)) if !revisions.is_empty() => {
                describe_revisions(&revisions, &branches)
            }
            Ok(_) => match self.function_store.find_all_by_name_unfiltered(name).await {
                Ok(rows) => describe_files(
                    &rows
                        .into_iter()
                        .map(|r| (r.file_path, r.git_file_hash))
                        .collect::<Vec<_>>(),
                ),
                Err(e) => format!("the index could not say where it is: {e}"),
            },
            Err(e) => format!("the index could not say where it is: {e}"),
        };
        log_absence("function", name, git_sha, why, &elsewhere);
    }

    /// The same for a symbol whose rows are not in the functions table. The
    /// row is read to describe where its content lives, never to answer with.
    async fn log_absent_symbol(
        &self,
        kind: &str,
        name: &str,
        git_sha: &str,
        why: Absent,
        place: Option<(String, String)>,
    ) {
        let Some((path, hash)) = place else {
            log_absence(kind, name, git_sha, why, "the index has no row for it");
            return;
        };
        let elsewhere = match self.where_hash_lives(&hash).await {
            Ok((revisions, branches)) if !revisions.is_empty() => {
                describe_revisions(&revisions, &branches)
            }
            Ok(_) => describe_files(&[(path, hash)]),
            Err(e) => format!("the index could not say where it is: {e}"),
        };
        log_absence(kind, name, git_sha, why, &elsewhere);
    }

    /// Whether the repository can resolve a revision at all.
    fn revision_resolves(&self, git_sha: &str) -> bool {
        match gix::discover(&self.git_repo_path) {
            Ok(repo) => crate::git::resolve_to_commit(&repo, git_sha).is_ok(),
            Err(_) => false,
        }
    }

    /// Which absence it is when no path resolved. `resolve_git_file_hashes`
    /// answers with an empty map both for a path that is not in the tree and
    /// for a git failure, so ask the repository which one happened. Only
    /// reached on the absence path, so the extra `gix::discover` is not on any
    /// answer's way.
    fn why_nothing_resolved(&self, git_sha: &str) -> Absent {
        if self.revision_resolves(git_sha) {
            Absent::PathsNotInTree
        } else {
            Absent::RevisionUnknown
        }
    }

    /// The revisions and branches that hold one file blob.
    async fn where_hash_lives(
        &self,
        hash: &str,
    ) -> Result<(
        Vec<String>,
        Vec<crate::database::branches::IndexedBranchInfo>,
    )> {
        let revisions = self.revisions_for_file_hash(hash).await?;
        let branches = self.branches_for_file_hash(hash).await?;
        Ok((revisions, branches))
    }

    /// Find a function by name without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return outdated versions.
    /// For normal operations, use `find_function_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns the "best match" from all indexed versions without considering git history.
    /// Prefers .c over .h files, implementations over declarations, but may not match
    /// the version currently in your working directory.
    pub async fn find_function(&self, name: &str) -> Result<Option<FunctionInfo>> {
        // Get all functions with this name and select the best one (prefers .c over .h, implementations over declarations)
        let all_matches = self
            .function_store
            .find_all_by_name_unfiltered(name)
            .await?;
        if all_matches.is_empty() {
            return Ok(None);
        }

        // Use the same smart selection logic as git-aware lookups
        let best_match = self.select_best_function_match(all_matches);
        Ok(Some(best_match))
    }

    pub async fn find_function_git_aware(
        &self,
        name: &str,
        git_sha: &str,
    ) -> Result<Option<FunctionInfo>> {
        let git_manifest = self.git_manifest_cached(git_sha).await?;
        self.find_function_with_manifest(name, &git_manifest).await
    }

    /// Find a function by name, and say which other definitions were set aside.
    ///
    /// For a command that must answer about one definition. `callers` and
    /// `callchain` start from a single function and cannot report every
    /// definition the way a callee query does, so they report the choice.
    pub async fn find_function_git_aware_reporting(
        &self,
        name: &str,
        git_sha: &str,
        context: crate::domain::Context,
    ) -> Result<Resolution> {
        let git_manifest = self.git_manifest_cached(git_sha).await?;
        self.find_function_with_manifest_reporting(name, &git_manifest, context)
            .await
    }

    /// Read what a call-graph query asks about: a name, or one definition of
    /// it as `name@file:line`.
    ///
    /// Overloads share their name and their owner, so no spelling of the name
    /// tells them apart; the place does. A place that names no single
    /// definition of the name is no answer, and the candidates say where the
    /// definitions are.
    pub async fn ask_function(
        &self,
        asked: &str,
        git_sha: &str,
        context: crate::domain::Context,
    ) -> Result<AskedFunction> {
        let (name, place) = crate::types::split_definition_place(asked);
        let spelled = self.csharp_spelling(name, git_sha).await?;
        let name = spelled.unwrap_or_else(|| name.to_string());
        let Some(place) = place else {
            let resolution = self
                .find_function_git_aware_reporting(&name, git_sha, context)
                .await?;
            return Ok(AskedFunction {
                name,
                place: None,
                resolution,
            });
        };

        let manifest = self.git_manifest_cached(git_sha).await?;
        let rows = self.addressed_functions(&name, git_sha, &manifest).await?;
        let (mut at, mut others): (Vec<_>, Vec<_>) = rows.into_iter().partition(|row| {
            place.is_in(row) && context.admits(crate::domain::domain_of(&row.file_path))
        });
        // The first line of one definition can be inside another.
        if at.iter().any(|row| row.line_start == place.line) {
            let (first, inside) = at.into_iter().partition(|row| row.line_start == place.line);
            at = first;
            others.extend(inside);
        }
        let sites = |rows: Vec<FunctionInfo>| -> Vec<DefinitionSite> {
            rows.into_iter()
                .map(|row| DefinitionSite {
                    file_path: row.file_path,
                    line_start: row.line_start,
                    guard: row.guard,
                    qualifier: row.qualifier,
                })
                .collect()
        };
        let (name, resolution) = match at.len() {
            0 if others.is_empty() => (name, Resolution::NotFound),
            0 => {
                let candidates = sites(others);
                (name, Resolution::NoneAdmitted { candidates })
            }
            1 => {
                let function = at.remove(0);
                others.retain(|other| other.qualifier == function.qualifier);
                (
                    crate::types::qualified_name(&function.name, function.qualifier.as_deref()),
                    Resolution::Chosen(Box::new(ChosenDefinition {
                        function,
                        others: sites(others),
                    })),
                )
            }
            _ => {
                let candidates = sites(at);
                (name, Resolution::NoneAdmitted { candidates })
            }
        };
        Ok(AskedFunction {
            name,
            place: Some(place.to_string()),
            resolution,
        })
    }

    /// Find a function by name using a pre-generated git manifest (fast - no manifest regeneration)
    pub async fn find_function_with_manifest(
        &self,
        name: &str,
        git_manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Option<FunctionInfo>> {
        Ok(self
            .find_function_with_manifest_reporting(name, git_manifest, crate::domain::Context::Any)
            .await?
            .function())
    }

    /// The body of `find_function_with_manifest`, keeping the alternatives.
    pub async fn find_function_with_manifest_reporting(
        &self,
        name: &str,
        git_manifest: &crate::database::resolution::RevisionPaths,
        context: crate::domain::Context,
    ) -> Result<Resolution> {
        let revision = match git_manifest.revision() {
            "" => "the revision asked about",
            sha => sha,
        };

        match self
            .function_candidates(name, git_manifest.revision(), Some(git_manifest))
            .await?
        {
            FunctionCandidates::Found(matches) => Ok(self.choose_definition_in(matches, context)),
            FunctionCandidates::Missing(why) => Ok(self
                .function_not_at_revision(name, revision, why)
                .await?
                .map_or(Resolution::NotFound, |function| {
                    Resolution::Chosen(Box::new(ChosenDefinition::only(function)))
                })),
        }
    }

    async fn type_candidates(&self, name: &str, git_sha: &str) -> Result<TypeCandidates> {
        let paths = self
            .symbol_filename_store
            .get_filenames_for_symbol(name)
            .await?;
        if paths.is_empty() {
            return Ok(TypeCandidates::Missing(Absent::PathsNotInTree));
        }
        let files = self.resolve_git_file_hashes(&paths, git_sha).await?;
        if files.is_empty() {
            return Ok(TypeCandidates::Missing(self.why_nothing_resolved(git_sha)));
        }

        let mut indexed = Vec::new();
        let mut matches = Vec::new();
        let mut working_tree_changed = false;
        for (path, hash) in files {
            match self.candidate_state(&path, &hash, git_sha) {
                CandidateFile::Indexed => indexed.push((path, hash)),
                CandidateFile::Edited => {
                    working_tree_changed = true;
                    matches.extend(self.types_in_edited_file(&path, name));
                }
                CandidateFile::Deleted => working_tree_changed = true,
            }
        }
        if !indexed.is_empty() {
            matches.extend(
                self.type_store
                    .find_by_file_versions(name, &indexed)
                    .await?,
            );
        }
        if matches.is_empty() {
            let reason = if working_tree_changed {
                Absent::WorkingTreeChanged
            } else {
                Absent::ContentNotIndexed
            };
            return Ok(TypeCandidates::Missing(reason));
        }
        Self::sort_type_definitions(&mut matches);
        Ok(TypeCandidates::Found(matches))
    }

    fn types_in_edited_file(&self, path: &str, name: &str) -> Vec<TypeInfo> {
        let Ok(Some(hash)) = self
            .working_copy
            .blob_id_of(&Path::new(&self.git_repo_path).join(path))
        else {
            return Vec::new();
        };
        if let Some((cached_hash, types)) = self.edited_type_files.read().unwrap().get(path) {
            if *cached_hash == hash {
                return types.iter().filter(|ty| ty.name == name).cloned().collect();
            }
        }

        let Some(file) = self.reparse_file(path) else {
            return Vec::new();
        };
        let matches = file
            .types
            .iter()
            .filter(|ty| ty.name == name)
            .cloned()
            .collect();
        self.edited_type_files
            .write()
            .unwrap()
            .insert(path.to_owned(), (hash, file.types));
        matches
    }

    fn sort_type_definitions(rows: &mut [TypeInfo]) {
        rows.sort_by(|left, right| {
            left.file_path
                .cmp(&right.file_path)
                .then(left.line_start.cmp(&right.line_start))
        });
    }

    async fn function_candidates(
        &self,
        name: &str,
        revision: &str,
        manifest: Option<&crate::database::resolution::RevisionPaths>,
    ) -> Result<FunctionCandidates> {
        let (bare_name, owner_path) = crate::types::split_callee_edge(name);
        let paths = self
            .symbol_filename_store
            .get_filenames_for_symbol(bare_name)
            .await?;
        if paths.is_empty() {
            return Ok(FunctionCandidates::Missing(Absent::PathsNotInTree));
        }
        let cached;
        let manifest = match manifest {
            Some(manifest) => manifest,
            None => {
                cached = self.git_manifest_cached(revision).await?;
                &cached
            }
        };
        if !revision.is_empty() && manifest.is_empty() {
            return Ok(FunctionCandidates::Missing(
                self.why_nothing_resolved(revision),
            ));
        }
        let files: Vec<_> = paths
            .into_iter()
            .filter_map(|path| manifest.hash_of(&path).map(|hash| (path, hash)))
            .collect();
        if files.is_empty() {
            return Ok(FunctionCandidates::Missing(Absent::PathsNotInTree));
        }
        let matches = self
            .functions_in_candidate_files(bare_name, revision, &files)
            .await?;
        let matches = Self::only_addressed_owner(matches, owner_path);
        Ok(if matches.is_empty() {
            FunctionCandidates::Missing(Absent::ContentNotIndexed)
        } else {
            FunctionCandidates::Found(matches)
        })
    }

    async fn functions_in_candidate_files(
        &self,
        bare_name: &str,
        revision: &str,
        resolved_hashes: &[(String, String)],
    ) -> Result<Vec<FunctionInfo>> {
        let mut matches = vec![Vec::new(); resolved_hashes.len()];
        let mut indexed = Vec::new();
        let mut indexed_slots = Vec::new();
        for ((file_path, git_hash), slot) in resolved_hashes.iter().zip(&mut matches) {
            match self.candidate_state(file_path, git_hash, revision) {
                CandidateFile::Indexed => {
                    indexed.push((file_path.as_str(), git_hash.as_str()));
                    indexed_slots.push(slot);
                }
                CandidateFile::Edited => *slot = self.reparse_functions(file_path, bare_name),
                CandidateFile::Deleted => {}
            }
        }

        let stored = self
            .function_store
            .find_all_by_name_and_file_versions(bare_name, &indexed)
            .await?;
        for (slot, functions) in indexed_slots.into_iter().zip(stored) {
            *slot = functions;
        }
        Ok(matches.into_iter().flatten().collect())
    }

    /// Get just the types field for a function using pre-generated manifest (very fast - no body fetching)
    pub async fn get_function_types_with_manifest(
        &self,
        name: &str,
        git_manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Vec<String>> {
        // Query functions table directly - only read the columns we need
        let escaped_name = name.replace("'", "''");
        let table = self.connection.open_table("functions").execute().await?;

        let results = table
            .query()
            .only_if(format!("name = '{escaped_name}'"))
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        // Find best matching function and extract types
        let mut matches = Vec::new();

        for batch in results {
            if batch.num_rows() > 0 {
                let file_path_array = batch
                    .column(1)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let git_file_hash_array = batch
                    .column(2)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let line_start_array = batch
                    .column(3)
                    .as_any()
                    .downcast_ref::<arrow::array::Int64Array>()
                    .unwrap();
                let line_end_array = batch
                    .column(4)
                    .as_any()
                    .downcast_ref::<arrow::array::Int64Array>()
                    .unwrap();

                // Find the types column
                let types_column_idx = batch
                    .schema()
                    .fields()
                    .iter()
                    .position(|f| f.name() == "types")
                    .ok_or_else(|| anyhow::anyhow!("types column not found in functions table"))?;
                let types_array = batch
                    .column(types_column_idx)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                for i in 0..batch.num_rows() {
                    let file_path = file_path_array.value(i);
                    let git_file_hash = git_file_hash_array.value(i);

                    // Check if this function exists at the target git SHA
                    if let Some(expected_hash) = git_manifest.hash_of(file_path) {
                        if git_file_hash == expected_hash {
                            // Parse the types JSON
                            let types = if types_array.is_null(i) {
                                None
                            } else {
                                serde_json::from_str::<Vec<String>>(types_array.value(i)).ok()
                            };

                            matches.push((
                                file_path.to_string(),
                                line_start_array.value(i) as u32,
                                line_end_array.value(i) as u32,
                                types,
                            ));
                        }
                    }
                }
            }
        }

        if matches.is_empty() {
            return Ok(Vec::new());
        }

        // The definition the rest of the answer is about, looked up by where it
        // was read. Ranking here as well is what let a chain name one
        // definition and list another's callees; the types beside them were
        // ranked by this copy of the older ladder and could disagree with both.
        let Some(chosen) = self
            .find_function_with_manifest_reporting(name, git_manifest, crate::domain::Context::Any)
            .await?
            .chosen()
        else {
            return Ok(Vec::new());
        };
        match matches.into_iter().find(|(file_path, line_start, _, _)| {
            *file_path == chosen.function.file_path && *line_start == chosen.function.line_start
        }) {
            Some((_, _, _, Some(types))) => Ok(types),
            _ => Ok(Vec::new()),
        }
    }

    /// Find ALL functions by name at a specific git commit, excluding declarations
    pub async fn find_all_functions_git_aware(
        &self,
        name: &str,
        git_sha: &str,
    ) -> Result<Vec<FunctionInfo>> {
        let matches = match self.function_candidates(name, git_sha, None).await? {
            FunctionCandidates::Found(matches) => matches,
            FunctionCandidates::Missing(why) => {
                return self.functions_not_at_revision(name, git_sha, why).await
            }
        };

        let mut implementations = self.filter_implementations_only(matches);
        // A stable order, so two runs and two readers see the same list. The
        // candidate files are resolved through a hash map, so without this the
        // nine definitions of `pr_warn` came back in a different order each
        // run, which reads as the tree having changed.
        implementations.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then(a.line_start.cmp(&b.line_start))
        });
        tracing::info!(
            "Git-aware lookup succeeded: found {} implementations of '{}' at commit '{}'",
            implementations.len(),
            name,
            git_sha
        );
        Ok(implementations)
    }

    /// Filter out declarations, keeping only function implementations
    ///
    /// The row's own text decides, the same test a callee query uses. A body
    /// length threshold decided it before -- "more than 50 bytes" -- and
    /// dropped short definitions that are not declarations at all: of six
    /// definitions of `kfree` in Linux, a callee query reported six and this
    /// listed five. Two commands in one answer then disagreed about how many
    /// definitions a name has, which is the thing the reader was being asked
    /// to go and check.
    fn filter_implementations_only(&self, functions: Vec<FunctionInfo>) -> Vec<FunctionInfo> {
        functions
            .into_iter()
            .filter(|func| crate::types::row_defines_the_function(&func.return_type, &func.body))
            .collect()
    }

    /// Keep only rows the spelled owner path addresses. A path
    /// addressing nothing tries shorter suffixes, so a re-export
    /// spelling still reaches its definition. The retry runs only
    /// on a total miss.
    fn only_addressed_owner(
        functions: Vec<FunctionInfo>,
        owner_path: Option<&str>,
    ) -> Vec<FunctionInfo> {
        match owner_path {
            Some(path) => {
                // The full path runs first; each retry shortens the
                // path by its leading segment.
                let mut remaining = functions;
                let mut rest = path;
                loop {
                    let mut hit = Vec::new();
                    let mut miss = Vec::new();
                    for func in remaining {
                        if func.qualifier.as_deref().is_some_and(|qualifier| {
                            crate::types::qualifier_matches_path(qualifier, rest)
                                || (func.file_path.ends_with(".py")
                                    && crate::types::python_qualifier_matches_path(qualifier, rest))
                        }) {
                            hit.push(func);
                        } else {
                            miss.push(func);
                        }
                    }
                    if !hit.is_empty() {
                        return hit;
                    }
                    match rest.split_once("::") {
                        Some((_, tail)) => {
                            rest = tail;
                            remaining = miss;
                        }
                        None => return hit,
                    }
                }
            }
            None => functions,
        }
    }

    /// Select the best function match, prioritizing definitions over declarations
    fn select_best_function_match(&self, matches: Vec<FunctionInfo>) -> FunctionInfo {
        self.choose_definition(matches).function
    }

    /// The definition to answer about, and every other definition of the name.
    ///
    /// The choice is a heuristic and stays one -- which definition a call site
    /// reaches depends on the file it is written in and on the configuration
    /// the tree is built with, and the index knows neither. What changes is
    /// that the alternatives come back with it, so a caller can say a choice
    /// was made instead of presenting it as the answer.
    ///
    /// A prototype is not an alternative: nearly every exported function has
    /// one, and counting it would call almost every name ambiguous. The row's
    /// own text decides, the same test a callee query uses.
    /// The definition to answer about, within a constraint.
    ///
    /// The constraint runs before the ranking rather than as another rung of
    /// it: a definition in another program or another architecture is not a
    /// worse answer, it is not an answer. Where it admits nothing, the
    /// candidates travel with the refusal, because "no x86 definition, and
    /// here are the eleven that exist" is an answer and "not found" is not.
    ///
    /// `Context::Any` admits everything, so an unconstrained search ranks
    /// exactly the candidates it found.
    fn choose_definition_in(
        &self,
        matches: Vec<FunctionInfo>,
        context: crate::domain::Context,
    ) -> Resolution {
        if matches.is_empty() {
            return Resolution::NotFound;
        }
        let admitted: Vec<FunctionInfo> = matches
            .iter()
            .filter(|func| context.admits(crate::domain::domain_of(&func.file_path)))
            .cloned()
            .collect();
        if admitted.is_empty() {
            return Resolution::NoneAdmitted {
                candidates: matches
                    .iter()
                    .map(|func| DefinitionSite {
                        file_path: func.file_path.clone(),
                        line_start: func.line_start,
                        guard: func.guard.clone(),
                        qualifier: func.qualifier.clone(),
                    })
                    .collect(),
            };
        }
        // Within an architecture, its own definition first: an `asm/` header
        // overrides `asm-generic/` and the generic fallbacks. The chain's
        // callees have always been read this way; the definition it names
        // has to be the same one, or a chain shows one definition and lists
        // another's calls.
        if let crate::domain::Context::In(here) = context {
            if here.arch.is_some() {
                let (own, rest): (Vec<FunctionInfo>, Vec<FunctionInfo>) = admitted
                    .into_iter()
                    .partition(|func| crate::domain::domain_of(&func.file_path).arch == here.arch);
                if !own.is_empty() {
                    let mut chosen = self.choose_definition(own);
                    chosen.others.extend(
                        rest.into_iter()
                            .filter(|func| {
                                crate::types::row_defines_the_function(
                                    &func.return_type,
                                    &func.body,
                                )
                            })
                            .map(|func| DefinitionSite {
                                file_path: func.file_path,
                                line_start: func.line_start,
                                guard: func.guard,
                                qualifier: func.qualifier,
                            }),
                    );
                    return Resolution::Chosen(Box::new(chosen));
                }
                return Resolution::Chosen(Box::new(self.choose_definition(rest)));
            }
        }
        Resolution::Chosen(Box::new(self.choose_definition(admitted)))
    }

    fn choose_definition(&self, all: Vec<FunctionInfo>) -> ChosenDefinition {
        if all.len() == 1 {
            return ChosenDefinition::only(all.into_iter().next().unwrap());
        }

        // One candidate per file per owner: the first row that defines the
        // name, by line. A file that defines a name once per configuration
        // is one place, and letting every arm compete let whichever arm had
        // the longest body speak for the file -- arch/um's `return 0;` stub
        // for !CONFIG_PRINTK outranked include/linux/printk.h for 6,895
        // calls. The first arm is the `#if` side, which the kernel
        // conventionally writes as the configured implementation, with the
        // stub in `#else`. The file's other arms are reported with the
        // choice; another owner's rows in the same file are not arms and
        // compete on their own.
        let (mut matches, siblings) = one_per_file(all);
        if matches.len() == 1 && siblings.is_empty() {
            return ChosenDefinition::only(matches.into_iter().next().unwrap());
        }

        // The language most definitions of this name are written in. Two
        // languages that give one name to two things are not one ambiguous
        // name: `Device::pr_warn` in rust/kernel/device.rs is stored under
        // the bare name by design, so it competes with the C macro that
        // 4,065 functions call. Ranking the minority language last answers
        // the question the tree is mostly written in; where a name is
        // defined in one language this decides nothing.
        // Counted per file, not per row, and a file majority at that: a
        // header that defines a name once per configuration is one
        // definition site, and counting each row would let one file's #if
        // -- or one file's ten methods -- outvote the rest of the tree.
        // What this measures is the tree's language, not the caller's.
        //
        // A file votes only through a row a bare call could reach: a
        // definition, or a C declaration. A trait signature declares a
        // method, and no bare call reaches a method -- counting its file
        // flipped `complete` (1,996 callers, nearly all C) from
        // kernel/sched/completion.c to a Rust method, on the strength of
        // a declaration row the old extractor never produced.
        let mut by_language: HashMap<&str, usize> = HashMap::new();
        let files: HashSet<&str> = matches
            .iter()
            .filter(|m| {
                m.qualifier.is_none()
                    || crate::types::row_defines_the_function(&m.return_type, &m.body)
            })
            .map(|m| m.file_path.as_str())
            .collect();
        for file in &files {
            *by_language
                .entry(crate::types::path_language(file))
                .or_default() += 1;
        }
        // A strict majority or nothing: more than half the definitions, not
        // merely more than any other language. Two definitions in two
        // languages have no majority, and picking the alphabetically later one
        // would decide a C tree's answer by the spelling of an extension. The
        // rung answers a tree where bare names are shared across languages
        // by design, so it fires where the tree is nearly unanimous and
        // stays out of the way otherwise.
        let highest = by_language.values().copied().max().unwrap_or_default();
        let unique_top = by_language
            .values()
            .filter(|count| **count == highest)
            .count()
            == 1;
        let majority_language = match unique_top && highest * 2 > files.len() {
            true => by_language
                .iter()
                .find(|(_, count)| **count == highest)
                .map(|(language, _)| language.to_string())
                .unwrap_or_default(),
            false => String::new(),
        };

        // Prioritize by multiple criteria
        matches.sort_by(|a, b| {
            // 1. Prefer a row that defines the name. Some rows are neither a
            //    definition nor a declaration: arch/x86/xen/suspend_hvm.c:22
            //    is `BUG_ON(xen_set_upcall_vector(cpu));`, a call site stored
            //    under the name it calls. It is a .c file in the tree being
            //    audited, so every rung below this one ranked it first, and a
            //    question about BUG_ON was answered from a use of it.
            let a_defines = crate::types::row_defines_the_function(&a.return_type, &a.body);
            let b_defines = crate::types::row_defines_the_function(&b.return_type, &b.body);
            if a_defines != b_defines {
                return b_defines.cmp(&a_defines);
            }

            // 2. Prefer the program being audited over another program that
            //    shares the tree. Without this, `pr_warn` answers from
            //    arch/x86/tools/insn_decoder_test.c -- a .c file, so rung 2
            //    ranks it above include/linux/printk.h, and a kernel question
            //    gets a host tool's answer.
            let a_other = crate::types::path_is_other_program(&a.file_path);
            let b_other = crate::types::path_is_other_program(&b.file_path);
            if a_other != b_other {
                return a_other.cmp(&b_other);
            }

            // 3. Prefer the language most definitions of the name are in.
            let a_majority = crate::types::path_language(&a.file_path) == majority_language;
            let b_majority = crate::types::path_language(&b.file_path) == majority_language;
            if a_majority != b_majority {
                return b_majority.cmp(&a_majority);
            }

            // 4. Prefer .c files over .h files
            let a_is_source = a.file_path.ends_with(".c");
            let b_is_source = b.file_path.ends_with(".c");
            if a_is_source != b_is_source {
                return b_is_source.cmp(&a_is_source);
            }

            // 5. Prefer functions with bodies (implementations)
            let a_span = a.line_end.saturating_sub(a.line_start);
            let b_span = b.line_end.saturating_sub(b.line_start);
            let a_has_body = a_span > 0 && a.body.len() > 50;
            let b_has_body = b_span > 0 && b.body.len() > 50;
            if a_has_body != b_has_body {
                return b_has_body.cmp(&a_has_body);
            }

            // 6. Prefer functions with parameters
            let a_has_params = !a.parameters.is_empty();
            let b_has_params = !b.parameters.is_empty();
            if a_has_params != b_has_params {
                return b_has_params.cmp(&a_has_params);
            }

            // 7. Prefer longer bodies (more implementation detail)
            let by_body = b.body.len().cmp(&a.body.len());
            if by_body != std::cmp::Ordering::Equal {
                return by_body;
            }

            // 8. A tie decided by nothing is still decided the same way twice:
            //    the file order a lookup returns is not stable, and two runs
            //    answering differently reads as the tree having changed.
            a.file_path
                .cmp(&b.file_path)
                .then(a.line_start.cmp(&b.line_start))
        });

        tracing::debug!(
            "Selected best match from {} candidates: {} in {}",
            matches.len(),
            matches[0].name,
            matches[0].file_path
        );

        let mut matches = matches.into_iter();
        let function = matches.next().unwrap();
        let others = matches
            .chain(siblings)
            .filter(|candidate| {
                crate::types::row_defines_the_function(&candidate.return_type, &candidate.body)
            })
            .map(|candidate| crate::types::DefinitionSite {
                file_path: candidate.file_path,
                line_start: candidate.line_start,
                guard: candidate.guard,
                qualifier: candidate.qualifier,
            })
            .collect();
        ChosenDefinition { function, others }
    }

    /// Find all functions by name without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return multiple outdated versions.
    /// For normal operations, use `find_all_functions_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns ALL indexed versions of functions with the given name across all commits,
    /// which may include outdated versions that don't match your working directory.
    pub async fn find_all_functions(&self, name: &str) -> Result<Vec<FunctionInfo>> {
        self.function_store.find_all_by_name(name).await
    }

    /// Get access to the vector store for dimension verification
    pub async fn get_vector_store(&self) -> Result<VectorStore> {
        Ok(VectorStore::new(self.connection.clone()))
    }

    pub async fn get_all_functions(&self) -> Result<Vec<FunctionInfo>> {
        self.function_store.get_all().await
    }

    pub async fn get_all_functions_metadata_only(&self) -> Result<Vec<FunctionInfo>> {
        self.function_store.get_all_metadata_only().await
    }

    /// Search for functions using fuzzy matching without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return outdated versions.
    /// For normal operations, use `search_functions_fuzzy_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns fuzzy matches across all indexed commits without filtering by git history.
    /// Results may include functions that have been deleted, renamed, or modified.
    pub async fn search_functions_fuzzy(&self, pattern: &str) -> Result<Vec<FunctionInfo>> {
        self.search_manager.search_functions_fuzzy(pattern).await
    }

    pub async fn search_functions_fuzzy_git_aware(
        &self,
        pattern: &str,
        git_sha: &str,
    ) -> Result<Vec<FunctionInfo>> {
        self.search_manager
            .search_functions_fuzzy_git_aware(pattern, git_sha)
            .await
    }

    pub(crate) async fn list_function_locations(
        &self,
        pattern: &str,
        git_sha: &str,
    ) -> Result<Vec<FunctionLocation>> {
        self.search_manager
            .list_function_locations(pattern, git_sha)
            .await
    }

    pub async fn update_vectors(&self, vectorizer: &CodeVectorizer) -> Result<()> {
        self.vector_search_manager.update_vectors(vectorizer).await
    }

    pub async fn update_commit_vectors(&self, vectorizer: &CodeVectorizer) -> Result<()> {
        self.vector_search_manager
            .update_commit_vectors(vectorizer)
            .await
    }

    pub async fn update_lore_vectors(&self, vectorizer: &CodeVectorizer) -> Result<()> {
        self.vector_search_manager
            .update_lore_vectors(vectorizer)
            .await
    }

    pub async fn search_similar_commits(
        &self,
        query_vector: &[f32],
        limit: usize,
    ) -> Result<Vec<(crate::types::GitCommitInfo, f32)>> {
        self.vector_search_manager
            .search_similar_commits(query_vector, limit)
            .await
    }

    pub async fn search_similar_lore_emails(
        &self,
        query_vector: &[f32],
        limit: usize,
        filters: &crate::database::search::LoreEmailFilters<'_>,
    ) -> Result<Vec<(crate::types::LoreEmailInfo, f32)>> {
        self.vector_search_manager
            .search_similar_lore_emails(query_vector, limit, filters)
            .await
    }

    pub async fn search_similar_functions_with_scores(
        &self,
        query_vector: &[f32],
        limit: usize,
        filter: Option<String>,
    ) -> Result<Vec<crate::database::search::FunctionMatch>> {
        self.vector_search_manager
            .search_similar_functions_with_scores(query_vector, limit, filter)
            .await
    }

    pub async fn search_similar_functions(
        &self,
        query_vector: &[f32],
        limit: usize,
        filter: Option<String>,
    ) -> Result<Vec<FunctionInfo>> {
        self.vector_search_manager
            .search_similar_functions(query_vector, limit, filter)
            .await
    }

    pub async fn search_similar_by_name(
        &self,
        vectorizer: &CodeVectorizer,
        name: &str,
        limit: usize,
    ) -> Result<Vec<FunctionInfo>> {
        self.vector_search_manager
            .search_similar_by_name(vectorizer, name, limit)
            .await
    }

    // Type operations
    pub async fn insert_types(&self, types: Vec<TypeInfo>) -> Result<()> {
        // Extract unique type definitions and store them in content table for deduplication
        let mut unique_definitions = std::collections::HashSet::new();
        for type_info in &types {
            if !type_info.definition.is_empty() {
                unique_definitions.insert(type_info.definition.clone());
            }
        }

        // Store unique type definitions in content table
        if !unique_definitions.is_empty() {
            let unique_count = unique_definitions.len();
            let content_items: Vec<crate::database::content::ContentInfo> = unique_definitions
                .into_iter()
                .map(|definition| crate::database::content::ContentInfo {
                    blake3_hash: crate::hash::compute_blake3_hash(&definition),
                    content: definition,
                })
                .collect();

            // Insert content items with batch existence checking
            if let Err(e) = self.content_store.insert_batch(content_items).await {
                tracing::warn!("Failed to populate content table during insertion: {}", e);
                // Continue with insertion even if content storage fails
            } else {
                tracing::debug!(
                    "Successfully populated content table with {} unique type definitions",
                    unique_count
                );
            }
        }

        // Extract (type_name, filename) pairs for symbol_filename table
        let type_filename_pairs: Vec<(String, String)> = types
            .iter()
            .map(|t| (t.name.clone(), t.file_path.clone()))
            .collect();

        // Insert types as usual (keeping existing definition column for now)
        self.store_types(types, false).await?;

        // Insert into symbol_filename table
        self.symbol_filename_store
            .insert_batch(type_filename_pairs)
            .await?;

        Ok(())
    }

    /// Find a type by name without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return an outdated version.
    /// For normal operations, use `find_type_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns the first matching type found without considering git history.
    /// The returned type may not match the version in your working directory.
    /// Names that are compiler attributes rather than members.
    ///
    /// `struct { ... } __packed;` and `struct { ... } lru_gen;` parse the
    /// same, so the extractor records both as named members. The first names
    /// nothing: C flattens an anonymous member into the type that holds it,
    /// and `mm->mm_mt` is the field, not `mm->__randomize_layout.mm_mt`.
    ///
    /// Deciding needs what the identifier expands to, which is written in
    /// another file, so it is asked here where the whole index is readable.
    /// An alias is followed: `____cacheline_aligned_in_smp` expands to
    /// `____cacheline_aligned`, which expands to an attribute.
    async fn attribute_names(&self) -> Result<Arc<HashSet<String>>> {
        if let Some(known) = self.attribute_names.get() {
            return Ok(known.clone());
        }

        let macros = self.object_macro_store.all().await?;
        let attributes = Self::names_of_attributes(&macros);

        let attributes = Arc::new(attributes);
        let _ = self.attribute_names.set(attributes.clone());
        Ok(attributes)
    }

    /// The macros that expand to an attribute in some configuration,
    /// directly or through aliases.
    ///
    /// A name with several expansions (several files, or several arms of
    /// one) is an attribute if any of them leads to one: the question is
    /// whether the identifier can name nothing, and an auditor has to see
    /// the member that is flattened away in one configuration.
    fn names_of_attributes(macros: &HashMap<String, Vec<String>>) -> HashSet<String> {
        let mut attributes = HashSet::new();
        for (name, expansions) in macros {
            let mut frontier: Vec<&str> = expansions.iter().map(String::as_str).collect();
            let mut seen: HashSet<&str> = HashSet::new();
            // Alias chains are short; the bound stops a cycle.
            for _ in 0..8 {
                if frontier.iter().any(|body| body.contains("__attribute__")) {
                    attributes.insert(name.clone());
                    break;
                }
                frontier = frontier
                    .iter()
                    .filter_map(|body| macros.get(body.trim()))
                    .flatten()
                    .map(String::as_str)
                    .filter(|next| seen.insert(next))
                    .collect();
                if frontier.is_empty() {
                    break;
                }
            }
        }
        attributes
    }

    /// Drop from a field path what is an attribute rather than a member.
    fn flatten_anonymous_members(types: &mut [TypeInfo], attributes: &HashSet<String>) {
        for ty in types {
            ty.members.retain_mut(|field| {
                let kept: Vec<&str> = field
                    .name
                    .split('.')
                    .filter(|part| !attributes.contains(*part))
                    .collect();

                // Nothing left means the member was the anonymous aggregate
                // itself, which C gives no name and nothing can refer to.
                if kept.is_empty() {
                    return false;
                }
                field.name = kept.join(".");
                true
            });
        }
    }

    pub async fn find_type(&self, name: &str) -> Result<Option<TypeInfo>> {
        self.type_store.find_by_name(name).await
    }

    /// Use the working-tree index only when a requested kind is missing from the known files.
    async fn exact_type_rows(
        &self,
        name: &str,
        git_sha: &str,
        selection: Option<TypeSelection>,
    ) -> Result<Vec<TypeInfo>> {
        // A name with an owner, `ui::Window`, selects among the types called
        // `Window` those whose owner ends in the path.
        if let (leaf, Some(owner)) = crate::types::split_callee_edge(name) {
            let mut owned = Box::pin(self.exact_type_rows(leaf, git_sha, selection)).await?;
            owned.retain(|ty| {
                ty.qualifier
                    .as_deref()
                    .is_some_and(|qualifier| crate::types::qualifier_matches_path(qualifier, owner))
            });
            if !owned.is_empty() {
                return Ok(owned);
            }
        }
        let candidates = self.type_candidates(name, git_sha).await?;
        let (mut rows, missing) = match candidates {
            TypeCandidates::Found(rows) => (rows, None),
            TypeCandidates::Missing(why) => (Vec::new(), Some(why)),
        };
        if let Some(selection) = selection {
            rows.retain(|ty| selection.matches(&ty.kind));
        }
        let need_types = !matches!(selection, Some(TypeSelection::Typedefs))
            && !rows.iter().any(|ty| ty.kind != "typedef");
        let need_typedefs = !matches!(selection, Some(TypeSelection::Types))
            && !rows.iter().any(|ty| ty.kind == "typedef");
        if need_types || need_typedefs {
            rows.extend(self.with_workdir(git_sha, |workdir| {
                workdir
                    .find_all_types(name)
                    .into_iter()
                    .filter(|ty| {
                        ty.name == name
                            && if ty.kind == "typedef" {
                                need_typedefs
                            } else {
                                need_types
                            }
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            }));
            Self::sort_type_definitions(&mut rows);
        }
        if rows.is_empty() {
            if let Some(why) = missing {
                let place = self
                    .find_type(name)
                    .await?
                    .map(|ty| (ty.file_path, ty.git_file_hash));
                self.log_absent_symbol("type or typedef", name, git_sha, why, place)
                    .await;
            }
        } else if rows.iter().any(|ty| ty.kind != "typedef") {
            let attributes = self.attribute_names().await?;
            Self::flatten_anonymous_members(&mut rows, &attributes);
        }
        Ok(rows)
    }

    pub async fn find_type_git_aware(&self, name: &str, git_sha: &str) -> Result<Option<TypeInfo>> {
        Ok(self
            .find_types_git_aware(name, git_sha)
            .await?
            .into_iter()
            .next())
    }

    /// Find exact type definitions, excluding typedefs.
    pub async fn find_types_git_aware(&self, name: &str, git_sha: &str) -> Result<Vec<TypeInfo>> {
        self.exact_type_rows(name, git_sha, Some(TypeSelection::Types))
            .await
    }

    pub async fn find_types_and_typedefs_git_aware(
        &self,
        name: &str,
        git_sha: &str,
    ) -> Result<TypeMatches> {
        let rows = self.exact_type_rows(name, git_sha, None).await?;
        let mut matches = TypeMatches::default();
        for ty in rows {
            if ty.kind == "typedef" {
                matches.typedefs.extend(ty.into_typedef());
            } else {
                matches.types.push(ty);
            }
        }
        Ok(matches)
    }

    pub async fn get_all_types(&self) -> Result<Vec<TypeInfo>> {
        self.type_store.get_all().await
    }

    /// Get all types without resolving content hashes - much faster for dumps
    pub async fn get_all_types_metadata_only(&self) -> Result<Vec<TypeInfo>> {
        self.type_store.get_all_metadata_only().await
    }

    /// Count all types without resolving content - much faster for counts
    pub async fn count_types(&self) -> Result<usize> {
        self.type_store.count_all().await
    }

    /// Count all functions without resolving content - much faster for counts
    pub async fn count_functions(&self) -> Result<usize> {
        self.function_store.count_all().await
    }

    /// Count all typedefs without resolving content - much faster for counts
    pub async fn count_typedefs(&self) -> Result<usize> {
        self.typedef_store.count_all().await
    }

    /// Search for types using fuzzy matching without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return outdated versions.
    /// For normal operations, use `search_types_fuzzy_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns fuzzy matches across all indexed commits without filtering by git history.
    /// Results may include types that have been deleted, renamed, or modified.
    pub async fn search_types_fuzzy(&self, pattern: &str) -> Result<Vec<TypeInfo>> {
        self.search_manager.search_types_fuzzy(pattern).await
    }

    pub async fn search_types_fuzzy_git_aware(
        &self,
        pattern: &str,
        git_sha: &str,
    ) -> Result<Vec<TypeInfo>> {
        self.search_manager
            .search_types_fuzzy_git_aware(pattern, git_sha)
            .await
    }

    pub async fn search_types_by_kind(&self, kind: &str) -> Result<Vec<TypeInfo>> {
        self.search_manager.search_types_by_kind(kind).await
    }

    pub async fn type_exists(&self, name: &str, kind: &str, file_path: &str) -> Result<bool> {
        self.type_store.exists(name, kind, file_path).await
    }

    // Typedef operations
    pub async fn insert_typedefs(&self, typedefs: Vec<TypedefInfo>) -> Result<()> {
        // Extract unique typedef definitions and store them in content table for deduplication
        let mut unique_definitions = std::collections::HashSet::new();
        for typedef_info in &typedefs {
            if !typedef_info.definition.is_empty() {
                unique_definitions.insert(typedef_info.definition.clone());
            }
        }

        // Store unique typedef definitions in content table
        if !unique_definitions.is_empty() {
            let unique_count = unique_definitions.len();
            let content_items: Vec<crate::database::content::ContentInfo> = unique_definitions
                .into_iter()
                .map(|definition| crate::database::content::ContentInfo {
                    blake3_hash: crate::hash::compute_blake3_hash(&definition),
                    content: definition,
                })
                .collect();

            // Insert content items with batch existence checking
            if let Err(e) = self.content_store.insert_batch(content_items).await {
                tracing::warn!("Failed to populate content table during insertion: {}", e);
                // Continue with insertion even if content storage fails
            } else {
                tracing::debug!(
                    "Successfully populated content table with {} unique typedef definitions",
                    unique_count
                );
            }
        }

        // Extract (typedef_name, filename) pairs for symbol_filename table
        let typedef_filename_pairs: Vec<(String, String)> = typedefs
            .iter()
            .map(|td| (td.name.clone(), td.file_path.clone()))
            .collect();

        // Insert typedefs as usual (keeping existing definition column for now)
        self.typedef_store.insert_batch(typedefs).await?;

        // Insert into symbol_filename table
        self.symbol_filename_store
            .insert_batch(typedef_filename_pairs)
            .await?;

        Ok(())
    }

    /// Find a typedef by name without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return an outdated version.
    /// For normal operations, use `find_typedef_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns the first matching typedef found without considering git history.
    /// The returned typedef may not match the version in your working directory.
    pub async fn find_typedef(&self, name: &str) -> Result<Option<TypedefInfo>> {
        self.typedef_store.find_by_name(name).await
    }

    pub async fn find_typedef_git_aware(
        &self,
        name: &str,
        git_sha: &str,
    ) -> Result<Option<TypedefInfo>> {
        Ok(self
            .exact_type_rows(name, git_sha, Some(TypeSelection::Typedefs))
            .await?
            .into_iter()
            .find_map(TypeInfo::into_typedef))
    }

    pub async fn get_all_typedefs(&self) -> Result<Vec<TypedefInfo>> {
        self.typedef_store.get_all().await
    }

    /// Search for typedefs using fuzzy matching without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return outdated versions.
    /// For normal operations, use `search_typedefs_fuzzy_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns fuzzy matches across all indexed commits without filtering by git history.
    /// Results may include typedefs that have been deleted, renamed, or modified.
    pub async fn search_typedefs_fuzzy(&self, pattern: &str) -> Result<Vec<TypedefInfo>> {
        self.search_manager.search_typedefs_fuzzy(pattern).await
    }

    pub async fn search_typedefs_fuzzy_git_aware(
        &self,
        pattern: &str,
        git_sha: &str,
    ) -> Result<Vec<TypedefInfo>> {
        self.search_manager
            .search_typedefs_fuzzy_git_aware(pattern, git_sha)
            .await
    }

    pub async fn typedef_exists(&self, name: &str, file_path: &str) -> Result<bool> {
        self.typedef_store.exists(name, file_path).await
    }

    /// Search types using regex patterns on the name column without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return outdated versions.
    /// For normal operations, use `search_types_regex_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns regex matches across all indexed commits without filtering by git history.
    /// Results may include types that have been deleted, renamed, or modified.
    pub async fn search_types_regex(&self, pattern: &str) -> Result<Vec<TypeInfo>> {
        self.search_manager.search_types_regex(pattern).await
    }

    /// Search types using regex patterns on the name column (git-aware)
    pub async fn search_types_regex_git_aware(
        &self,
        pattern: &str,
        git_sha: &str,
    ) -> Result<Vec<TypeInfo>> {
        let (mut local, overlaid) =
            self.search_workdir(git_sha, |workdir| workdir.find_types_regex(pattern));
        local.retain(|ty| TypeSelection::Types.matches(&ty.kind));
        let indexed = self
            .search_manager
            .search_types_regex_git_aware(pattern, git_sha)
            .await?;
        Ok(Self::merge_search_results(
            local,
            &overlaid,
            indexed,
            |ty| &ty.file_path,
        ))
    }

    /// Search typedefs using regex patterns on the name column without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return outdated versions.
    /// For normal operations, use `search_typedefs_regex_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns regex matches across all indexed commits without filtering by git history.
    /// Results may include typedefs that have been deleted, renamed, or modified.
    pub async fn search_typedefs_regex(&self, pattern: &str) -> Result<Vec<TypedefInfo>> {
        self.search_manager.search_typedefs_regex(pattern).await
    }

    /// Search typedefs using regex patterns on the name column (git-aware)
    pub async fn search_typedefs_regex_git_aware(
        &self,
        pattern: &str,
        git_sha: &str,
    ) -> Result<Vec<TypedefInfo>> {
        let (types, overlaid) =
            self.search_workdir(git_sha, |workdir| workdir.find_types_regex(pattern));
        let local = types
            .into_iter()
            .filter_map(TypeInfo::into_typedef)
            .collect();
        let indexed = self
            .search_manager
            .search_typedefs_regex_git_aware(pattern, git_sha)
            .await?;
        Ok(Self::merge_search_results(
            local,
            &overlaid,
            indexed,
            |alias| &alias.file_path,
        ))
    }

    async fn store_functions(
        &self,
        functions: Vec<FunctionInfo>,
        metadata_only: bool,
    ) -> Result<()> {
        let edge_versions = crate::database::call_edges::CallEdgeStore::versions_of(&functions);
        let edges = crate::database::call_edges::CallEdgeStore::edges_for(&functions);
        let versions = edge_versions.iter().cloned().collect();
        if metadata_only {
            self.function_store.insert_metadata_only(functions).await?;
        } else {
            self.function_store.insert_batch(functions).await?;
        }
        self.type_reference_store
            .sync_for_versions(ReferrerKind::Function, versions)
            .await?;
        self.call_edge_store
            .sync_for_versions(&edge_versions, edges)
            .await
    }

    async fn store_types(&self, types: Vec<TypeInfo>, metadata_only: bool) -> Result<()> {
        let versions = types
            .iter()
            .map(|ty| (ty.file_path.clone(), ty.git_file_hash.clone()))
            .collect();
        if metadata_only {
            self.type_store.insert_metadata_only(types).await?;
        } else {
            self.type_store.insert_batch(types).await?;
        }
        self.type_reference_store
            .sync_for_versions(ReferrerKind::Type, versions)
            .await
    }

    /// Search functions using regex patterns on the name column without git awareness (non-git-aware)
    ///
    /// **WARNING**: This method does NOT filter by git commit and may return outdated versions.
    /// For normal operations, use `search_functions_regex_git_aware()` instead.
    ///
    /// # When to Use This Method
    /// - Fallback when git SHA cannot be determined (not in a git repository)
    /// - Administrative/debugging operations that need to see all versions
    /// - Operations that explicitly require seeing historical data across commits
    ///
    /// # Behavior
    /// Returns regex matches across all indexed commits without filtering by git history.
    /// Results may include functions that have been deleted, renamed, or modified.
    pub async fn search_functions_regex(&self, pattern: &str) -> Result<Vec<FunctionInfo>> {
        self.search_manager.search_functions_regex(pattern).await
    }

    /// Search functions using regex patterns on the name column (git-aware)
    pub async fn search_functions_regex_git_aware(
        &self,
        pattern: &str,
        git_sha: &str,
    ) -> Result<Vec<FunctionInfo>> {
        let (local, overlaid) =
            self.search_workdir(git_sha, |workdir| workdir.find_functions_regex(pattern));
        let indexed = self
            .search_manager
            .search_functions_regex_git_aware(pattern, git_sha)
            .await?;
        Ok(Self::merge_search_results(
            local,
            &overlaid,
            indexed,
            |function| &function.file_path,
        ))
    }

    // Call relationship operations
    // Call relationship insertion/resolution methods removed - call relationships are now embedded in function JSON columns

    /// Count distinct current-commit entities that call functions or reference types.
    /// Embedded relationship arrays are deduplicated during indexing, so these are
    /// referrer counts rather than raw source occurrence counts.
    pub async fn get_distinct_reference_counts_git_aware(
        &self,
        function_names: &[String],
        type_names: &[String],
        git_sha: &str,
    ) -> Result<(HashMap<String, usize>, HashMap<String, usize>)> {
        if function_names.is_empty() && type_names.is_empty() {
            return Ok((HashMap::new(), HashMap::new()));
        }

        let function_targets: HashSet<String> = function_names.iter().cloned().collect();
        let type_targets: HashSet<String> = type_names.iter().cloned().collect();
        let mut function_referrers = HashMap::<String, HashSet<_>>::new();
        let mut type_referrers = HashMap::<String, HashSet<_>>::new();
        // Check overlay eligibility once before scanning. Capture modified and
        // deleted paths together with the working-copy counts so every lookup
        // uses the same overlay without holding the read lock. An overlay that
        // may not answer for `git_sha` contributes nothing (see `with_workdir`).
        let (overlaid_paths, (workdir_function_counts, workdir_type_counts)) =
            self.with_workdir(git_sha, |index| {
                (
                    index.overlaid_paths(),
                    index.distinct_reference_counts(&function_targets, &type_targets),
                )
            });
        let git_manifest = self.git_manifest_cached(git_sha).await?;
        let mut visible_hashes = HashMap::new();

        if !git_manifest.is_empty() && !function_targets.is_empty() {
            // A file can define a name more than once (`#ifdef` arms, impl
            // methods); query each name once.
            let callees: Vec<String> = function_targets.iter().cloned().collect();
            let mut batches = self
                .call_edge_store
                .query_callees(&callees)
                .await?
                .select(lancedb::query::Select::columns(&[
                    "callee",
                    "caller_name",
                    "caller_file",
                    "caller_line",
                    "caller_file_hash",
                ]))
                .execute()
                .await?;

            while let Some(batch) = batches.try_next().await? {
                let callees: &StringArray = super::get_column(&batch, "callee")?;
                let names: &StringArray = super::get_column(&batch, "caller_name")?;
                let paths: &StringArray = super::get_column(&batch, "caller_file")?;
                let lines: &arrow::array::Int64Array = super::get_column(&batch, "caller_line")?;
                let hashes: &StringArray = super::get_column(&batch, "caller_file_hash")?;

                for row in 0..batch.num_rows() {
                    let path = paths.value(row);
                    if overlaid_paths.contains(path) {
                        continue;
                    }
                    if !visible_hashes.contains_key(path) {
                        visible_hashes.insert(path.to_string(), git_manifest.hash_of(path));
                    }
                    if visible_hashes[path].as_deref() != Some(hashes.value(row)) {
                        continue;
                    }
                    // Plain and tagged edges both count by callee spelling.
                    function_referrers
                        .entry(callees.value(row).to_string())
                        .or_default()
                        .insert((
                            path.to_string(),
                            lines.value(row),
                            names.value(row).to_string(),
                        ));
                }
            }
        }

        if !git_manifest.is_empty() && !type_targets.is_empty() {
            let mut batches = self
                .type_reference_store
                .query(&type_targets)
                .await?
                .execute()
                .await?;
            while let Some(batch) = batches.try_next().await? {
                let types: &StringArray = super::get_column(&batch, "referenced_type")?;
                let kinds: &StringArray = super::get_column(&batch, "referrer_kind")?;
                let names: &StringArray = super::get_column(&batch, "referrer_name")?;
                let paths: &StringArray = super::get_column(&batch, "file_path")?;
                let lines: &arrow::array::Int64Array = super::get_column(&batch, "line")?;
                let hashes: &StringArray = super::get_column(&batch, "git_file_hash")?;

                for row in 0..batch.num_rows() {
                    let path = paths.value(row);
                    if overlaid_paths.contains(path) {
                        continue;
                    }
                    if !visible_hashes.contains_key(path) {
                        visible_hashes.insert(path.to_string(), git_manifest.hash_of(path));
                    }
                    if visible_hashes[path].as_deref() != Some(hashes.value(row)) {
                        continue;
                    }
                    type_referrers
                        .entry(types.value(row).to_string())
                        .or_default()
                        .insert((
                            kinds.value(row).to_string(),
                            path.to_string(),
                            lines.value(row),
                            names.value(row).to_string(),
                        ));
                }
            }
        }

        let function_counts = function_targets
            .into_iter()
            .map(|name| {
                let count = function_referrers.get(&name).map_or(0, HashSet::len)
                    + workdir_function_counts
                        .get(&name)
                        .copied()
                        .unwrap_or_default();
                (name, count)
            })
            .collect();
        let type_counts = type_targets
            .into_iter()
            .map(|name| {
                let count = type_referrers.get(&name).map_or(0, HashSet::len)
                    + workdir_type_counts.get(&name).copied().unwrap_or_default();
                (name, count)
            })
            .collect();
        Ok((function_counts, type_counts))
    }

    /// Whether a `calls` JSON column names `function_name`.
    ///
    /// The column mixes plain spellings (`"read"`, `"bindings::_printk"`)
    /// with tagged member edges (`{"call":"read","owner":"…"}`). A bare
    /// query keeps the old projection semantics (the tag reads as its call
    /// text). A qualified query additionally matches a tagged edge whose
    /// owner the path names; a plain edge never addresses a qualified
    /// target, and a verbatim path edge matches only its full spelling,
    /// exactly as before.
    fn calls_json_names_function(calls_json: &str, function_name: &str) -> Result<bool> {
        let (bare, owner_path) = crate::types::split_callee_edge(function_name);
        let edges = crate::database::parse_call_edges(calls_json)?;
        Ok(edges.iter().any(|edge| match edge {
            crate::types::CallEdge::Plain(callee) => callee == function_name,
            crate::types::CallEdge::Tagged { call, owner } => {
                call == bare
                    && match owner_path {
                        None => true,
                        Some(path) => crate::types::qualifier_matches_path(owner, path),
                    }
            }
        }))
    }

    pub async fn get_function_callers(&self, function_name: &str) -> Result<Vec<String>> {
        let total_start = std::time::Instant::now();

        // Use efficient filtering: find functions whose calls JSON contains the target function name
        let escaped_name = function_name.replace("'", "''"); // SQL escape
        let (bare_name, owner_path) = crate::types::split_callee_edge(function_name);
        let escaped_bare = bare_name.replace("'", "''");

        let open_table_start = std::time::Instant::now();
        let table = self.connection.open_table("functions").execute().await?;
        tracing::info!(
            "get_function_callers: open_table took {:?}",
            open_table_start.elapsed()
        );

        // Filter for functions whose calls column contains the target function name
        // Match as complete JSON array element: "name", or "name"]
        // This avoids false positives like "name_suffix" or "prefix_name"
        // A qualified query also matches the bare member spelling: tagged
        // edges store {"call":"read",...}, never the qualified path.
        let mut filter = format!(
            "calls IS NOT NULL AND (calls LIKE '%\\\"{escaped_name}\\\",%' OR calls LIKE '%\\\"{escaped_name}\\\"]%')"
        );
        if owner_path.is_some() && bare_name != function_name {
            filter.push_str(&format!(" OR calls LIKE '%\\\"{escaped_bare}\\\",%'"));
        }

        let query_start = std::time::Instant::now();
        let results = table
            .query()
            .only_if(filter)
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;
        tracing::info!(
            "get_function_callers: query and collect took {:?}",
            query_start.elapsed()
        );

        let process_start = std::time::Instant::now();
        let mut callers = std::collections::HashSet::new();
        for batch in results {
            if batch.num_rows() > 0 {
                let name_array = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                // Find the calls column (should be at index based on schema)
                let calls_column_idx = batch
                    .schema()
                    .fields()
                    .iter()
                    .position(|f| f.name() == "calls")
                    .ok_or_else(|| anyhow::anyhow!("calls column not found in functions table"))?;
                let calls_array = batch
                    .column(calls_column_idx)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                for i in 0..batch.num_rows() {
                    if !calls_array.is_null(i) {
                        let caller_name = name_array.value(i).to_string();
                        let calls_json = calls_array.value(i);

                        // Parse JSON and verify it actually names our target
                        // (the LIKE filter has false positives)
                        if Self::calls_json_names_function(calls_json, function_name)? {
                            callers.insert(caller_name);
                        }
                    }
                }
            }
        }
        tracing::info!(
            "get_function_callers: batch processing took {:?}",
            process_start.elapsed()
        );

        let result: Vec<String> = callers.into_iter().collect();
        tracing::info!(
            "get_function_callers: TOTAL time {:?}, found {} callers",
            total_start.elapsed(),
            result.len()
        );
        Ok(result)
    }

    pub async fn get_function_callers_git_aware(
        &self,
        function_name: &str,
        git_sha: &str,
    ) -> Result<Vec<String>> {
        self.get_function_callers_in(function_name, git_sha, crate::domain::Context::Any)
            .await
    }

    /// Callers of a name that belong to a build the subject can be called
    /// from.
    ///
    /// A caller list is built from every row whose `calls` names the target,
    /// across the whole tree. Under `Context::Any` that is what comes back,
    /// as before. Given a context, a caller in another architecture or
    /// another program is dropped: it calls a different function that
    /// happens to share the spelling, and listing it under this definition
    /// says otherwise.
    pub async fn get_function_callers_in(
        &self,
        function_name: &str,
        git_sha: &str,
        context: crate::domain::Context,
    ) -> Result<Vec<String>> {
        let admits = |file_path: &str| context.admits(crate::domain::domain_of(file_path));

        // Collect callers from workdir overlay
        let workdir_callers = self.workdir_find_callers(function_name, git_sha);
        let mut caller_names: Vec<String> = workdir_callers
            .iter()
            .filter(|func| admits(&func.file_path))
            .map(|func| func.name.clone())
            .collect();

        let git_manifest = self.git_manifest_cached(git_sha).await?;
        if !git_manifest.is_empty() {
            let db_callers = self
                .get_function_callers_with_manifest(function_name, &git_manifest)
                .await?;
            let mut seen: HashSet<_> = caller_names.iter().cloned().collect();
            for (name, file_path) in db_callers {
                if admits(&file_path) && !seen.contains(&name) {
                    seen.insert(name.clone());
                    caller_names.push(name);
                }
            }
        }
        Ok(caller_names)
    }

    // Optimized methods for call chain analysis

    /// Get functions that have no callers (entry points)
    pub async fn get_entry_point_functions(&self) -> Result<Vec<String>> {
        // New schema: find functions that make calls but are never called by others
        let table = self.connection.open_table("functions").execute().await?;
        let results = table
            .query()
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut functions_with_calls = std::collections::HashSet::new();
        let mut functions_that_are_called = std::collections::HashSet::new();

        for batch in results {
            if batch.num_rows() > 0 {
                let name_array = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                // Find the calls column
                let calls_column_idx = batch
                    .schema()
                    .fields()
                    .iter()
                    .position(|f| f.name() == "calls")
                    .ok_or_else(|| anyhow::anyhow!("calls column not found in functions table"))?;
                let calls_array = batch
                    .column(calls_column_idx)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                for i in 0..batch.num_rows() {
                    let function_name = name_array.value(i).to_string();

                    // Check if this function makes calls
                    if !calls_array.is_null(i) {
                        let calls_json = calls_array.value(i);
                        let calls_list = crate::database::parse_call_list(calls_json)?;
                        if !calls_list.is_empty() {
                            functions_with_calls.insert(function_name.clone());
                            // Add all called functions to the set
                            for called_func in calls_list {
                                functions_that_are_called.insert(called_func);
                            }
                        }
                    }
                }
            }
        }

        // Entry points are functions that make calls but are never called
        let entry_points: Vec<String> = functions_with_calls
            .difference(&functions_that_are_called)
            .cloned()
            .collect();

        Ok(entry_points)
    }

    /// Get functions by a list of names (batch lookup)
    pub async fn get_functions_by_names(
        &self,
        names: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<FunctionInfo>>> {
        self.function_store.get_by_names(names).await
    }

    /// Get types by a list of names (batch lookup)
    pub async fn get_types_by_names(
        &self,
        names: &[String],
    ) -> Result<std::collections::HashMap<String, TypeInfo>> {
        self.type_store.get_by_names(names).await
    }

    /// Get typedefs by a list of names (batch lookup)
    pub async fn get_typedefs_by_names(
        &self,
        names: &[String],
    ) -> Result<std::collections::HashMap<String, TypedefInfo>> {
        self.typedef_store.get_by_names(names).await
    }

    /// Efficiently collect functions in a call chain from a starting function
    /// Uses different strategies based on database size
    pub async fn collect_callchain_functions(
        &self,
        start_function: &str,
        max_depth: usize,
        include_forward: bool,
        include_reverse: bool,
        git_sha: Option<&str>,
    ) -> Result<std::collections::HashSet<String>> {
        // For small databases (< 1000 functions), use the old full-scan approach
        // For large databases, use targeted queries
        let function_count = self.get_function_count().await?;

        if function_count < 1000 {
            // Small database: use in-memory approach (faster for small datasets)
            self.collect_callchain_functions_in_memory(
                start_function,
                max_depth,
                include_forward,
                include_reverse,
                git_sha,
            )
            .await
        } else {
            // Large database: use targeted queries
            self.collect_callchain_functions_targeted(
                start_function,
                max_depth,
                include_forward,
                include_reverse,
                git_sha,
            )
            .await
        }
    }

    /// Get total function count (cached/efficient)
    async fn get_function_count(&self) -> Result<usize> {
        let table = self.connection.open_table("functions").execute().await?;
        Ok(table.count_rows(None).await?)
    }

    /// Use full in-memory approach (good for small databases)
    async fn collect_callchain_functions_in_memory(
        &self,
        start_function: &str,
        max_depth: usize,
        include_forward: bool,
        include_reverse: bool,
        git_sha: Option<&str>,
    ) -> Result<std::collections::HashSet<String>> {
        // For small databases, we'll still use the targeted approach with call store
        // since the embedded call fields have been removed
        self.collect_callchain_functions_targeted(
            start_function,
            max_depth,
            include_forward,
            include_reverse,
            git_sha,
        )
        .await
    }

    /// Use targeted queries (good for large databases) - optimized with git manifest for 10-100x speedup
    async fn collect_callchain_functions_targeted(
        &self,
        start_function: &str,
        max_depth: usize,
        include_forward: bool,
        include_reverse: bool,
        git_sha: Option<&str>,
    ) -> Result<std::collections::HashSet<String>> {
        // Optimize git-aware operations by generating manifest once
        let git_manifest = if let Some(sha) = git_sha {
            tracing::info!(
                "Generating git manifest for callchain optimization at commit: {}",
                sha
            );
            Some(self.generate_git_manifest(sha).await?)
        } else {
            None
        };

        let mut result = std::collections::HashSet::new();
        let mut to_visit = std::collections::VecDeque::new();
        let mut visited = std::collections::HashSet::new();

        to_visit.push_back((start_function.to_string(), 0));
        result.insert(start_function.to_string());

        while let Some((func_name, depth)) = to_visit.pop_front() {
            if depth >= max_depth || visited.contains(&func_name) {
                continue;
            }

            visited.insert(func_name.clone());

            // Get function details to find call relationships
            let function_exists = if let Some(manifest) = &git_manifest {
                self.function_exists_in_manifest(&func_name, manifest)
                    .await?
            } else {
                self.find_function(&func_name).await?.is_some()
            };

            if function_exists {
                if include_forward {
                    let callees = if let Some(manifest) = &git_manifest {
                        self.get_function_callees_with_manifest(&func_name, manifest)
                            .await?
                    } else {
                        self.get_function_callees(&func_name).await?
                    };
                    for callee in callees {
                        if !result.contains(&callee) {
                            result.insert(callee.clone());
                            to_visit.push_back((callee, depth + 1));
                        }
                    }
                }

                if include_reverse {
                    let callers = if let Some(manifest) = &git_manifest {
                        self.get_function_callers_with_manifest(&func_name, manifest)
                            .await?
                            .into_iter()
                            .map(|(name, _file_path)| name)
                            .collect()
                    } else {
                        self.get_function_callers(&func_name).await?
                    };
                    for caller in callers {
                        if !result.contains(&caller) {
                            result.insert(caller.clone());
                            to_visit.push_back((caller, depth + 1));
                        }
                    }
                }
            }
            // Note: Macros are now stored as functions, so no separate macro check needed
        }

        Ok(result)
    }

    pub async fn get_function_callees(&self, function_name: &str) -> Result<Vec<String>> {
        // Get all functions with this name and select the best one (prefers definitions over declarations)
        let all_matches = self
            .function_store
            .find_all_by_name_unfiltered(function_name)
            .await?;
        if all_matches.is_empty() {
            return Ok(Vec::new());
        }

        // Use the same smart selection logic to prefer implementations over declarations
        let best_match = self.select_best_function_match(all_matches);

        // Get the calls from the best match, projecting tagged edges to the
        // callee they name.
        if let Some(ref calls_list) = best_match.calls {
            return Ok(calls_list
                .iter()
                .map(|edge| edge.callee().to_string())
                .collect());
        }

        Ok(Vec::new())
    }

    pub async fn get_function_callees_git_aware(
        &self,
        function_name: &str,
        git_sha: &str,
    ) -> Result<Vec<String>> {
        // Check workdir overlay first — if the function is in a dirty file, use its callees
        if let Some(callees) = self.workdir_find_callees(function_name, git_sha) {
            return Ok(callees);
        }
        let git_manifest = self.git_manifest_cached(git_sha).await?;
        if git_manifest.is_empty() {
            return Ok(Vec::new());
        }
        self.get_function_callees_with_manifest(function_name, &git_manifest)
            .await
    }

    /// What the definition this build reaches calls.
    ///
    /// Merging the callees of every definition of a name is how a chain
    /// rooted in x86 grew sparc leaves: `__flush_tlb_all` has three
    /// definitions and the union of their callees belongs to no build. The
    /// architecture's own definition wins over a generic one, the way an
    /// `asm/` header overrides `asm-generic/`.
    pub async fn get_function_callees_in(
        &self,
        function_name: &str,
        git_sha: &str,
        context: crate::domain::Context,
    ) -> Result<Vec<String>> {
        if matches!(context, crate::domain::Context::Any) {
            return self
                .get_function_callees_git_aware(function_name, git_sha)
                .await;
        }
        // The definition the chain names, chosen the one way every other
        // reader chooses it, then every arm of its file.
        Ok(callees_of_arms(
            &self
                .get_callee_arms_in(function_name, git_sha, context)
                .await?,
        ))
    }

    /// The definitions a chain walks through for `function_name`: every arm
    /// of the file the chosen definition is in, each with what it calls.
    ///
    /// One file, never several: the definitions of a name in other files
    /// belong to other builds or other architectures, and merging their
    /// callees is how a chain rooted in x86 grew sparc leaves. Within the
    /// chosen file every arm is walked, because which one a build compiles
    /// depends only on the configuration, and an audit that follows one arm
    /// misses what the others can reach: `cond_resched` reaches
    /// `rcu_all_qs` only through the `__cond_resched()` arm of
    /// `_cond_resched`.
    pub async fn get_callee_arms_in(
        &self,
        function_name: &str,
        git_sha: &str,
        context: crate::domain::Context,
    ) -> Result<Vec<crate::types::CalleeDefinition>> {
        let definitions = self
            .get_function_callees_by_definition_git_aware(function_name, git_sha)
            .await?;
        let chosen = self
            .find_function_git_aware_reporting(function_name, git_sha, context)
            .await?
            .chosen();
        Ok(match chosen {
            Some(chosen) => arms_beside(
                &definitions,
                &chosen.function.file_path,
                chosen.function.line_start,
                chosen.function.qualifier.as_deref(),
                chosen.function.guard.as_deref(),
            ),
            None => Vec::new(),
        })
    }

    /// Compute or return the cached transitive `#include` closure for `caller`'s
    /// TU (or root header, marked `partial_header_root`) at `git_sha`.
    pub async fn include_closure_for(
        &self,
        caller: &crate::database::callee_resolution::CallerContext,
        git_sha: &str,
    ) -> Result<Option<std::sync::Arc<crate::database::include_graph::IncludeClosure>>> {
        use crate::database::callee_resolution::is_c_header_path;
        use crate::database::include_graph::compute_include_closure_async;

        let (primary_root, partial_header_root) =
            if let Some(tu) = caller.tu_file.as_deref().filter(|p| !p.is_empty()) {
                (tu, false)
            } else if !caller.caller_file.is_empty() && is_c_header_path(&caller.caller_file) {
                (caller.caller_file.as_str(), true)
            } else {
                return Ok(None);
            };

        let manifest = self.git_manifest_cached(git_sha).await?;
        let revision = manifest.revision();
        let overlay_stamp = manifest.overlay_stamp;
        let arch = match caller.domain {
            crate::domain::Context::In(d) => d.arch,
            crate::domain::Context::Any => None,
        };
        let tu_key: IncludeClosureKey = (primary_root.to_string(), None, arch);

        // Reuse the TU closure across hops when `caller_file` is already inside it.
        if let Some(cached) =
            self.include_closure_memo
                .read()
                .unwrap()
                .get(revision, overlay_stamp, &tu_key)
        {
            if cached.contains(&caller.caller_file) {
                return Ok(Some(cached));
            }
        }

        let cache_key: IncludeClosureKey = if caller.caller_file == primary_root {
            tu_key
        } else {
            (
                primary_root.to_string(),
                Some(caller.caller_file.clone()),
                arch,
            )
        };
        if let Some(cached) =
            self.include_closure_memo
                .read()
                .unwrap()
                .get(revision, overlay_stamp, &cache_key)
        {
            return Ok(Some(cached));
        }

        let mut roots: Vec<String> = vec![primary_root.to_string()];
        if !caller.caller_file.is_empty() && caller.caller_file != primary_root {
            roots.push(caller.caller_file.clone());
        }
        if !roots.iter().any(|r| manifest.hash_of(r).is_some()) {
            return Ok(None);
        }

        let search_paths = self
            .include_search_config
            .read()
            .unwrap()
            .resolve_for_arch(arch);

        let manifest_ref = manifest.clone();
        let mut closure = compute_include_closure_async(
            &roots,
            &search_paths,
            |frontier| {
                let owned_pairs: Vec<(String, String)> = frontier
                    .iter()
                    .filter_map(|path| manifest_ref.hash_of(path).map(|hash| (path.clone(), hash)))
                    .collect();
                async move {
                    let borrowed_pairs: Vec<(&str, &str)> = owned_pairs
                        .iter()
                        .map(|(p, h)| (p.as_str(), h.as_str()))
                        .collect();
                    self.get_file_includes_with_coverage(&borrowed_pairs, git_sha)
                        .await
                }
            },
            |p| manifest.hash_of(p).is_some(),
        )
        .await?;
        closure.partial_header_root = partial_header_root;

        let arc = std::sync::Arc::new(closure);
        self.include_closure_memo.write().unwrap().insert(
            revision,
            overlay_stamp,
            cache_key,
            arc.clone(),
        );
        Ok(Some(arc))
    }

    fn read_source_text_at_revision(
        &self,
        file_path: &str,
        git_sha: &str,
        manifest: &crate::database::resolution::RevisionPaths,
    ) -> Option<String> {
        let hash = manifest.hash_of(file_path)?;
        match self.candidate_state(file_path, &hash, git_sha) {
            CandidateFile::Deleted => return None,
            CandidateFile::Edited => {
                let abs = Path::new(&self.git_repo_path).join(file_path);
                if let Ok(bytes) = std::fs::read(abs) {
                    return Some(String::from_utf8_lossy(&bytes).into_owned());
                }
            }
            CandidateFile::Indexed => {}
        }

        let oid = gix::ObjectId::from_hex(hash.as_bytes()).ok()?;
        let repo = {
            let guard = self.git_repo.read().unwrap();
            guard.as_ref().map(|(r, _)| r.to_thread_local())
        }
        .or_else(|| gix::discover(&self.git_repo_path).ok())?;
        let obj = repo.find_object(oid).ok()?;
        Some(String::from_utf8_lossy(&obj.data).into_owned())
    }

    fn load_preproc_map<'a>(
        &self,
        file_path: &str,
        git_sha: &str,
        manifest: &crate::database::resolution::RevisionPaths,
        cache: &'a mut crate::database::callee_resolution::ForwardResolutionCache,
    ) -> Option<&'a crate::database::macro_via::PreprocMap> {
        cache
            .preproc_maps
            .entry(file_path.to_string())
            .or_insert_with(|| {
                self.read_source_text_at_revision(file_path, git_sha, manifest)
                    .map(|text| crate::database::macro_via::rescan_preprocessor(&text))
            })
            .as_ref()
    }

    /// Call edges have no source line, so require visibility throughout the caller's definition.
    fn prove_active_macros_at_site(
        &self,
        candidates: &[FunctionInfo],
        caller: &crate::database::callee_resolution::CallerContext,
        closure: Option<&crate::database::include_graph::IncludeClosure>,
        git_sha: &str,
        manifest: &crate::database::resolution::RevisionPaths,
        cache: &mut crate::database::callee_resolution::ForwardResolutionCache,
    ) -> HashSet<crate::database::callee_resolution::DefinitionId> {
        use crate::database::callee_resolution::DefinitionId;
        use crate::database::macro_via::{is_macro_row, scope_at_file};

        let mut proven = HashSet::new();
        for cand in candidates {
            if !is_macro_row(cand)
                || cand.guard.is_some()
                || !caller
                    .domain
                    .admits(crate::domain::domain_of(&cand.file_path))
            {
                continue;
            }
            if cand.file_path == caller.caller_file {
                if cand.line_start >= caller.caller_line_start {
                    continue;
                }
                let Some(caller_map) =
                    self.load_preproc_map(&caller.caller_file, git_sha, manifest, cache)
                else {
                    continue;
                };
                if let Some(scope) = scope_at_file(
                    caller_map,
                    &caller.caller_file,
                    &cand.name,
                    caller.caller_line_start,
                ) {
                    let has_intervening_undef = caller_map.undefs.iter().any(|u| {
                        u.name == cand.name
                            && u.line > cand.line_start
                            && u.line <= caller.caller_line_end
                    });
                    // A subsequent include can change this macro before a call in the body.
                    let has_intervening_include = caller_map
                        .includes
                        .iter()
                        .any(|&line| line > cand.line_start && line <= caller.caller_line_end);
                    if !has_intervening_undef
                        && !has_intervening_include
                        && scope
                            .defines
                            .iter()
                            .any(|(f, l)| f == &cand.file_path && *l == cand.line_start)
                    {
                        proven.insert(DefinitionId::from_function(cand));
                    }
                }
            } else {
                let Some(closure) = closure else {
                    continue;
                };
                if !closure.is_complete() || closure.primary_root != caller.caller_file {
                    continue;
                }
                let Some(&inc_line) = closure.unguarded_min_root_line.get(&cand.file_path) else {
                    continue;
                };
                if inc_line >= caller.caller_line_start {
                    continue;
                }
                // `u32::MAX - 1` probes EOF because `scope_at_file` checks `line < interval.end`
                // and open-ended intervals use `u32::MAX`.
                let Some(def_map) =
                    self.load_preproc_map(&cand.file_path, git_sha, manifest, cache)
                else {
                    continue;
                };
                let has_later_undef_in_def = def_map
                    .undefs
                    .iter()
                    .any(|u| u.name == cand.name && u.line > cand.line_start);
                let open_at_eof = !has_later_undef_in_def
                    && scope_at_file(def_map, &cand.file_path, &cand.name, u32::MAX - 1)
                        .is_some_and(|scope| {
                            scope
                                .defines
                                .iter()
                                .any(|(f, l)| f == &cand.file_path && *l == cand.line_start)
                        });
                if !open_at_eof {
                    continue;
                }
                let Some(caller_map) =
                    self.load_preproc_map(&caller.caller_file, git_sha, manifest, cache)
                else {
                    continue;
                };
                if caller_map
                    .undefs
                    .iter()
                    .any(|u| u.name == cand.name && u.line <= caller.caller_line_end)
                {
                    continue;
                }
                // Any `#undef` in another header in the closure leaves the macro unproven
                // because sibling headers cannot be ordered without full preprocessing.
                let mut any_other_undef = false;
                for other_file in &closure.files {
                    if other_file == &caller.caller_file || other_file == &cand.file_path {
                        continue;
                    }
                    let Some(other_map) =
                        self.load_preproc_map(other_file, git_sha, manifest, cache)
                    else {
                        any_other_undef = true;
                        break;
                    };
                    if other_map.undefs.iter().any(|u| u.name == cand.name) {
                        any_other_undef = true;
                        break;
                    }
                }
                if !any_other_undef {
                    proven.insert(DefinitionId::from_function(cand));
                }
            }
        }
        proven
    }

    /// Load the revision-scoped MRO inputs once per revision: the
    /// direct-base rows at the manifest (Python files only), and
    /// the files the current extractor read.
    async fn load_python_mro_state(
        &self,
        manifest: &crate::database::resolution::RevisionPaths,
        cache: &mut crate::database::callee_resolution::ForwardResolutionCache,
    ) -> Result<()> {
        use crate::database::callee_resolution::PythonMroState;
        if cache.python_mro_state.is_some() {
            return Ok(());
        }
        let bases = crate::database::resolution::at_revision(
            self.base_class_store.get_all().await?,
            manifest,
            |row| (row.file_path.as_str(), row.git_file_hash.as_str()),
        )
        .into_iter()
        .filter(|row| row.file_path.ends_with(".py"))
        .collect();
        let current_files: std::collections::HashSet<String> = self
            .processed_by_this_extractor()
            .await?
            .into_iter()
            .map(|(_, file)| file)
            .collect();
        // Stale rows never load: a file the current extractor did
        // not read proves nothing, whatever its content hashes to.
        // (Base rows keep loading stale and gate per use instead --
        // the linearizer's stale arm depends on seeing them.)
        let reexports = crate::database::resolution::at_revision(
            self.python_reexport_store.get_all().await?,
            manifest,
            |row| (row.file_path.as_str(), row.git_file_hash.as_str()),
        )
        .into_iter()
        .filter(|row| {
            row.file_path.ends_with(".py") && current_files.contains(row.file_path.as_str())
        })
        .map(|row| {
            (
                (row.module.clone(), row.name.clone()),
                (
                    row.source_module.clone(),
                    row.source_name.clone(),
                    row.file_path.clone(),
                ),
            )
        })
        .collect();
        let mut class_attrs: std::collections::HashMap<(String, String), Vec<String>> =
            std::collections::HashMap::new();
        for row in crate::database::resolution::at_revision(
            self.python_class_attr_store.get_all().await?,
            manifest,
            |row| (row.file_path.as_str(), row.git_file_hash.as_str()),
        )
        .into_iter()
        .filter(|row| {
            row.file_path.ends_with(".py") && current_files.contains(row.file_path.as_str())
        }) {
            class_attrs
                .entry((row.class_dotted.clone(), row.name.clone()))
                .or_default()
                .push(row.file_path.clone());
        }
        cache.python_mro_state = Some(PythonMroState {
            bases,
            current_files,
            reexports,
            class_attrs,
        });
        Ok(())
    }

    /// Decide whether the MRO walk engages for this edge. All three
    /// must hold, else `None` (NOT-APPLICABLE fall-through, the
    /// attempts run as at base): (1) a tagged edge from a `.py`
    /// caller; (2) the owner is a known class — the types table
    /// spells it, or the base rows name it as a child; (3) every
    /// file proving the owner was re-read by this build, so no
    /// bare answer vanishes on a stale index. A bare owner never
    /// engages: no child row spells it, and no qualifier joins to
    /// it.
    async fn python_mro_engagement(
        &self,
        edge: &crate::types::CallEdge,
        caller: &crate::database::callee_resolution::CallerContext,
        git_sha: &str,
        manifest: &crate::database::resolution::RevisionPaths,
        cache: &mut crate::database::callee_resolution::ForwardResolutionCache,
    ) -> Result<Option<PythonMroEngagement>> {
        let crate::types::CallEdge::Tagged { owner, .. } = edge else {
            return Ok(None);
        };
        if !caller.caller_file.ends_with(".py") {
            return Ok(None);
        }
        self.load_python_mro_state(manifest, cache).await?;
        // A subscripted owner strips first: `pkg.mod.C[T]` engages
        // as `pkg.mod.C`, looked up by its leaf.
        let Some(stripped) = crate::types::strip_subscript_head(owner) else {
            return Ok(None);
        };
        let Some((_, leaf)) = crate::types::split_python_owner(stripped) else {
            return Ok(None);
        };
        let state = cache.python_mro_state.as_ref().expect("loaded above");
        let mut type_files = Vec::new();
        for typed in self.find_types_git_aware(leaf, git_sha).await? {
            if !typed.file_path.ends_with(".py") {
                continue;
            }
            let spells_owner = typed
                .qualifier
                .as_deref()
                .is_some_and(|qualifier| format!("{qualifier}.{}", typed.name) == stripped);
            if spells_owner {
                if !state.current_files.contains(&typed.file_path) {
                    return Ok(None);
                }
                type_files.push(typed.file_path);
            }
        }
        let mut row_files = Vec::new();
        for row in state.bases.iter().filter(|row| row.child == stripped) {
            if !state.current_files.contains(&row.file_path) {
                return Ok(None);
            }
            row_files.push(row.file_path.clone());
        }
        if type_files.is_empty() && row_files.is_empty() {
            return Ok(None);
        }
        // The walk runs on the stripped identity: rows key the
        // unsubscripted child, and the MRO never re-adds `[...]`.
        let owner_file = type_files
            .into_iter()
            .chain(row_files)
            .next()
            .expect("one side is non-empty");
        Ok(Some(PythonMroEngagement {
            owner: stripped.to_string(),
            owner_file,
        }))
    }

    /// Map one as-written base spelling to the class it names.
    ///
    /// Same-file candidates are scope-exact: the child's own
    /// enclosing scope first, then its module — never a nested
    /// sibling, since Python resolves bases in the enclosing
    /// scope. A dotted spelling additionally addresses its head:
    /// the head's last segment must name the scope's last
    /// segment, so `pkg.Sib` never answers a module-local `Sib`
    /// through suffix leniency. Cross-file the class must sit at
    /// its module's top level and address through the spelled
    /// head. Whatever survives still ties reads `Unexpanded` (a
    /// child-file twin shadows first); nothing surviving reads
    /// `Expanded`.
    ///
    /// A name the index proves only under an import stays a stated
    /// residual: the mapping answers the scope-exact local, and a
    /// same-named import shadows silently. Sound only where the
    /// scope rules hold — reviewers confirmed the boundary.
    async fn map_python_base(&self, query: PythonBaseQuery<'_>) -> Result<PythonBaseMapping> {
        let PythonBaseQuery {
            spelling,
            child_file,
            child_head,
            module,
            git_sha,
            type_cache,
            reexports,
        } = query;
        let Some(head) = crate::types::strip_subscript_head(spelling) else {
            return Ok(PythonBaseMapping::Unexpanded);
        };
        if head.is_empty()
            || head.starts_with('*')
            || head.contains('(')
            || head.contains('[')
            || head.contains(']')
        {
            // Dynamic shapes and corrupt spellings never map: the
            // former are genuinely unknowable, the latter match
            // nothing. Both stop the scan; neither blocks the merge.
            return Ok(PythonBaseMapping::Expanded);
        }
        if PYTHON_MRO_ROOTS.contains(&head) {
            return Ok(PythonBaseMapping::Expanded);
        }
        let leaf = head.rsplit('.').next().expect("non-empty has a leaf");
        let spelled_head = head[..head.len() - leaf.len()].trim_end_matches('.');
        let dotted = !spelled_head.is_empty();
        let head_last = spelled_head.rsplit('.').next().unwrap_or("");
        if !type_cache.contains_key(leaf) {
            let rows = self.find_types_git_aware(leaf, git_sha).await?;
            type_cache.insert(leaf.to_string(), rows);
        }
        // The chase may need the SOURCE name's rows (aliases
        // rename): fetch them with the leaf's, before any borrow.
        let chase_source = reexports
            .get(&(spelled_head.to_string(), leaf.to_string()))
            .map(|(_, source_name, _)| source_name.clone())
            .filter(|source_name| source_name != leaf);
        if let Some(source_name) = &chase_source {
            if !type_cache.contains_key(source_name) {
                let rows = self.find_types_git_aware(source_name, git_sha).await?;
                type_cache.insert(source_name.clone(), rows);
            }
        }
        let rows = type_cache.get(leaf).expect("inserted above");
        let mut best: Option<(&TypeInfo, u8)> = None;
        let mut tied = false;
        for typed in rows
            .iter()
            .filter(|typed| typed.file_path == child_file && typed.name == leaf)
        {
            let Some(qualifier) = typed.qualifier.as_deref() else {
                continue;
            };
            // Rank 0: the enclosing scope (a dotted head must name
            // it). Rank 1: the module, bare spellings only. Rank 2:
            // nested under the enclosing scope, dotted only.
            let rank = if qualifier == child_head {
                if dotted
                    && (head_last != qualifier.rsplit('.').next().unwrap_or("")
                        || !crate::types::python_qualifier_matches_path(qualifier, spelled_head))
                {
                    continue;
                }
                0
            } else if qualifier == module && !dotted {
                1
            } else if dotted
                && qualifier != module
                && qualifier
                    .strip_prefix(child_head)
                    .is_some_and(|rest| rest.starts_with('.'))
                && head_last == qualifier.rsplit('.').next().unwrap_or("")
                && crate::types::python_qualifier_matches_path(qualifier, spelled_head)
            {
                2
            } else {
                continue;
            };
            match best {
                None => best = Some((typed, rank)),
                Some((_, held)) if rank < held => {
                    best = Some((typed, rank));
                    tied = false;
                }
                Some((_, held)) if rank == held => tied = true,
                _ => {}
            }
        }
        if tied {
            return Ok(PythonBaseMapping::Unexpanded);
        }
        if let Some((hit, _)) = best {
            return Ok(PythonBaseMapping::Known {
                dotted: format!(
                    "{}.{}",
                    hit.qualifier.as_deref().expect("matched with one"),
                    hit.name
                ),
                file: hit.file_path.clone(),
            });
        }
        if !dotted {
            // A bare leaf resolves in its own file only: without an
            // import model no foreign module is addressable.
            return Ok(PythonBaseMapping::Expanded);
        }
        // Cross-file: module-level classes only, addressed through
        // the spelled head. Twins across files tie opaque — no
        // file is more addressable than another.
        let mut foreign: Option<&TypeInfo> = None;
        let mut foreign_tied = false;
        for typed in rows.iter().filter(|typed| {
            typed.file_path.ends_with(".py") && typed.file_path != child_file && typed.name == leaf
        }) {
            let Some(qualifier) = typed.qualifier.as_deref() else {
                continue;
            };
            if qualifier != crate::TreeSitterAnalyzer::python_module_of(&typed.file_path).join(".")
            {
                continue;
            }
            if !crate::types::python_qualifier_matches_path(qualifier, spelled_head) {
                continue;
            }
            if foreign.is_some() {
                foreign_tied = true;
                break;
            }
            foreign = Some(typed);
        }
        if foreign_tied {
            return Ok(PythonBaseMapping::Unexpanded);
        }
        if foreign.is_none() {
            // Package re-export chase: `pkg.Name` where pkg's own
            // `__init__.py` binds the name to a submodule member
            // (`from .case import TestCase`). The map holds
            // index-time singleton bindings only — a name bound to
            // two sources (or poisoned any other way) is absent,
            // never guessed — keyed by exact spelled head, so this
            // ranks below a direct module-file hit (which returned
            // above) and above a miss. The target must be a unique
            // module-level class in the bound submodule's file;
            // zero candidates fall through to today's `Expanded`,
            // several tie opaque like every other persistent tie.
            if let Some((source_module, source_name, _)) =
                reexports.get(&(spelled_head.to_string(), leaf.to_string()))
            {
                let slash = source_module.replace('.', "/");
                let candidates = [format!("{slash}.py"), format!("{slash}/__init__.py")];
                // The target spells the SOURCE name (aliases
                // rename): search its rows, fetched above.
                let source_rows = type_cache.get(source_name).unwrap_or(rows);
                let mut chased: Option<&TypeInfo> = None;
                let mut chased_tied = false;
                for typed in source_rows
                    .iter()
                    .filter(|typed| typed.file_path.ends_with(".py") && typed.name == *source_name)
                {
                    if !candidates.iter().any(|file| file == &typed.file_path) {
                        continue;
                    }
                    let Some(qualifier) = typed.qualifier.as_deref() else {
                        continue;
                    };
                    if qualifier
                        != crate::TreeSitterAnalyzer::python_module_of(&typed.file_path).join(".")
                    {
                        continue;
                    }
                    if chased.is_some() {
                        chased_tied = true;
                        break;
                    }
                    chased = Some(typed);
                }
                if chased_tied {
                    return Ok(PythonBaseMapping::Unexpanded);
                }
                if let Some(hit) = chased {
                    return Ok(PythonBaseMapping::Known {
                        dotted: format!(
                            "{}.{}",
                            hit.qualifier.as_deref().expect("matched with one"),
                            hit.name
                        ),
                        file: hit.file_path.clone(),
                    });
                }
            }
        }
        match foreign {
            Some(hit) => Ok(PythonBaseMapping::Known {
                dotted: format!(
                    "{}.{}",
                    hit.qualifier.as_deref().expect("matched with one"),
                    hit.name
                ),
                file: hit.file_path.clone(),
            }),
            None => Ok(PythonBaseMapping::Expanded),
        }
    }

    /// Linearize one class: its direct-base entries merged with
    /// every ancestor's linearization (C3 over
    /// `python_c3_merge`). `Ok(None)` abandons the whole walk as
    /// unknown: a cycle (runtime-impossible, so the mapping is
    /// wrong), a merge conflict, or contradictory rows for one
    /// child. A gated-off chain file substitutes `Unexpanded`
    /// without recursing: the block is positional, evaluated
    /// during the scan.
    async fn linearize_python_class(
        &self,
        dotted: &str,
        file: &str,
        walk: &mut PythonMroWalk<'_, '_>,
    ) -> Result<Option<Vec<crate::database::callee_resolution::PythonMroEntry>>> {
        use crate::database::callee_resolution::{python_c3_merge, PythonMroEntry};
        if let Some(hit) = walk.memo.get(dotted) {
            return Ok(Some(hit.clone()));
        }
        if walk.visiting.contains(&dotted.to_string()) {
            return Ok(None);
        }
        let mut rows: Vec<_> = walk
            .state
            .bases
            .iter()
            .filter(|row| row.child == dotted)
            .collect();
        rows.sort_by(|a, b| {
            a.ordinal
                .cmp(&b.ordinal)
                .then(a.file_path.cmp(&b.file_path))
                .then(a.base.cmp(&b.base))
        });
        // One class, one definition: several files, a null, or a
        // gapped ordinal row for one child reads opaque. Nulls are
        // how pre-ordinal rows read, so a stale file can never
        // misorder here.
        let distinct_files: HashSet<(&str, &str)> = rows
            .iter()
            .map(|row| (row.file_path.as_str(), row.git_file_hash.as_str()))
            .collect();
        if distinct_files.len() > 1 {
            return Ok(None);
        }
        let dense = rows
            .iter()
            .enumerate()
            .all(|(position, row)| row.ordinal == Some(position as i64));
        if !dense {
            return Ok(None);
        }
        let child_head = crate::types::split_python_owner(dotted)
            .map(|(head, _)| head.to_string())
            .unwrap_or_else(|| crate::TreeSitterAnalyzer::python_module_of(file).join("."));
        let module = crate::TreeSitterAnalyzer::python_module_of(file).join(".");
        let mut direct = Vec::new();
        let mut known: Vec<(String, String)> = Vec::new();
        // Copy the shared state reference out: the mapping call
        // below borrows `walk` mutably for its caches, so it cannot
        // also borrow the map through `walk`.
        let state = walk.state;
        for row in &rows {
            let mapped = self
                .map_python_base(PythonBaseQuery {
                    spelling: &row.base,
                    child_file: file,
                    child_head: &child_head,
                    module: &module,
                    git_sha: walk.git_sha,
                    type_cache: &mut walk.type_cache,
                    reexports: &state.reexports,
                })
                .await?;
            match mapped {
                PythonBaseMapping::Known { dotted, file } => {
                    if walk.state.current_files.contains(&file) {
                        direct.push(PythonMroEntry::Known(dotted.clone()));
                        known.push((dotted, file));
                    } else {
                        direct.push(PythonMroEntry::Unexpanded(row.base.clone()));
                    }
                }
                PythonBaseMapping::Expanded => {
                    direct.push(PythonMroEntry::Expanded(row.base.clone()));
                }
                PythonBaseMapping::Unexpanded => {
                    direct.push(PythonMroEntry::Unexpanded(row.base.clone()));
                }
            }
        }
        walk.visiting.push(dotted.to_string());
        let mut seqs = Vec::new();
        let mut abandoned = false;
        for (dotted, class_file) in &known {
            match Box::pin(self.linearize_python_class(dotted, class_file, walk)).await? {
                Some(seq) => seqs.push(seq),
                None => {
                    abandoned = true;
                    break;
                }
            }
        }
        walk.visiting.pop();
        if abandoned {
            return Ok(None);
        }
        seqs.push(direct);
        let mut merged = match python_c3_merge(seqs) {
            Ok(merged) => merged,
            Err(()) => return Ok(None),
        };
        let mut linearized = vec![PythonMroEntry::Known(dotted.to_string())];
        linearized.append(&mut merged);
        walk.memo.insert(dotted.to_string(), linearized.clone());
        Ok(Some(linearized))
    }

    /// Walk the owner's MRO for the method: the first entry
    /// defining it wins (an honest `Ambiguous` breaks too, and a
    /// domain-hidden definer breaks `NotVisible`); only
    /// `Unresolved` continues. Any marker stops the scan unknown,
    /// and an exhausted MRO is the same unknown. The caller's own
    /// context answers every attempt: only domain admission reads
    /// it for `.py`, so no hybrid context forks the cache — the
    /// final insert lands under the original key as at base.
    async fn resolve_python_mro_call(
        &self,
        method: &str,
        owner: &str,
        owner_file: &str,
        caller: &crate::database::callee_resolution::CallerContext,
        walk: &mut PythonMroWalk<'_, '_>,
    ) -> Result<crate::database::callee_resolution::CalleeResolution> {
        use crate::database::callee_resolution::{resolve_candidates, CalleeResolution};
        let Some(mro) = self.linearize_python_class(owner, owner_file, walk).await? else {
            return Ok(CalleeResolution::Unresolved);
        };
        let empty_macros = HashSet::new();
        let method_name = method.to_string();
        for entry in mro.iter().skip(1) {
            let crate::database::callee_resolution::PythonMroEntry::Known(entry) = entry else {
                return Ok(CalleeResolution::Unresolved);
            };
            // Class-body assignment: the runtime winner lives in
            // this class but no row names it (or it shadows the
            // `def` unorderably), so the scan stops opaque instead
            // of walking past it to an ancestor.
            if walk
                .state
                .class_attrs
                .contains_key(&(entry.clone(), method_name.clone()))
            {
                return Ok(CalleeResolution::Unresolved);
            }
            let spelling = format!("{entry}::{method}");
            // One fetch per MRO entry, feeding both the existence
            // check and the attempt below; the spelling cache keeps
            // it for later edges too.
            if !walk.candidates.contains_key(&spelling) {
                let fetched = self
                    .find_all_functions_git_aware(&spelling, walk.git_sha)
                    .await?;
                walk.candidates.insert(spelling.clone(), fetched);
            }
            let fetched = walk.candidates.get(&spelling).expect("inserted above");
            // Exact definers only: the fetch suffix-matches (both
            // ways), and a twin suffix misproves — the corpus
            // `tokenize.Untokenizer` twin pair pins why. No domain
            // filter in the check: hiding happens inside the
            // attempt, so a hidden true definer must reach it.
            let exact: Vec<FunctionInfo> = fetched
                .iter()
                .filter(|func| func.qualifier.as_deref() == Some(entry.as_str()))
                .cloned()
                .collect();
            if exact.is_empty() {
                continue;
            }
            match resolve_candidates(exact, caller, true, None, &empty_macros) {
                CalleeResolution::Unresolved => {}
                hit => return Ok(hit),
            }
        }
        Ok(CalleeResolution::Unresolved)
    }

    pub async fn resolve_direct_callee_cached(
        &self,
        edge: &crate::types::CallEdge,
        caller: &crate::database::callee_resolution::CallerContext,
        git_sha: &str,
        cache: &mut crate::database::callee_resolution::ForwardResolutionCache,
    ) -> Result<crate::database::callee_resolution::CalleeResolution> {
        use crate::database::callee_resolution::{
            edge_lookup_attempts, needs_include_closure, needs_macro_lifetime_proof,
            resolve_candidates, CalleeResolution,
        };

        let manifest = self.git_manifest_cached(git_sha).await?;
        cache.sync_revision(manifest.revision(), manifest.overlay_stamp);

        if let Some(hit) = cache.get_resolution(edge, caller) {
            return Ok(hit.clone());
        }

        let mut attempts = edge_lookup_attempts(edge);
        // The walk engages upfront from gate facts: a tagged `.py`
        // edge on a known, current class truncates the bare
        // spelling by removal — it never runs while engaged.
        let engagement = self
            .python_mro_engagement(edge, caller, git_sha, &manifest, cache)
            .await?;
        if engagement.is_some() {
            attempts.retain(|(_, explicit_owner)| *explicit_owner);
        }
        let mut last_not_visible: Option<CalleeResolution> = None;
        let mut closure_loaded = false;
        let mut cached_closure = None;
        let mut final_res = None;

        for (spelling, explicit_owner) in attempts {
            let candidates = if let Some(hit) = cache.candidates_by_spelling.get(&spelling) {
                hit.clone()
            } else {
                let fetched = self
                    .find_all_functions_git_aware(&spelling, git_sha)
                    .await?;
                cache
                    .candidates_by_spelling
                    .insert(spelling.clone(), fetched.clone());
                fetched
            };
            if candidates.is_empty() {
                continue;
            }
            if !closure_loaded && needs_include_closure(&candidates, caller) {
                cached_closure = self.include_closure_for(caller, git_sha).await?;
                closure_loaded = true;
            }
            let proven_active_macros = if needs_macro_lifetime_proof(&candidates, caller) {
                self.prove_active_macros_at_site(
                    &candidates,
                    caller,
                    cached_closure.as_deref(),
                    git_sha,
                    &manifest,
                    cache,
                )
            } else {
                HashSet::new()
            };
            let resolution = resolve_candidates(
                candidates,
                caller,
                explicit_owner,
                cached_closure.as_deref(),
                &proven_active_macros,
            );
            match resolution {
                CalleeResolution::Resolved { .. } | CalleeResolution::Ambiguous { .. } => {
                    final_res = Some(resolution);
                    break;
                }
                CalleeResolution::NotVisible { .. } => {
                    if last_not_visible.is_none() {
                        last_not_visible = Some(resolution);
                    }
                }
                CalleeResolution::Unresolved => {}
            }
        }

        let owned = final_res.or(last_not_visible);
        let result = match (engagement, owned) {
            (Some(engagement), owned) => {
                let crate::types::CallEdge::Tagged { call, .. } = edge else {
                    unreachable!("engagement holds only for tagged edges");
                };
                let state = cache
                    .python_mro_state
                    .as_ref()
                    .expect("loaded by engagement");
                // A class-body assignment on the owner poisons both
                // the hit and the walk: with no `def` the assignment
                // IS the runtime winner (and no row names it), and
                // beside a `def` the two are unorderable from rows.
                // Either way the honest answer is Unresolved, never
                // the ancestor the scan would find past it.
                if state
                    .class_attrs
                    .contains_key(&(engagement.owner.clone(), (*call).clone()))
                {
                    CalleeResolution::Unresolved
                } else if let Some(owned) = owned {
                    owned
                } else {
                    // Both Unresolved paths reach here: the owner names
                    // no resolvable definer, so the MRO walk takes over.
                    // An owner-NotVisible returns below without walking:
                    // a hidden child definition wins over everything
                    // behind it. The walk's answer caches under the
                    // original key, as at base.
                    let mut walk = PythonMroWalk {
                        git_sha,
                        state: cache
                            .python_mro_state
                            .as_ref()
                            .expect("loaded by engagement"),
                        type_cache: HashMap::new(),
                        memo: HashMap::new(),
                        visiting: Vec::new(),
                        candidates: &mut cache.candidates_by_spelling,
                    };
                    self.resolve_python_mro_call(
                        call,
                        &engagement.owner,
                        &engagement.owner_file,
                        caller,
                        &mut walk,
                    )
                    .await?
                }
            }
            (_, owned) => owned.unwrap_or(CalleeResolution::Unresolved),
        };
        cache.insert_resolution(edge, caller, result.clone());
        Ok(result)
    }

    /// Resolve a direct callee from `caller`'s translation unit and build domain at `git_sha`.
    pub async fn resolve_direct_callee(
        &self,
        edge: &crate::types::CallEdge,
        caller: &crate::database::callee_resolution::CallerContext,
        git_sha: &str,
    ) -> Result<crate::database::callee_resolution::CalleeResolution> {
        let mut cache = crate::database::callee_resolution::ForwardResolutionCache::new();
        self.resolve_direct_callee_cached(edge, caller, git_sha, &mut cache)
            .await
    }

    pub async fn get_definition_arms(
        &self,
        func: &FunctionInfo,
        git_sha: &str,
    ) -> Result<Vec<crate::database::callee_resolution::CalleeArm>> {
        use crate::database::callee_resolution::{collect_configuration_arms, CalleeArm};

        let lookup_name = crate::types::qualified_name(&func.name, func.qualifier.as_deref());
        let all = self
            .find_all_functions_git_aware(&lookup_name, git_sha)
            .await?;
        let same_file_owner: Vec<FunctionInfo> = all
            .into_iter()
            .filter(|f| f.file_path == func.file_path && f.qualifier == func.qualifier)
            .collect();
        if same_file_owner.is_empty() {
            return Ok(vec![CalleeArm::from_function(func.clone())]);
        }
        Ok(collect_configuration_arms(same_file_owner, func))
    }

    /// Every definition of the name at this commit, with what each calls.
    pub async fn get_function_callees_by_definition_git_aware(
        &self,
        function_name: &str,
        git_sha: &str,
    ) -> Result<Vec<crate::types::CalleeDefinition>> {
        let (bare_name, owner_path) = crate::types::split_callee_edge(function_name);
        let dirty = self.workdir_callee_definitions(bare_name, git_sha);
        let git_manifest = self.git_manifest_cached(git_sha).await?;
        let mut definitions = if git_manifest.is_empty() {
            Vec::new()
        } else {
            self.get_function_callees_by_definition(bare_name, &git_manifest)
                .await?
        };

        // What the working directory says overrides what the commit said about
        // the same file, and a definition that exists only in an edited file
        // exists. Reporting the committed rows here would answer about a file
        // the reader has already changed.
        if !dirty.is_empty() {
            definitions.retain(|definition| {
                !dirty
                    .iter()
                    .any(|edited| edited.file_path == definition.file_path)
            });
            definitions.extend(dirty);
            definitions.sort_by(|a, b| {
                a.file_path
                    .cmp(&b.file_path)
                    .then(a.line_start.cmp(&b.line_start))
            });
        }
        if let Some(path) = owner_path {
            definitions.retain(|definition| {
                definition
                    .qualifier
                    .as_deref()
                    .is_some_and(|qualifier| crate::types::qualifier_matches_path(qualifier, path))
            });
        }
        Ok(definitions)
    }

    /// The definitions of a name in files the working directory has edited.
    fn workdir_callee_definitions(
        &self,
        name: &str,
        git_sha: &str,
    ) -> Vec<crate::types::CalleeDefinition> {
        self.with_workdir(git_sha, |workdir| {
            workdir
                .find_all_functions(name)
                .into_iter()
                .map(|function| crate::types::CalleeDefinition {
                    file_path: function.file_path.clone(),
                    line_start: function.line_start,
                    line_end: function.line_end,
                    callees: function
                        .calls
                        .clone()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|edge| edge.callee().to_string())
                        .collect(),
                    is_definition: crate::types::row_defines_the_function(
                        &function.return_type,
                        &function.body,
                    ),
                    guard: function.guard.clone(),
                    qualifier: function.qualifier.clone(),
                })
                .collect()
        })
    }

    pub async fn get_all_call_relationships(&self) -> Result<Vec<CallRelationship>> {
        // New schema: reconstruct call relationships from embedded JSON in functions table
        let table = self.connection.open_table("functions").execute().await?;
        let results = table
            .query()
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut all_relationships = Vec::new();

        for batch in results {
            if batch.num_rows() > 0 {
                let name_array = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let git_file_hash_array = batch
                    .column(2)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                // Find the calls column
                let calls_column_idx = batch
                    .schema()
                    .fields()
                    .iter()
                    .position(|f| f.name() == "calls")
                    .ok_or_else(|| anyhow::anyhow!("calls column not found in functions table"))?;
                let calls_array = batch
                    .column(calls_column_idx)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                for i in 0..batch.num_rows() {
                    let caller_name = name_array.value(i).to_string();
                    let caller_git_file_hash = git_file_hash_array.value(i).to_string();

                    if !calls_array.is_null(i) {
                        let calls_json = calls_array.value(i);
                        let calls_list = crate::database::parse_call_list(calls_json)?;
                        for callee_name in calls_list {
                            // Getting the callee's git hash would need a lookup per callee.
                            all_relationships.push(CallRelationship {
                                caller: caller_name.clone(),
                                callee: callee_name,
                                caller_git_file_hash: caller_git_file_hash.clone(),
                                callee_git_file_hash: None,
                            });
                        }
                    }
                }
            }
        }

        Ok(all_relationships)
    }

    /// Run database optimization and rebuild indices
    pub async fn optimize_database(&self) -> Result<()> {
        use colored::Colorize;

        tracing::info!(
            "\n{}",
            "═══ DATABASE OPTIMIZATION STARTED ═══".yellow().bold()
        );
        let start_time = std::time::Instant::now();
        tracing::info!("Running database optimization...");

        // Rebuild all scalar indices to ensure they're optimal
        tracing::info!("{}", "  → Rebuilding scalar indices...".cyan());
        self.rebuild_indices().await?;
        tracing::info!("{}", "  ✓ Scalar indices rebuilt".green());

        // Run table optimization
        tracing::info!("{}", "  → Optimizing tables...".cyan());
        self.optimize_tables().await?;
        tracing::info!("{}", "  ✓ Tables optimized".green());

        // Compact and cleanup (triggers compression)
        tracing::info!("{}", "  → Compacting and pruning old versions...".cyan());
        self.compact_and_cleanup().await?;
        tracing::info!("{}", "  ✓ Compaction complete".green());

        let elapsed = start_time.elapsed();
        tracing::info!(
            "{}",
            format!(
                "═══ DATABASE OPTIMIZATION COMPLETE ({:.1}s) ═══\n",
                elapsed.as_secs_f64()
            )
            .yellow()
            .bold()
        );
        tracing::info!(
            "Database optimization complete in {:.1}s",
            elapsed.as_secs_f64()
        );
        Ok(())
    }

    /// Report fragmentation and incomplete coverage of existing indices.
    /// Returns whether maintenance is needed and a diagnostic message.
    pub async fn check_optimization_health(&self) -> Result<(bool, String)> {
        self.check_health(true).await
    }

    /// Check the fragmentation thresholds used for automatic optimization.
    pub async fn check_fragmentation_health(&self) -> Result<(bool, String)> {
        self.check_health(false).await
    }

    async fn check_health(&self, check_index_coverage: bool) -> Result<(bool, String)> {
        use colored::Colorize;

        let table_names = self.connection.table_names().execute().await?;
        let mut messages = Vec::new();
        let mut index_messages = Vec::new();

        // Tables to check (prioritize the largest ones)
        let critical_tables = [
            "functions",
            "types",
            "vectors",
            "commit_vectors",
            "lore_vectors",
            "processed_files",
            "git_commits",
            "lore",
            "symbol_filename",
        ];

        let mut total_fragments = 0;
        let mut total_small_fragments = 0;

        let content_shards: Vec<_> = (0..16).map(|shard| format!("content_{shard}")).collect();
        let mut content_fragments = 0;

        for table_name in table_names {
            let critical = critical_tables.contains(&table_name.as_str());
            let content_shard = content_shards.contains(&table_name);
            if !check_index_coverage && !critical && !content_shard {
                continue;
            }

            let table = self.connection.open_table(&table_name).execute().await?;
            if check_index_coverage {
                for index in table
                    .list_indices()
                    .await
                    .with_context(|| format!("Failed to list indices for {table_name}"))?
                {
                    let name = format!("{table_name}.{}", index.name);
                    let unindexed = index
                        .num_unindexed_rows
                        .with_context(|| format!("Index coverage unavailable for {name}"))?;
                    if unindexed > 0 {
                        let rows = if unindexed == 1 { "row" } else { "rows" };
                        index_messages.push(format!("{name}: {unindexed} unindexed {rows}"));
                    }
                }
            }

            if !critical && !content_shard {
                continue;
            }

            let stats = table
                .stats()
                .await
                .with_context(|| format!("Failed to get fragment statistics for {table_name}"))?;
            let frag_stats = &stats.fragment_stats;
            total_fragments += frag_stats.num_fragments;
            total_small_fragments += frag_stats.num_small_fragments;

            if content_shard {
                content_fragments += frag_stats.num_fragments;
                continue;
            }

            // Allow incremental updates to accumulate before triggering compaction.
            if frag_stats.num_fragments > 600 {
                messages.push(format!(
                    "{}: {} fragments (auto-optimize threshold: 600)",
                    table_name.yellow(),
                    frag_stats.num_fragments.to_string().red()
                ));
            }

            // More than 50% small fragments (< 100K rows each).
            if frag_stats.num_small_fragments > 10 {
                let small_fragment_pct = (frag_stats.num_small_fragments as f64
                    / frag_stats.num_fragments as f64)
                    * 100.0;
                if small_fragment_pct > 50.0 {
                    messages.push(format!(
                        "{}: {:.1}% small fragments ({}/{})",
                        table_name.yellow(),
                        small_fragment_pct,
                        frag_stats.num_small_fragments.to_string().red(),
                        frag_stats.num_fragments
                    ));
                }
            }

            // A small mean fragment size suggests many small inserts.
            if frag_stats.lengths.mean < 1000 && stats.num_rows > 10000 {
                messages.push(format!(
                    "{}: small mean fragment size ({} rows/fragment)",
                    table_name.yellow(),
                    frag_stats.lengths.mean.to_string().red()
                ));
            }
        }

        // Content shards are expected to have more fragments in aggregate.
        if content_fragments > 3000 {
            messages.push(format!(
                "{}: {} fragments across 16 shards (threshold: 3000)",
                "content shards".yellow(),
                content_fragments.to_string().red()
            ));
        }

        let needs_maintenance = !messages.is_empty() || !index_messages.is_empty();
        let summary = if needs_maintenance {
            let mut msg = format!("{}\n", "Database needs maintenance".yellow());
            for message in messages.iter().chain(&index_messages) {
                msg.push_str(&format!("  • {}\n", message));
            }
            msg.push_str(&format!(
                "\nTotal: {} fragments ({} small)\n",
                total_fragments.to_string().yellow(),
                total_small_fragments.to_string().yellow()
            ));
            if check_index_coverage && !messages.is_empty() {
                msg.push_str("Run 'optimize_db' to address fragmentation.\n");
            }
            msg
        } else {
            let status = if check_index_coverage {
                "Database is healthy"
            } else {
                "Database fragmentation is below optimization thresholds"
            };
            format!(
                "{} {} ({} fragments, {} small)\n",
                "✓".green().bold(),
                status,
                total_fragments.to_string().green(),
                total_small_fragments.to_string().green()
            )
        };

        Ok((needs_maintenance, summary))
    }

    /// Get database storage statistics and compression info
    pub async fn get_storage_stats(&self) -> Result<()> {
        let table_names = self.connection.table_names().execute().await?;
        let mut total_rows = 0;

        println!("{}", "=== Database Storage Statistics ===".bold().green());

        // Process main tables
        for table_name in &[
            "functions",
            "types",
            "vectors",
            "commit_vectors",
            "lore_vectors",
            "processed_files",
            "git_commits",
            "lore",
            "symbol_filename",
        ] {
            if table_names.iter().any(|n| n == table_name) {
                let table = self.connection.open_table(*table_name).execute().await?;
                match table.count_rows(None).await {
                    Ok(count) => {
                        println!("{}: {} rows", table_name.cyan(), count.to_string().yellow());
                        total_rows += count;

                        // Estimate storage for functions table (largest consumer)
                        if *table_name == "functions" {
                            // Get vector statistics from the separate vectors table
                            use crate::database::vectors::VectorStore;
                            let vector_store = VectorStore::new(self.connection.clone());
                            let total_vectors = vector_store.get_stats().await.unwrap_or(0);
                            // Since we now store vectors by content hash, we can't directly
                            // correlate with function count, so we'll estimate
                            let functions_with_vectors = total_vectors; // Approximate
                            let functions_without_vectors = count - functions_with_vectors;
                            let actual_vector_storage = functions_with_vectors * 256 * 4; // bytes for actual vectors (model2vec)
                            let est_text_storage = count * 2048; // rough estimate for bodies

                            println!(
                                "  Functions with vectors: {}",
                                functions_with_vectors.to_string().green()
                            );
                            println!(
                                "  Functions without vectors: {}",
                                functions_without_vectors.to_string().cyan()
                            );
                            println!(
                                "  Vector storage: {} MB",
                                (actual_vector_storage / 1024 / 1024).to_string().yellow()
                            );
                            println!(
                                "  Estimated text storage: {} MB",
                                (est_text_storage / 1024 / 1024).to_string().yellow()
                            );

                            if functions_with_vectors > 0 {
                                let vector_efficiency =
                                    (functions_with_vectors as f64 / count as f64) * 100.0;
                                println!(
                                    "  Vector coverage: {:.1}%",
                                    vector_efficiency.to_string().bold().green()
                                );
                            }
                        }
                    }
                    Err(e) => {
                        println!("{}: Error getting count - {}", table_name.red(), e);
                    }
                }
            }
        }

        // Process content shard tables (content_0 through content_15) and aggregate stats
        let mut total_content_rows = 0;
        for shard in 0..16u8 {
            let table_name = format!("content_{shard}");
            let table = self.connection.open_table(&table_name).execute().await?;
            match table.count_rows(None).await {
                Ok(count) => {
                    total_content_rows += count;
                }
                Err(e) => {
                    println!("{}: Error getting count - {}", table_name.red(), e);
                }
            }
        }

        if total_content_rows > 0 {
            println!(
                "{}: {} rows (across 16 shards)",
                "content".cyan(),
                total_content_rows.to_string().yellow()
            );
            total_rows += total_content_rows;
        }

        println!(
            "{}: {} rows",
            "Total".bold(),
            total_rows.to_string().yellow()
        );
        println!(
            "\n{}",
            "Note: LanceDB uses columnar compression (LZ4/ZSTD) automatically".bright_black()
        );
        println!(
            "{}",
            "Vectors are stored in a separate table for deduplication and efficiency"
                .bright_black()
        );

        Ok(())
    }

    /// Optimize database files and consolidate data fragments
    pub async fn compact_database(&self) -> Result<()> {
        tracing::info!("Running database optimization to reduce file size...");

        // Step 1: Run optimization and cleanup sequence
        self.compact_and_cleanup().await?;

        // Step 2: CRITICAL - Drop old table references and recreate to release handles
        tracing::info!("Releasing old table handles and checking out latest versions...");

        // Force recreation of table connections to release old version handles
        // This is crucial for LanceDB garbage collection to work properly
        let table_names = self.connection.table_names().execute().await?;

        for table_name in &[
            "functions",
            "types",
            "vectors",
            "commit_vectors",
            "lore_vectors",
            "processed_files",
            "git_commits",
            "lore",
            "symbol_filename",
        ] {
            if table_names.iter().any(|n| n == table_name) {
                // Open table with fresh handle and checkout latest
                match self.connection.open_table(*table_name).execute().await {
                    Ok(table) => {
                        // Checkout latest version to ensure we're not holding old handles
                        if let Err(e) = table.checkout_latest().await {
                            tracing::warn!("Could not checkout latest for {}: {}", table_name, e);
                        }
                        // Table handle will be dropped automatically when it goes out of scope
                    }
                    Err(e) => {
                        tracing::warn!("Could not reopen table {}: {}", table_name, e);
                    }
                }
            }
        }

        tracing::info!("Database optimization and handle cleanup complete");
        Ok(())
    }

    /// Get compaction statistics
    pub async fn get_compaction_stats(&self) -> Result<()> {
        let table_names = self.connection.table_names().execute().await?;

        println!(
            "{}",
            "=== Database Compaction Statistics ===".bold().green()
        );

        // Process main tables
        for table_name in &[
            "functions",
            "types",
            "vectors",
            "commit_vectors",
            "lore_vectors",
            "processed_files",
            "git_commits",
            "lore",
            "symbol_filename",
        ] {
            if table_names.iter().any(|n| n == table_name) {
                let table = self.connection.open_table(*table_name).execute().await?;

                match table.count_rows(None).await {
                    Ok(count) => {
                        println!("{}: {} rows", table_name.cyan(), count.to_string().yellow());

                        // Try to get more detailed stats if available
                        // Note: Specific LanceDB version info may not be accessible in all versions
                    }
                    Err(e) => {
                        println!("{}: Error - {}", table_name.red(), e);
                    }
                }
            }
        }

        // Process content shard tables (content_0 through content_15)
        let mut total_content_rows = 0;
        for shard in 0..16u8 {
            let table_name = format!("content_{shard}");
            let table = self.connection.open_table(&table_name).execute().await?;
            match table.count_rows(None).await {
                Ok(count) => {
                    total_content_rows += count;
                }
                Err(e) => {
                    println!("{}: Error - {}", table_name.red(), e);
                }
            }
        }

        if total_content_rows > 0 {
            println!(
                "{}: {} rows (across 16 shards)",
                "content".cyan(),
                total_content_rows.to_string().yellow()
            );
        }

        println!("\n{}", "Tips for compaction and cleanup:".bold().cyan());
        println!("• Run 'compact_db' periodically after large data imports");
        println!(
            "• Current implementation uses optimize() + checkout_latest() + handle management"
        );
        println!("• If database keeps growing, the LanceDB version may not expose cleanup_old_versions()");
        println!("• Manual cleanup may require external tools or newer LanceDB versions");
        println!("• Check LanceDB logs for actual cleanup statistics");

        Ok(())
    }

    // clear_call_relationships removed - calls table no longer exists

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Centralized git file hash resolution for all stores
    /// Resolves file paths to git blob hashes at a specific commit using gitoxide
    pub async fn resolve_git_file_hashes(
        &self,
        file_paths: &[String],
        git_sha: &str,
    ) -> Result<std::collections::HashMap<String, String>> {
        match crate::git::resolve_files_at_commit(&self.git_repo_path, git_sha, file_paths) {
            Ok(resolved_hashes) => {
                // If no files were resolved, log this as a warning
                if resolved_hashes.is_empty() {
                    tracing::warn!(
                        "No files were resolved at commit {} in repository {}",
                        git_sha,
                        self.git_repo_path
                    );
                }

                Ok(resolved_hashes)
            }
            Err(e) => {
                tracing::error!("DatabaseManager::resolve_git_file_hashes: Failed to resolve git files at commit {}: {}", git_sha, e);
                tracing::error!("Repository path: {}", self.git_repo_path);
                tracing::error!("Requested file paths: {:?}", file_paths);
                Ok(std::collections::HashMap::new()) // Return empty map instead of failing, let caller handle
            }
        }
    }

    // Processed files operations

    /// Record that a file has been processed with the given git SHA and file content hash
    pub async fn mark_file_processed(
        &self,
        file: String,
        git_sha: Option<String>,
        git_file_sha: String,
        language: crate::Language,
    ) -> Result<()> {
        let record = ProcessedFileRecord {
            file,
            git_sha,
            git_file_sha,
            extractor_version: Some(crate::extractor_version(language)),
        };
        self.processed_file_store.insert(record).await
    }

    /// Record multiple processed files
    pub async fn mark_files_processed(&self, records: Vec<ProcessedFileRecord>) -> Result<()> {
        self.processed_file_store.insert_batch(records).await
    }

    /// Check if a file has been processed with the given git SHA and file content hash
    pub async fn is_file_processed(&self, git_file_sha: &str) -> Result<bool> {
        self.processed_file_store.is_processed(git_file_sha).await
    }

    /// Check if a blob has been processed at a path. The blob alone does
    /// not qualify: a moved file re-analyzes under its new path.
    pub async fn is_file_processed_at_path(&self, git_file_sha: &str, file: &str) -> Result<bool> {
        self.processed_file_store
            .is_processed_at(git_file_sha, file)
            .await
    }

    /// Get all processed files for a specific git SHA
    pub async fn get_processed_files_for_git_sha(
        &self,
        git_sha: Option<&str>,
    ) -> Result<Vec<ProcessedFileRecord>> {
        self.processed_file_store
            .get_processed_files_for_git_sha(git_sha)
            .await
    }

    /// Remove processed file records for a specific git SHA (useful when git head changes)
    pub async fn clear_processed_files_for_git_sha(&self, git_sha: Option<&str>) -> Result<()> {
        self.processed_file_store.remove_for_git_sha(git_sha).await
    }

    /// Remove a specific processed file record
    pub async fn unmark_file_processed(
        &self,
        file: &str,
        git_sha: Option<&str>,
        git_file_sha: &str,
    ) -> Result<()> {
        self.processed_file_store
            .remove_file(file, git_sha, git_file_sha)
            .await
    }

    /// Get total count of processed files
    pub async fn get_processed_files_count(&self) -> Result<usize> {
        self.processed_file_store.count().await
    }

    /// Get all processed file records
    pub async fn get_all_processed_files(&self) -> Result<Vec<ProcessedFileRecord>> {
        self.processed_file_store.get_all().await
    }

    /// The architectures this index holds, sorted, from the paths it read.
    ///
    /// Empty on a tree that has no architectures, which is every tree that
    /// is not Linux-shaped. A caller that offers an architecture constraint
    /// checks a reader's pin against this rather than against the list of
    /// architectures Linux has: on a tree with no architectures the
    /// constraint admits everything, so a pin that is accepted there is a
    /// filter that silently does nothing.
    ///
    /// Only the kernel's architectures. An architecture pin resolves to the
    /// kernel build for that architecture, so offering one that exists only
    /// under `tools/` -- `tools/perf/arch/x86`, `tools/arch/arm64` -- would
    /// accept a pin that then admits no definition at all, which is the same
    /// silent no-op one step later.
    pub async fn indexed_architectures(&self) -> Result<Vec<&'static str>> {
        let paths = self
            .processed_file_store
            .files_under_an_arch_directory()
            .await?;
        let mut arches: Vec<&'static str> = paths
            .iter()
            .map(|path| crate::domain::domain_of(path))
            .filter(|domain| domain.program == crate::domain::Program::Kernel)
            .filter_map(|domain| domain.arch)
            .collect();
        arches.sort_unstable();
        arches.dedup();
        Ok(arches)
    }

    /// Get all symbol-filename pairs
    pub async fn get_all_symbol_filename_pairs(&self) -> Result<Vec<(String, String)>> {
        self.symbol_filename_store.get_all().await
    }

    /// Get all existing git file SHAs from processed files for deduplication (optimized streaming version)
    pub async fn get_existing_git_file_shas(&self) -> Result<std::collections::HashSet<String>> {
        // Use the optimized method that only loads git_file_sha column
        self.processed_file_store.get_all_git_file_shas().await
    }

    /// Get file/git_file_sha pairs for pipeline deduplication (optimized for large datasets)
    pub async fn get_processed_file_pairs(
        &self,
    ) -> Result<std::collections::HashSet<(String, String)>> {
        // Use the optimized method that only loads the two needed columns
        self.processed_file_store.get_all_file_git_sha_pairs().await
    }

    // ==================== Branch Management =============
    /// Record that a branch has been indexed at a specific commit
    pub async fn record_branch_indexed(
        &self,
        branch_name: &str,
        tip_commit: &str,
        remote: Option<&str>,
    ) -> Result<()> {
        use crate::database::branches::IndexedBranchInfo;
        let info = IndexedBranchInfo {
            branch_name: branch_name.to_string(),
            tip_commit: tip_commit.to_string(),
            indexed_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
            remote: remote.map(|s| s.to_string()),
        };
        self.branch_store.record_branch_indexed(&info).await
    }

    /// Get the tip commit for a specific branch
    pub async fn get_branch_tip(&self, branch_name: &str) -> Result<Option<String>> {
        self.branch_store.get_branch_tip(branch_name).await
    }

    /// Get full information about a specific indexed branch
    pub async fn get_indexed_branch_info(
        &self,
        branch_name: &str,
    ) -> Result<Option<crate::database::branches::IndexedBranchInfo>> {
        self.branch_store.get_branch_info(branch_name).await
    }

    /// List all indexed branches
    pub async fn list_indexed_branches(
        &self,
    ) -> Result<Vec<crate::database::branches::IndexedBranchInfo>> {
        self.branch_store.list_indexed_branches().await
    }

    /// Check if a branch is indexed at the current tip commit
    pub async fn is_branch_current(&self, branch_name: &str, current_tip: &str) -> Result<bool> {
        self.branch_store
            .is_branch_current(branch_name, current_tip)
            .await
    }

    /// Remove a branch record (used when branch is deleted)
    pub async fn remove_indexed_branch(&self, branch_name: &str) -> Result<()> {
        self.branch_store.remove_branch(branch_name).await
    }

    /// Remove all branches for a specific remote
    pub async fn remove_branches_by_remote(&self, remote: &str) -> Result<usize> {
        self.branch_store.remove_branches_by_remote(remote).await
    }

    /// Get all branches that point to a specific commit
    pub async fn get_branches_at_commit(
        &self,
        commit_sha: &str,
    ) -> Result<Vec<crate::database::branches::IndexedBranchInfo>> {
        self.branch_store.get_branches_at_commit(commit_sha).await
    }

    /// Get count of indexed branches
    pub async fn get_indexed_branch_count(&self) -> Result<usize> {
        self.branch_store.count().await
    }

    // ==================== End Branch Management =============
    // ---- Revision reporting -----------------------------------------------

    /// Revisions that contain a file blob, via `processed_files`.
    ///
    /// `git_file_hash` is the blob id stored on each row. Reading
    /// `processed_files` costs ~0.08s for the whole table versus 0.36s for
    /// `git ls-tree`; this helper reads only the rows for one hash.
    pub async fn revisions_for_file_hash(&self, git_file_hash: &str) -> Result<Vec<String>> {
        self.processed_file_store
            .get_revisions_for_file_hash(git_file_hash)
            .await
    }

    /// Branches that contain a file blob, via `revisions_for_file_hash`
    /// plus the indexed branch tips. Sorted by branch name for stable output.
    pub async fn branches_for_file_hash(
        &self,
        git_file_hash: &str,
    ) -> Result<Vec<crate::database::branches::IndexedBranchInfo>> {
        let revisions = self.revisions_for_file_hash(git_file_hash).await?;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for rev in revisions {
            for branch in self.branch_store.get_branches_at_commit(&rev).await? {
                if seen.insert(branch.branch_name.clone()) {
                    out.push(branch);
                }
            }
        }
        out.sort_by(|a, b| a.branch_name.cmp(&b.branch_name));
        Ok(out)
    }

    /// Where a symbol of a given name was found: distinct revisions and
    /// branches that hold at least one row for it. Reads `functions` for the
    /// name, then `processed_files` for each distinct hash. No caller uses
    /// this yet; it is the read side of "not at this revision, present on
    /// ...".
    pub async fn symbol_revisions(
        &self,
        name: &str,
    ) -> Result<(
        Vec<String>,
        Vec<crate::database::branches::IndexedBranchInfo>,
    )> {
        let rows = self
            .function_store
            .find_all_by_name_unfiltered(name)
            .await?;
        let mut hashes: std::collections::HashSet<String> = std::collections::HashSet::new();
        for row in &rows {
            hashes.insert(row.git_file_hash.clone());
        }
        let mut rev_set = std::collections::HashSet::new();
        for hash in hashes {
            for rev in self.revisions_for_file_hash(&hash).await? {
                rev_set.insert(rev);
            }
        }
        let mut revisions: Vec<String> = rev_set.into_iter().collect();
        revisions.sort();
        let mut branches = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for rev in &revisions {
            for b in self.branch_store.get_branches_at_commit(rev).await? {
                if seen.insert(b.branch_name.clone()) {
                    branches.push(b);
                }
            }
        }
        branches.sort_by(|a, b| a.branch_name.cmp(&b.branch_name));
        Ok((revisions, branches))
    }

    pub async fn get_existing_function_names(&self) -> Result<std::collections::HashSet<String>> {
        use futures::TryStreamExt;

        let table = self.connection.open_table("functions").execute().await?;
        let results = table
            .query()
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut function_names = std::collections::HashSet::new();

        for batch in results {
            if batch.num_rows() == 0 {
                continue;
            }

            let name_array = batch
                .column(0)
                .as_any()
                .downcast_ref::<arrow::array::StringArray>()
                .unwrap();

            for i in 0..batch.num_rows() {
                let function_name = name_array.value(i);
                function_names.insert(function_name.to_string());
            }
        }

        tracing::debug!(
            "Loaded {} existing function names for call relationship filtering",
            function_names.len()
        );
        Ok(function_names)
    }

    // Incremental scan support methods

    /// Determine which files need to be rescanned for incremental updates
    /// Given commitA and commitB, finds all files that should be processed
    pub async fn get_files_for_incremental_scan(
        &self,
        commit_a: &str,
        commit_b: &str,
    ) -> Result<std::collections::HashSet<String>> {
        use crate::git::{get_changed_files, ChangeType};

        tracing::info!(
            "Calculating files for incremental scan from {} to {}",
            commit_a,
            commit_b
        );

        // Step 1: Get directly changed files between commits
        let changed_files = get_changed_files(&self.git_repo_path, commit_a, commit_b)?;
        let mut files_to_scan = std::collections::HashSet::new();

        // Add all directly changed files (except deleted ones)
        for changed_file in &changed_files {
            if changed_file.change_type != ChangeType::Deleted {
                files_to_scan.insert(changed_file.path.clone());
            }
        }

        tracing::info!("Found {} directly changed files", files_to_scan.len());

        // Step 2: Find files connected via relationship tables
        let connected_files = self.find_files_connected_to_changes(&changed_files).await?;
        files_to_scan.extend(connected_files);

        tracing::info!("Total files for incremental scan: {}", files_to_scan.len());

        Ok(files_to_scan)
    }

    /// Find files that are connected to changed files via call graphs and type relationships
    async fn find_files_connected_to_changes(
        &self,
        changed_files: &[crate::git::ChangedFile],
    ) -> Result<std::collections::HashSet<String>> {
        let mut connected_files = std::collections::HashSet::new();

        // Collect all file paths that changed
        let changed_file_paths: std::collections::HashSet<String> =
            changed_files.iter().map(|cf| cf.path.clone()).collect();

        tracing::debug!(
            "Finding files connected to {} changed files",
            changed_file_paths.len()
        );
        for (i, file) in changed_file_paths.iter().enumerate() {
            tracing::debug!("  Changed file {}: {}", i + 1, file);
        }

        // Step 1: Find files connected via call relationships
        let call_connected = self.find_files_connected_via_calls(changed_files).await?;
        connected_files.extend(call_connected.iter().cloned());
        tracing::debug!("Found {} files connected via calls", call_connected.len());

        // Step 2 & 3: Function-type and type-type relationship tracking disabled
        // (will be reimplemented using embedded calls/types columns)

        // Remove files that are already in the changed files list
        connected_files.retain(|f| !changed_file_paths.contains(f));

        tracing::info!(
            "Found {} additional files connected to changes",
            connected_files.len()
        );
        if !connected_files.is_empty() {
            tracing::info!("Connected files:");
            for (i, file) in connected_files.iter().enumerate() {
                tracing::info!("  Connected file {}: {}", i + 1, file);
            }
        }

        Ok(connected_files)
    }

    /// Find files connected via call relationships (optimized with pre-loaded mappings)
    /// If fileA changes, find all files that:
    /// 1. Call functions in fileA (callers of changed functions)
    /// 2. Contain functions called by fileA (callees of changed functions)
    async fn find_files_connected_via_calls(
        &self,
        changed_files: &[crate::git::ChangedFile],
    ) -> Result<std::collections::HashSet<String>> {
        // TODO: Reimplement this method using embedded JSON calls columns instead of the old calls table
        // The calls table no longer exists - call relationships are now embedded in function JSON columns
        // This method should:
        // 1. Read the calls JSON column from functions table
        // 2. Parse the JSON arrays to find call relationships
        // 3. Find files connected to changed files via these relationships

        let _changed_file_paths: std::collections::HashSet<String> =
            changed_files.iter().map(|cf| cf.path.clone()).collect();

        tracing::debug!("Call connection analysis disabled - calls table removed, embedded JSON approach not yet implemented");
        tracing::debug!(
            "Returning empty set for {} changed files",
            changed_files.len()
        );

        // Return empty set until reimplemented
        Ok(std::collections::HashSet::new())
    }

    /// Search function bodies using regex patterns via LanceDB.
    ///
    /// A positive limit stops after finding one extra eligible function. Errors
    /// in unread shards or batches are not observed. Zero scans all matches.
    pub async fn grep_function_bodies(
        &self,
        pattern: &str,
        path_pattern: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<FunctionInfo>, bool)> {
        self.grep_function_bodies_at_revision(pattern, path_pattern, limit, None)
            .await
    }

    /// Search function bodies at the specified git commit, with the working copy
    /// overlay when that commit is checked out. As with [`Self::grep_function_bodies`],
    /// a positive limit can leave the tail of the search unread.
    pub async fn grep_function_bodies_git_aware(
        &self,
        pattern: &str,
        path_pattern: Option<&str>,
        limit: usize,
        git_sha: &str,
    ) -> Result<(Vec<FunctionInfo>, bool)> {
        self.grep_function_bodies_at_revision(pattern, path_pattern, limit, Some(git_sha))
            .await
    }

    async fn grep_function_bodies_at_revision(
        &self,
        pattern: &str,
        path_pattern: Option<&str>,
        limit: usize,
        git_sha: Option<&str>,
    ) -> Result<(Vec<FunctionInfo>, bool)> {
        let path_regex = path_pattern
            .map(|path| {
                regex::RegexBuilder::new(path)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| anyhow::anyhow!("Invalid path regex '{path}': {e}"))
            })
            .transpose()?;

        if limit > 0 {
            return self
                .grep_function_bodies_limited(
                    pattern,
                    path_pattern,
                    path_regex.as_ref(),
                    limit,
                    git_sha,
                )
                .await;
        }

        let (mut results, overlaid) = git_sha
            .map(|sha| self.search_workdir(sha, |w| w.grep_functions(pattern, path_pattern)))
            .unwrap_or_default();
        let workdir_count = results.len();

        let batches = self.grep_function_batches(pattern).await?;
        let mut candidates = Vec::new();
        for batch in &batches {
            let paths = crate::database::get_column::<StringArray>(batch, "file_path")?;
            let hashes = crate::database::get_column::<StringArray>(batch, "git_file_hash")?;
            for row in 0..batch.num_rows() {
                let path = paths.value(row);
                if !overlaid.contains(path)
                    && path_regex.as_ref().is_none_or(|re| re.is_match(path))
                {
                    candidates.push((batch, row, path, hashes.value(row)));
                }
            }
        }

        let candidate_count = candidates.len();
        let resolved_hashes = if let Some(sha) = git_sha.filter(|_| !candidates.is_empty()) {
            let paths: Vec<String> = candidates
                .iter()
                .map(|&(_, _, path, _)| path)
                .collect::<HashSet<_>>()
                .into_iter()
                .map(str::to_owned)
                .collect();
            Some(self.resolve_git_file_hashes(&paths, sha).await?)
        } else {
            None
        };

        let mut selected = Vec::new();
        for (batch, row, path, hash) in candidates {
            if resolved_hashes
                .as_ref()
                .is_some_and(|hashes| hashes.get(path).is_none_or(|expected| expected != hash))
            {
                continue;
            }
            // Decode only eligible rows. An unreadable row does not consume
            // a result slot or count as an additional match.
            match self
                .function_store
                .extract_function_metadata_from_batch(batch, row)
            {
                Ok(Some(meta)) => selected.push(meta),
                Ok(None) => {}
                Err(e) => tracing::warn!("Skipping row {row} in batch: {e}"),
            }
        }

        results.extend(self.function_store.load_function_bodies(selected).await?);
        if let Some(sha) = git_sha {
            tracing::info!(
                "Git-aware grep: pattern '{}' found {} DB candidates + {} workdir matches, returned {} at git commit {}",
                pattern,
                candidate_count,
                workdir_count,
                results.len(),
                sha
            );
        }
        Ok((results, false))
    }

    /// Find function rows whose body hashes match a regex in the content shards.
    async fn grep_function_batches(&self, pattern: &str) -> Result<Vec<RecordBatch>> {
        use futures::stream::{self, StreamExt};

        // Only escape single quotes for SQL string literal - preserve backslashes for regex.
        let escaped_pattern = pattern.replace("'", "''");
        let where_clause = format!("regexp_like(content, '{escaped_pattern}')");
        let mut matching_hashes = Vec::new();
        for shard in 0..16u8 {
            let table_name = format!("content_{shard}");
            let content_table = self.connection.open_table(&table_name).execute().await?;
            let mut batches = content_table
                .query()
                .select(Select::columns(&["blake3_hash"]))
                .only_if(&where_clause)
                .execute()
                .await?;

            while let Some(batch) = batches.try_next().await? {
                let hashes = crate::database::get_column::<StringArray>(&batch, "blake3_hash")?;
                matching_hashes.extend(hashes.iter().flatten().map(str::to_owned));
            }
        }

        let hash_count = matching_hashes.len();
        if hash_count == 0 {
            return Ok(Vec::new());
        }

        // Use one query for small sets and parallel chunks for large sets.
        let available_cores = std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4);
        let parallel_threshold = if available_cores >= 8 { 1000 } else { 2000 };
        let chunk_size = if hash_count <= parallel_threshold {
            hash_count
        } else {
            500
        };

        let start = std::time::Instant::now();
        let functions_table = self.connection.open_table("functions").execute().await?;
        let mut chunks = stream::iter(matching_hashes.chunks(chunk_size))
            .map(|chunk| {
                let functions_table = &functions_table;
                async move {
                    let hash_list: Vec<_> = chunk.iter().map(|hash| format!("'{hash}'")).collect();
                    let in_clause = hash_list.join(", ");
                    let filter = format!("body_hash IN ({in_clause})");

                    functions_table
                        .query()
                        .only_if(filter)
                        .execute()
                        .await?
                        .try_collect::<Vec<_>>()
                        .await
                }
            })
            .buffer_unordered(available_cores.min(16));

        let mut batches: Vec<RecordBatch> = Vec::new();
        while let Some(chunk) = chunks.try_next().await? {
            batches.extend(chunk);
        }
        tracing::debug!(
            "Function body grep: pattern '{}' matched {} content entries and {} function rows in {:?}",
            pattern,
            hash_count,
            batches.iter().map(RecordBatch::num_rows).sum::<usize>(),
            start.elapsed()
        );
        Ok(batches)
    }

    /// Efficient callers function implementation following the 4-step algorithm:
    /// 1. Identify git commit SHA (passed as argument or default to current commit)
    /// 2. Generate manifest of all file SHAs in that git commit
    /// 3. Find functions that call the target function using efficient LanceDB query
    /// 4. Report the results
    pub async fn find_callers_efficient(
        &self,
        target_function: &str,
        git_sha: Option<&str>,
    ) -> Result<Vec<FunctionInfo>> {
        let total_start = std::time::Instant::now();
        tracing::info!(
            "Starting efficient callers search for function: {}",
            target_function
        );

        // Step 1: Identify git commit SHA
        let step1_start = std::time::Instant::now();
        let effective_git_sha = match git_sha {
            Some(sha) => {
                tracing::info!("Using provided git commit SHA: {}", sha);
                sha.to_string()
            }
            None => {
                // Default to current commit
                match crate::git::get_git_sha(&self.git_repo_path) {
                    Ok(Some(current_sha)) => {
                        tracing::info!("Using current git commit SHA: {}", current_sha);
                        current_sha
                    }
                    Ok(None) => {
                        tracing::warn!(
                            "Not in a git repository, falling back to non-git-aware search"
                        );
                        return self.find_callers_non_git_aware(target_function).await;
                    }
                    Err(e) => {
                        tracing::error!("Failed to get current git SHA: {}, falling back to non-git-aware search", e);
                        return self.find_callers_non_git_aware(target_function).await;
                    }
                }
            }
        };
        tracing::info!(
            "find_callers_efficient: Step 1 (identify git SHA) took {:?}",
            step1_start.elapsed()
        );

        // Step 2: Generate manifest of all file SHAs in that git commit
        let step2_start = std::time::Instant::now();
        tracing::info!(
            "Generating complete git file manifest for commit: {}",
            effective_git_sha
        );
        let git_manifest = self.git_manifest_cached(&effective_git_sha).await?;
        tracing::info!(
            "Generated manifest with {} files at commit {}",
            git_manifest.len(),
            effective_git_sha
        );
        tracing::info!(
            "find_callers_efficient: Step 2 (generate git manifest) took {:?}",
            step2_start.elapsed()
        );

        if git_manifest.is_empty() {
            tracing::warn!("No files found in git commit {}", effective_git_sha);
            return Ok(Vec::new());
        }

        // Step 3: Find functions that call the target function using efficient LanceDB query
        let step3_start = std::time::Instant::now();
        tracing::info!("Searching for functions that call: {}", target_function);

        // Use the new embedded JSON schema to find all potential callers
        let all_callers = self.get_function_callers(target_function).await?;
        if all_callers.is_empty() {
            tracing::info!("No functions call '{}' in database", target_function);
            return Ok(Vec::new());
        }

        tracing::info!(
            "Found {} potential callers, filtering against {} files in git manifest",
            all_callers.len(),
            git_manifest.len()
        );

        // Get function details for all callers
        let caller_functions = self.function_store.get_by_names(&all_callers).await?;
        if caller_functions.is_empty() {
            tracing::warn!("No caller function details found");
            return Ok(Vec::new());
        }
        tracing::info!("find_callers_efficient: Step 3 (find potential callers) took {:?}, found {} potential callers",
            step3_start.elapsed(), all_callers.len());

        // Step 4: Filter callers to only those that exist in the git manifest and report results
        let step4_start = std::time::Instant::now();
        let mut valid_callers = Vec::new();

        for caller_name in &all_callers {
            if let Some(func) = caller_functions.get(caller_name).and_then(|f| f.first()) {
                // Check if this function's file SHA matches the git manifest
                if let Some(expected_hash) = git_manifest.hash_of(&func.file_path) {
                    if func.git_file_hash == expected_hash {
                        valid_callers.push(func.clone());
                        tracing::debug!(
                            "Valid caller: {} in {} (hash: {})",
                            func.name,
                            func.file_path,
                            func.git_file_hash
                        );
                    } else {
                        tracing::debug!(
                            "Filtered out caller: {} in {} (hash mismatch: {} vs {})",
                            func.name,
                            func.file_path,
                            func.git_file_hash,
                            expected_hash
                        );
                    }
                } else {
                    tracing::debug!(
                        "Filtered out caller: {} in {} (file not found in git manifest)",
                        func.name,
                        func.file_path
                    );
                }
            }
        }
        tracing::info!(
            "find_callers_efficient: Step 4 (filter callers against manifest) took {:?}",
            step4_start.elapsed()
        );

        tracing::info!(
            "Found {} valid callers for '{}' at git commit {}",
            valid_callers.len(),
            target_function,
            effective_git_sha
        );

        tracing::info!(
            "find_callers_efficient: TOTAL time {:?}, found {} valid callers",
            total_start.elapsed(),
            valid_callers.len()
        );
        Ok(valid_callers)
    }

    /// The manifest for a revision, walking the tree only when it is not the
    /// one already in hand. Refreshes the overlay when due, and reuses the
    /// cached manifest only while it applied the same overlay.
    ///
    /// `callers` asks twice — once for direct callers, once for indirect —
    /// and each walk reads about 90,000 entries on a Linux tree. The cache
    /// holds one revision: a query asks about one, and the second ask is
    /// where the saving is.
    pub async fn git_manifest_cached(&self, git_sha: &str) -> Result<GitManifest> {
        self.ensure_workdir_index_built(git_sha);
        let stamp = self.read_workdir(git_sha, |_, stamp| Some(stamp));
        if let Some(manifest) = self.manifest_cache.read().unwrap().as_ref() {
            if manifest.revision() == git_sha && manifest.overlay_stamp == stamp {
                return Ok(manifest.clone());
            }
        }
        let manifest = std::sync::Arc::new(self.manifest_from_overlay(git_sha));
        *self.manifest_cache.write().unwrap() = Some(manifest.clone());
        Ok(manifest)
    }

    /// A manifest for `git_sha`, including the paths modified or deleted in
    /// the working copy when the overlay is eligible for that revision.
    pub async fn generate_git_manifest(
        &self,
        git_sha: &str,
    ) -> Result<crate::database::resolution::RevisionPaths> {
        self.ensure_workdir_index_built(git_sha);
        Ok(self.manifest_from_overlay(git_sha))
    }

    fn manifest_from_overlay(&self, git_sha: &str) -> crate::database::resolution::RevisionPaths {
        let (dirty, deleted, overlay_stamp) = self.read_workdir(git_sha, |w, stamp| {
            (
                w.dirty_file_paths().clone(),
                w.deleted_file_paths().clone(),
                Some(stamp),
            )
        });
        let valid = self.revision_resolves(git_sha);
        let mut manifest = crate::database::resolution::RevisionPaths::new_lazy(
            std::path::PathBuf::from(&self.git_repo_path),
            git_sha.to_string(),
            dirty,
            deleted,
            valid,
        );
        manifest.overlay_stamp = overlay_stamp;
        manifest
    }

    /// Fallback callers search when not in git repository
    async fn find_callers_non_git_aware(&self, target_function: &str) -> Result<Vec<FunctionInfo>> {
        tracing::info!(
            "Performing non-git-aware callers search for: {}",
            target_function
        );

        let all_callers = self.get_function_callers(target_function).await?;
        if all_callers.is_empty() {
            return Ok(Vec::new());
        }

        let caller_functions = self.function_store.get_by_names(&all_callers).await?;
        let callers_vec: Vec<FunctionInfo> = caller_functions
            .into_values()
            .filter_map(|mut candidates| {
                if candidates.is_empty() {
                    None
                } else {
                    Some(candidates.swap_remove(0))
                }
            })
            .collect();

        tracing::info!(
            "Found {} callers for '{}' (non-git-aware)",
            callers_vec.len(),
            target_function
        );
        Ok(callers_vec)
    }

    // Content operations for deduplication

    /// Store content and return the blake3 hash
    pub async fn store_content(&self, content: &str) -> Result<String> {
        self.content_store.store_content(content).await
    }

    /// Store content and return hex hash
    pub async fn store_content_with_hex_hash(&self, content: &str) -> Result<String> {
        self.content_store
            .store_content_with_hex_hash(content)
            .await
    }

    /// Get content by blake3 hash
    pub async fn get_content(&self, blake3_hash: &str) -> Result<Option<String>> {
        self.content_store.get_content(blake3_hash).await
    }

    /// Get content by blake3 hash hex string
    pub async fn get_content_by_hex(&self, blake3_hash_hex: &str) -> Result<Option<String>> {
        self.content_store.get_content_by_hex(blake3_hash_hex).await
    }

    /// Bulk fetch content for multiple hashes - optimized for dump operations
    pub async fn get_content_bulk(
        &self,
        hashes: &[String],
    ) -> Result<std::collections::HashMap<String, String>> {
        self.content_store.get_content_bulk(hashes).await
    }

    /// Check if content exists by hash
    pub async fn content_exists(&self, blake3_hash: &str) -> Result<bool> {
        self.content_store.content_exists(blake3_hash).await
    }

    /// Insert a batch of content items
    pub async fn insert_content_batch(&self, content_items: Vec<ContentInfo>) -> Result<()> {
        self.content_store.insert_batch(content_items).await
    }

    /// Get all content (for debugging/analysis)
    pub async fn get_all_content(&self) -> Result<Vec<ContentInfo>> {
        self.content_store.get_all().await
    }

    /// Get statistics about content storage
    pub async fn get_content_stats(&self) -> Result<crate::database::content::ContentStats> {
        self.content_store.get_stats().await
    }

    // ============================================================================
    // Git Manifest-based optimization methods for bulk operations
    // ============================================================================

    /// Check if a function exists at git commit using pre-generated manifest (fast)
    async fn function_exists_in_manifest(
        &self,
        function_name: &str,
        git_manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<bool> {
        // Get all functions with this name (non-git-aware, fast database query)
        let all_functions = self
            .function_store
            .find_all_by_name_unfiltered(function_name)
            .await?;

        // Check if any function exists in the git manifest (fast HashMap lookup)
        for func in &all_functions {
            if let Some(expected_hash) = git_manifest.hash_of(&func.file_path) {
                if func.git_file_hash == expected_hash {
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }

    /// Get function callees using pre-generated manifest (fast)
    /// Every definition of the name that this revision holds, with what each
    /// one calls.
    ///
    /// Collapsing these to one answer is how `calls pr_warn` came to report
    /// `fprintf` and `va_end`: nine definitions exist, and the one picked was a
    /// userspace copy no kernel caller can reach. A reader given the file each
    /// set came from can tell which applies; a reader given one set cannot tell
    /// there was a choice.
    pub async fn get_function_callees_by_definition(
        &self,
        function_name: &str,
        git_manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Vec<crate::types::CalleeDefinition>> {
        // Query functions table directly - efficient, doesn't fetch bodies
        let escaped_name = function_name.replace("'", "''");
        let table = self.connection.open_table("functions").execute().await?;

        let results = table
            .query()
            .only_if(format!("name = '{escaped_name}'"))
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        // Filter by git hash and collect matching functions
        let mut matches = Vec::new();

        for batch in results {
            if batch.num_rows() > 0 {
                let file_path_array = batch
                    .column(1)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let git_file_hash_array = batch
                    .column(2)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let line_start_array = batch
                    .column(3)
                    .as_any()
                    .downcast_ref::<arrow::array::Int64Array>()
                    .unwrap();
                let line_end_array = batch
                    .column(4)
                    .as_any()
                    .downcast_ref::<arrow::array::Int64Array>()
                    .unwrap();

                // Find the calls column
                let calls_column_idx = batch
                    .schema()
                    .fields()
                    .iter()
                    .position(|f| f.name() == "calls")
                    .ok_or_else(|| anyhow::anyhow!("calls column not found in functions table"))?;
                let calls_array = batch
                    .column(calls_column_idx)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let body_hash_array = batch
                    .schema()
                    .fields()
                    .iter()
                    .position(|f| f.name() == "body_hash")
                    .and_then(|index| {
                        batch
                            .column(index)
                            .as_any()
                            .downcast_ref::<arrow::array::StringArray>()
                    });
                let guard_array = batch
                    .column_by_name("guard")
                    .and_then(|column| column.as_any().downcast_ref::<arrow::array::StringArray>());
                let qualifier_array = batch
                    .column_by_name("qualifier")
                    .and_then(|column| column.as_any().downcast_ref::<arrow::array::StringArray>());

                for i in 0..batch.num_rows() {
                    let file_path = file_path_array.value(i);
                    let git_file_hash = git_file_hash_array.value(i);
                    let guard = guard_array
                        .map(|array| array.value(i).to_string())
                        .filter(|guard| !guard.is_empty());
                    let qualifier = qualifier_array
                        .map(|array| array.value(i).to_string())
                        .filter(|qualifier| !qualifier.is_empty());
                    let body_hash = body_hash_array.and_then(|array| {
                        array
                            .is_valid(i)
                            .then(|| array.value(i).to_string())
                            .filter(|hash| !hash.is_empty())
                    });

                    // Fast manifest lookup
                    if let Some(expected_hash) = git_manifest.hash_of(file_path) {
                        if git_file_hash == expected_hash {
                            // Parse the calls JSON
                            let calls = if calls_array.is_null(i) {
                                None
                            } else {
                                Some(crate::database::parse_call_list(calls_array.value(i))?)
                            };

                            // Collect lightweight info for selection
                            matches.push((
                                file_path.to_string(),
                                line_start_array.value(i) as u32,
                                line_end_array.value(i) as u32,
                                calls,
                                body_hash,
                                guard,
                                qualifier,
                            ));
                        }
                    }
                }
            }
        }

        // Whether each row defines the name or only declares it. The row's own
        // text decides, so it is read here -- for the handful of rows that
        // share one name, not for the table.
        let mut definitions: Vec<crate::types::CalleeDefinition> = Vec::new();
        for (file_path, line_start, line_end, calls, body_hash, guard, qualifier) in matches {
            let text = match &body_hash {
                Some(hash) => self.get_content(hash).await?.unwrap_or_default(),
                None => String::new(),
            };
            definitions.push(crate::types::CalleeDefinition {
                file_path,
                line_start,
                line_end,
                callees: calls.unwrap_or_default(),
                // The one place that cannot use `row_defines_the_function`:
                // this reads the stored text by content hash and has no return
                // type beside it. The two agree wherever both can answer -- a
                // macro's text starts with `#`, which is not a prototype
                // either way -- and the counts are checked against each other
                // on the tree, so a divergence here would show up as two
                // commands reporting different numbers.
                is_definition: !text.is_empty() && !crate::types::text_is_prototype(&text),
                guard,
                qualifier,
            });
        }
        // A stable order, so two runs and two readers see the same list.
        definitions.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then(a.line_start.cmp(&b.line_start))
        });
        Ok(definitions)
    }

    /// The callees of the definition this revision most likely means.
    ///
    /// A single answer is what a call chain needs -- walking every definition of
    /// every name multiplies a chain by the ambiguity at each step. Where the
    /// choice is shown to a reader rather than walked,
    /// `get_function_callees_by_definition` reports all of them instead.
    ///
    /// Which definition that is comes from `choose_definition`, the same place
    /// the header line above a chain comes from, and the row is then looked up
    /// by where it was read. Ranking here as well is what made a chain
    /// contradict itself: this function preferred a long `.c` body and the
    /// header preferred the program being audited, so `callchain pr_warn` named
    /// include/linux/printk.h:563 and then listed the callees of
    /// arch/x86/tools/insn_decoder_test.c:48.
    pub async fn get_function_callees_with_manifest(
        &self,
        function_name: &str,
        git_manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Vec<String>> {
        let memo_key = memo_key(function_name, git_manifest);
        if let Ok(memo) = self.callees_memo.read() {
            if let Some(hit) = memo.get(&memo_key) {
                return Ok(hit.clone());
            }
        }
        let definitions = self
            .get_function_callees_by_definition(function_name, git_manifest)
            .await?;
        let chosen = self
            .find_function_with_manifest_reporting(
                function_name,
                git_manifest,
                crate::domain::Context::Any,
            )
            .await?;
        let Some(chosen) = chosen.chosen() else {
            if let Ok(mut memo) = self.callees_memo.write() {
                memo.insert(memo_key, Vec::new());
            }
            return Ok(Vec::new());
        };
        // Every arm of the chosen definition's file under its owner, not
        // only the chosen row: see `get_callee_arms_in`.
        let result = callees_of_arms(&arms_beside(
            &definitions,
            &chosen.function.file_path,
            chosen.function.line_start,
            chosen.function.qualifier.as_deref(),
            chosen.function.guard.as_deref(),
        ));
        if let Ok(mut memo) = self.callees_memo.write() {
            memo.insert(memo_key, result.clone());
        }
        Ok(result)
    }

    /// Build a complete caller index from the database in ONE scan.
    /// Returns HashMap<callee_name, Vec<caller_name>> filtered by git manifest.
    /// This is much faster than doing N separate LIKE queries for N functions.
    pub async fn build_caller_index_with_manifest(
        &self,
        git_manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<std::collections::HashMap<String, Vec<String>>> {
        let start = std::time::Instant::now();
        let table = self.connection.open_table("functions").execute().await?;

        // Query all functions that have calls (one scan)
        let results = table
            .query()
            .only_if("calls IS NOT NULL")
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut caller_index: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();

        for batch in results {
            if batch.num_rows() > 0 {
                let name_array = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let file_path_array = batch
                    .column(1)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();
                let git_file_hash_array = batch
                    .column(2)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                let calls_column_idx = batch
                    .schema()
                    .fields()
                    .iter()
                    .position(|f| f.name() == "calls")
                    .ok_or_else(|| anyhow::anyhow!("calls column not found"))?;
                let calls_array = batch
                    .column(calls_column_idx)
                    .as_any()
                    .downcast_ref::<arrow::array::StringArray>()
                    .unwrap();

                for i in 0..batch.num_rows() {
                    let file_path = file_path_array.value(i);
                    let git_file_hash = git_file_hash_array.value(i);

                    // Only include functions that exist at the current git commit
                    if let Some(expected_hash) = git_manifest.hash_of(file_path) {
                        if git_file_hash == expected_hash {
                            let caller_name = name_array.value(i);
                            if !calls_array.is_null(i) {
                                let calls_list =
                                    crate::database::parse_call_list(calls_array.value(i))?;
                                for callee in calls_list {
                                    caller_index
                                        .entry(callee)
                                        .or_default()
                                        .push(caller_name.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        tracing::info!(
            "build_caller_index_with_manifest: built index with {} callees in {:?}",
            caller_index.len(),
            start.elapsed()
        );
        Ok(caller_index)
    }

    /// Get function callers using pre-generated manifest (fast)
    /// Callers of a name, with the file each was found in.
    ///
    /// The file is what says which build a caller belongs to, and a caller
    /// in another build is not a caller of this definition.
    pub async fn get_function_callers_with_manifest(
        &self,
        function_name: &str,
        git_manifest: &crate::database::resolution::RevisionPaths,
    ) -> Result<Vec<(String, String)>> {
        let memo_key = memo_key(function_name, git_manifest);
        if let Ok(memo) = self.callers_memo.read() {
            if let Some(hit) = memo.get(&memo_key) {
                return Ok(hit.clone());
            }
        }
        // Indexed reverse lookup: candidate edge rows by callee equality,
        // then the exact per-edge rule. This mirrors `calls_json_names_function`
        // row for row: a plain edge matches the full query string, a tagged
        // edge matches the bare member spelling plus the owner check — but
        // the candidate set comes from the `callee` index instead of a
        // full-column LIKE scan, and no calls JSON is parsed for non-matches.
        let (bare_name, owner_path) = crate::types::split_callee_edge(function_name);
        let mut wanted = vec![function_name.to_string()];
        if bare_name != function_name {
            wanted.push(bare_name.to_string());
        }
        let rows = self.call_edge_store.rows_for_callees(&wanted).await?;

        let mut callers = Vec::new();
        for (caller_name, file_path, caller_file_hash, row_callee, row_owner, row_kind) in rows {
            // Fast manifest lookup instead of expensive git resolution
            if let Some(expected_hash) = git_manifest.hash_of(&file_path) {
                if caller_file_hash != expected_hash {
                    continue;
                }
                // This function exists at the git SHA; apply the exact
                // per-edge rule the LIKE path applied per row.
                let names_it = if row_kind == "plain" {
                    row_callee == function_name
                } else {
                    row_callee == bare_name
                        && match owner_path {
                            None => true,
                            Some(path) => crate::types::qualifier_matches_path(&row_owner, path),
                        }
                };
                if names_it {
                    callers.push((caller_name, file_path));
                }
            }
        }

        if let Ok(mut memo) = self.callers_memo.write() {
            memo.insert(memo_key, callers.clone());
        }
        Ok(callers)
    }

    // Git commits operations

    /// Insert git commit metadata
    pub async fn insert_git_commits(
        &self,
        commits: Vec<crate::types::GitCommitInfo>,
    ) -> Result<()> {
        use arrow::array::{ArrayRef, StringArray};
        use arrow::datatypes::{DataType, Field, Schema};
        use arrow::record_batch::RecordBatch;
        use std::sync::Arc;

        if commits.is_empty() {
            return Ok(());
        }

        tracing::info!(
            "insert_git_commits: Starting batch insertion of {} commits into git_commits table",
            commits.len()
        );

        let schema = Arc::new(Schema::new(vec![
            Field::new("git_sha", DataType::Utf8, false),
            Field::new("parent_sha", DataType::Utf8, false),
            Field::new("author", DataType::Utf8, false),
            Field::new("subject", DataType::Utf8, false),
            Field::new("message", DataType::Utf8, false),
            Field::new("tags", DataType::Utf8, false),
            Field::new("diff", DataType::Utf8, false),
            Field::new("symbols", DataType::Utf8, false),
            Field::new("files", DataType::Utf8, false),
        ]));

        tracing::info!(
            "insert_git_commits: Converting {} commits to Arrow arrays (serializing JSON for tags/symbols)...",
            commits.len()
        );
        let array_conversion_start = std::time::Instant::now();

        let mut git_shas = Vec::new();
        let mut parent_shas = Vec::new();
        let mut authors = Vec::new();
        let mut subjects = Vec::new();
        let mut messages = Vec::new();
        let mut tags = Vec::new();
        let mut diffs = Vec::new();
        let mut symbols = Vec::new();
        let mut files = Vec::new();

        for commit in commits {
            git_shas.push(commit.git_sha);
            parent_shas.push(serde_json::to_string(&commit.parent_sha)?);
            authors.push(commit.author);
            subjects.push(commit.subject);
            messages.push(commit.message);
            tags.push(serde_json::to_string(&commit.tags)?);
            diffs.push(commit.diff);
            symbols.push(serde_json::to_string(&commit.symbols)?);
            files.push(serde_json::to_string(&commit.files)?);
        }

        tracing::info!(
            "insert_git_commits: Array conversion completed in {:.2}s",
            array_conversion_start.elapsed().as_secs_f64()
        );

        tracing::info!(
            "insert_git_commits: Creating Arrow RecordBatch with {} rows...",
            git_shas.len()
        );
        let batch_creation_start = std::time::Instant::now();

        let columns: Vec<ArrayRef> = vec![
            Arc::new(StringArray::from(git_shas)),
            Arc::new(StringArray::from(parent_shas)),
            Arc::new(StringArray::from(authors)),
            Arc::new(StringArray::from(subjects)),
            Arc::new(StringArray::from(messages)),
            Arc::new(StringArray::from(tags)),
            Arc::new(StringArray::from(diffs)),
            Arc::new(StringArray::from(symbols)),
            Arc::new(StringArray::from(files)),
        ];

        let batch = RecordBatch::try_new(schema.clone(), columns)?;
        let batches = vec![Ok(batch)];
        let batch_iterator =
            arrow::record_batch::RecordBatchIterator::new(batches.into_iter(), schema);

        tracing::info!(
            "insert_git_commits: RecordBatch creation completed in {:.2}s",
            batch_creation_start.elapsed().as_secs_f64()
        );

        tracing::info!("insert_git_commits: Opening git_commits table...");
        let table_open_start = std::time::Instant::now();
        let table = self.connection.open_table("git_commits").execute().await?;
        tracing::info!(
            "insert_git_commits: Table opened in {:.2}s",
            table_open_start.elapsed().as_secs_f64()
        );

        // Use merge_insert for upsert functionality (update if exists, insert if not)
        tracing::info!(
            "insert_git_commits: Executing merge_insert upsert operation (this may take several seconds)..."
        );
        let merge_insert_start = std::time::Instant::now();
        let mut merge_insert = table.merge_insert(&["git_sha"]);
        merge_insert
            .when_matched_update_all(None)
            .when_not_matched_insert_all();
        merge_insert.execute(Box::new(batch_iterator)).await?;
        tracing::info!(
            "insert_git_commits: Merge_insert completed in {:.2}s",
            merge_insert_start.elapsed().as_secs_f64()
        );

        tracing::info!("insert_git_commits: Batch insertion complete");

        Ok(())
    }

    /// Insert lore emails into the database, returning the indices of
    /// the emails that were not stored.  Callers must not record commit
    /// SHAs for those indices in the lore_indexed_commits table,
    /// otherwise those emails are permanently lost.
    ///
    /// `known_ids` holds every message_id already in the lore table
    /// (see get_lore_message_ids()) and is shared by all inserters.
    /// Emails whose message_id is stored are skipped.  New ids are
    /// claimed as pending before the append, then marked stored, or
    /// released if their email failed.  An email whose id another
    /// inserter has pending is deferred: it is not stored and not
    /// failed, and inserting it again once that inserter finishes either
    /// skips it (the other copy was stored) or stores it.
    pub async fn insert_lore_emails(
        &self,
        emails: &[crate::types::LoreEmailInfo],
        known_ids: &std::sync::Mutex<HashMap<String, LoreIdState>>,
    ) -> Result<LoreInsertOutcome> {
        use arrow::datatypes::{DataType, Field, Schema};
        use std::collections::hash_map::Entry;
        use std::sync::Arc;

        if emails.is_empty() {
            return Ok(LoreInsertOutcome::default());
        }

        tracing::info!(
            "insert_lore_emails: Starting batch insertion of {} emails into lore table",
            emails.len()
        );

        let schema = Arc::new(Schema::new(vec![
            Field::new("git_commit_sha", DataType::Utf8, false),
            Field::new("from", DataType::Utf8, false),
            Field::new("date", DataType::Utf8, false),
            Field::new("date_timestamp", DataType::Int64, false),
            Field::new("message_id", DataType::Utf8, false),
            Field::new("in_reply_to", DataType::Utf8, true),
            Field::new("subject", DataType::Utf8, false),
            Field::new("references", DataType::Utf8, true),
            Field::new("recipients", DataType::Utf8, false),
            Field::new("body", DataType::Utf8, false),
            Field::new("symbols", DataType::Utf8, false),
        ]));

        // Deduplicate by message_id within the batch.  A lore
        // archive can contain the same email in multiple git commits;
        // appending duplicates would create redundant rows.  Keep the
        // last occurrence.
        let mut seen = std::collections::HashMap::with_capacity(emails.len());
        for (i, email) in emails.iter().enumerate() {
            seen.insert(&email.message_id, i);
        }
        let mut dedup_indices: Vec<usize> = seen.into_values().collect();
        dedup_indices.sort_unstable();

        let dedup_count = emails.len() - dedup_indices.len();
        if dedup_count > 0 {
            tracing::info!(
                "insert_lore_emails: Removed {} duplicate message_ids from batch of {}",
                dedup_count,
                emails.len()
            );
        }

        let table = self.connection.open_table("lore").execute().await?;

        let mut failed_indices: Vec<usize> = Vec::new();

        // Filter out emails whose message_id already exists in the
        // table.  A crossposted email has the same message_id in
        // every list's archive, and a partial failure on a previous
        // run can leave rows in the table whose commit SHA was never
        // recorded in lore_indexed_commits.  Filtering avoids
        // duplicates without relying on merge_insert, which hits a
        // spurious null-column error in lance-file 3.0.1.
        //
        // The check runs against an in-memory set rather than a
        // `message_id IN (...)` query: lance plans that predicate once
        // per fragment, and a filtered query costs a scan of every
        // fragment appended since the last index update.  Crossposts
        // are caught because one set, loaded from the table once per
        // run, is shared by the inserters of every archive in the run.
        // An id is claimed under the lock so that two batches holding
        // the same message_id cannot both store it.
        let mut new_indices: Vec<usize> = Vec::new();
        let mut deferred: Vec<usize> = Vec::new();
        {
            let mut known = known_ids.lock().unwrap_or_else(|e| e.into_inner());
            for &i in &dedup_indices {
                match known.entry(emails[i].message_id.clone()) {
                    Entry::Vacant(slot) => {
                        slot.insert(LoreIdState::Pending);
                        new_indices.push(i);
                    }
                    Entry::Occupied(slot) if *slot.get() == LoreIdState::Pending => {
                        deferred.push(i);
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }

        let skipped = dedup_indices.len() - new_indices.len() - deferred.len();
        if skipped > 0 {
            tracing::info!(
                "insert_lore_emails: {} of {} already in table, inserting {}",
                skipped,
                dedup_indices.len(),
                new_indices.len(),
            );
        }
        if !deferred.is_empty() {
            tracing::info!(
                "insert_lore_emails: deferring {} emails another batch is storing",
                deferred.len()
            );
        }

        if new_indices.is_empty() {
            tracing::info!("insert_lore_emails: no new emails to insert");
            return Ok(LoreInsertOutcome {
                failed: Vec::new(),
                deferred: Self::with_duplicate_copies(emails, deferred),
                appended: 0,
            });
        }

        // Use table.add() instead of merge_insert.  merge_insert in
        // lance-file 3.0.1 introduces spurious nulls during its
        // internal join/write phase, causing every insert to fail
        // with "subject contained null values".  Plain append avoids
        // the merge codepath entirely.  Duplicates are prevented by
        // the known_ids check above.
        if let Err(e) = Self::add_lore_chunk(&table, emails, &new_indices, &schema).await {
            tracing::warn!(
                "insert_lore_emails: full batch of {} failed ({}), \
                 falling back to chunked insertion",
                new_indices.len(),
                e
            );

            const MAX_CHUNK: usize = 128;

            for chunk in new_indices.chunks(MAX_CHUNK) {
                if let Err(e) = Self::add_lore_chunk(&table, emails, chunk, &schema).await {
                    tracing::warn!(
                        "insert_lore_emails: chunk of {} failed ({}), \
                         retrying individually",
                        chunk.len(),
                        e
                    );
                    for &idx in chunk {
                        if let Err(e2) = Self::add_lore_chunk(&table, emails, &[idx], &schema).await
                        {
                            tracing::warn!(
                                "insert_lore_emails: skipping \
                                 message_id={}: {}",
                                emails[idx].message_id,
                                e2
                            );
                            failed_indices.push(idx);
                        }
                    }
                }
            }
        }

        if !failed_indices.is_empty() {
            tracing::warn!(
                "insert_lore_emails: {} of {} emails failed to insert",
                failed_indices.len(),
                new_indices.len()
            );
        }

        // Mark the claimed ids stored, and release those whose email
        // failed so that another copy of it can still be stored.
        {
            let mut known = known_ids.lock().unwrap_or_else(|e| e.into_inner());
            for &idx in &new_indices {
                if let Some(state) = known.get_mut(&emails[idx].message_id) {
                    *state = LoreIdState::Stored;
                }
            }
            for &idx in &failed_indices {
                known.remove(&emails[idx].message_id);
            }
        }

        tracing::info!("insert_lore_emails: Batch insertion complete");

        let appended = new_indices.len() - failed_indices.len();
        Ok(LoreInsertOutcome {
            failed: Self::with_duplicate_copies(emails, failed_indices),
            deferred: Self::with_duplicate_copies(emails, deferred),
            appended,
        })
    }

    /// Extend `indices`, which name the one copy of each message_id that
    /// insert_lore_emails() tried, to every email of the batch with that
    /// message_id.  The other copies are no more stored than the one
    /// tried, and their commits must not be recorded as indexed.
    fn with_duplicate_copies(
        emails: &[crate::types::LoreEmailInfo],
        indices: Vec<usize>,
    ) -> Vec<usize> {
        let ids: std::collections::HashSet<&str> = indices
            .iter()
            .map(|&i| emails[i].message_id.as_str())
            .collect();
        emails
            .iter()
            .enumerate()
            .filter(|(_, e)| ids.contains(e.message_id.as_str()))
            .map(|(i, _)| i)
            .collect()
    }

    /// Return every message_id in the lore table, marked stored, for the
    /// duplicate check in insert_lore_emails().  One unfiltered column
    /// scan is far cheaper than a filtered query per batch.
    pub async fn get_lore_message_ids(&self) -> Result<HashMap<String, LoreIdState>> {
        let table = self.connection.open_table("lore").execute().await?;

        let mut stream = table
            .query()
            .select(lancedb::query::Select::Columns(vec![
                "message_id".to_string()
            ]))
            .execute()
            .await?;

        // Consume batch by batch, so the Arrow copy of the column is
        // never held in memory next to the map.
        let mut existing = HashMap::new();
        while let Some(batch) = stream.try_next().await? {
            if let Some(col) = batch.column_by_name("message_id") {
                let arr = col
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .expect("message_id column must be StringArray");
                existing.reserve(arr.len());
                for i in 0..arr.len() {
                    if !arr.is_null(i) {
                        existing.insert(arr.value(i).to_string(), LoreIdState::Stored);
                    }
                }
            }
        }

        Ok(existing)
    }

    /// Build a [`RecordBatch`] from the given email indices and
    /// append it to the lore table.
    async fn add_lore_chunk(
        table: &lancedb::Table,
        emails: &[crate::types::LoreEmailInfo],
        indices: &[usize],
        schema: &std::sync::Arc<arrow::datatypes::Schema>,
    ) -> Result<()> {
        use arrow::array::{ArrayRef, Int64Array, StringArray};
        use arrow::record_batch::RecordBatch;
        use std::sync::Arc;

        debug_assert!(indices.iter().all(|&i| i < emails.len()));

        let mut git_commit_shas = Vec::with_capacity(indices.len());
        let mut from_addrs = Vec::with_capacity(indices.len());
        let mut dates = Vec::with_capacity(indices.len());
        let mut date_timestamps = Vec::with_capacity(indices.len());
        let mut message_ids = Vec::with_capacity(indices.len());
        let mut in_reply_tos = Vec::with_capacity(indices.len());
        let mut subjects = Vec::with_capacity(indices.len());
        let mut references_list = Vec::with_capacity(indices.len());
        let mut recipients_list = Vec::with_capacity(indices.len());
        let mut bodies = Vec::with_capacity(indices.len());
        let mut symbols_list = Vec::with_capacity(indices.len());

        for &idx in indices {
            let email = &emails[idx];
            git_commit_shas.push(email.git_commit_sha.clone());
            from_addrs.push(email.from.clone());
            dates.push(email.date.clone());
            date_timestamps.push(email.date_timestamp);
            message_ids.push(email.message_id.clone());
            in_reply_tos.push(email.in_reply_to.clone());
            subjects.push(email.subject.clone());
            references_list.push(email.references.clone());
            recipients_list.push(email.recipients.clone());
            bodies.push(email.body.clone());
            symbols_list.push(serde_json::to_string(&email.symbols)?);
        }

        let columns: Vec<ArrayRef> = vec![
            Arc::new(StringArray::from(git_commit_shas)),
            Arc::new(StringArray::from(from_addrs)),
            Arc::new(StringArray::from(dates)),
            Arc::new(Int64Array::from(date_timestamps)),
            Arc::new(StringArray::from(message_ids)),
            Arc::new(StringArray::from(in_reply_tos)),
            Arc::new(StringArray::from(subjects)),
            Arc::new(StringArray::from(references_list)),
            Arc::new(StringArray::from(recipients_list)),
            Arc::new(StringArray::from(bodies)),
            Arc::new(StringArray::from(symbols_list)),
        ];

        let batch = RecordBatch::try_new(schema.clone(), columns)?;
        table.add(vec![batch]).execute().await?;
        Ok(())
    }

    /// Parse an RFC 2822 date string into a Unix timestamp.
    /// Returns 0 if parsing fails.
    fn parse_date_to_timestamp(date_str: &str) -> i64 {
        chrono::DateTime::parse_from_rfc2822(date_str)
            .map(|dt| dt.timestamp())
            .unwrap_or(0)
    }

    /// Extract date_timestamp from a batch row, falling back to parsing the
    /// date string for databases that predate the date_timestamp column.
    fn get_date_timestamp(
        date_timestamps: Option<&arrow::array::Int64Array>,
        dates: &arrow::array::GenericStringArray<i32>,
        row: usize,
    ) -> i64 {
        if let Some(ts) = date_timestamps {
            ts.value(row)
        } else {
            Self::parse_date_to_timestamp(dates.value(row))
        }
    }

    /// Get all lore emails from the database
    pub async fn get_all_lore_emails(&self) -> Result<Vec<crate::types::LoreEmailInfo>> {
        use arrow::array::AsArray;
        use futures::TryStreamExt;

        let table = self.connection.open_table("lore").execute().await?;
        let stream = table.query().execute().await?;
        let batches: Vec<_> = stream.try_collect().await?;

        let mut emails = Vec::new();

        for batch in batches {
            let num_rows = batch.num_rows();

            // Extract columns
            let git_commit_shas = batch
                .column_by_name("git_commit_sha")
                .ok_or_else(|| anyhow::anyhow!("Missing git_commit_sha column"))?
                .as_string::<i32>();
            let from_addrs = batch
                .column_by_name("from")
                .ok_or_else(|| anyhow::anyhow!("Missing from column"))?
                .as_string::<i32>();
            let dates = batch
                .column_by_name("date")
                .ok_or_else(|| anyhow::anyhow!("Missing date column"))?
                .as_string::<i32>();
            let date_timestamps = batch
                .column_by_name("date_timestamp")
                .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());
            let message_ids = batch
                .column_by_name("message_id")
                .ok_or_else(|| anyhow::anyhow!("Missing message_id column"))?
                .as_string::<i32>();
            let in_reply_tos = batch
                .column_by_name("in_reply_to")
                .ok_or_else(|| anyhow::anyhow!("Missing in_reply_to column"))?
                .as_string::<i32>();
            let subjects = batch
                .column_by_name("subject")
                .ok_or_else(|| anyhow::anyhow!("Missing subject column"))?
                .as_string::<i32>();
            let references_list = batch
                .column_by_name("references")
                .ok_or_else(|| anyhow::anyhow!("Missing references column"))?
                .as_string::<i32>();
            let recipients_list = batch
                .column_by_name("recipients")
                .ok_or_else(|| anyhow::anyhow!("Missing recipients column"))?
                .as_string::<i32>();
            let bodies = batch
                .column_by_name("body")
                .ok_or_else(|| anyhow::anyhow!("Missing body column"))?
                .as_string::<i32>();
            let symbols_list = batch
                .column_by_name("symbols")
                .ok_or_else(|| anyhow::anyhow!("Missing symbols column"))?
                .as_string::<i32>();

            for i in 0..num_rows {
                // Parse JSON symbols array
                let symbols_json = symbols_list.value(i);
                let symbols: Vec<String> = serde_json::from_str(symbols_json).unwrap_or_default();

                let email = crate::types::LoreEmailInfo {
                    git_commit_sha: git_commit_shas.value(i).to_string(),
                    from: from_addrs.value(i).to_string(),
                    date: dates.value(i).to_string(),
                    date_timestamp: Self::get_date_timestamp(date_timestamps, dates, i),
                    message_id: message_ids.value(i).to_string(),
                    in_reply_to: if in_reply_tos.is_null(i) {
                        None
                    } else {
                        Some(in_reply_tos.value(i).to_string())
                    },
                    subject: subjects.value(i).to_string(),
                    references: if references_list.is_null(i) {
                        None
                    } else {
                        Some(references_list.value(i).to_string())
                    },
                    recipients: recipients_list.value(i).to_string(),
                    body: bodies.value(i).to_string(),
                    symbols,
                };
                emails.push(email);
            }
        }

        Ok(emails)
    }

    /// Whether the lore table carries the date_timestamp column.
    /// Databases created before the column existed lack it until an
    /// indexing run migrates them.  Probe the schema once: a
    /// migration by this process's own indexing pass leaves a stale
    /// false behind, which only forgoes predicate pushdown --
    /// matches() still filters correctly.
    async fn lore_has_date_timestamp(&self, table: &lancedb::Table) -> bool {
        if let Some(has) = self.lore_has_date_timestamp.get() {
            return *has;
        }
        let has = table
            .schema()
            .await
            .map(|s| s.field_with_name("date_timestamp").is_ok())
            .unwrap_or(false);
        *self.lore_has_date_timestamp.get_or_init(|| has)
    }

    /// Search lore emails using Full Text Search with regex post-filtering
    pub async fn search_lore_emails(
        &self,
        field: &str,
        pattern: &str,
        limit: usize,
        since_date: Option<&str>,
        until_date: Option<&str>,
    ) -> Result<Vec<crate::types::LoreEmailInfo>> {
        use arrow::array::AsArray;
        use futures::TryStreamExt;

        tracing::info!(
            "lore search: field='{}' pattern='{}' since_date={:?} until_date={:?}",
            field,
            pattern,
            since_date,
            until_date
        );

        let table = self.connection.open_table("lore").execute().await?;
        let date_filter = LoreDateFilter::new(
            self.lore_has_date_timestamp(&table).await,
            since_date,
            until_date,
        );

        // FTS uses simple tokenizer - normalize pattern by stripping special chars
        let fts_pattern = pattern
            .split(|c: char| !c.is_alphanumeric() && c != ' ')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");

        let regex = regex::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()?;
        let mut emails = Vec::new();
        let mut bad_dates: usize;
        let target_limit = if limit > 0 { limit } else { 10000 };

        // Incremental search: start with reasonable limit, expand until matches stop increasing
        let mut fts_limit = if limit > 0 { limit * 10 } else { 10000 };
        let mut previous_count = 0;
        let mut first_iteration = true;

        loop {
            // When the FTS pattern is empty (e.g. regex ".*" has no
            // alphanumeric tokens), skip FTS and use a plain table
            // scan so the regex post-filter still runs.
            let batches: Vec<_> = if fts_pattern.is_empty() {
                tracing::info!(
                    "FTS pattern empty for field '{}', falling back to table scan",
                    field
                );
                let mut query_builder = table.query();
                if let Some(filter) = date_filter.predicate() {
                    query_builder = query_builder.only_if(filter);
                }
                query_builder
                    .limit(fts_limit)
                    .execute()
                    .await?
                    .try_collect()
                    .await?
            } else {
                let fts_query =
                    FullTextSearchQuery::new(fts_pattern.clone()).with_column(field.to_owned())?;

                let mut query_builder = table.query().full_text_search(fts_query);

                // Apply date filter at database level so limit applies to date-filtered results
                if let Some(filter) = date_filter.predicate() {
                    query_builder = query_builder.only_if(filter);
                }

                query_builder
                    .limit(fts_limit)
                    .execute()
                    .await?
                    .try_collect()
                    .await?
            };

            let fts_count: usize = batches.iter().map(|b| b.num_rows()).sum();
            tracing::info!(
                "FTS returned {} candidates with limit {} for field '{}'",
                fts_count,
                fts_limit,
                field
            );

            // Step 2: Post-filter with regex and build email objects
            emails.clear(); // Reset for this iteration
            bad_dates = 0;

            for batch in batches {
                let num_rows = batch.num_rows();

                // Extract columns
                let git_commit_shas = batch
                    .column_by_name("git_commit_sha")
                    .ok_or_else(|| anyhow::anyhow!("Missing git_commit_sha column"))?
                    .as_string::<i32>();
                let from_addrs = batch
                    .column_by_name("from")
                    .ok_or_else(|| anyhow::anyhow!("Missing from column"))?
                    .as_string::<i32>();
                let dates = batch
                    .column_by_name("date")
                    .ok_or_else(|| anyhow::anyhow!("Missing date column"))?
                    .as_string::<i32>();
                let date_timestamps = batch
                    .column_by_name("date_timestamp")
                    .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());
                let message_ids = batch
                    .column_by_name("message_id")
                    .ok_or_else(|| anyhow::anyhow!("Missing message_id column"))?
                    .as_string::<i32>();
                let in_reply_tos = batch
                    .column_by_name("in_reply_to")
                    .ok_or_else(|| anyhow::anyhow!("Missing in_reply_to column"))?
                    .as_string::<i32>();
                let subjects = batch
                    .column_by_name("subject")
                    .ok_or_else(|| anyhow::anyhow!("Missing subject column"))?
                    .as_string::<i32>();
                let references_list = batch
                    .column_by_name("references")
                    .ok_or_else(|| anyhow::anyhow!("Missing references column"))?
                    .as_string::<i32>();
                let recipients_list = batch
                    .column_by_name("recipients")
                    .ok_or_else(|| anyhow::anyhow!("Missing recipients column"))?
                    .as_string::<i32>();
                let bodies = batch
                    .column_by_name("body")
                    .ok_or_else(|| anyhow::anyhow!("Missing body column"))?
                    .as_string::<i32>();
                let symbols_list = batch
                    .column_by_name("symbols")
                    .ok_or_else(|| anyhow::anyhow!("Missing symbols column"))?
                    .as_string::<i32>();

                for i in 0..num_rows {
                    // Get the field value for regex matching
                    let field_value = match field {
                        "from" => from_addrs.value(i),
                        "subject" => subjects.value(i),
                        "body" => bodies.value(i),
                        "recipients" => recipients_list.value(i),
                        "symbols" => symbols_list.value(i),
                        _ => continue, // Skip if unknown field
                    };

                    // Apply regex filter (case-insensitive for better matching)
                    if !regex.is_match(field_value) {
                        continue;
                    }

                    // Settle rows the date predicate could not
                    if !date_filter.matches(
                        date_timestamps.map(|a| a.value(i)),
                        dates.value(i),
                        &mut bad_dates,
                    ) {
                        continue;
                    }

                    // Check limit
                    if limit > 0 && emails.len() >= limit {
                        break;
                    }

                    // Parse JSON symbols array
                    let symbols_json = symbols_list.value(i);
                    let symbols: Vec<String> =
                        serde_json::from_str(symbols_json).unwrap_or_default();

                    let email = crate::types::LoreEmailInfo {
                        git_commit_sha: git_commit_shas.value(i).to_string(),
                        from: from_addrs.value(i).to_string(),
                        date: dates.value(i).to_string(),
                        date_timestamp: Self::get_date_timestamp(date_timestamps, dates, i),
                        message_id: message_ids.value(i).to_string(),
                        in_reply_to: if in_reply_tos.is_null(i) {
                            None
                        } else {
                            Some(in_reply_tos.value(i).to_string())
                        },
                        subject: subjects.value(i).to_string(),
                        references: if references_list.is_null(i) {
                            None
                        } else {
                            Some(references_list.value(i).to_string())
                        },
                        recipients: recipients_list.value(i).to_string(),
                        body: bodies.value(i).to_string(),
                        symbols,
                    };
                    emails.push(email);
                }

                if limit > 0 && emails.len() >= limit {
                    break;
                }
            }

            // Check stopping conditions
            if emails.len() >= target_limit {
                tracing::info!(
                    "Found {} results (target: {}), stopping",
                    emails.len(),
                    target_limit
                );
                break;
            }

            // Stop if count didn't increase (no more matches available)
            // Skip this check on the first iteration to allow at least one expansion
            if !first_iteration && emails.len() == previous_count {
                tracing::info!(
                    "Found {} results, count stopped increasing at FTS limit {}",
                    emails.len(),
                    fts_limit
                );
                break;
            }

            first_iteration = false;

            // Stop if we've searched a very large set
            if fts_limit >= 1000000 {
                tracing::info!(
                    "Found {} results, reached max FTS limit of {}",
                    emails.len(),
                    fts_limit
                );
                break;
            }

            tracing::info!(
                "Found {} results with FTS limit {}, trying larger limit",
                emails.len(),
                fts_limit
            );

            previous_count = emails.len();
            fts_limit *= 5; // Exponential expansion
        }

        if bad_dates > 0 {
            tracing::warn!(
                "Skipped {} candidates with unparseable dates for field '{}'",
                bad_dates,
                field
            );
        }

        Ok(emails)
    }

    /// Helper function to query lore emails by multiple fields and return intersection
    /// Uses regex alternation for OR within fields, intersection for AND across fields
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn query_lore_by_fields_intersection(
        &self,
        from_patterns: Option<&[String]>,
        subject_patterns: Option<&[String]>,
        body_patterns: Option<&[String]>,
        symbols_patterns: Option<&[String]>,
        recipients_patterns: Option<&[String]>,
        search_limit: usize,
        since_date: Option<&str>,
        until_date: Option<&str>,
    ) -> Result<std::collections::HashSet<String>> {
        use std::collections::HashSet;

        let lore_table = self.connection.open_table("lore").execute().await?;
        let mut field_result_sets: Vec<HashSet<String>> = Vec::new();

        // Push the date range into the query as a date_timestamp
        // predicate so it bounds the candidate set before the FTS
        // limit applies.  FTS orders by relevance, not date, so a
        // post-filter over a capped candidate set silently drops
        // matches whenever the pattern matches more rows than the
        // cap.  Rows the predicate cannot settle -- unknown
        // timestamps, or a table without the column -- fall back to
        // matches() on the RFC 2822 date string.
        let date_filter = LoreDateFilter::new(
            self.lore_has_date_timestamp(&lore_table).await,
            since_date,
            until_date,
        );

        // Helper function to query a field using FTS with regex
        // post-filtering.  The date range arrives as date_filter:
        // its predicate bounds the query, and matches() settles the
        // rows the predicate could not.
        async fn query_field_impl(
            lore_table: &lancedb::Table,
            field_name: String,
            pattern: String,
            search_limit: usize,
            date_filter: &LoreDateFilter,
        ) -> Result<HashSet<String>> {
            // FTS uses simple tokenizer - normalize pattern by stripping special chars
            let fts_pattern = pattern
                .split(|c: char| !c.is_alphanumeric() && c != ' ')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");

            tracing::info!(
                "FTS query on field '{}': original='{}' normalized='{}'",
                field_name,
                pattern,
                fts_pattern
            );

            let effective_limit = if search_limit > 0 {
                search_limit
            } else {
                100000
            };

            let mut columns = vec!["message_id".to_string(), field_name.clone()];
            if !fts_pattern.is_empty() {
                columns.push("_score".to_string());
            }
            columns.extend(date_filter.extra_columns());

            // When the FTS pattern is empty (e.g. regex ".*" has no
            // alphanumeric tokens), skip FTS and fall back to a plain
            // table scan so the regex post-filter still runs.
            let results = if fts_pattern.is_empty() {
                tracing::info!(
                    "FTS pattern empty for field '{}', falling back to table scan",
                    field_name
                );
                let mut query_builder = lore_table
                    .query()
                    .select(lancedb::query::Select::Columns(columns));
                if let Some(filter) = date_filter.predicate() {
                    query_builder = query_builder.only_if(filter);
                }
                query_builder
                    .limit(effective_limit)
                    .execute()
                    .await?
                    .try_collect::<Vec<_>>()
                    .await?
            } else {
                let fts_query =
                    FullTextSearchQuery::new(fts_pattern).with_column(field_name.clone())?;
                let mut query_builder = lore_table
                    .query()
                    .full_text_search(fts_query)
                    .select(lancedb::query::Select::Columns(columns));
                if let Some(filter) = date_filter.predicate() {
                    query_builder = query_builder.only_if(filter);
                }
                query_builder
                    .limit(effective_limit)
                    .execute()
                    .await?
                    .try_collect::<Vec<_>>()
                    .await?
            };

            // Post-filter with regex and date range in memory
            let fts_result_count: usize = results.iter().map(|b| b.num_rows()).sum();
            tracing::info!(
                "FTS returned {} candidates for field '{}'",
                fts_result_count,
                field_name
            );

            let regex = regex::RegexBuilder::new(&pattern)
                .case_insensitive(true)
                .build()?;
            let mut message_ids = HashSet::new();
            let mut bad_dates: usize = 0;

            for batch in &results {
                let msg_array: &arrow::array::StringArray = super::get_column(batch, "message_id")?;
                let field_array: &arrow::array::StringArray =
                    super::get_column(batch, &field_name)?;
                let date_array: Option<&arrow::array::StringArray> = if date_filter.is_active() {
                    Some(super::get_column(batch, "date")?)
                } else {
                    None
                };
                let ts_array = batch
                    .column_by_name("date_timestamp")
                    .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());

                for i in 0..batch.num_rows() {
                    if !regex.is_match(field_array.value(i)) {
                        continue;
                    }
                    if let Some(dates) = date_array {
                        if !date_filter.matches(
                            ts_array.map(|a| a.value(i)),
                            dates.value(i),
                            &mut bad_dates,
                        ) {
                            continue;
                        }
                    }
                    message_ids.insert(msg_array.value(i).to_string());
                }
            }

            if bad_dates > 0 {
                tracing::warn!(
                    "Skipped {} candidates with unparseable dates for field '{}'",
                    bad_dates,
                    field_name
                );
            }

            tracing::info!(
                "Regex filter kept {} of {} FTS candidates",
                message_ids.len(),
                fts_result_count
            );

            Ok(message_ids)
        }

        // Query from field (OR across patterns, then push single set)
        if let Some(patterns) = from_patterns {
            if !patterns.is_empty() {
                let mut field_union = HashSet::new();
                for pattern in patterns {
                    let results = query_field_impl(
                        &lore_table,
                        "from".to_string(),
                        pattern.clone(),
                        search_limit,
                        &date_filter,
                    )
                    .await?;
                    field_union.extend(results);
                }
                tracing::info!("lore from field returned {} results", field_union.len());
                field_result_sets.push(field_union);
            }
        }

        // Query subject field (OR across patterns)
        if let Some(patterns) = subject_patterns {
            if !patterns.is_empty() {
                let mut field_union = HashSet::new();
                for pattern in patterns {
                    let results = query_field_impl(
                        &lore_table,
                        "subject".to_string(),
                        pattern.clone(),
                        search_limit,
                        &date_filter,
                    )
                    .await?;
                    field_union.extend(results);
                }
                tracing::info!("lore subject field returned {} results", field_union.len());
                field_result_sets.push(field_union);
            }
        }

        // Query body field (OR across patterns)
        if let Some(patterns) = body_patterns {
            if !patterns.is_empty() {
                let mut field_union = HashSet::new();
                for pattern in patterns {
                    let results = query_field_impl(
                        &lore_table,
                        "body".to_string(),
                        pattern.clone(),
                        search_limit,
                        &date_filter,
                    )
                    .await?;
                    field_union.extend(results);
                }
                tracing::info!("lore body field returned {} results", field_union.len());
                field_result_sets.push(field_union);
            }
        }

        // Query symbols field (OR across patterns)
        if let Some(patterns) = symbols_patterns {
            if !patterns.is_empty() {
                let mut field_union = HashSet::new();
                for pattern in patterns {
                    let results = query_field_impl(
                        &lore_table,
                        "symbols".to_string(),
                        pattern.clone(),
                        search_limit,
                        &date_filter,
                    )
                    .await?;
                    field_union.extend(results);
                }
                tracing::info!("lore symbols field returned {} results", field_union.len());
                field_result_sets.push(field_union);
            }
        }

        // Query recipients field (OR across patterns)
        if let Some(patterns) = recipients_patterns {
            if !patterns.is_empty() {
                let mut field_union = HashSet::new();
                for pattern in patterns {
                    let results = query_field_impl(
                        &lore_table,
                        "recipients".to_string(),
                        pattern.clone(),
                        search_limit,
                        &date_filter,
                    )
                    .await?;
                    field_union.extend(results);
                }
                tracing::info!(
                    "lore recipients field returned {} results",
                    field_union.len()
                );
                field_result_sets.push(field_union);
            }
        }

        // Compute intersection efficiently
        if field_result_sets.is_empty() {
            return Ok(HashSet::new());
        }

        tracing::info!(
            "lore intersection: {} field result sets with sizes: {:?}",
            field_result_sets.len(),
            field_result_sets
                .iter()
                .map(|s| s.len())
                .collect::<Vec<_>>()
        );

        // Start with the smallest set for faster intersection
        field_result_sets.sort_by_key(|s| s.len());

        let mut intersection = field_result_sets[0].clone();
        for set in field_result_sets.iter().skip(1) {
            // Use retain for in-place intersection (faster than creating new set)
            intersection.retain(|id| set.contains(id));

            // Early exit if intersection becomes empty
            if intersection.is_empty() {
                break;
            }
        }

        Ok(intersection)
    }

    /// Search lore emails with multiple field-pattern conditions
    /// field_patterns: Vec of (field_name, pattern) tuples
    /// Patterns for the same field are combined with OR, different fields are combined with AND
    pub async fn search_lore_emails_multi_field(
        &self,
        field_patterns: Vec<(&str, &str)>,
        limit: usize,
        since_date: Option<&str>,
        until_date: Option<&str>,
    ) -> Result<Vec<crate::types::LoreEmailInfo>> {
        use std::collections::HashMap;

        if field_patterns.is_empty() {
            return Ok(Vec::new());
        }

        // Group patterns by field
        let mut field_map: HashMap<&str, Vec<String>> = HashMap::new();
        for (field, pattern) in field_patterns {
            field_map
                .entry(field)
                .or_default()
                .push(pattern.to_string());
        }

        // Extract patterns for each field
        let from_patterns = field_map.get("from").map(|v| v.as_slice());
        let subject_patterns = field_map.get("subject").map(|v| v.as_slice());
        let body_patterns = field_map.get("body").map(|v| v.as_slice());
        let symbols_patterns = field_map.get("symbols").map(|v| v.as_slice());
        let recipients_patterns = field_map.get("recipients").map(|v| v.as_slice());

        // Use helper to get intersection of message_ids.  The date
        // range is pushed into each field query as a date_timestamp
        // predicate so the FTS candidate limit applies after date
        // filtering, not before.
        let intersection = self
            .query_lore_by_fields_intersection(
                from_patterns,
                subject_patterns,
                body_patterns,
                symbols_patterns,
                recipients_patterns,
                0, // No limit for individual queries
                since_date,
                until_date,
            )
            .await?;

        tracing::info!("Final intersection has {} message_ids", intersection.len());

        if intersection.is_empty() {
            return Ok(Vec::new());
        }

        // Fetch full email records for the intersection.
        // Date filtering was already pushed into the per-field FTS
        // queries, so the intersection is already date-bounded.
        let count_limit = if limit > 0 { limit } else { intersection.len() };
        let ids: Vec<&String> = intersection.iter().take(count_limit).collect();
        let final_emails = self.fetch_lore_emails_by_message_ids(&ids).await?;

        tracing::info!(
            "Fetched {} email records from {} message_ids",
            final_emails.len(),
            intersection.len()
        );

        Ok(final_emails)
    }

    /// Fetch lore emails by message IDs in batches.
    ///
    /// Builds `message_id IN (...)` predicates in chunks to avoid
    /// per-ID round-trips while keeping predicate size bounded.
    async fn fetch_lore_emails_by_message_ids(
        &self,
        message_ids: &[&String],
    ) -> Result<Vec<crate::types::LoreEmailInfo>> {
        use arrow::array::AsArray;
        use futures::TryStreamExt;

        if message_ids.is_empty() {
            return Ok(Vec::new());
        }

        let table = self.connection.open_table("lore").execute().await?;
        let mut emails = Vec::with_capacity(message_ids.len());

        for chunk in message_ids.chunks(500) {
            let placeholders: Vec<String> = chunk
                .iter()
                .map(|id| {
                    let escaped = id.replace('\'', "''");
                    format!("'{}'", escaped)
                })
                .collect();
            let predicate = format!("message_id IN ({})", placeholders.join(", "));

            let results = table
                .query()
                .only_if(&predicate)
                .limit(chunk.len())
                .execute()
                .await?
                .try_collect::<Vec<_>>()
                .await?;

            for batch in &results {
                let git_commit_shas = batch
                    .column_by_name("git_commit_sha")
                    .ok_or_else(|| anyhow::anyhow!("Missing git_commit_sha column"))?
                    .as_string::<i32>();
                let from_addrs = batch
                    .column_by_name("from")
                    .ok_or_else(|| anyhow::anyhow!("Missing from column"))?
                    .as_string::<i32>();
                let dates = batch
                    .column_by_name("date")
                    .ok_or_else(|| anyhow::anyhow!("Missing date column"))?
                    .as_string::<i32>();
                let date_timestamps = batch
                    .column_by_name("date_timestamp")
                    .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());
                let msg_ids = batch
                    .column_by_name("message_id")
                    .ok_or_else(|| anyhow::anyhow!("Missing message_id column"))?
                    .as_string::<i32>();
                let in_reply_tos = batch
                    .column_by_name("in_reply_to")
                    .ok_or_else(|| anyhow::anyhow!("Missing in_reply_to column"))?
                    .as_string::<i32>();
                let subjects = batch
                    .column_by_name("subject")
                    .ok_or_else(|| anyhow::anyhow!("Missing subject column"))?
                    .as_string::<i32>();
                let references_list = batch
                    .column_by_name("references")
                    .ok_or_else(|| anyhow::anyhow!("Missing references column"))?
                    .as_string::<i32>();
                let recipients_list = batch
                    .column_by_name("recipients")
                    .ok_or_else(|| anyhow::anyhow!("Missing recipients column"))?
                    .as_string::<i32>();
                let bodies = batch
                    .column_by_name("body")
                    .ok_or_else(|| anyhow::anyhow!("Missing body column"))?
                    .as_string::<i32>();
                let symbols_list = batch
                    .column_by_name("symbols")
                    .ok_or_else(|| anyhow::anyhow!("Missing symbols column"))?
                    .as_string::<i32>();

                for i in 0..batch.num_rows() {
                    let symbols_json = symbols_list.value(i);
                    let symbols: Vec<String> =
                        serde_json::from_str(symbols_json).unwrap_or_default();

                    emails.push(crate::types::LoreEmailInfo {
                        git_commit_sha: git_commit_shas.value(i).to_string(),
                        from: from_addrs.value(i).to_string(),
                        date: dates.value(i).to_string(),
                        date_timestamp: Self::get_date_timestamp(date_timestamps, dates, i),
                        message_id: msg_ids.value(i).to_string(),
                        in_reply_to: if in_reply_tos.is_null(i) {
                            None
                        } else {
                            Some(in_reply_tos.value(i).to_string())
                        },
                        subject: subjects.value(i).to_string(),
                        references: if references_list.is_null(i) {
                            None
                        } else {
                            Some(references_list.value(i).to_string())
                        },
                        recipients: recipients_list.value(i).to_string(),
                        body: bodies.value(i).to_string(),
                        symbols,
                    });
                }
            }
        }

        Ok(emails)
    }

    /// Get a lore email by exact message_id match
    pub async fn get_lore_email_by_message_id(
        &self,
        message_id: &str,
    ) -> Result<Option<crate::types::LoreEmailInfo>> {
        use arrow::array::AsArray;
        use futures::TryStreamExt;

        // Add < > around message_id if not already present
        let normalized_message_id = if message_id.starts_with('<') && message_id.ends_with('>') {
            message_id.to_string()
        } else {
            format!("<{}>", message_id)
        };

        // Escape SQL string literal
        let escaped_message_id = normalized_message_id.replace("'", "''");
        let filter = format!("message_id = '{}'", escaped_message_id);

        let table = self.connection.open_table("lore").execute().await?;
        let stream = table.query().only_if(&filter).limit(1).execute().await?;
        let batches: Vec<_> = stream.try_collect().await?;

        for batch in batches {
            if batch.num_rows() == 0 {
                continue;
            }

            // Extract columns
            let git_commit_shas = batch
                .column_by_name("git_commit_sha")
                .ok_or_else(|| anyhow::anyhow!("Missing git_commit_sha column"))?
                .as_string::<i32>();
            let from_addrs = batch
                .column_by_name("from")
                .ok_or_else(|| anyhow::anyhow!("Missing from column"))?
                .as_string::<i32>();
            let dates = batch
                .column_by_name("date")
                .ok_or_else(|| anyhow::anyhow!("Missing date column"))?
                .as_string::<i32>();
            let date_timestamps = batch
                .column_by_name("date_timestamp")
                .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());
            let message_ids = batch
                .column_by_name("message_id")
                .ok_or_else(|| anyhow::anyhow!("Missing message_id column"))?
                .as_string::<i32>();
            let in_reply_tos = batch
                .column_by_name("in_reply_to")
                .ok_or_else(|| anyhow::anyhow!("Missing in_reply_to column"))?
                .as_string::<i32>();
            let subjects = batch
                .column_by_name("subject")
                .ok_or_else(|| anyhow::anyhow!("Missing subject column"))?
                .as_string::<i32>();
            let references_list = batch
                .column_by_name("references")
                .ok_or_else(|| anyhow::anyhow!("Missing references column"))?
                .as_string::<i32>();
            let recipients_list = batch
                .column_by_name("recipients")
                .ok_or_else(|| anyhow::anyhow!("Missing recipients column"))?
                .as_string::<i32>();
            let bodies = batch
                .column_by_name("body")
                .ok_or_else(|| anyhow::anyhow!("Missing body column"))?
                .as_string::<i32>();
            let symbols_list = batch
                .column_by_name("symbols")
                .ok_or_else(|| anyhow::anyhow!("Missing symbols column"))?
                .as_string::<i32>();

            // Parse JSON symbols array
            let symbols_json = symbols_list.value(0);
            let symbols: Vec<String> = serde_json::from_str(symbols_json).unwrap_or_default();

            // Return the first (and only) result
            let email = crate::types::LoreEmailInfo {
                git_commit_sha: git_commit_shas.value(0).to_string(),
                from: from_addrs.value(0).to_string(),
                date: dates.value(0).to_string(),
                date_timestamp: Self::get_date_timestamp(date_timestamps, dates, 0),
                message_id: message_ids.value(0).to_string(),
                in_reply_to: if in_reply_tos.is_null(0) {
                    None
                } else {
                    Some(in_reply_tos.value(0).to_string())
                },
                subject: subjects.value(0).to_string(),
                references: if references_list.is_null(0) {
                    None
                } else {
                    Some(references_list.value(0).to_string())
                },
                recipients: recipients_list.value(0).to_string(),
                body: bodies.value(0).to_string(),
                symbols,
            };

            return Ok(Some(email));
        }

        Ok(None)
    }

    /// Emails that reply to any of `message_ids`: their In-Reply-To or
    /// References names one of them, as
    /// [`crate::text_utils::header_names_message_id`] decides. Each email is
    /// returned once.
    ///
    /// A query tests `references` for every id by literal containment, which
    /// no index serves: it scans that column of the whole table and adds a
    /// containment pass per id, about 45 ms per id on a table of a million
    /// emails. Passing a whole thread level shares the scan among its ids,
    /// but the pass per id remains, so the cost grows with the number of ids.
    pub async fn get_lore_emails_referencing_any(
        &self,
        message_ids: &[String],
    ) -> Result<Vec<crate::types::LoreEmailInfo>> {
        use arrow::array::AsArray;
        use futures::TryStreamExt;
        use std::collections::HashSet;

        // A query costs about one scan of `references` plus one containment
        // pass per id, so the chunk size bounds the filter's length more
        // than it changes the total cost.
        const IDS_PER_QUERY: usize = 64;

        let ids: Vec<&str> = message_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let table = self.connection.open_table("lore").execute().await?;
        let mut batches = Vec::new();
        for chunk in ids.chunks(IDS_PER_QUERY) {
            // Ids reach the filter only inside SQL string literals, so the
            // quote is the one character to escape. In-Reply-To is compared
            // whole, bare and with the leading space a folded header leaves;
            // `contains` finds References candidates literally, and the
            // exact match is decided below.
            let literal = |s: &str| format!("'{}'", s.replace('\'', "''"));
            let in_reply_to: Vec<String> = chunk
                .iter()
                .flat_map(|id| [literal(id), literal(&format!(" {id}"))])
                .collect();
            let references: Vec<String> = chunk
                .iter()
                .map(|id| format!("contains(`references`, {})", literal(id)))
                .collect();
            let filter = format!(
                "in_reply_to IN ({}) OR {}",
                in_reply_to.join(", "),
                references.join(" OR ")
            );

            let chunk_batches: Vec<_> = table
                .query()
                .only_if(&filter)
                .execute()
                .await?
                .try_collect()
                .await?;
            batches.extend(chunk_batches.into_iter().map(|batch| (chunk, batch)));
        }

        let mut emails = Vec::new();
        let mut seen_message_ids = HashSet::new();

        for (chunk, batch) in batches {
            if batch.num_rows() == 0 {
                continue;
            }

            // Extract columns
            let git_commit_shas = batch
                .column_by_name("git_commit_sha")
                .ok_or_else(|| anyhow::anyhow!("Missing git_commit_sha column"))?
                .as_string::<i32>();
            let from_addrs = batch
                .column_by_name("from")
                .ok_or_else(|| anyhow::anyhow!("Missing from column"))?
                .as_string::<i32>();
            let dates = batch
                .column_by_name("date")
                .ok_or_else(|| anyhow::anyhow!("Missing date column"))?
                .as_string::<i32>();
            let date_timestamps = batch
                .column_by_name("date_timestamp")
                .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());
            let message_ids = batch
                .column_by_name("message_id")
                .ok_or_else(|| anyhow::anyhow!("Missing message_id column"))?
                .as_string::<i32>();
            let in_reply_tos = batch
                .column_by_name("in_reply_to")
                .ok_or_else(|| anyhow::anyhow!("Missing in_reply_to column"))?
                .as_string::<i32>();
            let subjects = batch
                .column_by_name("subject")
                .ok_or_else(|| anyhow::anyhow!("Missing subject column"))?
                .as_string::<i32>();
            let references_list = batch
                .column_by_name("references")
                .ok_or_else(|| anyhow::anyhow!("Missing references column"))?
                .as_string::<i32>();
            let recipients_list = batch
                .column_by_name("recipients")
                .ok_or_else(|| anyhow::anyhow!("Missing recipients column"))?
                .as_string::<i32>();
            let bodies = batch
                .column_by_name("body")
                .ok_or_else(|| anyhow::anyhow!("Missing body column"))?
                .as_string::<i32>();
            let symbols_list = batch
                .column_by_name("symbols")
                .ok_or_else(|| anyhow::anyhow!("Missing symbols column"))?
                .as_string::<i32>();

            for i in 0..batch.num_rows() {
                let message_id = message_ids.value(i).to_string();

                // Skip if we've already seen this message_id (deduplication)
                if seen_message_ids.contains(&message_id) {
                    continue;
                }

                // `contains` also matches inside longer ids; keep exact names.
                // For every header form the query matches, a row that names
                // an id of another chunk is returned by that chunk's query
                // too, so its own chunk's ids suffice.
                let in_reply_to =
                    (!in_reply_tos.is_null(i)).then(|| in_reply_tos.value(i).to_string());
                let references =
                    (!references_list.is_null(i)).then(|| references_list.value(i).to_string());
                let replies = chunk.iter().any(|id| {
                    [&in_reply_to, &references]
                        .into_iter()
                        .flatten()
                        .any(|header| crate::text_utils::header_names_message_id(header, id))
                });
                if !replies {
                    continue;
                }
                seen_message_ids.insert(message_id.clone());

                // Parse JSON symbols array
                let symbols_json = symbols_list.value(i);
                let symbols: Vec<String> = serde_json::from_str(symbols_json).unwrap_or_default();

                let email = crate::types::LoreEmailInfo {
                    git_commit_sha: git_commit_shas.value(i).to_string(),
                    from: from_addrs.value(i).to_string(),
                    date: dates.value(i).to_string(),
                    date_timestamp: Self::get_date_timestamp(date_timestamps, dates, i),
                    message_id,
                    in_reply_to,
                    subject: subjects.value(i).to_string(),
                    references,
                    recipients: recipients_list.value(i).to_string(),
                    body: bodies.value(i).to_string(),
                    symbols,
                };
                emails.push(email);
            }
        }

        Ok(emails)
    }

    /// Search lore emails by exact subject match (case-sensitive substring match)
    pub async fn search_lore_emails_by_subject(
        &self,
        subject: &str,
        limit: usize,
        since_date: Option<&str>,
        until_date: Option<&str>,
    ) -> Result<Vec<crate::types::LoreEmailInfo>> {
        use arrow::array::AsArray;
        use futures::TryStreamExt;

        // Escape SQL string literal
        let escaped_subject = subject.replace("'", "''");

        let table = self.connection.open_table("lore").execute().await?;
        let date_filter = LoreDateFilter::new(
            self.lore_has_date_timestamp(&table).await,
            since_date,
            until_date,
        );

        // Build WHERE clause with subject filter and optional date filters
        let mut where_parts = vec![format!("subject LIKE '%{}%'", escaped_subject)];
        if let Some(filter) = date_filter.predicate() {
            where_parts.push(filter.to_string());
        }

        let where_clause = where_parts.join(" AND ");
        let mut query = table.query().only_if(&where_clause);

        if limit > 0 {
            query = query.limit(limit);
        }

        let stream = query.execute().await?;
        let batches: Vec<_> = stream.try_collect().await?;

        let mut emails = Vec::new();
        let mut bad_dates: usize = 0;

        for batch in batches {
            if batch.num_rows() == 0 {
                continue;
            }

            // Extract columns
            let git_commit_shas = batch
                .column_by_name("git_commit_sha")
                .ok_or_else(|| anyhow::anyhow!("Missing git_commit_sha column"))?
                .as_string::<i32>();
            let from_addrs = batch
                .column_by_name("from")
                .ok_or_else(|| anyhow::anyhow!("Missing from column"))?
                .as_string::<i32>();
            let dates = batch
                .column_by_name("date")
                .ok_or_else(|| anyhow::anyhow!("Missing date column"))?
                .as_string::<i32>();
            let date_timestamps = batch
                .column_by_name("date_timestamp")
                .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());
            let message_ids = batch
                .column_by_name("message_id")
                .ok_or_else(|| anyhow::anyhow!("Missing message_id column"))?
                .as_string::<i32>();
            let in_reply_tos = batch
                .column_by_name("in_reply_to")
                .ok_or_else(|| anyhow::anyhow!("Missing in_reply_to column"))?
                .as_string::<i32>();
            let subjects = batch
                .column_by_name("subject")
                .ok_or_else(|| anyhow::anyhow!("Missing subject column"))?
                .as_string::<i32>();
            let references_list = batch
                .column_by_name("references")
                .ok_or_else(|| anyhow::anyhow!("Missing references column"))?
                .as_string::<i32>();
            let recipients_list = batch
                .column_by_name("recipients")
                .ok_or_else(|| anyhow::anyhow!("Missing recipients column"))?
                .as_string::<i32>();
            let bodies = batch
                .column_by_name("body")
                .ok_or_else(|| anyhow::anyhow!("Missing body column"))?
                .as_string::<i32>();
            let symbols_list = batch
                .column_by_name("symbols")
                .ok_or_else(|| anyhow::anyhow!("Missing symbols column"))?
                .as_string::<i32>();

            for i in 0..batch.num_rows() {
                // Settle rows the date predicate could not
                if !date_filter.matches(
                    date_timestamps.map(|a| a.value(i)),
                    dates.value(i),
                    &mut bad_dates,
                ) {
                    continue;
                }

                // Parse JSON symbols array
                let symbols_json = symbols_list.value(i);
                let symbols: Vec<String> = serde_json::from_str(symbols_json).unwrap_or_default();

                let email = crate::types::LoreEmailInfo {
                    git_commit_sha: git_commit_shas.value(i).to_string(),
                    from: from_addrs.value(i).to_string(),
                    date: dates.value(i).to_string(),
                    date_timestamp: Self::get_date_timestamp(date_timestamps, dates, i),
                    message_id: message_ids.value(i).to_string(),
                    in_reply_to: if in_reply_tos.is_null(i) {
                        None
                    } else {
                        Some(in_reply_tos.value(i).to_string())
                    },
                    subject: subjects.value(i).to_string(),
                    references: if references_list.is_null(i) {
                        None
                    } else {
                        Some(references_list.value(i).to_string())
                    },
                    recipients: recipients_list.value(i).to_string(),
                    body: bodies.value(i).to_string(),
                    symbols,
                };

                emails.push(email);
            }
        }

        if bad_dates > 0 {
            tracing::warn!(
                "Skipped {} subject-match emails with unparseable dates",
                bad_dates
            );
        }

        Ok(emails)
    }

    /// Get all lore emails for a specific git commit SHA
    pub async fn get_lore_emails_by_commit(
        &self,
        git_sha: &str,
    ) -> Result<Vec<crate::types::LoreEmailInfo>> {
        use arrow::array::AsArray;
        use futures::TryStreamExt;

        // Escape SQL string literal
        let escaped_sha = git_sha.replace("'", "''");
        let filter = format!("git_commit_sha = '{}'", escaped_sha);

        let table = self.connection.open_table("lore").execute().await?;
        let stream = table.query().only_if(&filter).execute().await?;
        let batches: Vec<_> = stream.try_collect().await?;

        let mut emails = Vec::new();

        for batch in batches {
            if batch.num_rows() == 0 {
                continue;
            }

            // Extract columns
            let git_commit_shas = batch
                .column_by_name("git_commit_sha")
                .ok_or_else(|| anyhow::anyhow!("Missing git_commit_sha column"))?
                .as_string::<i32>();
            let from_addrs = batch
                .column_by_name("from")
                .ok_or_else(|| anyhow::anyhow!("Missing from column"))?
                .as_string::<i32>();
            let dates = batch
                .column_by_name("date")
                .ok_or_else(|| anyhow::anyhow!("Missing date column"))?
                .as_string::<i32>();
            let date_timestamps = batch
                .column_by_name("date_timestamp")
                .and_then(|c| c.as_any().downcast_ref::<arrow::array::Int64Array>());
            let message_ids = batch
                .column_by_name("message_id")
                .ok_or_else(|| anyhow::anyhow!("Missing message_id column"))?
                .as_string::<i32>();
            let in_reply_tos = batch
                .column_by_name("in_reply_to")
                .ok_or_else(|| anyhow::anyhow!("Missing in_reply_to column"))?
                .as_string::<i32>();
            let subjects = batch
                .column_by_name("subject")
                .ok_or_else(|| anyhow::anyhow!("Missing subject column"))?
                .as_string::<i32>();
            let references_list = batch
                .column_by_name("references")
                .ok_or_else(|| anyhow::anyhow!("Missing references column"))?
                .as_string::<i32>();
            let recipients_list = batch
                .column_by_name("recipients")
                .ok_or_else(|| anyhow::anyhow!("Missing recipients column"))?
                .as_string::<i32>();
            let bodies = batch
                .column_by_name("body")
                .ok_or_else(|| anyhow::anyhow!("Missing body column"))?
                .as_string::<i32>();
            let symbols_list = batch
                .column_by_name("symbols")
                .ok_or_else(|| anyhow::anyhow!("Missing symbols column"))?
                .as_string::<i32>();

            for i in 0..batch.num_rows() {
                // Parse JSON symbols array
                let symbols_json = symbols_list.value(i);
                let symbols: Vec<String> = serde_json::from_str(symbols_json).unwrap_or_default();

                let email = crate::types::LoreEmailInfo {
                    git_commit_sha: git_commit_shas.value(i).to_string(),
                    from: from_addrs.value(i).to_string(),
                    date: dates.value(i).to_string(),
                    date_timestamp: Self::get_date_timestamp(date_timestamps, dates, i),
                    message_id: message_ids.value(i).to_string(),
                    in_reply_to: if in_reply_tos.is_null(i) {
                        None
                    } else {
                        Some(in_reply_tos.value(i).to_string())
                    },
                    subject: subjects.value(i).to_string(),
                    references: if references_list.is_null(i) {
                        None
                    } else {
                        Some(references_list.value(i).to_string())
                    },
                    recipients: recipients_list.value(i).to_string(),
                    body: bodies.value(i).to_string(),
                    symbols,
                };
                emails.push(email);
            }
        }

        Ok(emails)
    }

    /// Get a single git commit by SHA
    pub async fn get_git_commit_by_sha(
        &self,
        git_sha: &str,
    ) -> Result<Option<crate::types::GitCommitInfo>> {
        use futures::TryStreamExt;

        let table = self.connection.open_table("git_commits").execute().await?;

        // Escape SQL string literal
        let escaped_sha = git_sha.replace("'", "''");
        let filter = format!("git_sha = '{}'", escaped_sha);

        let results = table
            .query()
            .only_if(filter)
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        for batch in results {
            if batch.num_rows() == 0 {
                continue;
            }

            let git_sha_array = batch
                .column(0)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let parent_sha_array = batch
                .column(1)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let author_array = batch
                .column(2)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let subject_array = batch
                .column(3)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let message_array = batch
                .column(4)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let tags_array = batch
                .column(5)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let diff_array = batch
                .column(6)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let symbols_array = batch
                .column(7)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let files_array = batch
                .column(8)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();

            if batch.num_rows() > 0 {
                let git_sha = git_sha_array.value(0).to_string();
                let parent_sha: Vec<String> = serde_json::from_str(parent_sha_array.value(0))?;
                let author = author_array.value(0).to_string();
                let subject = subject_array.value(0).to_string();
                let message = message_array.value(0).to_string();
                let tags = serde_json::from_str(tags_array.value(0))?;
                let diff = diff_array.value(0).to_string();
                let symbols: Vec<String> = serde_json::from_str(symbols_array.value(0))?;
                let files: Vec<String> = serde_json::from_str(files_array.value(0))?;

                return Ok(Some(crate::types::GitCommitInfo {
                    git_sha,
                    parent_sha,
                    author,
                    subject,
                    message,
                    tags,
                    diff,
                    symbols,
                    files,
                }));
            }
        }

        Ok(None)
    }

    /// Get all git commits from the database
    pub async fn get_all_git_commits(&self) -> Result<Vec<crate::types::GitCommitInfo>> {
        use futures::TryStreamExt;

        let table = self.connection.open_table("git_commits").execute().await?;
        let results = table
            .query()
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut commits = Vec::new();

        for batch in results {
            if batch.num_rows() == 0 {
                continue;
            }

            let git_sha_array = batch
                .column(0)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let parent_sha_array = batch
                .column(1)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let author_array = batch
                .column(2)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let subject_array = batch
                .column(3)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let message_array = batch
                .column(4)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let tags_array = batch
                .column(5)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let diff_array = batch
                .column(6)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let symbols_array = batch
                .column(7)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let files_array = batch
                .column(8)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();

            for i in 0..batch.num_rows() {
                let git_sha = git_sha_array.value(i).to_string();
                let parent_sha: Vec<String> = serde_json::from_str(parent_sha_array.value(i))?;
                let author = author_array.value(i).to_string();
                let subject = subject_array.value(i).to_string();
                let message = message_array.value(i).to_string();
                let tags = serde_json::from_str(tags_array.value(i))?;
                let diff = diff_array.value(i).to_string();
                let symbols: Vec<String> = serde_json::from_str(symbols_array.value(i))?;
                let files: Vec<String> = serde_json::from_str(files_array.value(i))?;

                commits.push(crate::types::GitCommitInfo {
                    git_sha,
                    parent_sha,
                    author,
                    subject,
                    message,
                    tags,
                    diff,
                    symbols,
                    files,
                });
            }
        }

        Ok(commits)
    }

    /// Query commits by a chunk of SHAs with post-processing filters
    /// Regex and symbol filtering are done in Rust code after fetching SHA-filtered results
    /// This avoids complex SQL operations while still reducing the dataset via SHA filtering
    pub async fn query_commits_chunk_filtered(
        &self,
        sha_chunk: &[String],
        regex_patterns: &[String],
        symbol_patterns: &[String],
    ) -> Result<Vec<crate::types::GitCommitInfo>> {
        use futures::TryStreamExt;

        if sha_chunk.is_empty() {
            return Ok(Vec::new());
        }

        let table = self.connection.open_table("git_commits").execute().await?;

        // Build SQL WHERE clause with only SHA IN clause
        // Regex and symbol filtering will be done in Rust post-processing
        let escaped_shas: Vec<String> = sha_chunk
            .iter()
            .map(|sha| format!("'{}'", sha.replace("'", "''")))
            .collect();
        let filter = format!("git_sha IN ({})", escaped_shas.join(", "));

        let results = table
            .query()
            .only_if(filter)
            .execute()
            .await?
            .try_collect::<Vec<_>>()
            .await?;

        let mut commits = Vec::new();

        for batch in results {
            if batch.num_rows() == 0 {
                continue;
            }

            let git_sha_array = batch
                .column(0)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let parent_sha_array = batch
                .column(1)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let author_array = batch
                .column(2)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let subject_array = batch
                .column(3)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let message_array = batch
                .column(4)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let tags_array = batch
                .column(5)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let diff_array = batch
                .column(6)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let symbols_array = batch
                .column(7)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let files_array = batch
                .column(8)
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();

            for i in 0..batch.num_rows() {
                let git_sha = git_sha_array.value(i).to_string();
                let parent_sha: Vec<String> = serde_json::from_str(parent_sha_array.value(i))?;
                let author = author_array.value(i).to_string();
                let subject = subject_array.value(i).to_string();
                let message = message_array.value(i).to_string();
                let tags = serde_json::from_str(tags_array.value(i))?;
                let diff = diff_array.value(i).to_string();
                let symbols: Vec<String> = serde_json::from_str(symbols_array.value(i))?;
                let files: Vec<String> = serde_json::from_str(files_array.value(i))?;

                commits.push(crate::types::GitCommitInfo {
                    git_sha,
                    parent_sha,
                    author,
                    subject,
                    message,
                    tags,
                    diff,
                    symbols,
                    files,
                });
            }
        }

        // Apply regex filtering in Rust code (post-processing)
        if !regex_patterns.is_empty() {
            // Compile regex patterns
            let mut regexes = Vec::new();
            for pattern in regex_patterns {
                match regex::RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                {
                    Ok(re) => regexes.push(re),
                    Err(e) => {
                        tracing::warn!("Invalid regex pattern '{}': {}", pattern, e);
                        continue;
                    }
                }
            }

            // Filter commits: ALL regex patterns must match (in message OR diff)
            commits.retain(|commit| {
                regexes
                    .iter()
                    .all(|re| re.is_match(&commit.message) || re.is_match(&commit.diff))
            });
        }

        // Apply symbol filtering in Rust code (post-processing)
        if !symbol_patterns.is_empty() {
            // Compile symbol regex patterns
            let mut symbol_regexes = Vec::new();
            for pattern in symbol_patterns {
                match regex::RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                {
                    Ok(re) => symbol_regexes.push(re),
                    Err(e) => {
                        tracing::warn!("Invalid symbol regex pattern '{}': {}", pattern, e);
                        continue;
                    }
                }
            }

            // Filter commits: ALL symbol patterns must match
            commits.retain(|commit| {
                symbol_regexes
                    .iter()
                    .all(|re| commit.symbols.iter().any(|symbol| re.is_match(symbol)))
            });
        }

        Ok(commits)
    }

    /// Return the set of commit SHAs already recorded in the
    /// lore_indexed_commits table. The table contains only short
    /// SHA strings, so reading it entirely into memory is cheap.
    pub async fn get_indexed_lore_commits(&self) -> Result<HashSet<String>> {
        let table = match self
            .connection
            .open_table("lore_indexed_commits")
            .execute()
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("Failed to open lore_indexed_commits table: {}", e);
                return Ok(HashSet::new());
            }
        };

        let stream = table
            .query()
            .select(lancedb::query::Select::Columns(vec![
                "git_commit_sha".to_string()
            ]))
            .execute()
            .await?;

        let batches: Vec<_> = stream.try_collect().await?;
        let mut existing = HashSet::new();
        for batch in batches {
            if let Some(column) = batch.column_by_name("git_commit_sha") {
                if let Some(string_array) = column.as_any().downcast_ref::<StringArray>() {
                    existing.reserve(string_array.len());
                    for i in 0..string_array.len() {
                        existing.insert(string_array.value(i).to_string());
                    }
                }
            }
        }

        Ok(existing)
    }

    /// Record git commit SHAs that have been processed for lore indexing.
    ///
    /// This is a plain append, not a merge_insert.  The callers only pass
    /// SHAs that were filtered against get_indexed_lore_commits(), and
    /// readers treat the column as a set, so a rare duplicate row is
    /// harmless.  merge_insert on this unindexed table hash-joins
    /// against every existing row, so its cost grows with the table.
    pub async fn insert_lore_indexed_commits(&self, commit_shas: &[String]) -> Result<()> {
        use arrow::array::{ArrayRef, StringArray};
        use arrow::datatypes::{DataType, Field, Schema};
        use arrow::record_batch::RecordBatch;
        use std::sync::Arc;

        if commit_shas.is_empty() {
            return Ok(());
        }

        let schema = Arc::new(Schema::new(vec![Field::new(
            "git_commit_sha",
            DataType::Utf8,
            false,
        )]));

        let columns: Vec<ArrayRef> = vec![Arc::new(StringArray::from(commit_shas.to_vec()))];

        let batch = RecordBatch::try_new(schema, columns)?;

        let table = self
            .connection
            .open_table("lore_indexed_commits")
            .execute()
            .await?;
        table.add(vec![batch]).execute().await?;

        Ok(())
    }
}

/// Split candidate rows into one per file per owner -- the first row by
/// line that defines the name, or the first row where none does -- and the
/// rest.
///
/// One file is one place only where the name has one owner there. Ten `fn
/// new` in one file are ten coexisting definitions, not ten arms of one,
/// so they compete as ten candidates; the arms of one `#if` share their
/// owner's qualifier and still collapse to one representative with the
/// rest reported beside the choice. Same-guard rows -- overloads, property
/// pairs -- collapse the same way: only one speaks, and the rest are
/// reported beside it, never dropped. Which arm speaks for a file stays a
/// question of line order, not body length, so a stub arm with a body never
/// outranks the file's first definition at ranking time.
fn one_per_file(rows: Vec<FunctionInfo>) -> (Vec<FunctionInfo>, Vec<FunctionInfo>) {
    let mut rows = rows;
    rows.sort_by(|a, b| {
        let a_defines = crate::types::row_defines_the_function(&a.return_type, &a.body);
        let b_defines = crate::types::row_defines_the_function(&b.return_type, &b.body);
        a.file_path
            .cmp(&b.file_path)
            .then(a.qualifier.cmp(&b.qualifier))
            .then(b_defines.cmp(&a_defines))
            .then(a.line_start.cmp(&b.line_start))
    });
    let mut representatives: Vec<FunctionInfo> = Vec::new();
    let mut rest = Vec::new();
    for row in rows {
        match representatives.last() {
            Some(last) if last.file_path == row.file_path && last.qualifier == row.qualifier => {
                rest.push(row)
            }
            _ => representatives.push(row),
        }
    }
    (representatives, rest)
}

/// The definitions in `file` that a chain walks through: the chosen row at
/// `line`, and every other row of the file that defines the name under the
/// same owner but a different configuration -- the arms of its `#if`s. A
/// prototype in the same file is not an arm, and neither is another
/// definition under the same guard: overloads and property pairs coexist
/// with the chosen row but no build selects between them, so they are not
/// what the chosen row means under another configuration. Another owner's
/// definition is not an arm either: merging ten `new`s' callees attributes
/// every owner's calls to one.
fn arms_beside(
    definitions: &[crate::types::CalleeDefinition],
    file: &str,
    line: u32,
    qualifier: Option<&str>,
    guard: Option<&str>,
) -> Vec<crate::types::CalleeDefinition> {
    let mut arms: Vec<crate::types::CalleeDefinition> = definitions
        .iter()
        .filter(|definition| {
            definition.file_path == file
                && definition.qualifier.as_deref() == qualifier
                && (definition.is_definition || definition.line_start == line)
                && (definition.line_start == line || definition.guard.as_deref() != guard)
        })
        .cloned()
        .collect();
    arms.sort_by_key(|definition| definition.line_start);
    arms
}

/// What any of the arms calls, each name once, in the order the arms list
/// them.
fn callees_of_arms(arms: &[crate::types::CalleeDefinition]) -> Vec<String> {
    let mut seen = HashSet::new();
    arms.iter()
        .flat_map(|arm| arm.callees.iter())
        .filter(|callee| seen.insert(callee.as_str()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::test_git as git;
    use arrow::array::{ArrayRef, StringArray};
    use arrow::datatypes::{DataType, Field, Schema};
    use std::sync::Arc;

    #[tokio::test]
    async fn health_reports_unindexed_rows_below_fragmentation_thresholds() {
        use lancedb::index::{scalar::FtsIndexBuilder, Index};
        use lancedb::table::OptimizeAction;

        let dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(dir.path().to_str().unwrap(), String::new())
            .await
            .unwrap();
        let schema = Arc::new(Schema::new(vec![Field::new(
            "value",
            DataType::Utf8,
            false,
        )]));
        let batch = |values: Vec<&str>| {
            RecordBatch::try_new(schema.clone(), vec![Arc::new(StringArray::from(values))]).unwrap()
        };

        // The empty vector table has no index. Several other tables have
        // indices, including tables outside the fragmentation heuristics.
        db.connection
            .create_empty_table("vectors", schema.clone())
            .execute()
            .await
            .unwrap();
        let table_names = ["functions", "call_edges", "content_7", "lore"];
        let mut tables = Vec::new();
        for name in table_names {
            let table = db
                .connection
                .create_table(name, vec![batch(vec!["first row"])])
                .execute()
                .await
                .unwrap();
            let index = if name == "lore" {
                Index::FTS(FtsIndexBuilder::default())
            } else {
                Index::Auto
            };
            table
                .create_index(&["value"], index)
                .name("lookup".to_string())
                .execute()
                .await
                .unwrap();
            tables.push(table);
        }

        let (needs_maintenance, message) = db.check_optimization_health().await.unwrap();
        assert!(!needs_maintenance, "{message}");
        assert!(message.contains("Database is healthy"), "{message}");

        for table in &tables {
            table
                .add(vec![batch(vec!["second row", "third row", "fourth row"])])
                .execute()
                .await
                .unwrap();
        }
        let (needs_optimization, message) = db.check_fragmentation_health().await.unwrap();
        assert!(!needs_optimization, "{message}");

        let (needs_maintenance, message) = db.check_optimization_health().await.unwrap();
        assert!(needs_maintenance, "{message}");
        assert!(!message.contains("Database is healthy"), "{message}");
        for name in table_names {
            assert!(
                message.contains(&format!("{name}.lookup: 3 unindexed rows")),
                "{message}"
            );
        }
        assert!(!message.contains("vectors."), "{message}");

        for table in &tables {
            table
                .optimize(OptimizeAction::Index(Default::default()))
                .await
                .unwrap();
        }
        let (needs_maintenance, message) = db.check_optimization_health().await.unwrap();
        assert!(!needs_maintenance, "{message}");
        assert!(message.contains("Database is healthy"), "{message}");
    }

    /// The checkout cache stays current across workdir moves: an
    /// everyday commit (loose ref) flips the answer through live HEAD
    /// resolution, and a packed-refs rewrite flips the fingerprint so
    /// the handle is re-discovered. The decision always resolves HEAD
    /// live, so a missed fingerprint costs a re-discovery, never a
    /// wrong overlay; the fingerprint still covers packed-refs so the
    /// miss does not happen.
    #[tokio::test]
    async fn checkout_cache_tracks_workdir_moves() {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo = repo_dir.path();
        git(repo, &["init", "-q"]);
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "-m", "first"]);
        let sha1 = head_of(repo);
        let db_dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(
            db_dir.path().to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        // First call populates the cache; a wrong SHA reads false.
        assert!(db.is_checked_out(&sha1));
        assert!(!db.is_checked_out(&"0".repeat(40)));
        // An everyday commit moves a loose ref: HEAD bytes unchanged,
        // answer must still flip through live resolution.
        std::fs::write(repo.join("b.txt"), "two\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "-m", "second"]);
        let sha2 = head_of(repo);
        assert_ne!(sha1, sha2);
        assert!(db.is_checked_out(&sha2));
        assert!(!db.is_checked_out(&sha1));
        // A packed-refs rewrite with HEAD bytes unchanged: the
        // fingerprint must catch it, not go stale. The loose ref is
        // removed first so the packed one governs.
        git(repo, &["pack-refs", "--all"]);
        // `pack-refs` prunes the loose refs it packs; remove in case.
        let _ = std::fs::remove_file(repo.join(".git/refs/heads/main"));
        let _ = std::fs::remove_file(repo.join(".git/refs/heads/master"));
        // Point every packed branch at the first commit (the fixture
        // has no tags): HEAD's bytes do not change, only packed-refs.
        repoint_packed_refs(repo, &sha2, &sha1);
        assert!(db.is_checked_out(&sha1));
        assert!(!db.is_checked_out(&sha2));
        // A linked worktree keeps packed-refs in the common dir: the
        // same rewrite there must move a manager pointed at the
        // worktree. The worktree HEAD (a symref) does not change bytes;
        // only the common packed-refs does, at the same mtime, so bytes
        // — not stat — must drive the fingerprint.
        let wt = repo_dir.path().join("wt");
        git(
            repo,
            &[
                "worktree",
                "add",
                "-b",
                "wtbr",
                wt.to_str().unwrap(),
                sha2.as_str(),
            ],
        );
        let wtdb_dir = tempfile::tempdir().unwrap();
        let wtdb = DatabaseManager::new(
            wtdb_dir.path().to_str().unwrap(),
            wt.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        assert!(wtdb.is_checked_out(&sha2));
        git(repo, &["pack-refs", "--all"]);
        let _ = std::fs::remove_file(repo.join(".git/refs/heads/wtbr"));
        let packed = repo.join(".git/packed-refs");
        let mtime = std::fs::metadata(&packed).unwrap().modified().unwrap();
        repoint_common_packed_refs(repo, &sha2, &sha1);
        std::fs::File::options()
            .write(true)
            .open(&packed)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        assert!(wtdb.is_checked_out(&sha1));
        assert!(!wtdb.is_checked_out(&sha2));
        // Retargeting commondir between stores with identical
        // packed-refs bytes but different loose refs must move the
        // manager: the pointer bytes join the fingerprint, so the
        // rewrite re-discovers instead of serving the old store.
        git(repo, &["commit", "-q", "--allow-empty", "-m", "third"]);
        let sha3 = head_of(repo);
        let repo2dir = tempfile::tempdir().unwrap();
        git(
            repo,
            &[
                "clone",
                "-q",
                repo.to_str().unwrap(),
                repo2dir.path().to_str().unwrap(),
            ],
        );
        let repo2 = repo2dir.path();
        git(repo2, &["branch", "wtbr", &sha3]);
        std::fs::copy(
            repo.join(".git/packed-refs"),
            repo2.join(".git/packed-refs"),
        )
        .unwrap();
        let wt_gitdir = std::fs::read_to_string(wt.join(".git"))
            .unwrap()
            .trim()
            .strip_prefix("gitdir: ")
            .unwrap()
            .to_string();
        std::fs::write(
            std::path::Path::new(&wt_gitdir).join("commondir"),
            repo2.join(".git").to_str().unwrap(),
        )
        .unwrap();
        assert!(wtdb.is_checked_out(&sha3));
        assert!(!wtdb.is_checked_out(&sha1));
    }

    /// Point every packed ref currently at `from` to `to` in the COMMON
    /// packed-refs (linked worktrees share it): the worktree gitdir has
    /// no packed-refs of its own.
    fn repoint_common_packed_refs(repo: &std::path::Path, from: &str, to: &str) {
        let path = repo.join(".git/packed-refs");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = Vec::new();
        for line in text.lines() {
            if line.starts_with('#') || line.len() < 41 {
                lines.push(line.to_string());
                continue;
            }
            let (old, rest) = line.split_at(40);
            if old == from {
                lines.push(format!("{to}{rest}"));
            } else {
                lines.push(format!("{old}{rest}"));
            }
        }
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    }

    fn head_of(repo: &std::path::Path) -> String {
        let out = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// Point every packed ref currently at `from` to `to`, keeping
    /// HEAD's bytes exactly as they were.
    fn repoint_packed_refs(repo: &std::path::Path, from: &str, to: &str) {
        let path = repo.join(".git/packed-refs");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = Vec::new();
        for line in text.lines() {
            if line.starts_with('#') || line.len() < 41 {
                lines.push(line.to_string());
                continue;
            }
            let (old, rest) = line.split_at(40);
            if old == from {
                lines.push(format!("{to}{rest}"));
            } else {
                lines.push(format!("{old}{rest}"));
            }
        }
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    }

    #[tokio::test]
    async fn new_tables_use_lance_format_2_2() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(
            temp_dir.path().to_str().unwrap(),
            temp_dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();

        let schema = Arc::new(Schema::new(vec![Field::new(
            "value",
            DataType::Utf8,
            false,
        )]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![Arc::new(StringArray::from(vec!["test"])) as ArrayRef],
        )
        .unwrap();
        let table = db
            .connection
            .create_table("storage_version_test", vec![batch])
            .execute()
            .await
            .unwrap();
        let dataset = table.dataset().unwrap().get().await.unwrap();

        assert_eq!(
            dataset.manifest().data_storage_format.version.to_selector(),
            LanceFileVersion::V2_2
        );
    }

    fn test_function(name: &str, file_path: &str, git_file_hash: &str) -> FunctionInfo {
        FunctionInfo {
            name: name.to_string(),
            file_path: file_path.to_string(),
            git_file_hash: git_file_hash.to_string(),
            line_start: 1,
            line_end: 3,
            return_type: "int".to_string(),
            parameters: Vec::new(),
            body: format!("int {name}(void) {{ return 0; }}"),
            calls: Some(vec!["target".into()]),
            types: None,
            guard: None,
            qualifier: None,
            is_static: false,
            is_virtual: false,
            method_qualifiers: None,
        }
    }

    #[tokio::test]
    async fn regex_search_preserves_all_matches_and_shared_bodies() {
        let (repo, db, revision, _) = overlay_checkout_fixture().await;
        db.set_git_only(true);
        let hash = git(repo.path(), &["rev-parse", "HEAD:a.c"]);
        let expected = [
            ("read_first", "shared body"),
            ("read_second", "distinct body"),
            ("read_third", "shared body"),
        ];
        let functions = expected.map(|(name, body)| {
            let mut function = test_function(name, "a.c", &hash);
            function.body = body.into();
            function
        });
        db.insert_functions(functions.into()).await.unwrap();
        let results = db
            .search_functions_regex_git_aware("^READ_", &revision)
            .await
            .unwrap();
        let mut matches: Vec<_> = results
            .iter()
            .map(|function| (function.name.as_str(), function.body.as_str()))
            .collect();
        matches.sort_unstable();
        assert_eq!(matches, expected);
    }

    #[tokio::test]
    async fn function_search_preserves_method_metadata_without_relationships() {
        let (repo, db, revision, _) = overlay_checkout_fixture().await;
        db.set_git_only(true);
        let hash = git(repo.path(), &["rev-parse", "HEAD:a.c"]);
        let mut method = test_function("read_value", "a.c", &hash);
        method.qualifier = Some("Widget".into());
        method.method_qualifiers = Some("const &".into());
        method.is_virtual = true;
        method.types = Some(vec!["Widget".into()]);
        db.insert_functions(vec![method.clone()]).await.unwrap();

        for results in [
            db.search_functions_fuzzy("read_val").await,
            db.search_functions_fuzzy_git_aware("read_val", &revision)
                .await,
            db.search_functions_regex("^read_value$").await,
            db.search_functions_regex_git_aware("^read_value$", &revision)
                .await,
        ] {
            let results = results.unwrap();
            assert_eq!(results.len(), 1);
            let found = &results[0];
            assert_eq!(found.body, method.body);
            assert_eq!(found.qualifier, method.qualifier);
            assert_eq!(found.method_qualifiers, method.method_qualifiers);
            assert!(found.is_virtual);
            assert!(found.calls.is_none() && found.types.is_none());
        }
    }

    #[tokio::test]
    async fn function_listing_and_suggestions_use_revision_metadata_without_loading_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        let old_body = "int listing_match(void) { return 1; }";
        let new_body = "int listing_match(void) { return 2; }";
        let other_body = "int listing_match_extra(void) { return 0; }";
        std::fs::write(repo.join("a.c"), format!("{old_body}\n")).unwrap();
        std::fs::write(repo.join("b.c"), format!("{other_body}\n")).unwrap();
        git(repo, &["add", "a.c", "b.c"]);
        git(repo, &["commit", "-q", "-m", "first"]);
        let first = git(repo, &["rev-parse", "HEAD"]);
        std::fs::write(repo.join("a.c"), format!("\n{new_body}\n")).unwrap();
        git(repo, &["commit", "-q", "-a", "-m", "second"]);
        let second = git(repo, &["rev-parse", "HEAD"]);

        let row = |name, path, revision, line, body: &str| {
            let hash = crate::git::get_git_file_hash_at_commit(repo, revision, path)
                .unwrap()
                .unwrap();
            let mut function = test_function(name, path, &hash);
            function.line_start = line;
            function.line_end = line;
            function.body = body.to_owned();
            function
        };
        let db = test_db(repo).await;
        db.set_git_only(true);
        db.function_store
            .insert_batch(vec![
                row("listing_match", "a.c", &first, 1, old_body),
                row("listing_match", "a.c", &second, 2, new_body),
                row("listing_match_extra", "b.c", &second, 1, other_body),
            ])
            .await
            .unwrap();
        let full = db
            .search_functions_fuzzy_git_aware("listing_match", &second)
            .await
            .unwrap();
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].body, new_body);

        // Removing the current body's shard makes a body lookup fail.
        let hash = crate::hash::compute_blake3_hash(new_body);
        let shard = u8::from_str_radix(&hash[..1], 16).unwrap();
        db.connection
            .drop_table(format!("content_{shard}"), &[])
            .await
            .unwrap();
        // '%' is literal in the regex fallback and a wildcard in LIKE.
        let suggestion_pattern = "listing%";
        assert!(db
            .search_functions_fuzzy_git_aware(suggestion_pattern, &second)
            .await
            .is_err());

        for (pattern, revision, expected, count) in [
            ("listing_match", &first, "listing_match (a.c:1)", 1),
            ("listing_match", &second, "listing_match (a.c:2)", 1),
            ("listing", &second, "listing_match_extra (b.c:1)", 2),
        ] {
            let mut output = Vec::new();
            crate::search::list_functions_and_macros_to_writer(&db, pattern, revision, &mut output)
                .await
                .unwrap();
            let output = String::from_utf8(output).unwrap();
            let output = anstream::adapter::strip_str(&output).to_string();
            assert!(output.contains(expected), "{output}");
            assert!(
                output.contains(&format!("Found {count} functions")),
                "{output}"
            );
        }

        let mut output = Vec::new();
        crate::search::query_function_or_macro_to_writer_verbose(
            &db,
            suggestion_pattern,
            &second,
            &mut output,
            false,
        )
        .await
        .unwrap();
        let output = String::from_utf8(output).unwrap();
        let output = anstream::adapter::strip_str(&output).to_string();
        assert!(output.contains("Did you mean:"), "{output}");
        assert!(output.contains("func --git listing_match ("), "{output}");
        assert!(
            output.contains("func --git listing_match_extra ("),
            "{output}"
        );
    }

    #[tokio::test]
    async fn function_body_grep_limits_matches_after_revision_and_path_filtering() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        git(repo, &["config", "core.trustctime", "false"]);
        std::fs::write(repo.join("a.c"), "int grep_old(void) { return 0; }\n").unwrap();
        git(repo, &["add", "a.c"]);
        git(repo, &["commit", "-q", "-m", "first"]);
        let first = head_of(repo);

        let edited_path = repo.join("a.c");
        std::fs::write(&edited_path, "int grep_current(void) { return 0; }\n").unwrap();
        // Give the file and the index the same timestamp to reproduce the
        // racy Git stat match regardless of how long the queries take.
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let edited_file = std::fs::File::options()
            .write(true)
            .open(&edited_path)
            .unwrap();
        edited_file.set_modified(mtime).unwrap();
        std::fs::write(repo.join("b.c"), "int grep_other(void) { return 0; }\n").unwrap();
        git(repo, &["add", "a.c", "b.c"]);
        git(repo, &["commit", "-q", "-m", "second"]);
        let second = head_of(repo);
        std::fs::File::options()
            .write(true)
            .open(repo.join(".git/index"))
            .unwrap()
            .set_modified(mtime)
            .unwrap();

        let row = |name, path, sha| {
            let hash = crate::git::get_git_file_hash_at_commit(repo, sha, path)
                .unwrap()
                .unwrap();
            test_function(name, path, &hash)
        };
        let old = row("grep_old", "a.c", &first);
        let current = row("grep_current", "a.c", &second);
        let other = row("grep_other", "b.c", &second);
        let db = test_db(repo).await;
        db.insert_functions(vec![old.clone(), current, other.clone()])
            .await
            .unwrap();

        let (matches, limit_hit) = db
            .grep_function_bodies_git_aware("grep_", None, 1, &first)
            .await
            .unwrap();
        assert!(!limit_hit);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].body, old.body);

        let (matches, limit_hit) = db
            .grep_function_bodies_git_aware("grep_", Some(r"^B\.C$"), 1, &second)
            .await
            .unwrap();
        assert!(!limit_hit);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].body, other.body);

        let (matches, limit_hit) = db
            .grep_function_bodies_git_aware("grep_", None, 1, &second)
            .await
            .unwrap();
        assert!(limit_hit);
        assert_eq!(matches.len(), 1);
        assert_ne!(matches[0].body, old.body);

        std::fs::write(&edited_path, "int grep_workdir(void) { return 1; }\n").unwrap();
        edited_file.set_modified(mtime).unwrap();
        let git_repo = gix::discover(repo).unwrap();
        let index = git_repo.open_index().unwrap();
        let entry = index.entry_by_path("a.c".into()).unwrap();
        let metadata = gix::index::fs::Metadata::from_path_no_follow(&edited_path).unwrap();
        let stat = gix::index::entry::Stat::from_fs(&metadata).unwrap();
        let stat_options = git_repo.stat_options().unwrap();
        assert!(entry.stat.matches(&stat, stat_options));
        assert!(stat.is_racy(index.timestamp(), stat_options));
        db.note_repl_command();
        let (matches, limit_hit) = db
            .grep_function_bodies_git_aware("grep_workdir", None, 1, &second)
            .await
            .unwrap();
        assert!(!limit_hit);
        assert_eq!(matches.len(), 1);
        assert!(matches[0].body.contains("return 1"));

        let (matches, limit_hit) = db
            .grep_function_bodies_git_aware("grep_", None, 0, &second)
            .await
            .unwrap();
        assert!(!limit_hit);
        let names: Vec<_> = matches.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["grep_workdir", "grep_other"]);

        let (matches, limit_hit) = db
            .grep_function_bodies_git_aware("grep_", None, 1, &second)
            .await
            .unwrap();
        assert!(limit_hit);
        assert_eq!(matches[0].name, "grep_workdir");

        std::fs::write(&edited_path, "int replacement(void) { return 20; }\n").unwrap();
        std::fs::remove_file(repo.join("b.c")).unwrap();
        db.note_repl_command();
        let (matches, limit_hit) = db
            .grep_function_bodies_git_aware("grep_", None, 1, &second)
            .await
            .unwrap();
        assert!(matches.is_empty());
        assert!(!limit_hit);
    }

    fn grep_body_in_shard(shard: char) -> String {
        (0..)
            .map(|n| format!("int shared(void) {{ return {n}; }}"))
            .find(|body| crate::hash::compute_blake3_hash(body).starts_with(shard))
            .unwrap()
    }

    #[tokio::test]
    async fn limited_body_grep_counts_distinct_decodable_rows_across_windows() {
        let (repo, db, revision, _) = overlay_checkout_fixture().await;
        db.set_git_only(true);
        let blob = git(repo.path(), &["rev-parse", "HEAD:a.c"]);
        let shared = grep_body_in_shard('0');
        let make = |name, hash: &str, body: &str| {
            let mut row = test_function(name, "a.c", hash);
            row.body = body.into();
            row
        };
        db.insert_functions(vec![
            make("left", &blob, &shared),
            make("right", &blob, &shared),
            make("stale", "old-blob", &grep_body_in_shard('1')),
            make("broken", &blob, &grep_body_in_shard('2')),
        ])
        .await
        .unwrap();
        db.connection
            .open_table("functions")
            .execute()
            .await
            .unwrap()
            .update()
            .only_if("name = 'broken'")
            .column("calls", "'invalid-json'")
            .execute()
            .await
            .unwrap();
        let duplicate = RecordBatch::try_from_iter([
            (
                "blake3_hash",
                Arc::new(StringArray::from(vec![crate::hash::compute_blake3_hash(
                    &shared,
                )])) as ArrayRef,
            ),
            (
                "content",
                Arc::new(StringArray::from(vec![shared.as_str()])) as ArrayRef,
            ),
        ])
        .unwrap();
        db.connection
            .open_table("content_0")
            .execute()
            .await
            .unwrap()
            .add(vec![duplicate])
            .execute()
            .await
            .unwrap();

        let (rows, extra) = db
            .grep_body_windows("int shared", None, None, 2, Some(&revision), 1)
            .await
            .unwrap();
        assert!(
            !extra,
            "repeated hashes, stale rows and bad rows are not extra hits"
        );
        assert_eq!(
            rows.iter().map(|f| f.name.as_str()).collect::<HashSet<_>>(),
            HashSet::from(["left", "right"])
        );
        assert!(rows.iter().all(|f| f.body == shared));

        let overflow = grep_body_in_shard('3');
        db.insert_functions(vec![make("extra", &blob, &overflow)])
            .await
            .unwrap();
        let (rows, extra) = db
            .grep_body_windows("int shared", None, None, 2, Some(&revision), 1)
            .await
            .unwrap();
        assert!(extra);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|f| f.body == shared));
        let (rows, extra) = db
            .grep_function_bodies("not-a-body-match", None, 1)
            .await
            .unwrap();
        assert!(rows.is_empty());
        assert!(!extra);
        assert!(db.grep_function_bodies("[", None, 1).await.is_err());
    }

    #[tokio::test]
    async fn limited_body_grep_stops_before_unread_shards_only_on_overflow() {
        let (repo, db, _, _) = overlay_checkout_fixture().await;
        let blob = git(repo.path(), &["rev-parse", "HEAD:a.c"]);
        let body = grep_body_in_shard('0');
        let rows = ["first", "second"].map(|name| {
            let mut row = test_function(name, "a.c", &blob);
            row.body = body.clone();
            row
        });
        db.insert_functions(rows.into()).await.unwrap();
        let filler = grep_body_in_shard('1');
        db.insert_content_batch(vec![ContentInfo {
            blake3_hash: crate::hash::compute_blake3_hash(&filler),
            content: filler,
        }])
        .await
        .unwrap();
        db.connection.drop_table("content_15", &[]).await.unwrap();

        // One hash in each of the first two shards fills the window. Only
        // the first hash has function rows, and those two prove overflow.
        let (rows, extra) = db
            .grep_body_windows("int shared", None, None, 1, None, 2)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(extra);
        let error = db
            .grep_body_windows("int shared", None, None, 2, None, 2)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("content_15"), "{error:#}");
        let error = db
            .grep_function_bodies("int shared", None, 0)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("content_15"), "{error:#}");

        // Shard zero alone cannot send a partial window to the function
        // query, even though its hash would be enough to prove overflow.
        db.connection.drop_table("content_1", &[]).await.unwrap();
        let error = db
            .grep_body_windows("int shared", None, None, 1, None, 2)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("content_1"), "{error:#}");
    }

    #[tokio::test]
    async fn limited_body_grep_unresolved_revision_still_checks_the_database() {
        let (_repo, db, revision, _) = overlay_checkout_fixture().await;
        let pattern = "committed_caller";
        let unresolved = "refs/heads/missing-grep-revision";

        for (rows, extra) in [
            db.grep_function_bodies(pattern, None, 1).await.unwrap(),
            db.grep_function_bodies_git_aware(pattern, None, 1, &revision)
                .await
                .unwrap(),
        ] {
            let [row] = rows.as_slice() else {
                panic!("expected one match");
            };
            assert_eq!(row.name, pattern);
            assert!(row.body.contains("return target();"));
            assert!(!extra);
        }

        let (rows, extra) = db
            .grep_function_bodies_git_aware(pattern, None, 1, unresolved)
            .await
            .unwrap();
        assert!(rows.is_empty());
        assert!(!extra);

        let invalid = db.grep_function_bodies("[", None, 1).await.unwrap_err();
        let error = db
            .grep_function_bodies_git_aware("[", None, 1, unresolved)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), invalid.to_string());

        db.connection.drop_table("content_15", &[]).await.unwrap();
        let error = db
            .grep_function_bodies_git_aware(pattern, None, 1, unresolved)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("content_15"), "{error:#}");
    }

    #[test]
    fn a_reexport_spelling_reaches_through_the_fallback() {
        // The lookup tries shorter suffixes on a total miss: the
        // re-export spelling needs two tries here, an exact spelling
        // needs one, and an unknown prefix still finds nothing.
        let mut arc = test_function("pin_init", "arc.rs", "hash");
        arc.qualifier = Some("rust::kernel::sync::arc::Arc<T>".to_string());
        let found = DatabaseManager::only_addressed_owner(vec![arc], Some("kernel::sync::Arc"));
        assert_eq!(found.len(), 1, "{found:?}");

        let mut arc = test_function("pin_init", "arc.rs", "hash");
        arc.qualifier = Some("rust::kernel::sync::arc::Arc<T>".to_string());
        let found = DatabaseManager::only_addressed_owner(vec![arc], Some("zzz::yyy"));
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_macro_is_an_attribute_if_any_arm_makes_it_one() {
        // `__tag` expands to an attribute under CONFIG_X and to nothing
        // otherwise; `__alias` reaches it through another name. Neither
        // answer may depend on which row the table returned first.
        let macros: HashMap<String, Vec<String>> = [
            ("__tag", vec!["", "__attribute__((randomize_layout))"]),
            ("__alias", vec!["__tag"]),
            ("__plain", vec!["", "1"]),
            ("__loop", vec!["__loop"]),
        ]
        .into_iter()
        .map(|(name, bodies)| {
            (
                name.to_string(),
                bodies.into_iter().map(str::to_string).collect(),
            )
        })
        .collect();
        let mut found: Vec<String> = DatabaseManager::names_of_attributes(&macros)
            .into_iter()
            .collect();
        found.sort();
        assert_eq!(found, vec!["__alias".to_string(), "__tag".to_string()]);
    }

    #[tokio::test]
    async fn two_arms_of_one_name_coexist_and_file_scope_round_trips() {
        // The merge key includes the guard, so two preprocessor arms of
        // one name are two rows, not a duplicate-batch failure and not one
        // row. File scope stores "" and reads back None.
        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        std::fs::write(repo_path.join("arms.c"), "/* arms */\n").unwrap();
        git(repo_path, &["add", "arms.c"]);
        git(repo_path, &["commit", "-q", "-m", "initial"]);

        let git_sha = crate::git::get_git_sha(repo_path).unwrap().unwrap();
        let file_hash = crate::git::get_git_file_hash_at_commit(repo_path, &git_sha, "arms.c")
            .unwrap()
            .unwrap();

        let db_path = repo_path.join(".semcode.db");
        let db = DatabaseManager::new(
            db_path.to_str().unwrap(),
            repo_path.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();

        let arm = |guard: Option<&str>| {
            let mut function = test_function("pick", "arms.c", &file_hash);
            function.guard = guard.map(str::to_string);
            function
        };
        db.insert_functions(vec![
            arm(Some("defined(CONFIG_A)")),
            arm(Some("!defined(CONFIG_A)")),
            test_function("plain", "arms.c", &file_hash),
        ])
        .await
        .unwrap();

        let mut guards: Vec<Option<String>> = db
            .function_store
            .find_all_by_name_unfiltered("pick")
            .await
            .unwrap()
            .into_iter()
            .map(|function| function.guard)
            .collect();
        guards.sort();
        assert_eq!(
            guards,
            vec![
                Some("!defined(CONFIG_A)".to_string()),
                Some("defined(CONFIG_A)".to_string())
            ]
        );

        let plain = db
            .function_store
            .find_all_by_name_unfiltered("plain")
            .await
            .unwrap();
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].guard, None);
    }

    #[tokio::test]
    async fn a_git_aware_lookup_returns_every_arm_of_a_name() {
        // The rows coexist (above); the lookup a query goes through has to
        // hand back both of them, not whichever the table returns first.
        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        std::fs::write(repo_path.join("arms.c"), "/* arms */\n").unwrap();
        git(repo_path, &["add", "arms.c"]);
        git(repo_path, &["commit", "-q", "-m", "initial"]);

        let git_sha = crate::git::get_git_sha(repo_path).unwrap().unwrap();
        let file_hash = crate::git::get_git_file_hash_at_commit(repo_path, &git_sha, "arms.c")
            .unwrap()
            .unwrap();
        let db = DatabaseManager::new(
            repo_path.join(".semcode.db").to_str().unwrap(),
            repo_path.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();

        let arm = |guard: &str, line: u32| {
            let mut function = test_function("pick", "arms.c", &file_hash);
            function.guard = Some(guard.to_string());
            function.line_start = line;
            function.line_end = line;
            function
        };
        db.insert_functions(vec![
            arm("defined(CONFIG_A)", 2),
            arm("!defined(CONFIG_A)", 4),
        ])
        .await
        .unwrap();

        let all = db
            .find_all_functions_git_aware("pick", &git_sha)
            .await
            .unwrap();
        let guards: Vec<Option<&str>> = all.iter().map(|f| f.guard.as_deref()).collect();
        assert_eq!(
            guards,
            vec![Some("defined(CONFIG_A)"), Some("!defined(CONFIG_A)")]
        );

        let chosen = db
            .find_function_git_aware_reporting("pick", &git_sha, crate::domain::Context::Any)
            .await
            .unwrap()
            .chosen()
            .expect("a definition is chosen");
        assert_eq!(chosen.others.len(), 1, "the other arm was not reported");
    }

    #[tokio::test]
    async fn batched_function_lookup_keeps_only_the_requested_file_versions() {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo = repo_dir.path();
        let arms_path = "a's:arms.c";
        let copy_path = "c.c";
        let swapped_path = "b.c";
        git(repo, &["init", "-q"]);
        for (path, content) in [
            (arms_path, "/* first */"),
            (swapped_path, "/* second */"),
            (copy_path, "/* first */"),
        ] {
            std::fs::write(repo.join(path), content).unwrap();
        }
        git(repo, &["add", "--", arms_path, swapped_path, copy_path]);
        git(repo, &["commit", "-q", "-m", "initial"]);
        let initial = git(repo, &["rev-parse", "HEAD"]);
        let blob_at = |path| {
            crate::git::get_git_file_hash_at_commit(repo, &initial, path)
                .unwrap()
                .unwrap()
        };
        let first = blob_at(arms_path);
        let second = blob_at(swapped_path);

        // At the next revision both blob hashes still occur in the tree, but
        // the previous row for either swapped path must not match. The copy
        // shares the same blob as one of the swapped paths.
        std::fs::write(repo.join(arms_path), "/* second */").unwrap();
        std::fs::write(repo.join(swapped_path), "/* first */").unwrap();
        git(repo, &["commit", "-qam", "swap contents"]);
        let revision = git(repo, &["rev-parse", "HEAD"]);

        let db = test_db(repo).await;
        db.set_git_only(true);
        let arm = |line, guard: &str| {
            let mut function = test_function("pick", arms_path, &second);
            function.line_start = line;
            function.line_end = line;
            function.guard = Some(guard.to_string());
            function
        };
        db.insert_functions(vec![
            test_function("pick", arms_path, &first),
            test_function("pick", swapped_path, &second),
            arm(4, "!defined(CONFIG_A)"),
            arm(2, "defined(CONFIG_A)"),
            test_function("pick", swapped_path, &first),
            test_function("pick", copy_path, &first),
        ])
        .await
        .unwrap();

        let functions = db
            .find_all_functions_git_aware("pick", &revision)
            .await
            .unwrap();
        let sites: Vec<_> = functions
            .iter()
            .map(|function| {
                (
                    function.file_path.as_str(),
                    function.git_file_hash.as_str(),
                    function.line_start,
                    function.guard.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            sites,
            [
                (arms_path, second.as_str(), 2, Some("defined(CONFIG_A)")),
                (arms_path, second.as_str(), 4, Some("!defined(CONFIG_A)")),
                (swapped_path, first.as_str(), 1, None),
                (copy_path, first.as_str(), 1, None),
            ]
        );

        let chosen = db
            .find_function_git_aware_reporting("pick", &revision, crate::domain::Context::Any)
            .await
            .unwrap()
            .chosen()
            .expect("a definition is chosen");
        assert_eq!(chosen.function.file_path, arms_path);
        assert_eq!(chosen.function.guard.as_deref(), Some("defined(CONFIG_A)"));
        assert_eq!(chosen.others.len(), 3);
        for search in [
            db.search_functions_fuzzy_git_aware("pick", &revision).await,
            db.search_functions_regex_git_aware("^pick$", &revision)
                .await,
        ] {
            let mut found = search.unwrap();
            found.sort_by_key(|row| (row.file_path.clone(), row.line_start));
            let found_sites: Vec<_> = found
                .iter()
                .map(|row| {
                    (
                        row.file_path.as_str(),
                        row.git_file_hash.as_str(),
                        row.line_start,
                        row.guard.as_deref(),
                    )
                })
                .collect();
            assert_eq!(found_sites, sites);
        }
    }

    #[tokio::test]
    async fn indirect_callers_come_from_the_revision_being_queried() {
        use crate::types::{DispatchKind, DispatchSite, Registration, RegistrationKind};

        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        std::fs::write(repo_path.join("driver.c"), "/* ops table */\n").unwrap();
        std::fs::write(repo_path.join("vfs.c"), "/* caller */\n").unwrap();
        git(repo_path, &["add", "driver.c", "vfs.c"]);
        git(repo_path, &["commit", "-q", "-m", "initial"]);

        let git_sha = crate::git::get_git_sha(repo_path).unwrap().unwrap();
        let driver_hash = crate::git::get_git_file_hash_at_commit(repo_path, &git_sha, "driver.c")
            .unwrap()
            .unwrap();
        let vfs_hash = crate::git::get_git_file_hash_at_commit(repo_path, &git_sha, "vfs.c")
            .unwrap()
            .unwrap();

        let db_path = repo_path.join(".semcode.db");
        let db = DatabaseManager::new(
            db_path.to_str().unwrap(),
            repo_path.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();

        db.insert_functions(vec![test_function("my_read", "driver.c", &driver_hash)])
            .await
            .unwrap();

        db.insert_registrations(vec![Registration {
            container_type: "file_operations".to_string(),
            member: "read".to_string(),
            target: "my_read".to_string(),
            file_path: "driver.c".to_string(),
            git_file_hash: driver_hash.clone(),
            byte_start: 0,
            line: 1,
            enclosing_function: String::new(),
            kind: RegistrationKind::DesignatedInit,
            container_base_type: None,
            container_field: None,
        }])
        .await
        .unwrap();

        let site = |file: &str, hash: &str, receiver_type: Option<&str>| DispatchSite {
            caller_name: "vfs_read".to_string(),
            file_path: file.to_string(),
            git_file_hash: hash.to_string(),
            byte_start: 0,
            line: 1,
            member: "read".to_string(),
            receiver_expr: Some("f->f_op".to_string()),
            receiver_type: receiver_type.map(|t| t.to_string()),
            receiver_base_type: None,
            receiver_field: None,
            receiver_bound: None,
            arity: None,
            arg_types: None,
            kind: DispatchKind::MemberArrow,
            target: None,
            receiver_form: None,
        };

        db.insert_dispatch_sites(vec![
            site("vfs.c", &vfs_hash, Some("file_operations")),
            // Same site recorded when vfs.c had different content: it is not
            // part of this revision and must not answer.
            site("vfs.c", "stale-hash", Some("file_operations")),
        ])
        .await
        .unwrap();

        let found = db.find_indirect_callers("my_read", &git_sha).await.unwrap();

        assert_eq!(found.len(), 1, "stale rows answered too: {found:?}");
        assert_eq!(found[0].caller_name, "vfs_read");
        assert!(
            found[0].evidence.is_type_matched(),
            "receiver type matched the registration but was not reported as such: {:?}",
            found[0].evidence
        );
    }

    #[tokio::test]
    async fn registrations_are_looked_up_by_slot_and_by_target() {
        use crate::types::{Registration, RegistrationKind};

        let temp_dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(
            temp_dir.path().to_str().unwrap(),
            temp_dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();

        let registration = |member: &str, target: &str, byte_start: u64| Registration {
            container_type: "file_operations".to_string(),
            member: member.to_string(),
            target: target.to_string(),
            file_path: "a.c".to_string(),
            git_file_hash: "hash-a".to_string(),
            byte_start,
            line: 10,
            enclosing_function: String::new(),
            kind: RegistrationKind::DesignatedInit,
            container_base_type: None,
            container_field: None,
        };

        let rows = vec![
            registration("read", "my_read", 100),
            registration("write", "my_write", 140),
        ];
        db.insert_registrations(rows.clone()).await.unwrap();
        // Reindexing the same file must not duplicate them.
        db.insert_registrations(rows).await.unwrap();

        let slot = db
            .find_registrations_for_slot("file_operations", "read")
            .await
            .unwrap();
        assert_eq!(
            slot.len(),
            1,
            "duplicate rows for one initializer: {slot:?}"
        );
        assert_eq!(slot[0].target, "my_read");

        let by_target = db.find_registrations_of("my_write").await.unwrap();
        assert_eq!(by_target.len(), 1);
        assert_eq!(by_target[0].member, "write");

        // A member of a different type must not answer for this one.
        let other = db
            .find_registrations_for_slot("other_ops", "read")
            .await
            .unwrap();
        assert!(other.is_empty(), "slot lookup ignored the type: {other:?}");
    }

    #[tokio::test]
    async fn reindexing_unchanged_content_keeps_one_row_per_dispatch_site() {
        use crate::types::{DispatchKind, DispatchSite};

        let temp_dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(
            temp_dir.path().to_str().unwrap(),
            temp_dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();

        let site = DispatchSite {
            caller_name: "go".to_string(),
            file_path: "a.c".to_string(),
            git_file_hash: "hash-a".to_string(),
            byte_start: 120,
            line: 7,
            member: "read".to_string(),
            receiver_expr: Some("ops".to_string()),
            receiver_type: None,
            receiver_base_type: None,
            receiver_field: None,
            receiver_bound: None,
            arity: None,
            arg_types: None,
            kind: DispatchKind::MemberArrow,
            target: None,
            receiver_form: None,
        };

        db.insert_dispatch_sites(vec![site.clone()]).await.unwrap();
        db.insert_dispatch_sites(vec![site.clone()]).await.unwrap();

        let stored = db.find_dispatch_sites_by_data("read").await.unwrap();
        assert_eq!(
            stored,
            vec![site],
            "re-inserting the same site duplicated it"
        );
    }

    #[tokio::test]
    async fn bulk_lookup_returns_every_definition_of_a_name() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = DatabaseManager::new(
            temp_dir.path().to_str().unwrap(),
            temp_dir.path().to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();

        // Two static functions of the same name in different files, as the
        // kernel has by the thousand.
        db.insert_functions(vec![
            test_function("dup_caller", "a.c", "hash-a"),
            test_function("dup_caller", "b.c", "hash-b"),
        ])
        .await
        .unwrap();

        let map = db
            .get_functions_by_names(&["dup_caller".to_string()])
            .await
            .unwrap();

        let candidates = map
            .get("dup_caller")
            .expect("name missing from bulk lookup");
        let mut files: Vec<&str> = candidates.iter().map(|f| f.file_path.as_str()).collect();
        files.sort_unstable();

        assert_eq!(files, vec!["a.c", "b.c"]);
    }

    async fn typedef_checkout(
        headers: &[&str],
    ) -> (tempfile::TempDir, DatabaseManager, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        for path in headers {
            std::fs::write(repo.join(path), "typedef int Count;\n").unwrap();
            git(repo, &["add", path]);
        }
        git(repo, &["commit", "-qm", "initial"]);
        let old = git(repo, &["rev-parse", "HEAD"]);
        git(repo, &["commit", "--allow-empty", "-qm", "second"]);
        let head = git(repo, &["rev-parse", "HEAD"]);
        let db = test_db(repo).await;
        let aliases = headers
            .iter()
            .map(|path| TypedefInfo {
                name: "Count".into(),
                file_path: path.to_string(),
                git_file_hash: git(repo, &["rev-parse", &format!("HEAD:{path}")]),
                line_start: 1,
                underlying_type: "int".into(),
                definition: "typedef int Count;".into(),
            })
            .collect();
        db.insert_typedefs(aliases).await.unwrap();
        (dir, db, head, old)
    }

    #[tokio::test]
    async fn an_unavailable_overlay_does_not_restore_edited_or_deleted_types() {
        let (dir, db, head, _) = typedef_checkout(&["edit.h", "deleted.h"]).await;
        let repo = dir.path();
        std::fs::write(
            repo.join("edit.h"),
            b"// \xff\ntypedef void (*Count)(int);\n",
        )
        .unwrap();
        std::fs::remove_file(repo.join("deleted.h")).unwrap();
        let restore = corrupt_git_index(repo);
        let found = db
            .find_types_and_typedefs_git_aware("Count", &head)
            .await
            .unwrap();
        assert_eq!(found.typedefs.len(), 1);
        assert_eq!(found.typedefs[0].definition, "typedef void (*Count)(int);");
        assert!(db.type_is_function_pointer("Count", &head).await.unwrap());
        assert!(!db.type_is_function_pointer("int", &head).await.unwrap());
        std::fs::write(repo.join("edit.h"), "typedef long Count;\n").unwrap();
        db.note_repl_command();
        assert!(!db.type_is_function_pointer("Count", &head).await.unwrap());
        restore();
    }

    #[tokio::test]
    async fn an_edit_keeps_the_first_definition_stable() {
        let (dir, db, head, _) = typedef_checkout(&["a.h", "b.h"]).await;
        std::fs::write(dir.path().join("b.h"), "typedef long Count;\n").unwrap();
        let first = db
            .find_typedef_git_aware("Count", &head)
            .await
            .unwrap()
            .unwrap();
        let all = db
            .find_types_and_typedefs_git_aware("Count", &head)
            .await
            .unwrap();
        assert_eq!(first.file_path, "a.h");
        assert_eq!(all.typedefs[0].file_path, first.file_path);
    }

    #[tokio::test]
    async fn invariant_removing_a_path_from_the_index_does_not_restore_stale_definitions() {
        let (dir, db, head, _) = typedef_checkout(&["count.h"]).await;
        git(dir.path(), &["rm", "--cached", "count.h"]);
        std::fs::write(dir.path().join("count.h"), "typedef long Size;\n").unwrap();
        assert!(db
            .find_typedef_git_aware("Count", &head)
            .await
            .unwrap()
            .is_none());
        assert!(db
            .find_typedef_git_aware("Size", &head)
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn exact_lookup_keeps_each_definition_in_known_headers_once() {
        let (dir, db, head, old) = typedef_checkout(&["a.h", "b.h"]).await;
        std::fs::write(
            dir.path().join("a.h"),
            "struct Count { int value; };\ntypedef long Count;\n",
        )
        .unwrap();

        let matches = db
            .find_types_and_typedefs_git_aware("Count", &head)
            .await
            .unwrap();
        assert_eq!(matches.types.len(), 1);
        assert_eq!(matches.types[0].kind, "struct");
        let mut aliases: Vec<_> = matches
            .typedefs
            .iter()
            .map(|alias| (alias.file_path.as_str(), alias.underlying_type.as_str()))
            .collect();
        aliases.sort_unstable();
        assert_eq!(aliases, [("a.h", "long"), ("b.h", "int")]);
        let mut output = Vec::new();
        crate::search::query_type_or_typedef_to_writer(&db, "Count", &head, &mut output)
            .await
            .unwrap();
        let output = String::from_utf8(output).unwrap();
        let output = anstream::adapter::strip_str(&output).to_string();
        for declaration in [
            "struct Count { int value; }",
            "typedef long Count;",
            "typedef int Count;",
        ] {
            assert_eq!(output.matches(declaration).count(), 1, "{output}");
        }

        let original = db
            .find_types_and_typedefs_git_aware("Count", &old)
            .await
            .unwrap();
        assert!(original.types.is_empty());
        assert_eq!(original.typedefs.len(), 2);
        assert!(db
            .find_types_git_aware("Count", &old)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn exact_lookup_finds_the_missing_kind_in_a_staged_header() {
        let (dir, db, head, _) = typedef_checkout(&["known.h"]).await;
        std::fs::write(dir.path().join("added.h"), "struct Count { int value; };\n").unwrap();
        git(dir.path(), &["add", "added.h"]);

        let matches = db
            .find_types_and_typedefs_git_aware("Count", &head)
            .await
            .unwrap();
        assert_eq!(matches.typedefs.len(), 1);
        assert_eq!(matches.typedefs[0].file_path, "known.h");
        assert_eq!(matches.types.len(), 1);
        assert_eq!(matches.types[0].file_path, "added.h");
    }

    #[tokio::test]
    async fn exact_typedef_follows_local_edits_only_at_checkout() {
        let (dir, db, head, old) = typedef_checkout(&["count.h"]).await;
        let header = dir.path().join("count.h");
        std::fs::write(&header, "typedef long Count;\n").unwrap();
        let local = db
            .find_typedef_git_aware("Count", &head)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(local.underlying_type, "long");
        assert_eq!(local.definition, "typedef long Count;");
        std::fs::write(&header, "struct Count { int n; };\ntypedef int Size;\n").unwrap();
        db.note_repl_command();
        assert!(db
            .find_typedef_git_aware("Count", &head)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            db.find_typedef_git_aware("Size", &head)
                .await
                .unwrap()
                .unwrap()
                .file_path,
            "count.h"
        );
        std::fs::remove_file(header).unwrap();
        std::fs::write(dir.path().join("added.h"), "typedef int Added;\n").unwrap();
        git(dir.path(), &["add", "added.h"]);
        db.note_repl_command();
        assert!(db
            .find_typedef_git_aware("Count", &head)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            db.find_types_and_typedefs_git_aware("Added", &head)
                .await
                .unwrap()
                .typedefs[0]
                .file_path,
            "added.h"
        );
        for revision in [&old, &head] {
            db.set_git_only(revision == &head);
            let indexed = db
                .find_typedef_git_aware("Count", revision)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(indexed.underlying_type, "int");
            assert!(db
                .find_typedef_git_aware("Added", revision)
                .await
                .unwrap()
                .is_none());
        }
    }

    #[tokio::test]
    async fn regex_replaces_only_the_changed_headers_matches() {
        let (dir, db, head, old) = typedef_checkout(&["a.h", "b.h", "c.h"]).await;
        std::fs::write(
            dir.path().join("a.h"),
            "typedef long Size;\nstruct Count { int n; };\n",
        )
        .unwrap();
        std::fs::remove_file(dir.path().join("c.h")).unwrap();
        std::fs::write(dir.path().join("new.h"), "typedef short Count;\n").unwrap();
        git(dir.path(), &["add", "new.h"]);
        let pattern = r"^(cou\wt|SIZE)$";
        let aliases = db
            .search_typedefs_regex_git_aware(pattern, &head)
            .await
            .unwrap();
        let mut rows: Vec<_> = aliases
            .iter()
            .map(|alias| {
                (
                    alias.name.as_str(),
                    alias.file_path.as_str(),
                    alias.underlying_type.as_str(),
                )
            })
            .collect();
        rows.sort_unstable();
        assert_eq!(
            rows,
            [
                ("Count", "b.h", "int"),
                ("Count", "new.h", "short"),
                ("Size", "a.h", "long"),
            ]
        );
        let types = db
            .search_types_regex_git_aware(pattern, &head)
            .await
            .unwrap();
        assert_eq!(types.len(), 1);
        assert_eq!(types[0].kind, "struct");
        let original = db
            .search_typedefs_regex_git_aware(pattern, &old)
            .await
            .unwrap();
        assert_eq!(original.len(), 3);
        assert!(original.iter().all(|alias| alias.name == "Count"));
    }

    #[tokio::test]
    async fn known_header_definitions_agree_before_and_after_indexing() {
        let (dir, db, head, _) = typedef_checkout(&["a.h", "b.h", "removed.h"]).await;
        let repo = dir.path();
        let db = Arc::new(db);
        std::fs::write(repo.join("a.h"), b"// \xff\ntypedef long Count;\n").unwrap();
        std::fs::remove_file(repo.join("removed.h")).unwrap();
        git(repo, &["add", "-A", "--", "a.h", "removed.h"]);

        async fn assert_visible_definitions(db: &DatabaseManager, revision: &str) {
            let exact = db
                .find_types_and_typedefs_git_aware("Count", revision)
                .await
                .unwrap();
            assert!(exact.types.is_empty());
            let regex = db
                .search_typedefs_regex_git_aware("(?-i)^Count$", revision)
                .await
                .unwrap();
            for aliases in [exact.typedefs, regex] {
                let mut rows: Vec<_> = aliases
                    .iter()
                    .map(|alias| {
                        (
                            alias.file_path.as_str(),
                            alias.line_start,
                            alias.name.as_str(),
                            alias.underlying_type.as_str(),
                            alias.definition.as_str(),
                        )
                    })
                    .collect();
                rows.sort_unstable();
                assert_eq!(
                    rows,
                    [
                        ("a.h", 2, "Count", "long", "typedef long Count;"),
                        ("b.h", 1, "Count", "int", "typedef int Count;"),
                    ]
                );
            }
        }

        assert_visible_definitions(&db, &head).await;
        git(repo, &["commit", "-qm", "record edits"]);
        let committed = git(repo, &["rev-parse", "HEAD"]);
        crate::git_range::process_git_tree(
            repo,
            &committed,
            &["h".into()],
            db.clone(),
            false,
            1,
            &[],
        )
        .await
        .unwrap();
        db.set_git_only(true);
        assert_visible_definitions(&db, &committed).await;
    }

    #[tokio::test]
    async fn type_search_and_lookup_follow_a_renamed_header() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        let definition = "struct record { int value; };";
        let alias = "typedef struct record record_t;";
        std::fs::write(repo.join("old.h"), format!("{definition}\n{alias}\n")).unwrap();
        git(repo, &["add", "old.h"]);
        git(repo, &["commit", "-q", "-m", "initial"]);
        let first = git(repo, &["rev-parse", "HEAD"]);
        let hash = git(repo, &["rev-parse", "HEAD:old.h"]);
        git(repo, &["mv", "old.h", "new.h"]);
        git(repo, &["commit", "-q", "-m", "rename"]);
        let second = git(repo, &["rev-parse", "HEAD"]);
        let db = test_db(repo).await;
        db.set_git_only(true);
        let paths = ["old.h", "new.h"];
        db.insert_types(
            paths
                .map(|path| TypeInfo {
                    name: "record".into(),
                    file_path: path.into(),
                    git_file_hash: hash.clone(),
                    line_start: 1,
                    kind: "struct".into(),
                    size: None,
                    members: Vec::new(),
                    definition: definition.into(),
                    types: None,
                    qualifier: None,
                })
                .into(),
        )
        .await
        .unwrap();
        db.insert_typedefs(
            paths
                .map(|path| TypedefInfo {
                    name: "record_t".into(),
                    file_path: path.into(),
                    git_file_hash: hash.clone(),
                    line_start: 2,
                    underlying_type: "struct record".into(),
                    definition: alias.into(),
                })
                .into(),
        )
        .await
        .unwrap();
        for (sha, path) in [(&first, "old.h"), (&second, "new.h")] {
            for result in [
                db.find_types_git_aware("record", sha).await,
                db.search_types_regex_git_aware("^record$", sha).await,
            ] {
                let rows = result.unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].file_path, path);
            }
            let types = db
                .search_types_fuzzy_git_aware("record", sha)
                .await
                .unwrap();
            assert!(!types.is_empty() && types.iter().all(|row| row.file_path == path));
            let found = db
                .find_typedef_git_aware("record_t", sha)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.file_path, path);
            for result in [
                db.search_typedefs_fuzzy_git_aware("record_t", sha).await,
                db.search_typedefs_regex_git_aware("^record_t$", sha).await,
            ] {
                let rows = result.unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].file_path, path);
            }
        }
    }

    #[tokio::test]
    async fn git_aware_type_lookup_returns_all_definitions() {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        std::fs::write(repo_path.join("a.h"), "struct duplicate { int a; };\n").unwrap();
        std::fs::write(repo_path.join("b.h"), "struct duplicate { long b; };\n").unwrap();
        git(repo_path, &["add", "a.h", "b.h"]);
        git(repo_path, &["commit", "-q", "-m", "initial"]);

        let git_sha = crate::git::get_git_sha(repo_path).unwrap().unwrap();
        let a_hash = crate::git::get_git_file_hash_at_commit(repo_path, &git_sha, "a.h")
            .unwrap()
            .unwrap();
        let b_hash = crate::git::get_git_file_hash_at_commit(repo_path, &git_sha, "b.h")
            .unwrap()
            .unwrap();
        let db_path = repo_path.join(".semcode.db");
        let db = DatabaseManager::new(
            db_path.to_str().unwrap(),
            repo_path.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();
        db.insert_types(vec![
            TypeInfo {
                name: "duplicate".to_string(),
                file_path: "a.h".to_string(),
                git_file_hash: a_hash.clone(),
                line_start: 1,
                kind: "struct".to_string(),
                size: None,
                members: Vec::new(),
                definition: "struct duplicate { int a; };".to_string(),
                types: None,
                qualifier: None,
            },
            TypeInfo {
                name: "duplicate".to_string(),
                file_path: "b.h".to_string(),
                git_file_hash: b_hash.clone(),
                line_start: 1,
                kind: "struct".to_string(),
                size: None,
                members: Vec::new(),
                definition: "struct duplicate { long b; };".to_string(),
                types: None,
                qualifier: None,
            },
            TypeInfo {
                name: "container".to_string(),
                file_path: "b.h".to_string(),
                git_file_hash: b_hash.clone(),
                line_start: 2,
                kind: "struct".to_string(),
                size: None,
                members: Vec::new(),
                definition: "struct container { struct duplicate *value; };".to_string(),
                types: Some(vec!["duplicate".to_string()]),
                qualifier: None,
            },
        ])
        .await
        .unwrap();
        let caller_one = FunctionInfo {
            name: "caller_one".to_string(),
            file_path: "a.h".to_string(),
            git_file_hash: a_hash,
            line_start: 2,
            line_end: 2,
            return_type: "void".to_string(),
            parameters: Vec::new(),
            body: "void caller_one(void) { target(); ops->target(); }".to_string(),
            calls: Some(vec![
                "target".into(),
                crate::types::CallEdge::Tagged {
                    call: "target".to_string(),
                    owner: "ops".to_string(),
                },
            ]),
            types: Some(vec!["duplicate".to_string()]),
            guard: None,
            qualifier: None,
            is_static: false,
            is_virtual: false,
            method_qualifiers: None,
        };
        let other_definition = FunctionInfo {
            line_start: 4,
            line_end: 4,
            ..caller_one.clone()
        };
        db.insert_functions(vec![
            caller_one.clone(),
            other_definition,
            FunctionInfo {
                name: "caller_two".to_string(),
                file_path: "b.h".to_string(),
                git_file_hash: b_hash,
                line_start: 3,
                line_end: 3,
                return_type: "void".to_string(),
                parameters: Vec::new(),
                body: "void caller_two(void) { target(); }".to_string(),
                calls: Some(vec!["target".into()]),
                types: Some(vec!["duplicate".to_string()]),
                guard: None,
                qualifier: None,
                is_static: false,
                is_virtual: false,
                method_qualifiers: None,
            },
        ])
        .await
        .unwrap();

        let definitions = db
            .find_types_git_aware("duplicate", &git_sha)
            .await
            .unwrap();
        let paths: Vec<&str> = definitions.iter().map(|ty| ty.file_path.as_str()).collect();
        assert_eq!(paths, vec!["a.h", "b.h"]);

        let (function_counts, type_counts) = db
            .get_distinct_reference_counts_git_aware(
                &["target".to_string()],
                &["duplicate".to_string()],
                &git_sha,
            )
            .await
            .unwrap();
        assert_eq!(function_counts["target"], 3);
        assert_eq!(type_counts["duplicate"], 4);

        // Replacing one source row in a metadata-only batch must keep the
        // other referrer for this blob.
        db.insert_batch_combined(
            vec![FunctionInfo {
                types: Some(vec!["replacement".to_string()]),
                ..caller_one.clone()
            }],
            Vec::new(),
            Vec::new(),
        )
        .await
        .unwrap();
        let (_, type_counts) = db
            .get_distinct_reference_counts_git_aware(
                &[],
                &["duplicate".to_string(), "replacement".to_string()],
                &git_sha,
            )
            .await
            .unwrap();
        assert_eq!(type_counts["duplicate"], 3);
        assert_eq!(type_counts["replacement"], 1);
        db.insert_functions(vec![caller_one]).await.unwrap();

        std::fs::write(
            repo_path.join("a.h"),
            "void overlay_caller(void) { target(); overlay_only(); }\n",
        )
        .unwrap();
        std::fs::remove_file(repo_path.join("b.h")).unwrap();
        db.note_repl_command();

        let (function_counts, type_counts) = db
            .get_distinct_reference_counts_git_aware(
                &["target".to_string(), "overlay_only".to_string()],
                &["duplicate".to_string()],
                &git_sha,
            )
            .await
            .unwrap();
        assert_eq!(function_counts["target"], 1);
        assert_eq!(function_counts["overlay_only"], 1);
        assert_eq!(type_counts["duplicate"], 0);
    }

    #[tokio::test]
    async fn an_overlay_built_at_head_does_not_answer_for_another_revision() {
        // The overlay is one slot per process. Once a query at the checked-out
        // commit fills it, a later query that may not use it (git-only mode,
        // or a commit that is not checked out) must not read the edits left
        // there, or it counts callers that exist only on top of a different
        // revision.
        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        std::fs::write(
            repo_path.join("a.c"),
            "void caller_one(void) { target(); }\n",
        )
        .unwrap();
        git(repo_path, &["add", "a.c"]);
        git(repo_path, &["commit", "-q", "-m", "initial"]);

        let first_sha = git(repo_path, &["rev-parse", "HEAD"]);
        let a_hash = git(repo_path, &["rev-parse", &format!("{first_sha}:a.c")]);
        let db = test_db(repo_path).await;
        db.insert_functions(vec![FunctionInfo {
            name: "caller_one".to_string(),
            file_path: "a.c".to_string(),
            git_file_hash: a_hash.clone(),
            line_start: 1,
            line_end: 1,
            return_type: "void".to_string(),
            parameters: Vec::new(),
            body: "void caller_one(void) { target(); }".to_string(),
            calls: Some(vec!["target".into()]),
            types: None,
            guard: None,
            qualifier: None,
            is_static: false,
            is_virtual: false,
            method_qualifiers: None,
        }])
        .await
        .unwrap();

        std::fs::write(
            repo_path.join("a.c"),
            "void overlay_caller(void) { target(); overlay_only(); }\n",
        )
        .unwrap();
        let targets = ["target".to_string(), "overlay_only".to_string()];

        // At the checked-out commit the edit replaces the indexed row.
        let (counts, _) = db
            .get_distinct_reference_counts_git_aware(&targets, &[], &first_sha)
            .await
            .unwrap();
        assert_eq!(counts["target"], 1);
        assert_eq!(counts["overlay_only"], 1);
        assert!(db.has_workdir_index(), "overlay was not built");

        db.note_repl_command();
        let attempted = db.workdir_index.read().unwrap().built_for.clone();
        let (functions, types) = db
            .get_distinct_reference_counts_git_aware(&[], &[], &first_sha)
            .await
            .unwrap();
        assert!(functions.is_empty() && types.is_empty());
        assert_eq!(
            db.workdir_index.read().unwrap().built_for,
            attempted,
            "an empty target list refreshed the overlay"
        );

        let overlay = db
            .find_all_functions_git_aware("overlay_caller", &first_sha)
            .await
            .unwrap();
        assert_eq!(overlay.len(), 1, "the edit was missing: {overlay:?}");
        assert_eq!(overlay[0].name, "overlay_caller");
        let cached = db.git_manifest_cached(&first_sha).await.unwrap();
        assert_ne!(cached.hash_of("a.c").as_deref(), Some(a_hash.as_str()));

        // Git-only mode ignores the overlay that is still in the slot,
        // including through a manifest cached while it applied.
        db.set_git_only(true);
        let cached = db.git_manifest_cached(&first_sha).await.unwrap();
        assert_eq!(
            cached.hash_of("a.c").as_deref(),
            Some(a_hash.as_str()),
            "git-only reused a manifest carrying the overlay's paths"
        );
        let (counts, _) = db
            .get_distinct_reference_counts_git_aware(&targets, &[], &first_sha)
            .await
            .unwrap();
        assert_eq!(counts["target"], 1, "indexed caller was skipped");
        assert_eq!(counts["overlay_only"], 0, "git-only read the overlay");
        db.set_git_only(false);

        // Once HEAD moves on, the first commit is no longer checked out, so
        // the overlay built on top of it no longer describes it either.
        git(repo_path, &["commit", "-q", "-am", "second"]);
        db.note_repl_command();
        let (counts, _) = db
            .get_distinct_reference_counts_git_aware(&targets, &[], &first_sha)
            .await
            .unwrap();
        assert_eq!(counts["target"], 1, "indexed caller was skipped");
        assert_eq!(
            counts["overlay_only"], 0,
            "a commit that is not checked out read the overlay"
        );
        assert!(
            db.find_all_functions_git_aware("overlay_caller", &first_sha)
                .await
                .unwrap()
                .is_empty(),
            "on-miss lookup read the overlay for a commit that is not checked out"
        );
    }

    #[tokio::test]
    async fn an_overlay_from_an_earlier_head_is_rebuilt_without_a_new_command() {
        // HEAD can move within one command. The overlay built at the old
        // commit must not answer for the new one, where the file it recorded
        // as modified is now clean.
        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        let file = repo_path.join("a.c");
        std::fs::write(&file, "int old_function(void) { return 0; }\n").unwrap();
        git(repo_path, &["add", "a.c"]);
        git(repo_path, &["commit", "-q", "-m", "initial"]);
        let first_sha = git(repo_path, &["rev-parse", "HEAD"]);

        let db = test_db(repo_path).await;

        write_edited_function(repo_path);
        assert_eq!(
            db.find_all_functions_git_aware("edited_function", &first_sha)
                .await
                .unwrap()
                .len(),
            1,
            "overlay at the first commit missed the edit"
        );

        git(repo_path, &["commit", "-q", "-am", "second"]);
        let second_sha = git(repo_path, &["rev-parse", "HEAD"]);
        let hash = git(repo_path, &["rev-parse", &format!("{second_sha}:a.c")]);
        db.insert_functions(vec![test_function("edited_function", "a.c", &hash)])
            .await
            .unwrap();

        let manifest = db.git_manifest_cached(&second_sha).await.unwrap();
        assert_eq!(
            manifest.hash_of("a.c").as_deref(),
            Some(hash.as_str()),
            "the first commit's overlay marked a.c modified at the second"
        );
        let found = db
            .find_function_git_aware("edited_function", &second_sha)
            .await
            .unwrap()
            .expect("indexed row at the second commit was skipped");
        assert_eq!(found.git_file_hash, hash);

        // A query that reads the overlay rebuilds it for the new HEAD.
        assert!(db
            .find_all_functions_git_aware("unknown", &second_sha)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.workdir_index
                .read()
                .unwrap()
                .index
                .as_ref()
                .unwrap()
                .head_sha(),
            Some(second_sha.as_str())
        );
    }

    async fn test_db(repo: &std::path::Path) -> DatabaseManager {
        let db = DatabaseManager::new(
            repo.join(".semcode.db").to_str().unwrap(),
            repo.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();
        db
    }

    fn write_edited_function(repo: &std::path::Path) {
        std::fs::write(
            repo.join("a.c"),
            "int edited_function(void) { return 1; }\n",
        )
        .unwrap();
    }

    /// Make the Git index unreadable so an overlay build fails. Returns a
    /// closure that restores it.
    fn corrupt_git_index(repo: &std::path::Path) -> impl FnOnce() {
        let path = repo.join(".git/index");
        let index = std::fs::read(&path).unwrap();
        let mut bad = index.clone();
        bad[..4].copy_from_slice(b"BAD!");
        std::fs::write(&path, bad).unwrap();
        move || std::fs::write(path, index).unwrap()
    }

    async fn overlay_checkout_fixture() -> (tempfile::TempDir, DatabaseManager, String, String) {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        std::fs::write(
            repo_path.join("a.c"),
            "int committed_caller(void) { return target(); }\nint committed_second(void) { return 0; }\n",
        )
        .unwrap();
        git(repo_path, &["add", "a.c"]);
        git(repo_path, &["commit", "-q", "-m", "first"]);
        let first_sha = git(repo_path, &["rev-parse", "HEAD"]);
        let hash = git(repo_path, &["rev-parse", &format!("{first_sha}:a.c")]);
        git(
            repo_path,
            &["commit", "--allow-empty", "-q", "-m", "second"],
        );
        let second_sha = git(repo_path, &["rev-parse", "HEAD"]);
        git(repo_path, &["checkout", "-q", "--detach", &first_sha]);

        let db = test_db(repo_path).await;
        let mut caller = test_function("committed_caller", "a.c", &hash);
        caller.body = "int committed_caller(void) { return target(); }".to_string();
        let mut second = test_function("committed_second", "a.c", &hash);
        second.calls = None;
        db.insert_functions(vec![caller, second]).await.unwrap();

        (repo_dir, db, first_sha, second_sha)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_exact_function_lookup_ignores_replacements_even_on_a_cold_lookup() {
        let (repo, db, revision, _) = overlay_checkout_fixture().await;
        let path = repo.path().join("a.c");
        std::fs::rename(&path, repo.path().join("target.c")).unwrap();
        std::os::unix::fs::symlink("target.c", &path).unwrap();
        let lookup = || db.find_function_git_aware("committed_caller", &revision);
        assert!(lookup().await.unwrap().is_none());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        db.note_repl_command();
        assert!(lookup().await.unwrap().is_none());
        db.set_git_only(true);
        assert!(lookup().await.unwrap().is_some());
    }

    /// A parent directory replaced by a link to an identical copy: the
    /// file still hashes the same through the link, but the committed path
    /// no longer names a real file, so the direct lookup must not answer.
    /// The swap happens after a lookup within the same command, so the
    /// overlay and manifest from that lookup are reused and only the
    /// per-file check can notice it.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_exact_function_lookup_ignores_a_linked_parent_directory() {
        let repo_dir = tempfile::tempdir().unwrap();
        let repo = repo_dir.path();
        git(repo, &["init", "-q"]);
        std::fs::create_dir(repo.join("src")).unwrap();
        std::fs::write(
            repo.join("src/a.c"),
            "int committed_caller(void) { return 0; }\n",
        )
        .unwrap();
        git(repo, &["add", "src/a.c"]);
        git(repo, &["commit", "-q", "-m", "first"]);
        let revision = git(repo, &["rev-parse", "HEAD"]);
        let hash = git(repo, &["rev-parse", &format!("{revision}:src/a.c")]);
        let db = test_db(repo).await;
        let caller = test_function("committed_caller", "src/a.c", &hash);
        db.insert_functions(vec![caller]).await.unwrap();
        let lookup = || db.find_function_git_aware("committed_caller", &revision);
        assert!(lookup().await.unwrap().is_some());

        std::fs::rename(repo.join("src"), repo.join("copy")).unwrap();
        std::os::unix::fs::symlink("copy", repo.join("src")).unwrap();
        assert!(lookup().await.unwrap().is_none());
        db.set_git_only(true);
        assert!(lookup().await.unwrap().is_some());
    }

    #[tokio::test]
    async fn implementors_exclude_a_file_deleted_before_the_first_lookup() {
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        let hash = git(repo.path(), &["rev-parse", &format!("{first_sha}:a.c")]);
        let registration = crate::types::Registration {
            container_type: "ops".into(),
            member: "read".into(),
            target: "committed_caller".into(),
            file_path: "a.c".into(),
            git_file_hash: hash,
            byte_start: 0,
            line: 1,
            enclosing_function: String::new(),
            kind: crate::types::RegistrationKind::DesignatedInit,
            container_base_type: None,
            container_field: None,
        };
        db.insert_registrations(vec![registration.clone()])
            .await
            .unwrap();

        std::fs::remove_file(repo.path().join("a.c")).unwrap();
        assert!(db
            .find_registrations_for_slot_git_aware("ops", "read", &first_sha)
            .await
            .unwrap()
            .is_empty());

        git(repo.path(), &["checkout", "-q", "--", "a.c"]);
        db.note_repl_command();
        assert_eq!(
            db.find_registrations_for_slot_git_aware("ops", "read", &first_sha)
                .await
                .unwrap(),
            [registration]
        );
    }

    #[tokio::test]
    async fn a_historical_lookup_ignores_an_overlay_when_head_has_moved() {
        let (repo, db, first_sha, second_sha) = overlay_checkout_fixture().await;
        let path = repo.path();
        let file = path.join("a.c");
        let clean = std::fs::read(&file).unwrap();
        write_edited_function(path);
        let lookup = |sha| db.find_all_functions_git_aware("edited_function", sha);
        assert_eq!(lookup(&first_sha).await.unwrap().len(), 1);

        assert!(lookup(&second_sha).await.unwrap().is_empty());

        std::fs::write(&file, clean).unwrap();
        git(path, &["checkout", "-q", "--detach", &second_sha]);
        assert!(lookup(&first_sha).await.unwrap().is_empty());

        git(path, &["checkout", "-q", "--detach", &first_sha]);
        db.note_repl_command();
        assert!(lookup(&first_sha).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_removed_overlay_is_rebuilt_without_a_new_command() {
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        write_edited_function(repo.path());
        let lookup = || db.find_all_functions_git_aware("edited_function", &first_sha);
        assert_eq!(lookup().await.unwrap().len(), 1);

        db.clear_workdir_index();
        assert_eq!(lookup().await.unwrap().len(), 1);

        assert!(db.take_workdir_index().is_some());
        assert_eq!(lookup().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_build_is_retried_in_the_next_command() {
        // A build that failed once must be tried again in a later command
        // rather than hide the working copy for the rest of the session.
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        let path = repo.path();
        write_edited_function(path);
        let restore_index = corrupt_git_index(path);
        assert!(db
            .find_all_functions_git_aware("edited_function", &first_sha)
            .await
            .unwrap()
            .is_empty());

        restore_index();
        db.note_repl_command();
        assert_eq!(
            db.find_all_functions_git_aware("edited_function", &first_sha)
                .await
                .unwrap()
                .len(),
            1,
            "a failed build was never retried without a new command"
        );
    }

    #[tokio::test]
    async fn an_unchanged_refresh_keeps_the_cached_manifest() {
        // A refresh in each REPL command must not throw away the cached
        // manifest, and the path lookups it holds, when the working copy is
        // as it was. A real edit must still replace it.
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        let file = repo.path().join("a.c");
        std::fs::write(&file, "int committed_caller(void) { return 1; }\n").unwrap();
        db.search_functions_regex_git_aware("^committed_", &first_sha)
            .await
            .unwrap();
        let before = db.git_manifest_cached(&first_sha).await.unwrap();

        db.note_repl_command();
        db.search_functions_regex_git_aware("^committed_", &first_sha)
            .await
            .unwrap();
        let after = db.git_manifest_cached(&first_sha).await.unwrap();
        assert!(
            Arc::ptr_eq(&before, &after),
            "an unchanged refresh discarded the cached manifest"
        );

        std::fs::write(&file, "int committed_caller(void) { return 2; }\n").unwrap();
        db.note_repl_command();
        db.search_functions_regex_git_aware("^committed_", &first_sha)
            .await
            .unwrap();
        let edited = db.git_manifest_cached(&first_sha).await.unwrap();
        assert!(
            !Arc::ptr_eq(&after, &edited),
            "an edit reused the manifest cached before it"
        );
        assert_ne!(after.hash_of("a.c"), edited.hash_of("a.c"));
    }

    #[tokio::test]
    async fn a_failing_overlay_build_is_tried_once_per_command() {
        // Per-name lookups each read the overlay. A build that fails must
        // not be retried by every one of them, only in the next command.
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        db.note_repl_command();
        write_edited_function(repo.path());
        let restore_index = corrupt_git_index(repo.path());

        let lookup = || db.find_all_functions_git_aware("edited_function", &first_sha);
        assert!(lookup().await.unwrap().is_empty());
        restore_index();
        assert!(lookup().await.unwrap().is_empty());

        db.note_repl_command();
        assert_eq!(lookup().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn rebuilding_an_overlay_after_a_round_trip_replaces_the_cached_manifest() {
        let (repo, db, first_sha, second_sha) = overlay_checkout_fixture().await;
        let path = repo.path();
        std::fs::remove_file(path.join("a.c")).unwrap();
        assert!(db
            .search_functions_regex_git_aware("^committed_", &first_sha)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .git_manifest_cached(&first_sha)
            .await
            .unwrap()
            .hash_of("a.c")
            .is_none());

        git(path, &["checkout", "-q", "--", "a.c"]);
        // Regex searches rebuild the overlay without replacing the cached manifest.
        for sha in [&second_sha, &first_sha] {
            git(path, &["checkout", "-q", "--detach", sha]);
            assert_eq!(
                db.search_functions_regex_git_aware("^committed_", sha)
                    .await
                    .unwrap()
                    .len(),
                2
            );
        }

        assert!(db
            .git_manifest_cached(&first_sha)
            .await
            .unwrap()
            .hash_of("a.c")
            .is_some());
    }

    #[tokio::test]
    async fn relationship_memos_follow_the_overlay_used_in_the_manifest() {
        let (repo, db, first_sha, second_sha) = overlay_checkout_fixture().await;
        let path = repo.path();
        git(path, &["checkout", "-q", "--detach", &second_sha]);
        assert_eq!(
            db.get_function_callers_git_aware("target", &first_sha)
                .await
                .unwrap(),
            ["committed_caller"]
        );
        assert_eq!(
            db.get_function_callees_git_aware("committed_caller", &first_sha)
                .await
                .unwrap(),
            ["target"]
        );

        git(path, &["checkout", "-q", "--detach", &first_sha]);
        std::fs::write(path.join("a.c"), "int replacement(void) { return 42; }\n").unwrap();
        assert!(db
            .get_function_callers_git_aware("target", &first_sha)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .get_function_callees_git_aware("committed_caller", &first_sha)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn a_failed_refresh_does_not_let_an_old_overlay_answer() {
        let (repo, db, first_sha, second_sha) = overlay_checkout_fixture().await;
        let path = repo.path();
        std::fs::remove_file(path.join("a.c")).unwrap();
        assert!(db
            .search_functions_regex_git_aware("^committed_", &first_sha)
            .await
            .unwrap()
            .is_empty());
        git(path, &["checkout", "-q", "--", "a.c"]);
        git(path, &["checkout", "-q", "--detach", &second_sha]);

        db.note_repl_command();
        let restore_index = corrupt_git_index(path);
        let log = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.reopen().unwrap())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let matches = db
            .search_functions_regex_git_aware("^committed_", &second_sha)
            .await
            .unwrap();
        drop(guard);
        assert_eq!(matches.len(), 2, "the old overlay hid indexed rows");
        assert_eq!(
            std::fs::read_to_string(log.path())
                .unwrap()
                .matches("workdir: could not ")
                .count(),
            1
        );

        restore_index();
        std::fs::remove_file(path.join("a.c")).unwrap();
        db.note_repl_command();
        assert!(db
            .search_functions_regex_git_aware("^committed_", &second_sha)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn a_cold_lookup_includes_a_staged_definition_at_a_path_absent_from_head() {
        // b.c is known from another indexed revision but absent from HEAD.
        // Staging it adds a second definition, which an exact lookup reports
        // alongside the committed one.
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        db.insert_functions(vec![test_function(
            "committed_caller",
            "b.c",
            &"0".repeat(40),
        )])
        .await
        .unwrap();
        std::fs::write(
            repo.path().join("b.c"),
            "int committed_caller(void) { return 2; }\n",
        )
        .unwrap();
        git(repo.path(), &["add", "b.c"]);

        let mut files: Vec<_> = db
            .find_all_functions_git_aware("committed_caller", &first_sha)
            .await
            .unwrap()
            .into_iter()
            .map(|f| f.file_path)
            .collect();
        files.sort();
        assert_eq!(files, ["a.c", "b.c"]);
    }

    #[tokio::test]
    async fn edits_discarded_across_an_orphan_checkout_do_not_answer() {
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        let path = repo.path();
        let file = path.join("a.c");
        let clean = std::fs::read(&file).unwrap();
        std::fs::write(&file, "int edited_function(void) { return target(); }\n").unwrap();
        let callers = || db.get_function_callers_git_aware("target", &first_sha);
        assert_eq!(callers().await.unwrap(), ["edited_function"]);

        std::fs::write(&file, clean).unwrap();
        // While HEAD is unborn the commit is historical: indexed rows answer.
        git(path, &["checkout", "-q", "--orphan", "unborn"]);
        db.note_repl_command();
        assert_eq!(callers().await.unwrap(), ["committed_caller"]);

        git(path, &["checkout", "-q", "-f", "--detach", &first_sha]);
        db.note_repl_command();
        assert_eq!(callers().await.unwrap(), ["committed_caller"]);
    }

    #[tokio::test]
    async fn relationship_memos_hold_only_the_current_command() {
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        let file = repo.path().join("a.c");
        let mut sizes = Vec::new();
        for n in 0..3 {
            std::fs::write(
                &file,
                format!("int caller_{n}(void) {{ return target(); }}\n"),
            )
            .unwrap();
            db.note_repl_command();
            db.get_function_callers_git_aware("target", &first_sha)
                .await
                .unwrap();
            db.get_function_callees_git_aware("committed_caller", &first_sha)
                .await
                .unwrap();
            sizes.push((
                db.callers_memo.read().unwrap().len(),
                db.callees_memo.read().unwrap().len(),
            ));
        }
        assert!(
            sizes.windows(2).all(|w| w[0] == w[1]),
            "memos grew: {sizes:?}"
        );
    }

    #[tokio::test]
    async fn regex_search_excludes_a_function_removed_from_a_dirty_file() {
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        write_edited_function(repo.path());
        assert!(db
            .search_functions_regex_git_aware("^committed_caller$", &first_sha)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.search_functions_regex_git_aware("^edited_function$", &first_sha)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn set_workdir_index_marks_the_current_command_built() {
        let (repo, db, first_sha, _) = overlay_checkout_fixture().await;
        let workdir = WorkdirIndex::build(repo.path()).unwrap();
        db.set_workdir_index(workdir);

        // Editing after installing an overlay must not trigger an immediate
        // rebuild within the same command; the next command refreshes it.
        write_edited_function(repo.path());
        assert!(db
            .find_all_functions_git_aware("edited_function", &first_sha)
            .await
            .unwrap()
            .is_empty());

        db.note_repl_command();
        assert_eq!(
            db.find_all_functions_git_aware("edited_function", &first_sha)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn a_later_repl_command_sees_an_edit_the_current_one_did_not() {
        // The on-miss overlay is built once, lazily, and reused within one
        // call, so `func alloc_super; help` walks the tree once rather than
        // twice. What that alone does not do is notice a file
        // changed *after* that first build: `ensure_workdir_index_built`
        // used to return immediately whenever an overlay already existed,
        // for the rest of the process. This test pins both halves of a
        // trade-off that pulls in opposite directions: refreshing on every
        // call re-walks the tree
        // twice for one `func` command (it calls both
        // `get_function_callees_git_aware` and
        // `get_function_callers_git_aware`); never refreshing leaves an
        // edit invisible for the rest of the session. `note_repl_command`
        // is the line between the two: calls before it share one overlay,
        // calls after it get a freshness check.
        //
        // (workdir.rs's own `test_incremental_reuses_cache` already covers
        // `build_incremental`'s cache primitive directly; this test is
        // about `ensure_workdir_index_built` deciding *when* to call it.)
        let repo_dir = tempfile::tempdir().unwrap();
        let repo_path = repo_dir.path();
        git(repo_path, &["init", "-q"]);
        std::fs::write(repo_path.join("a.c"), "/* placeholder */\n").unwrap();
        git(repo_path, &["add", "a.c"]);
        git(repo_path, &["commit", "-q", "-m", "initial"]);

        let git_sha = crate::git::get_git_sha(repo_path).unwrap().unwrap();

        let db_path = repo_path.join(".semcode.db");
        let db = DatabaseManager::new(
            db_path.to_str().unwrap(),
            repo_path.to_string_lossy().into_owned(),
        )
        .await
        .unwrap();
        db.create_tables().await.unwrap();

        // No row anywhere names this function — symbol_filename is empty —
        // so only the on-miss path (the workdir overlay) can ever answer
        // it. The first call builds the overlay from a clean tree and finds
        // nothing.
        let before = db
            .find_all_functions_git_aware("brand_new_func", &git_sha)
            .await
            .unwrap();
        assert!(before.is_empty(), "found before it was written: {before:?}");
        assert!(db.has_workdir_index(), "overlay was not built on first use");

        // Edit the file after the overlay already exists in this process —
        // what happens between two commands in one REPL session.
        // (Body has to clear `filter_implementations_only`'s 50-byte
        // "substantial body" floor, or a real function reads as a bare
        // declaration and this test would fail for a reason that has
        // nothing to do with the overlay.)
        std::fs::write(
            repo_path.join("a.c"),
            "int brand_new_func(void)\n{\n    int result = 42;\n    return result;\n}\n",
        )
        .unwrap();

        // Still the same command as the first call (nothing told the
        // database a new one started): the edit must not appear yet, or a
        // `func` command that checks callees and then callers would walk
        // the tracked-file set twice instead of once.
        let still_this_command = db
            .find_all_functions_git_aware("brand_new_func", &git_sha)
            .await
            .unwrap();
        assert!(
            still_this_command.is_empty(),
            "a second lookup in the same command re-walked the tree instead of reusing: {still_this_command:?}"
        );

        // A new command starts — the REPL calls this once per line read from
        // the prompt, before dispatching it.
        db.note_repl_command();

        let next_command = db
            .find_all_functions_git_aware("brand_new_func", &git_sha)
            .await
            .unwrap();
        assert_eq!(
            next_command.len(),
            1,
            "edit made before the next command is still invisible: {next_command:?}"
        );
    }
}

#[cfg(test)]
mod anonymous_members {
    use super::DatabaseManager;
    use crate::types::{FieldInfo, TypeInfo};
    use std::collections::HashSet;

    fn field(name: &str) -> FieldInfo {
        FieldInfo {
            name: name.to_string(),
            type_name: "int".to_string(),
            offset: None,
        }
    }

    fn ty(members: Vec<FieldInfo>) -> TypeInfo {
        TypeInfo {
            name: "mm_struct".to_string(),
            file_path: "include/linux/mm_types.h".to_string(),
            git_file_hash: "hash".to_string(),
            line_start: 1,
            kind: "struct".to_string(),
            size: None,
            members,
            definition: String::new(),
            types: None,
            qualifier: None,
        }
    }

    #[test]
    fn an_attribute_leaves_the_path_of_a_flattened_member() {
        // mm->mm_mt is the field. __randomize_layout is what the struct is
        // marked with, and names nothing.
        let attributes: HashSet<String> = ["__randomize_layout", "____cacheline_aligned_in_smp"]
            .into_iter()
            .map(String::from)
            .collect();
        let mut types = vec![ty(vec![
            field("__randomize_layout"),
            field("__randomize_layout.mm_mt"),
            field("__randomize_layout.____cacheline_aligned_in_smp.mm_count"),
            field("__randomize_layout.lru_gen"),
            field("cpu_bitmap"),
        ])];

        DatabaseManager::flatten_anonymous_members(&mut types, &attributes);

        let names: Vec<&str> = types[0].members.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["mm_mt", "mm_count", "lru_gen", "cpu_bitmap"]);
    }

    #[test]
    fn a_named_member_keeps_its_path() {
        // `union { ... } u;` is a member, and u.flags says where flags lives.
        let attributes: HashSet<String> = HashSet::new();
        let mut types = vec![ty(vec![field("u"), field("u.flags")])];

        DatabaseManager::flatten_anonymous_members(&mut types, &attributes);

        let names: Vec<&str> = types[0].members.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["u", "u.flags"]);
    }

    #[test]
    fn callers_match_plain_and_verbatim_spellings() {
        // Bare names and full paths behave exactly as before.
        assert!(DatabaseManager::calls_json_names_function(r#"["read"]"#, "read").unwrap());
        assert!(!DatabaseManager::calls_json_names_function(r#"["read"]"#, "write").unwrap());
        assert!(DatabaseManager::calls_json_names_function(
            r#"["bindings::_printk"]"#,
            "bindings::_printk"
        )
        .unwrap());
        assert!(!DatabaseManager::calls_json_names_function(
            r#"["bindings::_printk"]"#,
            "bindings::printk"
        )
        .unwrap());
    }

    #[test]
    fn callers_read_both_halves_of_a_tagged_edge() {
        let tagged = r#"[{"call":"read","owner":"rust::kernel::io::Io"}]"#;
        // A bare query reads the tag as its call text, as before.
        assert!(DatabaseManager::calls_json_names_function(tagged, "read").unwrap());
        // A qualified query matches the owner the path names...
        assert!(DatabaseManager::calls_json_names_function(tagged, "Io::read").unwrap());
        assert!(
            DatabaseManager::calls_json_names_function(tagged, "rust::kernel::io::Io::read")
                .unwrap()
        );
        // ...and nothing else.
        assert!(!DatabaseManager::calls_json_names_function(tagged, "Other::read").unwrap());
        assert!(!DatabaseManager::calls_json_names_function(tagged, "Io::write").unwrap());
    }

    #[test]
    fn a_plain_edge_never_addresses_a_qualified_target() {
        // "read" alone cannot reach Io::read; only its owner-tagged twin can.
        assert!(!DatabaseManager::calls_json_names_function(r#"["read"]"#, "Io::read").unwrap());
    }
}

#[cfg(test)]
mod local_uri_tests {
    use super::local_uri;

    #[test]
    fn every_other_path_passes_unchanged() {
        for path in [
            "./db/x",
            "../db",
            "/abs/db",
            "x/db",
            ".semcode.db",
            "file:/abs/db",
            "db://cloud",
            "s3://bucket/db",
            "",
        ] {
            assert_eq!(local_uri(path), path, "{path}");
        }
    }
}
