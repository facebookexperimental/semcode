// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Joining dispatch sites to the functions installed in the members they
// dispatch through. Neither side knows the answer alone: a site names a
// member, a registration names a target, and the join is what turns them
// into "this call can reach that function".
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::RwLock;

use crate::types::{DispatchSite, FunctionInfo, Registration, ARRAY_ELEMENT_MEMBER};

/// A call site that can reach a function without naming it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndirectCaller {
    /// Function containing the call, empty when the site is not in one.
    pub caller_name: String,
    pub site_file: String,
    pub site_line: u32,
    /// Byte offset of the site. Two dispatches can share a line — `a->f()`
    /// and `b->f()`, or a chain resolved twice — and without this they are
    /// one answer whose registration count is the sum of both.
    pub site_byte_start: u64,
    pub member: String,
    /// How the site was written: a member call, a call through a pointer, a
    /// candidate an indirect-call macro named.
    pub site_kind: String,
    /// Why this site is believed to reach the target.
    pub evidence: Evidence,
}

impl IndirectCaller {
    /// Whether the leg shows as an answer rather than a weak-match count.
    /// A type-matched or stated leg does; so does an LSM hook leg — the
    /// slot namespace is global and kind-gated, so the match is exact and
    /// only execution (stacking, short-circuit) is decided at runtime,
    /// which the display wording holds instead of the bucket.
    pub fn is_confident(&self) -> bool {
        self.evidence.is_type_matched()
            || self.site_kind == crate::types::DispatchKind::LsmHookInt.as_str()
            || self.site_kind == crate::types::DispatchKind::LsmHookVoid.as_str()
    }
}

/// The callers of one definition, and what the list does not hold.
#[derive(Debug, Clone, Default)]
pub struct CallersAbout {
    pub callers: Vec<IndirectCaller>,
    /// The other definitions of the name and owner whose callers are not in
    /// `callers`, each with the number of call sites that reach it.
    pub left_out: Vec<(FunctionInfo, usize)>,
    /// How many of the call sites fit one of the other definitions as well.
    pub undecided: usize,
}

impl CallersAbout {
    /// What a denial is about: the name, with the place where only one of its
    /// definitions is meant.
    pub fn subject(&self, name: &str, function: &FunctionInfo) -> String {
        if self.left_out.is_empty() {
            name.to_string()
        } else {
            format!("{name}@{}:{}", function.file_path, function.line_start)
        }
    }
}

/// Counts the call sites that reach each definition of a name, while an
/// answer about one of them is put together.
pub(crate) struct OverloadTally<'a> {
    about: Option<&'a FunctionInfo>,
    /// The reader named this definition, rather than its name.
    picked: bool,
    /// Beside each definition, the sites that reach it and not `about`, and
    /// whether one reaches both.
    others: Vec<(FunctionInfo, usize, bool)>,
    undecided: usize,
}

impl<'a> OverloadTally<'a> {
    pub fn new(about: Option<&'a FunctionInfo>, picked: bool) -> Self {
        OverloadTally {
            about,
            picked,
            others: Vec::new(),
            undecided: 0,
        }
    }

    /// The definitions the name addresses.
    pub fn define(&mut self, definitions: &[FunctionInfo]) {
        self.others = definitions
            .iter()
            .filter(|one| {
                self.about
                    .is_some_and(|about| about.qualifier == one.qualifier)
                    && self.leaves_out(one.qualifier.as_deref(), &one.file_path, one.line_start)
            })
            .map(|one| (one.clone(), 0, false))
            .collect();
    }

    /// The definition the reader picked, where one was.
    pub fn picked(&self) -> Option<&'a FunctionInfo> {
        self.about.filter(|_| self.picked)
    }

    fn is_about(&self, file: &str, line: u32) -> bool {
        self.about
            .is_some_and(|about| about.file_path == file && about.line_start == line)
    }

    /// Whether the callers of this definition stay out of the answer. One
    /// picked definition is all its answer is about. A name is answered with
    /// one of the overloads of a file.
    pub fn leaves_out(&self, owner: Option<&str>, file: &str, line: u32) -> bool {
        let Some(about) = self.about else {
            return false;
        };
        !self.is_about(file, line)
            && (self.picked || (about.qualifier.as_deref() == owner && about.file_path == file))
    }

    /// The definition asked about, where it is one of these.
    pub fn preferred<'b>(&self, definitions: &[&'b FunctionInfo]) -> Option<&'b FunctionInfo> {
        definitions
            .iter()
            .copied()
            .find(|one| self.is_about(&one.file_path, one.line_start))
    }

    /// One call site, and the definitions its arguments fit.
    pub fn count<'b>(&mut self, reached: impl Iterator<Item = &'b FunctionInfo>) {
        let reached: Vec<&FunctionInfo> = reached.collect();
        let here = self.preferred(&reached);
        let mut fits_another = false;
        for (other, sites, shared) in &mut self.others {
            if !reached
                .iter()
                .any(|one| one.file_path == other.file_path && one.line_start == other.line_start)
            {
                continue;
            }
            match here {
                None => *sites += 1,
                Some(here) => {
                    *shared = true;
                    fits_another |= !never_built_together(here, other);
                }
            }
        }
        self.undecided += usize::from(fits_another);
    }

    /// The definitions whose callers are missing from the answer, and how
    /// many sites could not be decided. A definition that shares every site
    /// it has misses none, and the other arm of an `#if` without a caller of
    /// its own is the same function in another build.
    pub fn finish(self) -> (Vec<(FunctionInfo, usize)>, usize) {
        let about = self.about;
        let left_out = self
            .others
            .into_iter()
            .filter(|(other, sites, shared)| {
                *sites > 0
                    || !(*shared || about.is_some_and(|about| never_built_together(about, other)))
            })
            .map(|(other, sites, _)| (other, sites))
            .collect();
        (left_out, self.undecided)
    }
}

fn never_built_together(one: &FunctionInfo, other: &FunctionInfo) -> bool {
    match (one.guard.as_deref(), other.guard.as_deref()) {
        (Some(one), Some(other)) => crate::guard::excludes(one, other),
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// The site itself names the target: a macro's declared candidate, or a
    /// local pointer's initializer. Nothing had to be joined.
    StatedAtSite,
    /// The target is installed in a member this site dispatches through.
    /// `container_type` is the type it was installed in, which the site may
    /// not state — see `type_matched`.
    Registered {
        container_type: String,
        /// One of the places it is installed, and how many there are. A
        /// function in a widely used slot is installed hundreds of times,
        /// and the site is the same site whichever of them the reader looks
        /// at.
        registration_file: String,
        registration_line: u32,
        registration_count: usize,
        /// True when the site's receiver type is known and matches the type
        /// the function was installed in. False means the member names match
        /// and nothing contradicts it, which is weaker.
        type_matched: bool,
        /// True when the match ran through the site's bound rather than a
        /// receiver type: the bound's trait selects the slot, so the leg
        /// is exact and execution is decided only at runtime.
        via_bound: bool,
    },
    /// The site calls the definition directly: a typed member call whose
    /// receiver type addresses the definition's owner. Nothing is
    /// installed anywhere — inherent methods have no registration rows —
    /// so the row reads as a definition, not an installation. `owner`
    /// names the definition's owner, with one of its definitions and how
    /// many of the receiver type's definitions carry that name.
    TypedMethod {
        owner: String,
        definition_file: String,
        definition_line: u32,
        definition_count: usize,
    },
    /// The site reaches the definition through virtual dispatch: the call
    /// statically reaches another owner's method, and this definition
    /// overrides it. `owner` names the override's owner the way
    /// `TypedMethod` names the static one; `static_owner` names the owner
    /// of the statically reached method, so the row says why it answers
    /// a query about this definition instead of claiming the receiver
    /// type matches.
    Override {
        owner: String,
        definition_file: String,
        definition_line: u32,
        definition_count: usize,
        static_owner: String,
    },
}

impl Evidence {
    pub fn is_type_matched(&self) -> bool {
        match self {
            Evidence::StatedAtSite => true,
            Evidence::TypedMethod { .. } => true,
            Evidence::Override { .. } => true,
            Evidence::Registered { type_matched, .. } => *type_matched,
        }
    }
}

/// Whether a bound cites the trait a row installs: any piece of a `+`
/// list matching the row's container. Shared by the typed and bound-only
/// arms so both read one rule.
fn bound_matches_trait(bound: &str, container: &str) -> bool {
    crate::types::each_bound(bound)
        .iter()
        .any(|piece| crate::types::trait_names_match(piece, container))
}

/// Match dispatch sites against the places a function is installed.
///
/// Both inputs are expected to be filtered to the revision being queried
/// already: this decides what reaches what, not what exists.
pub fn indirect_callers(
    registrations: &[Registration],
    sites_by_data: &HashMap<String, Vec<DispatchSite>>,
    sites_naming_target: &[DispatchSite],
) -> Vec<IndirectCaller> {
    let mut found = Vec::new();

    for site in sites_naming_target {
        found.push(IndirectCaller {
            caller_name: site.caller_name.clone(),
            site_file: site.file_path.clone(),
            site_line: site.line,
            site_byte_start: site.byte_start,
            member: site.member.clone(),
            site_kind: site.kind.as_str().to_string(),
            evidence: Evidence::StatedAtSite,
        });
    }

    // A site reached through a registration is one answer, however many
    // places install the function there: seq_read sits in file_operations
    // ::read in 430 of them, and listing fs/read_write.c once per
    // registration buries the three call sites that matter.
    type SiteKey = (String, String, u32, u64, String, String, String, bool, bool);
    let mut by_site: HashMap<SiteKey, (&Registration, usize)> = HashMap::new();

    for registration in registrations {
        let Some(sites) = sites_by_data.get(&registration.member) else {
            continue;
        };

        for site in sites {
            // An LSM hook site joins only an LSM registration, and an LSM
            // registration joins only an LSM site: the slot namespace is
            // global, so a member-name match would link every `file_open`
            // in the tree to every LSM `file_open` implementation and back.
            // `ops.file_open()` matches its own struct;
            // `call_int_hook` matches its slot.
            let site_is_lsm = matches!(
                site.kind,
                crate::types::DispatchKind::LsmHookInt | crate::types::DispatchKind::LsmHookVoid
            );
            let registration_is_lsm = registration.kind == crate::types::RegistrationKind::LsmHook;
            if site_is_lsm != registration_is_lsm {
                continue;
            }
            if site_is_lsm {
                let key = (
                    site.caller_name.clone(),
                    site.file_path.clone(),
                    site.line,
                    site.byte_start,
                    site.member.clone(),
                    site.kind.as_str().to_string(),
                    registration.container_type.clone(),
                    false,
                    false,
                );
                by_site
                    .entry(key)
                    .and_modify(|(exemplar, count)| {
                        *count += 1;
                        if (&registration.file_path, registration.line)
                            < (&exemplar.file_path, exemplar.line)
                        {
                            *exemplar = registration;
                        }
                    })
                    .or_insert((registration, 1));
                continue;
            }
            // A site that states its receiver type only matches the type the
            // function was installed in; one that does not is a member-name
            // match, which is weaker but is what the reader asked for.
            //
            // Trait rows join through the bound, or through the target
            // owner where the site has no bound.
            //
            // A bound-only site (a generic parameter's method, or an
            // `impl Trait` receiver) joins only through its bound: it
            // never takes the member-name weak match, which would link
            // it to every same-named member in the tree, and it never
            // joins a non-trait row.
            let (type_matched, via_bound) = match site.receiver_type.as_deref() {
                Some(receiver_type) if receiver_type == registration.container_type => {
                    (true, false)
                }
                Some(receiver_type)
                    if registration.kind == crate::types::RegistrationKind::TraitImpl =>
                {
                    match site.receiver_bound.as_deref() {
                        Some(bound) => {
                            if !bound_matches_trait(bound, &registration.container_type) {
                                continue;
                            }
                            (true, true)
                        }
                        None => {
                            if !crate::types::target_owner_matches(
                                &registration.target,
                                receiver_type,
                            ) {
                                continue;
                            }
                            (true, false)
                        }
                    }
                }
                Some(_) => continue,
                None => match site.receiver_bound.as_deref() {
                    Some(bound) => {
                        if registration.kind != crate::types::RegistrationKind::TraitImpl {
                            continue;
                        }
                        if !bound_matches_trait(bound, &registration.container_type) {
                            continue;
                        }
                        (true, true)
                    }
                    // An untyped, unbound site joins nothing: member names
                    // alone over-match.
                    None => {
                        if registration.kind == crate::types::RegistrationKind::TraitImpl {
                            continue;
                        }
                        (false, false)
                    }
                },
            };

            // An array subscript names no member: `table[i](...)` in one
            // driver spells exactly like `handlers[j](...)` in another, so a
            // member-name match on `[]` links every dispatch table in the
            // tree to every array-installed function. Without a receiver
            // type tying the site to the table, that match is noise.
            if !type_matched && site.member == ARRAY_ELEMENT_MEMBER {
                continue;
            }

            let key = (
                site.caller_name.clone(),
                site.file_path.clone(),
                site.line,
                site.byte_start,
                site.member.clone(),
                site.kind.as_str().to_string(),
                registration.container_type.clone(),
                type_matched,
                via_bound,
            );

            by_site
                .entry(key)
                .and_modify(|(exemplar, count)| {
                    *count += 1;
                    // Whichever comes first in the tree, so the answer does
                    // not change with the order rows come back in.
                    if (&registration.file_path, registration.line)
                        < (&exemplar.file_path, exemplar.line)
                    {
                        *exemplar = registration;
                    }
                })
                .or_insert((registration, 1));
        }
    }

    for (
        (
            caller_name,
            site_file,
            site_line,
            site_byte_start,
            member,
            site_kind,
            container_type,
            type_matched,
            via_bound,
        ),
        (exemplar, count),
    ) in by_site
    {
        found.push(IndirectCaller {
            caller_name,
            site_file,
            site_line,
            site_byte_start,
            member,
            site_kind,
            evidence: Evidence::Registered {
                container_type,
                registration_file: exemplar.file_path.clone(),
                registration_line: exemplar.line,
                registration_count: count,
                type_matched,
                via_bound,
            },
        });
    }

    // Sort on everything that distinguishes an answer, not on the three
    // fields a reader sees first: dedup only drops neighbours, so two equal
    // rows with a third between them both survive a partial sort.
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

    found
}

/// The struct or union a field is declared as, with the noise a declaration
/// carries stripped: `struct file_operations *` is `file_operations`.
///
/// A field declared as a plain type, a function pointer, or an array of
/// something yields nothing: only an aggregate can hold the members a
/// dispatch goes through.
pub fn aggregate_of(declared: &str) -> Option<String> {
    // A function-pointer member declares a signature, not an aggregate:
    // `int (*read)(...)` has nothing to dispatch through.
    let declared = declared
        .split('(')
        .next()
        .unwrap_or(declared)
        .replace(['*', '['], " ");

    let mut words = declared.split_whitespace().peekable();
    let mut named = None;
    while let Some(word) = words.next() {
        match word {
            "struct" | "union" => {
                named = words.peek().copied();
                break;
            }
            "const" | "volatile" | "restrict" | "_Atomic" => continue,
            // A bare name is either a typedef or a builtin. A typedef of a
            // struct is a container something can be registered under —
            // `aggregate_type_name` files registrations under the typedef
            // name, so refusing it here leaves the two halves of the join
            // unable to meet. A builtin names no aggregate and is dropped
            // below, along with anything else that is not one identifier.
            other => {
                named = Some(other);
                break;
            }
        }
    }

    named
        .filter(|name| {
            !name.is_empty()
                && !name.starts_with(|c: char| c.is_numeric())
                && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                && !is_builtin_type(name)
        })
        .map(|name| name.to_string())
}

/// A type C provides, which no struct is declared as and nothing is
/// registered under.
fn is_builtin_type(name: &str) -> bool {
    matches!(
        name,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "signed"
            | "unsigned"
            | "bool"
            | "_Bool"
            | "size_t"
            | "ssize_t"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "s8"
            | "s16"
            | "s32"
            | "s64"
    )
}

/// Sites are grouped by the member they dispatch through, which is the key a
/// registration joins on.
pub fn group_by_data(sites: Vec<DispatchSite>) -> HashMap<String, Vec<DispatchSite>> {
    let mut grouped: HashMap<String, Vec<DispatchSite>> = HashMap::new();
    for site in sites {
        if site.member.is_empty() {
            continue;
        }
        grouped.entry(site.member.clone()).or_default().push(site);
    }

    grouped
}

/// Keep only rows whose file is at the revision being queried, the same way
/// function lookups do.
/// The content each path holds at a revision, as the working tree shows it.
///
/// A revision is not a filter a query may apply and may skip: it decides
/// which rows are answers at all. Giving it a type means a lookup cannot be
/// written without one, and means how the paths are obtained — a whole-tree
/// walk, a lookup per path, or the index itself — is a property of this value
/// rather than of every caller.
const LAZY_THRESHOLD: usize = 64;

#[derive(Debug, Clone, Default)]
struct Inner {
    cache: HashMap<String, Option<String>>,
    fallback: Option<HashMap<String, String>>,
    lookups: usize,
}

#[derive(Debug)]
pub struct RevisionPaths {
    repo_path: PathBuf,
    git_sha: String,
    dirty: HashMap<String, String>,
    deleted: HashSet<String>,
    /// Identifies the installed overlay from which dirty and deleted paths came.
    pub(super) overlay_stamp: Option<u64>,
    inner: RwLock<Inner>,
    threshold: usize,
    valid: bool,
    /// The git repo, opened once on first per-path need: a fresh
    /// discover per lookup revalidates the pack index every time,
    /// which stalls caller listings with thousands of rows. The
    /// thread-safe handle is shared (it is `Sync`, unlike the plain
    /// repository); each resolve takes a thread-local view of it.
    /// Boxed: the handle is large and this struct rides in an `Arc`.
    repo: RwLock<Option<Box<gix::ThreadSafeRepository>>>,
}

impl Default for RevisionPaths {
    fn default() -> Self {
        Self {
            repo_path: PathBuf::new(),
            git_sha: String::new(),
            dirty: HashMap::new(),
            deleted: HashSet::new(),
            overlay_stamp: None,
            inner: RwLock::new(Inner::default()),
            threshold: LAZY_THRESHOLD,
            valid: true,
            repo: RwLock::new(None),
        }
    }
}

impl Clone for RevisionPaths {
    fn clone(&self) -> Self {
        let inner = self.inner.read().unwrap().clone();
        Self {
            repo_path: self.repo_path.clone(),
            git_sha: self.git_sha.clone(),
            dirty: self.dirty.clone(),
            deleted: self.deleted.clone(),
            overlay_stamp: self.overlay_stamp,
            inner: RwLock::new(inner),
            threshold: self.threshold,
            valid: self.valid,
            // A clone reopens on need: it starts closed while the original
            // keeps its handle.
            repo: RwLock::new(None),
        }
    }
}

impl RevisionPaths {
    /// Paths already resolved, with the working tree's answer preferred.
    pub fn from_map(paths: HashMap<String, String>) -> Self {
        let valid = true;
        Self {
            repo_path: PathBuf::new(),
            git_sha: String::new(),
            dirty: HashMap::new(),
            deleted: HashSet::new(),
            overlay_stamp: None,
            inner: RwLock::new(Inner {
                cache: HashMap::new(),
                fallback: Some(paths),
                lookups: 0,
            }),
            threshold: LAZY_THRESHOLD,
            valid,
            repo: RwLock::new(None),
        }
    }

    /// Lazily-resolved revision paths: dirty/deleted overlay plus per-path git
    /// lookups with a fallback to a whole-tree walk past a threshold.
    pub fn new_lazy(
        repo_path: PathBuf,
        git_sha: String,
        dirty: HashMap<String, String>,
        deleted: HashSet<String>,
        valid: bool,
    ) -> Self {
        Self {
            repo_path,
            git_sha,
            dirty,
            deleted,
            overlay_stamp: None,
            inner: RwLock::new(Inner::default()),
            threshold: LAZY_THRESHOLD,
            valid,
            repo: RwLock::new(None),
        }
    }

    /// The manifest's git handle, opened once: the read guard stays
    /// alive in the caller across its resolve, so concurrent lookups
    /// share the open repo and its loaded pack index. `None` where the
    /// repo does not open, which callers resolve as a miss.
    fn shared_repo(
        &self,
    ) -> Option<std::sync::RwLockReadGuard<'_, Option<Box<gix::ThreadSafeRepository>>>> {
        if self.repo.read().unwrap().is_none() {
            // Open without holding the lock; a lost race just wastes
            // one open, and no worker ever blocks on discovery I/O.
            if let Ok(fresh) = gix::ThreadSafeRepository::discover(&self.repo_path) {
                *self.repo.write().unwrap() = Some(Box::new(fresh));
            } else {
                return None;
            }
        }
        Some(self.repo.read().unwrap())
    }

    /// The content this path holds, or None when the revision does not have
    /// it. None is an answer: the row that named this path is not in this
    /// tree.
    pub fn hash_of(&self, path: &str) -> Option<String> {
        if self.deleted.contains(path) {
            return None;
        }
        if let Some(h) = self.dirty.get(path) {
            return Some(h.clone());
        }
        if !self.valid {
            return None;
        }
        // Fast path under read lock: fallback or cached.
        {
            let inner = self.inner.read().unwrap();
            if let Some(fb) = &inner.fallback {
                return fb.get(path).cloned();
            }
            if let Some(cached) = inner.cache.get(path) {
                return cached.clone();
            }
            if inner.lookups < self.threshold {
                // need per-path resolve; drop lock before IO
            } else {
                // need fallback walk; drop lock before IO
            }
        }
        // Decide whether to fallback based on lookup count.
        let needs_fallback = {
            let inner = self.inner.read().unwrap();
            inner.fallback.is_none() && inner.lookups >= self.threshold
        };
        if needs_fallback {
            // Build fallback manifest once.
            let mut manifest = HashMap::new();
            let walk_ok = crate::git::walk_tree_at_commit(
                &self.repo_path,
                &self.git_sha,
                |relative_path, object_id| {
                    let normalized_path = relative_path.replace("//", "/");
                    manifest.insert(normalized_path, object_id.to_string());
                    Ok(())
                },
            )
            .is_ok();
            let mut inner = self.inner.write().unwrap();
            // Another thread may have populated fallback while we walked.
            if inner.fallback.is_none() {
                if walk_ok {
                    inner.fallback = Some(manifest);
                } else {
                    // Walk failed: treat as empty fallback rather than caching per-path misses forever.
                    inner.fallback = Some(HashMap::new());
                }
            }
            if let Some(fb) = &inner.fallback {
                return fb.get(path).cloned();
            }
            return None;
        }
        // Per-path resolve through the shared handle: one discovery
        // per manifest, not per row. A failed open resolves like the
        // old whole-call failure: unresolvable, cached as a miss.
        let resolved = self
            .shared_repo()
            .and_then(|guard| {
                let owned = guard.as_deref()?.to_thread_local();
                crate::git::resolve_file_at_commit_with_repo(&owned, &self.git_sha, path).ok()
            })
            .flatten();
        let mut inner = self.inner.write().unwrap();
        // If fallback was populated concurrently, prefer it.
        if let Some(fb) = &inner.fallback {
            return fb.get(path).cloned();
        }
        // Deduplicate: if another thread already cached this path, use it.
        if let Some(cached) = inner.cache.get(path) {
            return cached.clone();
        }
        inner.lookups += 1;
        inner.cache.insert(path.to_string(), resolved.clone());
        resolved
    }

    /// The revision these paths are for. Empty when the paths were handed in
    /// already resolved, which is the only case that cannot name one.
    pub fn revision(&self) -> &str {
        &self.git_sha
    }

    /// Whether nothing at all resolved, which says the revision could not be
    /// established rather than that the tree is empty.
    pub fn is_empty(&self) -> bool {
        if !self.valid {
            return true;
        }
        let inner = self.inner.read().unwrap();
        if let Some(fb) = &inner.fallback {
            return fb.is_empty() && self.dirty.is_empty();
        }
        // Lazy without fallback: we have not proven the tree is empty; treat
        // as non-empty so callers do not take the empty-revision fast path
        // before any lookup has happened.
        false
    }

    pub fn len(&self) -> usize {
        let inner = self.inner.read().unwrap();
        if let Some(fb) = &inner.fallback {
            return fb.len();
        }
        inner.cache.len()
    }

    /// The paths as a map, for the callers that still hand one to git.
    /// Cloned because the lazy variant may need to materialise the fallback.
    pub fn as_map(&self) -> HashMap<String, String> {
        let inner = self.inner.read().unwrap();
        if let Some(fb) = &inner.fallback {
            return fb.clone();
        }
        // Materialise what we have cached (dirty is handled separately, so
        // this is just the resolved subset).
        inner
            .cache
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|h| (k.clone(), h.clone())))
            .collect()
    }
}

pub fn at_revision<T, F>(rows: Vec<T>, paths: &RevisionPaths, key: F) -> Vec<T>
where
    F: Fn(&T) -> (&str, &str),
{
    rows.into_iter()
        .filter(|row| {
            let (file, hash) = key(row);
            paths.hash_of(file).as_deref() == Some(hash)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DispatchKind, RegistrationKind};

    fn site(member: &str, caller: &str, receiver_type: Option<&str>) -> DispatchSite {
        DispatchSite {
            caller_name: caller.to_string(),
            file_path: "user.c".to_string(),
            git_file_hash: "hash-user".to_string(),
            byte_start: 10,
            line: 42,
            member: member.to_string(),
            receiver_expr: Some("ops".to_string()),
            receiver_type: receiver_type.map(|t| t.to_string()),
            receiver_base_type: None,
            receiver_field: None,
            receiver_bound: None,
            arity: None,
            arg_types: None,
            kind: DispatchKind::MemberArrow,
            target: None,
            receiver_form: None,
        }
    }

    fn registration(container: &str, member: &str, target: &str) -> Registration {
        Registration {
            container_type: container.to_string(),
            member: member.to_string(),
            target: target.to_string(),
            file_path: "driver.c".to_string(),
            git_file_hash: "hash-driver".to_string(),
            byte_start: 20,
            line: 7,
            enclosing_function: String::new(),
            kind: RegistrationKind::DesignatedInit,
            container_base_type: None,
            container_field: None,
        }
    }

    #[test]
    fn a_member_call_reaches_what_is_installed_in_that_member() {
        let sites = group_by_data(vec![site("read", "vfs_read", None)]);
        let found = indirect_callers(
            &[registration("file_operations", "read", "my_read")],
            &sites,
            &[],
        );

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].caller_name, "vfs_read");
        match &found[0].evidence {
            Evidence::Registered {
                container_type,
                type_matched,
                ..
            } => {
                assert_eq!(container_type, "file_operations");
                // The site did not say what type its receiver had.
                assert!(!type_matched);
            }
            other => panic!("unexpected evidence: {other:?}"),
        }
    }

    #[test]
    fn an_untyped_array_subscript_matches_no_table() {
        // `table[i](...)` in one driver spells exactly like
        // `handlers[j](...)` in another: without a receiver type the
        // member-name match links every dispatch table in the tree.
        let sites = group_by_data(vec![site("[]", "bfa_msix", None)]);
        let found = indirect_callers(
            &[registration(
                "svm_exit_handlers",
                "[]",
                "kvm_handle_invalid_op",
            )],
            &sites,
            &[],
        );

        assert!(found.is_empty(), "unrelated driver linked: {found:?}");
    }

    #[test]
    fn a_typed_array_subscript_still_resolves() {
        // The receiver type ties the site to the table the function was
        // installed in: the kvm exit-handler dispatch survives the cut.
        let sites = group_by_data(vec![site(
            "[]",
            "svm_invoke_exit_handler",
            Some("svm_exit_handlers"),
        )]);
        let found = indirect_callers(
            &[registration(
                "svm_exit_handlers",
                "[]",
                "kvm_handle_invalid_op",
            )],
            &sites,
            &[],
        );

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].caller_name, "svm_invoke_exit_handler");
        match &found[0].evidence {
            Evidence::Registered { type_matched, .. } => assert!(type_matched),
            other => panic!("unexpected evidence: {other:?}"),
        }
    }

    #[test]
    fn a_typed_site_does_not_match_another_types_member() {
        let sites = group_by_data(vec![site("read", "vfs_read", Some("file_operations"))]);
        let found = indirect_callers(
            &[registration("proto_ops", "read", "sock_read")],
            &sites,
            &[],
        );

        assert!(found.is_empty(), "matched across types: {found:?}");
    }

    #[test]
    fn a_site_that_names_the_target_needs_no_registration() {
        let mut stated = site("handler", "ip_protocol_deliver_rcu", None);
        stated.kind = DispatchKind::MacroDeclared;
        stated.target = Some("tcp_v4_rcv".to_string());

        let found = indirect_callers(&[], &HashMap::new(), &[stated]);

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].evidence, Evidence::StatedAtSite);
        assert!(found[0].evidence.is_type_matched());
    }

    #[test]
    fn a_field_declaration_yields_the_struct_it_names() {
        assert_eq!(
            aggregate_of("struct file_operations *"),
            Some("file_operations".to_string())
        );
        assert_eq!(
            aggregate_of("const struct proto_ops *"),
            Some("proto_ops".to_string())
        );
        assert_eq!(aggregate_of("union u *"), Some("u".to_string()));
    }

    #[test]
    fn a_field_that_is_not_an_aggregate_yields_nothing() {
        // Nothing is registered under a builtin, and a function pointer
        // declares a signature rather than something to dispatch through.
        assert_eq!(aggregate_of("int"), None);
        assert_eq!(aggregate_of("unsigned long"), None);
        assert_eq!(aggregate_of("void *"), None);
        assert_eq!(aggregate_of("int (*)(void)"), None);
    }

    #[test]
    fn a_typedef_name_is_a_container_like_any_other() {
        // `aggregate_type_name` files a registration under the typedef it
        // sees, so resolution has to arrive at the same key or the two halves
        // never meet.
        assert_eq!(aggregate_of("atomic_t"), Some("atomic_t".to_string()));
        assert_eq!(
            aggregate_of("const nvkm_ior_func_bl *"),
            Some("nvkm_ior_func_bl".to_string())
        );
    }

    #[test]
    fn a_site_is_one_answer_however_many_places_install_the_target() {
        // seq_read sits in file_operations::read hundreds of times. The call
        // in vfs_read is still one call.
        let sites = group_by_data(vec![site("read", "vfs_read", Some("file_operations"))]);
        let installs: Vec<Registration> = (0..3)
            .map(|i| {
                let mut registration = registration("file_operations", "read", "seq_read");
                registration.file_path = format!("fs/{i}.c");
                registration.line = 10 + i;
                registration
            })
            .collect();

        let found = indirect_callers(&installs, &sites, &[]);

        assert_eq!(found.len(), 1, "one site, one answer: {found:?}");
        match &found[0].evidence {
            Evidence::Registered {
                registration_count,
                registration_file,
                ..
            } => {
                assert_eq!(*registration_count, 3);
                // The exemplar is the same one whichever order they arrive in.
                assert_eq!(registration_file, "fs/0.c");
            }
            other => panic!("unexpected evidence: {other:?}"),
        }
    }

    #[test]
    fn two_sites_stay_two_answers() {
        let sites = group_by_data(vec![
            site("read", "vfs_read", Some("file_operations")),
            site("read", "loop_rw_iter", Some("file_operations")),
        ]);

        let found = indirect_callers(
            &[registration("file_operations", "read", "seq_read")],
            &sites,
            &[],
        );

        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[test]
    fn two_dispatches_on_one_line_are_two_answers() {
        // `a->run(); b->run();` is two calls, and the answer for each has to
        // count its own installations rather than both.
        let mut first = site("run", "caller", Some("ops"));
        let mut second = site("run", "caller", Some("ops"));
        first.byte_start = 100;
        second.byte_start = 140;

        let found = indirect_callers(
            &[registration("ops", "run", "impl")],
            &group_by_data(vec![first, second]),
            &[],
        );

        assert_eq!(found.len(), 2, "one line swallowed both: {found:?}");
        for caller in &found {
            match &caller.evidence {
                Evidence::Registered {
                    registration_count, ..
                } => assert_eq!(*registration_count, 1, "count doubled: {caller:?}"),
                other => panic!("unexpected evidence: {other:?}"),
            }
        }
    }

    fn trait_row(container: &str, member: &str, target: &str) -> Registration {
        let mut row = registration(container, member, target);
        row.kind = RegistrationKind::TraitImpl;
        row
    }

    /// The same installation from another file, answering on its own.
    fn trait_row_at(container: &str, member: &str, target: &str, file_path: &str) -> Registration {
        let mut row = trait_row(container, member, target);
        row.file_path = file_path.to_string();
        row.git_file_hash = format!("hash-{file_path}");
        row
    }

    fn bound_site(member: &str, caller: &str, receiver: &str, bound: &str) -> DispatchSite {
        let mut site = site(member, caller, Some(receiver));
        site.receiver_bound = Some(bound.to_string());
        site
    }

    #[test]
    fn a_bound_receiver_reaches_the_impls_of_its_bound() {
        // A bound site answers once per caller across impls (two files
        // force the count to carry the multiplicity).
        let sites = group_by_data(vec![bound_site("fmt", "render", "T", "Display")]);
        let found = indirect_callers(
            &[
                trait_row_at("Display", "fmt", "Foo::fmt", "foo.rs"),
                trait_row_at("Display", "fmt", "Bar::fmt", "bar.rs"),
            ],
            &sites,
            &[],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        match &found[0].evidence {
            Evidence::Registered {
                container_type,
                type_matched,
                registration_count,
                ..
            } => {
                assert_eq!(container_type, "Display");
                assert!(type_matched);
                assert_eq!(*registration_count, 2);
            }
            other => panic!("unexpected evidence: {other:?}"),
        }
    }

    #[test]
    fn each_bound_in_a_plus_list_is_a_route() {
        // Each bound in the list answers (three traits force the
        // non-member out).
        let sites = group_by_data(vec![bound_site("fmt", "render", "T", "Display + Send")]);
        let found = indirect_callers(
            &[
                trait_row_at("Display", "fmt", "Foo::fmt", "foo.rs"),
                trait_row_at("Send", "fmt", "Qux::fmt", "qux.rs"),
                trait_row_at("Debug", "fmt", "Baz::fmt", "baz.rs"),
            ],
            &sites,
            &[],
        );
        assert_eq!(found.len(), 2, "{found:?}");
        for caller in &found {
            assert_eq!(caller.caller_name, "render");
        }
    }

    #[test]
    fn a_bound_site_ignores_the_implementing_type() {
        // A bound site ignores the implementing type (the fixture aims
        // both rows at one receiver, so the bound must choose).
        let sites = group_by_data(vec![bound_site("fmt", "render", "Foo", "Display")]);
        let found = indirect_callers(
            &[
                trait_row_at("Display", "fmt", "Foo::fmt", "foo.rs"),
                trait_row_at("Send", "fmt", "Foo::fmt", "foo_send.rs"),
            ],
            &sites,
            &[],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        match &found[0].evidence {
            Evidence::Registered { container_type, .. } => {
                assert_eq!(container_type, "Display", "{found:?}")
            }
            other => panic!("unexpected evidence: {other:?}"),
        }
    }

    #[test]
    fn same_named_traits_in_other_modules_stay_out() {
        // Same-named traits in other modules stay out (two `Driver`
        // traits force the suffix check).
        let sites = group_by_data(vec![bound_site("probe", "boot", "T", "a::Driver")]);
        let found = indirect_callers(
            &[
                trait_row_at("b::Driver", "probe", "Qux::probe", "qux.rs"),
                trait_row_at("a::Driver", "probe", "Foo::probe", "foo.rs"),
            ],
            &sites,
            &[],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].caller_name, "boot");
    }

    #[test]
    fn a_concrete_receiver_reaches_the_impl_for_its_type() {
        // A concrete receiver answers through its type (two implementors
        // force the choice).
        let sites = group_by_data(vec![site("fmt", "show", Some("Foo"))]);
        let found = indirect_callers(
            &[
                trait_row("Display", "fmt", "Foo::fmt"),
                trait_row("Display", "fmt", "Baz::fmt"),
            ],
            &sites,
            &[],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].caller_name, "show");
    }

    #[test]
    fn an_untyped_site_never_joins_a_trait_row() {
        // An untyped site joins no trait row (one common member name
        // forces the refusal).
        let sites = group_by_data(vec![site("fmt", "show", None)]);
        let found = indirect_callers(&[trait_row("Display", "fmt", "Foo::fmt")], &sites, &[]);
        assert!(found.is_empty(), "untyped site joined a trait: {found:?}");
    }

    #[test]
    fn a_bound_for_another_trait_selects_nothing() {
        // A bound for another trait selects nothing (a wrong trait and
        // a wrong instantiation force both misses).
        let sites = group_by_data(vec![bound_site("fmt", "render", "T", "Debug")]);
        let found = indirect_callers(&[trait_row("Display", "fmt", "Foo::fmt")], &sites, &[]);
        assert!(found.is_empty(), "wrong trait joined: {found:?}");

        let sites = group_by_data(vec![bound_site("from", "convert", "T", "From<u8>")]);
        let found = indirect_callers(
            &[trait_row("From<u16>", "from", "Error::from")],
            &sites,
            &[],
        );
        assert!(found.is_empty(), "wrong instantiation joined: {found:?}");
    }
}
