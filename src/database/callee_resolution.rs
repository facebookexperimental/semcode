// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use crate::database::include_graph::IncludeClosure;
use crate::database::macro_via::{is_macro_row, PreprocMap};
use crate::domain::{domain_of, Context};
use crate::types::{
    row_defines_the_function, split_callee_edge, CallEdge, CalleeDefinition, DefinitionSite,
    FunctionInfo,
};

/// Specific definition identity so same-named definitions do not collide in
/// cycle detection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DefinitionId {
    pub name: String,
    pub file_path: String,
    pub git_file_hash: String,
    pub line_start: u32,
    pub guard: Option<String>,
    pub qualifier: Option<String>,
}

impl DefinitionId {
    pub fn from_function(func: &FunctionInfo) -> Self {
        Self {
            name: func.name.clone(),
            file_path: func.file_path.clone(),
            git_file_hash: func.git_file_hash.clone(),
            line_start: func.line_start,
            guard: func.guard.clone(),
            qualifier: func.qualifier.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionCaveat {
    /// Macro or `static` function matched only via header fallback outside the include closure.
    NotInIncludeClosure,
    MacroVisibilityUnproven,
    IncludeClosureTruncated,
    IncludeClosureIncomplete {
        unresolved: usize,
        computed: usize,
        unindexed: usize,
        partial_header_root: bool,
        other_candidates: usize,
    },
    ArchOverGeneric {
        arch: &'static str,
        generic_candidates: usize,
    },
}

impl fmt::Display for ResolutionCaveat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolutionCaveat::NotInIncludeClosure => write!(f, "not in include closure"),
            ResolutionCaveat::MacroVisibilityUnproven => {
                write!(f, "macro visibility at call unproven")
            }
            ResolutionCaveat::IncludeClosureTruncated => write!(f, "include closure truncated"),
            ResolutionCaveat::IncludeClosureIncomplete {
                unresolved,
                computed,
                unindexed,
                partial_header_root,
                other_candidates,
            } => {
                write!(f, "include closure incomplete: ")?;
                let mut parts: Vec<String> = Vec::new();
                if *partial_header_root {
                    parts.push("started in header (enclosing TU unknown)".to_string());
                }
                if *unresolved > 0 {
                    parts.push(format!("{unresolved} unresolved"));
                }
                if *computed > 0 {
                    parts.push(format!("{computed} computed"));
                }
                if *unindexed > 0 {
                    let noun = if *unindexed == 1 { "file" } else { "files" };
                    parts.push(format!("{unindexed} unindexed {noun}"));
                }
                if parts.is_empty() {
                    parts.push("partial".to_string());
                }
                write!(f, "{}", parts.join(", "))?;
                if *other_candidates > 0 {
                    let noun = if *other_candidates == 1 {
                        "candidate"
                    } else {
                        "candidates"
                    };
                    write!(f, "; {other_candidates} other {noun} outside closure")?;
                }
                Ok(())
            }
            ResolutionCaveat::ArchOverGeneric {
                arch,
                generic_candidates,
            } => {
                let noun = if *generic_candidates == 1 {
                    "generic candidate"
                } else {
                    "generic candidates"
                };
                write!(f, "arch {arch} over {generic_candidates} {noun}")
            }
        }
    }
}

pub fn format_resolution_caveats(caveats: &[ResolutionCaveat]) -> String {
    if caveats.is_empty() {
        return String::new();
    }
    let joined: Vec<String> = caveats.iter().map(ToString::to_string).collect();
    format!(" [{}]", joined.join("; "))
}

#[derive(Debug, Clone)]
pub struct CallerContext {
    pub caller_name: String,
    pub caller_file: String,
    pub caller_line_start: u32,
    pub caller_line_end: u32,
    /// C macros cannot recursively expand themselves.
    pub caller_is_macro: bool,
    /// Enclosing `.c`/`.cpp` TU file (`None` if traversal started in a header or non-C file).
    pub tu_file: Option<String>,
    /// Build domain (program + arch), kept sticky across generic hops.
    pub domain: Context,
    pub arch_explicitly_pinned: bool,
}

impl CallerContext {
    pub fn from_root(root: &FunctionInfo, pin: Context) -> Self {
        let root_domain = domain_of(&root.file_path);
        let arch_explicitly_pinned = matches!(pin, Context::In(d) if d.arch.is_some());
        let domain = match pin {
            // Keep an explicit arch pin when starting in generic code of the same program.
            Context::In(pinned)
                if pinned.arch.is_some()
                    && root_domain.arch.is_none()
                    && pinned.program == root_domain.program =>
            {
                pin
            }
            _ => Context::In(root_domain),
        };
        let tu_file = is_c_source_path(&root.file_path).then(|| root.file_path.clone());
        Self {
            caller_name: root.name.clone(),
            caller_file: root.file_path.clone(),
            caller_line_start: root.line_start,
            caller_line_end: root.line_end,
            caller_is_macro: is_macro_row(root),
            tu_file,
            domain,
            arch_explicitly_pinned,
        }
    }

    /// Advance context into `callee`. Headers and `.c` files included by the
    /// caller's TU keep `tu_file`; standalone source files start a new TU.
    pub fn step_into(&self, callee: &FunctionInfo, included_in_caller_tu: bool) -> Self {
        let tu_file = if is_c_header_path(&callee.file_path)
            || (is_c_source_path(&callee.file_path) && included_in_caller_tu)
        {
            self.tu_file.clone()
        } else if is_c_source_path(&callee.file_path) {
            Some(callee.file_path.clone())
        } else {
            None
        };
        let here = domain_of(&callee.file_path);
        let domain = match self.domain {
            Context::In(current) if current.arch.is_some() => self.domain,
            _ => Context::In(here),
        };
        Self {
            caller_name: callee.name.clone(),
            caller_file: callee.file_path.clone(),
            caller_line_start: callee.line_start,
            caller_line_end: callee.line_end,
            caller_is_macro: is_macro_row(callee),
            tu_file,
            domain,
            arch_explicitly_pinned: self.arch_explicitly_pinned,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ResolutionCacheKey {
    edge_callee: String,
    edge_owner: Option<String>,
    caller_name: String,
    caller_file: String,
    caller_line_start: u32,
    caller_line_end: u32,
    caller_is_macro: bool,
    tu_file: Option<String>,
    domain: Context,
    arch_explicitly_pinned: bool,
}

impl ResolutionCacheKey {
    fn new(edge: &CallEdge, caller: &CallerContext) -> Self {
        Self {
            edge_callee: edge.callee().to_string(),
            edge_owner: edge.owner().map(ToString::to_string),
            caller_name: caller.caller_name.clone(),
            caller_file: caller.caller_file.clone(),
            caller_line_start: caller.caller_line_start,
            caller_line_end: caller.caller_line_end,
            caller_is_macro: caller.caller_is_macro,
            tu_file: caller.tu_file.clone(),
            domain: caller.domain,
            arch_explicitly_pinned: caller.arch_explicitly_pinned,
        }
    }
}

/// Memoization cache for forward resolution, auto-cleared when
/// `(revision, overlay_stamp)` changes.
#[derive(Debug, Default)]
pub struct ForwardResolutionCache {
    revision: String,
    overlay_stamp: Option<u64>,
    pub(crate) candidates_by_spelling: HashMap<String, Vec<FunctionInfo>>,
    resolutions: HashMap<ResolutionCacheKey, CalleeResolution>,
    pub(crate) preproc_maps: HashMap<String, Option<PreprocMap>>,
    /// Python direct-base rows plus the files this build read, loaded
    /// once per revision for the MRO walk (never per engaged edge).
    pub(crate) python_mro_state: Option<PythonMroState>,
}

/// The revision-scoped inputs to the Python MRO walk: every direct-base
/// row at the revision, every file the current extractor read, the
/// package re-export map, and the class-body assignment sets.
#[derive(Debug, Clone, Default)]
pub(crate) struct PythonMroState {
    pub bases: Vec<crate::types::BaseClass>,
    pub current_files: std::collections::HashSet<String>,
    /// `(module, name) -> (source module, source name, file)`:
    /// index-time singleton bindings only (a name bound twice, or
    /// poisoned any other way, is absent, never guessed). Stale
    /// files never load, so the chase needs no per-use check.
    pub reexports: std::collections::HashMap<(String, String), (String, String, String)>,
    /// `(class dotted, name)` bound by class-body assignment at the
    /// revision: the functions-only scan stops opaque at these.
    pub class_attrs: std::collections::HashMap<(String, String), Vec<String>>,
}

impl ForwardResolutionCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn sync_revision(&mut self, revision: &str, overlay_stamp: Option<u64>) {
        if self.revision != revision || self.overlay_stamp != overlay_stamp {
            self.revision = revision.to_string();
            self.overlay_stamp = overlay_stamp;
            self.candidates_by_spelling.clear();
            self.resolutions.clear();
            self.preproc_maps.clear();
            self.python_mro_state = None;
        }
    }

    pub(crate) fn get_resolution(
        &self,
        edge: &CallEdge,
        caller: &CallerContext,
    ) -> Option<&CalleeResolution> {
        self.resolutions.get(&ResolutionCacheKey::new(edge, caller))
    }

    pub(crate) fn insert_resolution(
        &mut self,
        edge: &CallEdge,
        caller: &CallerContext,
        resolution: CalleeResolution,
    ) {
        self.resolutions
            .insert(ResolutionCacheKey::new(edge, caller), resolution);
    }
}

#[derive(Debug, Clone)]
pub struct CalleeArm {
    pub function: FunctionInfo,
    pub callees: Vec<CallEdge>,
}

impl CalleeArm {
    pub fn from_function(function: FunctionInfo) -> Self {
        let callees = function.calls.clone().unwrap_or_default();
        Self { function, callees }
    }

    pub fn to_callee_definition(&self) -> CalleeDefinition {
        CalleeDefinition {
            file_path: self.function.file_path.clone(),
            line_start: self.function.line_start,
            line_end: self.function.line_end,
            callees: self
                .callees
                .iter()
                .map(|edge| edge.callee().to_string())
                .collect(),
            is_definition: row_defines_the_function(
                &self.function.return_type,
                &self.function.body,
            ),
            guard: self.function.guard.clone(),
            qualifier: self.function.qualifier.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum CalleeResolution {
    /// Unique `(file_path, qualifier)` match; `arms` holds its `#if`/`#else` variants.
    Resolved {
        primary: Box<FunctionInfo>,
        arms: Vec<CalleeArm>,
        caveats: Vec<ResolutionCaveat>,
        /// True when `primary` belongs to the caller's TU (keeps `tu_file` across `#include "foo.c"`).
        included_in_caller_tu: bool,
    },
    /// Multiple viable candidates or same-file overloads; traversal stops here.
    Ambiguous { candidates: Vec<DefinitionSite> },
    /// Definitions exist, but none are visible from the caller's TU or build domain.
    NotVisible { candidates: Vec<DefinitionSite> },
    /// No defining row in the index (e.g. external symbol or builtin).
    Unresolved,
}

pub fn is_c_source_path(path: &str) -> bool {
    matches!(
        path.rsplit('.').next(),
        Some("c" | "cc" | "cpp" | "cxx" | "C" | "c++" | "hip" | "cu")
    )
}

pub fn is_c_header_path(path: &str) -> bool {
    matches!(
        path.rsplit('.').next(),
        Some("h" | "hh" | "hpp" | "hxx" | "h++" | "cuh")
    )
}

pub fn is_c_like_path(path: &str) -> bool {
    is_c_source_path(path) || is_c_header_path(path)
}

pub fn is_c_static_function(func: &FunctionInfo) -> bool {
    func.is_static && !is_macro_row(func)
}

fn has_ifndef_fallback_guard(func: &FunctionInfo) -> bool {
    let Some(guard) = func.guard.as_deref() else {
        return false;
    };
    let needle = format!("!defined({})", func.name);
    guard.contains(&needle)
}

pub fn definition_sites(functions: &[FunctionInfo]) -> Vec<DefinitionSite> {
    let mut sites: Vec<DefinitionSite> = functions
        .iter()
        .map(|f| DefinitionSite {
            file_path: f.file_path.clone(),
            line_start: f.line_start,
            guard: f.guard.clone(),
            qualifier: f.qualifier.clone(),
        })
        .collect();
    sites.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then(a.line_start.cmp(&b.line_start))
            .then(a.qualifier.cmp(&b.qualifier))
            .then(a.guard.cmp(&b.guard))
    });
    sites.dedup();
    sites
}

pub fn format_candidate_sites(candidates: &[DefinitionSite], max_shown: usize) -> String {
    let mut sites: Vec<String> = candidates
        .iter()
        .map(|site| {
            let mut s = format!("{}:{}", site.file_path, site.line_start);
            if let Some(owner) = site.qualifier.as_deref() {
                s.push_str(&format!(" ({owner})"));
            }
            if let Some(guard) = site.guard.as_deref() {
                s.push_str(&format!(" under {guard}"));
            }
            s
        })
        .collect();
    sites.sort();
    sites.dedup();
    if sites.len() > max_shown {
        format!(
            "{}, and {} more",
            sites[..max_shown].join(", "),
            sites.len() - max_shown
        )
    } else {
        sites.join(", ")
    }
}

fn in_same_tu_file(candidate_file: &str, caller: &CallerContext) -> bool {
    candidate_file == caller.caller_file || caller.tu_file.as_deref() == Some(candidate_file)
}

/// Needed when an out-of-file candidate is a macro, `static` function, or
/// another C/C++ source file (to detect `#include "impl.c"` and preserve TU).
pub(crate) fn needs_include_closure(candidates: &[FunctionInfo], caller: &CallerContext) -> bool {
    if !is_c_like_path(&caller.caller_file) {
        return false;
    }
    candidates.iter().any(|f| {
        row_defines_the_function(&f.return_type, &f.body)
            && caller.domain.admits(domain_of(&f.file_path))
            && !in_same_tu_file(&f.file_path, caller)
            && (is_macro_row(f) || is_c_static_function(f) || is_c_source_path(&f.file_path))
    })
}

pub(crate) fn needs_macro_lifetime_proof(
    candidates: &[FunctionInfo],
    caller: &CallerContext,
) -> bool {
    is_c_like_path(&caller.caller_file)
        && !caller.caller_is_macro
        && candidates
            .iter()
            .any(|f| is_macro_row(f) && caller.domain.admits(domain_of(&f.file_path)))
}

/// One slot of a Python MRO linearization: a mapped class, or a
/// marker where a base did not map. An `Expanded` marker names
/// something looked up and classified (absent, dynamic, `object`, a
/// builtin): it constrains no ordering, and only stops the method
/// scan. An `Unexpanded` marker names a base whose expansion the
/// re-read gate refused: nothing past it is position-certain, so it
/// blocks emission as well as stopping the scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PythonMroEntry {
    Known(String),
    /// A classified gap: absent, dynamic, a root, or a foreign bare
    /// leaf. Carries the spelling that produced it: two gaps from
    /// different spellings are different unknowns, and collapsing
    /// them deadlocks the merge (`X(Bare, Known)` takes neither the
    /// gap nor the class when every gap compares equal). Same
    /// spelling twice in one list still collapses, as in C3.
    Expanded(String),
    /// A base the mapping could not classify. Same identity rule:
    /// only the same unknown blocks on its own tail.
    Unexpanded(String),
}

/// C3 merge over linearization lists that may hold markers. A `Known`
/// head takes when no tail holds it and no list still ending in an
/// unexpanded unknown constrains it: the head of such a list takes,
/// as does an entry some list puts before that head; anything else
/// waits. Markers take freely (they constrain nothing), and each
/// marker is its own spelling: a gap blocks only on its own tail,
/// never on another gap's. No takable head is a merge conflict: the
/// hierarchy contradicts itself, and the walk abandons. Duplicate
/// entries collapse to their first position, as in C3.
pub(crate) fn python_c3_merge(
    mut seqs: Vec<Vec<PythonMroEntry>>,
) -> Result<Vec<PythonMroEntry>, ()> {
    // Duplicates collapse to first position within each list, as
    // in C3: without this a repeated entry blocks on its own tail
    // forever, turning redundant rows into a phantom conflict.
    for seq in &mut seqs {
        let mut seen = Vec::new();
        seq.retain(|entry| {
            if seen.contains(entry) {
                false
            } else {
                seen.push(entry.clone());
                true
            }
        });
    }
    seqs.retain(|seq| !seq.is_empty());
    let mut merged = Vec::new();
    while !seqs.is_empty() {
        let taken = seqs.iter().find_map(|seq| {
            let head = seq.first()?;
            let in_tail = seqs
                .iter()
                .any(|other| other.iter().skip(1).any(|entry| entry == head));
            if in_tail {
                return None;
            }
            if let PythonMroEntry::Known(_) = head {
                // Every list still holding an unexpanded unknown
                // constrains emission: past it nothing is
                // position-certain, so only its head takes, or an
                // entry another list orders before that head.
                let blocked = seqs.iter().any(|seq| {
                    if !seq
                        .iter()
                        .any(|entry| matches!(entry, PythonMroEntry::Unexpanded(_)))
                    {
                        return false;
                    }
                    let Some(head_at) = seq.first() else {
                        return false;
                    };
                    head != head_at
                        && !seqs.iter().any(|other| {
                            match (
                                other.iter().position(|e| e == head),
                                other.iter().position(|e| e == head_at),
                            ) {
                                (Some(before), Some(at)) => before < at,
                                _ => false,
                            }
                        })
                });
                if blocked {
                    return None;
                }
            }
            Some(head.clone())
        });
        let Some(head) = taken else {
            return Err(());
        };
        merged.push(head.clone());
        for seq in &mut seqs {
            seq.retain(|entry| entry != &head);
        }
        seqs.retain(|seq| !seq.is_empty());
    }
    Ok(merged)
}

/// Resolve revision-filtered candidates for one call edge. Only macros in
/// `proven_active_macros` (verified active at the call site) may shadow functions.
pub(crate) fn resolve_candidates(
    all_defs: Vec<FunctionInfo>,
    caller: &CallerContext,
    explicit_owner: bool,
    include_closure: Option<&IncludeClosure>,
    proven_active_macros: &HashSet<DefinitionId>,
) -> CalleeResolution {
    let definitions: Vec<FunctionInfo> = all_defs
        .into_iter()
        .filter(|f| row_defines_the_function(&f.return_type, &f.body))
        .collect();

    if definitions.is_empty() {
        return CalleeResolution::Unresolved;
    }

    let all_sites = definition_sites(&definitions);

    let mut admitted: Vec<FunctionInfo> = definitions
        .into_iter()
        .filter(|f| caller.domain.admits(domain_of(&f.file_path)))
        .collect();
    if admitted.is_empty() {
        return CalleeResolution::NotVisible {
            candidates: all_sites,
        };
    }

    // Unqualified C calls cannot hit qualified methods; C++ keeps C/C++ qualified rows.
    if !explicit_owner {
        if caller.caller_file.ends_with(".c") {
            admitted.retain(|f| f.qualifier.is_none());
        } else if is_c_source_path(&caller.caller_file) || is_c_header_path(&caller.caller_file) {
            admitted.retain(|f| f.qualifier.is_none() || is_c_like_path(&f.file_path));
        }
        if admitted.is_empty() {
            return CalleeResolution::NotVisible {
                candidates: all_sites,
            };
        }
    }

    // C macros never recursively expand themselves inside their own body.
    if caller.caller_is_macro {
        admitted.retain(|f| {
            !(is_macro_row(f) && f.name == caller.caller_name && f.file_path == caller.caller_file)
        });
        if admitted.is_empty() {
            return CalleeResolution::NotVisible {
                candidates: all_sites,
            };
        }
    }

    // File-local macros and static functions in other C/C++ source files are
    // visible only when that source file is included in the caller's TU.
    let mut visible: Vec<FunctionInfo> = admitted
        .into_iter()
        .filter(|f| {
            if (is_macro_row(f) || is_c_static_function(f)) && is_c_source_path(&f.file_path) {
                return in_same_tu_file(&f.file_path, caller)
                    || include_closure.is_some_and(|c| c.contains(&f.file_path));
            }
            true
        })
        .collect();

    if visible.is_empty() {
        return CalleeResolution::NotVisible {
            candidates: all_sites,
        };
    }

    let mut caveats: Vec<ResolutionCaveat> = Vec::new();
    if let Some(closure) = include_closure {
        if !closure.truncated {
            let (proven, outside): (Vec<FunctionInfo>, Vec<FunctionInfo>) =
                visible.iter().cloned().partition(|f| {
                    if is_macro_row(f) || is_c_static_function(f) {
                        in_same_tu_file(&f.file_path, caller) || closure.contains(&f.file_path)
                    } else {
                        true
                    }
                });
            let proven_tu_scoped: Vec<&FunctionInfo> = proven
                .iter()
                .filter(|f| is_macro_row(f) || is_c_static_function(f))
                .collect();

            if !proven.is_empty() {
                if closure.is_complete() {
                    visible = proven;
                } else if !proven_tu_scoped.is_empty() {
                    // Do not narrow an incomplete closure to `#ifndef <name>` fallbacks
                    // when other candidates exist outside the closure.
                    let all_proven_are_ifndef_fallback = !outside.is_empty()
                        && proven_tu_scoped
                            .iter()
                            .all(|f| has_ifndef_fallback_guard(f));
                    if !all_proven_are_ifndef_fallback {
                        let other_count = definition_sites(&outside).len();
                        let depends_on_closure = other_count > 0
                            || proven_tu_scoped
                                .iter()
                                .any(|f| !in_same_tu_file(&f.file_path, caller));
                        visible = proven;
                        if depends_on_closure {
                            caveats.push(ResolutionCaveat::IncludeClosureIncomplete {
                                unresolved: closure
                                    .unresolved
                                    .iter()
                                    .filter(|u| !u.is_computed)
                                    .count(),
                                computed: closure.computed_includes,
                                unindexed: closure.unindexed_files.len(),
                                partial_header_root: closure.partial_header_root,
                                other_candidates: other_count,
                            });
                        }
                    }
                }
            }
        }
    }

    // Run before same-file function shadowing so a proven header macro beats a
    // same-file function, while unproven macros stay ambiguous.
    if is_c_like_path(&caller.caller_file) && !proven_active_macros.is_empty() {
        let has_active_same_file_macro = visible.iter().any(|f| {
            is_macro_row(f)
                && f.file_path == caller.caller_file
                && proven_active_macros.contains(&DefinitionId::from_function(f))
        });
        if has_active_same_file_macro {
            visible.retain(|f| {
                is_macro_row(f)
                    && f.file_path == caller.caller_file
                    && proven_active_macros.contains(&DefinitionId::from_function(f))
            });
        } else {
            let has_active_header_macro = visible.iter().any(|f| {
                is_macro_row(f) && proven_active_macros.contains(&DefinitionId::from_function(f))
            });
            if has_active_header_macro {
                visible.retain(is_macro_row);
            }
        }
    }

    // Unguarded same-file functions shadow other-file functions, never header macros.
    let has_unguarded_same_file_fn = visible
        .iter()
        .any(|f| !is_macro_row(f) && f.file_path == caller.caller_file && f.guard.is_none());
    if has_unguarded_same_file_fn {
        visible.retain(|f| is_macro_row(f) || f.file_path == caller.caller_file);
    }

    // Prefer arch-specific definitions over generic ones only when arch is
    // explicitly pinned or the caller is under `arch/<arch>/`.
    let arch_preference_allowed =
        caller.arch_explicitly_pinned || domain_of(&caller.caller_file).arch.is_some();
    if arch_preference_allowed {
        if let Context::In(here) = caller.domain {
            if let Some(arch) = here.arch {
                let (own, rest): (Vec<FunctionInfo>, Vec<FunctionInfo>) = visible
                    .into_iter()
                    .partition(|f| domain_of(&f.file_path).arch == Some(arch));
                if !own.is_empty() {
                    let dropped_generic = definition_sites(&rest).len();
                    if dropped_generic > 0 {
                        caveats.push(ResolutionCaveat::ArchOverGeneric {
                            arch,
                            generic_candidates: dropped_generic,
                        });
                    }
                    visible = own;
                } else {
                    visible = rest;
                }
            }
        }
    }

    let mut groups: BTreeMap<(String, Option<String>), Vec<FunctionInfo>> = BTreeMap::new();
    for func in visible {
        groups
            .entry((func.file_path.clone(), func.qualifier.clone()))
            .or_default()
            .push(func);
    }

    if groups.len() > 1 {
        let surviving: Vec<FunctionInfo> = groups.into_values().flatten().collect();
        return CalleeResolution::Ambiguous {
            candidates: definition_sites(&surviving),
        };
    }

    let mut rows = groups.into_values().next().unwrap();
    rows.sort_by_key(|f| f.line_start);

    // Duplicate guards in the same file (e.g. C++ overloads) are ambiguous.
    let mut seen_guards: HashSet<Option<&str>> = HashSet::new();
    if rows.iter().any(|f| !seen_guards.insert(f.guard.as_deref())) {
        return CalleeResolution::Ambiguous {
            candidates: definition_sites(&rows),
        };
    }

    let primary = rows[0].clone();
    let arms = collect_configuration_arms(rows, &primary);

    let included_in_caller_tu = in_same_tu_file(&primary.file_path, caller)
        || include_closure.is_some_and(|c| c.contains(&primary.file_path));
    let needs_tu_proof = is_c_like_path(&caller.caller_file)
        && (is_macro_row(&primary) || is_c_static_function(&primary));
    if needs_tu_proof {
        let proven_in_files = in_same_tu_file(&primary.file_path, caller)
            || include_closure.is_some_and(|c| !c.truncated && c.contains(&primary.file_path));
        if !proven_in_files {
            caveats.push(ResolutionCaveat::NotInIncludeClosure);
        }
        if include_closure.is_some_and(|c| c.truncated) {
            caveats.push(ResolutionCaveat::IncludeClosureTruncated);
        }
    }

    // Incomplete-closure caveats only apply to TU-scoped targets resolved via the closure.
    if !needs_tu_proof || caveats.contains(&ResolutionCaveat::NotInIncludeClosure) {
        caveats.retain(|c| !matches!(c, ResolutionCaveat::IncludeClosureIncomplete { .. }));
    }
    if is_c_like_path(&caller.caller_file)
        && arms.iter().any(|arm| {
            is_macro_row(&arm.function)
                && !proven_active_macros.contains(&DefinitionId::from_function(&arm.function))
        })
    {
        caveats.push(ResolutionCaveat::MacroVisibilityUnproven);
    }

    CalleeResolution::Resolved {
        primary: Box::new(primary),
        arms,
        caveats,
        included_in_caller_tu,
    }
}

/// Precondition: `same_file_owner` contains defining rows with distinct guards.
pub(crate) fn collect_configuration_arms(
    mut same_file_owner: Vec<FunctionInfo>,
    primary: &FunctionInfo,
) -> Vec<CalleeArm> {
    same_file_owner.sort_by_key(|f| f.line_start);
    same_file_owner
        .into_iter()
        .filter(|f| f.line_start == primary.line_start || f.guard != primary.guard)
        .map(CalleeArm::from_function)
        .collect()
}

pub(crate) fn edge_lookup_attempts(edge: &CallEdge) -> Vec<(String, bool)> {
    match edge {
        CallEdge::Tagged { call, owner } => {
            vec![(format!("{owner}::{call}"), true), (call.clone(), false)]
        }
        CallEdge::Plain(name) => {
            let (_, explicit) = split_callee_edge(name);
            vec![(name.clone(), explicit.is_some())]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::include_graph::UnresolvedInclude;
    use crate::domain::{Domain, Program};

    fn known(name: &str) -> PythonMroEntry {
        PythonMroEntry::Known(name.to_string())
    }

    fn expanded(spelling: &str) -> PythonMroEntry {
        PythonMroEntry::Expanded(spelling.to_string())
    }

    fn unexpanded(spelling: &str) -> PythonMroEntry {
        PythonMroEntry::Unexpanded(spelling.to_string())
    }

    /// A good diamond linearizes depth-first, parents after children.
    #[test]
    fn merge_good_diamond_orders_depth_first() {
        let merged = python_c3_merge(vec![
            vec![known("B1"), known("A"), expanded("object")],
            vec![known("B2"), known("A"), expanded("object")],
            vec![known("B1"), known("B2")],
        ])
        .unwrap();
        assert_eq!(
            merged,
            vec![known("B1"), known("B2"), known("A"), expanded("object")]
        );
    }

    /// `D(B1,X)` with `X` unexpanded: `B1` (ordered before the
    /// unknown head by the direct list) emits, then the unknown
    /// itself — `A` never jumps ahead of it.
    #[test]
    fn merge_unexpanded_tail_blocks_late_entries() {
        let merged = python_c3_merge(vec![
            vec![known("B1"), known("A"), expanded("object")],
            vec![known("X"), unexpanded("X")],
            vec![known("B1"), known("X")],
        ])
        .unwrap();
        assert_eq!(
            merged,
            vec![
                known("B1"),
                known("X"),
                unexpanded("X"),
                known("A"),
                expanded("object"),
            ]
        );
    }

    /// An expanded marker (absent base) constrains nothing: the
    /// known subtree still orders around it.
    #[test]
    fn merge_expanded_marker_constrains_nothing() {
        let merged = python_c3_merge(vec![
            vec![known("B1"), known("A"), expanded("object")],
            vec![expanded("object")],
            vec![known("B1"), expanded("object")],
        ])
        .unwrap();
        assert_eq!(merged, vec![known("B1"), known("A"), expanded("object"),]);
    }

    /// Distinct gaps never deadlock: `X(Bare, Known)` orders the
    /// bare gap, the class, then the root gap. With unit markers
    /// this is a phantom conflict (each head is blocked by the
    /// other gap's tail); spelling identity is what takes it.
    #[test]
    fn merge_distinct_gaps_do_not_deadlock() {
        let merged = python_c3_merge(vec![
            vec![known("TestCase"), expanded("object")],
            vec![expanded("Bare"), known("TestCase")],
        ])
        .unwrap();
        assert_eq!(
            merged,
            vec![expanded("Bare"), known("TestCase"), expanded("object")]
        );
    }

    /// `C(A,B)` over `A(X,Y)`, `B(Y,X)`: no head is takable, so the
    /// hierarchy contradicts itself and the merge refuses.
    #[test]
    fn merge_conflicting_hierarchy_conflicts() {
        let conflict = python_c3_merge(vec![
            vec![known("X"), known("Y"), expanded("object")],
            vec![known("Y"), known("X"), expanded("object")],
        ]);
        assert!(conflict.is_err());
    }

    /// Duplicates collapse to first position, as in C3.
    #[test]
    fn merge_deduplicates_known_entries() {
        let merged = python_c3_merge(vec![
            vec![known("A"), expanded("object")],
            vec![known("A"), expanded("object")],
        ])
        .unwrap();
        assert_eq!(merged, vec![known("A"), expanded("object")]);
    }

    /// A repeated entry inside one list does not self-block: the
    /// plant pin's doubled base still orders around itself.
    #[test]
    fn merge_within_list_duplicates_collapse() {
        let merged = python_c3_merge(vec![
            vec![known("B1"), known("A")],
            vec![known("B2"), known("A")],
            vec![known("A")],
            vec![known("B1"), known("B2"), known("B2"), known("A")],
        ])
        .unwrap();
        assert_eq!(merged, vec![known("B1"), known("B2"), known("A")]);
    }

    fn make_func(
        name: &str,
        file_path: &str,
        line_start: u32,
        return_type: &str,
        body: &str,
        is_static: bool,
    ) -> FunctionInfo {
        FunctionInfo {
            name: name.to_string(),
            file_path: file_path.to_string(),
            git_file_hash: format!("hash-{file_path}"),
            line_start,
            line_end: line_start + 3,
            return_type: return_type.to_string(),
            parameters: Vec::new(),
            body: body.to_string(),
            calls: None,
            types: None,
            guard: None,
            qualifier: None,
            is_static,
            is_virtual: false,
            method_qualifiers: None,
        }
    }

    fn make_macro(name: &str, file_path: &str, line_start: u32, body: &str) -> FunctionInfo {
        FunctionInfo {
            name: name.to_string(),
            file_path: file_path.to_string(),
            git_file_hash: format!("hash-{file_path}"),
            line_start,
            line_end: line_start,
            return_type: String::new(),
            parameters: Vec::new(),
            body: body.to_string(),
            calls: None,
            types: None,
            guard: None,
            qualifier: None,
            is_static: false,
            is_virtual: false,
            method_qualifiers: None,
        }
    }

    #[test]
    fn active_header_macro_beats_same_file_function_and_inactive_macro_stays_ambiguous() {
        let caller = make_func(
            "caller_fn",
            "drivers/foo.c",
            50,
            "void",
            "void caller_fn(void) { target(); }",
            false,
        );
        let same_file_fn = make_func(
            "target",
            "drivers/foo.c",
            10,
            "void",
            "static void target(void) {}",
            true,
        );
        let hdr_macro = make_macro("target", "drivers/foo.h", 5, "#define target() hdr_impl()");

        let mut closure = IncludeClosure {
            primary_root: "drivers/foo.c".to_string(),
            ..Default::default()
        };
        closure.files.insert("drivers/foo.c".to_string());
        closure.files.insert("drivers/foo.h".to_string());
        closure.unguarded_files.insert("drivers/foo.c".to_string());
        closure.unguarded_files.insert("drivers/foo.h".to_string());

        let ctx = CallerContext::from_root(&caller, Context::Any);

        let active = HashSet::from([DefinitionId::from_function(&hdr_macro)]);
        match resolve_candidates(
            vec![same_file_fn.clone(), hdr_macro.clone()],
            &ctx,
            false,
            Some(&closure),
            &active,
        ) {
            CalleeResolution::Resolved { primary, .. } => {
                assert_eq!(primary.file_path, "drivers/foo.h");
            }
            other => panic!("expected active header macro to beat same-file fn, got {other:?}"),
        }

        match resolve_candidates(
            vec![same_file_fn, hdr_macro],
            &ctx,
            false,
            Some(&closure),
            &HashSet::new(),
        ) {
            CalleeResolution::Ambiguous { candidates } => {
                assert_eq!(candidates.len(), 2);
            }
            other => panic!("expected Ambiguous when header macro is unproven, got {other:?}"),
        }
    }

    #[test]
    fn same_file_cpp_overloads_sharing_guard_report_ambiguous() {
        let caller = make_func(
            "root_over",
            "src/over.cpp",
            20,
            "void",
            "void root_over() { over(1); }",
            false,
        );
        let over0 = make_func("over", "src/over.cpp", 3, "void", "void over() {}", false);
        let over1 = make_func(
            "over",
            "src/over.cpp",
            4,
            "void",
            "void over(int x) { (void)x; }",
            false,
        );
        let ctx = CallerContext::from_root(&caller, Context::Any);
        match resolve_candidates(vec![over0, over1], &ctx, false, None, &HashSet::new()) {
            CalleeResolution::Ambiguous { candidates } => {
                assert_eq!(candidates.len(), 2);
                assert_eq!(candidates[0].line_start, 3);
                assert_eq!(candidates[1].line_start, 4);
            }
            other => panic!("expected Ambiguous for same-file C++ overloads, got {other:?}"),
        }
    }

    #[test]
    fn incomplete_closure_refuses_to_narrow_to_ifndef_fallback_and_annotates_otherwise() {
        let caller = make_func(
            "copy_pte_range",
            "mm/memory.c",
            100,
            "void",
            "void copy_pte_range(void) { set_ptes(); }",
            false,
        );
        let mut generic_fallback = make_func(
            "set_ptes",
            "include/linux/pgtable.h",
            40,
            "void",
            "static inline void set_ptes(void) { generic_pte(); }",
            true,
        );
        generic_fallback.guard = Some("!defined(set_ptes)".to_string());
        let x86_def = make_func(
            "set_ptes",
            "arch/x86/include/asm/pgtable.h",
            20,
            "void",
            "static inline void set_ptes(void) { x86_pte(); }",
            true,
        );
        let arm64_def = make_func(
            "set_ptes",
            "arch/arm64/include/asm/pgtable.h",
            20,
            "void",
            "static inline void set_ptes(void) { arm64_pte(); }",
            true,
        );

        let unpinned_ctx = CallerContext::from_root(&caller, Context::Any);
        let mut incomplete = IncludeClosure {
            primary_root: "mm/memory.c".to_string(),
            ..Default::default()
        };
        incomplete.files.insert("mm/memory.c".to_string());
        incomplete
            .files
            .insert("include/linux/pgtable.h".to_string());
        incomplete.unresolved.push(UnresolvedInclude {
            target: "asm/pgtable.h".to_string(),
            is_system: true,
            is_next: false,
            is_computed: false,
        });

        match resolve_candidates(
            vec![generic_fallback.clone(), x86_def.clone(), arm64_def.clone()],
            &unpinned_ctx,
            false,
            Some(&incomplete),
            &HashSet::new(),
        ) {
            CalleeResolution::Ambiguous { candidates } => {
                assert_eq!(candidates.len(), 3);
            }
            other => panic!("expected Ambiguous for #ifndef fallback, got {other:?}"),
        }

        let x86_pin = Context::In(Domain {
            program: Program::Kernel,
            arch: Some("x86"),
        });
        let x86_ctx = CallerContext::from_root(&caller, x86_pin);
        let mut x86_closure = IncludeClosure {
            primary_root: "mm/memory.c".to_string(),
            ..Default::default()
        };
        x86_closure.files.insert("mm/memory.c".to_string());
        x86_closure
            .files
            .insert("include/linux/pgtable.h".to_string());
        x86_closure
            .files
            .insert("arch/x86/include/asm/pgtable.h".to_string());
        match resolve_candidates(
            vec![generic_fallback, x86_def, arm64_def],
            &x86_ctx,
            false,
            Some(&x86_closure),
            &HashSet::new(),
        ) {
            CalleeResolution::Resolved {
                primary, caveats, ..
            } => {
                assert_eq!(primary.file_path, "arch/x86/include/asm/pgtable.h");
                assert_eq!(
                    caveats,
                    vec![ResolutionCaveat::ArchOverGeneric {
                        arch: "x86",
                        generic_candidates: 1,
                    }]
                );
            }
            other => panic!("expected x86 set_ptes, got {other:?}"),
        }
    }

    #[test]
    fn incomplete_closure_with_non_fallback_match_emits_explicit_caveat() {
        let caller = make_func(
            "xfs_attr_defer_add",
            "fs/xfs/xfs_attr_item.c",
            50,
            "void",
            "void xfs_attr_defer_add(void) { ASSERT(1); }",
            false,
        );
        let ctx = CallerContext::from_root(&caller, Context::Any);
        let xfs_assert = make_macro(
            "ASSERT",
            "fs/xfs/xfs_linux.h",
            10,
            "#define ASSERT(e) xfs_assfail()",
        );
        let other_hdr = make_macro(
            "ASSERT",
            "drivers/scsi/other.h",
            10,
            "#define ASSERT(e) scsi_panic()",
        );

        let mut closure = IncludeClosure {
            primary_root: "fs/xfs/xfs_attr_item.c".to_string(),
            ..Default::default()
        };
        closure.files.insert("fs/xfs/xfs_attr_item.c".to_string());
        closure.files.insert("fs/xfs/xfs_linux.h".to_string());
        closure.unresolved.push(UnresolvedInclude {
            target: "linux/external_only.h".to_string(),
            is_system: true,
            is_next: false,
            is_computed: false,
        });

        match resolve_candidates(
            vec![xfs_assert, other_hdr],
            &ctx,
            false,
            Some(&closure),
            &HashSet::new(),
        ) {
            CalleeResolution::Resolved {
                primary, caveats, ..
            } => {
                assert_eq!(primary.file_path, "fs/xfs/xfs_linux.h");
                assert_eq!(
                    caveats,
                    vec![
                        ResolutionCaveat::IncludeClosureIncomplete {
                            unresolved: 1,
                            computed: 0,
                            unindexed: 0,
                            partial_header_root: false,
                            other_candidates: 1,
                        },
                        ResolutionCaveat::MacroVisibilityUnproven,
                    ]
                );
            }
            other => panic!("expected XFS ASSERT with explicit incomplete caveat, got {other:?}"),
        }
    }

    #[test]
    fn incomplete_closure_without_tu_scoped_match_does_not_narrow_to_external_only() {
        let caller = make_func(
            "copy_pte_range",
            "mm/memory.c",
            100,
            "void",
            "void copy_pte_range(void) { pfn_pte(); }",
            false,
        );
        // Mirrors Linux `pfn_pte`: `arch/alpha` defines `extern inline` (`is_static = false`)
        // while `arch/x86` and `arch/arm64` define `static inline` (`is_static = true`).
        let alpha_ext = make_func(
            "pfn_pte",
            "arch/alpha/include/asm/pgtable.h",
            174,
            "int",
            "extern inline int pfn_pte(void) { return 1; }",
            false,
        );
        let x86_static = make_func(
            "pfn_pte",
            "arch/x86/include/asm/pgtable.h",
            40,
            "int",
            "static inline int pfn_pte(void) { return 2; }",
            true,
        );
        let arm64_static = make_func(
            "pfn_pte",
            "arch/arm64/include/asm/pgtable.h",
            40,
            "int",
            "static inline int pfn_pte(void) { return 3; }",
            true,
        );

        let mut incomplete = IncludeClosure {
            primary_root: "mm/memory.c".to_string(),
            ..Default::default()
        };
        incomplete.files.insert("mm/memory.c".to_string());
        incomplete.unresolved.push(UnresolvedInclude {
            target: "asm/pgtable.h".to_string(),
            is_system: true,
            is_next: false,
            is_computed: false,
        });

        // Unpinned generic caller with incomplete closure and zero TU-scoped
        // matches in closure MUST stay Ambiguous, never silently pick arch/alpha!
        let unpinned_ctx = CallerContext::from_root(&caller, Context::Any);
        match resolve_candidates(
            vec![alpha_ext.clone(), x86_static.clone(), arm64_static.clone()],
            &unpinned_ctx,
            false,
            Some(&incomplete),
            &HashSet::new(),
        ) {
            CalleeResolution::Ambiguous { candidates } => {
                assert_eq!(candidates.len(), 3);
            }
            other => panic!("expected Ambiguous for unpinned incomplete closure, got {other:?}"),
        }

        // Same candidates pinned to x86 resolve cleanly to arch/x86.
        let x86_pin = Context::In(Domain {
            program: Program::Kernel,
            arch: Some("x86"),
        });
        let x86_ctx = CallerContext::from_root(&caller, x86_pin);
        let mut x86_closure = IncludeClosure {
            primary_root: "mm/memory.c".to_string(),
            ..Default::default()
        };
        x86_closure.files.insert("mm/memory.c".to_string());
        x86_closure
            .files
            .insert("arch/x86/include/asm/pgtable.h".to_string());
        match resolve_candidates(
            vec![alpha_ext, x86_static.clone(), arm64_static],
            &x86_ctx,
            false,
            Some(&x86_closure),
            &HashSet::new(),
        ) {
            CalleeResolution::Resolved {
                primary, caveats, ..
            } => {
                assert_eq!(primary.file_path, "arch/x86/include/asm/pgtable.h");
                assert!(caveats.is_empty(), "{caveats:?}");
            }
            other => panic!("expected clean x86 pfn_pte resolution, got {other:?}"),
        }

        // Complete closure (no unresolved includes) with only an external C
        // definition + unincluded header `static inline` STILL narrows cleanly
        // to the external C definition.
        let ext_c_fn = make_func(
            "pfn_pte",
            "mm/pgtable_generic.c",
            10,
            "int",
            "int pfn_pte(void) { return 0; }",
            false,
        );
        let mut complete = IncludeClosure {
            primary_root: "mm/memory.c".to_string(),
            ..Default::default()
        };
        complete.files.insert("mm/memory.c".to_string());
        match resolve_candidates(
            vec![ext_c_fn, x86_static],
            &unpinned_ctx,
            false,
            Some(&complete),
            &HashSet::new(),
        ) {
            CalleeResolution::Resolved {
                primary, caveats, ..
            } => {
                assert_eq!(primary.file_path, "mm/pgtable_generic.c");
                assert!(caveats.is_empty(), "{caveats:?}");
            }
            other => panic!("expected complete closure to narrow to external C fn, got {other:?}"),
        }
    }
}
