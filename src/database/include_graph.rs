// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{HashMap, HashSet};
use std::future::Future;

use anyhow::Result;

use crate::types::FileInclude;

pub const MAX_INCLUDE_DEPTH: usize = 64;
pub const MAX_INCLUDE_FILES: usize = 2048;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum IncludeProfile {
    /// Relative `"..."` lookup plus any explicit `--include-path` roots.
    #[default]
    Default,
    /// Linux Kbuild roots (`arch/<arch>/include{,/uapi}` when arch-pinned, then
    /// `include` and `include/uapi`), plus any explicit `--include-path` roots.
    Linux,
}

impl std::str::FromStr for IncludeProfile {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "default" => Ok(IncludeProfile::Default),
            "linux" => Ok(IncludeProfile::Linux),
            other => Err(format!(
                "unknown include profile '{other}' (expected 'default' or 'linux')"
            )),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct IncludeSearchConfig {
    pub extra_roots: Vec<String>,
    pub profile: IncludeProfile,
}

impl IncludeSearchConfig {
    pub fn resolve_for_arch(&self, arch: Option<&str>) -> IncludeSearchPaths {
        let mut roots: Vec<String> = Vec::new();
        let mut push_unique = |raw: String| {
            let trimmed = raw.trim_matches('/').to_string();
            if !trimmed.is_empty() && !roots.contains(&trimmed) {
                roots.push(trimmed);
            }
        };

        if self.profile == IncludeProfile::Linux {
            if let Some(a) = arch {
                push_unique(format!("arch/{a}/include"));
                push_unique(format!("arch/{a}/include/uapi"));
            }
            push_unique("include".to_string());
            push_unique("include/uapi".to_string());
        }

        for dir in &self.extra_roots {
            push_unique(dir.clone());
        }

        IncludeSearchPaths {
            system_roots: roots,
        }
    }
}

/// Ordered repo-relative search roots for `#include` / `#include_next`.
/// Empty `system_roots` resolves only relative quoted includes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct IncludeSearchPaths {
    pub system_roots: Vec<String>,
}

impl IncludeSearchPaths {
    pub fn with_roots<I, S>(roots: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut system_roots = Vec::new();
        for root in roots {
            let trimmed = root.into().trim_matches('/').to_string();
            if !trimmed.is_empty() && !system_roots.contains(&trimmed) {
                system_roots.push(trimmed);
            }
        }
        Self { system_roots }
    }

    pub fn linux_kernel(arch: Option<&str>) -> Self {
        IncludeSearchConfig {
            extra_roots: Vec::new(),
            profile: IncludeProfile::Linux,
        }
        .resolve_for_arch(arch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnresolvedInclude {
    pub target: String,
    pub is_system: bool,
    pub is_next: bool,
    pub is_computed: bool,
}

/// Matched include path and the `system_roots` index that resolved it, so
/// nested `#include_next` resumes after that root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInclude {
    pub path: String,
    pub root_idx: Option<usize>,
}

/// Per-file `#include` rows plus queried files missing from `processed_files`.
#[derive(Debug, Clone, Default)]
pub struct FileIncludesBatch {
    pub includes: HashMap<String, Vec<FileInclude>>,
    pub unindexed: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IncludeClosure {
    pub primary_root: String,
    pub files: HashSet<String>,
    /// Files reachable from the root via only unguarded `#include` directives.
    pub unguarded_files: HashSet<String>,
    /// Earliest 1-based `#include` line in `primary_root` reaching each file via unguarded includes.
    pub unguarded_min_root_line: HashMap<String, u32>,
    pub unresolved: Vec<UnresolvedInclude>,
    pub computed_includes: usize,
    pub unindexed_files: Vec<String>,
    /// True when expansion started in a header without an enclosing `.c`/`.cpp` TU.
    pub partial_header_root: bool,
    pub truncated: bool,
}

impl IncludeClosure {
    pub fn contains(&self, path: &str) -> bool {
        self.files.contains(path)
    }

    pub fn is_complete(&self) -> bool {
        !self.truncated
            && !self.partial_header_root
            && self.unresolved.is_empty()
            && self.computed_includes == 0
            && self.unindexed_files.is_empty()
    }
}

pub fn parent_dir(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

pub fn is_absolute_include_target(target: &str) -> bool {
    let bytes = target.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == b'/' || bytes[0] == b'\\' {
        return true;
    }
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Normalize `base_dir/target` into a repo-relative POSIX path; returns `None`
/// for absolute paths or `..` escaping root.
pub fn normalize_rel_path(base_dir: &str, target: &str) -> Option<String> {
    if is_absolute_include_target(target) {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in base_dir.split('/').chain(target.split('/')) {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

/// Resolve one `#include` or `#include_next` directive under `search_paths`.
/// Rejects absolute targets. For `#include_next`, resumes strictly after
/// `from_root_idx` (or the longest matching root prefix of `from_file`) and
/// rejects self-hits.
pub fn resolve_include_path<F>(
    target: &str,
    is_system: bool,
    is_next: bool,
    from_file: &str,
    from_root_idx: Option<usize>,
    search_paths: &IncludeSearchPaths,
    mut path_exists: F,
) -> Option<ResolvedInclude>
where
    F: FnMut(&str) -> bool,
{
    if is_absolute_include_target(target) {
        return None;
    }
    let try_rel = |base: &str, rel: &str, exists: &mut F| -> Option<String> {
        let candidate = normalize_rel_path(base, rel)?;
        exists(&candidate).then_some(candidate)
    };

    if is_next {
        let current_idx = from_root_idx.or_else(|| {
            search_paths
                .system_roots
                .iter()
                .enumerate()
                .filter(|(_, root)| from_file.starts_with(&format!("{root}/")))
                .max_by_key(|(_, root)| root.len())
                .map(|(idx, _)| idx)
        })?;
        for (offset, base) in search_paths
            .system_roots
            .get(current_idx + 1..)?
            .iter()
            .enumerate()
        {
            let idx = current_idx + 1 + offset;
            if let Some(hit) = try_rel(base, target, &mut path_exists) {
                if hit != from_file {
                    return Some(ResolvedInclude {
                        path: hit,
                        root_idx: Some(idx),
                    });
                }
            }
        }
        return None;
    }

    if !is_system {
        let from_dir = parent_dir(from_file);
        if let Some(hit) = try_rel(from_dir, target, &mut path_exists) {
            return Some(ResolvedInclude {
                path: hit,
                root_idx: None,
            });
        }
    }

    for (idx, base) in search_paths.system_roots.iter().enumerate() {
        if let Some(hit) = try_rel(base, target, &mut path_exists) {
            return Some(ResolvedInclude {
                path: hit,
                root_idx: Some(idx),
            });
        }
    }

    None
}

pub async fn compute_include_closure_async<F, Fut, E>(
    roots: &[String],
    search_paths: &IncludeSearchPaths,
    mut fetch_batch: F,
    mut path_exists: E,
) -> Result<IncludeClosure>
where
    F: FnMut(&[String]) -> Fut,
    Fut: Future<Output = Result<FileIncludesBatch>>,
    E: FnMut(&str) -> bool,
{
    #[derive(Clone)]
    struct FrontierItem {
        path: String,
        unguarded: bool,
        root_idx: Option<usize>,
        min_root_line: Option<u32>,
    }

    let mut closure = IncludeClosure::default();
    let mut frontier: Vec<FrontierItem> = Vec::new();
    let mut unresolved_set: HashSet<UnresolvedInclude> = HashSet::new();
    let mut unindexed_set: HashSet<String> = HashSet::new();
    // Track `(path, root_idx)` so a header reached via different search roots
    // expands `#include_next` from each root without looping.
    let mut expanded_roots: HashSet<(String, Option<usize>)> = HashSet::new();

    for root in roots {
        if !root.is_empty() && closure.files.insert(root.clone()) {
            if closure.primary_root.is_empty() {
                closure.primary_root = root.clone();
            }
            closure.unguarded_files.insert(root.clone());
            expanded_roots.insert((root.clone(), None));
            frontier.push(FrontierItem {
                path: root.clone(),
                unguarded: true,
                root_idx: None,
                min_root_line: None,
            });
        }
    }

    let mut depth = 0usize;
    while !frontier.is_empty() {
        let unique_paths: Vec<String> = {
            let mut seen = HashSet::new();
            frontier
                .iter()
                .filter(|item| seen.insert(item.path.as_str()))
                .map(|item| item.path.clone())
                .collect()
        };
        let batch = fetch_batch(&unique_paths).await?;
        for path in batch.unindexed {
            unindexed_set.insert(path);
        }
        let mut next_frontier: Vec<FrontierItem> = Vec::new();

        for item in &frontier {
            let Some(includes) = batch.includes.get(&item.path) else {
                continue;
            };
            for inc in includes {
                if inc.is_computed {
                    if unresolved_set.insert(UnresolvedInclude {
                        target: inc.target.clone(),
                        is_system: inc.is_system,
                        is_next: inc.is_next,
                        is_computed: true,
                    }) {
                        closure.computed_includes += 1;
                    }
                    continue;
                }

                if let Some(resolved) = resolve_include_path(
                    &inc.target,
                    inc.is_system,
                    inc.is_next,
                    &item.path,
                    item.root_idx,
                    search_paths,
                    &mut path_exists,
                ) {
                    let edge_unguarded = item.unguarded && !inc.is_guarded;
                    let edge_root_line = if edge_unguarded {
                        if item.path == closure.primary_root && item.min_root_line.is_none() {
                            (inc.line > 0).then_some(inc.line)
                        } else {
                            item.min_root_line
                        }
                    } else {
                        None
                    };

                    let newly_visited = !closure.files.contains(&resolved.path);
                    let newly_unguarded =
                        edge_unguarded && !closure.unguarded_files.contains(&resolved.path);
                    let newly_root_idx =
                        !expanded_roots.contains(&(resolved.path.clone(), resolved.root_idx));
                    let improved_root_line = edge_root_line.is_some_and(|line| {
                        closure
                            .unguarded_min_root_line
                            .get(&resolved.path)
                            .is_none_or(|&prev| line < prev)
                    });

                    if !newly_visited && !newly_unguarded && !newly_root_idx && !improved_root_line
                    {
                        continue;
                    }
                    if newly_visited
                        && (depth >= MAX_INCLUDE_DEPTH || closure.files.len() >= MAX_INCLUDE_FILES)
                    {
                        closure.truncated = true;
                        continue;
                    }
                    if newly_visited {
                        closure.files.insert(resolved.path.clone());
                    }
                    if newly_unguarded {
                        closure.unguarded_files.insert(resolved.path.clone());
                    }
                    if let Some(line) = edge_root_line {
                        closure
                            .unguarded_min_root_line
                            .entry(resolved.path.clone())
                            .and_modify(|prev| {
                                if line < *prev {
                                    *prev = line;
                                }
                            })
                            .or_insert(line);
                    }
                    expanded_roots.insert((resolved.path.clone(), resolved.root_idx));
                    next_frontier.push(FrontierItem {
                        path: resolved.path,
                        unguarded: edge_unguarded,
                        root_idx: resolved.root_idx,
                        min_root_line: edge_root_line,
                    });
                } else {
                    unresolved_set.insert(UnresolvedInclude {
                        target: inc.target.clone(),
                        is_system: inc.is_system,
                        is_next: inc.is_next,
                        is_computed: false,
                    });
                }
            }
        }

        frontier = next_frontier;
        depth += 1;
    }

    let mut unresolved: Vec<UnresolvedInclude> = unresolved_set.into_iter().collect();
    unresolved.sort();
    closure.unresolved = unresolved;
    let mut unindexed: Vec<String> = unindexed_set.into_iter().collect();
    unindexed.sort();
    closure.unindexed_files = unindexed;
    Ok(closure)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inc(
        file_path: &str,
        line: u32,
        target: &str,
        is_system: bool,
        is_next: bool,
        is_computed: bool,
        is_guarded: bool,
    ) -> FileInclude {
        FileInclude {
            file_path: file_path.to_string(),
            git_file_hash: "h".to_string(),
            line,
            target: target.to_string(),
            is_system,
            is_next,
            is_computed,
            is_guarded,
        }
    }

    async fn run_closure(
        roots: &[&str],
        search_paths: &IncludeSearchPaths,
        graph: &HashMap<&str, Vec<FileInclude>>,
    ) -> IncludeClosure {
        let root_strings: Vec<String> = roots.iter().map(|s| s.to_string()).collect();
        compute_include_closure_async(
            &root_strings,
            search_paths,
            |frontier| {
                let mut includes = HashMap::new();
                for path in frontier {
                    if let Some(list) = graph.get(path.as_str()) {
                        includes.insert(path.clone(), list.clone());
                    }
                }
                async move {
                    Ok(FileIncludesBatch {
                        includes,
                        unindexed: HashSet::new(),
                    })
                }
            },
            |p| graph.contains_key(p),
        )
        .await
        .unwrap()
    }

    #[test]
    fn normalizes_relative_paths_and_rejects_absolute_targets() {
        assert_eq!(
            normalize_rel_path("fs/xfs", "xfs_linux.h"),
            Some("fs/xfs/xfs_linux.h".to_string())
        );
        assert_eq!(
            normalize_rel_path("fs/xfs/libxfs", "../xfs.h"),
            Some("fs/xfs/xfs.h".to_string())
        );
        assert_eq!(
            normalize_rel_path("fs/xfs", "./sub//a.h"),
            Some("fs/xfs/sub/a.h".to_string())
        );
        assert_eq!(normalize_rel_path("fs", "../../etc/passwd"), None);
        assert_eq!(normalize_rel_path("fs", "/opt/sdk/config.h"), None);
        assert_eq!(normalize_rel_path("", "/etc/config.h"), None);
        assert_eq!(normalize_rel_path("fs", "C:\\sdk\\config.h"), None);
    }

    #[tokio::test]
    async fn default_c_profile_uses_only_relative_quoted_includes_and_rejects_absolute() {
        let graph: HashMap<&str, Vec<FileInclude>> = HashMap::from([
            (
                "src/app/main.c",
                vec![
                    inc("src/app/main.c", 1, "local.h", false, false, false, false),
                    inc("src/app/main.c", 2, "foo.h", false, false, false, false),
                    inc("src/app/main.c", 3, "lib/util.h", true, false, false, false),
                    inc(
                        "src/app/main.c",
                        4,
                        "/opt/sdk/config.h",
                        false,
                        false,
                        false,
                        false,
                    ),
                ],
            ),
            ("src/app/local.h", vec![]),
            ("foo.h", vec![]),
            ("include/lib/util.h", vec![]),
            ("opt/sdk/config.h", vec![]),
        ]);

        let closure =
            run_closure(&["src/app/main.c"], &IncludeSearchPaths::default(), &graph).await;
        assert!(!closure.is_complete());
        assert!(!closure.truncated);
        assert!(closure.contains("src/app/main.c"));
        assert!(closure.contains("src/app/local.h"));
        assert!(!closure.contains("foo.h"));
        assert!(!closure.contains("include/lib/util.h"));
        assert!(!closure.contains("opt/sdk/config.h"));
        assert_eq!(closure.unresolved.len(), 3);
    }

    #[tokio::test]
    async fn transitive_closure_tracks_unguarded_files_root_lines_and_computed_includes() {
        let graph: HashMap<&str, Vec<FileInclude>> = HashMap::from([
            (
                "fs/xfs/xfs_attr_item.c",
                vec![
                    inc(
                        "fs/xfs/xfs_attr_item.c",
                        2,
                        "xfs.h",
                        false,
                        false,
                        false,
                        false,
                    ),
                    inc(
                        "fs/xfs/xfs_attr_item.c",
                        5,
                        "opt.h",
                        false,
                        false,
                        false,
                        true,
                    ),
                    inc(
                        "fs/xfs/xfs_attr_item.c",
                        8,
                        "COMPUTED_HDR",
                        false,
                        false,
                        true,
                        false,
                    ),
                ],
            ),
            (
                "fs/xfs/xfs.h",
                vec![inc(
                    "fs/xfs/xfs.h",
                    1,
                    "xfs_linux.h",
                    false,
                    false,
                    false,
                    false,
                )],
            ),
            (
                "fs/xfs/xfs_linux.h",
                vec![inc(
                    "fs/xfs/xfs_linux.h",
                    1,
                    "xfs.h",
                    false,
                    false,
                    false,
                    false,
                )],
            ),
            ("fs/xfs/opt.h", vec![]),
        ]);

        let closure = run_closure(
            &["fs/xfs/xfs_attr_item.c"],
            &IncludeSearchPaths::default(),
            &graph,
        )
        .await;
        assert!(!closure.is_complete());
        assert_eq!(closure.computed_includes, 1);
        assert!(closure.contains("fs/xfs/xfs_linux.h"));
        assert!(closure.unguarded_files.contains("fs/xfs/xfs_linux.h"));
        assert_eq!(
            closure.unguarded_min_root_line.get("fs/xfs/xfs_linux.h"),
            Some(&2)
        );
        assert!(closure.contains("fs/xfs/opt.h"));
        assert!(!closure.unguarded_files.contains("fs/xfs/opt.h"));
        assert!(!closure.unguarded_min_root_line.contains_key("fs/xfs/opt.h"));
    }

    #[tokio::test]
    async fn include_next_resumes_after_finding_root_and_rejects_self_hit() {
        // `main.c` finds `inc/sub/w.h` via root 0 (`inc`), so `#include_next <target.h>`
        // must resume at root 1 (`inc/sub`), matching `inc/sub/target.h` before `after/target.h`.
        let graph: HashMap<&str, Vec<FileInclude>> = HashMap::from([
            (
                "main.c",
                vec![inc("main.c", 1, "sub/w.h", true, false, false, false)],
            ),
            (
                "inc/sub/w.h",
                vec![inc("inc/sub/w.h", 1, "target.h", true, true, false, false)],
            ),
            ("inc/sub/target.h", vec![]),
            ("after/target.h", vec![]),
            // Direct header root: longest-prefix fallback matches `include/uapi` and rejects self-hit.
            (
                "include/uapi/linux/x.h",
                vec![inc(
                    "include/uapi/linux/x.h",
                    1,
                    "linux/x.h",
                    true,
                    true,
                    false,
                    false,
                )],
            ),
        ]);

        let overlapping = IncludeSearchPaths::with_roots(["inc", "inc/sub", "after"]);
        let closure = run_closure(&["main.c"], &overlapping, &graph).await;
        assert!(closure.is_complete(), "{closure:?}");
        assert!(closure.contains("inc/sub/w.h"));
        assert!(
            closure.contains("inc/sub/target.h"),
            "expected #include_next to resume at root 1 (inc/sub), got {:?}",
            closure.files
        );
        assert!(!closure.contains("after/target.h"));

        let linux_only = IncludeSearchPaths::linux_kernel(Some("x86"));
        let uapi_no_next = run_closure(&["include/uapi/linux/x.h"], &linux_only, &graph).await;
        assert_eq!(uapi_no_next.files.len(), 1);
        assert!(!uapi_no_next.is_complete());
        assert!(uapi_no_next
            .unresolved
            .iter()
            .any(|u| u.target == "linux/x.h" && u.is_next));
    }
}
