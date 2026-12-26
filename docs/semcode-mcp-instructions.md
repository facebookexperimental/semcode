Use Semcode for git-aware exploration of an indexed codebase:
- Code lookup & search: functions, macros, types, data accesses, file surveys,
  diff symbols, and regex search.
- Call graphs: callers, callees, call chains (functions and function-like
  macros), and function-pointer callbacks.
- Git history: search commits by message, diff, symbols, paths, or
  reachability; compare branches.

Cross-tool guidance:
- Revisions: code lookup tools and `grep_functions` default to HEAD and accept
  `git_sha` or `branch` (`branch` takes precedence). `find_commit` takes
  `git_ref` or `git_range` (mutually exclusive). It also accepts
  `reachable_sha`, which filters the results or selects all indexed commits
  reachable from that sha (useful for finding cherry-picked backports).
- Regex & pattern arrays: regexes for names, commits, and symbols are
  case-insensitive (no `(?i)` needed). `regex_patterns` and commit
  `symbol_patterns` are AND'd within the array; all other `*_patterns`
  are OR'd within an array and AND'd across fields.
- Architecture scope: `find_callers`, `find_calls`, `find_callchain`, and
  `find_data_accesses` accept `scope: {"arch": "<arch>"}` to disambiguate
  per-architecture definitions; other tools refuse `scope`, as do unsupported
  axes or absent architectures.
- Overloads: `find_callers`, `find_calls` and `find_callchain` answer about one
  definition. Ask for another as `name@file:line`; the answer lists them.
- Pagination & limits: commit searches take a 1-based `page` of 50
  rendered lines (omit for full results). Booleans
  default to `false`; `limit: 0` means unlimited, except where a tool declares
  a maximum, which rejects `0`.
- Concurrency & index state: concurrent tool calls are bounded (retry on
  `-32001` busy errors). `indexing_status` reports background indexing progress.
