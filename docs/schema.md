# Semcode Database Schema

This document describes the LanceDB database schema used by semcode for storing and querying C/C++ code analysis results.

## Overview

Semcode uses LanceDB (Apache Arrow-based columnar database) with several key architectural features:

- **Content Deduplication**: Large content (function bodies, type definitions, macro definitions) is stored once in sharded content tables, referenced by Blake3 hex hashes
- **Content Sharding**: Content is distributed across 16 shard tables (content_0 through content_15) for optimal performance
- **Embedded Relationships**: Call relationships and type dependencies are stored as JSON arrays within each entity's record
- **Git Integration**: Git SHA-based tracking for incremental processing and multi-version support
- **Symbol Lookup Cache**: Fast symbol→filename mapping table optimizes git-aware queries
- **Hex String Storage**: All hashes are stored as hex strings for better compatibility and debuggability

## Database Technology

- **Database Engine**: LanceDB (Apache Arrow-based columnar database)
- **Vector Embeddings**: 256-dimensional float32 vectors for semantic search
- **Hash Algorithms**:
  - SHA-1 for git file content tracking (stored as hex strings)
  - Blake3 for content deduplication (faster, better collision resistance, stored as hex strings)
- **Schema Format**: Apache Arrow schemas with strongly-typed columns
- **Content Sharding**: 16-way sharding based on Blake3 hash prefix

## Database Tables

The database consists of the following tables:

1. **functions** - Function definitions, declarations, and function-like macros with embedded call and type relationships
2. **types** - Struct, union, and enum definitions with embedded type dependencies
3. **vectors** - CodeBERT embeddings for semantic search of functions and types
4. **commit_vectors** - Embeddings for git commit messages and diffs
5. **processed_files** - Tracks processed files for incremental indexing
6. **symbol_filename** - Fast lookup cache mapping symbols to file paths
7. **git_commits** - Git commit metadata with unified diffs and changed symbols
8. **lore** - Lore.kernel.org email archive with FTS indices for fast searching
9. **lore_vectors** - Vector embeddings for semantic search of lore emails
10. **indexed_branches** - Tracks which git branches have been indexed with their tip commits
11. **content_0 through content_15** - Deduplicated content storage (16 shards)
12. **dispatch_sites** - Calls that go through a value rather than naming a function
13. **data_accesses** - Data accesses on structs with how each is touched
14. **registrations** - Functions installed in a struct member
15. **unresolved_edges** - Edges that cannot be recorded, and where to look
16. **file_includes** - Per-file `#include` / `#include_next` directives extracted from C/C++ files
17. **base_classes** - Each class's direct bases, as written
18. **schema_meta** - What wrote the index
19. **type_references** - Reverse lookup from a referenced type name to functions and type definitions

## Table Schemas

### 1. functions

Stores analyzed C/C++ function definitions, declarations, and function-like macros with content deduplication.

**Note:** Function-like macros are stored in this table with empty `return_type` and untyped parameters (empty `type_name` in ParameterInfo).

**Schema:**
```
name                (Utf8, NOT NULL)     - Function name
file_path           (Utf8, NOT NULL)     - Source file path
git_file_hash       (Utf8, NOT NULL)     - SHA-1 hash of file content as hex string
line_start          (Int64, NOT NULL)    - Starting line number
line_end            (Int64, NOT NULL)    - Ending line number
return_type         (Utf8, NOT NULL)     - Function return type
parameters          (Utf8, NOT NULL)     - JSON-encoded parameter list
body_hash           (Utf8, nullable)     - Blake3 hash referencing content table as hex string (nullable for empty bodies)
calls               (Utf8, nullable)     - JSON array mixing plain callee spellings and tagged edges carrying the enclosing scope, or for Python a proven receiver type; a same-file construction adds its `__init__` edge beside the bare class name
                                   (`"get"`, `{"call":"get","owner":"ns::Box"}`)
types               (Utf8, nullable)     - JSON array of type names used by this function
guard               (Utf8, NOT NULL)     - Preprocessor arm holding the definition, "" at file scope
qualifier           (Utf8, NOT NULL)     - Owning entity (`module::Type` for a Rust method), "" where the name stands alone
is_static           (Boolean, NOT NULL)  - True for C/C++ internal-linkage functions (file-scope `static` or C++ anonymous namespace; note: preprocessor-hidden `STATIC` macros are not expanded)
is_virtual          (Boolean, nullable)  - Set where a C++ declaration spells the method virtual; in C# also for `abstract`, `override` and the members of an interface
method_qualifiers   (Utf8, nullable)     - The method's trailing cv and ref qualifiers (`const`, `volatile`, `&`, `&&`), canonicalised; `""` where a C++ method spells none, null where the row is not a C++ method or predates the column
```

The `functions` merge key is `(name, file_path, git_file_hash, guard, qualifier, line_start)`.
Two definitions at different lines never merge; a declaration folds into its same-key definition.
Overloads sharing one line collapse to one row: the line is the only discriminator the
key keeps until a signature column separates them.

**Content Storage:**
- Function bodies are stored in sharded content tables (content_0 through content_15), referenced by `body_hash`
- Empty function bodies (declarations) have null `body_hash`
- Content deduplication: identical function bodies share the same Blake3 hash
- Shard selection based on first hex character of Blake3 hash

**Rust Struct:** `FunctionInfo`
- Parameters are stored as JSON-encoded `Vec<ParameterInfo>`
- Each parameter includes: name, type_name, optional type_file_path, optional type_git_file_hash
- The `body` field in the struct is resolved from the appropriate content shard during queries

**Indices:**
- BTree on `name` (exact lookups)
- BTree on `git_file_hash` (content-based lookups)
- BTree on `file_path` (file-based queries)
- BTree on `body_hash` (content reference lookups)
- BTree on `calls` (function call relationship queries)
- BTree on `types` (type relationship queries)
- BTree on `line_start` (line-based queries and sorting)
- BTree on `line_end` (range-based queries)
- Composite on `(name, git_file_hash)` (duplicate checking)

### 2. types

Stores struct, union, enum, and typedef definitions with content deduplication and embedded type dependency data.

**Schema:**
```
name                (Utf8, NOT NULL)     - Type name
file_path           (Utf8, NOT NULL)     - Source file path
git_file_hash       (Utf8, NOT NULL)     - SHA-1 hash of file content as hex string
line                (Int64, NOT NULL)    - Line number where type is defined
kind                (Utf8, NOT NULL)     - Type kind: "struct", "union", "enum", "typedef" (a C++
                                           `using X = ...;` alias is a "typedef" too); in C#
                                           also "class", "record", "interface", "delegate"
size                (Int64, nullable)    - Size in bytes (if available)
fields              (Utf8, NOT NULL)     - JSON string of field/member information
definition_hash     (Utf8, nullable)     - Blake3 hash referencing content table as hex string (nullable for empty definitions)
types               (Utf8, nullable)     - JSON array of type names referenced by this type
qualifier           (Utf8, NOT NULL)     - Owning entity (`ns` for `ns::Box`), "" where nothing owns the type
```

The `types` merge key is `(name, kind, file_path, git_file_hash, qualifier)`.
A method's `functions.qualifier` joins as `types.qualifier` plus the separator
plus `types.name` (`::` for Rust/C++/C#, `.` for Python/Zig).

A C# owner carries no type parameters, and the key holds no arity: the
parts of a partial type in one file, and `Result` beside `Result<T>`, are
one row with the members and the text of each. The text has `{ ... }` for
the body of a member, which is in the row of that member.

**Content Storage:**
- Type definitions are stored in sharded content tables, referenced by `definition_hash`
- Empty definitions have null `definition_hash`
- Content deduplication: identical type definitions share the same Blake3 hash
- Shard selection based on first hex character of Blake3 hash

**Example JSON columns:**
```json
// fields column (for struct/union)
[
  {"name": "id", "type_name": "int", "offset": null},
  {"name": "name", "type_name": "char *", "offset": null},
  {"name": "next", "type_name": "struct node *", "offset": null}
]

// types column
["struct node", "size_t"]
```

**Indices:**
- BTree on `name` (fast type name lookups)
- BTree on `git_file_hash` (content-based lookups)
- BTree on `kind` (query by type kind)
- BTree on `file_path` (file-based queries)
- BTree on `definition_hash` (content reference lookups)
- Composite on `(name, kind, git_file_hash)` (duplicate checking)

### 3. vectors

Stores CodeBERT embeddings for semantic search functionality.

**Schema:**
```
content_hash        (Utf8, NOT NULL)                         - Blake3 hash of content as hex string
vector              (FixedSizeList[Float32, 256], NOT NULL)  - CodeBERT embedding vector
```

**Notes:**
- Vectors are linked to content via `content_hash` (Blake3 hash of the content)
- Enables semantic search across functions and types
- Vector generation is optional and controlled by the `--vectors` flag
- Vector dimension is configurable (currently 256)

**Indices:**
- BTree on `content_hash` (content hash lookups)
- IVF-PQ vector index on `vector` column (for fast approximate nearest neighbor search)
  - Uses cosine distance for similarity matching
  - Dynamically configured partitions based on dataset size
  - Optimized for semantic code search with 8 sub-vectors and 8-bit quantization

### 4. processed_files

Tracks which files have been processed for incremental indexing.

**Schema:**
```
file                (Utf8, NOT NULL)     - File path
git_sha             (Utf8, nullable)     - Git commit SHA as hex string (for incremental processing)
git_file_sha        (Utf8, NOT NULL)     - SHA-1 hash of specific file content as hex string
extractor_version   (Utf8, nullable)     - Version of the language that read the file
```

**Notes:**
- Enables incremental processing by tracking which files have been analyzed
- `git_sha` tracks the commit context for git-range based indexing
- `git_file_sha` provides content-based deduplication
- `extractor_version` decides whether the file has to be read again: unchanged
  content is skipped only when the extractor that read it is the one running
  now. It names the language that read the file, so a tree-sitter bump
  re-reads only its language. A `.h` file, whose text picks C or C++, names
  both grammars and the revision of that rule (`...+h.N`), so a bump to
  either grammar or to the rule re-reads every header; when an index reads
  every header as C++, a header names C++.
  Absent on rows written before the column existed, which is why such a
  table is recreated rather than migrated in place

**Indices:**
- BTree on `file` (fast file lookups)
- BTree on `git_sha` (commit-based queries)
- BTree on `git_file_sha` (content-based deduplication)
- Composite on `(file, git_sha)` (efficient file + git_sha lookups)

### 5. symbol_filename

Fast lookup cache mapping symbol names to file paths. Optimizes git-aware queries by avoiding full table scans.

**Schema:**
```
symbol              (Utf8, NOT NULL)     - Symbol name (function, type, or typedef)
filename            (Utf8, NOT NULL)     - File path where symbol is defined
```

**Purpose:**
- Acts as an index cache for the question "which files contain symbol X?"
- Dramatically speeds up git-aware lookups by providing candidate file paths without scanning entity tables
- Populated automatically during indexing for all functions, types, and typedefs
- Duplicate symbol-filename pairs are automatically deduplicated using composite key

**Performance Benefits:**
- Converts O(n) full table scans into O(log n) indexed lookups
- Essential for large codebases with millions of functions
- Enables efficient 3-step git-aware lookup pattern:
  1. Query symbol_filename cache → Get candidate file paths
  2. Resolve git hashes → Convert file paths to blob hashes at target commit
  3. Targeted entity lookup → Query only specific file/hash combinations

**Indices:**
- BTree on `symbol` (fast symbol name lookups)
- BTree on `filename` (file-based lookups)
- Composite on `(symbol, filename)` (fast deduplication)

### 6. commit_vectors

Stores embeddings for git commit messages and diffs, enabling semantic search across commits.

**Schema:**
```
git_commit_sha      (Utf8, NOT NULL)                         - Git commit SHA
vector              (FixedSizeList[Float32, 256], NOT NULL)  - Embedding vector for commit
```

**Notes:**
- Vectors generated from commit subject, message, and diff content
- Enables semantic search to find commits related to a concept or change pattern
- Vector dimension: 256 (matching function vectors for consistency)
- Generation is optional and controlled by indexing flags

**Indices:**
- BTree on `git_commit_sha` (fast commit lookups)
- IVF-PQ vector index on `vector` column (for approximate nearest neighbor search)

### 7. git_commits

Stores git commit metadata including unified diffs and symbols changed in each commit. Enables commit-level analysis and tracking code evolution across git history.

**Schema:**
```
git_sha             (Utf8, NOT NULL)     - Git commit SHA
parent_sha          (Utf8, NOT NULL)     - Parent commit SHAs (JSON array)
author              (Utf8, NOT NULL)     - Author name and email
subject             (Utf8, NOT NULL)     - Single line commit title
message             (Utf8, NOT NULL)     - Full commit message
tags                (Utf8, NOT NULL)     - JSON object of tags (Signed-off-by, Reviewed-by, etc.)
diff                (Utf8, NOT NULL)     - Full unified diff with enhanced hunk headers
symbols             (Utf8, NOT NULL)     - JSON array of changed symbols (functions, types, macros)
files               (Utf8, NOT NULL)     - JSON array of changed file paths
```

**Symbol Extraction:**
- Walk-back algorithm identifies changed functions, types, and macros from diff hunks
- Analyzes both additions (+) and deletions (-) for comprehensive symbol coverage
- Fast O(modified_lines × 50) performance using Tree-sitter parser
- Enhanced git-style hunk headers include symbol context: `@@ ... @@ symbol_name`

**Tag Parsing:**
Structured metadata extracted from commit messages including:
- Signed-off-by
- Reviewed-by
- Tested-by
- Acked-by
- Reported-by
- Fixes
- Cc
- And other common git trailer tags

**Example JSON columns:**
```json
// parent_sha column (single parent)
["abc123def456..."]

// parent_sha column (merge commit with multiple parents)
["abc123def456...", "789012fed321..."]

// symbols column
["mm_fault_error()", "struct vm_area_struct", "handle_mm_fault()"]

// files column
["mm/memory.c", "include/linux/mm.h"]

// tags column
{
  "Signed-off-by": ["John Doe <john@example.com>"],
  "Reviewed-by": ["Jane Smith <jane@example.com>"],
  "Fixes": ["a1b2c3d4 (\"Fix memory leak in handler\")"]
}
```

**Indices:**
- BTree on `git_sha` (fast commit lookups)
- BTree on `parent_sha` (parent commit lookups and history traversal)
- BTree on `author` (author-based queries)
- BTree on `subject` (subject searches)

**Use Cases:**
- Commit history analysis and evolution tracking
- Find commits that modified specific functions or types
- Analyze code review patterns via tags
- Track file change history
- Git history search with semantic or regex filters
- Review assistance and code archaeology

---

### 8. lore

Stores lore.kernel.org email archives for searching kernel development discussions, patches, and reviews.

**Schema:**
```
git_commit_sha      (Utf8, NOT NULL)     - Git commit SHA from lore repository
from                (Utf8, NOT NULL)     - Sender email address
date                (Utf8, NOT NULL)     - ISO 8601 timestamp
message_id          (Utf8, NOT NULL)     - Unique Message-ID (primary key)
in_reply_to         (Utf8, nullable)     - Message-ID of parent email
subject             (Utf8, NOT NULL)     - Email subject line
references          (Utf8, nullable)     - Space-separated Message-IDs of thread ancestors
recipients          (Utf8, NOT NULL)     - Comma-separated To/Cc recipients
body                (Utf8, NOT NULL)     - Email body content
symbols             (Utf8, NOT NULL)     - JSON array of symbols found in patches/diffs
```

**Indices:**
- BTree on `message_id` (unique lookups, primary key)
- BTree on `from` (exact sender lookups)
- BTree on `subject` (exact subject lookups)
- BTree on `date` (chronological queries)
- BTree on `in_reply_to` (threading queries)
- BTree on `references` (threading queries)
- **FTS (Full Text Search) on `from`** - Fast keyword search on sender
- **FTS on `subject`** - Fast keyword search on subject lines
- **FTS on `body`** - Fast keyword search on email bodies
- **FTS on `recipients`** - Fast keyword search on recipients
- **FTS on `symbols`** - Fast keyword search on symbols mentioned in patches

**Search Performance:**
All lore searches use a two-phase **FTS + regex post-filtering** approach:
1. FTS phase: Fast keyword extraction and inverted index lookup returns superset
2. Regex phase: Precise pattern matching on small FTS result set in memory

This provides both speed (FTS indices) and precision (full regex support).

**Threading Support:**
Emails are linked via `in_reply_to` and `references` fields for thread reconstruction.

---

### 9. lore_vectors

Stores 256-dimensional vector embeddings for semantic search of lore emails.

**Schema:**
```
message_id          (Utf8, NOT NULL)     - Email Message-ID (links to lore table)
vector              (FixedSizeList[Float32, 256], NOT NULL) - Semantic embedding
```

**Vector Generation:**
Embeddings combine from, subject, recipients, and body into a single representation for similarity search.

**Index:**
- IVF-PQ vector index for fast approximate nearest neighbor search


### 10. indexed_branches

Tracks which git branches have been indexed, enabling multi-branch support and efficient incremental indexing across branches.

**Schema:**
```
branch_name         (Utf8, NOT NULL)     - Branch name (e.g., "main", "origin/develop")
tip_commit          (Utf8, NOT NULL)     - Commit SHA at the tip when indexed (40-char hex)
indexed_at          (Int64, NOT NULL)    - Unix timestamp of when branch was last indexed
remote              (Utf8, nullable)     - Remote name if tracking branch (e.g., "origin")
```

**Purpose:**
- Tracks which branches have been indexed and at which commit
- Enables efficient multi-branch indexing by skipping already-current branches
- Supports both local branches (e.g., "main") and remote-tracking branches (e.g., "origin/develop")
- Stores indexing timestamp for freshness tracking

**Use Cases:**
- Multi-branch indexing: `semcode-index --branches main,develop,feature-x`
- Branch update detection: Skip branches already indexed at current tip
- Query scoping: Limit queries to specific branch context
- Branch cleanup: Remove data for deleted branches

**Indices:**
- BTree on `branch_name` (primary lookup by branch name)
- BTree on `tip_commit` (find branches at specific commits)
- BTree on `remote` (filter by remote)

---

### 11. content_0 through content_15 (Content Shards)

Stores deduplicated content referenced by other tables, distributed across 16 shard tables for optimal performance.

**Schema (each shard):**
```
blake3_hash         (Utf8, NOT NULL)     - Blake3 hash of content as hex string (primary key)
content             (Utf8, NOT NULL)     - The actual content (function bodies, definitions, expansions)
```

**Content Sharding:**
- Content is distributed across 16 shard tables based on the first hex character of Blake3 hash
- Shard selection: `shard_number = first_hex_char % 16`
- Each shard operates independently for maximum parallelism
- Blake3 hashing provides fast, collision-resistant content deduplication
- Other tables reference content via `blake3_hash` foreign keys
- Significantly reduces storage size for codebases with repeated patterns

**Shard Distribution:**
- **content_0**: Blake3 hashes starting with 0
- **content_1**: Blake3 hashes starting with 1
- **...**: (continuing pattern)
- **content_15**: Blake3 hashes starting with f (and wrapping from higher hex digits)

**Indices (per shard):**
- BTree on `blake3_hash` (primary key for deduplication and fast lookups)
- BTree on `content` (text searches and pattern matching)

### 12. dispatch_sites

Calls that dispatch through a value rather than naming a function:
`ops->read(...)`, `(*fp)(...)`, a candidate named by an indirect-call macro.
A site records what the containing file proves and nothing more; the
candidates come from joining it against `registrations` at query time.

**Schema:**
```
caller_name         (Utf8, NOT NULL)     - Function containing the site, empty when there is none
file_path           (Utf8, NOT NULL)     - File containing the site
git_file_hash       (Utf8, NOT NULL)     - Content hash of that file
byte_start          (Int64, NOT NULL)    - Byte offset of the site within the file
line                (Int64, NOT NULL)    - Line of the site
member              (Utf8, NOT NULL)     - Member dispatched through, empty for a plain pointer call
receiver_expr       (Utf8, nullable)     - Receiver as written
receiver_type       (Utf8, nullable)     - Type of the receiver, when the file declares it
receiver_bound      (Utf8, nullable)     - Bound of a receiver typed as a generic
                                           parameter. Set beside the type, or alone
                                           for `impl`/`dyn` parameters
receiver_base_type  (Utf8, nullable)     - For `base->field->m()`, the type of the base
receiver_field      (Utf8, nullable)     - For `base->field->m()`, the field read from it
arity               (Int64, nullable)    - How many arguments the call passes
arg_types           (Utf8, nullable)     - JSON array of the type of each argument, where proven
receiver_form       (Utf8, nullable)     - How the receiver is declared: `object` or `indirect`
kind                (Utf8, NOT NULL)     - member_arrow, member_dot, pointer_param, pointer_local,
                                           pointer_deref, macro_declared, module_bare,
                                           method_group (C#: named, not called)
target              (Utf8, NOT NULL)     - A target the site names itself, empty otherwise;
                                           for file-scope Python rows the S5 proof kind
                                           (`file:class`, `file:def`, `file:from`, `file:module`):
                                           the `file:` prefix is no identifier in any indexed
                                           language, so the target join never mistakes a
                                           marker for a function named `class`, `def`,
                                           `from`, or `module`
```

**Notes:**
- `receiver_base_type` and `receiver_field` are set together, and only when
  the receiver is one field step from a declared name. Resolution turns the
  pair into a receiver type against the `types` table, which is a cross-file
  lookup and so cannot happen while parsing
- A site is keyed by `(file_path, git_file_hash, byte_start, target)`, so
  re-indexing unchanged content merges rather than duplicates
- Python member calls whose receiver the file proves never reach this
  table: they file as tagged call edges against the proven owner
  instead. Anything unproven stays a
  row here, with `receiver_type` empty. `self` and `cls` prove the
  enclosing class; annotations, constructor writes, same-file
  constructions, and clean module bindings prove the rest — a
  constructor copies a module-proven name the same way a reader does;
  any rebinding the timeline cannot order unproves again. Owners
  proven from same-file classes record qualified, so the edge
  meets its definition; as-written spellings bridge at query
  time on the dot boundary below, which can meet more than one
  definition when two classes share the bare name
- Python imports bind what Python binds: `import a.b` binds `a` to
  the top module and remembers every spelled path; an alias binds
  the full submodule; a from-import binds its leaf to the dotted
  source and never its module. A plain receiver reads as its
  module binding; a dotted receiver proves one spelled step, and a
  from-bound head takes one forgiven step. Relative imports and
  stars prove nothing. Measured over the same stdlib: 23,222 added
  tagged triples, zero removed; dispatch rows fall 82,812 to
  59,598 as they resolve. A 70-row stratified sample (44
  from-shaped) holds zero wrong owners. Dispatch rows whose
  receiver type is a `module:` path stay unjoined at query time
  today — stripping the prefix in the join is follow-up work, as
  are relative imports (255 files hold 6,136 unknown rows) and
  re-export chains past one level
- A Python owner path matches a stored qualifier on a dot boundary
  both ways: `Helper` finds `pkg.mod.Helper` and back, while
  `other.Helper` finds neither
- Four counted exposure shapes, each matched statically over CPython
  3.12's stdlib (1,866 files, 61,767 functions), so each count bounds
  exposure, not confirmed misproofs — and each is now covered by a
  mechanism with a pin. A factory head read in a loop body and
  rebound by a later body statement, with no straight-line binding
  in the function: 257 reads in 92 functions; the head kill lands
  before the walk, so the read stays unknown. A member-call
  receiver whose in-function binding reads a loop-rebound name,
  where no kill touches the receiver itself: 173 sites in 84
  functions; head events land before the walk and the timeline
  kill shadows the copy. Rebindings through the loop target: 24
  reads in 15 functions; the target stamps unknown, so the head
  kill shadows. Nonlocal-derived copies: 4 sites in 4 functions;
  the kills land before the walks, so copies see them
- A parameter annotation names the class visible where the function
  is defined, not a same-named class defined inside it: each
  annotated parameter resolves its own annotation at the definition
  and stores the qualified name, so copies and reads keep it. An
  assigned value still overwrites its annotation. Body annotations
  never seed parameters — a bare `x: C` binds nothing — but the
  first parameter still names its class without one: `self`, and a
  classmethod's first parameter however spelled. No stdlib function
  has the shadowing shape
- A closure's captured name is proven only where every value it can
  hold agrees: a nested function that can run before the enclosing
  state is final — called or decorated in the body, passed to
  another call, aliased through any length of chain, escaped early
  through return or yield, or merely mentioned before the last
  write through a store, a container, or an argument — reads the
  definition-time state beside every later write, and stays unknown
  where they differ. Only a closure with no invocation, no early
  escape, and no early mention reads the final state. A decorated
  definition counts as a mention at its own definition byte — the
  decorator runs then — and so does a method, which runs whenever
  its instance does. The mention
  gate compares against the last write counting classes: a class
  rebinds the name the way an assignment does. Direct reads
  share the copy resolver, so `x.m()` and `y = x; y.m()` agree: a
  proven copy consults a straight class past its winning write,
  while a shadowed copy stays unknown. A
  class defined after the nested function takes the name where
  every escape follows it and races earlier ones, unless a kill
  after its definition unproves it; a class in a loop
  body proves only where the scope binds the name no other way
- A `return` before a constructor write skips it on some path, so
  the attribute stays unproven; a `raise` needs no such exit, since
  raising paths never complete. A `with` body runs in order when it
  runs, so reads inside it keep the writes above them, but it may
  never run at all, so every name it binds — and every class it
  defines — dies at its end for
  later reads. A `return` in a `finally` still loses the write
  after it: ordering `finally` against early exits stays a stated
  precision gap
- A class defined in a loop body constructs each trip where the
  scope binds its name no other way: a stamped binding vetoes, and
  so does a killing event before the definition, since a loop-head
  kill stands for writes the next iteration makes. A name the loop
  binds by value dies at the head; a class over nothing but a
  module global still runs each trip, so in-loop reads prove while
  an exit kill unproves reads past the loop — escaping closures
  included. A loop-else clause runs after the trips the way code
  past the loop does, so it carries the same kill where it starts.
  An explicit `global` on the name changes nothing: the class still
  rebinds the module every trip. A class over a declared name needs
  no poison: it binds the function scope, never the module. Every
  definition records, and the winner is picked per read window, so
  reads between redefinitions see the earlier one. An unbound name
  with a straight class in its scope proves where the class holds
  at the read — even where the class opens the body; a kill past
  its definition unproves it with the module fallback, unless the
  scope defines the name as a class but none holds, where the
  module must not answer either. A straight-line class takes
  its name over whatever it held, in a function and at module
  level; a conditional one keeps the name unknown instead of
  proving. A module-level class body binds against the module
  bindings as they stand at its definition, since the body runs
  then; a class nested in a function reads the function's locals
  at its definition, and a function-local name shadows the module
  everywhere in the function. A `global` in a class body routes
  only that body's reads to the module: the declaration alone
  rebinds nothing, so the module proof stands unless the body
  writes the name. A name the function declares for another scope
  never proves through a straight-line class, though a loop class
  stays with the loop gate. A decorated module class rebinds its
  name the way a plain
  one does. A loop-bodied class over an otherwise-bound name kills
  it; over nothing it proves, the way a straight-line one does.
  A kill-blocked but otherwise unproven name still constructs
  through the site resolver, but only a recorded class files the
  edge: an annotation alias proves nothing to construct
- A class-body assignment proves what its value proves; an
  unproven value with an annotation is governed by it, an unproven
  value alone clears the proof, and a bare annotation proves
  nothing — the instance never gains the attribute — unless the
  class inherits `NamedTuple` or is a dataclass without an explicit
  `__init__`, whose bare annotations declare fields the instance
  always carries. Names resolve through the
  class namespace the way the runtime does: a `global` reads the
  module, a `nonlocal` reads the enclosing function, an earlier
  class-local write proves, and a later one shadows the function
  so only the module still answers; anything else reads the
  enclosing function where it binds the name, else the module. A
  same-scope class definition and an outer-scope binding stop the
  lookup with unknown instead of reading the module. A bare module
  annotation likewise never clobbers a bound value
- Names bound by a comprehension or a lambda read the outer
  binding even where the inner name shadows it: span-bounded
  shadowing needs range-aware resolution, which the timeline
  does not do
- A loop-bodied class sees only its own scope's bindings and the
  module globals when deciding whether its name binds elsewhere:
  a parameter or a `nonlocal` write in an enclosing function is
  invisible, so the class proves where it should stay unknown.
  Zero stdlib functions have either shape. A decorated class that
  returns something other than its class keeps the class name:
  opaque decorators are invisible to the module rebinding rule.
  A `nonlocal` write with no local write voting against it leaves
  a unanimous proof standing: the set rule never sees the timeless
  kill. A `global`-declared straight class with no intervening call
  stays unknown though the class would prove: a call-aware rule is
  future work. An outer function's local stays unknown through a
  nested class body though the value would prove. A same-trip write
  after the read still kills it: the head kill cannot order them. A
  name bound by a `for` target, an augmented assignment, or a `del`
  in a class body still reads the function for earlier reads, and a
  `with...as`, `except...as`, or walrus write through a body-level
  `global` never reaches the module poison. TypedDict bare fields
  stay unproven; only `NamedTuple` and dataclasses fill. Dynamic invocation
  without a name mention (`getattr`, `eval`) is invisible to the
  mention gate the same way: containment reasoning assumes every
  early invocation path spells the closure's name. An awaited or
  otherwise dunder-invoked value may run a closure the site never
  spells: implicit dunder calls through another name escape the
  gate too

**Indices:**
- BTree on `member`, `target` and `caller_name`

**C#** files every call that names an owner here, including the calls a
type makes to its own methods: a caller is then a file and a line, where an
edge would give a bare name that many types share.

- `receiver_type` is the owner path with `::` and without type arguments.
  It comes from what the file states: the declared type of a field,
  property, parameter or local, `new T()`, a cast, `as`, `is T x`, a
  `foreach` over a typed array or standard collection, a `where T : X`
  constraint, or what a member, a call, an index or an `await` on such a
  value yields where the file declares it. `F()` and
  `this.F()` have the enclosing type. `new T(...)`, `: base(...)` and
  `: this(...)` are calls of the member `T` of `T`
- What a file cannot finish is stored as `receiver_base_type` and
  `receiver_field` and finished at query time from the types in the index.
  `order.Customer` is the type of `order` and `Customer`. A path that opens
  with a name the file does not explain is stored with the enclosing type,
  behind `?` where the name may be a member that a base or another part of
  the type declares, and behind `:` where it can only be a type
  (`:Context.Current`). C#'s order is followed: a member of any part of the
  type or of a base in the index, then a type and its members. A member
  inherited from a type outside the index is not seen by this rule
- A type name is stored as written. Where the tree has several types of
  that name, it means the one in the nearest namespace around the code.
  Where none encloses it a `using` decides, which is not recorded: the
  receiver then counts as unknown. A type outside the index is told apart
  from one of the same name inside it only when it is written with its
  namespace
- The steps in `receiver_field` are joined with `.`: a member by its name,
  a call as `Load()`, and `[]`, `[i]` and `await` for what an element, an
  index and an awaited task are. Standard collections and tasks are known
  by name; no other type outside the index is
- A receiver nothing states (`var x = Get();`, a lambda parameter without
  a type) joins no definition. `callers` counts these beside its answer
  and shows where they are
- `kind` is "method_group" where a method is named and not called: a
  handler (`timer.Done += OnDone`) or an argument (`items.ForEach(Add)`).
  `callers` lists these apart from the calls
- An overload is told by the count of arguments. A parameter with a
  default may be left out, `params` takes any number, and an extension
  method is given one less than it declares. Overloads that all fit are
  one answer: which of them runs is not decided
- A call reaches the method of the receiver's type, else of the nearest
  base that has it, and where that one is virtual or an interface's, the
  methods of every type below that can stand in for it (`base_classes`).
  `base.F()` and `Type.F()` reach what they name. A library type written as
  a base is matched by its name; how library types derive from each other
  is not known, so a call on one that may reach an `override` in the tree
  is shown as undecided
- An extension method (`this T` first in `parameters`) is reached by a call
  on the type it names. A call on another type is shown as undecided,
  since conversions are not in the source
- A property, indexer or event with code of its own is a row in
  `functions` (`Title`, `this[]`), and so is an operator (`operator+`):
  the calls it makes have it as caller. Reads, writes and event raises of
  one are not recorded, and `callers` says so
- A call in an initializer has an empty `caller_name`
- Not recorded: uses of an operator, attributes, reflection, `dynamic`
- Every arm of an `#if` is read, not only the first, and `guard` holds the
  arm's condition as it does for C

### 13. data_accesses

Every recorded access of named data: `s->tag`, with how it is
touched (read, written, address-taken) and what the containing
file proves about the receiver. Owning structs are not stored:
a name alone does not name its struct, so resolution joins
`container_type` against the `types` table at query time, the
dispatch-sites pattern.

**Coverage:** member access with a receiver in every language: C/C++
`field_expression` outside `sizeof`, Rust `field_expression` outside
method heads and tuple positions, Zig `field_expression` outside type
positions, Python `attribute`. A call through a member reads it in C,
C++, and Zig — `c->run(1)` files `run` as a read, since a call
through a function-pointer field is indistinguishable from a method
call. Rust and Python file no call-head rows: the method belongs to
the call chain. A decorator's top expression is applied as a call the
same way, and an annotation names a type, not data, so both file
nothing in Python.

**Schema:**
```
caller_name         (Utf8, NOT NULL)     - Function containing the access, empty when there is none
file_path           (Utf8, NOT NULL)     - File containing the access
git_file_hash       (Utf8, NOT NULL)     - Content hash of that file
byte_start          (Int64, NOT NULL)    - Byte offset of the accessed name within the file
line                (Int64, NOT NULL)    - Line of the access
name                (Utf8, NOT NULL)     - Name of the data accessed
container_type      (Utf8, nullable)     - Type of the receiver, when the file declares it
container_base_type (Utf8, nullable)     - For `base->field->x`, the type of the base
container_field     (Utf8, nullable)     - For `base->field->x`, the field read from it
access              (Utf8, NOT NULL)     - read, write, or addr
receiver_expr       (Utf8, nullable)     - Receiver as written
```

**Notes:**
- A row is keyed by `(file_path, git_file_hash, byte_start, name)`, so
  re-indexing unchanged content merges rather than duplicates
- `container_base_type` and `container_field` are set together, and only
  when the receiver is one field step from a declared name
- `access` is a closed vocabulary of three. A write through a compound
  assignment (`+=`) or pre/post increment is a write. Only member-access
  nodes are visited (`field_expression`, Python `attribute`), so
  increments of plain variables contribute no rows
- A container filter matches the qualified rule both ways: `Inner`
  finds `n.Outer.Inner`, `Outer.Inner` finds it, and a more qualified
  query meets a less qualified row; `uter.Inner` finds nothing
- Python containers spell the class with its module, relative to the
  indexed tree: a `self` in pkg/mod.py files under `pkg.mod.C`,
  exactly as call edges spell it
- A misread `type(self).f = v` files its rows with the receiver as
  written (`(self)`): the rows stay untyped, so no container comes
  out wrong

**Indices:**
- BTree on `name`, `container_type` and `caller_name`

### 14. registrations

Functions installed in a struct member: `.read = my_read`, or
`ops->handler = my_handler`. The other half of the join.

**Schema:**
```
container_type      (Utf8, NOT NULL)     - Struct or union the member belongs to,
                                           or the trait for a trait_impl row
member              (Utf8, NOT NULL)     - Member being installed into
target              (Utf8, NOT NULL)     - What is installed, as written
file_path           (Utf8, NOT NULL)     - File containing the registration
git_file_hash       (Utf8, NOT NULL)     - Content hash of that file
byte_start          (Int64, NOT NULL)    - Byte offset within the file
line                (Int64, NOT NULL)    - Line of the registration
enclosing_function  (Utf8, NOT NULL)     - Function containing it, empty at file scope
kind                (Utf8, NOT NULL)     - designated_init, assignment, or trait_impl
```

**Notes:**
- The target is recorded as written, so a member set to a constant is stored
  too; the join against known functions filters those without a separate rule
- An initializer whose container type the file does not state is skipped
  rather than guessed at
- A `trait_impl` row installs a trait method in its trait: `impl Display
  for Foo` records container `Display`, member `fmt`, target `Foo::fmt`.
  These rows join through a site bound or the target owner; an untyped
  site joins nothing

**Indices:**
- BTree on `target`, `member` and `container_type`

### 15. unresolved_edges

Edges the index cannot record, with what it takes to find the other side.
`callers bdi_debug_stats_show` answering "No functions call it" ends a search;
naming the mechanism and a place to look lets it continue.

**Schema:**
```
name                (Utf8, NOT NULL)     - The end of the edge that is known
direction           (Utf8, NOT NULL)     - in or out, from that end
kind                (Utf8, NOT NULL)     - Mechanism, namespaced by language:
                                           c:macro_parameter_call,
                                           rust:unrecognized_call_shape, and
                                           others as they are recorded
evidence            (Utf8, NOT NULL)     - What the source writes where the name
                                           would be: a macro parameter, a pasted
                                           fragment, an attribute string
locations           (Utf8, NOT NULL)     - JSON [{role, file_path, line}]; role is
                                           definition, invocation, declaration,
                                           installation or stub
file_path           (Utf8, NOT NULL)     - The first location, for indexing
git_file_hash       (Utf8, NOT NULL)     - Content hash of that file
line                (Int64, NOT NULL)    - Line of the first location
```

**Notes:**
- Locations are a list because one place is often not enough: a macro needs the
  definition that hides the call and the invocation that supplied the name, and
  a hardware gate needs the table entry that installs the handler as well as the
  assembly stub. A single pair of columns would make every consumer re-derive
  the rest, and each would derive it differently
- `kind` is an open string rather than an enum. The row shape holds across
  languages; the vocabulary does not, and a set common to C macros, Rust trait
  objects and Python attribute lookup would describe none of them
- A row keyed by `(file_path, git_file_hash, line, name, direction, kind)`,
  so re-indexing unchanged content rewrites it rather than adding a second.
  The store keeps one row per kind at a place in a file.

**Indices:**
- BTree on `name` and `kind`

### 16. file_includes

Per-file `#include` and `#include_next` directives extracted by Tree-sitter from
C and C++ source and header files, used for translation-unit callee resolution.

**Schema:**
```
file_path           (Utf8, NOT NULL)     - Including file path (repo-relative)
git_file_hash       (Utf8, NOT NULL)     - SHA-1 hash of file content as hex string
line                (UInt32, NOT NULL)   - 1-based line number of the directive in `file_path`
target              (Utf8, NOT NULL)     - Included path inside "..." or <...>, or raw expression when `is_computed` is true
is_system           (Boolean, NOT NULL)  - True for <...>, false for "..." or computed includes
is_next             (Boolean, NOT NULL)  - True for `#include_next`, false for `#include`
is_computed         (Boolean, NOT NULL)  - True for computed `#include MACRO(...)` directives
is_guarded          (Boolean, NOT NULL)  - True when inside a `#if`/`#ifdef`/`#ifndef` guard (excluding header include guards)
```

The `file_includes` merge key is `(file_path, git_file_hash, line, target, is_system, is_next, is_computed, is_guarded)`.

**Indices:**
- BTree on `file_path`

### 17. base_classes

Each class's direct bases, as the file spells them: one row per
`class Child : ... Base` edge (C++, C#) or positional superclass
spelling (Python). A C# interface or record lists its bases the same way. The transitive closure is walked at query
time against the `functions` table's virtual flags, so this holds only
what each file proves about its own classes.

**Schema:**
```
child               (Utf8, NOT NULL)     - The class naming the base, qualified
base                (Utf8, NOT NULL)     - The base as written in the base clause
ordinal             (Int64, nullable)    - Position in the base clause, 0-based
file_path           (Utf8, NOT NULL)     - File containing the class
git_file_hash       (Utf8, NOT NULL)     - Content hash of that file
```

**Notes:**
- A row is keyed by `(child, base, file_path, git_file_hash)`, so
  re-indexing unchanged content merges rather than duplicates
- Python spells paths with dots (`pkg.mod.Base`) where C++ spells
  `::`; subscripts stay whole (`Base[T]`), keywords are skipped,
  and dynamic shapes file verbatim as gap markers. A null ordinal
  reads back unordered: rows written before ordinals existed must
  not misorder at zero.
- C# bases carry no type arguments. One declared in the same file is
  stored with its namespace.

**Indices:**
- BTree on `child` and `base`

### 18. python_reexports

What each package `__init__.py` binds through relative
from-imports: one row per bound name (`from .case import TestCase`
inside `unittest/__init__.py` files `unittest.TestCase ->
unittest.case.TestCase`). Only singleton bindings are recorded — a
name bound to two sources files nothing — so the MRO walk chases
these one hop without guessing. Absolute from-imports, star
imports, `from . import sub` module bindings, and conditional-only
bindings file nothing.

**Schema:**
```
module              (Utf8, NOT NULL)     - Dotted module of the `__init__.py`
name                (Utf8, NOT NULL)     - The bound local name (`as` alias when renamed)
source_module       (Utf8, NOT NULL)     - The submodule the name comes from
source_name         (Utf8, NOT NULL)     - The name inside the source module
file_path           (Utf8, NOT NULL)     - File containing the binding
git_file_hash       (Utf8, NOT NULL)     - Content hash of that file
```

**Notes:**
- A row is keyed by `(module, name, file_path, git_file_hash)`
- Stale files never load into the walk: the chase falls back to
  today's unclassified gap, exactly as before the table existed

**Indices:**
- BTree on `(module, name)`

### 19. python_class_attrs

Class-body names bound by assignment rather than `def`
(`encode = codecs.charmap_encode` inside
`encodings.charmap.Codec`): one row per (class, name). The MRO
scan stops opaque at these instead of walking past them to an
ancestor the runtime would never reach. Bare-name targets only;
bare annotations bind nothing; nested class names bind. Stale
files never load.

**Schema:**
```
class_dotted        (Utf8, NOT NULL)     - The class in its qualified spelling
name                (Utf8, NOT NULL)     - The assigned name
file_path           (Utf8, NOT NULL)     - File containing the class
git_file_hash       (Utf8, NOT NULL)     - Content hash of that file
```

**Notes:**
- A row is keyed by `(class_dotted, name, file_path, git_file_hash)`

**Indices:**
- BTree on `(class_dotted, name)`

### 20. schema_meta

What wrote the index.

**Schema:**
```
key                 (Utf8, NOT NULL)     - schema_version, created
value               (Utf8, NOT NULL)     - The value
```

**Notes:**
- `schema_version` is bumped when the meaning of stored data changes, not
  when its shape does. A reader that finds an older version refuses rather
  than answering from rows that predate what it extracts
- Which rows were indexed under which rules is a per-file question, answered
  by `processed_files.extractor_version` rather than here

### 19. type_references

`file_survey` counts distinct referrers through this table. Each row records
one referenced type name and one referrer at a stored file version.

```
referenced_type     (Utf8, NOT NULL)
referrer_kind       (Utf8, NOT NULL)     - function or type
referrer_name       (Utf8, NOT NULL)
file_path           (Utf8, NOT NULL)
line                (Int64, NOT NULL)
git_file_hash       (Utf8, NOT NULL)     - Git blob hash of the referrer's file
```

A B-tree on `referenced_type` serves survey queries. A B-tree on
`git_file_hash` helps refresh references for affected file versions. Schema
v20 backfills the table from both existing JSON relationship columns before
recording the upgrade. Run one writer per database and upgrade every writing
binary before using the migrated database.

## Key Features

### Content Deduplication Architecture

**Blake3-based Content Storage:**
- All large content (function bodies, type definitions, macro definitions) stored once across sharded content tables
- Blake3 hashing provides fast, collision-resistant deduplication
- Other tables reference content via `blake3_hash` foreign keys as hex strings
- Dramatic storage reduction for codebases with repeated patterns

**Content Resolution:**
```rust
// Function body content is resolved via appropriate content shard lookup
let shard_table = format!("content_{}", get_shard_number(&function.body_hash));
let body_content = content_store.get_content(&function.body_hash).await?;
```

### Content Sharding System

**16-Way Sharding:**
- Content distributed across content_0 through content_15 based on Blake3 hash prefix
- Prevents single-table performance bottlenecks on large codebases
- Enables parallel operations across shards
- Automatic shard selection based on hash: `shard = first_hex_char % 16`

**Sharding Benefits:**
- **Parallel Processing**: Multiple shards can be queried/updated simultaneously
- **Reduced Lock Contention**: Operations on different shards don't interfere
- **Scalability**: Each shard maintains optimal size for performance
- **Load Distribution**: Content evenly distributed across all shards

### Embedded JSON Relationships

**Function calls example (optimized with BTree index on calls):**
```sql
-- Find all functions that call 'malloc'
SELECT name, file_path FROM functions
WHERE calls IS NOT NULL AND calls LIKE '%"malloc"%'
```

**Type dependencies example (optimized with BTree index on types):**
```sql
-- Find all functions that use 'struct node'
SELECT name, file_path FROM functions
WHERE types IS NOT NULL AND types LIKE '%"struct node"%'

-- Find all types that reference 'struct node'
SELECT name, kind FROM types
WHERE types IS NOT NULL AND types LIKE '%"struct node"%'
```

**Performance benefits:**
- **Indexed JSON searches**: BTree indices on `calls` and `types` columns enable O(log n) relationship queries
- **Pattern matching optimization**: LIKE queries on JSON arrays benefit from index pre-filtering
- **Dependency analysis**: Fast discovery of function call chains and type usage patterns

### Git SHA-based Content Tracking

Every record includes a `git_file_hash` field containing the SHA-1 hash of the file content as a hex string, enabling:
- **Content-based deduplication**: Same file content = same hash = skip reprocessing
- **Incremental indexing**: Only process files with changed content
- **Git-aware queries**: Find entities from specific git commits
- **Cross-commit consistency**: Same git hash ensures identical content across commits

### Symbol Lookup Cache (symbol_filename)

The symbol_filename table acts as a fast index cache that dramatically improves git-aware query performance:

**Problem Solved:**
- Without the cache, finding "which files contain function X?" requires scanning the entire functions table
- For large codebases with millions of functions, this is prohibitively expensive
- The same problem applies to types, typedefs, and macros

**Solution:**
- Maintain a simple (symbol, filename) mapping table with BTree indices
- Automatically populated during indexing for all entities
- Composite key (symbol, filename) prevents duplicates

**Performance Impact:**
- Converts O(n) full table scans into O(log n) indexed lookups
- Essential for the efficient 3-step git-aware lookup pattern used throughout the codebase:
  1. **Query cache**: `symbol_filename.get_filenames_for_symbol("malloc")` → `["mm/slab.c", "include/linux/slab.h"]`
  2. **Resolve git hashes**: Convert file paths to blob SHAs at target commit
  3. **Targeted lookup**: Query only the specific (name, file, hash) combinations

**Usage:**
- Used by all `*_git_aware()` lookup functions
- Critical for operations like "find function at commit", "find callers at commit", etc.
- Enables efficient call chain analysis and type relationship queries

### Commit Metadata with Symbol Extraction

The git_commits table stores git commit history with enhanced metadata:
- **Unified Diffs**: Full git-style diffs with symbol context in hunk headers
- **Walk-back Symbol Extraction**: Fast O(modified_lines × 50) algorithm identifies changed functions, types, and macros
- **Dual-file Analysis**: Extracts symbols from both additions and deletions
- **Enhanced Hunk Headers**: Git-style `@@ ... @@ symbol` format for better context
- **Commit Traversal**: Parent relationships enable git history analysis
- **Tag Parsing**: Extracts structured metadata from commit messages (Signed-off-by, Reviewed-by, etc.)
- **Use Cases**: Commit analysis, code evolution tracking, review assistance, git history search

## Query Patterns

### Basic Lookups
```sql
-- Find function by name
SELECT name, file_path, body_hash FROM functions WHERE name = 'main'

-- Find types by kind
SELECT name, definition_hash FROM types WHERE kind = 'struct'

-- Get content from appropriate shard
SELECT content FROM content_5 WHERE blake3_hash = 'abc123...'
```

### Content Resolution Queries
```sql
-- Function with body content (join with appropriate content shard)
-- Note: Shard selection done programmatically based on hash
SELECT f.name, f.file_path, c.content as body
FROM functions f
LEFT JOIN content_5 c ON f.body_hash = c.blake3_hash
WHERE f.name = 'main' AND f.body_hash LIKE '5%'

-- Type with definition content
SELECT t.name, t.kind, c.content as definition
FROM types t
LEFT JOIN content_3 c ON t.definition_hash = c.blake3_hash
WHERE t.name = 'user_data' AND t.definition_hash LIKE '3%'
```

### Relationship Queries
```sql
-- Find callers of a function (uses BTree index on calls)
SELECT name, file_path FROM functions
WHERE calls IS NOT NULL AND calls LIKE '%"target_function"%'

-- Find functions using a specific type (uses BTree index on types)
SELECT name, file_path FROM functions
WHERE types IS NOT NULL AND types LIKE '%"struct user_data"%'

-- Find all functions that use pointer types
SELECT name, file_path FROM functions
WHERE types IS NOT NULL AND types LIKE '%"*"%'
```

### Line-based and Location Queries
```sql
-- Find functions starting after line 100 (uses BTree index on line_start)
SELECT name, file_path, line_start, line_end FROM functions
WHERE line_start > 100 ORDER BY line_start

-- Find functions ending before line 500 (uses BTree index on line_end)
SELECT name, file_path, line_start, line_end FROM functions
WHERE line_end < 500

-- Find large functions (more than 50 lines, uses both line indices)
SELECT name, file_path, (line_end - line_start) as size FROM functions
WHERE (line_end - line_start) > 50 ORDER BY size DESC

-- Find functions in a specific line range
SELECT name, file_path FROM functions
WHERE line_start >= 100 AND line_end <= 200

-- Get functions sorted by location in file (uses BTree index on line_start)
SELECT name, file_path, line_start FROM functions
WHERE file_path = 'src/main.c' ORDER BY line_start
```

### Git-aware Queries
```sql
-- Find function at specific git SHA
SELECT * FROM functions
WHERE name = 'parse_config' AND git_file_hash = 'abc123...'

-- Content deduplication analysis across all shards
SELECT blake3_hash, COUNT(*) as usage_count
FROM (
  SELECT body_hash as blake3_hash FROM functions WHERE body_hash IS NOT NULL
  UNION ALL
  SELECT definition_hash FROM types WHERE definition_hash IS NOT NULL
  UNION ALL
  SELECT definition_hash FROM macros WHERE definition_hash IS NOT NULL
) GROUP BY blake3_hash HAVING usage_count > 1
```

### Commit Metadata Queries
```sql
-- Find commits by author
SELECT git_sha, subject, author FROM git_commits
WHERE author LIKE '%john@example.com%'

-- Find commits that modified a specific function
SELECT git_sha, subject, author FROM git_commits
WHERE symbols LIKE '%"malloc_wrapper()"%'

-- Find commits that modified any struct definitions
SELECT git_sha, subject, author FROM git_commits
WHERE symbols LIKE '%"struct %'

-- Find commits that modified a specific file
SELECT git_sha, subject, author FROM git_commits
WHERE files LIKE '%"mm/kmemleak.c"%'

-- Find commits that modified files in a directory
SELECT git_sha, subject, author FROM git_commits
WHERE files LIKE '%"mm/%'

-- Get full commit details including diff
SELECT git_sha, subject, message, diff, symbols FROM git_commits
WHERE git_sha = 'abc123...'

-- Find commits with multiple parents (merge commits)
SELECT git_sha, subject, author FROM git_commits
WHERE parent_sha LIKE '%,%'

-- Find commits with specific tags (e.g., reviewed commits)
SELECT git_sha, subject, author FROM git_commits
WHERE tags LIKE '%"Reviewed-by"%'

-- Traverse commit history by following parent relationships
SELECT c1.git_sha, c1.subject, c2.git_sha as parent_sha, c2.subject as parent_subject
FROM git_commits c1, git_commits c2
WHERE c1.parent_sha LIKE '%"' || c2.git_sha || '"%'
```

### Cross-shard Content Analysis
```sql
-- Find content usage patterns across shards
-- (This would be done programmatically across all content_N tables)
WITH all_content AS (
  SELECT blake3_hash FROM content_0
  UNION ALL
  SELECT blake3_hash FROM content_1
  -- ... through content_15
)
SELECT COUNT(*) as total_unique_content FROM all_content
```

## Performance Characteristics

- **Single-pass extraction**: All relationships captured during initial Tree-sitter analysis
- **O(log n) lookups**: BTree indices on all key fields including content hashes, line positions, and relationships
- **Content deduplication**: Blake3-based deduplication eliminates redundant storage
- **Efficient filtering**: JSON LIKE queries with proper indexing for relationships
- **Optimized relationship queries**: Dedicated indices on `calls` and `types` columns enable fast dependency analysis
- **Spatial query performance**: Line-based indices (`line_start`, `line_end`) provide efficient location-based searches and sorting
- **Atomic consistency**: Entity metadata stored together, content resolved on-demand
- **Minimal relationship I/O**: No cross-table joins required for call/type relationships
- **Fast content resolution**: Indexed Blake3 hash lookups for content retrieval
- **Parallel shard operations**: Multiple content shards enable concurrent operations
- **Scalable architecture**: Sharding prevents single-table bottlenecks

## Storage Efficiency

- **Multi-level deduplication**:
  - Git SHA-based file content uniqueness prevents duplicate file processing
  - Blake3-based content deduplication eliminates redundant function bodies, type definitions, and macro content
- **Columnar compression**: LanceDB's columnar format with built-in compression
- **Content normalization**: Identical source code patterns stored once regardless of location
- **Selective indexing**: Only function-like macros stored (95%+ noise reduction)
- **Hash-based storage**: Hex string hashes more storage-efficient than repeated text content
- **Automatic compaction**: Data file consolidation and optimization
- **Sharded storage**: Even distribution prevents any single table from becoming oversized

## Architecture Benefits

### Content Deduplication Impact

- **Storage reduction**: 50-80% storage savings for typical C/C++ codebases with repeated patterns
- **Cache efficiency**: Frequently accessed content patterns cached once per shard
- **Write performance**: Content stored once during batch operations across appropriate shards
- **Consistency**: Identical content guaranteed to have identical hash, ensuring data integrity

### Content Sharding Benefits

- **Horizontal Scalability**: Load distributed across 16 independent tables
- **Parallel Processing**: Multiple shards can be queried/updated simultaneously
- **Reduced Contention**: Operations on different shards don't block each other
- **Optimal Table Sizes**: Each shard maintains manageable size for peak performance
- **Fault Isolation**: Issues with one shard don't affect others

### Git Integration Benefits

- **Incremental processing**: Only analyze files that have changed since last indexing
- **Cross-commit analysis**: Track code evolution across git history
- **Content-based identity**: Same content produces same hash regardless of file location
- **Distributed analysis**: Multiple developers can build compatible databases from same git state

### Hex String Storage Benefits

- **Debugging Friendly**: Hex strings are human-readable and easy to debug
- **Cross-platform Compatibility**: Avoids binary data encoding issues
- **Query Simplicity**: Standard string operations and comparisons work directly
- **JSON Serialization**: Hex strings serialize cleanly to JSON without special encoding
