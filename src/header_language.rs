// SPDX-License-Identifier: MIT OR Apache-2.0

//! Which grammar reads a `.h` file: C, unless its code uses C++.
//!
//! `.h` is the header extension of both languages, and the path cannot say
//! which one a file is written in. Read as C, a C++ header loses what the C
//! grammar cannot parse: a function in a namespace, one that takes a
//! reference, the members of a class. A lookup then answers that the
//! function does not exist. Read as C++, a C header loses what only the C
//! path extracts (typedefs and globals), and a C identifier that is a C++
//! keyword (`new`, `class`, `this`) breaks the parse.
//!
//! So the text decides, through a short list of constructs that C has no
//! syntax for ([`CppConstruct`]). Each is matched on tokens outside comments,
//! string and character literals and preprocessor lines, with the context
//! that tells it from C that looks alike: `struct class` is a C struct named
//! `class`, `asm("" :: "r"(x))` has no scope operator, and `a & b` is not a
//! reference. A C++ keyword that C reads as an identifier (`nullptr`, `bool`,
//! `constexpr`, `new`) is not evidence: C23 has some of them, and the C
//! grammar parses a file that only uses them.
//!
//! Only code that every configuration compiles counts. C++ under `#ifdef
//! __cplusplus`, `#ifdef __CUDACC__` or any other conditional belongs to a
//! header written for both languages (ggml.h, with a CUDA-only template), and
//! such a header stays C. An include guard (an `#ifndef X` before any code,
//! whose group opens with `#define X`, with only comments and `#pragma` lines
//! between) is not that kind of conditional: its body is the whole file.
//!
//! Over the 24,682 `.h` files of Linux 6.8 this reads two as C++, both
//! written in C++ (`scripts/gcc-plugins/gcc-common.h` and
//! `scripts/kconfig/qconf.h`); every other header stays C.

/// A construct C has no syntax for, the first of which makes a `.h` file C++.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppConstruct {
    /// `ns::name` or `::name`, outside `[[...]]` attributes and asm operands.
    ScopeResolution,
    /// `namespace x {`, `namespace {`, `namespace a = b;`, `using namespace x;`.
    Namespace,
    /// `template <...>` where a declaration starts.
    Template,
    /// `class X {`, `class X : ...`, `class X;` and `enum class`, but not
    /// `struct class` (a C struct named `class`).
    Class,
    /// `struct X : public Y`.
    BaseClause,
    /// `const T &x`, `const ns::T<U> &`.
    Reference,
    /// `operator==(...)`, `operator()(...)`, `operator bool()`.
    OperatorOverload,
    /// `extern "C++"`.
    LinkageCpp,
    /// `int x = 0;` in a struct, union or class body.
    MemberInitializer,
    /// `public:`, `private:` or `protected:` in a struct or class body.
    AccessSpecifier,
    /// A function body, or `) const`, in a struct or class body.
    MemberFunction,
    /// `~X(` in a struct or class body.
    Destructor,
}

/// Whether a `.h` file with this text is read as C++.
pub fn reads_as_cpp(source: &str) -> bool {
    cpp_construct(source).is_some()
}

/// The first C++-only construct in the code of a header, if any.
pub fn cpp_construct(source: &str) -> Option<CppConstruct> {
    first_construct(&unconditional_tokens(source))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    /// An identifier or keyword.
    Word(&'a str),
    /// A punctuator, longest match first.
    Punct(&'a str),
    /// The contents of a string literal (empty for a raw string).
    Str(&'a str),
    /// A number or a character literal.
    Literal,
}

/// Multi-character punctuators, longest first.
const PUNCTUATORS: &[&str] = &[
    "...", "<=>", "::", "->", "&&", "||", "[[", "]]", "==", "!=", "<=", ">=", "|=", "&=", "^=",
    "+=", "-=", "*=", "/=", "%=", "<<", ">>", "++", "--", "##",
];

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// A backslash-newline (or backslash-CRLF) at `i`: its length.
fn splice_at(b: &[u8], i: usize) -> Option<usize> {
    match (b.get(i), b.get(i + 1), b.get(i + 2)) {
        (Some(b'\\'), Some(b'\n'), _) => Some(2),
        (Some(b'\\'), Some(b'\r'), Some(b'\n')) => Some(3),
        _ => None,
    }
}

/// Where the `//` comment at `i` ends: at its newline, which it does not
/// consume. A spliced line continues the comment.
fn line_comment_end(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i] != b'\n' {
        i += splice_at(b, i).unwrap_or(1);
    }
    i
}

/// Where the `/* */` comment at `i` ends: past its `*/`, or at the end.
fn block_comment_end(b: &[u8], i: usize) -> usize {
    b[i + 2..]
        .windows(2)
        .position(|w| w == b"*/")
        .map_or(b.len(), |at| i + 2 + at + 2)
}

/// Where the quoted literal opening at `i` ends: past its closing quote, or
/// at the newline that ends its line when it has none.
fn quoted_end(b: &[u8], i: usize) -> usize {
    let quote = b[i];
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            c if c == quote => return j + 1,
            b'\n' => return j,
            b'\\' => j += 2,
            _ => j += 1,
        }
    }
    b.len()
}

/// The directive whose `#` is at `i`: its text, with splices joined and
/// comments and literals blanked, and where its line ends.
fn directive(b: &[u8], mut i: usize) -> (String, usize) {
    let mut text = Vec::new();
    i += 1;
    while i < b.len() && b[i] != b'\n' {
        if let Some(len) = splice_at(b, i) {
            i += len;
        } else if b[i..].starts_with(b"/*") {
            i = block_comment_end(b, i);
            text.push(b' ');
        } else if b[i..].starts_with(b"//") {
            i = line_comment_end(b, i);
        } else if b[i] == b'"' || b[i] == b'\'' {
            i = quoted_end(b, i);
            text.push(b' ');
        } else {
            text.push(b[i]);
            i += 1;
        }
    }
    (String::from_utf8_lossy(&text).into_owned(), i)
}

/// The macro an `#ifndef X` or `#if !defined(X)` tests, if that is all it
/// tests: the shape of an include guard.
fn guard_name(keyword: &str, rest: &str) -> Option<String> {
    let rest = rest.trim();
    let name = match keyword {
        "ifndef" => rest,
        "if" => {
            let rest = rest.strip_prefix('!')?.trim_start();
            let rest = rest.strip_prefix("defined")?.trim();
            match rest.strip_prefix('(') {
                Some(inner) => inner.strip_suffix(')')?.trim(),
                None => rest,
            }
        }
        _ => return None,
    };
    (!name.is_empty() && name.bytes().all(is_word_byte)).then(|| name.to_string())
}

/// The name a `#define` defines.
fn defined_name(rest: &str) -> &str {
    let rest = rest.trim_start();
    let len = rest
        .bytes()
        .position(|b| !is_word_byte(b))
        .unwrap_or(rest.len());
    &rest[..len]
}

/// The tokens of the code every configuration compiles: outside comments,
/// directives and conditional groups. The body of an include guard counts.
///
/// The include guard is an `#ifndef X` or `#if !defined(X)` outside any
/// other conditional and before any code, whose group opens with `#define
/// X`: only comments, blank lines and `#pragma` lines may sit between the
/// two. Anything else there, a `#define` of another name included, makes the
/// `#ifndef` a real condition.
fn unconditional_tokens(source: &str) -> Vec<Token<'_>> {
    let b = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line_start = true;
    // Conditional nesting, and the depth whose group is being skipped.
    let mut depth = 0usize;
    let mut skipping_from: Option<usize> = None;
    // Whether code has been read, and the name a guard-shaped `#ifndef`
    // before it tests, until the next directive or code says whether it is
    // the guard.
    let mut code_seen = false;
    let mut guard: Option<String> = None;
    // Where the last identifier ended, for a raw string's prefix.
    let mut word_end: Option<(usize, &str)> = None;

    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line_start = true;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(len) = splice_at(b, i) {
            i += len;
            continue;
        }
        if b[i..].starts_with(b"//") {
            i = line_comment_end(b, i);
            continue;
        }
        if b[i..].starts_with(b"/*") {
            i = block_comment_end(b, i);
            continue;
        }
        if c == b'#' && line_start {
            let (text, end) = directive(b, i);
            i = end;
            let text = text.trim();
            let keyword_len = text
                .bytes()
                .position(|b| !b.is_ascii_lowercase())
                .unwrap_or(text.len());
            let (keyword, rest) = text.split_at(keyword_len);
            if keyword == "pragma" {
                continue;
            }
            if let Some(name) = guard.take() {
                if keyword == "define" && defined_name(rest) == name {
                    skipping_from = None;
                    continue;
                }
            }
            match keyword {
                "if" | "ifdef" | "ifndef" => {
                    depth += 1;
                    if skipping_from.is_none() {
                        skipping_from = Some(depth);
                        if depth == 1 && !code_seen {
                            guard = guard_name(keyword, rest);
                        }
                    }
                }
                "elif" | "elifdef" | "elifndef" | "else" => {
                    // In unconditional code this is a guard's other branch.
                    skipping_from.get_or_insert(depth);
                }
                "endif" => {
                    if skipping_from == Some(depth) {
                        skipping_from = None;
                    }
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
            continue;
        }
        line_start = false;
        code_seen = true;
        guard = None;

        let start = i;
        let token = if c == b'"' {
            let raw = word_end.is_some_and(|(end, word)| {
                end == start && matches!(word, "R" | "LR" | "uR" | "UR" | "u8R")
            });
            let delimiter = b[i + 1..]
                .iter()
                .take(17)
                .position(|&d| d == b'(')
                .filter(|&len| {
                    b[i + 1..i + 1 + len]
                        .iter()
                        .all(|&d| !matches!(d, b' ' | b')' | b'\\' | b'\n' | b'\t'))
                });
            match (raw, delimiter) {
                (true, Some(len)) => {
                    let mut close = Vec::with_capacity(len + 2);
                    close.push(b')');
                    close.extend_from_slice(&b[i + 1..i + 1 + len]);
                    close.push(b'"');
                    let body = i + 2 + len;
                    i = b[body..]
                        .windows(close.len())
                        .position(|w| w == close.as_slice())
                        .map_or(b.len(), |at| body + at + close.len());
                    Token::Str("")
                }
                _ => {
                    i = quoted_end(b, i);
                    let inner_end = if i > start + 1 && b[i - 1] == b'"' {
                        i - 1
                    } else {
                        i
                    };
                    Token::Str(&source[start + 1..inner_end])
                }
            }
        } else if c == b'\'' {
            i = quoted_end(b, i);
            Token::Literal
        } else if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            i += 1;
            while i < b.len() {
                let d = b[i];
                if is_word_byte(d) || d == b'.' {
                    i += 1;
                } else if d == b'\'' && b.get(i + 1).is_some_and(|&n| is_word_byte(n)) {
                    // A digit separator: 1'000'000.
                    i += 1;
                } else if matches!(d, b'+' | b'-') && matches!(b[i - 1], b'e' | b'E' | b'p' | b'P')
                {
                    i += 1;
                } else {
                    break;
                }
            }
            Token::Literal
        } else if is_word_byte(c) {
            while i < b.len() && is_word_byte(b[i]) {
                i += 1;
            }
            let word = &source[start..i];
            word_end = Some((i, word));
            Token::Word(word)
        } else {
            let len = PUNCTUATORS
                .iter()
                .find(|p| b[i..].starts_with(p.as_bytes()))
                .map_or(1, |p| p.len());
            i += len;
            Token::Punct(&source[start..i])
        };
        if skipping_from.is_none() {
            tokens.push(token);
        }
    }
    tokens
}

/// Whether a declaration can start after `prev`.
fn declaration_start(prev: Option<Token>) -> bool {
    matches!(
        prev,
        None | Some(Token::Punct(";" | "{" | "}" | ")" | ">" | "]]"))
            | Some(Token::Word("extern" | "export"))
    )
}

/// Past the `<...>` opening at `k`, or `None` when it does not close before
/// the statement does.
fn skip_angles(t: &[Token], mut k: usize) -> Option<usize> {
    let mut depth = 0i32;
    while let Some(token) = t.get(k) {
        match token {
            Token::Punct("<") => depth += 1,
            Token::Punct(">") => depth -= 1,
            Token::Punct(">>") => depth -= 2,
            Token::Punct(";" | "{" | "}") => return None,
            _ => {}
        }
        k += 1;
        if depth <= 0 {
            return Some(k);
        }
    }
    None
}

/// Whether the tokens after a `const` at `k - 1` name a type and then bind a
/// reference to it: `const T &x`, `const ns::T<U> &`. C has no `&` after a
/// type name, and an expression cannot start with `const`.
fn reference_follows(t: &[Token], mut k: usize) -> bool {
    let mut named = false;
    loop {
        match t.get(k) {
            Some(Token::Word("const" | "volatile")) => k += 1,
            Some(Token::Word(_)) => {
                named = true;
                k += 1;
            }
            Some(Token::Punct("::")) => k += 1,
            Some(Token::Punct("<")) if named => match skip_angles(t, k) {
                Some(next) => k = next,
                None => return false,
            },
            Some(Token::Punct("&" | "&&")) => {
                return named
                    && matches!(
                        t.get(k + 1),
                        Some(Token::Word(_)) | Some(Token::Punct("," | ")" | ">" | "..." | "="))
                    );
            }
            _ => return false,
        }
    }
}

/// Whether the `operator` at `k` declares an operator: after a return type
/// or where a member starts, and followed by an operator and its parameter
/// list, or by a type and `()` (a conversion).
fn operator_overload(t: &[Token], k: usize) -> bool {
    let declares = match k.checked_sub(1).map(|p| t[p]) {
        None => true,
        Some(Token::Word(w)) => !matches!(w, "return" | "case" | "sizeof" | "goto"),
        Some(Token::Punct(p)) => matches!(p, "&" | "&&" | "*" | ">" | ";" | "{" | "}" | ":"),
        _ => false,
    };
    if !declares {
        return false;
    }
    let mut j = k + 1;
    match t.get(j) {
        Some(Token::Punct("(")) | Some(Token::Punct("[")) => {
            let close = if t[j] == Token::Punct("(") { ")" } else { "]" };
            if t.get(j + 1) != Some(&Token::Punct(close)) {
                return false;
            }
            j += 2;
        }
        Some(Token::Word("new" | "delete")) => {
            j += 1;
            if t.get(j) == Some(&Token::Punct("[")) && t.get(j + 1) == Some(&Token::Punct("]")) {
                j += 2;
            }
        }
        Some(Token::Str("")) => {
            // A literal operator: operator"" _x(...).
            j += 1;
            if matches!(t.get(j), Some(Token::Word(_))) {
                j += 1;
            }
        }
        Some(Token::Punct(p)) if !matches!(*p, ";" | "," | ")" | "{" | "}" | ":" | "#") => {
            j += 1;
            // Two-token spellings: <<=, >>=, ->*.
            if matches!(t.get(j), Some(Token::Punct("=" | "*"))) {
                j += 1;
            }
        }
        Some(Token::Word(_)) => {
            // A conversion: operator bool().
            return t.get(j + 1) == Some(&Token::Punct("("))
                && t.get(j + 2) == Some(&Token::Punct(")"));
        }
        _ => return false,
    }
    t.get(j) == Some(&Token::Punct("("))
}

/// Attribute keywords whose parenthesised group can sit between `struct` and
/// its body without ending the declaration.
fn is_attribute(word: &str) -> bool {
    matches!(
        word,
        "__attribute__" | "__attribute" | "__declspec" | "alignas" | "_Alignas"
    )
}

fn first_construct(t: &[Token]) -> Option<CppConstruct> {
    use CppConstruct::*;
    use Token::{Punct, Str, Word};

    // One entry per open brace: whether it opened a struct, union or class
    // body.
    let mut braces: Vec<bool> = Vec::new();
    let mut parens = 0usize;
    // Paren depths at which an attribute group opened inside a pending
    // record head (`struct __attribute__((packed)) {`).
    let mut attribute_parens: Vec<usize> = Vec::new();
    // A `struct`, `union` or `class` whose body may follow.
    let mut record_head = false;
    let mut in_attribute = 0usize;

    for (k, &token) in t.iter().enumerate() {
        let prev = k.checked_sub(1).map(|p| t[p]);
        let next = t.get(k + 1).copied();
        let next2 = t.get(k + 2).copied();

        match token {
            Punct("[[") => in_attribute += 1,
            Punct("]]") => in_attribute = in_attribute.saturating_sub(1),
            // An asm operand list has `::` after `:`, `)`, `]` or a
            // constraint string, and before a string or `[name]`.
            Punct("::")
                if in_attribute == 0
                    && matches!(next, Some(Word(_)) | Some(Punct("~")))
                    && !matches!(prev, Some(Punct(":" | ")" | "]")) | Some(Str(_))) =>
            {
                return Some(ScopeResolution);
            }
            Word("namespace")
                if !matches!(
                    prev,
                    Some(Word("struct" | "union" | "enum")) | Some(Punct("." | "->"))
                ) && (next == Some(Punct("{"))
                    || prev == Some(Word("using"))
                    || (matches!(next, Some(Word(_)))
                        && matches!(next2, Some(Punct("{" | "::" | "="))))) =>
            {
                return Some(Namespace);
            }
            Word("template") if next == Some(Punct("<")) && declaration_start(prev) => {
                return Some(Template);
            }
            Word("class" | "struct") if prev == Some(Word("enum")) => return Some(Class),
            Word("class")
                if (declaration_start(prev)
                    || matches!(prev, Some(Word("typedef" | "friend"))))
                    && matches!(next, Some(Word(_)))
                    && matches!(next2, Some(Punct("{" | ":" | ";")) | Some(Word("final"))) =>
            {
                return Some(Class);
            }
            Word("struct" | "class")
                if matches!(next, Some(Word(_)))
                    && next2 == Some(Punct(":"))
                    && matches!(
                        t.get(k + 3),
                        Some(Word("public" | "private" | "protected" | "virtual"))
                    ) =>
            {
                return Some(BaseClause);
            }
            Word("const") if reference_follows(t, k + 1) => return Some(Reference),
            Word("operator") if operator_overload(t, k) => return Some(OperatorOverload),
            Word("extern") if next == Some(Str("C++")) => return Some(LinkageCpp),
            _ => {}
        }

        // A member of a struct, union or class body: C has fields there and
        // nothing else.
        let in_record = braces.last() == Some(&true) && !record_head;
        if in_record && parens == 0 {
            match token {
                Punct("=") => return Some(MemberInitializer),
                Word("public" | "private" | "protected")
                    if next == Some(Punct(":"))
                        && matches!(prev, Some(Punct("{" | ";" | "}" | ":"))) =>
                {
                    return Some(AccessSpecifier);
                }
                Punct("~")
                    if matches!(next, Some(Word(_)))
                        && next2 == Some(Punct("("))
                        && matches!(
                            prev,
                            Some(Punct("{" | ";" | "}" | ":")) | Some(Word("virtual"))
                        ) =>
                {
                    return Some(Destructor);
                }
                _ => {}
            }
        }
        // The `)` closing a member's parameter list.
        if in_record && parens == 1 && token == Punct(")") {
            let body = next == Some(Punct("{"));
            let const_member = next == Some(Word("const"))
                && matches!(
                    next2,
                    Some(Punct("{" | ";" | "=" | "&" | "&&" | "->"))
                        | Some(Word("override" | "final" | "noexcept"))
                );
            if body || const_member {
                return Some(MemberFunction);
            }
        }

        match token {
            Word("struct" | "union" | "class")
                if parens == 0 && !matches!(prev, Some(Punct("." | "->")) | Some(Word("enum"))) =>
            {
                record_head = true;
            }
            Punct("(") => {
                // An attribute, or a macro where the tag goes (`struct
                // PACKED(4) {`), keeps the head open; anything else is a
                // declarator, and what follows is not the record's body.
                if attribute_parens.is_empty() {
                    let tag_macro = matches!(prev, Some(Word(_)))
                        && matches!(
                            k.checked_sub(2).map(|p| t[p]),
                            Some(Word("struct" | "union" | "class"))
                        );
                    let attribute = matches!(prev, Some(Word(w)) if is_attribute(w));
                    if record_head && (attribute || tag_macro) {
                        attribute_parens.push(parens);
                    } else {
                        record_head = false;
                    }
                }
                parens += 1;
            }
            Punct(")") => {
                parens = parens.saturating_sub(1);
                if attribute_parens.last() == Some(&parens) {
                    attribute_parens.pop();
                } else if attribute_parens.is_empty() {
                    record_head = false;
                }
            }
            Punct(";" | "=" | "," | "*" | "&" | "&&") if parens == 0 => record_head = false,
            Punct("{") => {
                braces.push(record_head && parens == 0);
                record_head = false;
            }
            Punct("}") => {
                braces.pop();
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::CppConstruct::*;
    use super::*;

    fn construct(source: &str) -> Option<CppConstruct> {
        cpp_construct(source)
    }

    #[test]
    fn each_construct_is_found() {
        for (source, expected) in [
            ("namespace rad::arch {\nint f(void);\n}\n", Namespace),
            ("namespace {\nint f(void);\n}\n", Namespace),
            ("using namespace std;\n", Namespace),
            ("int f(void) { return std::max(1, 2); }\n", ScopeResolution),
            ("int g(void) { return ::f(); }\n", ScopeResolution),
            (
                "template <typename T>\nT twice(T v) { return v + v; }\n",
                Template,
            ),
            ("class Box {\n int v;\n};\n", Class),
            ("class Box;\n", Class),
            ("enum class Kind { A, B };\n", Class),
            ("struct Box : public Base {\n int v;\n};\n", BaseClause),
            ("int area(const Box &b);\n", Reference),
            ("int area(const Box& b);\n", Reference),
            ("int sum(const std::vector<int> &v);\n", Reference),
            ("int sum(const Vec<int, 4> &v);\n", Reference),
            ("Box operator+(Box a, Box b);\n", OperatorOverload),
            ("bool operator==(Box a, Box b);\n", OperatorOverload),
            ("Box &operator<<=(Box &a, int n);\n", OperatorOverload),
            ("extern \"C++\" {\nint f(void);\n}\n", LinkageCpp),
            (
                "struct Opts {\n int n;\n bool on = false;\n};\n",
                MemberInitializer,
            ),
            ("struct Box {\n public:\n int v;\n};\n", AccessSpecifier),
            (
                "struct Box {\n int get() { return v; }\n int v;\n};\n",
                MemberFunction,
            ),
            (
                "struct Box {\n int get() const;\n int v;\n};\n",
                MemberFunction,
            ),
            ("struct Box {\n ~Box();\n int v;\n};\n", Destructor),
        ] {
            assert_eq!(construct(source), Some(expected), "{source}");
        }
    }

    #[test]
    fn c_that_looks_like_cpp_stays_c() {
        for source in [
            // Linux's driver core: a struct named class, and C++ keywords as
            // field, variable and parameter names.
            "extern struct class block_class;\nstruct class { const char *name; };\n",
            "struct list_head { struct list_head *next, *prev; };\n\
             static inline void list_add(struct list_head *new, struct list_head *head)\n\
             { new->next = head; }\n",
            "struct dev { u8 class; void *private; int this; int template; int namespace; };\n",
            "int f(int class, int new, int delete);\n",
            // Inline asm operand lists: `::` with no scope.
            "static inline void wbinvd(void) { asm volatile(\"wbinvd\" ::: \"memory\"); }\n",
            "static inline void st(int *p) { asm(\"st %0\" :: \"r\"(p)); }\n",
            "static inline void w(long lo) { asm(\"x\" ::[x0]\"r\"(lo)); }\n",
            // C23 attributes.
            "[[gnu::always_inline]] static inline int one(void) { return 1; }\n",
            // `a & b` is not a reference, `x = operator` is not an overload.
            "static inline int masked(int flags, int mask) { return f(flags & mask); }\n",
            "int operator; int g(void) { operator = 3; return operator; }\n",
            // Designated initialisers, compound literals, a function
            // returning a struct, and K&R parameters.
            "static const struct ops o = { .open = op_open, .close = NULL };\n",
            "static inline struct timespec ts(long ns) { struct timespec t = { 0 }; t.tv_nsec = ns; return t; }\n",
            "int kr(a, b) int a; int b; { return a + b; }\n",
            "struct __attribute__((packed)) hdr { int a; };\n",
            // C23 keywords C++ shares parse as C.
            "static const bool ok = true; static void *p = nullptr; constexpr int N = 4;\n",
            // Text: comments and strings.
            "/* namespace x { class Y {}; } */\n// template <typename T>\nconst char *s = \"std::string\";\n",
        ] {
            assert_eq!(construct(source), None, "{source}");
        }
    }

    #[test]
    fn only_code_every_configuration_compiles_counts() {
        // A header written for both languages keeps its C++ under a
        // conditional: it stays C.
        let dual = "#ifndef BOX_H\n#define BOX_H\n\
                    #ifdef __cplusplus\nextern \"C\" {\n#endif\n\
                    int box_area(int w, int h);\n\
                    #ifdef __cplusplus\n}\nnamespace box { inline int area(const Box &b); }\n#endif\n\
                    #ifdef __CUDACC__\ntemplate <typename... Args> void unused(Args&&...) {}\n#endif\n\
                    #endif\n";
        assert_eq!(construct(dual), None);

        // The body of an include guard is the whole file: it counts.
        let guarded = "#ifndef BOX_H\n#define BOX_H\nnamespace box { int area(void); }\n#endif\n";
        assert_eq!(construct(guarded), Some(Namespace));
        let guarded = "#if !defined(BOX_H)\n#define BOX_H\nnamespace box {}\n#endif\n";
        assert_eq!(construct(guarded), Some(Namespace));
        let pragma = "#pragma once\nnamespace box {}\n";
        assert_eq!(construct(pragma), Some(Namespace));

        // A guard's #else is conditional, and so is an #ifndef that does not
        // go straight to defining its macro.
        let other_branch = "#ifndef BOX_H\n#define BOX_H\n#else\nnamespace box {}\n#endif\n";
        assert_eq!(construct(other_branch), None);
        let not_a_guard = "#ifndef HAVE_BOX\nnamespace box {}\n#define HAVE_BOX\n#endif\n";
        assert_eq!(construct(not_a_guard), None);

        // Directives are not code, even when spliced over lines.
        let directive = "#define WRAP(x) \\\n  namespace x { }\nint f(void);\n";
        assert_eq!(construct(directive), None);
    }

    #[test]
    fn an_include_guard_comes_before_code_and_first_defines_its_name() {
        // Comments, blank lines and `#pragma` lines may sit between the
        // `#ifndef` and its `#define`. Directives may come before the
        // `#ifndef` (Qt includes qglobal.h first), code may not.
        for source in [
            "#ifndef GP_H\n#pragma once\n#define GP_H\n\
             namespace gp { inline int f_gp(void) { return 1; } }\n#endif\n",
            "#ifndef GP_H\n\n// the guard\n/* of gp.h */\n\n#define GP_H\nnamespace gp {}\n#endif\n",
            "#if !defined(GP_H)\n#pragma GCC system_header\n#define GP_H 1\nnamespace gp {}\n#endif\n",
            "#if !defined GP_H\n#pragma once\n#define GP_H\nnamespace gp {}\n#endif\n",
            "/* gp.h */\n#pragma once\n#ifndef GP_H\n#define GP_H\nnamespace gp {}\n#endif\n",
            "#include <gp_global.h>\n#ifndef GP_H\n#define GP_H\nnamespace gp {}\n#endif\n",
            "#ifndef __cplusplus\n#error gp.h is C++\n#endif\n\
             #ifndef GP_H\n#define GP_H\nnamespace gp {}\n#endif\n",
        ] {
            assert_eq!(construct(source), Some(Namespace), "{source}");
        }

        // Anything else before the `#define X` makes the `#ifndef X` a real
        // condition: a `#define` of another name, at its level or deeper (a
        // `#define X` after it does not make it a guard again), an
        // `#include`, code. So does the same pair nested in the guard, or
        // after code.
        for source in [
            "#ifndef GP_H\n#define GP_API\nnamespace gp {}\n#endif\n",
            "#ifndef GP_H\n#define GP_API\n#define GP_H\nnamespace gp {}\n#endif\n",
            "#ifndef GP_H\n#ifdef _WIN32\n#define GP_API\n#endif\n#define GP_H\nnamespace gp {}\n#endif\n",
            "#ifndef GP_H\n#if GP_STRICT\n#define GP_H\n#endif\nnamespace gp {}\n#endif\n",
            "#ifndef GP_H\n#include \"gp_config.h\"\n#define GP_H\nnamespace gp {}\n#endif\n",
            "#ifndef GP_H\nint gp_c(void);\n#define GP_H\nnamespace gp {}\n#endif\n",
            "#ifndef GP_H\n#define GP_H\n\
             #ifndef GP_CXX\n#define GP_CXX\nnamespace gp {}\n#endif\n#endif\n",
            "int gp_c(void);\n#ifndef GP_CXX\n#define GP_CXX\nnamespace gp {}\n#endif\n",
            "#ifndef GP_H\n#define GP_H\nint gp_c(void);\n#endif\n\
             #ifndef GP_CXX\n#define GP_CXX\nnamespace gp {}\n#endif\n",
            // `#pragma once` makes no conditional a guard.
            "#pragma once\n#ifdef __cplusplus\nnamespace gp {}\n#endif\n",
        ] {
            assert_eq!(construct(source), None, "{source}");
        }
    }

    #[test]
    fn literals_do_not_hide_or_invent_code() {
        // A comment opener in a string, in a directive or in code, does not
        // swallow what follows.
        let s = "#define OPEN \"/*\"\nconst char *o = \"/*\";\nnamespace x {}\n";
        assert_eq!(construct(s), Some(Namespace));
        // A raw string holds quotes and newlines.
        let raw = "const char *r = R\"js(\"; namespace y { \")js\";\nint f(void);\n";
        assert_eq!(construct(raw), None);
        // Digit separators are not character literals.
        let digits = "const long n = 1'000'000;\nnamespace z {}\n";
        assert_eq!(construct(digits), Some(Namespace));
    }
}
