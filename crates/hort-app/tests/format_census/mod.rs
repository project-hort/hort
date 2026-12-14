//! The enumeration half of `format_decision_census`: walks the production
//! module trees of the census scope and reports every site on the three
//! axes, keyed so that a line move does not invalidate a classification.
//!
//! Nothing in this module decides whether a site is a gate. It finds the
//! places a decision *could* differ by format, mechanically, and the
//! classified inventory in the test file says what each one is. Keeping the
//! two apart is what lets a reviewer read the inventory without reading the
//! lexer, and lets the lexer change without anyone re-reading the verdicts.
//!
//! The lexical discipline (comments blanked, literals reduced to a mark,
//! braces matched only on blanked text, `#[cfg(test)]` items removed per
//! item) is `rust_scan`'s, shared with every sibling guard.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::rust_scan::{
    blank_range, block_end, is_ident_byte, item_delimiter, line_of, mark_literals, parse_fns,
    skip_ws, LITERAL_MARK,
};

/// The crates whose production code the census reads. Format crates,
/// inbound and outbound adapters are where a per-format decision is
/// *supposed* to live; the question the census answers is which ones live
/// below them.
pub const SCOPE_CRATES: [&str; 3] = [
    "crates/hort-domain",
    "crates/hort-app",
    "crates/hort-config",
];

/// The port file that declares the format contract.
pub const FORMAT_PORT_FILE: &str = "crates/hort-domain/src/ports/format_handler.rs";

/// The trait every format implements. Every trait a member of it hands
/// back as `Option<&dyn …>` is a capability group of the same contract
/// (ADR 0005's accessor shape) and is enumerated with it, derived rather
/// than listed.
pub const FORMAT_TRAIT: &str = "FormatHandler";

/// The three enums the format-word vocabulary is derived from: every
/// format a repository can be (`RepositoryFormat`), every ecosystem an
/// SBOM component can carry (`Ecosystem`), and every format-specific
/// artifact kind the domain distinguishes (`ArtifactKind`). A word that
/// appears in a variant name of one of these names a format concept.
pub const VOCABULARY_ANCHORS: [&str; 3] = ["RepositoryFormat", "Ecosystem", "ArtifactKind"];

/// The methods whose first argument decides by string: equality, prefix,
/// suffix, containment, and keyed lookup.
pub const DECISION_METHODS: [&str; 12] = [
    "contains",
    "starts_with",
    "ends_with",
    "strip_prefix",
    "strip_suffix",
    "eq_ignore_ascii_case",
    "eq",
    "ne",
    "contains_key",
    "get",
    "trim_start_matches",
    "trim_end_matches",
];

/// The calls on a named string collection that read it as a set.
pub const SET_RECEIVER_CALLS: [&str; 5] = [
    ".contains(",
    ".iter()",
    ".into_iter()",
    ".binary_search(",
    ".get(",
];

/// Attribute spellings that make the item they precede test-only. The
/// exact `#[cfg(test)]` spelling is `rust_scan`'s; the two prefixes here
/// widen it for the census: an item compiled under `any(test, …)` exists
/// for the `test-support` feature, which only dev-dependencies enable, and
/// a bare `#[test]` / `#[tokio::test]` function outside a test module is
/// still a test.
pub const TEST_ONLY_ATTRIBUTE_PREFIXES: [&str; 4] = [
    "#[cfg(test)]",
    "#[cfg(any(test,",
    "#[test]",
    "#[tokio::test",
];

/// Which of the three enumerations found a site.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Axis {
    /// A string literal, or a named string constant, in a position that
    /// decides by its value.
    StringKeyed,
    /// A production use of a variant that names a format concept.
    Variant,
    /// A member of the format contract, a call to a format-named member,
    /// or a format-named module, function or type.
    Structural,
}

/// A site, keyed by where it is rather than by its line: the file, the
/// enclosing item (`Type::function`, a `const` name, or `<module>`), and
/// the token that decides.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SiteKey {
    pub file: String,
    pub item: String,
    pub token: String,
}

/// One enumerated site.
#[derive(Clone, Debug)]
pub struct Site {
    pub key: SiteKey,
    pub axis: Axis,
    /// How the token decides — `compare`, `pattern`, `call:<method>`,
    /// `index`, `member`, `member-of`, `named`, `format-key`, `use`,
    /// `member-decl`, `call`, `module`, `fn`, `type`.
    pub position: String,
    /// 1-based line of the first occurrence, for the failure message only.
    pub line: usize,
}

// ---------------------------------------------------------------------------
// Production sources: the module-tree walk
// ---------------------------------------------------------------------------

/// One production source file, lexed.
#[derive(Clone)]
pub struct SourceFile {
    /// Workspace-relative path.
    pub rel: String,
    pub raw: String,
    /// Comments blanked, every string literal reduced to [`LITERAL_MARK`]
    /// followed by spaces, and every test-only item blanked. Byte offsets
    /// and lines match `raw`.
    pub code: String,
    /// The string literals that survived the test-item pass, as spans into
    /// `raw` (and `code`).
    pub literals: Vec<(usize, usize)>,
    /// Every identifier of `code`, with the offsets it occurs at. Built once
    /// so that looking a name up is not a scan of the file.
    pub idents: HashMap<String, Vec<usize>>,
    pub index: ItemIndex,
}

/// Every identifier token of `code` with its offsets. A token that starts
/// with a digit is a number, not an identifier.
pub fn ident_index(code: &str) -> HashMap<String, Vec<usize>> {
    let bytes = code.as_bytes();
    let mut out: HashMap<String, Vec<usize>> = HashMap::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_byte(bytes[i]) {
            let end = ident_end(bytes, i);
            if !bytes[i].is_ascii_digit() {
                out.entry(code[i..end].to_owned()).or_default().push(i);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

impl SourceFile {
    fn new(rel: &str, raw: String, code: String, literals: Vec<(usize, usize)>) -> Self {
        let idents = ident_index(&code);
        let index = ItemIndex::build(&code, &idents);
        SourceFile {
            rel: rel.to_owned(),
            raw,
            code,
            literals,
            idents,
            index,
        }
    }

    /// Offsets of `word` as a whole identifier token.
    pub fn offsets(&self, word: &str) -> &[usize] {
        self.idents.get(word).map_or(&[], Vec::as_slice)
    }
}

/// Blank every item carrying an attribute that starts with `prefix`.
/// Matched on the literal-marked text, so a prefix spelled inside a comment
/// or a string is not an attribute.
pub fn blank_attributed_items(text: &str, prefix: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut cursor = 0usize;
    while let Some(found) = text[cursor..].find(prefix) {
        let at = cursor + found;
        // The attribute ends at its matching `]`.
        let mut depth = 0usize;
        let mut attr_end = at;
        for (offset, byte) in bytes.iter().enumerate().skip(at + 1) {
            match byte {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        attr_end = offset + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = match item_delimiter(bytes, attr_end) {
            Some((brace, b'{')) => match block_end(bytes, brace) {
                Some(close) => {
                    let next = skip_ws(bytes, close + 1);
                    if bytes.get(next) == Some(&b';') {
                        next + 1
                    } else {
                        close + 1
                    }
                }
                None => bytes.len(),
            },
            Some((terminator, _)) => terminator + 1,
            None => bytes.len(),
        };
        blank_range(&mut out, at, end);
        cursor = end.max(at + 1);
    }
    String::from_utf8(out).expect("blanking replaces whole items with ASCII spaces")
}

/// Lex one file into its production text.
pub fn lex(rel: &str, raw: String) -> SourceFile {
    let (marked, spans) = mark_literals(&raw);
    let mut code = marked;
    for prefix in TEST_ONLY_ATTRIBUTE_PREFIXES {
        code = blank_attributed_items(&code, prefix);
    }
    let literals = spans
        .into_iter()
        .filter(|(start, _)| code.as_bytes()[*start] == LITERAL_MARK)
        .collect();
    SourceFile::new(rel, raw, code, literals)
}

/// True when the keyword at `at` starts an item rather than appearing in
/// a type or an expression (`-> impl Trait`, `&'static str`, `*const T`,
/// `<const N: usize>`).
fn at_item_position(bytes: &[u8], at: usize) -> bool {
    if at > 0 && (is_ident_byte(bytes[at - 1]) || bytes[at - 1] == b'\'') {
        return false;
    }
    let Some(prev) = prev_sig(bytes, at) else {
        return true;
    };
    match bytes[prev] {
        b'}' | b';' | b']' | b'{' | b')' => true,
        byte if is_ident_byte(byte) => matches!(
            ident_ending_at(bytes, prev).1,
            "pub" | "unsafe" | "default" | "async" | "extern"
        ),
        _ => false,
    }
}

/// A `mod <name>;` declaration: its offset and name.
type ExternalModule = (usize, String);
/// An inline `mod <name> { … }` block: its name and brace offsets.
type InlineModule = (String, usize, usize);

/// Every `mod <name>;` item, plus the inline module blocks.
fn module_declarations(file: &SourceFile) -> (Vec<ExternalModule>, Vec<InlineModule>) {
    let code = file.code.as_str();
    let bytes = code.as_bytes();
    let mut external = Vec::new();
    let mut inline = Vec::new();
    for &at in file.offsets("mod") {
        if !at_item_position(bytes, at) {
            continue;
        }
        let name_at = skip_ws(bytes, at + 3);
        let name_end = ident_end(bytes, name_at);
        if name_end == name_at {
            continue;
        }
        let name = code[name_at..name_end].to_owned();
        let after = skip_ws(bytes, name_end);
        match bytes.get(after) {
            Some(b';') => external.push((at, name)),
            Some(b'{') => {
                let close = block_end(bytes, after).unwrap_or(bytes.len());
                inline.push((name, after, close));
            }
            _ => {}
        }
    }
    (external, inline)
}

/// Walk one crate's module tree from `src/lib.rs`, following `mod x;`
/// declarations in the text `lexed` produces. Returns the files reached.
///
/// With the production lexer, a module declared under a test-only
/// attribute is never reached, which is how `*_tests.rs`, `tests.rs` and
/// `test_support.rs` leave the corpus — by how they are compiled, not by a
/// name pattern. A production `#[path]` attribute is not followed: none
/// exists today, and [`assert_no_production_path_attribute`] makes the
/// first one fail loudly instead of silently dropping a file.
pub fn walk_crate(
    root: &Path,
    crate_dir: &str,
    lexed: &dyn Fn(&str, String) -> SourceFile,
    follow_path_attributes: bool,
) -> Vec<SourceFile> {
    let lib = root.join(crate_dir).join("src").join("lib.rs");
    let mut pending: Vec<(PathBuf, PathBuf)> = vec![(
        lib.clone(),
        lib.parent().expect("lib.rs has a dir").to_path_buf(),
    )];
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out = Vec::new();
    while let Some((path, module_dir)) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} must be readable UTF-8: {e}", path.display()));
        let rel = relative(root, &path);
        let file = lexed(&rel, raw);
        let (external, inline) = module_declarations(&file);
        for (at, name) in external {
            let mut dir = module_dir.clone();
            for (inline_name, open, close) in &inline {
                if *open < at && at < *close {
                    dir = dir.join(inline_name);
                }
            }
            let path_attr = if follow_path_attributes {
                path_attribute_before(&file.raw, &file.code, at)
            } else {
                None
            };
            let target = match path_attr {
                // A `#[path]` outside an inline module block is relative to
                // the directory of the file that declares it.
                Some(explicit) => path
                    .parent()
                    .expect("a source file has a dir")
                    .join(explicit),
                None => {
                    let flat = dir.join(format!("{name}.rs"));
                    if flat.exists() {
                        flat
                    } else {
                        dir.join(&name).join("mod.rs")
                    }
                }
            };
            assert!(
                target.exists(),
                "{rel}: `mod {name};` resolves to {} which does not exist — the census walk \
                 cannot follow this module, so its production code would be silently unread",
                target.display()
            );
            let child_dir = if target.file_name().is_some_and(|n| n == "mod.rs") {
                target.parent().expect("mod.rs has a dir").to_path_buf()
            } else {
                target.with_extension("")
            };
            pending.push((target, child_dir));
        }
        out.push(file);
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    out
}

/// The `#[path = "…"]` value attached to the `mod` at `mod_at`, read from
/// the raw source because the literal is blanked in `code`.
fn path_attribute_before(raw: &str, code: &str, mod_at: usize) -> Option<String> {
    let bytes = code.as_bytes();
    let mut cursor = mod_at;
    loop {
        let prev = prev_sig(bytes, cursor)?;
        if bytes[prev] != b']' {
            return None;
        }
        let open = crate::rust_scan::match_back(bytes, prev, b'[', b']')?;
        if open == 0 || bytes[open - 1] != b'#' {
            return None;
        }
        let attr = &raw[open - 1..=prev];
        if let Some(rest) = attr.strip_prefix("#[path") {
            let first = rest.find('"')?;
            let second = rest[first + 1..].find('"')?;
            return Some(rest[first + 1..first + 1 + second].to_owned());
        }
        cursor = open - 1;
    }
}

/// Every production source file in the census scope.
pub fn production_sources(root: &Path) -> Vec<SourceFile> {
    let mut out = Vec::new();
    for crate_dir in SCOPE_CRATES {
        out.extend(walk_crate(root, crate_dir, &lex, false));
    }
    out
}

/// Every `.rs` file a crate compiles in any configuration — the walk with
/// test-only declarations and `#[path]` followed.
pub fn all_compiled_files(root: &Path, crate_dir: &str) -> BTreeSet<String> {
    // Only `mod` declarations are read on this walk, so the item index is
    // left empty.
    let comments_only = |rel: &str, raw: String| {
        let (marked, _) = mark_literals(&raw);
        let idents = ident_index(&marked);
        SourceFile {
            rel: rel.to_owned(),
            raw,
            code: marked,
            literals: Vec::new(),
            idents,
            index: ItemIndex::default(),
        }
    };
    walk_crate(root, crate_dir, &comments_only, true)
        .into_iter()
        .map(|f| f.rel)
        .collect()
}

/// Every `.rs` file on disk under a crate's `src/`.
pub fn files_on_disk(root: &Path, crate_dir: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    crate::rust_scan::walk_rust(&root.join(crate_dir).join("src"), &mut |path| {
        out.insert(relative(root, path));
    });
    out
}

/// A production `#[path]` attribute is a module the walk would not
/// follow. None exists; this keeps it that way loudly.
pub fn assert_no_production_path_attribute(files: &[SourceFile]) {
    for file in files {
        assert!(
            !file.code.contains("#[path"),
            "{}: a production `#[path]` attribute — the census walk resolves modules by \
             name and would silently skip the file it names; teach `walk_crate` to follow it",
            file.rel
        );
    }
}

pub fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("scanned path is under the workspace root")
        .to_string_lossy()
        .replace('\\', "/")
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

pub fn prev_sig(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    while i > 0 {
        i -= 1;
        if !bytes[i].is_ascii_whitespace() {
            return Some(i);
        }
    }
    None
}

pub fn next_sig(bytes: &[u8], at: usize) -> Option<usize> {
    let i = skip_ws(bytes, at);
    (i < bytes.len()).then_some(i)
}

/// The identifier that ends at `end` (inclusive): `(start, word)`.
pub fn ident_ending_at(bytes: &[u8], end: usize) -> (usize, &str) {
    let mut start = end + 1;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    let word = std::str::from_utf8(&bytes[start..=end]).unwrap_or("");
    (start, word)
}

pub fn ident_end(bytes: &[u8], from: usize) -> usize {
    let mut end = from;
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    end
}

/// Split an identifier into lowercase words: `snake_case`,
/// `SCREAMING_CASE` and `CamelCase` (`PyPI` → `py`, `pi`;
/// `OciImage` → `oci`, `image`).
pub fn words(ident: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in ident.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let chars: Vec<char> = part.chars().collect();
        let mut current = String::new();
        for (i, ch) in chars.iter().enumerate() {
            let boundary = i > 0
                && ch.is_ascii_uppercase()
                && (chars[i - 1].is_ascii_lowercase()
                    || chars[i - 1].is_ascii_digit()
                    || (chars[i - 1].is_ascii_uppercase()
                        && chars.get(i + 1).is_some_and(char::is_ascii_lowercase)));
            if boundary && !current.is_empty() {
                out.push(current.to_ascii_lowercase());
                current = String::new();
            }
            current.push(*ch);
        }
        if !current.is_empty() {
            out.push(current.to_ascii_lowercase());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The item index
// ---------------------------------------------------------------------------

/// A named region of a file: `[start, end)`.
#[derive(Clone, Debug, Default)]
pub struct Region {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

/// A `const` or `static` item.
#[derive(Clone, Debug, Default)]
pub struct ConstItem {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub ty: String,
    /// The initializer, `=` excluded, `;` excluded. Empty for a bodiless
    /// associated const.
    pub init: (usize, usize),
}

/// An `enum` item.
#[derive(Clone, Debug, Default)]
pub struct EnumItem {
    pub name: String,
    pub body: (usize, usize),
    pub variants: Vec<String>,
}

/// The items of one file that sites are attributed to.
#[derive(Clone, Debug, Default)]
pub struct ItemIndex {
    pub fns: Vec<Region>,
    pub consts: Vec<ConstItem>,
    /// `impl` blocks, named by their self type.
    pub impls: Vec<Region>,
    pub traits: Vec<Region>,
    pub enums: Vec<EnumItem>,
    /// `struct`, `enum`, `trait` and `type` items: `(name, offset)`.
    pub types: Vec<(String, usize)>,
}

impl ItemIndex {
    pub fn build(code: &str, idents: &HashMap<String, Vec<usize>>) -> Self {
        let bytes = code.as_bytes();
        let offsets = |word: &str| idents.get(word).cloned().unwrap_or_default();
        let mut index = ItemIndex::default();
        for item in parse_fns(code) {
            if item.span.1 > item.span.0 {
                index.fns.push(Region {
                    name: item.name,
                    start: item.span.0,
                    end: item.span.1,
                });
            }
        }
        for at in offsets("impl") {
            if !at_item_position(bytes, at) {
                continue;
            }
            let Some((open, b'{')) = item_delimiter(bytes, at + 4) else {
                continue;
            };
            let close = block_end(bytes, open).unwrap_or(bytes.len());
            index.impls.push(Region {
                name: impl_self_type(&code[at + 4..open]),
                start: at,
                end: close + 1,
            });
        }
        for at in offsets("trait") {
            if !at_item_position(bytes, at) {
                continue;
            }
            let name_at = skip_ws(bytes, at + 5);
            let name_end = ident_end(bytes, name_at);
            let Some(open) = code[name_end..].find('{').map(|o| name_end + o) else {
                continue;
            };
            let close = block_end(bytes, open).unwrap_or(bytes.len());
            let name = code[name_at..name_end].to_owned();
            index.types.push((name.clone(), at));
            index.traits.push(Region {
                name,
                start: at,
                end: close + 1,
            });
        }
        for keyword in ["const", "static"] {
            for at in offsets(keyword) {
                if !at_item_position(bytes, at) {
                    continue;
                }
                let mut name_at = skip_ws(bytes, at + keyword.len());
                if code[name_at..].starts_with("mut ") {
                    name_at = skip_ws(bytes, name_at + 3);
                }
                let name_end = ident_end(bytes, name_at);
                if name_end == name_at || &code[name_at..name_end] == "fn" {
                    continue;
                }
                let colon = skip_ws(bytes, name_end);
                if bytes.get(colon) != Some(&b':') {
                    continue;
                }
                if let Some(item) = const_item(code, at, name_at, name_end, colon) {
                    index.consts.push(item);
                }
            }
        }
        for keyword in ["struct", "type"] {
            for at in offsets(keyword) {
                if !at_item_position(bytes, at) {
                    continue;
                }
                let name_at = skip_ws(bytes, at + keyword.len());
                let name_end = ident_end(bytes, name_at);
                if name_end > name_at {
                    index.types.push((code[name_at..name_end].to_owned(), at));
                }
            }
        }
        for at in offsets("enum") {
            if !at_item_position(bytes, at) {
                continue;
            }
            let name_at = skip_ws(bytes, at + 4);
            let name_end = ident_end(bytes, name_at);
            let Some(open) = code[name_end..].find('{').map(|o| name_end + o) else {
                continue;
            };
            let close = block_end(bytes, open).unwrap_or(bytes.len());
            let name = code[name_at..name_end].to_owned();
            index.types.push((name.clone(), at));
            index.enums.push(EnumItem {
                variants: enum_variants(&code[open + 1..close]),
                name,
                body: (open + 1, close),
            });
        }
        index
    }

    /// The innermost `fn` containing `at`, else the `const`/`static`.
    pub fn enclosing_item(&self, at: usize) -> Option<(String, usize)> {
        let function = self
            .fns
            .iter()
            .filter(|f| f.start <= at && at < f.end)
            .max_by_key(|f| f.start)
            .map(|f| (f.name.clone(), f.start));
        let constant = self
            .consts
            .iter()
            .filter(|c| c.start <= at && at < c.end)
            .max_by_key(|c| c.start)
            .map(|c| (c.name.clone(), c.start));
        match (function, constant) {
            (Some(f), Some(c)) => Some(if c.1 > f.1 { c } else { f }),
            (f, c) => f.or(c),
        }
    }

    /// The `impl` or `trait` block containing `at`, by name.
    pub fn enclosing_owner(&self, at: usize) -> Option<&str> {
        self.impls
            .iter()
            .chain(self.traits.iter())
            .filter(|r| r.start <= at && at < r.end)
            .max_by_key(|r| r.start)
            .map(|r| r.name.as_str())
    }

    /// `Owner::item`, `item`, or `<module>` for `at`.
    pub fn item_name(&self, at: usize) -> String {
        match self.enclosing_item(at) {
            Some((name, start)) => match self.enclosing_owner(start) {
                Some(owner) => format!("{owner}::{name}"),
                None => name,
            },
            None => match self.enclosing_owner(at) {
                Some(owner) => format!("{owner}::<impl>"),
                None => "<module>".to_owned(),
            },
        }
    }

    /// The `const`/`static` whose initializer holds `at`.
    pub fn const_holding(&self, at: usize) -> Option<&ConstItem> {
        self.consts
            .iter()
            .filter(|c| c.init.0 <= at && at < c.init.1)
            .max_by_key(|c| c.start)
    }

    /// True when `at` lies inside some enum's declaration body.
    pub fn in_enum_body(&self, at: usize) -> bool {
        self.enums.iter().any(|e| e.body.0 <= at && at < e.body.1)
    }
}

fn const_item(
    code: &str,
    at: usize,
    name_at: usize,
    name_end: usize,
    colon: usize,
) -> Option<ConstItem> {
    let bytes = code.as_bytes();
    let mut depth = 0i32;
    let mut angle = 0i32;
    let mut eq = None;
    let mut end = None;
    let mut i = colon + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            b'<' if eq.is_none() => angle += 1,
            b'>' if eq.is_none() && bytes[i - 1] != b'-' => angle -= 1,
            b'=' if eq.is_none() && depth == 0 && angle <= 0 => eq = Some(i),
            b';' if depth == 0 => {
                end = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }
    let end = end?;
    let ty_end = eq.unwrap_or(end);
    Some(ConstItem {
        name: code[name_at..name_end].to_owned(),
        start: at,
        end: end + 1,
        ty: code[colon + 1..ty_end].trim().to_owned(),
        init: eq.map_or((end, end), |e| (e + 1, end)),
    })
}

/// The self type of an `impl` header (`<T> Trait<X> for path::Type<T>`).
fn impl_self_type(header: &str) -> String {
    let bytes = header.as_bytes();
    // Skip the impl's own generic parameter list.
    let mut start = skip_ws(bytes, 0);
    if bytes.get(start) == Some(&b'<') {
        let mut depth = 0i32;
        for (i, byte) in bytes.iter().enumerate().skip(start) {
            match byte {
                b'<' => depth += 1,
                b'>' => {
                    depth -= 1;
                    if depth == 0 {
                        start = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    let rest = &header[start..];
    // ` for ` at angle depth zero separates the trait from the self type.
    let mut depth = 0i32;
    let mut self_at = 0usize;
    let rb = rest.as_bytes();
    for i in 0..rb.len() {
        match rb[i] {
            b'<' => depth += 1,
            b'>' if i == 0 || rb[i - 1] != b'-' => depth -= 1,
            b'f' if depth == 0
                && rest[i..].starts_with("for")
                && (i == 0 || !is_ident_byte(rb[i - 1]))
                && rb.get(i + 3).is_some_and(u8::is_ascii_whitespace) =>
            {
                self_at = i + 3;
            }
            _ => {}
        }
    }
    let ty = rest[self_at..]
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("'static ")
        .trim_start_matches("mut ")
        .trim_start_matches("dyn ")
        .trim();
    let path_end = ty
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .unwrap_or(ty.len());
    ty[..path_end].rsplit("::").next().unwrap_or("").to_owned()
}

/// Variant names of an enum body (attributes skipped).
fn enum_variants(body: &str) -> Vec<String> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut expect = true;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => expect = true,
            b'#' if depth == 0 => {
                // Step over `#[…]` as a unit.
                if let Some(open) = body[i..].find('[').map(|o| i + o) {
                    let mut d = 0i32;
                    let mut j = open;
                    while j < bytes.len() {
                        match bytes[j] {
                            b'[' => d += 1,
                            b']' => {
                                d -= 1;
                                if d == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                    i = j;
                }
            }
            byte if expect && depth == 0 && (byte.is_ascii_alphabetic() || byte == b'_') => {
                let end = ident_end(bytes, i);
                out.push(body[i..end].to_owned());
                expect = false;
                i = end;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Axis 1 — string-keyed positions
// ---------------------------------------------------------------------------

/// The decision position of the token spanning `[start, end)` in `code`,
/// or `None` when its value decides nothing there.
///
/// `literal_starts` lets the alternation rule tell `"a" | "b"` (a pattern)
/// from `|x| "b"` (a closure returning a literal).
pub fn decision_position(
    code: &[u8],
    start: usize,
    end: usize,
    literal_starts: &BTreeSet<usize>,
) -> Option<String> {
    let (mut start, mut end) = (start, end);
    // Unwrap `Some(..)` / `Ok(..)` / `Err(..)` and borrows, so
    // `x.as_deref() == Some("npm")` reads as the comparison it is.
    loop {
        let p = skip_back_refs(code, prev_sig(code, start)?);
        let n = next_sig(code, end)?;
        if code[p] == b'(' && code[n] == b')' {
            if let Some(before) = prev_sig(code, p) {
                let (ident_start, word) = ident_ending_at(code, before);
                if matches!(word, "Some" | "Ok" | "Err") {
                    start = ident_start;
                    end = n + 1;
                    continue;
                }
            }
        }
        break;
    }
    let p = skip_back_refs(code, prev_sig(code, start)?);
    let n = next_sig(code, end).unwrap_or(code.len());
    let two_before = if p >= 1 {
        &code[p - 1..=p]
    } else {
        &code[p..=p]
    };
    let two_after = code.get(n..n + 2).unwrap_or(&[]);

    if two_before == b"==" || two_before == b"!=" || two_after == b"==" || two_after == b"!=" {
        return Some("compare".to_owned());
    }
    if code[p] == b'(' {
        if let Some(before) = prev_sig(code, p) {
            let (ident_start, word) = ident_ending_at(code, before);
            if DECISION_METHODS.contains(&word) {
                if let Some(dot) = ident_start
                    .checked_sub(1)
                    .and_then(|i| prev_sig(code, i + 1))
                {
                    if code[dot] == b'.' || code[dot] == b':' {
                        return Some(format!("call:{word}"));
                    }
                }
            }
        }
    }
    if code[p] == b'[' && code.get(n) == Some(&b']') {
        if let Some(before) = prev_sig(code, p) {
            if is_ident_byte(code[before]) || matches!(code[before], b')' | b']' | b'?') {
                return Some("index".to_owned());
            }
        }
    }
    if in_matches_pattern(code, start) {
        return Some("pattern".to_owned());
    }
    let next_is_arrow = two_after == b"=>";
    let next_is_alt = code.get(n) == Some(&b'|')
        && code.get(n + 1) != Some(&b'|')
        && code.get(n + 1) != Some(&b'=');
    let next_is_guard =
        code[n..].starts_with(b"if") && code.get(n + 2).is_some_and(|b| !is_ident_byte(*b));
    let prev_is_alt = code[p] == b'|'
        && (p == 0 || code[p - 1] != b'|')
        && prev_sig(code, p).is_some_and(|before| {
            literal_starts.contains(&before)
                || code[before] == b')'
                || literal_starts.contains(&ident_ending_at(code, before).0)
        });
    if (next_is_arrow || next_is_alt || next_is_guard || prev_is_alt) && in_match_block(code, start)
    {
        return Some("pattern".to_owned());
    }
    if in_collection_literal(code, start) {
        return Some("member".to_owned());
    }
    None
}

/// Step back over `&`, `*` and `&mut` before a token.
fn skip_back_refs(code: &[u8], mut p: usize) -> usize {
    loop {
        if code[p] == b'&' || code[p] == b'*' {
            if p >= 1 && code[p - 1] == b'&' {
                // `&&` is a logical and, not a double borrow.
                return p;
            }
            match prev_sig(code, p) {
                Some(q) => p = q,
                None => return p,
            }
        } else {
            return p;
        }
    }
}

/// The innermost unmatched opening delimiter before `at`.
fn enclosing_open(code: &[u8], at: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = at;
    while i > 0 {
        i -= 1;
        match code[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

/// The macro name owning the `(` at `open`, when it is a macro call.
fn macro_owning(code: &[u8], open: usize) -> Option<&str> {
    let bang = prev_sig(code, open)?;
    if code[bang] != b'!' {
        return None;
    }
    let before = prev_sig(code, bang)?;
    Some(ident_ending_at(code, before).1)
}

/// True when `at` is in the pattern argument of a `matches!` (after its
/// first top-level comma), walking out through tuple parentheses.
fn in_matches_pattern(code: &[u8], at: usize) -> bool {
    let mut cursor = at;
    while let Some(open) = enclosing_open(code, cursor) {
        if code[open] == b'(' {
            if macro_owning(code, open) == Some("matches") {
                let mut depth = 0i32;
                for byte in &code[open + 1..at] {
                    match byte {
                        b'(' | b'[' | b'{' => depth += 1,
                        b')' | b']' | b'}' => depth -= 1,
                        b',' if depth == 0 => return true,
                        _ => {}
                    }
                }
                return false;
            }
            if is_tuple_paren(code, open) || is_some_like_paren(code, open) {
                cursor = open;
                continue;
            }
            return false;
        }
        if code[open] == b'[' {
            cursor = open;
            continue;
        }
        return false;
    }
    false
}

/// True when `at` is in a pattern position of a `match` block: walking out
/// through tuple and tuple-struct parentheses and slice brackets reaches a
/// `{` rather than a call or a macro argument list.
fn in_match_block(code: &[u8], at: usize) -> bool {
    let mut cursor = at;
    while let Some(open) = enclosing_open(code, cursor) {
        match code[open] {
            b'{' => return true,
            b'[' => cursor = open,
            b'(' if is_tuple_paren(code, open) || is_some_like_paren(code, open) => cursor = open,
            _ => return false,
        }
    }
    false
}

fn is_tuple_paren(code: &[u8], open: usize) -> bool {
    prev_sig(code, open).is_none_or(|before| {
        !(is_ident_byte(code[before]) || matches!(code[before], b'!' | b'>' | b')' | b']'))
    })
}

/// A tuple-struct pattern spelled with an upper-case path (`Some(`,
/// `Kind::Named(`), which a pattern can nest inside.
fn is_some_like_paren(code: &[u8], open: usize) -> bool {
    prev_sig(code, open).is_some_and(|before| {
        is_ident_byte(code[before])
            && ident_ending_at(code, before)
                .1
                .starts_with(|c: char| c.is_ascii_uppercase())
    })
}

/// True when `at` is an element of an array or `vec!` literal — walking
/// out through tuple parentheses and struct-literal braces — rather than an
/// argument, an index or a block statement.
fn in_collection_literal(code: &[u8], at: usize) -> bool {
    let mut cursor = at;
    while let Some(open) = enclosing_open(code, cursor) {
        match code[open] {
            b'[' => {
                let Some(before) = prev_sig(code, open) else {
                    return true;
                };
                if code[before] == b'#' {
                    return false;
                }
                return !(is_ident_byte(code[before])
                    || matches!(code[before], b')' | b']' | b'?'));
            }
            b'(' if is_tuple_paren(code, open) => cursor = open,
            b'{' if is_struct_literal_brace(code, open) => cursor = open,
            _ => return false,
        }
    }
    false
}

fn is_struct_literal_brace(code: &[u8], open: usize) -> bool {
    prev_sig(code, open).is_some_and(|before| {
        is_ident_byte(code[before])
            && ident_ending_at(code, before)
                .1
                .starts_with(|c: char| c.is_ascii_uppercase())
    })
}

/// The text between a string literal's delimiters, as written.
pub fn literal_value(raw: &str, start: usize, end: usize) -> &str {
    let text = &raw[start..end];
    match (text.find('"'), text.rfind('"')) {
        (Some(open), Some(close)) if close > open => &text[open + 1..close],
        _ => text,
    }
}

/// A literal shaped like a key rather than prose: no whitespace, only the
/// characters identifiers, paths, media types and key prefixes are made
/// of, and short.
pub fn is_key_like(value: &str) -> bool {
    (2..=80).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:/+-".contains(&b))
}

/// The content of a string literal for its token: the text between the
/// delimiters, newlines escaped, long values cut.
pub fn literal_token(raw: &str, start: usize, end: usize) -> String {
    let text = &raw[start..end];
    let open = text.find('"').unwrap_or(0);
    let close = text.rfind('"').unwrap_or(text.len());
    let body = if close > open {
        &text[open + 1..close]
    } else {
        text
    };
    // A `\` line continuation swallows the newline and the indentation
    // after it, as rustc reads it.
    let mut joined = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(at) = rest.find("\\\n") {
        joined.push_str(&rest[..at]);
        rest = rest[at + 2..].trim_start();
    }
    joined.push_str(rest);
    let flat: String = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = flat.chars().take(60).collect();
    if cut.len() < flat.len() {
        format!("lit:{cut}…")
    } else {
        format!("lit:{cut}")
    }
}

/// The derived context every per-file scan needs.
#[derive(Clone, Debug, Default)]
pub struct Context {
    /// Every `const`/`static` in scope that holds a string: by name.
    pub string_consts: BTreeSet<String>,
    /// The format-word vocabulary, homonyms removed.
    pub vocabulary: BTreeSet<String>,
    /// `Enum` → the variants whose uses are sites.
    pub correlated: BTreeMap<String, BTreeSet<String>>,
    /// Members of the format contract whose name carries a format word:
    /// their call sites are sites.
    pub format_named_members: BTreeSet<String>,
}

/// True when a `const`/`static` holds a string — its type names `str`, or
/// its initializer carries a string literal.
pub fn holds_string(file: &SourceFile, item: &ConstItem) -> bool {
    item.ty.contains("str")
        || file
            .literals
            .iter()
            .any(|(s, _)| item.init.0 <= *s && *s < item.init.1)
}

/// True when a constant's name, or the value of a literal in its
/// initializer, carries a format word: a constant like that decides by
/// format wherever it is handed — a cache key builder, a metric label, an
/// edge kind — without ever sitting in a comparison.
pub fn format_bearing(file: &SourceFile, item: &ConstItem, vocabulary: &BTreeSet<String>) -> bool {
    names_a_format(&item.name, vocabulary)
        || file
            .literals
            .iter()
            .filter(|(s, _)| item.init.0 <= *s && *s < item.init.1)
            .any(|(s, e)| names_a_format(&file.raw[*s..*e], vocabulary))
}

/// Axis 1 for one file.
pub fn string_keyed_sites(file: &SourceFile, ctx: &Context) -> Vec<Site> {
    let code = file.code.as_bytes();
    let literal_starts: BTreeSet<usize> = file.literals.iter().map(|(s, _)| *s).collect();
    let mut out = Vec::new();

    // A string held by a named constant: the elements of a collection, or
    // the scalar statement itself. Decided wholesale, before positions —
    // a constant's initializer is the fact, wherever its readers are.
    for item in &file.index.consts {
        if item.name == "_" || !holds_string(file, item) || item.init.0 == item.init.1 {
            continue;
        }
        let owner = file.index.enclosing_owner(item.start);
        let item_name = match owner {
            Some(o) => format!("{o}::{}", item.name),
            None => item.name.clone(),
        };
        let init = &file.code[item.init.0..item.init.1];
        let collection = init.contains('[');
        let line = line_of(&file.code, item.start);
        if !collection && !format_bearing(file, item, &ctx.vocabulary) {
            // A scalar constant that names no format decides by format only
            // through a reader, and a reader in a deciding position is a
            // site of its own below.
            continue;
        }
        if collection {
            for (s, e) in &file.literals {
                if item.init.0 <= *s && *s < item.init.1 {
                    out.push(Site {
                        key: SiteKey {
                            file: file.rel.clone(),
                            item: item_name.clone(),
                            token: literal_token(&file.raw, *s, *e),
                        },
                        axis: Axis::StringKeyed,
                        position: "member".to_owned(),
                        line: line_of(&file.code, *s),
                    });
                }
            }
        } else {
            out.push(Site {
                key: SiteKey {
                    file: file.rel.clone(),
                    item: item_name,
                    token: format!("const:{}", item.name),
                },
                axis: Axis::StringKeyed,
                position: "named".to_owned(),
                line,
            });
        }
    }

    // Literals outside constants: by position, or — wherever they stand —
    // when the literal is a key that names a format. A key like that is
    // handed to an edge, a task kind, a payload field or a label inline,
    // and decides by format there without any comparison in sight.
    for (s, e) in &file.literals {
        if file.index.const_holding(*s).is_some() {
            continue;
        }
        let position = decision_position(code, *s, *e, &literal_starts).or_else(|| {
            let value = literal_value(&file.raw, *s, *e);
            (is_key_like(value) && names_a_format(value, &ctx.vocabulary))
                .then(|| "format-key".to_owned())
        });
        let Some(position) = position else {
            continue;
        };
        out.push(Site {
            key: SiteKey {
                file: file.rel.clone(),
                item: file.index.item_name(*s),
                token: literal_token(&file.raw, *s, *e),
            },
            axis: Axis::StringKeyed,
            position,
            line: line_of(&file.code, *s),
        });
    }

    // Named string constants read in a deciding position.
    for name in &ctx.string_consts {
        for &at in file.offsets(name) {
            // Its own definition is the `named` / `member` site above.
            if file
                .index
                .consts
                .iter()
                .any(|c| c.name == *name && c.start <= at && at < c.init.0.max(c.start + 1))
            {
                continue;
            }
            let mut start = at;
            // Extend over a path prefix: `module::NAME`, `Self::NAME`.
            while start >= 3 && &code[start - 2..start] == b"::" {
                let (seg_start, seg) = ident_ending_at(code, start - 3);
                if seg.is_empty() {
                    break;
                }
                start = seg_start;
            }
            let end = at + name.len();
            let after = &file.code[end..];
            let position = if SET_RECEIVER_CALLS
                .iter()
                .any(|call| after.starts_with(call))
            {
                Some("member-of".to_owned())
            } else {
                decision_position(code, start, end, &literal_starts)
            };
            let Some(position) = position else {
                continue;
            };
            out.push(Site {
                key: SiteKey {
                    file: file.rel.clone(),
                    item: file.index.item_name(at),
                    token: format!("const:{name}"),
                },
                axis: Axis::StringKeyed,
                position,
                line: line_of(&file.code, at),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Axis 2 — format-correlated variants
// ---------------------------------------------------------------------------

/// Every enum declared in scope: name → (file, variants).
pub fn enum_census(files: &[SourceFile]) -> BTreeMap<String, Vec<(String, Vec<String>)>> {
    let mut out: BTreeMap<String, Vec<(String, Vec<String>)>> = BTreeMap::new();
    for file in files {
        for item in &file.index.enums {
            out.entry(item.name.clone())
                .or_default()
                .push((file.rel.clone(), item.variants.clone()));
        }
    }
    out
}

/// The format-word vocabulary: every word of every variant of the anchor
/// enums, less the homonyms.
pub fn vocabulary(
    enums: &BTreeMap<String, Vec<(String, Vec<String>)>>,
    homonyms: &[(&str, &str)],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for anchor in VOCABULARY_ANCHORS {
        let declared = enums.get(anchor).unwrap_or_else(|| {
            panic!("vocabulary anchor `{anchor}` is no longer declared in scope")
        });
        for (_, variants) in declared {
            for variant in variants {
                out.extend(words(variant));
            }
        }
    }
    for (word, _) in homonyms {
        out.remove(*word);
    }
    out
}

/// True when any word of `ident` is in the vocabulary.
pub fn names_a_format(ident: &str, vocabulary: &BTreeSet<String>) -> bool {
    words(ident).iter().any(|w| vocabulary.contains(w))
}

/// The file's module name: its stem, or its directory for `mod.rs`/`lib.rs`.
pub fn module_stem(rel: &str) -> &str {
    let path = Path::new(rel);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem == "mod" || stem == "lib" {
        path.parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or(stem)
    } else {
        stem
    }
}

/// Variants the vocabulary marks as candidates: a variant naming a format
/// word, or any variant of an enum whose own name or module does.
pub fn candidate_variants(
    files: &[SourceFile],
    vocabulary: &BTreeSet<String>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for file in files {
        let module_named = names_a_format(module_stem(&file.rel), vocabulary);
        for item in &file.index.enums {
            let enum_named = module_named || names_a_format(&item.name, vocabulary);
            for variant in &item.variants {
                if enum_named || names_a_format(variant, vocabulary) {
                    out.entry(item.name.clone())
                        .or_default()
                        .insert(variant.clone());
                }
            }
        }
    }
    out
}

/// Axis 2 for one file: every use of a correlated variant.
pub fn variant_sites(file: &SourceFile, ctx: &Context) -> Vec<Site> {
    let code = file.code.as_bytes();
    let mut found: BTreeMap<SiteKey, usize> = BTreeMap::new();
    for (enumeration, variants) in &ctx.correlated {
        // `Enum::Variant` anywhere, and `Self::Variant` inside the enum's
        // own impl blocks.
        let self_regions: Vec<(usize, usize)> = file
            .index
            .impls
            .iter()
            .filter(|r| r.name == *enumeration)
            .map(|r| (r.start, r.end))
            .collect();
        for qualifier in [enumeration.as_str(), "Self"] {
            for &at in file.offsets(qualifier) {
                if qualifier == "Self" && !self_regions.iter().any(|(s, e)| *s <= at && at < *e) {
                    continue;
                }
                let after = skip_ws(code, at + qualifier.len());
                if !file.code[after..].starts_with("::") {
                    continue;
                }
                let name_at = skip_ws(code, after + 2);
                let name_end = ident_end(code, name_at);
                let variant = &file.code[name_at..name_end];
                if !variants.contains(variant) || file.index.in_enum_body(at) {
                    continue;
                }
                let key = SiteKey {
                    file: file.rel.clone(),
                    item: file.index.item_name(at),
                    token: format!("{enumeration}::{variant}"),
                };
                found.entry(key).or_insert_with(|| line_of(&file.code, at));
            }
        }
    }
    found
        .into_iter()
        .map(|(key, line)| Site {
            key,
            axis: Axis::Variant,
            position: "use".to_owned(),
            line,
        })
        .collect()
}

/// An import or alias that would let a correlated variant be named bare —
/// `use …::Enum::*`, `use …::Enum::{…}`, `type X = Enum;` — which the
/// variant scan cannot follow.
pub fn unfollowable_variant_spellings(file: &SourceFile, ctx: &Context) -> Vec<String> {
    let mut out = Vec::new();
    for enumeration in ctx.correlated.keys() {
        for &at in file.offsets(enumeration) {
            let after = &file.code[at + enumeration.len()..];
            let statement_start = file.code[..at].rfind([';', '{', '}']).map_or(0, |i| i + 1);
            let statement = file.code[statement_start..at].trim_start();
            if statement.starts_with("use ") || statement.starts_with("pub use ") {
                if after.starts_with("::*") || after.starts_with("::{") {
                    out.push(format!(
                        "{}:{} imports `{enumeration}`'s variants",
                        file.rel,
                        line_of(&file.code, at)
                    ));
                }
            } else if statement.starts_with("type ") && after.trim_start().starts_with(';') {
                out.push(format!(
                    "{}:{} aliases `{enumeration}`",
                    file.rel,
                    line_of(&file.code, at)
                ));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Axis 3 — structure
// ---------------------------------------------------------------------------

/// The traits of the format contract: `FormatHandler`, plus every trait a
/// member of it returns as `Option<&dyn …>`.
pub fn contract_traits(port: &SourceFile) -> Vec<Region> {
    let handler = port
        .index
        .traits
        .iter()
        .find(|t| t.name == FORMAT_TRAIT)
        .unwrap_or_else(|| {
            panic!("`trait {FORMAT_TRAIT}` is no longer declared in {FORMAT_PORT_FILE}")
        })
        .clone();
    let body = &port.code[handler.start..handler.end];
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut cursor = 0usize;
    while let Some(found) = body[cursor..].find("Option<&dyn ") {
        let at = cursor + found + "Option<&dyn ".len();
        let end = ident_end(body.as_bytes(), at);
        names.insert(body[at..end].to_owned());
        cursor = end;
    }
    let mut out = vec![handler];
    for name in names {
        if let Some(t) = port.index.traits.iter().find(|t| t.name == name) {
            out.push(t.clone());
        }
    }
    out
}

/// `(trait, member)` for every member of the contract traits.
pub fn contract_members(port: &SourceFile) -> Vec<(String, String, usize)> {
    let mut out = Vec::new();
    for t in contract_traits(port) {
        let body = &port.code[t.start..t.end];
        let open = body.find('{').unwrap_or(0);
        for item in parse_fns(&body[open..]) {
            // A `fn` nested in a default body is listed too; the caller
            // drops it by span.
            out.push((t.name.clone(), item.name, t.start + open + item.span.0));
        }
    }
    out
}

/// Axis 3 for one file.
pub fn structural_sites(file: &SourceFile, ctx: &Context) -> Vec<Site> {
    let mut out = Vec::new();
    let code = file.code.as_bytes();
    if file.rel == FORMAT_PORT_FILE {
        let traits = contract_traits(file);
        let members = contract_members(file);
        let member_regions: Vec<(usize, usize)> = file
            .index
            .fns
            .iter()
            .filter(|f| traits.iter().any(|t| t.start <= f.start && f.start < t.end))
            .map(|f| (f.start, f.end))
            .collect();
        for (trait_name, member, at) in members {
            let nested = member_regions.iter().any(|(s, e)| *s < at && at < *e);
            if nested {
                continue;
            }
            out.push(Site {
                key: SiteKey {
                    file: file.rel.clone(),
                    item: trait_name,
                    token: format!("member:{member}"),
                },
                axis: Axis::Structural,
                position: "member-decl".to_owned(),
                line: line_of(&file.code, at),
            });
        }
    }
    for member in &ctx.format_named_members {
        for &at in file.offsets(member) {
            let Some(dot) = prev_sig(code, at) else {
                continue;
            };
            let after = skip_ws(code, at + member.len());
            if code[dot] != b'.' || code.get(after) != Some(&b'(') {
                continue;
            }
            out.push(Site {
                key: SiteKey {
                    file: file.rel.clone(),
                    item: file.index.item_name(at),
                    token: format!("call:{member}"),
                },
                axis: Axis::Structural,
                position: "call".to_owned(),
                line: line_of(&file.code, at),
            });
        }
    }
    if names_a_format(module_stem(&file.rel), &ctx.vocabulary) {
        out.push(Site {
            key: SiteKey {
                file: file.rel.clone(),
                item: "<module>".to_owned(),
                token: format!("module:{}", module_stem(&file.rel)),
            },
            axis: Axis::Structural,
            position: "module".to_owned(),
            line: 1,
        });
    }
    for f in &file.index.fns {
        if file.rel == FORMAT_PORT_FILE
            && file
                .index
                .traits
                .iter()
                .any(|t| t.start <= f.start && f.start < t.end)
        {
            continue;
        }
        if names_a_format(&f.name, &ctx.vocabulary) {
            out.push(Site {
                key: SiteKey {
                    file: file.rel.clone(),
                    item: file.index.item_name(f.start),
                    token: "fn".to_owned(),
                },
                axis: Axis::Structural,
                position: "fn".to_owned(),
                line: line_of(&file.code, f.start),
            });
        }
    }
    for (name, at) in &file.index.types {
        if names_a_format(name, &ctx.vocabulary) {
            out.push(Site {
                key: SiteKey {
                    file: file.rel.clone(),
                    item: name.clone(),
                    token: "type".to_owned(),
                },
                axis: Axis::Structural,
                position: "type".to_owned(),
                line: line_of(&file.code, *at),
            });
        }
    }
    out
}

/// All three axes for one file, de-duplicated by key (the first
/// occurrence's line is kept).
pub fn scan_file(file: &SourceFile, ctx: &Context) -> Vec<Site> {
    let mut by_key: BTreeMap<SiteKey, Site> = BTreeMap::new();
    for site in string_keyed_sites(file, ctx)
        .into_iter()
        .chain(variant_sites(file, ctx))
        .chain(structural_sites(file, ctx))
    {
        by_key
            .entry(site.key.clone())
            .and_modify(|existing| existing.line = existing.line.min(site.line))
            .or_insert(site);
    }
    by_key.into_values().collect()
}
