//! Structural guard: **a `RepositoryUpstreamMapping` is re-pointed only
//! through its checked constructor** — no production code writes its
//! `upstream_url`, and none builds one by struct literal.
//!
//! ## The invariant
//!
//! A mapping's `upstream_url` is the origin its credential and TLS posture
//! belong to, and the value object's constructor
//! (`RepositoryUpstreamMapping::new`) refuses an `http://` URL unless the
//! mapping carries `insecure_upstream_url`. A field assignment skips that
//! constructor. The defect this closes was exactly that: the cargo index
//! override was applied as `let mut m = mapping.clone(); m.upstream_url =
//! idx.to_string();`, so an `http://` override produced a mapping whose own
//! origin was the plaintext host — and the adapter attaches the operator's
//! credential to a mapping's own origin. A configuration apply accepted
//! carried the credential into the clear with no opt-in and no signal.
//!
//! The only production way to point a mapping elsewhere is
//! `RepositoryUpstreamMapping::with_upstream_url`, which re-runs the
//! constructor and returns its error. This guard holds the write side: a
//! **field write** (`=`, `+=`, an in-place `String` mutation, or a `&mut`
//! borrow of the field) on a mapping, and a **struct literal** of the type
//! outside its constructor, are both refused.
//!
//! ## Why a scan and not a private field
//!
//! Rust has no write-only visibility. Making the field private would end
//! struct-literal construction outside `hort-domain`, which the test
//! scaffolding across the workspace uses on purpose (the constructor's own
//! documentation sanctions it for tests), and every read of
//! `mapping.upstream_url` would need an accessor. The scan reaches the same
//! property for production code — the only code where the invariant is
//! load-bearing — without that churn.
//!
//! ## Scope — derived, not enumerated
//!
//! Every `.rs` file under `crates/*/src`, read through
//! [`rust_scan::production_region`] (comments and literals blanked, every
//! `#[cfg(test)]` item blanked per item). Out-of-line test modules are
//! dropped by filename (`*_tests.rs`, `tests.rs`, `test_support.rs`), as the
//! sibling guards drop them: a fixture building a mapping by hand is test
//! data, not a production path.
//!
//! ## The other `upstream_url` fields
//!
//! A source scan cannot see a receiver's type, and two other structs carry
//! a field of the same name. Their production writes are named in
//! [`OTHER_TYPES_WRITES`] with the reason each is not a mapping, keyed by
//! file and receiver. That is a census, not an exemption list: each entry
//! must be found exactly once, so a stale entry goes red, and a *new* write
//! to any `upstream_url` anywhere in production goes red and gets read by a
//! human — which is the only control that would have caught the original
//! defect, whose receiver was a mapping that the code never named by type.
//!
//! ## Counter-assertions
//!
//! [`the_checked_path_and_its_callers_are_real`] pins that
//! `with_upstream_url` exists and goes through `Self::new`, and that the two
//! consumers that re-point a mapping call it.
//! [`planting_the_old_shape_into_real_source_fails_the_scan`] plants the
//! historical clone-and-assign line, a `&mut` borrow and a struct literal
//! into real on-disk source and watches each go red.
//!
//! ## Blind spots
//!
//! A write assembled by a macro; a mutation through a `&mut String` obtained
//! from a helper in another function; and a receiver the scan cannot render
//! (`(*m).upstream_url = …`), which it reports rather than passes. A
//! destructuring pattern `RepositoryUpstreamMapping { .. }` in production
//! reads as a struct literal — a false positive, and a review conversation.
//!
//! Also unseen, so a review has to catch each of these:
//!
//! - a `Self { … }` literal. The scan matches the type's name, so a literal
//!   spelled `Self` inside an inherent `impl RepositoryUpstreamMapping`
//!   block is not a hit. The constructor's own is the sanctioned one;
//!   another, beside it or in an `impl` block in another `hort-domain`
//!   file, would build a mapping the constructor never judged;
//! - a `&mut` borrow of a parenthesised place, `&mut (m.upstream_url)`:
//!   the `&mut` does not immediately precede the receiver;
//! - a type alias for the struct, whose literal is spelled with the alias;
//! - the consent field itself. `insecure_upstream_url` is not guarded at
//!   all. No production code writes it today, and a write would change
//!   what the constructor approved without re-running it — the shape this
//!   guard exists for, on the other half of the invariant.

use std::fs;
use std::path::{Path, PathBuf};

mod rust_scan;

use rust_scan::{
    in_crate_src_tree, is_ident_byte, line_of, production_region, walk_rust, workspace_root,
};

const FIELD: &str = "upstream_url";
const TYPE_NAME: &str = "RepositoryUpstreamMapping";
const DEFINITION_FILE: &str =
    "crates/hort-domain/src/ports/repository_upstream_mapping_repository.rs";

/// Production writes to an `upstream_url` field of a type that is **not**
/// `RepositoryUpstreamMapping`, keyed by `(file, receiver)`, with the reason.
const OTHER_TYPES_WRITES: &[(&str, &str, &str)] = &[
    (
        "crates/hort-app/src/use_cases/repository_use_case.rs",
        "repo",
        "`Repository.upstream_url`, the repository entity's own field, written by the \
         local-repository update verb. No fetch reads it: every pull-through resolves a \
         `RepositoryUpstreamMapping` instead.",
    ),
    (
        "crates/hort-config/src/repository.rs",
        "p",
        "`ProxySpec.upstream_url`, the envelope's own field, `${VAR}`-interpolated at parse \
         time — before any validator has run on it, and long before any mapping exists.",
    ),
];

/// The consumers that re-point a mapping at another upstream, and so must
/// call the checked path.
const REPOINTING_CONSUMERS: &[&str] = &[
    "crates/hort-http-cargo/src/upstream_pull.rs",
    "crates/hort-app/src/task_handlers/prefetch_ingest.rs",
];

/// `String` methods that mutate the receiver in place.
const MUTATING_STRING_METHODS: &[&str] = &[
    "push_str",
    "push",
    "clear",
    "insert",
    "insert_str",
    "truncate",
    "replace_range",
    "retain",
    "drain",
    "extend",
    "remove",
    "pop",
    "split_off",
    "make_ascii_lowercase",
    "make_ascii_uppercase",
];

/// Keywords after which `RepositoryUpstreamMapping {` is a type position
/// (a definition, an impl header, a return type) rather than a literal.
const TYPE_POSITION_KEYWORDS: &[&str] = &["struct", "impl", "for", "enum", "trait", "type"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Hit {
    /// A write to `.upstream_url`; `receiver` is the expression the field
    /// is read off, as written.
    FieldWrite {
        line: usize,
        receiver: String,
        form: &'static str,
    },
    /// A `RepositoryUpstreamMapping { … }` in expression position.
    StructLiteral { line: usize },
}

fn production_sources(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(crates) = fs::read_dir(root.join("crates")) else {
        panic!("crates/ must exist under the workspace root");
    };
    for crate_dir in crates.flatten() {
        let src = crate_dir.path().join("src");
        if src.is_dir() {
            walk_rust(&src, &mut |path| out.push(path.to_path_buf()));
        }
    }
    out.retain(|path| {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        in_crate_src_tree(root, path)
            && !name.ends_with("_tests.rs")
            && name != "tests.rs"
            && name != "test_support.rs"
    });
    out.sort();
    out
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("scanned path is under the workspace root")
        .to_string_lossy()
        .replace('\\', "/")
}

fn skip_ws_forward(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && bytes[at].is_ascii_whitespace() {
        at += 1;
    }
    at
}

fn skip_ws_back(bytes: &[u8], mut at: usize) -> usize {
    while at > 0 && bytes[at - 1].is_ascii_whitespace() {
        at -= 1;
    }
    at
}

/// The identifier starting at `at`, or `""`.
fn ident_at(bytes: &[u8], at: usize) -> &str {
    let mut end = at;
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    std::str::from_utf8(&bytes[at..end]).unwrap_or("")
}

/// The identifier ending just before `end`, and where it starts.
fn ident_before(bytes: &[u8], end: usize) -> (&str, usize) {
    let mut start = end;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    (std::str::from_utf8(&bytes[start..end]).unwrap_or(""), start)
}

/// How the field access at `after` (the offset just past `upstream_url`)
/// writes the field, if it does.
fn write_form(bytes: &[u8], after: usize) -> Option<&'static str> {
    let next = skip_ws_forward(bytes, after);
    match bytes.get(next) {
        Some(b'=') if !matches!(bytes.get(next + 1), Some(b'=' | b'>')) => Some("assignment"),
        Some(b'+') if bytes.get(next + 1) == Some(&b'=') => Some("compound assignment"),
        Some(b'.') => {
            let method_at = skip_ws_forward(bytes, next + 1);
            let method = ident_at(bytes, method_at);
            let open = skip_ws_forward(bytes, method_at + method.len());
            (MUTATING_STRING_METHODS.contains(&method) && bytes.get(open) == Some(&b'('))
                .then_some("in-place mutation")
        }
        _ => None,
    }
}

/// The receiver expression ending at the `.` at `dot`: identifiers joined
/// by `.` or `::`. Empty when the receiver is something the scan cannot
/// render, such as a parenthesised dereference.
fn receiver_before(bytes: &[u8], dot: usize) -> (String, usize) {
    let mut start = dot;
    loop {
        let (ident, ident_start) = ident_before(bytes, start);
        if ident.is_empty() {
            break;
        }
        start = ident_start;
        if start >= 1 && bytes[start - 1] == b'.' {
            start -= 1;
        } else if start >= 2 && &bytes[start - 2..start] == b"::" {
            start -= 2;
        } else {
            break;
        }
    }
    let text = std::str::from_utf8(&bytes[start..dot]).unwrap_or("");
    (text.trim_start_matches(['.', ':']).to_string(), start)
}

/// True when `&mut` immediately precedes the receiver starting at `start`.
fn borrowed_mutably(bytes: &[u8], start: usize) -> bool {
    let before = skip_ws_back(bytes, start);
    let (word, word_start) = ident_before(bytes, before);
    word == "mut" && skip_ws_back(bytes, word_start) > 0 && {
        let amp = skip_ws_back(bytes, word_start);
        bytes[amp - 1] == b'&'
    }
}

/// True when the `RepositoryUpstreamMapping` token at `at` sits in a type
/// position: after `->`, or after one of [`TYPE_POSITION_KEYWORDS`],
/// possibly behind a `path::` prefix.
fn in_type_position(bytes: &[u8], at: usize) -> bool {
    let mut start = at;
    while start >= 2 && &bytes[start - 2..start] == b"::" {
        let (segment, segment_start) = ident_before(bytes, start - 2);
        if segment.is_empty() {
            break;
        }
        start = segment_start;
    }
    let before = skip_ws_back(bytes, start);
    if before >= 2 && &bytes[before - 2..before] == b"->" {
        return true;
    }
    let (word, _) = ident_before(bytes, before);
    TYPE_POSITION_KEYWORDS.contains(&word)
}

/// Every field write to `upstream_url` and every struct literal of the
/// mapping type in `text`, which must already be a production region.
fn scan(text: &str) -> Vec<Hit> {
    let bytes = text.as_bytes();
    let mut hits = Vec::new();

    let mut search = 0;
    while let Some(found) = text[search..].find(FIELD) {
        let at = search + found;
        let after = at + FIELD.len();
        search = after;
        let is_field_access = at >= 1
            && bytes[at - 1] == b'.'
            && !bytes.get(after).copied().is_some_and(is_ident_byte);
        if !is_field_access {
            continue;
        }
        let (receiver, receiver_start) = receiver_before(bytes, at - 1);
        let form = if borrowed_mutably(bytes, receiver_start) {
            Some("mutable borrow")
        } else {
            write_form(bytes, after)
        };
        if let Some(form) = form {
            hits.push(Hit::FieldWrite {
                line: line_of(text, at),
                receiver,
                form,
            });
        }
    }

    let mut search = 0;
    while let Some(found) = text[search..].find(TYPE_NAME) {
        let at = search + found;
        let after = at + TYPE_NAME.len();
        search = after;
        let whole_token = (at == 0 || !is_ident_byte(bytes[at - 1]))
            && !bytes.get(after).copied().is_some_and(is_ident_byte);
        if !whole_token || bytes.get(skip_ws_forward(bytes, after)) != Some(&b'{') {
            continue;
        }
        if !in_type_position(bytes, at) {
            hits.push(Hit::StructLiteral {
                line: line_of(text, at),
            });
        }
    }

    hits
}

/// The violations among `hits` in file `rel`, plus each census entry the
/// file satisfied.
fn violations(rel: &str, hits: &[Hit], census_seen: &mut Vec<(String, String)>) -> Vec<String> {
    let mut out = Vec::new();
    for hit in hits {
        match hit {
            Hit::FieldWrite {
                line,
                receiver,
                form,
            } => {
                let named = OTHER_TYPES_WRITES
                    .iter()
                    .any(|(file, recv, _)| *file == rel && *recv == receiver);
                if named {
                    census_seen.push((rel.to_string(), receiver.clone()));
                    continue;
                }
                out.push(format!(
                    "{rel}:{line} — {form} of `{receiver}.upstream_url`. A mapping is \
                     re-pointed through `RepositoryUpstreamMapping::with_upstream_url`, which \
                     re-runs the constructor; a field write skips its plaintext and TLS \
                     invariants. If the receiver is not a mapping, name it in \
                     OTHER_TYPES_WRITES with the reason."
                ));
            }
            Hit::StructLiteral { line } => out.push(format!(
                "{rel}:{line} — `RepositoryUpstreamMapping {{ … }}` built by struct literal \
                 in production code, which skips the constructor's invariants. Build it \
                 with `RepositoryUpstreamMapping::new` (or `with_upstream_url`)."
            )),
        }
    }
    out
}

#[test]
fn no_production_code_writes_a_mapping_upstream_url_or_builds_one_by_literal() {
    let root = workspace_root();
    let sources = production_sources(&root);
    assert!(
        sources.len() > 100,
        "the production corpus is implausibly small ({} files) — the walk is broken",
        sources.len()
    );

    let mut found = Vec::new();
    let mut census_seen = Vec::new();
    for path in &sources {
        let rel = relative(&root, path);
        let source = fs::read_to_string(path).expect("source file is readable UTF-8");
        let text = production_region(&source);
        found.extend(violations(&rel, &scan(&text), &mut census_seen));
    }

    assert!(
        found.is_empty(),
        "production code bypasses the mapping constructor:\n{}",
        found.join("\n")
    );

    for (file, receiver, why) in OTHER_TYPES_WRITES {
        let times = census_seen
            .iter()
            .filter(|(f, r)| f == file && r == receiver)
            .count();
        assert_eq!(
            times, 1,
            "OTHER_TYPES_WRITES names `{receiver}.upstream_url` in {file} ({why}), and the \
             scan found it {times} time(s). A stale entry is an exemption nobody re-read; \
             remove it, or restore the write it describes."
        );
    }
}

#[test]
fn the_checked_path_and_its_callers_are_real() {
    let root = workspace_root();
    let definition = production_region(
        &fs::read_to_string(root.join(DEFINITION_FILE)).expect("the definition file exists"),
    );
    let at = definition
        .find("pub fn with_upstream_url(")
        .expect("RepositoryUpstreamMapping::with_upstream_url is the checked re-pointing path");
    let body_end = definition[at..]
        .find("\n    }\n")
        .map(|end| at + end)
        .expect("with_upstream_url has a body");
    assert!(
        definition[at..body_end].contains("Self::new("),
        "with_upstream_url must go through the constructor, or it checks nothing"
    );

    for consumer in REPOINTING_CONSUMERS {
        let text = production_region(
            &fs::read_to_string(root.join(consumer)).expect("the consumer file exists"),
        );
        assert!(
            text.contains(".with_upstream_url("),
            "{consumer} re-points the catch-all mapping at the index override and must do it \
             through with_upstream_url"
        );
    }
}

#[test]
fn planting_the_old_shape_into_real_source_fails_the_scan() {
    let root = workspace_root();
    let rel = REPOINTING_CONSUMERS[0];
    let source = fs::read_to_string(root.join(rel)).expect("the consumer file exists");
    let clean = scan(&production_region(&source));
    let mut census = Vec::new();
    assert!(
        violations(rel, &clean, &mut census).is_empty(),
        "the unplanted file must scan clean for the plants below to mean anything"
    );

    let anchor = "pub(crate) async fn try_upstream_crate_pull(";
    assert!(source.contains(anchor), "the planting anchor moved");
    let plants: [(&str, &str); 4] = [
        (
            "    let mut m = mapping.clone();\n    m.upstream_url = idx.to_string();\n",
            "assignment",
        ),
        (
            "    m.upstream_url.push_str(\"/index\");\n",
            "in-place mutation",
        ),
        (
            "    std::mem::swap(&mut m.upstream_url, &mut other);\n",
            "mutable borrow",
        ),
        (
            "    let m = RepositoryUpstreamMapping { upstream_url: idx.into(), ..base };\n",
            "struct literal",
        ),
    ];
    for (plant, expected) in plants {
        let planted = source.replacen(anchor, &format!("fn planted() {{\n{plant}}}\n{anchor}"), 1);
        let hits = scan(&production_region(&planted));
        let found = violations(rel, &hits, &mut census);
        assert_eq!(
            found.len(),
            1,
            "planting {plant:?} must yield one violation: {found:?}"
        );
        let matched = hits.iter().any(|hit| match hit {
            Hit::FieldWrite { form, receiver, .. } => *form == expected && receiver == "m",
            Hit::StructLiteral { .. } => expected == "struct literal",
        });
        assert!(matched, "{plant:?} should read as {expected}: {hits:?}");
    }

    // Reads and type positions are not writes.
    let reads = "fn f(m: &RepositoryUpstreamMapping) -> RepositoryUpstreamMapping {\n    \
                 let same = m.upstream_url == other.upstream_url;\n    \
                 let url = m.upstream_url.clone();\n    \
                 g(&m.upstream_url);\n    todo!()\n}\n\
                 impl RepositoryUpstreamMapping {\n}\n";
    assert_eq!(
        scan(reads),
        Vec::new(),
        "reads and type positions are not hits"
    );
}
