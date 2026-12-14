//! Structural guard: **the https rule for a metadata-supplied download URL
//! is defined in exactly one production location.**
//!
//! "A download URL recovered from an upstream metadata document must be
//! `https://`" is one rule with three kinds of consumer, and until the
//! consumers shared a definition it was written out at the call site five
//! separate times — twice in `hort-formats`' buffered helpers, once in
//! `NpmFormatHandler::resolve_download_url_from_metadata`, and once each in
//! the npm / PyPI inbound pull-through paths. The sixth consumer, the
//! prefetch task handler, had **no** copy at all: it read `urls[].url` and
//! `dist.tarball` raw and handed them to `UpstreamProxy::fetch_artifact`.
//!
//! That is not a coincidence of which site got forgotten. The consumer
//! without the check was the one with **no request behind it** — nothing
//! returns a 502 to a client, so a plaintext fetch on the autonomous path
//! produced no signal anyone was looking at. A rule that has to be
//! re-typed per consumer gets typed where someone is watching.
//!
//! So the fix is one definition — [`require_https_metadata_url`] in
//! `hort-domain` — and the thing that can silently undo it is **another
//! copy**: a new call site that re-spells the prefix test instead of
//! calling the rule. Nothing in the compiler stops that, which is why the
//! property is scanned.
//!
//! [`require_https_metadata_url`]: hort_domain::ports::format_handler::require_https_metadata_url
//!
//! ## The property
//!
//! Across the production Rust of the **upstream-metadata → fetch
//! pipeline** (see *Scope* below), an https-exclusive scheme comparison
//! against a URL string appears only in [`DEFINITION_FILE`].
//!
//! A *scheme comparison* is one of the [`SCHEME_TEST_FORMS`] — the prefix
//! test as all five pre-unit copies spelled it, plus the two
//! equality/remainder spellings of the same test. Building an https URL
//! (`format!("https://{host}")`) is deliberately not one: constructing an
//! https URL is not a rule about an untrusted one.
//!
//! *https-exclusive* means the enclosing statement does not also name
//! `"http://"`. A test that admits both schemes is an "is this an absolute
//! URL?" check, which is a different question with a different answer:
//! cargo's index `config.json` `dl` field accepts `http://` today, and
//! promoting that to an https-only rule would be a new operator contract
//! rather than the closing of a gap. Two production sites rely on this
//! distinction (`hort-formats/src/cargo.rs`, and the upstream-HTTP
//! adapter's absolute-URL detection) and neither is a defect.
//!
//! ## The wording is the format's, and is defined once per format
//!
//! The rule's verdict is the domain's; what a refusal *calls* the URL is
//! not. A `MetadataUrlSubject` is a newtype over a `&'static str` clause,
//! and each format that recovers a download URL from its metadata defines
//! its clause **once**, as a `pub const` beside its parser
//! ([`EXPECTED_SUBJECTS`]). The type cannot hold that by itself — any
//! literal makes one — so this guard does:
//!
//! * every production construction of the subject in the pipeline is one
//!   of those pinned `pub const` definitions, built from a string literal
//!   ([`every_subject_is_one_format_constant`]). A call site writing its own
//!   clause, however faithfully, is a second spelling of one format's
//!   wording, and the next edit to either makes them disagree;
//! * every call site of the rule passes the subject pinned for it in
//!   [`EXPECTED_CALL_SITES`] — its format's constant by name, or the one a
//!   download leg declared, forwarded — so one format's file cannot render
//!   another format's wording;
//! * every download leg that declares the rule names its format's constant
//!   ([`EXPECTED_LEG_DECLARATIONS`]), because the forwarding call site
//!   renders whatever the leg carries.
//!
//! ## Scope — derived, not enumerated
//!
//! [`PIPELINE_CRATE_PATTERNS`] is the set of crates that can hold a
//! metadata-supplied download URL at all, and each entry is there because
//! of what the crate *is* under ADR 0008's layering:
//!
//! * `hort-domain` — the domain layer every other layer depends on, and
//!   therefore the only place a rule shared by `hort-app` and an
//!   `hort-http-*` crate can live. It holds the definition.
//! * `hort-formats` — the format handlers that parse upstream metadata
//!   documents (ADR 0005). The URL is born here.
//! * `hort-http-*` — the inbound adapters. The per-format ones drive
//!   pull-through and re-derive the URL off their own cached projections;
//!   the rest are in scope because the pattern is the crate family, not a
//!   hand-picked subset of it.
//! * `hort-app` — the application layer, whose prefetch task handlers
//!   resolve the same URL on the autonomous path.
//!
//! Every other crate is out of scope by the same derivation rather than by
//! an entry. An `hort-adapters-*` crate performs the fetch and never reads
//! a metadata document. `hort-config` and `hort-server` validate
//! **operator-declared** URLs — a gitops envelope's `upstream_url`, an
//! `OidcIssuer`'s `issuer_url`, the S3 endpoint env var. Those carry their
//! own https rules (`hort-config/src/upstream_mapping.rs` and
//! `oidc_issuer.rs` both spell one), and they are *different rules over a
//! different input*: an operator declaring a plaintext upstream has made a
//! decision, where an upstream *registry* asserting a plaintext download
//! URL is untrusted input. Folding them together would make "the one https
//! rule" a claim about two unrelated things.
//!
//! **No allow-list.** A site inside the pipeline that genuinely should
//! spell its own scheme test is a review conversation — it will almost
//! always want the rule instead — not an exemption entry.
//!
//! ## Counter-assertions
//!
//! A scan whose needle has been renamed out of existence is vacuously
//! green, which is how guards in this family die. So the test also asserts
//! the corpus is real:
//!
//! * the definition file still contains exactly one scheme comparison, and
//!   still defines the rule and its subject type;
//! * every known call site still calls the rule, with the per-file counts
//!   pinned in [`EXPECTED_CALL_SITES`]. Deleting the call from the
//!   prefetch handler — the regression this unit closed — fails here even
//!   though the single-definition scan would still be green;
//! * every pinned subject constant and leg declaration is still found, so
//!   a renamed constant or a renamed type fails rather than leaving the
//!   wording checks with nothing to look at;
//! * and each check can still go red:
//!   [`every_check_fails_on_the_regression_it_exists_for`] applies the
//!   regressions this guard exists for — the comparison re-typed at an
//!   inbound site and on the prefetch path, a call site spelling its own
//!   clause or naming another format's, a constant not built from one
//!   literal, a leg declaring the wrong constant or none — to the real
//!   sources in memory, and asserts the matching check reports the file.
//!
//! ## Blind spots — read these before trusting a green run
//!
//! The one every source scan has: a scheme test assembled through a macro,
//! or written in a form outside [`SCHEME_TEST_FORMS`] (a parsed
//! `Url::scheme() != "https"` comparison, say — not a string-prefix test,
//! and not how any copy of this rule was ever written).
//!
//! One comparison of exactly that form stands in the pipeline **by
//! design**, and this scan cannot see it: `TransportConsent::admit`
//! (`hort-domain/src/ports/repository_upstream_mapping_repository.rs`)
//! reads `parsed.scheme() == "https"` to decide whether an outbound
//! upstream request — every request and redirect hop the upstream adapter
//! sends — needs the mapping's plaintext consent. That is a different
//! question from the rule pinned here (whether a download URL recovered
//! from upstream metadata may be followed at all), so "is this https" has
//! **two** definitions in the pipeline, deliberately, and a green run here
//! says nothing about the second. A change to either is a change to read
//! against the other.
//!
//! And the scope: a
//! sixth copy appearing in a crate outside the pipeline would be missed,
//! which is the price of not policing the operator-configuration rules
//! that legitimately live there. The review check survives alongside it.
//!
//! The wording checks share both, and add one of their own: they read the
//! subject *argument* as written. A subject a call site first binds to a
//! local and then passes reads as a mismatch — a false positive, and a
//! review conversation about naming the constant at the call — while a
//! subject constructed by a macro, or a call reached only through one, is
//! not seen at all.
//!
//! Rust whole-line comments are dropped first so this file's own prose and
//! the prose at the call sites stay readable, and so does the inline test
//! module (everything from a column-0 `#[cfg(test)]` on, per the workspace
//! convention that such modules come last) — test code legitimately writes
//! scheme assertions about its own fixtures.
//!
//! DB-free and sub-second, so `cargo test --workspace` runs it with no
//! database — same family as `capped_stream_reads`,
//! `cas_reads_are_verified` and `db_tests_are_serialized`.

#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

/// The one production file allowed to spell the rule.
const DEFINITION_FILE: &str = "crates/hort-domain/src/ports/format_handler.rs";

/// The rule, and the newtype a caller reports its refusal under. Named so a
/// rename of either fails the counter-assertion rather than quietly
/// emptying the scan.
const RULE_FN: &str = "require_https_metadata_url";
const RULE_SUBJECT_TYPE: &str = "MetadataUrlSubject";

/// The download-leg declaration of the rule: a construction in a format
/// handler (`UrlSchemeRule::Https(<the format's constant>)`), and the
/// pattern a forwarding call site binds the declared subject with.
const SUBJECT_FORWARD: &str = "UrlSchemeRule::Https(";

/// How a URL *string* gets tested against the `https` scheme. The prefix
/// test is what all five pre-unit copies spelled; `strip_prefix` is the
/// same test written for its remainder, and the equality forms are it
/// written as a comparison.
const SCHEME_TEST_FORMS: &[&str] = &[
    "starts_with(\"https://\")",
    "strip_prefix(\"https://\")",
    "== \"https://\"",
    "!= \"https://\"",
];

/// The scheme literal whose presence in the same statement marks a test as
/// an absolute-URL check rather than this rule.
const PLAINTEXT_SCHEME: &str = "\"http://\"";

/// Path fragments selecting the upstream-metadata → fetch pipeline. See
/// the module docs for why each is in scope and why everything else is
/// not.
const PIPELINE_CRATE_PATTERNS: &[&str] = &[
    "crates/hort-domain/src/",
    "crates/hort-formats/src/",
    "crates/hort-http-",
    "crates/hort-app/src/",
];

/// Each format's refusal clause: the file that defines it and the
/// `pub const` it is defined as. One row per format, and a format with a
/// second row has two spellings of one wording.
const EXPECTED_SUBJECTS: &[(&str, &str)] = &[
    ("crates/hort-formats/src/npm.rs", "NPM_TARBALL_URL_SUBJECT"),
    ("crates/hort-formats/src/pypi.rs", "PYPI_FILE_URL_SUBJECT"),
];

/// Where a call site's subject comes from.
enum SubjectSource {
    /// Its format's constant, named at the call: one of [`EXPECTED_SUBJECTS`].
    Named(&'static str),
    /// The subject a download leg declared, bound by
    /// `UrlSchemeRule::Https(<binding>)` and passed as `*<binding>`. The
    /// caller names no format; [`EXPECTED_LEG_DECLARATIONS`] is what says
    /// which constant arrives.
    Forwarded { binding: &'static str },
}

/// Every production call site of the rule, with the number of calls each
/// makes and the subject every one of those calls passes. Pinned counts,
/// not a presence check: the whole point of the unit was that one consumer
/// had **no** call, and a presence check cannot tell "the npm arm still
/// calls it" from "the npm arm and the PyPI fan-out both do".
const EXPECTED_CALL_SITES: &[(&str, usize, SubjectSource)] = &[
    // The format handlers that parse the metadata: npm's streaming
    // `resolve_download_url_from_metadata` and the buffered
    // `extract_upstream_tarball_url` / `extract_upstream_file_url` helpers.
    (
        "crates/hort-formats/src/npm.rs",
        2,
        SubjectSource::Named("NPM_TARBALL_URL_SUBJECT"),
    ),
    (
        "crates/hort-formats/src/pypi.rs",
        1,
        SubjectSource::Named("PYPI_FILE_URL_SUBJECT"),
    ),
    // The inbound pull-through paths, re-deriving the URL off their own
    // cached projections.
    (
        "crates/hort-http-npm/src/upstream_pull.rs",
        1,
        SubjectSource::Named("NPM_TARBALL_URL_SUBJECT"),
    ),
    (
        "crates/hort-http-pypi/src/upstream_pull.rs",
        1,
        SubjectSource::Named("PYPI_FILE_URL_SUBJECT"),
    ),
    // The autonomous path — the consumer that had no copy of the rule. One
    // call: the prefetch download-leg caller, applying the rule to every
    // absolute URL whose leg declares it, whatever the format.
    (
        "crates/hort-app/src/task_handlers/prefetch_ingest.rs",
        1,
        SubjectSource::Forwarded { binding: "subject" },
    ),
];

/// Every production download leg that declares the rule, and the constant
/// it declares it under. The forwarding call site renders whatever a leg
/// carries, so this is where that path's wording is pinned.
const EXPECTED_LEG_DECLARATIONS: &[(&str, &str)] = &[
    ("crates/hort-formats/src/npm.rs", "NPM_TARBALL_URL_SUBJECT"),
    ("crates/hort-formats/src/pypi.rs", "PYPI_FILE_URL_SUBJECT"),
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent() // crates/
        .and_then(Path::parent) // workspace root
        .expect("CARGO_MANIFEST_DIR resolves under crates/hort-app")
        .to_path_buf()
}

/// Every `crates/<crate>/src/**/*.rs`, sorted so failures are stable.
fn production_sources(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let crates =
        fs::read_dir(root.join("crates")).expect("crates/ exists under the workspace root");
    for crate_dir in crates.flatten() {
        let src = crate_dir.path().join("src");
        if src.is_dir() {
            walk_rs(&src, &mut out);
        }
    }
    out.sort();
    out
}

fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("scanned path is under the workspace root")
        .to_string_lossy()
        .replace('\\', "/")
}

/// Drop everything a rule about untrusted upstream input must not police:
/// the inline test module (and anything after it) plus whole-line
/// comments. Dropped lines become empty ones so line numbers still map
/// back to the original file.
fn production_region(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut in_tests = false;
    for line in source.lines() {
        if line.starts_with("#[cfg(test)]") {
            in_tests = true;
        }
        if in_tests || line.trim_start().starts_with("//") {
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The statement around `offset`: the text between the nearest `;`, `{` or
/// `}` on each side. Enough to tell `!x.starts_with("https://")` from
/// `!(x.starts_with("https://") || x.starts_with("http://"))`.
fn enclosing_statement(text: &str, offset: usize) -> &str {
    let start = text[..offset].rfind([';', '{', '}']).map_or(0, |i| i + 1);
    let end = text[offset..]
        .find([';', '{', '}'])
        .map_or(text.len(), |i| offset + i);
    &text[start..end]
}

/// Collapse whitespace so a call rustfmt split across lines reads as one
/// token sequence, carrying for every retained byte the source line it came
/// from — so a scheme test rustfmt wrapped still matches AND the violation
/// still names a line a reader can open.
fn squash_with_lines(region: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(region.len());
    let mut lines: Vec<usize> = Vec::with_capacity(region.len());
    let mut line = 1usize;
    let mut pending_space = false;
    for ch in region.chars() {
        if ch == '\n' {
            line += 1;
        }
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            lines.push(line);
            pending_space = false;
        }
        out.push(ch);
        lines.resize(out.len(), line);
    }
    (out, lines)
}

/// One production file of the pipeline, squashed for scanning: its path
/// relative to the workspace root, its production text, and for every byte
/// of that text the source line it came from.
struct Source {
    rel: String,
    text: String,
    lines: Vec<usize>,
}

impl Source {
    fn new(rel: String, raw: &str) -> Self {
        let (text, lines) = squash_with_lines(&production_region(raw));
        Self { rel, text, lines }
    }

    fn count(&self, needle: &str) -> usize {
        self.text.matches(needle).count()
    }
}

/// `(relative path, raw source)` for every production file of the pipeline.
fn pipeline_files(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for path in production_sources(root) {
        let rel = relative(root, &path);
        if !PIPELINE_CRATE_PATTERNS.iter().any(|p| rel.starts_with(p)) {
            continue;
        }
        // Test-only harnesses: compiled under `cfg(any(test,
        // feature = "test-support"))`, so their fixtures are test data.
        if rel.ends_with("_tests.rs") || rel.ends_with("test_support.rs") {
            continue;
        }
        let raw = fs::read_to_string(&path).expect("source file is readable UTF-8");
        out.push((rel, raw));
    }
    out
}

fn prepare(files: &[(String, String)]) -> Vec<Source> {
    files
        .iter()
        .map(|(rel, raw)| Source::new(rel.clone(), raw))
        .collect()
}

/// The pinned file `rel` among `sources`. Every file this guard pins is a
/// production file of the pipeline, so a miss is a pin naming a file that
/// moved — fix the pin, the scan is not looking where it claims.
fn pinned<'a>(sources: &'a [Source], rel: &str) -> &'a Source {
    sources
        .iter()
        .find(|source| source.rel == rel)
        .expect("every pinned file is a production file of the pipeline")
}

/// `(relative path, line, statement)` for every https-exclusive scheme
/// comparison in the pipeline's production sources.
fn scheme_comparisons(sources: &[Source]) -> Vec<(String, usize, String)> {
    let mut out = Vec::new();
    for Source { rel, text, lines } in sources {
        for form in SCHEME_TEST_FORMS {
            let mut search = 0usize;
            while let Some(found) = text[search..].find(form) {
                let at = search + found;
                search = at + 1;
                let statement = enclosing_statement(text, at);
                if statement.contains(PLAINTEXT_SCHEME) {
                    continue;
                }
                out.push((rel.clone(), lines[at], statement.to_owned()));
            }
        }
    }
    out
}

/// Every scheme comparison outside [`DEFINITION_FILE`], rendered.
fn stray_scheme_comparisons(sources: &[Source]) -> Vec<String> {
    scheme_comparisons(sources)
        .into_iter()
        .filter(|(rel, _, _)| rel != DEFINITION_FILE)
        .map(|(rel, line, statement)| format!("{rel}:{line} — {statement}"))
        .collect()
}

/// Every pinned call site whose number of calls to the rule moved.
fn call_count_mismatches(sources: &[Source]) -> Vec<String> {
    let mut wrong = Vec::new();
    for (rel, expected, _) in EXPECTED_CALL_SITES {
        let found = pinned(sources, rel).count(&format!("{RULE_FN}("));
        if found != *expected {
            wrong.push(format!(
                "{rel} — expected {expected} call(s), found {found}"
            ));
        }
    }
    wrong
}

/// For every occurrence of `callee` (which ends in its opening `(`) in
/// `text`: the byte offset and the top-level, trimmed argument list up to
/// the matching `)`. String literals are stepped over, so a clause holding
/// a comma or a parenthesis does not split or close the list.
fn calls_with_arguments(text: &str, callee: &str) -> Vec<(usize, Vec<String>)> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(found) = text[search..].find(callee) {
        let at = search + found;
        search = at + 1;
        let mut args = Vec::new();
        let mut current = String::new();
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        for ch in text[at + callee.len()..].chars() {
            if in_string {
                current.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            match ch {
                '"' => {
                    in_string = true;
                    current.push(ch);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    current.push(ch);
                }
                ')' | ']' | '}' if depth > 0 => {
                    depth -= 1;
                    current.push(ch);
                }
                ')' => break,
                ',' if depth == 0 => args.push(std::mem::take(&mut current).trim().to_owned()),
                _ => current.push(ch),
            }
        }
        let last = current.trim();
        if !last.is_empty() {
            args.push(last.to_owned());
        }
        out.push((at, args));
    }
    out
}

/// Whether `argument` names the constant `name`, directly or through its
/// path. What is pinned is which constant, not how the site imports it.
fn names_constant(argument: &str, name: &str) -> bool {
    argument == name || argument.ends_with(&format!("::{name}"))
}

/// What a census of pinned `(file, constant)` rows found in the tree, and
/// what it found that no row admits.
struct Census {
    found: Vec<(String, String)>,
    stray: Vec<String>,
}

/// The pinned rows, in the order a [`Census`] sorts its findings into.
fn expected_rows(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = rows
        .iter()
        .map(|(file, name)| ((*file).to_owned(), (*name).to_owned()))
        .collect();
    out.sort();
    out
}

/// Every production construction of a subject in the pipeline, classified
/// against [`EXPECTED_SUBJECTS`]: a construction is admitted only as the
/// pinned `pub const` of its file, built from one string literal.
fn subject_constructions(sources: &[Source]) -> Census {
    let constructor = format!("{RULE_SUBJECT_TYPE}::new(");
    let mut census = Census {
        found: Vec::new(),
        stray: Vec::new(),
    };
    for Source { rel, text, lines } in sources {
        for (at, args) in calls_with_arguments(text, &constructor) {
            let statement = enclosing_statement(text, at).trim();
            let definition = EXPECTED_SUBJECTS.iter().find(|(file, name)| {
                file == rel
                    && statement.starts_with(&format!(
                        "pub const {name}: {RULE_SUBJECT_TYPE} = {constructor}"
                    ))
            });
            let from_a_literal = matches!(
                args.as_slice(),
                [clause] if clause.len() >= 2 && clause.starts_with('"') && clause.ends_with('"')
            );
            match definition {
                Some((_, name)) if from_a_literal => {
                    census.found.push((rel.clone(), (*name).to_owned()));
                }
                _ => census
                    .stray
                    .push(format!("{rel}:{} — {statement}", lines[at])),
            }
        }
    }
    census.found.sort();
    census
}

/// Every call of the rule at a pinned site whose subject is not the one
/// pinned for that site.
fn call_site_subject_mismatches(sources: &[Source]) -> Vec<String> {
    let mut wrong = Vec::new();
    for (rel, _, source) in EXPECTED_CALL_SITES {
        let text = &pinned(sources, rel).text;
        let expected = match source {
            SubjectSource::Named(name) => (*name).to_owned(),
            SubjectSource::Forwarded { binding } => {
                if !text.contains(&format!("{SUBJECT_FORWARD}{binding})")) {
                    wrong.push(format!(
                        "{rel} — forwards `*{binding}` but no longer binds it from \
                         `{SUBJECT_FORWARD}{binding})`"
                    ));
                }
                format!("*{binding}")
            }
        };
        for (_, args) in calls_with_arguments(text, &format!("{RULE_FN}(")) {
            let passed = args.last().map_or("", String::as_str);
            if !names_constant(passed, &expected) {
                wrong.push(format!("{rel} — passes `{passed}`, pinned to `{expected}`"));
            }
        }
    }
    wrong
}

/// Every `UrlSchemeRule::Https(…)` in the pipeline's production code,
/// classified against [`EXPECTED_LEG_DECLARATIONS`]. The forwarding call
/// site's own binding pattern is not a declaration and is skipped.
fn leg_declarations(sources: &[Source]) -> Census {
    let forwarding: Vec<(&str, &str)> = EXPECTED_CALL_SITES
        .iter()
        .filter_map(|(rel, _, source)| match source {
            SubjectSource::Forwarded { binding } => Some((*rel, *binding)),
            SubjectSource::Named(_) => None,
        })
        .collect();
    let mut census = Census {
        found: Vec::new(),
        stray: Vec::new(),
    };
    for Source { rel, text, lines } in sources {
        for (at, args) in calls_with_arguments(text, SUBJECT_FORWARD) {
            let argument = args.join(", ");
            if forwarding.contains(&(rel.as_str(), argument.as_str())) {
                continue;
            }
            let declared = EXPECTED_LEG_DECLARATIONS
                .iter()
                .find(|(file, name)| file == rel && names_constant(&argument, name));
            match declared {
                Some((_, name)) => census.found.push((rel.clone(), (*name).to_owned())),
                None => census.stray.push(format!(
                    "{rel}:{} — {SUBJECT_FORWARD}{argument})",
                    lines[at]
                )),
            }
        }
    }
    census.found.sort();
    census
}

#[test]
fn the_https_rule_has_exactly_one_definition() {
    let stray = stray_scheme_comparisons(&prepare(&pipeline_files(&workspace_root())));
    assert!(
        stray.is_empty(),
        "a metadata-supplied download URL's `https://` rule is spelled \
         outside {DEFINITION_FILE} ({} site(s)). A second copy is a second \
         answer to one question, and the copies drift from their consumers \
         rather than from each other: the consumer that ended up with NO \
         copy was the prefetch task handler, the one with no request behind \
         it to turn a plaintext fetch into a 502 anyone would notice. Call \
         `hort_domain::ports::format_handler::{RULE_FN}` with the \
         format's own `{RULE_SUBJECT_TYPE}` constant instead.\n\
         If the new site is testing whether a URL is ABSOLUTE rather than \
         whether it is https (cargo's `dl` field deliberately admits \
         `http://`), say so in the same statement and this guard will \
         recognise it as the different rule it is.\nStray definitions:\n  {}",
        stray.len(),
        stray.join("\n  ")
    );
}

#[test]
fn every_consumer_reaches_the_rule_rather_than_its_own_copy() {
    let wrong = call_count_mismatches(&prepare(&pipeline_files(&workspace_root())));
    assert!(
        wrong.is_empty(),
        "the census of call sites no longer matches the tree. A call that \
         disappeared is a consumer that stopped applying the rule — which \
         the single-definition scan CANNOT see, because deleting a check \
         removes no copy. A call that appeared is a new consumer: welcome, \
         but pin it here deliberately so the next deletion is visible \
         too.\nMismatches:\n  {}",
        wrong.join("\n  ")
    );
}

/// Counter-assertion: the scan is looking at something. A rename of the
/// rule, the subject type or the prefix-test spelling would otherwise make
/// both tests above pass by finding no code at all.
#[test]
fn the_scanned_corpus_is_real() {
    let sources = prepare(&pipeline_files(&workspace_root()));
    let definitions: Vec<_> = scheme_comparisons(&sources)
        .into_iter()
        .filter(|(rel, _, _)| rel == DEFINITION_FILE)
        .collect();
    assert_eq!(
        definitions.len(),
        1,
        "expected exactly one scheme comparison in {DEFINITION_FILE} — the \
         rule's own body. Found {}: {:?}. Zero means the scan's needle no \
         longer matches the rule (the single-definition test above is then \
         vacuously green); more than one means the rule grew a second \
         branch that needs reading before this count is updated",
        definitions.len(),
        definitions
    );

    let definition = pinned(&sources, DEFINITION_FILE);
    assert!(
        definition.count(&format!("pub fn {RULE_FN}(")) == 1,
        "{DEFINITION_FILE} must still define `{RULE_FN}` as a public free \
         function; if it moved, this guard is watching the wrong file"
    );
    assert!(
        definition.count(&format!("pub struct {RULE_SUBJECT_TYPE}(&'static str);")) == 1,
        "{DEFINITION_FILE} must still define `{RULE_SUBJECT_TYPE}` as a newtype \
         over a private `&'static str` — the clause a caller reports a refusal \
         under. A `String` or an `impl Display` in its place is a clause each \
         site can build for itself, and a public field is a construction that \
         never spells `{RULE_SUBJECT_TYPE}::new(`, which is the token the \
         one-constant-per-format check counts"
    );
    assert!(
        definition.count("pub const fn new(refusal_clause: &'static str)") == 1,
        "{DEFINITION_FILE} must still construct `{RULE_SUBJECT_TYPE}` through a \
         `const fn new`: that is what lets a format define its clause as a \
         `pub const`, and the token every construction check counts"
    );
    for (rel, _, source) in EXPECTED_CALL_SITES {
        if let SubjectSource::Named(name) = source {
            assert!(
                EXPECTED_SUBJECTS.iter().any(|(_, defined)| defined == name),
                "{rel} is pinned to `{name}`, which is not a row of EXPECTED_SUBJECTS"
            );
        }
    }
}

/// Every production construction of a subject in the pipeline is one
/// format's `pub const`, built from a string literal, and every format's
/// constant is found exactly once.
#[test]
fn every_subject_is_one_format_constant() {
    let census = subject_constructions(&prepare(&pipeline_files(&workspace_root())));
    assert!(
        census.stray.is_empty(),
        "a `{RULE_SUBJECT_TYPE}` is constructed outside its format's one `pub const` \
         ({} site(s)). A refusal clause is the format's wording, defined once \
         beside its parser and named by every call site; a site that writes its \
         own — even a faithful copy — is a second spelling the next edit to either \
         makes disagree. Name the format's constant instead. A new format adds its \
         constant here as a row of EXPECTED_SUBJECTS, built from a string \
         literal.\nStray constructions:\n  {}",
        census.stray.len(),
        census.stray.join("\n  ")
    );
    assert_eq!(
        census.found,
        expected_rows(EXPECTED_SUBJECTS),
        "every format's refusal clause must be defined exactly once, as the pinned \
         `pub const`. A missing row means a constant was renamed or moved and the \
         call-site checks are looking for a name that no longer exists; a repeated \
         row means one format spells its wording twice"
    );
}

/// Every call of the rule passes the subject pinned for its site: its
/// format's constant by name, or — at the forwarding site — the subject a
/// download leg declared.
#[test]
fn every_call_site_passes_its_pinned_subject() {
    let wrong = call_site_subject_mismatches(&prepare(&pipeline_files(&workspace_root())));
    assert!(
        wrong.is_empty(),
        "a call of `{RULE_FN}` passes a subject other than the one pinned for its \
         site. A call naming another format's constant renders that format's \
         wording for this one's refusal; a call building its own subject is a \
         second spelling of the format's clause.\nMismatches:\n  {}",
        wrong.join("\n  ")
    );
}

/// Every production download leg declaring the rule names its format's
/// constant — the forwarding call site renders whatever the leg carries, so
/// the prefetch path's wording is pinned here.
#[test]
fn every_leg_declares_its_format_s_constant() {
    let census = leg_declarations(&prepare(&pipeline_files(&workspace_root())));
    assert!(
        census.stray.is_empty(),
        "a download leg declares the https rule under a subject that is not pinned \
         for its file. The prefetch path forwards whatever a leg declares, so this \
         is where its refusal wording is decided: declare the format's own \
         constant, and pin a new format's declaration as a row of \
         EXPECTED_LEG_DECLARATIONS.\nStray declarations:\n  {}",
        census.stray.join("\n  ")
    );
    assert_eq!(
        census.found,
        expected_rows(EXPECTED_LEG_DECLARATIONS),
        "every pinned leg declaration must be found exactly once. A missing one is \
         a leg that stopped declaring the rule — the prefetch path then applies \
         none — or a renamed constant"
    );
}

/// The real tree with the first occurrence of `from` in `rel` replaced by
/// `to`. The first occurrence is the production one in every file mutated
/// below, because inline test modules come last; a mutation that landed in
/// test code would change no verdict, and the assertion on that verdict
/// would fail rather than pass vacuously.
fn mutated(files: &[(String, String)], rel: &str, from: &str, to: &str) -> Vec<Source> {
    let mut hit = false;
    let sources = files
        .iter()
        .map(|(file, raw)| {
            if file == rel && raw.contains(from) {
                hit = true;
                Source::new(file.clone(), &raw.replacen(from, to, 1))
            } else {
                Source::new(file.clone(), raw)
            }
        })
        .collect();
    assert!(
        hit,
        "{rel} no longer contains `{from}`: re-aim this mutation at the tree"
    );
    sources
}

/// The checks above are green on the tree; this is the evidence that each
/// of them can go red. Every case is a regression the guard exists for,
/// applied in memory to the real sources.
#[test]
fn every_check_fails_on_the_regression_it_exists_for() {
    let files = pipeline_files(&workspace_root());
    let npm_pull = "crates/hort-http-npm/src/upstream_pull.rs";
    let npm_call = "require_https_metadata_url(tarball, NPM_TARBALL_URL_SUBJECT)?;";
    let prefetch = "crates/hort-app/src/task_handlers/prefetch_ingest.rs";
    let names = |found: &[String], rel: &str| found.iter().any(|line| line.starts_with(rel));

    // The comparison re-typed at an inbound call site.
    let tree = mutated(
        &files,
        npm_pull,
        npm_call,
        "if !tarball.starts_with(\"https://\") { return Err(DomainError::Validation(\
         format!(\"upstream npm returned non-https tarball URL: {tarball}\"))); }",
    );
    assert!(names(&stray_scheme_comparisons(&tree), npm_pull));
    assert!(names(&call_count_mismatches(&tree), npm_pull));

    // The comparison re-typed on the autonomous path, the consumer that once
    // had no copy of the rule at all.
    let tree = mutated(
        &files,
        prefetch,
        "UrlSchemeRule::Https(subject) => require_https_metadata_url(url, *subject),",
        "UrlSchemeRule::Https(_) => if url.starts_with(\"https://\") { Ok(()) } \
         else { Err(DomainError::Validation(url.to_string())) },",
    );
    assert!(names(&stray_scheme_comparisons(&tree), prefetch));
    assert!(names(&call_count_mismatches(&tree), prefetch));
    assert!(names(&call_site_subject_mismatches(&tree), prefetch));
    assert!(names(&leg_declarations(&tree).stray, prefetch));

    // A call site spelling its own clause, word for word.
    let tree = mutated(
        &files,
        npm_pull,
        npm_call,
        "require_https_metadata_url(tarball, \
         MetadataUrlSubject::new(\"npm returned non-https tarball URL\"))?;",
    );
    assert!(names(&subject_constructions(&tree).stray, npm_pull));
    assert!(names(&call_site_subject_mismatches(&tree), npm_pull));

    // A call site naming another format's constant.
    let tree = mutated(
        &files,
        npm_pull,
        npm_call,
        "require_https_metadata_url(tarball, hort_formats::pypi::PYPI_FILE_URL_SUBJECT)?;",
    );
    assert!(names(&call_site_subject_mismatches(&tree), npm_pull));

    // A format's constant assembled rather than written as one literal.
    let npm = "crates/hort-formats/src/npm.rs";
    let tree = mutated(
        &files,
        npm,
        "MetadataUrlSubject::new(\"npm returned non-https tarball URL\")",
        "MetadataUrlSubject::new(concat!(\"npm returned \", \"non-https tarball URL\"))",
    );
    assert!(names(&subject_constructions(&tree).stray, npm));

    // A leg declaring another format's constant, and a leg that stops
    // declaring the rule.
    let tree = mutated(
        &files,
        npm,
        "UrlSchemeRule::Https(NPM_TARBALL_URL_SUBJECT)",
        "UrlSchemeRule::Https(crate::pypi::PYPI_FILE_URL_SUBJECT)",
    );
    assert!(names(&leg_declarations(&tree).stray, npm));
    let tree = mutated(
        &files,
        "crates/hort-formats/src/pypi.rs",
        "UrlSchemeRule::Https(PYPI_FILE_URL_SUBJECT)",
        "UrlSchemeRule::PlaintextTolerated { reason: \"mutation\" }",
    );
    assert_ne!(
        leg_declarations(&tree).found,
        expected_rows(EXPECTED_LEG_DECLARATIONS)
    );
}

/// The argument splitter the wording checks stand on: a string literal is
/// one argument whatever it holds, brackets nest, and a call with no
/// arguments, or one the text cuts off, yields what it has.
#[test]
fn argument_lists_step_over_strings_and_nested_brackets() {
    let calls = calls_with_arguments(r#"f("a\"b),c", [x, (y)], {z}) f() f(a"#, "f(");
    let arguments: Vec<Vec<String>> = calls.into_iter().map(|(_, args)| args).collect();
    assert_eq!(
        arguments,
        vec![
            vec![
                r#""a\"b),c""#.to_owned(),
                "[x, (y)]".to_owned(),
                "{z}".to_owned()
            ],
            Vec::new(),
            vec!["a".to_owned()],
        ]
    );
}
