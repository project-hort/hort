//! Structural guard: **no production SQL comparison may leave Postgres's
//! implicit cast on `artifacts.checksum_sha256`.**
//!
//! ## The invariant, and why a comment could not hold it
//!
//! `artifacts.checksum_sha256` is `character(64)`
//! (`migrations/003_artifacts_cas.sql`). Two indexes key it —
//! `idx_artifacts_checksum` on the column alone and
//! `idx_artifacts_repo_checksum_status_covering` on
//! `(repository_id, checksum_sha256) INCLUDE (quarantine_status)
//! WHERE deleted_at IS NULL`, whose own migration header calls the read it
//! serves "the registry's hottest read".
//!
//! Compared against anything `text`, Postgres resolves the operator as
//! `text = text` and puts the coercion on the **column**: the clause
//! becomes `(checksum_sha256)::text = …`, whose operator is `texteq` from
//! the `text_ops` family while both indexes are `bpchar_ops`. Neither
//! index can serve it. The comparison still answers correctly — it just
//! answers by reading every candidate row, so the cost of a digest lookup
//! tracks the size of the repository instead of the size of the answer.
//!
//! Every adapter binds a hash as a `String` ([`ContentHash`] has no
//! `sqlx::Type` impl and must not get one — ADR 0008 keeps `hort-domain`
//! off sqlx), so sqlx declares the parameter TEXT and **every** bound
//! comparison is in this hazard class by default. The fix is one cast on
//! the value side, spelled `::character(64)`.
//!
//! This was already stated, measured and marked *"Do not 'simplify' the
//! cast away."* in `hort_adapters_postgres::constituent_status`'s module
//! docs. A doc comment's reach is one file: at the time it was written the
//! file next door had the same defect at two comparisons and six more sat
//! elsewhere in the same crate, with nothing going red. The property's
//! scope is every query against the column, so the enforcement has to be
//! a scan.
//!
//! ## The property
//!
//! For every equality comparison in a production SQL string literal under
//! `crates/*/src` in which either operand names `checksum_sha256`, the
//! **other** operand must be known to be `character(64)`. It is known
//! when any of:
//!
//!   1. it carries `::character(64)` itself (`$1::character(64)`, or
//!      `ANY($2::character(64)[])` for the array form), or
//!   2. it resolves, through the literal's own `FROM`/`JOIN` aliases, to a
//!      schema column declared `character(64)` — read out of
//!      `migrations/`, not listed here, or
//!   3. it is a column of a derived table (a CTE or subquery the literal
//!      defines) that the same literal produces with a `::character(64)`
//!      cast — the shape `constituent_status`'s `wanted` CTE and
//!      `list_deliverability`'s `closure` CTE use, where casting once in
//!      the CTE covers every comparison against that column.
//!
//! Otherwise the comparison must carry [`MARKER`] in its own SQL,
//! followed by a reason.
//!
//! **Scoped to the literal**, as in `live_reads_exclude_deleted`: a second
//! statement added beside a correct one is not covered by its neighbour.
//!
//! The comparison and the cast are read from the literal's **code**, with
//! SQL comments and string literals stripped first, so prose about the
//! cast — including the marker's own reason text, which names the spelling
//! on purpose — cannot satisfy requirements 1–3. The marker is read from
//! the raw literal, where the comment it lives in still exists.
//!
//! ## Why a marker rather than an allow-list
//!
//! There is **no allow-list**, and so no entry anyone can add in this
//! file to make a finding go away. The marker is not its substitute: it
//! is for a comparison where no side can carry the cast, and the corpus
//! has two such shapes, for two different reasons.
//!
//! **A cast with no free side.** `held_set_reader`'s
//! `cr.target_content_hash = a.checksum_sha256` compares two **stored,
//! separately indexed** columns of different types. Whichever side the
//! cast goes on loses that side's index, and the side that needs its
//! index is `content_references` — `artifacts` drives the plan through
//! its own status, liveness and window predicates, and
//! `content_references` is looked up per row through a
//! `(repository_id, target_content_hash)`-leading index. Casting
//! `cr.target_content_hash` there is measurably *worse* than leaving the
//! implicit cast where it is.
//!
//! **A cast that would not preserve the answer.** `list_deliverability`'s
//! `closure.member` draws its recursive values from
//! `content_references.target_content_hash`, which is `text` with no
//! length constraint. An explicit `::character(64)` on an over-long
//! value **truncates it silently**, so a 65-character edge becomes an
//! exact match on an unrelated artifact's checksum and a deliverable
//! manifest is withheld from a listing. `hort_adapters_postgres`'s
//! `an_overlong_edge_hash_does_not_match_a_terminal_artifact` is the
//! behavioural half of that; the declaration is what stops the cast being
//! reintroduced as an obvious tidy-up. This is the one case where a
//! finding here must **not** be fixed by casting, which is exactly why
//! the reason belongs in the statement a reader is looking at and not in
//! a list in this file.
//!
//! Both are the same underlying fact — a hash column whose width the
//! schema does not enforce — and both are discharged by tightening that
//! column's write contract, which is a schema change under
//! expand/contract (ADR 0030) rather than a cast.
//!
//! ## Scope — derived, not enumerated
//!
//! Every `crates/*/src` tree, the scope `live_reads_exclude_deleted` and
//! `findings_reads_are_last_scan_scoped` use: the question is "does any
//! production SQL in this workspace compare this column in a way no index
//! can serve", and the answer must not depend on which crate the query
//! lives in. ADR 0008 puts the relational schema behind
//! `hort-adapters-*`, so in practice every hit lands in
//! `hort-adapters-postgres`; [`the_scanned_corpus_is_real`] pins that as
//! an observed census rather than assuming it. `#[cfg(test)]` items are
//! out by how they are compiled, not by an entry — which is what takes
//! `constituent_status`'s `#[cfg(test)]` corpus helper out of scope.
//! `migrations/` is out because it declares the column rather than
//! comparing against a bound value (and is where [`the_column_types_are_read_from_the_schema`]
//! looks instead).
//!
//! Only **equality** is in scope. `<>` is not an indexable predicate, so
//! moving its cast buys nothing; `refcount_reconcile`'s
//! `cr.target_content_hash <> a.checksum_sha256` is out of scope for that
//! reason and not by exception. An `=` inside a `DO UPDATE SET`
//! assignment is in scope by the matcher and satisfied by requirement 2:
//! `EXCLUDED` resolves to the statement's `INSERT INTO` target, so
//! `checksum_sha256 = EXCLUDED.checksum_sha256` compares the column
//! against itself and needs nothing.
//!
//! ## Blind spots — read these before trusting a green run
//!
//!   * **A statement assembled from fragments is not seen as one
//!     statement.** A comparison whose operand, alias binding or CTE cast
//!     lives in a different literal reads as unguarded — a false positive,
//!     and the fix is to put them in one statement, not to teach this
//!     guard to chase fragments. A `QueryBuilder` statement built at
//!     runtime, or a comparison reached through a macro, is invisible.
//!   * **One marker per literal.** A literal with two unguarded
//!     comparisons that wants to declare one and cast the other cannot
//!     express that here; it would pass on the marker alone. No such
//!     literal exists today, and one arriving is a review conversation
//!     about whether it should be two statements.
//!   * **An operand that is not a bare column reference and carries no
//!     cast reads as unguarded**, whatever its real type — a
//!     `COALESCE(…)`, a function call, a `CASE`. That is fail-closed on
//!     purpose: none exists today, and one arriving should be looked at.
//!   * A cast spelled some other way (`::bpchar`, `CAST(… AS char(64))`)
//!     is deliberately **not** accepted. One idiom in the workspace; a
//!     second spelling of the same rule is how the rule starts drifting.
//!   * **A derived relation this scan cannot locate is judged over the
//!     whole statement.** Requirement 3 normally scopes to the
//!     `<name> AS ( … )` that produces the column, which is what keeps an
//!     outer `SELECT a.checksum_sha256 AS content_hash` from standing in
//!     for the `wanted` CTE's cast. A subquery written `( … ) t` has no
//!     such name, so its columns are looked for anywhere in the literal —
//!     looser, and the fix is to name the relation in a `WITH` clause.
//!
//! DB-free and sub-second, so `cargo test --workspace` runs it with no
//! database and no gate-list entry — same family as
//! `live_reads_exclude_deleted`, `cas_reads_are_verified`,
//! `capped_stream_writes` and `db_tests_are_serialized`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;

mod rust_scan;
mod sql_scan;

use rust_scan::{line_of, mark_literals, walk_rust, workspace_root, LITERAL_MARK};
use sql_scan::{
    is_identifier_token, migrations_dir, parse_table_name, strip_comments_and_strings, tokenize,
    unqualified,
};

/// The column every comparison in scope is about.
const COLUMN: &str = "checksum_sha256";

/// The table that declares it — for the schema-side counter-assertion.
const TABLE: &str = "artifacts";

/// The one accepted spelling of the cast. `::bpchar` would work in
/// Postgres and is rejected here on purpose; see this module's blind
/// spots.
const CAST: &str = "::character(64)";

/// The declaration for a comparison that cannot carry the cast at all.
/// An SQL comment, so it travels with the statement into every log line
/// and `EXPLAIN` a reader ever sees.
const MARKER: &str = "-- UNCAST-COMPARISON:";

/// The SQL type spelling the schema parser is looking for, in both
/// spellings the migrations use.
const CHAR64: [&str; 2] = ["character", "char"];

// ---------------------------------------------------------------------------
// Text views.
// ---------------------------------------------------------------------------

/// Lowercased, whitespace collapsed to single spaces — the view the
/// comparison matcher and the operand parser read, so a predicate rustfmt
/// or the query's author wrapped across lines reads as one phrase.
fn norm(sql: &str) -> String {
    sql.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// All whitespace removed — the view the cast needle is searched in, so
/// `$1 :: character ( 64 )` and `$1::character(64)` read alike. Only used
/// for needles anchored on punctuation, where losing word boundaries
/// cannot create a false match.
fn squeeze(sql: &str) -> String {
    sql.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The SQL inside a Rust string literal, with the literal's own
/// delimiters removed — `r#"…"#`, `r"…"`, `b"…"` and `"…"` all reduce to
/// their body.
///
/// Load-bearing rather than cosmetic: [`mark_literals`] hands back the
/// span *including* the delimiters, and a trailing `"` reads to
/// [`tokenize`] as the opener of a SQL quoted identifier — which swallows
/// the whole statement into one token and leaves every alias unbound. The
/// substring matchers do not care; the token-based ones do.
fn sql_body(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    while matches!(bytes.get(start), Some(b'b') | Some(b'r')) {
        start += 1;
    }
    let hashes = {
        let mut n = 0usize;
        while bytes.get(start + n) == Some(&b'#') {
            n += 1;
        }
        n
    };
    start += hashes;
    if bytes.get(start) != Some(&b'"') {
        return raw;
    }
    start += 1;
    let close = raw.len().saturating_sub(hashes + 1);
    if close < start || bytes.get(close) != Some(&b'"') {
        return &raw[start..];
    }
    &raw[start..close]
}

/// True when `byte` can continue a SQL identifier.
fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// True when `text` carries `needle` as a whole identifier.
fn names_identifier(text: &str, needle: &str) -> bool {
    let bytes = text.as_bytes();
    text.match_indices(needle).any(|(at, _)| {
        let before_ok = at == 0 || !is_ident_byte(bytes[at - 1]);
        let after = at + needle.len();
        let after_ok = bytes.get(after).is_none_or(|b| !is_ident_byte(*b));
        before_ok && after_ok
    })
}

// ---------------------------------------------------------------------------
// The schema, read out of `migrations/`.
// ---------------------------------------------------------------------------

/// `table -> column -> is_character_64`.
///
/// Built from `CREATE TABLE`'s column list plus `ALTER TABLE … ADD
/// COLUMN` and `ALTER TABLE … ALTER COLUMN … TYPE`, applied in migration
/// order, so a column's recorded type is the one the last migration left.
fn schema() -> BTreeMap<String, BTreeMap<String, bool>> {
    let mut out: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
    let mut paths: Vec<_> = std::fs::read_dir(migrations_dir())
        .expect("migrations/ exists under the workspace root")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    paths.sort();
    for path in paths {
        let Ok(sql) = std::fs::read_to_string(&path) else {
            continue;
        };
        let tokens = tokenize(&strip_comments_and_strings(&sql));
        let mut at = 0usize;
        while at < tokens.len() {
            let word = tokens[at].text.as_str();
            if word == "create" && tokens.get(at + 1).map(|t| t.text.as_str()) == Some("table") {
                let mut idx = at + 2;
                // `IF NOT EXISTS` is optional noise before the name.
                while matches!(
                    tokens.get(idx).map(|t| t.text.as_str()),
                    Some("if") | Some("not") | Some("exists")
                ) {
                    idx += 1;
                }
                if let Some((table, next)) = parse_table_name(&tokens, idx) {
                    if tokens.get(next).map(|t| t.text.as_str()) == Some("(") {
                        let columns = parse_column_list(&tokens, next);
                        out.entry(table).or_default().extend(columns);
                    }
                }
            } else if word == "alter"
                && tokens.get(at + 1).map(|t| t.text.as_str()) == Some("table")
            {
                let mut idx = at + 2;
                while matches!(
                    tokens.get(idx).map(|t| t.text.as_str()),
                    Some("only") | Some("if") | Some("exists")
                ) {
                    idx += 1;
                }
                if let Some((table, next)) = parse_table_name(&tokens, idx) {
                    if let Some((column, is_char64)) = parse_alter_column(&tokens, next) {
                        out.entry(table).or_default().insert(column, is_char64);
                    }
                }
            }
            at += 1;
        }
    }
    out
}

/// The `(column, is_character_64)` pairs of a `CREATE TABLE`'s
/// parenthesised list, whose `(` sits at `open`.
///
/// Items are split on depth-1 commas. An item whose first word is a table
/// constraint keyword declares no column and is skipped.
fn parse_column_list(tokens: &[sql_scan::Token], open: usize) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    let mut depth = 0usize;
    let mut item_start = open + 1;
    for idx in open..tokens.len() {
        match tokens[idx].text.as_str() {
            "(" if !tokens[idx].string_literal => depth += 1,
            ")" if !tokens[idx].string_literal => {
                depth -= 1;
                if depth == 0 {
                    if let Some((column, is_char64)) = parse_column_item(&tokens[item_start..idx]) {
                        out.insert(column, is_char64);
                    }
                    break;
                }
            }
            "," if depth == 1 && !tokens[idx].string_literal => {
                if let Some((column, is_char64)) = parse_column_item(&tokens[item_start..idx]) {
                    out.insert(column, is_char64);
                }
                item_start = idx + 1;
            }
            _ => {}
        }
    }
    out
}

/// One `CREATE TABLE` item: `(column, is_character_64)`, or `None` when it
/// is a table constraint rather than a column.
fn parse_column_item(item: &[sql_scan::Token]) -> Option<(String, bool)> {
    let first = item.first()?;
    if !is_identifier_token(first) {
        return None;
    }
    let name = unqualified(first);
    if matches!(
        name.as_str(),
        "constraint" | "primary" | "unique" | "foreign" | "check" | "exclude" | "like"
    ) {
        return None;
    }
    Some((name, is_char64_type(&item[1..])))
}

/// True when the type tokens starting a declaration spell `character(64)`
/// or `char(64)`.
///
/// `character varying(64)` is deliberately not a match: it is `varchar`,
/// a different type with a different operator family, and a comparison
/// against it carries the same hazard as one against `text`.
fn is_char64_type(tokens: &[sql_scan::Token]) -> bool {
    let Some(first) = tokens.first() else {
        return false;
    };
    if !CHAR64.contains(&first.text.as_str()) {
        return false;
    }
    let shape: Vec<&str> = tokens
        .iter()
        .skip(1)
        .take(3)
        .map(|t| t.text.as_str())
        .collect();
    shape == ["(", "64", ")"]
}

/// `ALTER TABLE t …` → the `(column, is_character_64)` it establishes, for
/// the two forms that can change one: `ADD [COLUMN] c <type>` and
/// `ALTER [COLUMN] c [SET DATA] TYPE <type>`.
fn parse_alter_column(tokens: &[sql_scan::Token], from: usize) -> Option<(String, bool)> {
    let mut idx = from;
    match tokens.get(idx)?.text.as_str() {
        "add" => {
            idx += 1;
            if tokens.get(idx).map(|t| t.text.as_str()) == Some("column") {
                idx += 1;
            }
            while matches!(
                tokens.get(idx).map(|t| t.text.as_str()),
                Some("if") | Some("not") | Some("exists")
            ) {
                idx += 1;
            }
            let name = tokens.get(idx).filter(|t| is_identifier_token(t))?;
            Some((unqualified(name), is_char64_type(&tokens[idx + 1..])))
        }
        "alter" => {
            idx += 1;
            if tokens.get(idx).map(|t| t.text.as_str()) == Some("column") {
                idx += 1;
            }
            let name = tokens.get(idx).filter(|t| is_identifier_token(t))?;
            let column = unqualified(name);
            idx += 1;
            while matches!(
                tokens.get(idx).map(|t| t.text.as_str()),
                Some("set") | Some("data")
            ) {
                idx += 1;
            }
            if tokens.get(idx)?.text != "type" {
                return None;
            }
            Some((column, is_char64_type(&tokens[idx + 1..])))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Alias bindings within one literal.
// ---------------------------------------------------------------------------

/// What an operand's qualifier resolves to inside one SQL literal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Qualifier {
    /// Bound to a table the schema declares.
    Table(String),
    /// Bound to something the literal itself defines — a CTE or a
    /// subquery — carrying that relation's name so the cast can be looked
    /// for inside the relation that produces the column rather than
    /// anywhere in the statement.
    Derived(String),
}

/// Words that may follow a table name without being its alias.
///
/// A list of SQL keywords, not of exempt sites: it says what an alias is
/// not, and a missing entry makes the scan read a keyword as an alias,
/// which fails closed (an unknown qualifier is [`Qualifier::Derived`] and
/// must then show a cast).
const NOT_AN_ALIAS: [&str; 30] = [
    "on",
    "where",
    "join",
    "inner",
    "left",
    "right",
    "full",
    "outer",
    "cross",
    "lateral",
    "group",
    "order",
    "having",
    "limit",
    "offset",
    "union",
    "intersect",
    "except",
    "using",
    "set",
    "returning",
    "for",
    "with",
    "select",
    "from",
    "and",
    "or",
    "when",
    "then",
    "else",
];

/// Every `<alias> -> what it is` binding a literal establishes, from its
/// `FROM`/`JOIN` clauses plus the `EXCLUDED` pseudo-table.
///
/// A relation is also bound under its own name, so an unaliased
/// `FROM artifacts` resolves `artifacts.checksum_sha256`.
fn alias_bindings(
    code: &str,
    schema: &BTreeMap<String, BTreeMap<String, bool>>,
) -> BTreeMap<String, Qualifier> {
    let tokens = tokenize(code);
    let mut out: BTreeMap<String, Qualifier> = BTreeMap::new();
    for at in 0..tokens.len() {
        let word = tokens[at].text.as_str();
        if tokens[at].string_literal || tokens[at].quoted {
            continue;
        }
        // `EXCLUDED` carries the proposed row of the statement's target,
        // so its columns have that table's types.
        if word == "insert" && tokens.get(at + 1).map(|t| t.text.as_str()) == Some("into") {
            if let Some((table, _)) = parse_table_name(&tokens, at + 2) {
                let what = if schema.contains_key(&table) {
                    Qualifier::Table(table.clone())
                } else {
                    Qualifier::Derived(table)
                };
                out.insert("excluded".to_string(), what);
            }
            continue;
        }
        if word != "from" && word != "join" {
            continue;
        }
        let Some((name, next)) = parse_table_name(&tokens, at + 1) else {
            continue;
        };
        // `FROM unnest(…)` and friends: a call, not a relation name.
        if tokens.get(next).map(|t| t.text.as_str()) == Some("(") {
            continue;
        }
        let mut idx = next;
        if tokens.get(idx).map(|t| t.text.as_str()) == Some("as") {
            idx += 1;
            let alias = tokens
                .get(idx)
                .filter(|t| is_identifier_token(t))
                .map(unqualified);
            bind(&mut out, schema, name, alias);
            continue;
        }
        let alias = tokens
            .get(idx)
            .filter(|t| is_identifier_token(t))
            .map(unqualified)
            .filter(|a| !NOT_AN_ALIAS.contains(&a.as_str()));
        bind(&mut out, schema, name, alias);
    }
    out
}

/// Bind a relation under its own name and, when it has one, its alias.
fn bind(
    out: &mut BTreeMap<String, Qualifier>,
    schema: &BTreeMap<String, BTreeMap<String, bool>>,
    name: String,
    alias: Option<String>,
) {
    let what = if schema.contains_key(&name) {
        Qualifier::Table(name.clone())
    } else {
        Qualifier::Derived(name.clone())
    };
    out.insert(name, what.clone());
    if let Some(alias) = alias {
        out.insert(alias, what);
    }
}

// ---------------------------------------------------------------------------
// Comparisons.
// ---------------------------------------------------------------------------

/// Words that end an operand. Every clause and boolean keyword an operand
/// can butt against; `,` and `;` end one too.
const OPERAND_END: [&str; 36] = [
    "and",
    "or",
    "where",
    "on",
    "select",
    "from",
    "join",
    "set",
    "when",
    "then",
    "else",
    "case",
    "end",
    "having",
    "group",
    "order",
    "limit",
    "offset",
    "union",
    "intersect",
    "except",
    "by",
    "not",
    "as",
    "using",
    "inner",
    "left",
    "right",
    "full",
    "outer",
    "cross",
    "lateral",
    "exists",
    "returning",
    "do",
    "values",
];

/// How a comparison against [`COLUMN`] establishes its other operand's
/// type.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Verdict {
    /// The operand carries [`CAST`] itself.
    Cast,
    /// The operand resolves to a schema column declared `character(64)`.
    TypedChar64,
    /// The operand is a derived-table column the literal produces with
    /// [`CAST`].
    CastInDerived,
    /// None of the above, and the literal declares why with [`MARKER`]
    /// plus a reason.
    Declared,
    /// The marker is there but carries no reason — the one thing it is
    /// for. Reported apart so the message can say which half is missing.
    ReasonMissing,
    /// None of the above. The finding this guard exists for.
    Unguarded,
}

/// One equality comparison naming [`COLUMN`], and what the other side is.
#[derive(Debug, Clone)]
struct Comparison {
    /// Workspace-relative path, forward slashes.
    file: String,
    /// 1-based line the enclosing literal opens on.
    line: usize,
    /// The other operand, as it reads in the literal's code.
    other: String,
    verdict: Verdict,
}

/// True when the `=` at `at` is a plain equality rather than part of
/// `>=`, `<=`, `!=` or `==`.
fn is_plain_equality(bytes: &[u8], at: usize) -> bool {
    let before_ok = at == 0 || !matches!(bytes[at - 1], b'<' | b'>' | b'!' | b'=');
    let after_ok = bytes.get(at + 1) != Some(&b'=');
    before_ok && after_ok
}

/// The operand immediately left of `at` in the normalised view.
///
/// One operand is one space-separated word in every shape this scan
/// recognises; anything longer is a call or an expression, which
/// [`column_ref`] declines and [`classify`] then reports unguarded.
fn operand_before(text: &str, at: usize) -> String {
    let head = text[..at].trim_end();
    let Some(word) = head.split(' ').next_back() else {
        return String::new();
    };
    if word.contains(',') || word.contains(';') {
        return String::new();
    }
    if OPERAND_END.contains(&word) {
        return String::new();
    }
    word.to_string()
}

/// The operand immediately right of `at` in the normalised view.
///
/// `ANY(…)` / `ALL(…)` is read whole, parentheses balanced, because the
/// array form's cast lives inside them. Otherwise one word, for the
/// reason [`operand_before`] gives.
fn operand_after(text: &str, at: usize) -> String {
    let tail = text[at..].trim_start();
    if tail.starts_with("any(") || tail.starts_with("all(") {
        let mut depth = 0usize;
        for (idx, byte) in tail.as_bytes().iter().enumerate() {
            match byte {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return tail[..=idx].to_string();
                    }
                }
                _ => {}
            }
        }
        return tail.to_string();
    }
    let Some(word) = tail.split(' ').next() else {
        return String::new();
    };
    if OPERAND_END.contains(&word.trim_matches([',', ';', ')'])) {
        return String::new();
    }
    word.trim_end_matches([',', ';']).to_string()
}

/// `(qualifier, column)` when `operand` is a plain column reference, with
/// no cast, no call and no `$`.
fn column_ref(operand: &str) -> Option<(Option<String>, String)> {
    let trimmed = operand.trim_matches(['(', ')']);
    if trimmed.is_empty()
        || trimmed.contains('$')
        || trimmed.contains(':')
        || trimmed.contains('(')
        || trimmed.contains(')')
        || trimmed.contains(' ')
        || trimmed.contains('\'')
    {
        return None;
    }
    let mut parts = trimmed.split('.');
    let first = parts.next()?;
    let second = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let ident_ok = |s: &str| {
        !s.is_empty() && s.bytes().all(is_ident_byte) && !s.as_bytes()[0].is_ascii_digit()
    };
    match second {
        None if ident_ok(first) => Some((None, first.to_string())),
        Some(column) if ident_ok(first) && ident_ok(column) => {
            Some((Some(first.to_string()), column.to_string()))
        }
        _ => None,
    }
}

/// The body of the derived relation `name` — the parenthesised
/// `<name> AS ( … )` of a CTE or a subquery — within one literal's
/// normalised code.
///
/// `None` when the literal does not define it under that name, which is
/// the `) <alias>` subquery form (an alias with no `AS (` of its own) and
/// the fragment case where the relation is defined in another literal.
/// The caller then falls back to the whole statement, which is looser and
/// is one of this module's blind spots.
fn derived_body<'a>(norm_code: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name} as (");
    let bytes = norm_code.as_bytes();
    let at = norm_code.match_indices(&needle).find_map(|(at, _)| {
        let boundary = at == 0 || !is_ident_byte(bytes[at - 1]);
        boundary.then_some(at)
    })?;
    let open = at + needle.len() - 1;
    let mut depth = 0usize;
    for (idx, byte) in bytes[open..].iter().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&norm_code[open + 1..open + idx]);
                }
            }
            _ => {}
        }
    }
    None
}

/// True when every production of `column` inside `scope` carries [`CAST`],
/// and there is at least one.
///
/// **Every**, not any, and that is the whole strength of requirement 3: a
/// recursive CTE produces its column once per `UNION` branch, and
/// Postgres resolves the union's type from all of them — so casting the
/// anchor and forgetting the recursive step leaves the column `text`
/// again, with the statement reading as if it had been fixed. The
/// `closure` walk in `list_deliverability` is exactly that shape, and a
/// scan that accepted one cast branch out of two would have passed the
/// half-applied fix.
///
/// A production is an `AS <column>` alias; the cast must be the last
/// thing in the expression before it. A relation that selects
/// `<column>::character(64)` with no alias at all names its output column
/// the same way and is accepted on that spelling.
fn derived_column_is_cast(scope: &str, column: &str) -> bool {
    let needle = format!(" as {column}");
    let bytes = scope.as_bytes();
    let mut productions = 0usize;
    let mut cast = 0usize;
    for (at, _) in scope.match_indices(&needle) {
        let after = at + needle.len();
        if bytes.get(after).is_some_and(|b| is_ident_byte(*b)) {
            // `… AS members` is a different column.
            continue;
        }
        productions += 1;
        if squeeze(&scope[..at]).ends_with(CAST) {
            cast += 1;
        }
    }
    if productions > 0 {
        return cast == productions;
    }
    let squeezed = squeeze(scope);
    let direct = format!("{column}{CAST}");
    squeezed
        .match_indices(&direct)
        .any(|(at, _)| at == 0 || !is_ident_byte(squeezed.as_bytes()[at - 1]))
}

/// The marker's stance for one literal: `Some(true)` declared with a
/// reason, `Some(false)` bare marker, `None` absent.
fn marker_stance(raw: &str) -> Option<bool> {
    let at = raw.find(MARKER)?;
    let rest = raw[at + MARKER.len()..].lines().next().unwrap_or("").trim();
    Some(!rest.is_empty())
}

/// Every comparison against [`COLUMN`] in one SQL literal.
fn comparisons_in(
    raw: &str,
    schema: &BTreeMap<String, BTreeMap<String, bool>>,
) -> Vec<(String, Verdict)> {
    let code = strip_comments_and_strings(sql_body(raw));
    if !names_identifier(&code.to_ascii_lowercase(), COLUMN) {
        return Vec::new();
    }
    let text = norm(&code);
    let bindings = alias_bindings(&code, schema);
    let stance = marker_stance(raw);
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for (at, _) in text.match_indices('=') {
        if !is_plain_equality(bytes, at) {
            continue;
        }
        let left = operand_before(&text, at);
        let right = operand_after(&text, at + 1);
        let left_is_column = column_ref(&left).is_some_and(|(_, c)| c == COLUMN);
        let right_is_column = column_ref(&right).is_some_and(|(_, c)| c == COLUMN);
        let other = match (left_is_column, right_is_column) {
            (true, _) => right,
            (false, true) => left,
            (false, false) => continue,
        };
        let verdict = classify(&other, &text, &bindings, schema, stance);
        out.push((other, verdict));
    }
    out
}

/// What establishes `other`'s type, in the order of this module's
/// requirements 1–3, falling back to the marker.
fn classify(
    other: &str,
    norm_code: &str,
    bindings: &BTreeMap<String, Qualifier>,
    schema: &BTreeMap<String, BTreeMap<String, bool>>,
    stance: Option<bool>,
) -> Verdict {
    if squeeze(other).contains(CAST) {
        return Verdict::Cast;
    }
    if let Some((qualifier, column)) = column_ref(other) {
        match qualifier.as_deref().map(|q| bindings.get(q)) {
            // A qualifier bound to a real table: the schema answers.
            Some(Some(Qualifier::Table(table))) => {
                if schema
                    .get(table)
                    .and_then(|cols| cols.get(&column))
                    .copied()
                    .unwrap_or(false)
                {
                    return Verdict::TypedChar64;
                }
            }
            // A derived table's column, or a qualifier this scan cannot
            // resolve: the cast has to be visible in this literal.
            Some(Some(Qualifier::Derived(name))) => {
                let scope = derived_body(norm_code, name).unwrap_or(norm_code);
                if derived_column_is_cast(scope, &column) {
                    return Verdict::CastInDerived;
                }
            }
            // A qualifier this scan cannot resolve at all: the cast has to
            // be visible somewhere in the statement.
            Some(None) => {
                if derived_column_is_cast(norm_code, &column) {
                    return Verdict::CastInDerived;
                }
            }
            // Unqualified: answerable only when exactly one relation the
            // literal reads declares the column.
            None => {
                let declaring: Vec<&bool> = bindings
                    .values()
                    .filter_map(|q| match q {
                        Qualifier::Table(table) => schema.get(table),
                        Qualifier::Derived(_) => None,
                    })
                    .filter_map(|cols| cols.get(&column))
                    .collect();
                if declaring.len() == 1 && *declaring[0] {
                    return Verdict::TypedChar64;
                }
                if derived_column_is_cast(norm_code, &column) {
                    return Verdict::CastInDerived;
                }
            }
        }
    }
    match stance {
        Some(true) => Verdict::Declared,
        Some(false) => Verdict::ReasonMissing,
        None => Verdict::Unguarded,
    }
}

/// Every production SQL literal under `crates/*/src` that compares
/// [`COLUMN`], one entry per comparison. Sorted so a failure is stable.
fn collect_comparisons() -> Vec<Comparison> {
    let schema = schema();
    let root = workspace_root();
    let crates = root.join("crates");
    let mut found: Vec<Comparison> = Vec::new();
    walk_rust(&crates, &mut |path: &Path| {
        // Only `src` trees: a `tests/` target is test code by
        // construction, the same way a `#[cfg(test)]` item is.
        if !path.components().any(|c| c.as_os_str() == "src") {
            return;
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            return;
        };
        if !source.contains(COLUMN) {
            return;
        }
        let (marked, spans) = mark_literals(&source);
        let production = rust_scan::blank_cfg_test_items(&marked);
        let production_bytes = production.as_bytes();
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        for (start, end) in spans {
            // The mark survives only outside `#[cfg(test)]`.
            if production_bytes.get(start) != Some(&LITERAL_MARK) {
                continue;
            }
            let raw = &source[start..end];
            for (other, verdict) in comparisons_in(raw, &schema) {
                found.push(Comparison {
                    file: rel.clone(),
                    line: line_of(&source, start),
                    other,
                    verdict,
                });
            }
        }
    });
    found.sort_by(|a, b| (&a.file, a.line, &a.other).cmp(&(&b.file, b.line, &b.other)));
    found
}

// ---------------------------------------------------------------------------
// The property.
// ---------------------------------------------------------------------------

#[test]
fn every_checksum_comparison_keeps_the_cast_off_the_column() {
    let found = collect_comparisons();
    let unguarded: Vec<&Comparison> = found
        .iter()
        .filter(|c| c.verdict == Verdict::Unguarded)
        .collect();
    assert!(
        unguarded.is_empty(),
        "{} production comparison(s) against `{TABLE}.{COLUMN}` leave Postgres's \
         implicit cast on the column, so neither index on it can serve them and \
         the read's cost tracks the table rather than the answer. Put `{CAST}` on \
         the OTHER operand — or, where no side can carry it, declare the \
         comparison with `{MARKER} <reason>` in the statement's own SQL. See this \
         file's module docs and `hort_adapters_postgres::constituent_status`'s. \
         Findings:\n{unguarded:#?}",
        unguarded.len()
    );

    let bare: Vec<&Comparison> = found
        .iter()
        .filter(|c| c.verdict == Verdict::ReasonMissing)
        .collect();
    assert!(
        bare.is_empty(),
        "{} comparison(s) carry `{MARKER}` with no reason after it. The reason IS \
         the declaration — a bare marker is an allow-list entry in disguise. \
         Findings:\n{bare:#?}",
        bare.len()
    );
}

// ---------------------------------------------------------------------------
// Counter-assertions: a rename must not make the scan vacuously green.
// ---------------------------------------------------------------------------

/// `(file, comparisons, cast, typed_char64, cast_in_derived, declared)` —
/// the whole corpus as it was reviewed when this guard was introduced.
///
/// Pinned per file by **counts** rather than by line: a line moves on any
/// edit above it, whereas the reviewable facts are how many comparisons
/// that file makes against the column and how each one establishes the
/// other side's type. A comparison that vanishes from the scan moves a
/// count and fails here rather than leaving the main assertion green over
/// a corpus with a hole in it, and a verdict that flips in either
/// direction is the review conversation this list exists to force.
const CENSUS: [(&str, usize, usize, usize, usize, usize); 7] = [
    // The five bound-parameter reads. `find_by_checksum` and
    // `first_seen_for_checksum` carry no `repository_id`, so without the
    // cast the leading index column cannot bound them either and they
    // degrade across the whole table; `find_live_rows_by_repo_and_checksums`
    // is the array form; the UPSERT's `EXCLUDED.checksum_sha256` is the
    // column against itself and needs nothing.
    (
        "crates/hort-adapters-postgres/src/artifact_repo.rs",
        5,
        4,
        1,
        0,
        0,
    ),
    // The reference implementation: cast once in the `wanted` CTE,
    // covering both statements' joins.
    (
        "crates/hort-adapters-postgres/src/constituent_status.rs",
        2,
        0,
        0,
        2,
        0,
    ),
    // `mutable_refs.target_hash` is itself `character(64)`.
    (
        "crates/hort-adapters-postgres/src/curation_queue_repository.rs",
        1,
        0,
        1,
        0,
        0,
    ),
    // The one comparison no side can carry the cast on; see this
    // module's "Why a marker rather than an allow-list".
    (
        "crates/hort-adapters-postgres/src/held_set_reader.rs",
        1,
        0,
        0,
        0,
        1,
    ),
    // Same shape as the curation queue's, read from the ref's side.
    ("crates/hort-adapters-postgres/src/lib.rs", 1, 0, 1, 0, 0),
    // The recursive closure walk's descent and verdict. Both go through
    // `closure.member`, whose recursive source is an unconstrained `text`
    // column, so the cast would truncate rather than speed up; the CTE
    // declares that once for both.
    (
        "crates/hort-adapters-postgres/src/list_deliverability.rs",
        2,
        0,
        0,
        0,
        2,
    ),
    // The tag-write lock, which does its scan while holding `FOR SHARE` —
    // so uncast the cost is contention on a tag write and not only
    // latency.
    (
        "crates/hort-adapters-postgres/src/ref_lifecycle.rs",
        1,
        1,
        0,
        0,
        0,
    ),
];

/// Lower bound on the whole corpus, measured when this guard landed.
const CENSUS_FLOOR: usize = 13;

fn per_file(found: &[Comparison]) -> BTreeMap<String, Vec<&Comparison>> {
    let mut out: BTreeMap<String, Vec<&Comparison>> = BTreeMap::new();
    for c in found {
        out.entry(c.file.clone()).or_default().push(c);
    }
    out
}

#[test]
fn the_scanned_corpus_is_real() {
    let found = collect_comparisons();
    assert!(
        found.len() >= CENSUS_FLOOR,
        "the scan found {} comparison(s) against `{COLUMN}`, below the {CENSUS_FLOOR} \
         measured when this guard was written. A comparison that MOVED is fine — \
         update the census. One that VANISHED means the scan no longer sees it, and \
         the main assertion is answering about a corpus with a hole in it. \
         Census:\n{:#?}",
        found.len(),
        per_file(&found)
    );

    let census = per_file(&found);
    let count = |list: &[&Comparison], verdict: Verdict| {
        list.iter().filter(|c| c.verdict == verdict).count()
    };
    for (file, total, cast, typed, derived, declared) in CENSUS {
        let list = census
            .get(file)
            .unwrap_or_else(|| panic!("no `{COLUMN}` comparison found in {file}; {census:#?}"));
        assert_eq!(
            (
                list.len(),
                count(list, Verdict::Cast),
                count(list, Verdict::TypedChar64),
                count(list, Verdict::CastInDerived),
                count(list, Verdict::Declared),
            ),
            (total, cast, typed, derived, declared),
            "{file} was reviewed as {total} comparison(s) against `{COLUMN}` — \
             {cast} cast at the comparison, {typed} against a `character(64)` \
             column, {derived} cast in a derived column, {declared} declared. The \
             scan now sees:\n{list:#?}"
        );
    }
    // And no file the census does not name: a comparison in a crate
    // nobody reviewed is exactly what this guard exists to surface, and
    // the per-file loop above cannot see one on its own.
    let reviewed: Vec<&str> = CENSUS.iter().map(|entry| entry.0).collect();
    let unreviewed: Vec<&String> = census
        .keys()
        .filter(|file| !reviewed.contains(&file.as_str()))
        .collect();
    assert!(
        unreviewed.is_empty(),
        "{unreviewed:?} compare `{COLUMN}` and are not in this guard's census. \
         Read each comparison, then add the file with its verdict counts"
    );
}

/// The reference implementation is still found by the scan, and still
/// found as cast.
///
/// `constituent_status`'s module docs are where the measurement and the
/// answer-preserving argument live, and its `wanted` CTE is the shape
/// requirement 3 exists to accept. A rename that moved either out of the
/// scan's reach would leave the main assertion green with the one site
/// that was always right no longer proving anything.
#[test]
fn the_reference_implementation_is_still_in_the_corpus() {
    let found = collect_comparisons();
    let reference: Vec<&Comparison> = found
        .iter()
        .filter(|c| c.file.ends_with("constituent_status.rs"))
        .collect();
    assert_eq!(
        reference.len(),
        2,
        "`constituent_status` holds the two statements whose `wanted` CTE is this \
         guard's model; the scan sees:\n{reference:#?}"
    );
    for comparison in &reference {
        assert_eq!(
            comparison.verdict,
            Verdict::CastInDerived,
            "the reference implementation casts once in its CTE; this one reads \
             as {:?}:\n{comparison:#?}",
            comparison.verdict
        );
    }
}

/// Every verdict the classifier can reach is reached by a real statement.
///
/// A classifier that returned one verdict for everything would satisfy
/// the main assertion; this states that each path is load-bearing in the
/// corpus rather than merely implemented.
#[test]
fn every_accepting_verdict_is_exercised_by_real_statements() {
    let found = collect_comparisons();
    for verdict in [
        Verdict::Cast,
        Verdict::TypedChar64,
        Verdict::CastInDerived,
        Verdict::Declared,
    ] {
        let hits = found.iter().filter(|c| c.verdict == verdict).count();
        assert!(
            hits > 0,
            "no production comparison reaches {verdict:?}. Each accepting path has \
             to stay real: a path nothing exercises is a path that can silently \
             stop working. Corpus:\n{:#?}",
            per_file(&found)
        );
    }
}

/// The column types this guard reasons about are read from the schema,
/// and are what it believes.
///
/// Requirement 2 is only as good as the migration parse. If
/// `{TABLE}.{COLUMN}` stopped being `character(64)` — or if
/// `content_references.target_content_hash` started being it — the whole
/// property would change shape, and the scan would keep passing.
#[test]
fn the_column_types_are_read_from_the_schema() {
    let schema = schema();
    let artifacts = schema.get(TABLE).unwrap_or_else(|| {
        panic!(
            "no migration declares `{TABLE}`; schema {:?}",
            schema.keys()
        )
    });
    assert_eq!(
        artifacts.get(COLUMN),
        Some(&true),
        "`{TABLE}.{COLUMN}` is not read out of the schema as `character(64)`. That \
         type IS the hazard this guard is about: against `text` it is the column \
         that gets cast. If the column was widened or retyped, this guard and \
         `constituent_status`'s module docs are what have to change with it"
    );
    assert_eq!(
        schema
            .get("content_references")
            .and_then(|cols| cols.get("target_content_hash")),
        Some(&false),
        "`content_references.target_content_hash` is no longer read as a non-\
         `character(64)` column. It is the reason `held_set_reader`'s comparison \
         carries `{MARKER}`; if the two columns now agree, that declaration is \
         stale and the comparison needs no cast at all"
    );
    assert_eq!(
        schema
            .get("mutable_refs")
            .and_then(|cols| cols.get("target_hash")),
        Some(&true),
        "`mutable_refs.target_hash` is no longer read as `character(64)`. Two \
         comparisons pass this guard on its type alone; if it changed, they need \
         a cast"
    );
}

/// Stripping the cast out of real on-disk source turns the scan red.
///
/// The main assertion's value rests entirely on this. A classifier that
/// answered `Cast` for everything would pass every test above; here each
/// guarded statement's real SQL is taken, the cast removed, and the
/// verdict required to flip.
#[test]
fn stripping_the_cast_from_a_real_statement_trips_the_guard() {
    let schema = schema();
    let mut flipped = 0usize;
    let mut unchanged: Vec<String> = Vec::new();
    for comparison in collect_comparisons() {
        if !matches!(comparison.verdict, Verdict::Cast | Verdict::CastInDerived) {
            continue;
        }
        let raw = literal_at(&comparison.file, comparison.line);
        let stripped = raw.replace(CAST, "").replace("character(64)[]", "");
        if stripped == raw {
            unchanged.push(format!("{}:{}", comparison.file, comparison.line));
            continue;
        }
        let verdicts: Vec<Verdict> = comparisons_in(&stripped, &schema)
            .into_iter()
            .map(|(_, verdict)| verdict)
            .collect();
        assert!(
            verdicts.contains(&Verdict::Unguarded),
            "{}:{} still passes with every `{CAST}` removed — the classifier is \
             not reading what it claims to. Verdicts: {verdicts:?}",
            comparison.file,
            comparison.line
        );
        flipped += 1;
    }
    assert!(
        unchanged.is_empty(),
        "nothing was stripped from {unchanged:?}, so this check proves nothing \
         about them"
    );
    assert!(
        flipped >= 7,
        "expected at least the 7 cast comparisons measured when this guard landed \
         to flip; {flipped} did"
    );
}

/// Removing the declaration from the one declared comparison trips the
/// guard too — the marker path is held to the same standard as the cast.
#[test]
fn stripping_the_declaration_trips_the_guard() {
    let schema = schema();
    let declared: Vec<Comparison> = collect_comparisons()
        .into_iter()
        .filter(|c| c.verdict == Verdict::Declared)
        .collect();
    assert!(
        !declared.is_empty(),
        "no comparison reaches the marker path, so this check proves nothing"
    );
    for comparison in declared {
        let raw = literal_at(&comparison.file, comparison.line);
        let stripped = raw.replace(MARKER, "--");
        assert_ne!(stripped, raw, "nothing was stripped");
        let verdicts: Vec<Verdict> = comparisons_in(&stripped, &schema)
            .into_iter()
            .map(|(_, verdict)| verdict)
            .collect();
        assert!(
            verdicts.contains(&Verdict::Unguarded),
            "{}:{} still passes with `{MARKER}` removed. Verdicts: {verdicts:?}",
            comparison.file,
            comparison.line
        );
    }
}

/// The verbatim text of the string literal opening on `line` of `file`.
fn literal_at(file: &str, line: usize) -> String {
    let path = workspace_root().join(file);
    let source =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let (_, spans) = mark_literals(&source);
    spans
        .iter()
        .find(|(start, _)| line_of(&source, *start) == line)
        .map(|(start, end)| source[*start..*end].to_string())
        .unwrap_or_else(|| panic!("no string literal opens on {file}:{line}"))
}

// ---------------------------------------------------------------------------
// Self-checks on planted SQL — the matcher's and classifier's behaviour.
// ---------------------------------------------------------------------------

/// Verdicts for one planted literal, in scan order.
fn verdicts(sql: &str) -> Vec<Verdict> {
    comparisons_in(sql, &schema())
        .into_iter()
        .map(|(_, verdict)| verdict)
        .collect()
}

#[test]
fn a_bound_parameter_needs_the_cast() {
    assert_eq!(
        verdicts("SELECT 1 FROM artifacts WHERE checksum_sha256 = $1"),
        vec![Verdict::Unguarded]
    );
    assert_eq!(
        verdicts("SELECT 1 FROM artifacts WHERE checksum_sha256 = $1::character(64)"),
        vec![Verdict::Cast]
    );
    // Either side of the operator, and whatever the alias.
    assert_eq!(
        verdicts("SELECT 1 FROM artifacts a WHERE $1::character(64) = a.checksum_sha256"),
        vec![Verdict::Cast]
    );
    // Case and line wrapping are not part of the cast.
    assert_eq!(
        verdicts("select 1 from artifacts\n where checksum_sha256\n   =   $1::CHARACTER(64)"),
        vec![Verdict::Cast]
    );
}

#[test]
fn the_array_form_needs_the_element_cast() {
    assert_eq!(
        verdicts("SELECT 1 FROM artifacts WHERE repository_id = $1 AND checksum_sha256 = ANY($2)"),
        vec![Verdict::Unguarded]
    );
    assert_eq!(
        verdicts(
            "SELECT 1 FROM artifacts WHERE repository_id = $1 \
             AND checksum_sha256 = ANY($2::character(64)[])"
        ),
        vec![Verdict::Cast]
    );
}

/// A `text` column on the other side is the defect, and the schema is
/// what says so.
#[test]
fn a_text_column_on_the_other_side_is_unguarded() {
    assert_eq!(
        verdicts(
            "SELECT 1 FROM artifacts a \
             JOIN content_references cr ON cr.target_content_hash = a.checksum_sha256"
        ),
        vec![Verdict::Unguarded]
    );
}

/// A `character(64)` column on the other side needs nothing — the whole
/// hazard is a type mismatch, and there is none.
#[test]
fn a_char64_column_on_the_other_side_needs_no_cast() {
    assert_eq!(
        verdicts(
            "SELECT 1 FROM artifacts a \
             JOIN mutable_refs mr ON mr.target_hash = a.checksum_sha256"
        ),
        vec![Verdict::TypedChar64]
    );
    // `EXCLUDED` carries the INSERT target's types, so the UPSERT's
    // assignment compares the column with itself.
    assert_eq!(
        verdicts(
            "INSERT INTO artifacts (checksum_sha256) VALUES ($1) \
             ON CONFLICT (id) DO UPDATE SET checksum_sha256 = EXCLUDED.checksum_sha256"
        ),
        vec![Verdict::TypedChar64]
    );
}

/// Requirement 3: the cast may live in the CTE that produces the column.
#[test]
fn a_derived_column_may_carry_its_cast_in_the_cte() {
    let cast_in_cte = "WITH wanted AS ( \
             SELECT content_hash::character(64) AS content_hash FROM unnest($2::text[]) AS w(content_hash) \
         ) \
         SELECT 1 FROM artifacts a JOIN wanted w ON w.content_hash = a.checksum_sha256";
    assert_eq!(verdicts(cast_in_cte), vec![Verdict::CastInDerived]);
    // Without it, the same shape is the defect.
    let no_cast = cast_in_cte.replace("content_hash::character(64)", "content_hash");
    assert_eq!(verdicts(&no_cast), vec![Verdict::Unguarded]);
}

/// The `::character(64) AS <name>` form, which is how both branches of a
/// recursive `UNION` spell it.
#[test]
fn a_cast_aliased_into_a_derived_column_is_accepted() {
    let sql = "WITH RECURSIVE closure AS ( \
             SELECT c.content_hash::character(64) AS member FROM candidates c \
             UNION \
             SELECT e.target_content_hash::character(64) AS member FROM closure cl \
               JOIN content_references e ON e.source_artifact_id = cl.id \
         ) \
         SELECT 1 FROM artifacts a, closure cl WHERE a.checksum_sha256 = cl.member";
    assert_eq!(verdicts(sql), vec![Verdict::CastInDerived]);
    let no_cast = sql.replace("::character(64)", "");
    assert_eq!(verdicts(&no_cast), vec![Verdict::Unguarded]);
}

/// Requirement 3 is **every** production of the derived column, not any.
///
/// A recursive CTE produces its column once per `UNION` branch and
/// Postgres resolves the union's type from all of them, so a cast on the
/// anchor alone leaves the column `text` while the statement reads as
/// fixed. This is the shape that slipped past the first draft of this
/// guard.
#[test]
fn a_half_cast_recursive_cte_is_not_accepted() {
    let both = "WITH RECURSIVE closure AS ( \
             SELECT c.content_hash::character(64) AS member FROM candidates c \
             UNION \
             SELECT e.target_content_hash::character(64) AS member FROM closure cl \
               JOIN content_references e ON e.source_artifact_id = cl.id \
         ) \
         SELECT 1 FROM artifacts a, closure cl WHERE a.checksum_sha256 = cl.member";
    assert_eq!(verdicts(both), vec![Verdict::CastInDerived]);

    let anchor_only = both.replace(
        "e.target_content_hash::character(64)",
        "e.target_content_hash",
    );
    assert_eq!(
        verdicts(&anchor_only),
        vec![Verdict::Unguarded],
        "the recursive branch's cast is load-bearing on its own"
    );
    let recursive_only = both.replace("c.content_hash::character(64)", "c.content_hash");
    assert_eq!(
        verdicts(&recursive_only),
        vec![Verdict::Unguarded],
        "the anchor branch's cast is load-bearing on its own"
    );
}

/// Requirement 3 is scoped to the relation that produces the column, so
/// an outer `SELECT` aliasing the same name cannot stand in for the CTE's
/// cast — nor be blamed for its absence.
///
/// Both real statements in `constituent_status` have exactly this shape:
/// a `wanted` CTE that casts, and an outer select list that re-aliases
/// `content_hash` from the `character(64)` column itself.
#[test]
fn an_outer_alias_of_the_same_name_is_not_the_ctes_production() {
    let sql = "WITH wanted AS ( \
             SELECT content_hash::character(64) AS content_hash FROM unnest($2::text[]) AS w(content_hash) \
         ) \
         SELECT a.checksum_sha256 AS content_hash FROM artifacts a \
           JOIN wanted w ON w.content_hash = a.checksum_sha256";
    assert_eq!(verdicts(sql), vec![Verdict::CastInDerived]);
    // And the CTE's own cast is still what carries it.
    let no_cte_cast = sql.replace(
        "content_hash::character(64) AS content_hash",
        "content_hash",
    );
    assert_eq!(verdicts(&no_cte_cast), vec![Verdict::Unguarded]);
}

/// Prose about the cast is not the cast — the shape the real corpus is
/// full of, and the one the marker's own reason text would otherwise
/// satisfy.
#[test]
fn a_comment_naming_the_cast_does_not_satisfy_the_guard() {
    assert_eq!(
        verdicts(
            "SELECT 1 FROM artifacts\n\
             -- Deliberately no ::character(64) here.\n\
             WHERE checksum_sha256 = $1"
        ),
        vec![Verdict::Unguarded]
    );
    assert_eq!(
        verdicts(
            "SELECT 1 FROM artifacts\n\
             /* $1::character(64) would be wrong for this read */\n\
             WHERE checksum_sha256 = $1"
        ),
        vec![Verdict::Unguarded]
    );
}

/// A SQL *value* that spells the cast is not a cast either.
#[test]
fn a_string_literal_naming_the_cast_does_not_satisfy_the_guard() {
    assert_eq!(
        verdicts("SELECT '::character(64)' AS note FROM artifacts WHERE checksum_sha256 = $1"),
        vec![Verdict::Unguarded]
    );
}

#[test]
fn the_marker_declares_only_with_a_reason() {
    let bare = "SELECT 1 FROM artifacts a \
         JOIN content_references cr \
           -- UNCAST-COMPARISON:\n\
           ON cr.target_content_hash = a.checksum_sha256";
    assert_eq!(verdicts(bare), vec![Verdict::ReasonMissing]);
    let with_reason = "SELECT 1 FROM artifacts a \
         JOIN content_references cr \
           -- UNCAST-COMPARISON: both operands are stored indexed columns.\n\
           ON cr.target_content_hash = a.checksum_sha256";
    assert_eq!(verdicts(with_reason), vec![Verdict::Declared]);
}

/// Literal scoping, which is the rule this guard is built around: a
/// neighbour's cast does not reach the next statement.
#[test]
fn a_neighbours_cast_does_not_cover_the_next_comparison() {
    let good = "SELECT 1 FROM artifacts WHERE checksum_sha256 = $1::character(64)";
    let bad = "SELECT 2 FROM artifacts WHERE checksum_sha256 = $2";
    assert_eq!(verdicts(good), vec![Verdict::Cast]);
    assert_eq!(verdicts(bad), vec![Verdict::Unguarded]);
    // Two literals are judged apart; concatenated — i.e. ONE literal —
    // the second is still its own comparison, which is what "per
    // comparison" buys over "per literal".
    assert_eq!(
        verdicts(&format!("{good} {bad}")),
        vec![Verdict::Cast, Verdict::Unguarded]
    );
}

/// `<>` is not an indexable predicate, so it is out of scope — and the
/// scan has to actually leave it out rather than report it.
#[test]
fn an_inequality_is_not_in_scope() {
    assert_eq!(
        verdicts(
            "SELECT 1 FROM artifacts a \
             JOIN content_references cr ON cr.target_content_hash <> a.checksum_sha256"
        ),
        Vec::<Verdict>::new()
    );
    assert_eq!(
        verdicts("SELECT 1 FROM artifacts WHERE checksum_sha256 >= $1"),
        Vec::<Verdict>::new()
    );
}

#[test]
fn a_statement_that_does_not_compare_the_column_is_not_in_the_corpus() {
    assert_eq!(
        verdicts("SELECT checksum_sha256 FROM artifacts WHERE id = $1"),
        Vec::<Verdict>::new()
    );
    assert_eq!(
        verdicts("SELECT 1 FROM repositories WHERE key = $1"),
        Vec::<Verdict>::new()
    );
    // A projection and a GROUP BY name the column without comparing it.
    assert_eq!(
        verdicts(
            "SELECT a.checksum_sha256, count(*) FROM artifacts a \
             WHERE a.repository_id = $1 GROUP BY a.checksum_sha256"
        ),
        Vec::<Verdict>::new()
    );
}

/// The one spelling rule: a second way of saying the same cast is not
/// accepted, because two spellings is how the rule starts drifting.
#[test]
fn an_alternative_cast_spelling_is_not_accepted() {
    assert_eq!(
        verdicts("SELECT 1 FROM artifacts WHERE checksum_sha256 = $1::bpchar"),
        vec![Verdict::Unguarded]
    );
    assert_eq!(
        verdicts("SELECT 1 FROM artifacts WHERE checksum_sha256 = CAST($1 AS character(64))"),
        vec![Verdict::Unguarded]
    );
}

/// `character varying(64)` is `varchar`, a different operator family from
/// `bpchar`, so a column declared that way must not read as guarded.
#[test]
fn the_schema_parser_does_not_read_varchar_as_char64() {
    let tokens = tokenize("character varying(64)");
    assert!(!is_char64_type(&tokens));
    let tokens = tokenize("character(64)");
    assert!(is_char64_type(&tokens));
    let tokens = tokenize("CHAR(64)");
    assert!(is_char64_type(&tokens));
    let tokens = tokenize("character(32)");
    assert!(!is_char64_type(&tokens));
    let tokens = tokenize("text");
    assert!(!is_char64_type(&tokens));
}

/// Both spellings the migrations use for the type reach the same verdict.
#[test]
fn the_schema_parser_reads_both_spellings_of_the_type() {
    let schema = schema();
    // `artifact_purge_worklist.content_hash` is declared `CHAR(64)` and
    // `artifacts.checksum_sha256` as `character(64)`; the parser must see
    // both, or requirement 2 silently narrows to one spelling.
    assert_eq!(
        schema
            .get("artifact_purge_worklist")
            .and_then(|cols| cols.get("content_hash")),
        Some(&true),
        "the `CHAR(64)` spelling is not read as `character(64)`; schema: {:?}",
        schema.get("artifact_purge_worklist")
    );
}
