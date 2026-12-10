//! `hort_policy_reevaluation_artifacts_total{result}` — catalog discipline.
//!
//! The catalog's table row for the metric states its closed `result` set
//! as `result ∈ {…}`. That set is what an operator builds the
//! `population == released + re_held + unchanged + not_judged` check on,
//! so a value the code emits and the row does not name is a series the
//! operator's sum silently leaves out. This test parses the row and
//! asserts the set equals the wire strings of every
//! `PolicyReEvaluationResult` variant, enumerated beside a match with no
//! wildcard so a new variant does not compile until this file names it.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use hort_app::metrics::PolicyReEvaluationResult;

const METRIC: &str = "hort_policy_reevaluation_artifacts_total";

fn read_catalog() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("CARGO_MANIFEST_DIR resolves under crates/hort-app")
        .join("docs")
        .join("metrics-catalog.md");
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

/// Every variant. The match has no wildcard: a new variant is a compile
/// error here until the match names it, which puts it in front of whoever
/// then has to add it to the array beside it.
fn every_variant() -> Vec<PolicyReEvaluationResult> {
    use PolicyReEvaluationResult as R;
    let all = vec![R::Released, R::ReHeld, R::Unchanged, R::NotJudged];
    for r in &all {
        match r {
            R::Released | R::ReHeld | R::Unchanged | R::NotJudged => {}
        }
    }
    all
}

/// The `result ∈ {…}` set stated in the metric's table row.
fn documented_results(catalog: &str) -> BTreeSet<String> {
    let row_prefix = format!("| `{METRIC}` |");
    let rows: Vec<&str> = catalog
        .lines()
        .filter(|l| l.starts_with(&row_prefix))
        .collect();
    assert_eq!(rows.len(), 1, "expected exactly one table row for {METRIC}");
    let row = rows[0];
    let open = row
        .find("result ∈ {")
        .unwrap_or_else(|| panic!("the {METRIC} row states no `result ∈ {{…}}` set: {row}"))
        + "result ∈ {".len();
    let close = open
        + row[open..]
            .find('}')
            .expect("the `result ∈ {…}` set is closed");
    row[open..close]
        .split(',')
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

#[test]
fn every_emitted_result_is_the_documented_set() {
    let emitted: BTreeSet<String> = every_variant()
        .into_iter()
        .map(|r| r.as_str().to_string())
        .collect();
    assert_eq!(documented_results(&read_catalog()), emitted);
}

/// The parse is not vacuous: a row naming a different set is told apart.
#[test]
fn the_row_parse_reads_the_stated_set() {
    let row = format!("| `{METRIC}` | counter | `result` | — | `result ∈ {{a, b_c}}` — prose |");
    let parsed = documented_results(&row);
    assert_eq!(parsed, ["a", "b_c"].into_iter().map(String::from).collect());
}
