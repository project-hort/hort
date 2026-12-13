//! The order laws every [`VersionOrdering`] owes its consumers, as test
//! helpers shared by the three comparators' tests and the consumers' tests.
//!
//! The port's contract is a consistent order over the full, unvalidated
//! string domain. Over any finite corpus that means: reflexive,
//! antisymmetric, transitive — for `Equal` as for `Less` — and therefore a
//! sort whose output does not depend on the order its input arrived in.

use std::cmp::Ordering;

use hort_domain::ports::format_handler::VersionOrdering;

/// How many violations a failing law check prints before it stops listing.
const SHOWN_VIOLATIONS: usize = 20;

/// Every reflexivity, antisymmetry and transitivity violation of
/// `ordering` over `corpus`, rendered for a failure message.
///
/// Transitivity is checked for the preorder as a whole: `a <= b` and
/// `b <= c` must give `a <= c`, strictly when either step was strict and
/// `Equal` when both were — so a broken equivalence (`a == b`, `b == c`,
/// `a < c`) is a violation exactly as a cycle is.
pub(crate) fn order_law_violations(ordering: &dyn VersionOrdering, corpus: &[&str]) -> Vec<String> {
    let verdicts: Vec<Vec<Ordering>> = corpus
        .iter()
        .map(|a| corpus.iter().map(|b| ordering.compare(a, b)).collect())
        .collect();
    let mut violations = Vec::new();
    for (i, a) in corpus.iter().enumerate() {
        if verdicts[i][i] != Ordering::Equal {
            violations.push(format!(
                "reflexivity: {a:?} vs itself is {:?}",
                verdicts[i][i]
            ));
        }
        for (j, b) in corpus.iter().enumerate() {
            let ab = verdicts[i][j];
            if ab != verdicts[j][i].reverse() {
                violations.push(format!(
                    "antisymmetry: {a:?} vs {b:?} is {ab:?}, but {b:?} vs {a:?} is {:?}",
                    verdicts[j][i]
                ));
            }
            if ab == Ordering::Greater {
                continue;
            }
            for (k, c) in corpus.iter().enumerate() {
                let bc = verdicts[j][k];
                if bc == Ordering::Greater {
                    continue;
                }
                let required = ab.then(bc);
                let ac = verdicts[i][k];
                if ac != required {
                    violations.push(format!(
                        "transitivity: {a:?} {ab:?} {b:?} and {b:?} {bc:?} {c:?}, \
                         so {a:?} must be {required:?} {c:?}, but is {ac:?}"
                    ));
                }
            }
        }
    }
    violations
}

/// Panic, listing the first violations, unless `ordering` obeys every
/// order law over `corpus`.
pub(crate) fn assert_order_laws(ordering: &dyn VersionOrdering, corpus: &[&str]) {
    let violations = order_law_violations(ordering, corpus);
    assert!(
        violations.is_empty(),
        "{} order-law violation(s) over a corpus of {}; first {}:\n{}",
        violations.len(),
        corpus.len(),
        SHOWN_VIOLATIONS.min(violations.len()),
        violations
            .iter()
            .take(SHOWN_VIOLATIONS)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Every permutation of `items`, in a fixed order (Heap's algorithm).
pub(crate) fn permutations<'a>(items: &[&'a str]) -> Vec<Vec<&'a str>> {
    fn heap<'a>(k: usize, items: &mut Vec<&'a str>, out: &mut Vec<Vec<&'a str>>) {
        if k <= 1 {
            out.push(items.clone());
            return;
        }
        for i in 0..k {
            heap(k - 1, items, out);
            let swap_with = if k.is_multiple_of(2) { i } else { 0 };
            items.swap(swap_with, k - 1);
        }
    }
    let mut work = items.to_vec();
    let mut out = Vec::new();
    heap(work.len(), &mut work, &mut out);
    out
}

/// Assert that sorting every permutation of `items` by `ordering` yields
/// `expected`.
pub(crate) fn assert_sorts_to_under_every_permutation(
    ordering: &dyn VersionOrdering,
    items: &[&str],
    expected: &[&str],
) {
    for input in permutations(items) {
        let mut sorted = input.clone();
        sorted.sort_by(|a, b| ordering.compare(a, b));
        assert_eq!(
            sorted, expected,
            "sorting {input:?} must give one order whatever the input order"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Orders by length alone: a total preorder in which distinct strings
    /// of one length are `Equal`.
    struct ByLength;
    impl VersionOrdering for ByLength {
        fn compare(&self, a: &str, b: &str) -> Ordering {
            a.len().cmp(&b.len())
        }
    }

    /// The cycle `a < b < c < a`, antisymmetric and reflexive.
    struct RockPaperScissors;
    impl VersionOrdering for RockPaperScissors {
        fn compare(&self, a: &str, b: &str) -> Ordering {
            let beats = |x: &str, y: &str| matches!((x, y), ("b", "a") | ("c", "b") | ("a", "c"));
            if a == b {
                Ordering::Equal
            } else if beats(a, b) {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
    }

    /// Says `Less` for every pair, itself included.
    struct AlwaysLess;
    impl VersionOrdering for AlwaysLess {
        fn compare(&self, _: &str, _: &str) -> Ordering {
            Ordering::Less
        }
    }

    /// `a == b` and `b == c`, but `a < c`: an equivalence that is not one.
    struct LeakyEquality;
    impl VersionOrdering for LeakyEquality {
        fn compare(&self, a: &str, b: &str) -> Ordering {
            match (a, b) {
                ("a", "c") => Ordering::Less,
                ("c", "a") => Ordering::Greater,
                _ => Ordering::Equal,
            }
        }
    }

    #[test]
    fn a_total_preorder_has_no_violations() {
        assert!(order_law_violations(&ByLength, &["a", "b", "cc", "ddd", "e"]).is_empty());
        assert_order_laws(&ByLength, &["a", "bb"]);
    }

    #[test]
    fn a_cycle_is_a_transitivity_violation() {
        let violations = order_law_violations(&RockPaperScissors, &["a", "b", "c"]);
        assert!(!violations.is_empty());
        assert!(
            violations.iter().all(|v| v.starts_with("transitivity")),
            "{violations:?}"
        );
    }

    #[test]
    fn a_broken_equivalence_is_a_transitivity_violation() {
        let violations = order_law_violations(&LeakyEquality, &["a", "b", "c"]);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("\"a\" Equal \"b\" and \"b\" Equal \"c\"")),
            "{violations:?}"
        );
    }

    #[test]
    fn irreflexive_and_asymmetric_verdicts_are_reported() {
        let violations = order_law_violations(&AlwaysLess, &["a", "b"]);
        assert!(
            violations.iter().any(|v| v.starts_with("reflexivity")),
            "{violations:?}"
        );
        assert!(
            violations.iter().any(|v| v.starts_with("antisymmetry")),
            "{violations:?}"
        );
    }

    #[test]
    #[should_panic(expected = "order-law violation")]
    fn assert_order_laws_panics_on_a_cycle() {
        assert_order_laws(&RockPaperScissors, &["a", "b", "c"]);
    }

    #[test]
    fn permutations_are_all_distinct_and_complete() {
        let all = permutations(&["a", "b", "c", "d"]);
        assert_eq!(all.len(), 24);
        let mut unique = all.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 24);
        assert_eq!(permutations(&[]), vec![Vec::<&str>::new()]);
    }

    #[test]
    fn a_total_order_sorts_one_way_under_every_permutation() {
        assert_sorts_to_under_every_permutation(
            &ByLength,
            &["ccc", "a", "bb"],
            &["a", "bb", "ccc"],
        );
    }

    #[test]
    #[should_panic(expected = "whatever the input order")]
    fn a_cycle_sorts_differently_under_some_permutation() {
        assert_sorts_to_under_every_permutation(
            &RockPaperScissors,
            &["a", "b", "c"],
            &["a", "b", "c"],
        );
    }
}
