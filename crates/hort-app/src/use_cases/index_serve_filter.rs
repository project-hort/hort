//! Quarantine-aware index-serve filter.
//!
//! This module is the **format-agnostic core** of the per-format
//! index/metadata serve filter. Given:
//!
//! - the upstream version set (whatever the format's index/metadata
//!   document advertises — npm's `versions{}` keys, PyPI's PEP 503
//!   anchor list, Cargo's sparse-index NDJSON, Maven's `<versions>`),
//! - the locally-held per-`(package, version)` quarantine status
//!   ([`ArtifactRepository::package_version_status`]
//!   [`crate::use_cases::artifact_use_case::ArtifactUseCase::package_version_status`]),
//! - the operator-selected [`IndexMode`], and
//! - a per-format [`VersionOrdering`] (semver / PEP 440 / Maven
//!   comparison — *ordering only*, not range satisfaction; each format's
//!   comparator lives beside its handler in `hort-formats`),
//!
//! [`filter_served_versions`] returns:
//!
//! - the *served* version set — every version a client resolving against
//!   this index would be allowed to download;
//! - the *resolved latest* — the newest served version per the format's
//!   ordering, or `None` if the served set is empty.
//!
//! # Mode semantics
//!
//! `ReleasedOnly` (default — build-safe by construction): the served set
//! is the **hort-held** versions in a servable status (`released`, or
//! `none` / permissive). A never-ingested upstream version is **not**
//! advertised — so a range / bare install / `latest` resolution cannot
//! land on a version that would `503` on download.
//!
//! `IncludePending`: the served set is upstream's **full catalog**
//! minus versions Hort *knows* are non-servable (`quarantined` /
//! `rejected` / `scan_indeterminate`). A never-ingested upstream version
//! (in an indeterminate / "pending" state from Hort's perspective) **stays**
//! advertised; resolving to it triggers a pull → quarantine → `503`
//! until prefetch / age clears it. (`FilterQuarantined` was renamed to
//! `IncludePending` in place, pre-v1.0 — ADR 0015.)
//!
//! # Resolved latest
//!
//! Always the newest *served* version per the supplied
//! [`VersionOrdering`]. If the served set is empty, the latest is
//! `None` (every serve-side caller should then omit the format's
//! `latest`-style pointer entirely — never let a `dist-tags.latest` /
//! `<latest>` / etc. point at a filtered version).
//!
//! # Callers
//!
//! The npm packument serve path (`hort-http-npm/src/packument.rs`) wires
//! this helper; per-format callers reuse it unchanged for PyPI / Cargo /
//! Maven by passing their respective [`VersionOrdering`] implementations.
//! Picking the newest served version needs per-format *ordering* only —
//! distinct from and **far simpler than** the per-format range *resolver*
//! (`resolve_range_max`, range satisfaction), which is deliberately not a
//! dependency of this helper.

use std::collections::{BTreeSet, HashMap};

use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::entities::repository::IndexMode;
use hort_domain::ports::format_handler::VersionOrdering;

/// Outcome of [`filter_served_versions`].
///
/// `served` is the version set the format's serve path advertises;
/// `latest` is the newest entry of `served` per the supplied
/// [`VersionOrdering`], or `None` when `served` is empty.
///
/// `served` is a [`BTreeSet`] so the order is stable across runs and
/// independent of the input iteration order — useful for deterministic
/// tests and for callers that materialise the set into a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedIndex {
    /// Versions the serve path advertises. Stable iteration order
    /// (alphabetical-by-version-string, not the format's semantic
    /// order — callers that need the semantic order sort `latest`'s
    /// peers via their own [`VersionOrdering`]).
    pub served: BTreeSet<String>,
    /// The newest *served* version per the supplied
    /// [`VersionOrdering`]. `None` when `served` is empty.
    pub latest: Option<String>,
}

/// Format-agnostic quarantine-aware index-serve filter.
///
/// See the module docs for the semantics of each [`IndexMode`].
///
/// `upstream_versions` is whatever the format's index/metadata document
/// advertises — duplicates are tolerated (a [`BTreeSet`] is materialised
/// inside). `status` is the result of
/// `ArtifactRepository::package_version_status`. The function does NOT
/// validate that `status`'s `repository_id` / `package` match
/// `upstream_versions` — that is the caller's responsibility.
pub fn filter_served_versions(
    upstream_versions: &[&str],
    status: &[(String, QuarantineStatus)],
    mode: IndexMode,
    ordering: &dyn VersionOrdering,
) -> ServedIndex {
    // Materialise the upstream set once. Using a BTreeSet over &str is
    // tempting but the returned ServedIndex carries owned Strings, so
    // owning here is the smaller allocation.
    let upstream: BTreeSet<String> = upstream_versions.iter().map(|v| (*v).to_string()).collect();

    // Build a status map for O(1) lookups. A version may appear at most
    // once in the adapter's result (the artifacts projection is
    // `(repository_id, name, version)`-unique), but the
    // helper doesn't rely on that — a duplicate in `status` is resolved
    // by last-write-wins, the same as a HashMap insert.
    let status_by_version: HashMap<&str, QuarantineStatus> =
        status.iter().map(|(v, s)| (v.as_str(), *s)).collect();

    let served: BTreeSet<String> = match mode {
        IndexMode::ReleasedOnly => {
            // Served set = hort-held versions in a servable status.
            // A never-upstream-listed hort-held version is also dropped
            // (the served document is "what upstream advertises minus
            // what we know is bad", clamped to Hort's catalog) — we
            // intersect with upstream so a stale hort-held row that
            // upstream has since unpublished does not leak.
            status
                .iter()
                .filter(|(_, s)| is_servable_status(*s))
                .filter_map(|(v, _)| {
                    if upstream.contains(v) {
                        Some(v.clone())
                    } else {
                        None
                    }
                })
                .collect()
        }
        IndexMode::IncludePending => {
            // Served set = upstream catalog minus versions Hort KNOWS are
            // non-servable. Versions Hort has never ingested (no entry in
            // `status`) stay in — that's the IncludePending trade-off
            // (maximal discoverability at the cost of a possible
            // first-build 503).
            upstream
                .iter()
                .filter(|v| {
                    !matches!(
                        status_by_version.get(v.as_str()),
                        Some(s) if !is_servable_status(*s),
                    )
                })
                .cloned()
                .collect()
        }
    };

    let latest = pick_latest(&served, ordering);

    ServedIndex { served, latest }
}

/// True iff a version with this [`QuarantineStatus`] may be served to
/// clients. Used by both [`IndexMode`] arms of
/// [`filter_served_versions`]: `ReleasedOnly` includes versions for
/// which this returns `true`, `IncludePending` excludes versions for
/// which it returns `false`. The two semantics differ on *unknown*
/// versions, not on the predicate.
///
/// Servable: `Released` (review complete) and `None` (no quarantine
/// configured for this artifact / permissive — the default
/// keeps these).
///
/// Non-servable: `Quarantined`, `Rejected`, `ScanIndeterminate`
/// (fail-closed terminal scan failure — ADR 0007).
fn is_servable_status(status: QuarantineStatus) -> bool {
    matches!(status, QuarantineStatus::Released | QuarantineStatus::None)
}

/// Pick the newest version in `served` per the supplied
/// [`VersionOrdering`]. `None` when `served` is empty.
fn pick_latest(served: &BTreeSet<String>, ordering: &dyn VersionOrdering) -> Option<String> {
    served.iter().max_by(|a, b| ordering.compare(a, b)).cloned()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::use_cases::test_support::DottedNumericOrdering;

    // ---------- filter_served_versions / ReleasedOnly ----------

    #[test]
    fn released_only_includes_released_and_none_intersected_with_upstream() {
        let upstream = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"];
        let status = vec![
            ("1.0.0".to_string(), QuarantineStatus::Released),
            ("1.1.0".to_string(), QuarantineStatus::Quarantined),
            ("1.2.0".to_string(), QuarantineStatus::None),
            // 2.0.0 not in Hort's catalog at all — upstream-only.
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::ReleasedOnly,
            &DottedNumericOrdering,
        );
        assert_eq!(
            out.served,
            BTreeSet::from(["1.0.0".to_string(), "1.2.0".to_string()])
        );
        // Newest served version per the supplied ordering.
        assert_eq!(out.latest, Some("1.2.0".to_string()));
    }

    #[test]
    fn released_only_excludes_never_ingested_upstream_versions() {
        // ReleasedOnly is build-safe — a never-ingested
        // upstream version is NOT advertised.
        let upstream = ["1.0.0", "9.9.9"]; // 9.9.9 is upstream-only.
        let status = vec![("1.0.0".to_string(), QuarantineStatus::Released)];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::ReleasedOnly,
            &DottedNumericOrdering,
        );
        assert_eq!(out.served, BTreeSet::from(["1.0.0".to_string()]));
        assert_eq!(out.latest, Some("1.0.0".to_string()));
    }

    #[test]
    fn released_only_excludes_stale_hort_rows_unpublished_upstream() {
        // Hort has a Released row for 0.9.0 but upstream has unpublished it.
        // The intersect-with-upstream guard keeps the unpublished row out.
        let upstream = ["1.0.0"];
        let status = vec![
            ("0.9.0".to_string(), QuarantineStatus::Released),
            ("1.0.0".to_string(), QuarantineStatus::Released),
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::ReleasedOnly,
            &DottedNumericOrdering,
        );
        assert_eq!(out.served, BTreeSet::from(["1.0.0".to_string()]));
    }

    #[test]
    fn released_only_quarantined_newest_falls_back_to_prior_released() {
        // The build-safety property: a quarantined newest
        // upstream version means a range resolves to the prior
        // released. The helper output is the *served* set; the format
        // crate runs its range resolver against that set.
        let upstream = ["1.0.0", "1.1.0", "1.2.0"];
        let status = vec![
            ("1.0.0".to_string(), QuarantineStatus::Released),
            ("1.1.0".to_string(), QuarantineStatus::Released),
            // 1.2.0 is held in quarantine — must NOT be the resolved
            // latest under ReleasedOnly.
            ("1.2.0".to_string(), QuarantineStatus::Quarantined),
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::ReleasedOnly,
            &DottedNumericOrdering,
        );
        assert_eq!(out.latest, Some("1.1.0".to_string()));
        assert!(!out.served.contains("1.2.0"));
    }

    // ---------- filter_served_versions / IncludePending ----------

    #[test]
    fn include_pending_keeps_unknown_upstream_versions() {
        // IncludePending keeps never-ingested upstream
        // versions advertised — the trade-off vs ReleasedOnly.
        let upstream = ["1.0.0", "1.1.0", "9.9.9"]; // 9.9.9 unknown to hort.
        let status = vec![("1.0.0".to_string(), QuarantineStatus::Released)];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::IncludePending,
            &DottedNumericOrdering,
        );
        assert_eq!(
            out.served,
            BTreeSet::from([
                "1.0.0".to_string(),
                "1.1.0".to_string(),
                "9.9.9".to_string()
            ])
        );
        assert_eq!(out.latest, Some("9.9.9".to_string()));
    }

    #[test]
    fn include_pending_drops_quarantined_rejected_indeterminate() {
        let upstream = ["1.0.0", "1.1.0", "1.2.0", "1.3.0"];
        let status = vec![
            ("1.0.0".to_string(), QuarantineStatus::Quarantined),
            ("1.1.0".to_string(), QuarantineStatus::Rejected),
            ("1.2.0".to_string(), QuarantineStatus::ScanIndeterminate),
            ("1.3.0".to_string(), QuarantineStatus::Released),
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::IncludePending,
            &DottedNumericOrdering,
        );
        assert_eq!(out.served, BTreeSet::from(["1.3.0".to_string()]));
        assert_eq!(out.latest, Some("1.3.0".to_string()));
    }

    // ---------- filter_served_versions / common ----------

    #[test]
    fn empty_served_set_yields_no_latest() {
        let upstream = ["1.0.0"];
        let status = vec![("1.0.0".to_string(), QuarantineStatus::Quarantined)];
        for mode in [IndexMode::ReleasedOnly, IndexMode::IncludePending] {
            let out = filter_served_versions(&upstream, &status, mode, &DottedNumericOrdering);
            assert!(out.served.is_empty(), "{mode:?}: served must be empty");
            assert_eq!(out.latest, None, "{mode:?}: latest must be None");
        }
    }

    #[test]
    fn empty_upstream_yields_empty_served() {
        let out = filter_served_versions(
            &[],
            &[("1.0.0".to_string(), QuarantineStatus::Released)],
            IndexMode::ReleasedOnly,
            &DottedNumericOrdering,
        );
        assert!(out.served.is_empty());
        assert_eq!(out.latest, None);

        let out =
            filter_served_versions(&[], &[], IndexMode::IncludePending, &DottedNumericOrdering);
        assert!(out.served.is_empty());
        assert_eq!(out.latest, None);
    }

    #[test]
    fn duplicate_upstream_versions_collapse() {
        let upstream = ["1.0.0", "1.0.0", "1.0.0"];
        let status = vec![("1.0.0".to_string(), QuarantineStatus::Released)];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::ReleasedOnly,
            &DottedNumericOrdering,
        );
        assert_eq!(out.served, BTreeSet::from(["1.0.0".to_string()]));
    }

    #[test]
    fn latest_uses_the_supplied_ordering_not_lexicographic() {
        let upstream = ["1.9.0", "1.10.0"];
        let status = vec![
            ("1.9.0".to_string(), QuarantineStatus::Released),
            ("1.10.0".to_string(), QuarantineStatus::Released),
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::ReleasedOnly,
            &DottedNumericOrdering,
        );
        // Lexicographic would pick 1.9.0; the supplied ordering picks 1.10.0.
        assert_eq!(out.latest, Some("1.10.0".to_string()));
    }

    #[test]
    fn is_servable_status_matrix() {
        // Servable.
        assert!(is_servable_status(QuarantineStatus::None));
        assert!(is_servable_status(QuarantineStatus::Released));
        // Non-servable.
        assert!(!is_servable_status(QuarantineStatus::Quarantined));
        assert!(!is_servable_status(QuarantineStatus::Rejected));
        assert!(!is_servable_status(QuarantineStatus::ScanIndeterminate));
    }
}
