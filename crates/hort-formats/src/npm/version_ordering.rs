//! npm's version ordering — semver §11 precedence over the version
//! strings an npm packument carries.
//!
//! The comparator [`NpmFormatHandler`](crate::npm::NpmFormatHandler) hands
//! out as its `VersionDiscovery::version_ordering`, and the one the npm
//! serve path builds its packument with. Cargo orders by the same rules
//! and reuses it ([`crate::cargo::CargoSemverOrdering`]).

use std::cmp::Ordering;

use hort_domain::ports::format_handler::VersionOrdering;

use crate::version_number::Decimal;

/// Semver-ish version ordering for npm, and for Cargo through its
/// [`CargoSemverOrdering`](crate::cargo::CargoSemverOrdering) alias.
///
/// Parses `MAJOR.MINOR.PATCH(-prerelease)?(+build)?` and orders per
/// [semver.org §11](https://semver.org/#spec-item-11): numeric segments
/// compared as integers of any width (SemVer bounds none, so
/// `18446744073709551616.0.0` is a valid version above `1.0.0`, not a
/// malformed one); missing minor/patch treated as 0; a pre-release
/// version has *lower* precedence than the same version without one
/// (`1.0.0-alpha < 1.0.0`); build metadata (`+...`) is ignored for
/// precedence (§10).
///
/// **Robustness over strictness.** Malformed input — non-numeric where
/// numeric is required, missing segments, garbage trailing characters —
/// degrades to a lexicographic fallback rather than panicking. This is
/// the safe default for a serve-side filter: a single bad upstream
/// entry must never break the index-serve path. Well-formed entries
/// dominate the comparison; ill-formed entries land somewhere
/// predictable.
///
/// Hand-rolled rather than built on the `semver` crate this crate uses
/// for range resolution: the need here is a *total* ordering over the
/// version strings the packument already holds, whatever they are, and
/// `semver::Version::parse` refuses exactly the inputs this parser
/// tolerates (a `v` prefix, a missing minor or patch).
#[derive(Debug, Default, Clone, Copy)]
pub struct NpmSemverOrdering;

impl VersionOrdering for NpmSemverOrdering {
    fn compare(&self, a: &str, b: &str) -> Ordering {
        let pa = ParsedNpmVersion::parse(a);
        let pb = ParsedNpmVersion::parse(b);
        match (pa, pb) {
            (Some(pa), Some(pb)) => pa.cmp(&pb),
            // One side unparseable: fall back to lexicographic compare
            // so the ordering is still total. The parseable side is
            // arbitrarily greater, mirroring the spirit of §11 (a
            // canonical-form version dominates a degraded one).
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => a.cmp(b),
        }
    }

    fn is_prerelease(&self, version: &str) -> bool {
        // Mirrors `compare`'s lexical-fallback posture: an unparseable
        // version is not silently demoted out of `latest` eligibility,
        // so it is treated as a release (not a prerelease) here too.
        match ParsedNpmVersion::parse(version) {
            Some(v) => !v.prerelease.is_empty(),
            None => false,
        }
    }
}

/// Parsed npm/semver version. Internal — exposed through
/// [`NpmSemverOrdering`] only.
#[derive(Debug, PartialEq, Eq)]
struct ParsedNpmVersion {
    major: Decimal,
    minor: Decimal,
    patch: Decimal,
    /// Pre-release identifiers (`-alpha.1` → `["alpha", "1"]`). Empty
    /// for a release version. A non-empty `prerelease` sorts BEFORE an
    /// empty one at the same major.minor.patch (§11.4).
    prerelease: Vec<PrereleaseIdent>,
}

#[derive(Debug, PartialEq, Eq)]
enum PrereleaseIdent {
    Numeric(Decimal),
    Alphanumeric(String),
}

impl ParsedNpmVersion {
    /// Parse a version string. Returns `None` if the major segment
    /// cannot be parsed; missing minor/patch are filled with 0.
    fn parse(input: &str) -> Option<Self> {
        // Strip leading 'v' / 'V' — npm tolerates `v1.2.3` as a tag
        // ref, but the packument key is always bare.
        let input = input.strip_prefix(['v', 'V']).unwrap_or(input);

        // Drop build metadata (§10 — ignored for precedence).
        let (core_and_pre, _build) = match input.split_once('+') {
            Some((cp, b)) => (cp, Some(b)),
            None => (input, None),
        };

        // Split core from prerelease.
        let (core, prerelease_str) = match core_and_pre.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (core_and_pre, None),
        };

        // Parse the numeric core. Up to three dotted segments;
        // missing segments default to 0.
        // Leading zeros are tolerated and dropped (`01.0.0` is `1.0.0`).
        let mut segs = core.split('.');
        let major = Decimal::parse(segs.next()?)?;
        let minor = match segs.next() {
            Some(s) => Decimal::parse(s)?,
            None => Decimal::zero(),
        };
        let patch = match segs.next() {
            Some(s) => Decimal::parse(s)?,
            None => Decimal::zero(),
        };
        if segs.next().is_some() {
            // More than three dotted segments — reject as malformed.
            return None;
        }

        let prerelease = match prerelease_str {
            Some(s) => s
                .split('.')
                .map(|seg| {
                    // Per §9, a numeric identifier with leading zero is
                    // invalid — but we don't reject; we treat it as
                    // alphanumeric so the parser stays robust.
                    if !seg.is_empty()
                        && seg.bytes().all(|b| b.is_ascii_digit())
                        && !(seg.len() > 1 && seg.starts_with('0'))
                    {
                        PrereleaseIdent::Numeric(Decimal::from_digit_run(seg))
                    } else {
                        PrereleaseIdent::Alphanumeric(seg.to_string())
                    }
                })
                .collect(),
            None => Vec::new(),
        };

        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

impl Ord for ParsedNpmVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        // Core comparison.
        match self.major.cmp(&other.major) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.minor.cmp(&other.minor) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.patch.cmp(&other.patch) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // Pre-release vs release (§11.3): a pre-release version has
        // LOWER precedence than the corresponding release.
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                // §11.4 — left-to-right identifier comparison.
                for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                    let ord = match (a, b) {
                        (PrereleaseIdent::Numeric(x), PrereleaseIdent::Numeric(y)) => x.cmp(y),
                        // Numeric < alphanumeric (§11.4.3).
                        (PrereleaseIdent::Numeric(_), PrereleaseIdent::Alphanumeric(_)) => {
                            Ordering::Less
                        }
                        (PrereleaseIdent::Alphanumeric(_), PrereleaseIdent::Numeric(_)) => {
                            Ordering::Greater
                        }
                        (PrereleaseIdent::Alphanumeric(x), PrereleaseIdent::Alphanumeric(y)) => {
                            x.cmp(y)
                        }
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                // §11.4.4 — the side with fewer identifiers has lower
                // precedence when the shared prefix is equal.
                self.prerelease.len().cmp(&other.prerelease.len())
            }
        }
    }
}

impl PartialOrd for ParsedNpmVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::version_ordering_laws::assert_order_laws;

    // ---------- NpmSemverOrdering ----------

    fn cmp(a: &str, b: &str) -> Ordering {
        NpmSemverOrdering.compare(a, b)
    }

    #[test]
    fn npm_semver_orders_core_segments_numerically() {
        // Lexicographic would put 9 > 10; the parser must compare
        // numerically.
        assert_eq!(cmp("1.10.0", "1.9.0"), Ordering::Greater);
        assert_eq!(cmp("2.0.0", "10.0.0"), Ordering::Less);
        assert_eq!(cmp("1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn npm_semver_missing_minor_or_patch_treated_as_zero() {
        assert_eq!(cmp("1", "1.0.0"), Ordering::Equal);
        assert_eq!(cmp("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(cmp("1.2", "1.2.1"), Ordering::Less);
    }

    #[test]
    fn npm_semver_prerelease_orders_below_release() {
        // §11.3: 1.0.0-alpha < 1.0.0.
        assert_eq!(cmp("1.0.0-alpha", "1.0.0"), Ordering::Less);
        assert_eq!(cmp("1.0.0", "1.0.0-alpha"), Ordering::Greater);
    }

    #[test]
    fn npm_semver_prerelease_numeric_vs_alpha() {
        // §11.4.3: numeric < alphanumeric.
        assert_eq!(cmp("1.0.0-1", "1.0.0-alpha"), Ordering::Less);
        // §11.4.4: fewer identifiers < more identifiers.
        assert_eq!(cmp("1.0.0-alpha", "1.0.0-alpha.1"), Ordering::Less);
        // §11.4.2: numeric identifiers compared numerically.
        assert_eq!(cmp("1.0.0-alpha.2", "1.0.0-alpha.10"), Ordering::Less);
        // §11.4.1: alphanumeric identifiers compared lexicographically.
        assert_eq!(cmp("1.0.0-alpha", "1.0.0-beta"), Ordering::Less);
    }

    #[test]
    fn npm_semver_build_metadata_ignored() {
        // §10: build metadata is ignored for precedence.
        assert_eq!(cmp("1.0.0+a", "1.0.0+b"), Ordering::Equal);
        assert_eq!(cmp("1.0.0+a", "1.0.0"), Ordering::Equal);
    }

    #[test]
    fn npm_semver_v_prefix_tolerated() {
        assert_eq!(cmp("v1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(cmp("V2.0.0", "v1.0.0"), Ordering::Greater);
    }

    #[test]
    fn npm_semver_malformed_input_falls_back_to_lex() {
        // Both unparseable → lexicographic compare.
        assert_eq!(
            cmp("not-a-version", "also-bad"),
            "not-a-version".cmp("also-bad")
        );
        // One side parseable → it wins.
        assert_eq!(cmp("1.0.0", "not-a-version"), Ordering::Greater);
        assert_eq!(cmp("not-a-version", "1.0.0"), Ordering::Less);
        // Four-segment core is malformed; the well-formed side wins.
        assert_eq!(cmp("1.0.0", "1.0.0.0"), Ordering::Greater);
    }

    #[test]
    fn npm_semver_leading_zero_in_prerelease_treated_as_alphanumeric() {
        // §9: numeric identifier with leading zero is invalid. Our
        // robust parser routes it to the alphanumeric arm so the
        // comparator stays total. `01` (alpha) vs `1` (numeric): the
        // alpha side wins by §11.4.3.
        assert_eq!(cmp("1.0.0-01", "1.0.0-1"), Ordering::Greater);
    }

    #[test]
    fn npm_semver_partial_ord_agrees_with_ord() {
        // Defensive coverage for PartialOrd::partial_cmp.
        let a = ParsedNpmVersion::parse("1.0.0").unwrap();
        let b = ParsedNpmVersion::parse("2.0.0").unwrap();
        assert_eq!(a.partial_cmp(&b), Some(Ordering::Less));
    }

    // ---------- NpmSemverOrdering::is_prerelease ----------

    #[test]
    fn npm_semver_is_prerelease_release_version_is_false() {
        assert!(!NpmSemverOrdering.is_prerelease("1.2.3"));
    }

    #[test]
    fn npm_semver_is_prerelease_prerelease_version_is_true() {
        assert!(NpmSemverOrdering.is_prerelease("1.2.3-rc.1"));
    }

    #[test]
    fn npm_semver_is_prerelease_build_metadata_only_is_false() {
        // Build metadata alone is NOT a prerelease (semver §10).
        assert!(!NpmSemverOrdering.is_prerelease("1.2.3+build.5"));
    }

    #[test]
    fn npm_semver_is_prerelease_prerelease_plus_build_is_true() {
        assert!(NpmSemverOrdering.is_prerelease("1.2.3-rc.1+build.5"));
    }

    #[test]
    fn npm_semver_is_prerelease_unparseable_is_false() {
        // Mirrors compare()'s lexical-fallback posture: an unparseable
        // version is not silently demoted out of `latest` eligibility.
        assert!(!NpmSemverOrdering.is_prerelease("not-a-version"));
    }

    /// Version strings the npm order laws and the `semver` cross-check run
    /// over: SemVer §11's example chain, the tolerated spellings (a `v`
    /// prefix, a missing minor or patch, a leading-zero identifier), build
    /// metadata, widths past `u64::MAX`, and the malformed bucket.
    fn npm_corpus() -> Vec<&'static str> {
        vec![
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "2.0.0",
            "2.1.0",
            "2.1.1",
            "1.9.0",
            "1.10.0",
            "0.0.0",
            "1",
            "1.2",
            "v1.0.0",
            "V2.0.0",
            "1.0.0+a",
            "1.0.0+b",
            "1.0.0-rc.1+build.5",
            "1.0.0-0",
            "1.0.0-1",
            "1.0.0-01",
            "1.0.0-alpha-1",
            "01.0.0",
            "18446744073709551616.0.0",
            "18446744073709551615.0.0",
            "1.0.0-99999999999999999999",
            "1.0.0-100000000000000000000",
            "1.0.0-",
            "1.0.0.0",
            "",
            "not-a-version",
            "also-bad",
        ]
    }

    /// SemVer §11's own example: each entry has lower precedence than the
    /// next.
    #[test]
    fn npm_semver_spec_example_is_strictly_ascending() {
        let chain = &npm_corpus()[..8];
        assert_eq!(chain.last(), Some(&"1.0.0"));
        for (i, lower) in chain.iter().enumerate() {
            for upper in &chain[i + 1..] {
                assert_eq!(
                    cmp(lower, upper),
                    Ordering::Less,
                    "expected {lower} < {upper}"
                );
            }
        }
    }

    /// The port's contract over the corpus: reflexive, antisymmetric and
    /// transitive, tolerated spellings and the malformed bucket included.
    #[test]
    fn npm_semver_obeys_the_order_laws_over_its_corpus() {
        assert_order_laws(&NpmSemverOrdering, &npm_corpus());
    }

    /// Every strictly valid SemVer version in the corpus orders as the
    /// `semver` crate's precedence orders it (§11, build metadata ignored).
    #[test]
    fn npm_semver_agrees_with_the_semver_crate_on_strict_versions() {
        let strict: Vec<(&str, semver::Version)> = npm_corpus()
            .into_iter()
            .filter_map(|v| semver::Version::parse(v).ok().map(|parsed| (v, parsed)))
            .collect();
        assert!(
            strict.len() >= 15,
            "the corpus's strict versions are checked"
        );
        for (a, theirs_a) in &strict {
            for (b, theirs_b) in &strict {
                assert_eq!(
                    cmp(a, b),
                    theirs_a.cmp_precedence(theirs_b),
                    "{a:?} vs {b:?}"
                );
            }
        }
    }

    /// SemVer §2 and §11 bound no numeric component: a core version past
    /// `u64::MAX` is valid and orders by magnitude, never into the
    /// malformed bucket below `1.0.0`.
    #[test]
    fn npm_semver_core_components_have_no_width_limit() {
        // u64::MAX is 18446744073709551615.
        assert_eq!(cmp("18446744073709551616.0.0", "1.0.0"), Ordering::Greater);
        assert_eq!(
            cmp("18446744073709551616.0.0", "18446744073709551615.0.0"),
            Ordering::Greater
        );
        assert_eq!(cmp("1.18446744073709551616.0", "1.9.0"), Ordering::Greater);
        assert_eq!(cmp("1.0.18446744073709551616", "1.0.9"), Ordering::Greater);
        assert_eq!(
            cmp("018446744073709551616.0.0", "18446744073709551616.0.0"),
            Ordering::Equal
        );
        assert!(NpmSemverOrdering.is_prerelease("18446744073709551616.0.0-rc.1"));
    }

    /// SemVer §11.4.1: numeric pre-release identifiers compare
    /// numerically at any width — not lexically, as an alphanumeric
    /// identifier would.
    #[test]
    fn npm_semver_numeric_prerelease_identifiers_have_no_width_limit() {
        assert_eq!(
            cmp("1.0.0-99999999999999999999", "1.0.0-100000000000000000000"),
            Ordering::Less
        );
        assert_eq!(
            cmp(
                "1.0.0-alpha.18446744073709551616",
                "1.0.0-alpha.18446744073709551615"
            ),
            Ordering::Greater
        );
        // Still numeric, so still below an alphanumeric identifier.
        assert_eq!(cmp("1.0.0-99999999999999999999", "1.0.0-a"), Ordering::Less);
    }

    /// An all-digit prerelease identifier past `u64::MAX` is still a
    /// numeric identifier: above a smaller numeric one, and its version
    /// still a pre-release below the release.
    #[test]
    fn npm_semver_prerelease_identifier_past_u64_stays_numeric() {
        let huge = "1.0.0-99999999999999999999999";
        assert_eq!(cmp(huge, "1.0.0-1"), Ordering::Greater);
        assert_eq!(cmp(huge, "1.0.0"), Ordering::Less);
        assert!(NpmSemverOrdering.is_prerelease(huge));
    }
}
