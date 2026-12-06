//! npm's version ordering — semver §11 precedence over the version
//! strings an npm packument carries.
//!
//! The comparator [`NpmFormatHandler`](crate::npm::NpmFormatHandler) hands
//! out as its `VersionDiscovery::version_ordering`, and the one the npm
//! serve path builds its packument with. Cargo orders by the same rules
//! and reuses it ([`crate::cargo::CargoSemverOrdering`]).

use std::cmp::Ordering;

use hort_domain::ports::format_handler::VersionOrdering;

/// Semver-ish version ordering for npm, and for Cargo through its
/// [`CargoSemverOrdering`](crate::cargo::CargoSemverOrdering) alias.
///
/// Parses `MAJOR.MINOR.PATCH(-prerelease)?(+build)?` and orders per
/// [semver.org §11](https://semver.org/#spec-item-11): numeric segments
/// compared as integers; missing minor/patch treated as 0; a pre-release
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
    major: u64,
    minor: u64,
    patch: u64,
    /// Pre-release identifiers (`-alpha.1` → `["alpha", "1"]`). Empty
    /// for a release version. A non-empty `prerelease` sorts BEFORE an
    /// empty one at the same major.minor.patch (§11.4).
    prerelease: Vec<PrereleaseIdent>,
}

#[derive(Debug, PartialEq, Eq)]
enum PrereleaseIdent {
    Numeric(u64),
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
        let mut segs = core.split('.');
        let major: u64 = segs.next()?.parse().ok()?;
        let minor: u64 = match segs.next() {
            Some(s) => s.parse().ok()?,
            None => 0,
        };
        let patch: u64 = match segs.next() {
            Some(s) => s.parse().ok()?,
            None => 0,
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
                        match seg.parse::<u64>() {
                            Ok(n) => PrereleaseIdent::Numeric(n),
                            Err(_) => PrereleaseIdent::Alphanumeric(seg.to_string()),
                        }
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

    /// An all-digit prerelease identifier too large for `u64` is read as
    /// alphanumeric rather than rejected: the parse stays total.
    #[test]
    fn npm_semver_prerelease_identifier_overflowing_u64_does_not_fail_the_parse() {
        let huge = "1.0.0-99999999999999999999999";
        assert_eq!(cmp(huge, "1.0.0-1"), Ordering::Greater);
        assert_eq!(cmp(huge, "1.0.0"), Ordering::Less);
        assert!(NpmSemverOrdering.is_prerelease(huge));
    }
}
