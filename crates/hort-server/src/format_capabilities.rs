//! Derives which compiled-in `FormatHandler`s declare the
//! `VersionDiscovery` capability group (ADR 0005) — the composition-root
//! fact `gitops_boot`'s apply-time linter (row 6b) and the offline
//! `validate-config` CLI both need to reject a `PrefetchPolicy.triggers`
//! entry a repository's format cannot honour.
//!
//! Reads the fact off the same compiled-in handler registry
//! `hort-worker`'s composition wires for the runtime prefetch task
//! handlers — never a maintained format-name list, so a format that
//! starts (or stops) declaring `VersionDiscovery` changes the derived set
//! with no edit at either call site.
//!
//! [`composite_capable_formats`] is the same kind of fact for the
//! composite capability (ADR 0064's 2026-12-05 amendment), which row 18
//! of the same linter needs: the formats whose artifacts are composed
//! before they are assessed, so a scan waiver over one of them removes
//! the assessment of the artifact itself.
//!
//! [`scan_coverage`] is the scanner capability map row 7c reads: each
//! compiled-in scanner backend's own claim ([`scan_backend_claims`])
//! joined with the shapes each registered format can store.

use std::collections::HashSet;

use hort_app::scanning::ScanCoverage;
use hort_domain::ports::scanner::ScanBackendClaim;

/// The registry key of every compiled-in `FormatHandler` whose
/// `version_discovery()` declares the group — today `npm`, `cargo`,
/// `pypi`, `maven`, and the aliases those handlers list: `gradle`, `yarn`,
/// `pnpm`, `poetry`.
///
/// Read off [`hort_formats::compiled_in_format_handlers`], the one place
/// a compiled-in handler is registered, so a format that starts (or
/// stops) declaring the group changes the derived set with no edit here.
/// A hand-written handler list beside the registry would be a second
/// statement of which handlers exist: a format registered there and
/// forgotten here declares the group and is told by row 6b that it does
/// not, about its own capability, with the trigger it asked for refused.
///
/// Keyed by the registry key rather than `format_key()`: the key is what
/// row 6b compares — a repository's declared `format:` is the key its
/// handler is registered under — and the two differ for an alias. A
/// `gradle` repository's handler reports `format_key() == "maven"`, so a
/// set of `format_key()`s would refuse it a trigger its handler honours.
pub fn version_discovery_capable_formats() -> HashSet<String> {
    hort_formats::compiled_in_format_handlers()
        .into_iter()
        .filter(|(_, h)| h.version_discovery().is_some())
        .map(|(key, _)| key)
        .collect()
}

/// The registry key of every compiled-in `FormatHandler` whose
/// `composite_format()` carries the capability — today `oci` alone.
///
/// Read off [`hort_formats::compiled_in_format_handlers`], the registry
/// the scan run and both re-evaluation paths resolve a row's role
/// through, so row 18 rejects a waiver exactly where the scan path would
/// compose. Keyed by the registry key rather than `format_key()` because
/// a repository's declared `format:` IS that key, alias or not.
pub fn composite_capable_formats() -> HashSet<String> {
    hort_formats::compiled_in_format_handlers()
        .into_iter()
        .filter(|(_, h)| h.composite_format().is_some())
        .map(|(key, _)| key)
        .collect()
}

/// Every scanner backend compiled into this build, as the claim its
/// adapter returns — read from the leaf crate each adapter consumes, so
/// the server states a backend's reach without linking the adapter.
///
/// In `hort_app::scanning::KNOWN_SCAN_BACKENDS` order; a test pins the
/// names equal, so a backend wired in one place and not the other fails
/// the build rather than reading as covering nothing.
pub fn scan_backend_claims() -> [ScanBackendClaim; 2] {
    [
        hort_scanner_claim_trivy::CLAIM,
        hort_scanner_claim_osv::CLAIM,
    ]
}

/// The scanner capability map row 7c reads: [`scan_backend_claims`]
/// joined with the formats [`hort_formats::compiled_in_format_handlers`]
/// registers, every alias under the handler it resolves.
///
/// A pure function of values compiled into the binary — `const` claims
/// and the handler registry — with no port through which the live
/// `scanner_registry` could be read. That is what keeps the gitops boot's
/// apply independent of whether any worker has registered yet (H20).
pub fn scan_coverage() -> ScanCoverage {
    ScanCoverage::join(
        &scan_backend_claims(),
        &hort_formats::compiled_in_format_handlers(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both sets name registry keys and nothing else. A set derived from
    /// a handler list written out beside the registry can hold a key the
    /// registry does not have — a repository format whose capability was
    /// decided by a list no composition root reads — and that is the
    /// failure this catches; the per-set assertions below say what each
    /// one holds today.
    #[test]
    fn both_capability_sets_name_registered_handlers() {
        let registered: HashSet<String> = hort_formats::compiled_in_format_handlers()
            .into_keys()
            .collect();
        for set in [
            version_discovery_capable_formats(),
            composite_capable_formats(),
        ] {
            assert!(!set.is_empty());
            assert!(
                set.is_subset(&registered),
                "{:?} is not registered",
                &set - &registered
            );
        }
    }

    #[test]
    fn oci_is_the_one_composing_format() {
        let set = composite_capable_formats();
        assert!(set.contains("oci"));
        assert_eq!(set.len(), 1, "{set:?}");
    }

    #[test]
    fn npm_cargo_pypi_maven_declare_version_discovery() {
        let set = version_discovery_capable_formats();
        assert!(set.contains("npm"));
        assert!(set.contains("cargo"));
        assert!(set.contains("pypi"));
        assert!(set.contains("maven"));
    }

    #[test]
    fn oci_does_not_declare_version_discovery() {
        assert!(!version_discovery_capable_formats().contains("oci"));
    }

    #[test]
    fn gradle_is_present_because_the_maven_handler_is_registered_under_it() {
        // `MavenFormatHandler` lists `gradle` among the formats whose
        // clients speak its protocol, so the registry holds it under
        // `"gradle"` as well as `"maven"` — a gradle repository resolves
        // it, and its capability applies there. It still reports
        // `format_key() == "maven"`, which is why this set is keyed by the
        // registry key.
        assert!(version_discovery_capable_formats().contains("gradle"));
    }

    #[test]
    fn the_npm_and_pypi_aliases_are_present_and_conda_and_bower_are_not() {
        let set = version_discovery_capable_formats();
        assert!(set.contains("yarn"));
        assert!(set.contains("pnpm"));
        assert!(set.contains("poetry"));
        // `conda` is the native conda format, not PyPI, and no conda
        // handler ships; `bower`'s registry protocol is not npm's.
        assert!(!set.contains("conda"));
        assert!(!set.contains("bower"));
    }

    #[test]
    fn set_has_exactly_the_four_protocols_and_their_four_aliases() {
        assert_eq!(version_discovery_capable_formats().len(), 8);
    }

    /// The claims are the build's backends, by name and in order — the set
    /// `scanBackends` entries are validated against.
    #[test]
    fn the_claims_are_the_known_scan_backends() {
        let names: Vec<&str> = scan_backend_claims().iter().map(|c| c.name).collect();
        assert_eq!(names, hort_app::scanning::KNOWN_SCAN_BACKENDS);
        assert!(scan_coverage().backends().eq(names));
    }

    /// The map the apply path reads, over the real claims and handlers:
    /// Trivy covers every registered format, OSV every one whose handler
    /// exposes an SBOM — every one but `oci` — and each alias is covered
    /// where its protocol is. A format no handler serves is covered by
    /// nobody.
    #[test]
    fn the_map_covers_every_registered_format_and_every_alias_where_its_protocol_is() {
        let map = scan_coverage();
        assert_eq!(map.covering("oci"), ["trivy"]);
        for format in [
            "maven", "gradle", "npm", "yarn", "pnpm", "pypi", "poetry", "cargo",
        ] {
            assert_eq!(map.covering(format), ["trivy", "osv"], "{format}");
        }
        for format in ["conda", "generic", "bower"] {
            assert!(!map.any_covers(format), "{format}");
        }
    }

    #[test]
    fn no_alias_composes() {
        // No composing handler lists an alias, so this set keeps one key.
        for alias in ["gradle", "yarn", "pnpm", "poetry"] {
            assert!(!composite_capable_formats().contains(alias), "{alias}");
        }
    }
}
