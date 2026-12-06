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
//!
//! [`virtual_serve_capable_formats`] is a fact that is not the format
//! handler's: which formats a `type: virtual` repository can be served
//! for, row 19's answer. A virtual is served by the inbound HTTP crate
//! that serves its format, so each serving crate declares it and this
//! module only takes the union.
//!
//! [`provenance_capable_formats`] is the other: which formats some
//! compiled-in provenance verifier verifies — row 7's answer, and the set
//! the push path's `provenance-verify` enqueue gate reads. Each verifier
//! declares it in its leaf claim crate ([`provenance_backend_claims`]),
//! and this module asks those claims over the handler registry's keys.

use std::collections::HashSet;

use hort_app::scanning::ScanCoverage;
use hort_domain::ports::provenance::ProvenanceBackendClaim;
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

/// The formats a `type: virtual` repository can be served for in this
/// build: the union of what each inbound HTTP crate
/// [`crate::http::build_router`] mounts declares it serves virtually —
/// today `cargo`, `maven`, `gradle`, `npm` and `pypi`.
///
/// Read from the serving crates and not from the handler registry,
/// because serving a virtual is not the format handler's capability: the
/// member resolution runs in the inbound crate that serves the format, so
/// a fact about it is that crate's to state. It is not a list here either
/// — a crate that starts (or stops) serving a format virtually changes
/// its own declaration and so row 19's verdict, with no edit here. Each
/// crate states its own names, aliases included: the Maven crate serves a
/// `gradle` repository and declares `gradle`, which a set derived from
/// protocol names would leave out.
///
/// `hort-http-oci` is mounted and absent here because it serves no
/// virtual repository. A crate mounted beside these four that serves
/// virtuals and is left out of this union would have its virtuals refused
/// at apply — a loud failure naming this set in the message, never a
/// silent one.
pub fn virtual_serve_capable_formats() -> HashSet<String> {
    [
        hort_http_cargo::VIRTUAL_SERVE_FORMATS,
        hort_http_maven::VIRTUAL_SERVE_FORMATS,
        hort_http_npm::VIRTUAL_SERVE_FORMATS,
        hort_http_pypi::VIRTUAL_SERVE_FORMATS,
    ]
    .into_iter()
    .flatten()
    .map(ToString::to_string)
    .collect()
}

/// Every provenance verifier compiled into this build, as the claim its
/// adapter returns — read from the leaf crate each adapter consumes, so
/// the server states which formats are verifiable without linking a
/// verifier.
///
/// The same list `hort-worker`'s composition states, which constructs the
/// verifiers; both are pinned to the same names, and the worker holds
/// each claim to its verifier's answer over every registry key.
pub fn provenance_backend_claims() -> [ProvenanceBackendClaim; 2] {
    [
        hort_provenance_claim_cosign::CLAIM,
        hort_provenance_claim_cosign_key::CLAIM,
    ]
}

/// The registry key of every format some compiled-in verifier verifies —
/// today `oci` alone, which keyless and keyed cosign both claim.
///
/// [`provenance_backend_claims`] asked over the keys of
/// [`hort_formats::compiled_in_format_handlers`]
/// ([`hort_app::provenance::provenance_capable_formats`]): each claim is
/// asked about the key itself, alias or not, because that is the format
/// the orchestrator asks a verifier about at runtime — so the set is
/// exactly the formats a `provenance-verify` job can reach a verifier for.
pub fn provenance_capable_formats() -> HashSet<String> {
    hort_app::provenance::provenance_capable_formats(
        &provenance_backend_claims(),
        &hort_formats::compiled_in_format_handlers(),
    )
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

    /// Every set names registry keys and nothing else. A set derived from
    /// a handler list written out beside the registry can hold a key the
    /// registry does not have — a repository format whose capability was
    /// decided by a list no composition root reads — and that is the
    /// failure this catches; the per-set assertions below say what each
    /// one holds today. For the virtual-serve set it is a different
    /// failure: a serving crate declaring a format no handler parses would
    /// admit a virtual whose members' artifacts nothing can ingest.
    #[test]
    fn every_capability_set_names_registered_handlers() {
        let registered: HashSet<String> = hort_formats::compiled_in_format_handlers()
            .into_keys()
            .collect();
        for set in [
            version_discovery_capable_formats(),
            composite_capable_formats(),
            virtual_serve_capable_formats(),
            provenance_capable_formats(),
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

    /// Exactly what the four serving crates declare, and nothing the
    /// handler registry would add: the `yarn`, `pnpm` and `poetry` names
    /// the npm and PyPI handlers are registered under are not declared by
    /// the npm and PyPI crates, so they are not served virtually.
    #[test]
    fn the_virtual_serve_set_is_what_the_serving_crates_declare() {
        let set = virtual_serve_capable_formats();
        let expected: HashSet<String> = ["cargo", "gradle", "maven", "npm", "pypi"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(set, expected);
        assert!(!set.contains("oci"));
    }

    /// `gradle` is served virtually because the Maven crate declares it,
    /// not because the Maven handler is registered under it — and a set
    /// built from the serving crates' protocol names (each handler's
    /// `format_key()`) would not hold it, which is the derivation this
    /// test exists to tell apart.
    #[test]
    fn gradle_is_virtual_capable_because_the_maven_crate_serves_it() {
        assert!(virtual_serve_capable_formats().contains("gradle"));
        let registry = hort_formats::compiled_in_format_handlers();
        let protocol_names: HashSet<String> = virtual_serve_capable_formats()
            .iter()
            .map(|key| registry[key].format_key().to_string())
            .collect();
        assert!(!protocol_names.contains("gradle"), "{protocol_names:?}");
    }

    /// Keyless and keyed cosign, in that order, by the names the policy's
    /// `provenanceBackends` selects them with — the same list the worker
    /// composition states.
    #[test]
    fn the_provenance_claims_are_the_two_cosign_backends() {
        let names: Vec<&str> = provenance_backend_claims().iter().map(|c| c.name).collect();
        assert_eq!(names, ["cosign", "cosign-key"]);
    }

    /// The derived set is today's: `oci`, which both cosign backends
    /// claim, and nothing else — every other registered key, aliases
    /// included, is asked and refused.
    #[test]
    fn oci_is_the_one_provenance_capable_format() {
        let set = provenance_capable_formats();
        let expected: HashSet<String> = std::iter::once("oci".to_owned()).collect();
        assert_eq!(set, expected);
        for claim in provenance_backend_claims() {
            assert!((claim.applies_to)("oci"), "{}", claim.name);
        }
        let registered: HashSet<String> = hort_formats::compiled_in_format_handlers()
            .into_keys()
            .collect();
        assert!(registered.len() > set.len(), "{registered:?}");
    }

    #[test]
    fn no_alias_composes() {
        // No composing handler lists an alias, so this set keeps one key.
        for alias in ["gradle", "yarn", "pnpm", "poetry"] {
            assert!(!composite_capable_formats().contains(alias), "{alias}");
        }
    }
}
