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
//! [`virtual_serve_capable_formats`] is row 19's answer: which formats a
//! `type: virtual` repository can be served for. Whether a protocol
//! serves virtuals at all is not the format handler's fact — member
//! resolution runs in the inbound HTTP crate — so each serving crate
//! states it on its protocol marker; which formats that reaches is the
//! handler registry's, expanded as for rows 20 and 21 below.
//!
//! [`provenance_capable_formats`] is the other: which formats some
//! compiled-in provenance verifier verifies — row 7's answer, and the set
//! the push path's `provenance-verify` enqueue gate reads. Each verifier
//! declares it in its leaf claim crate ([`provenance_backend_claims`]),
//! and this module asks those claims over the handler registry's keys.
//!
//! [`index_upstream_url_formats`] and [`upstream_name_prefix_formats`]
//! are rows 20's and 21's answers: which formats a per-format field is
//! read for. Each field's consumer — the cargo serving crate for
//! `indexUpstreamUrl`, the upstream proxy adapter for
//! `upstreamNamePrefix` — declares the protocol it reads the field for,
//! and this module expands that protocol to every registry key whose
//! handler speaks it, aliases included.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use hort_app::scanning::ScanCoverage;
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::provenance::ProvenanceBackendClaim;
use hort_domain::ports::scanner::ScanBackendClaim;
use hort_http_core::serving::ServingProtocol;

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
/// build — today `cargo`, `maven`, `gradle`, `npm`, `yarn`, `pnpm`, `pypi`
/// and `poetry`.
///
/// Two facts, each read from where it is decided. Whether a protocol
/// serves virtuals is its serving crate's
/// ([`ServingProtocol::SERVES_VIRTUAL`]): the member resolution runs
/// there, not in the format handler. Which formats a protocol serves is
/// the handler registry's — every key whose handler speaks it, aliases
/// included ([`registry_keys_speaking`]), the same derivation the routes
/// resolve a repository through ([`hort_domain::serving::ServedFormats`]).
/// So a crate states *whether* and never *which*: a virtual is admitted
/// for exactly the formats its routes resolve, and a handler gaining an
/// alias is the whole of making the alias's virtuals admissible.
///
/// A format no mounted crate serves virtually — `oci`, whose crate states
/// it serves none — is refused at apply, naming this set.
pub fn virtual_serve_capable_formats() -> HashSet<String> {
    virtual_serve_formats_over(
        &hort_formats::compiled_in_format_handlers(),
        mounted_virtual_statements(),
    )
}

/// [`virtual_serve_capable_formats`]' join over any registry and any
/// `(protocol, serves_virtual)` statements: every key of `registry` whose
/// handler speaks a protocol stated to serve virtuals.
///
/// Pure over its two inputs, the shape `ServedFormats::derive` has, so a
/// test can hand it a registry of its own and watch an alias it adds or
/// removes move the set with the statements unchanged — which is the claim
/// that a handler gaining an alias is the whole of admitting its virtuals.
fn virtual_serve_formats_over(
    registry: &HashMap<String, Arc<dyn FormatHandler>>,
    statements: impl IntoIterator<Item = (RepositoryFormat, bool)>,
) -> HashSet<String> {
    statements
        .into_iter()
        .filter(|(_, serves_virtual)| *serves_virtual)
        .flat_map(|(protocol, _)| {
            hort_domain::ports::format_handler::registry_keys_speaking(registry, &protocol)
        })
        .collect()
}

/// Each serving crate [`crate::http::build_router`] mounts, as its
/// protocol marker states it: the protocol its routes speak and whether
/// they serve a `type: virtual` repository. Read off the same marker the
/// routes resolve their served set by, so the statement apply reads and
/// the one the routes act on are one constant.
fn mounted_virtual_statements() -> [(RepositoryFormat, bool); 5] {
    fn statement<P: ServingProtocol>() -> (RepositoryFormat, bool) {
        (P::FORMAT, P::SERVES_VIRTUAL)
    }
    [
        statement::<hort_http_cargo::CargoProtocol>(),
        statement::<hort_http_maven::MavenProtocol>(),
        statement::<hort_http_npm::NpmProtocol>(),
        statement::<hort_http_oci::OciProtocol>(),
        statement::<hort_http_pypi::PypiProtocol>(),
    ]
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

/// The registry key of every format whose `proxy.indexUpstreamUrl` some
/// fetch reads — today `cargo` alone. Row 20 refuses the override on any
/// other format.
///
/// The cargo serving crate declares the protocol its pull-through reads
/// the override for ([`hort_http_cargo::INDEX_UPSTREAM_URL_PROTOCOL`]);
/// this expands it over the handler registry. The registry is the
/// expansion because it is what both readers resolve a repository
/// through: the serving crate stores what it pulls through that
/// protocol's handler, and the prefetch download leg looks the handler up
/// by the repository's declared format, which is a registry key, alias or
/// not.
pub fn index_upstream_url_formats() -> HashSet<String> {
    registry_keys_speaking(&hort_http_cargo::INDEX_UPSTREAM_URL_PROTOCOL)
}

/// The registry key of every format whose `UpstreamMapping`
/// `upstreamNamePrefix` some fetch carries — today `oci` alone. Row 21
/// refuses the prefix on a mapping for any other format.
///
/// The upstream proxy adapter declares the protocol whose request URLs it
/// splices the prefix into
/// ([`hort_adapters_upstream_http::NAME_PREFIXED_PROTOCOL`]); this expands
/// it over the handler registry, which is what each caller of those
/// fetches resolves a repository's declared format through.
pub fn upstream_name_prefix_formats() -> HashSet<String> {
    registry_keys_speaking(&hort_adapters_upstream_http::NAME_PREFIXED_PROTOCOL)
}

/// Every key of [`hort_formats::compiled_in_format_handlers`] whose
/// handler speaks `protocol` — the domain's
/// [`registry_keys_speaking`](hort_domain::ports::format_handler::registry_keys_speaking)
/// over the compiled-in registry. An alias names a format whose clients
/// speak the protocol, and the fetch that reads a field for the protocol
/// reads it for them.
fn registry_keys_speaking(protocol: &RepositoryFormat) -> HashSet<String> {
    hort_domain::ports::format_handler::registry_keys_speaking(
        &hort_formats::compiled_in_format_handlers(),
        protocol,
    )
}

#[cfg(test)]
mod tests {
    use hort_app::use_cases::test_support::StubFormatHandler;

    use super::*;

    /// Every set names registry keys and nothing else. A set derived from
    /// a handler list written out beside the registry can hold a key the
    /// registry does not have — a repository format whose capability was
    /// decided by a list no composition root reads — and that is the
    /// failure this catches; the per-set assertions below say what each
    /// one holds today.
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
            index_upstream_url_formats(),
            upstream_name_prefix_formats(),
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

    /// Every protocol a served set is derived for states whether it serves
    /// virtuals: the statements cover exactly the protocols the handler
    /// registry gives a set to, the ones whose routes are mounted. A
    /// protocol with routes and no statement would have its virtuals
    /// refused at apply however it served them.
    #[test]
    fn every_served_protocol_states_whether_it_serves_virtuals() {
        let stated: HashSet<RepositoryFormat> = mounted_virtual_statements()
            .into_iter()
            .map(|(protocol, _)| protocol)
            .collect();
        let derived: HashSet<RepositoryFormat> = hort_formats::compiled_in_format_handlers()
            .values()
            .map(|handler| hort_domain::ports::format_handler::protocol_format(handler.as_ref()))
            .collect();
        assert_eq!(stated, derived);
        assert_eq!(stated.len(), mounted_virtual_statements().len());
    }

    /// The protocols that serve virtuals, each expanded to every key its
    /// handler is registered under: the aliases are in because their
    /// protocol's routes resolve them, and `oci` is out because its crate
    /// states it serves no virtual — not because it is missing from a
    /// list.
    #[test]
    fn the_virtual_serve_set_is_each_virtual_serving_protocol_and_its_aliases() {
        let expected: HashSet<String> = [
            "cargo", "gradle", "maven", "npm", "pnpm", "poetry", "pypi", "yarn",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(virtual_serve_capable_formats(), expected);

        let oci = mounted_virtual_statements()
            .into_iter()
            .find(|(protocol, _)| *protocol == RepositoryFormat::Oci)
            .expect("the OCI crate is mounted");
        assert_eq!(oci, (RepositoryFormat::Oci, false));
        assert!(!registry_keys_speaking(&RepositoryFormat::Oci).is_empty());
    }

    /// The set is the serving routes' own: for each protocol that serves
    /// virtuals, a format is admitted exactly when the served set its
    /// routes resolve through admits a repository of it, over every
    /// registry key.
    #[test]
    fn a_virtual_is_admitted_exactly_where_its_protocol_resolves_it() {
        let registry = hort_formats::compiled_in_format_handlers();
        let virtual_formats = virtual_serve_capable_formats();
        for (protocol, serves_virtual) in mounted_virtual_statements() {
            let served = hort_domain::serving::ServedFormats::derive(&registry, &protocol);
            for key in registry.keys() {
                let Ok(format) = key.parse::<RepositoryFormat>();
                if served.speaks(&format) {
                    assert_eq!(
                        virtual_formats.contains(key),
                        serves_virtual,
                        "`{key}` under `{protocol}`"
                    );
                }
            }
        }
    }

    /// A registry built as the composition root builds one, from an `npm`
    /// handler declaring `npm_aliases` and an `oci` handler declaring none —
    /// the test's own declarations, not the shipped handlers'.
    fn npm_and_oci(npm_aliases: &[RepositoryFormat]) -> HashMap<String, Arc<dyn FormatHandler>> {
        hort_formats::registry_of([
            Arc::new(StubFormatHandler::new("npm").with_alias_formats(npm_aliases.to_vec()))
                as Arc<dyn FormatHandler>,
            Arc::new(StubFormatHandler::new("oci")),
        ])
    }

    fn keys(items: &[&str]) -> HashSet<String> {
        items.iter().map(|key| (*key).to_owned()).collect()
    }

    /// The virtual set follows the registry it is joined over, with the
    /// serving crates' statements held fixed: an alias a handler gains is
    /// admitted, one it drops is refused, and a protocol stated not to
    /// serve virtuals contributes nothing however many keys it holds. No
    /// statement changes between the three, so no serving crate is edited.
    #[test]
    fn adding_or_removing_an_alias_changes_the_virtual_set_and_nothing_else_does() {
        let statements = [
            (RepositoryFormat::Npm, true),
            (RepositoryFormat::Oci, false),
        ];
        let shipped_shape = [RepositoryFormat::Yarn, RepositoryFormat::Pnpm];

        assert_eq!(
            virtual_serve_formats_over(&npm_and_oci(&shipped_shape), statements.clone()),
            keys(&["npm", "yarn", "pnpm"])
        );
        assert_eq!(
            virtual_serve_formats_over(&npm_and_oci(&[RepositoryFormat::Yarn]), statements.clone()),
            keys(&["npm", "yarn"]),
            "an alias the handler dropped is no longer admitted"
        );
        let gained = [
            RepositoryFormat::Yarn,
            RepositoryFormat::Pnpm,
            RepositoryFormat::Bower,
        ];
        assert_eq!(
            virtual_serve_formats_over(&npm_and_oci(&gained), statements.clone()),
            keys(&["npm", "yarn", "pnpm", "bower"]),
            "an alias the handler gained is admitted"
        );
        assert!(
            npm_and_oci(&gained).contains_key("oci"),
            "`oci` is registered, so its absence above is its statement's"
        );
        assert_eq!(
            virtual_serve_formats_over(&npm_and_oci(&gained), [(RepositoryFormat::Npm, false)]),
            HashSet::new(),
            "a protocol stated not to serve virtuals contributes none of its keys"
        );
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

    /// The derived sets are today's literals: the override is read for
    /// `cargo` and the prefix carried for `oci`, and for nothing else.
    #[test]
    fn the_field_effectivity_sets_are_cargo_and_oci() {
        let only = |key: &str| -> HashSet<String> { std::iter::once(key.to_owned()).collect() };
        assert_eq!(index_upstream_url_formats(), only("cargo"));
        assert_eq!(upstream_name_prefix_formats(), only("oci"));
    }

    /// An alias is a registry key of its own, and the expansion admits it
    /// exactly when it resolves the declared protocol's handler — the
    /// question each field's reader asks, since it reaches the handler by
    /// the repository's declared format. Neither declared protocol has an
    /// alias today, so the Maven protocol shows the expansion on a handler
    /// that does: `gradle` is in, and a set of protocol names alone would
    /// leave it out and refuse a field its fetch reads.
    #[test]
    fn the_expansion_admits_every_alias_that_resolves_the_protocol() {
        let maven = registry_keys_speaking(&RepositoryFormat::Maven);
        let expected: HashSet<String> = ["gradle", "maven"].into_iter().map(String::from).collect();
        assert_eq!(maven, expected);

        // What a derivation from the protocol's own name would admit.
        let protocol_name_only: HashSet<String> =
            std::iter::once(RepositoryFormat::Maven.to_string()).collect();
        assert!(!protocol_name_only.contains("gradle"));

        // Every registry key, alias or not, is in its own handler's
        // protocol expansion, and a format no handler is registered under
        // expands to nothing.
        for (key, handler) in hort_formats::compiled_in_format_handlers() {
            let protocol = hort_domain::ports::format_handler::protocol_format(handler.as_ref());
            assert!(
                registry_keys_speaking(&protocol).contains(&key),
                "`{key}` resolves the `{protocol}` handler and must be in its expansion"
            );
        }
        assert!(registry_keys_speaking(&RepositoryFormat::Docker).is_empty());
    }

    /// The prefetch download leg is `indexUpstreamUrl`'s second reader,
    /// and it does not ask the serving crate: it applies the override to
    /// every document the repository's handler addresses to
    /// `MetadataHost::IndexOverride`, looking the handler up by the
    /// declared format. So the set row 20 admits must be exactly the
    /// registry keys whose handler asks for that host — asked here of
    /// every registered handler, so a second protocol that starts
    /// separating its index host, or a cargo alias, cannot be admitted by
    /// one reader and refused by the other.
    #[test]
    fn the_index_override_set_is_what_the_prefetch_leg_reads_it_for() {
        use hort_domain::ports::format_handler::MetadataHost;
        use hort_domain::types::ArtifactCoords;
        let asks_the_index_host: HashSet<String> = hort_formats::compiled_in_format_handlers()
            .into_iter()
            .filter(|(key, handler)| {
                let Some(vd) = handler.version_discovery() else {
                    return false;
                };
                let Ok(format) = key.parse::<RepositoryFormat>();
                let coords = ArtifactCoords {
                    name: "serde".into(),
                    name_as_published: "serde".into(),
                    version: Some("1.0.0".into()),
                    path: String::new(),
                    format,
                    metadata: serde_json::Value::Null,
                };
                vd.download_metadata_requests(&coords)
                    .iter()
                    .any(|r| r.host == MetadataHost::IndexOverride)
            })
            .map(|(key, _)| key)
            .collect();
        assert_eq!(asks_the_index_host, index_upstream_url_formats());
    }

    #[test]
    fn no_alias_composes() {
        // No composing handler lists an alias, so this set keeps one key.
        for alias in ["gradle", "yarn", "pnpm", "poetry"] {
            assert!(!composite_capable_formats().contains(alias), "{alias}");
        }
    }
}
