//! `VersionDiscovery` capability-group participation guard
//! (`docs/adr/0005-wasm-format-modules-capability-taxonomy.md`).
//!
//! DB-free, network-free, sub-second structural guard `#[test]` (in the
//! spirit of `ephemeral_keyspace_exhaustive` /
//! `retention_registration_guard`) over which formats declare the
//! `VersionDiscovery` capability group via
//! [`FormatHandler::version_discovery`].
//!
//! ## What it asserts
//!
//! 1. **Exhaustiveness.** A `match` over **every** [`RepositoryFormat`]
//!    variant — **no `_` wildcard arm** — classifies each as
//!    participating or not. Because `RepositoryFormat` is not
//!    `#[non_exhaustive]` at the match-arm level (the trailing
//!    `Other(String)` variant is itself an explicit, named arm — not a
//!    wildcard), a future variant added in `hort-domain` fails to
//!    COMPILE this match until consciously classified. That is the
//!    structural close this initiative exists to deliver: with a flat
//!    `FormatHandler` interface there was no way to tell which
//!    capability a method served at all; with participation expressed as
//!    an exhaustive match, a new format cannot silently inherit
//!    ambiguous behaviour.
//! 2. **Cross-check against the real handlers.** For every
//!    `RepositoryFormat` this crate has a concrete `FormatHandler` for
//!    (npm, cargo, pypi, oci, maven), the pure classification is
//!    cross-checked against that handler's actual
//!    `version_discovery().is_some()` — so the exhaustive match and the
//!    real implementations cannot drift apart silently. Every named
//!    format is also resolved through `compiled_in_format_handlers()`,
//!    the lookup gitops apply's row 6b and the prefetch tick both depend
//!    on, so an alias participates exactly when the handler registered
//!    under it does.
//! 3. **Count.** Exactly 8 participating declared formats — the four
//!    protocols (npm, cargo, pypi, maven) and the four aliases their
//!    handlers list (gradle, yarn, pnpm, poetry) — out of the full
//!    `RepositoryFormat` domain, so a silent reclassification is caught.
//! 4. **Every participant orders versions with its own protocol's
//!    comparator, and an alias with its protocol's.** A participant cannot
//!    lack an ordering: `VersionDiscovery::version_ordering` has no
//!    default, so that half is the compiler's. What stays falsifiable is
//!    *which* ordering it answers. Every registry entry that participates
//!    is probed with inputs on which the semver, PEP 440 and Maven
//!    comparators each answer differently, and must answer as the
//!    comparator of the protocol its handler speaks; every alias key must
//!    resolve the very handler its protocol key does, and so the same
//!    ordering. A handler wired to another format's comparator, or an
//!    alias registered to a different handler, fails here — and either
//!    would mis-order a scheduled prefetch plan and the self-service
//!    endpoint's "latest" with no error anywhere.
//! 5. **Every participant's dependency-document predicate is
//!    two-sided.** `path_carries_dependency_specs` gates the
//!    transitive-prefetch cascade's root enqueue, and a predicate
//!    hardcoded to `true` reinstates the defect it closes while
//!    satisfying any one-sided test. Each participant is asserted to
//!    admit its own document AND refuse a neighbouring format's.

#![allow(clippy::expect_used)]

use std::cmp::Ordering;
use std::sync::Arc;

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::format_handler::{FormatHandler, VersionOrdering};
use hort_formats::cargo::CargoFormatHandler;
use hort_formats::maven::MavenFormatHandler;
use hort_formats::npm::NpmFormatHandler;
use hort_formats::oci::OciFormatHandler;
use hort_formats::pypi::PyPiFormatHandler;

/// Classify a [`RepositoryFormat`] for `VersionDiscovery` participation.
///
/// Exhaustive on purpose — **no `_` wildcard arm** (see module doc). npm /
/// cargo / pypi / maven participate, and so do the aliases their handlers
/// list (gradle, yarn, pnpm, poetry); every other format (every OCI-family
/// name, every not-yet-implemented format, and the WASM-plugin
/// `Other(String)` escape hatch) does not.
///
/// Deliberately narrow: this function answers "does the format declared
/// by an `ArtifactRepository` participate", NOT "would the underlying
/// protocol support it". Two consequences worth stating:
///
/// - **An alias participates through the handler that lists it.** The
///   registry registers `MavenFormatHandler` under `gradle` as well as
///   `maven` (`FormatHandler::alias_formats`), so a `gradle` repository
///   resolves it and reaches its capability group. `conda` does not: it
///   is the native conda format, which no shipped handler speaks, and
///   `bower`'s registry is not npm's.
/// - **A participant orders versions with its protocol's comparator.**
///   The scheduled tick and the self-service endpoint plan with the
///   ordering the resolved handler answers
///   (`VersionDiscovery::version_ordering`, no default), so an alias
///   plans with its protocol's.
///   `every_participating_registry_entry_answers_its_protocol_s_ordering`
///   below pins which ordering that is.
fn version_discovery_participates(format: &RepositoryFormat) -> bool {
    match format {
        RepositoryFormat::Npm
        | RepositoryFormat::Cargo
        | RepositoryFormat::Pypi
        | RepositoryFormat::Maven
        | RepositoryFormat::Gradle
        | RepositoryFormat::Yarn
        | RepositoryFormat::Pnpm
        | RepositoryFormat::Poetry => true,
        RepositoryFormat::Nuget
        | RepositoryFormat::Go
        | RepositoryFormat::Rubygems
        | RepositoryFormat::Docker
        | RepositoryFormat::Oci
        | RepositoryFormat::Helm
        | RepositoryFormat::Rpm
        | RepositoryFormat::Debian
        | RepositoryFormat::Conan
        | RepositoryFormat::Generic
        | RepositoryFormat::Podman
        | RepositoryFormat::Buildx
        | RepositoryFormat::Oras
        | RepositoryFormat::WasmOci
        | RepositoryFormat::HelmOci
        | RepositoryFormat::Conda
        | RepositoryFormat::Bower
        | RepositoryFormat::Chocolatey
        | RepositoryFormat::Powershell
        | RepositoryFormat::Terraform
        | RepositoryFormat::Opentofu
        | RepositoryFormat::Alpine
        | RepositoryFormat::Composer
        | RepositoryFormat::Hex
        | RepositoryFormat::Cocoapods
        | RepositoryFormat::Swift
        | RepositoryFormat::Pub
        | RepositoryFormat::Sbt
        | RepositoryFormat::Chef
        | RepositoryFormat::Puppet
        | RepositoryFormat::Ansible
        | RepositoryFormat::Gitlfs
        | RepositoryFormat::Vscode
        | RepositoryFormat::Jetbrains
        | RepositoryFormat::Huggingface
        | RepositoryFormat::Mlmodel
        | RepositoryFormat::Cran
        | RepositoryFormat::Vagrant
        | RepositoryFormat::Opkg
        | RepositoryFormat::P2
        | RepositoryFormat::Bazel
        | RepositoryFormat::Protobuf
        | RepositoryFormat::Incus
        | RepositoryFormat::Lxc
        | RepositoryFormat::Other(_) => false,
    }
}

/// Every `RepositoryFormat` variant with a concrete `FormatHandler` in
/// this crate, paired with its classification. Not every
/// `RepositoryFormat` variant has a handler yet (most are reserved for
/// future formats) — this is the subset the cross-check test can
/// actually instantiate and call.
fn handlers_with_expected_participation() -> Vec<(RepositoryFormat, bool, Box<dyn FormatHandler>)> {
    vec![
        (RepositoryFormat::Npm, true, Box::new(NpmFormatHandler)),
        (RepositoryFormat::Cargo, true, Box::new(CargoFormatHandler)),
        (RepositoryFormat::Pypi, true, Box::new(PyPiFormatHandler)),
        (RepositoryFormat::Oci, false, Box::new(OciFormatHandler)),
        (RepositoryFormat::Maven, true, Box::new(MavenFormatHandler)),
    ]
}

#[test]
fn npm_cargo_pypi_maven_participate() {
    assert!(version_discovery_participates(&RepositoryFormat::Npm));
    assert!(version_discovery_participates(&RepositoryFormat::Cargo));
    assert!(version_discovery_participates(&RepositoryFormat::Pypi));
    assert!(version_discovery_participates(&RepositoryFormat::Maven));
    assert!(NpmFormatHandler.version_discovery().is_some());
    assert!(CargoFormatHandler.version_discovery().is_some());
    assert!(PyPiFormatHandler.version_discovery().is_some());
    assert!(MavenFormatHandler.version_discovery().is_some());
}

#[test]
fn oci_and_helm_do_not_participate() {
    assert!(!version_discovery_participates(&RepositoryFormat::Oci));
    assert!(!version_discovery_participates(&RepositoryFormat::Helm));
    assert!(OciFormatHandler.version_discovery().is_none());
    // Helm has no dedicated `FormatHandler` struct in this crate yet
    // (helm/helm_oci repos are served through the OCI handler) — the
    // pure classification above is the only assertion available for it.
}

/// A `gradle` repository resolves the Maven handler, and `yarn` / `pnpm`
/// / `poetry` their protocol's, so each reaches that handler's capability
/// group. `conda` resolves none — it is not PyPI, and no native conda
/// handler ships — and neither does `bower`, whose registry is not npm's.
#[test]
fn aliases_participate_through_the_handler_that_lists_them() {
    let registry = hort_formats::compiled_in_format_handlers();
    for alias in [
        RepositoryFormat::Gradle,
        RepositoryFormat::Yarn,
        RepositoryFormat::Pnpm,
        RepositoryFormat::Poetry,
    ] {
        assert!(version_discovery_participates(&alias), "{alias}");
        let handler = registry
            .get(&alias.to_string())
            .expect("alias is registered");
        assert!(handler.version_discovery().is_some(), "{alias}");
    }
    for format in [RepositoryFormat::Conda, RepositoryFormat::Bower] {
        assert!(!version_discovery_participates(&format), "{format}");
        assert!(!registry.contains_key(&format.to_string()), "{format}");
    }
}

/// The registry row 6b and the scheduled tick both resolve a declared
/// format through: every named format either has no handler there and
/// does not participate, or has one whose declaration matches the
/// classification. A key no named format renders to would escape the
/// sweep, so that is asserted too.
#[test]
fn the_compiled_in_registry_agrees_with_the_classification() {
    let registry = hort_formats::compiled_in_format_handlers();
    let mut seen = 0;
    for format in named_formats() {
        let declared = match registry.get(&format.to_string()) {
            Some(handler) => {
                seen += 1;
                handler.version_discovery().is_some()
            }
            None => false,
        };
        assert_eq!(
            declared,
            version_discovery_participates(&format),
            "{format}: the registered handler and the classification disagree",
        );
    }
    assert_eq!(
        seen,
        registry.len(),
        "every registry key must be a named format's rendering"
    );
}

#[test]
fn pure_classification_matches_every_instantiable_handler() {
    for (format, expected, handler) in handlers_with_expected_participation() {
        assert_eq!(
            version_discovery_participates(&format),
            expected,
            "version_discovery_participates({format:?}) disagrees with this test's own \
             expectation table",
        );
        assert_eq!(
            handler.version_discovery().is_some(),
            expected,
            "{format:?}'s FormatHandler::version_discovery().is_some() disagrees with the \
             exhaustive classification — the match in version_discovery_participates() and \
             the real impl have drifted apart",
        );
    }
}

/// Every named `RepositoryFormat` variant (`Other(String)` excluded — it
/// is an open-ended escape hatch, not an enumerable set of formats).
///
/// Kept as one list so the count guard and the registry cross-check
/// walk exactly the same domain; a variant added to `hort-domain` fails
/// `version_discovery_participates`' exhaustive match to compile, and
/// then belongs here too.
fn named_formats() -> Vec<RepositoryFormat> {
    vec![
        RepositoryFormat::Maven,
        RepositoryFormat::Gradle,
        RepositoryFormat::Npm,
        RepositoryFormat::Pypi,
        RepositoryFormat::Nuget,
        RepositoryFormat::Go,
        RepositoryFormat::Rubygems,
        RepositoryFormat::Docker,
        RepositoryFormat::Oci,
        RepositoryFormat::Helm,
        RepositoryFormat::Rpm,
        RepositoryFormat::Debian,
        RepositoryFormat::Conan,
        RepositoryFormat::Cargo,
        RepositoryFormat::Generic,
        RepositoryFormat::Podman,
        RepositoryFormat::Buildx,
        RepositoryFormat::Oras,
        RepositoryFormat::WasmOci,
        RepositoryFormat::HelmOci,
        RepositoryFormat::Poetry,
        RepositoryFormat::Conda,
        RepositoryFormat::Yarn,
        RepositoryFormat::Bower,
        RepositoryFormat::Pnpm,
        RepositoryFormat::Chocolatey,
        RepositoryFormat::Powershell,
        RepositoryFormat::Terraform,
        RepositoryFormat::Opentofu,
        RepositoryFormat::Alpine,
        RepositoryFormat::Composer,
        RepositoryFormat::Hex,
        RepositoryFormat::Cocoapods,
        RepositoryFormat::Swift,
        RepositoryFormat::Pub,
        RepositoryFormat::Sbt,
        RepositoryFormat::Chef,
        RepositoryFormat::Puppet,
        RepositoryFormat::Ansible,
        RepositoryFormat::Gitlfs,
        RepositoryFormat::Vscode,
        RepositoryFormat::Jetbrains,
        RepositoryFormat::Huggingface,
        RepositoryFormat::Mlmodel,
        RepositoryFormat::Cran,
        RepositoryFormat::Vagrant,
        RepositoryFormat::Opkg,
        RepositoryFormat::P2,
        RepositoryFormat::Bazel,
        RepositoryFormat::Protobuf,
        RepositoryFormat::Incus,
        RepositoryFormat::Lxc,
    ]
}

#[test]
fn exactly_eight_formats_participate() {
    let participating = named_formats()
        .iter()
        .filter(|f| version_discovery_participates(f))
        .count();
    assert_eq!(
        participating, 8,
        "expected exactly 8 participating formats (npm, cargo, pypi, maven, and the aliases \
         gradle, yarn, pnpm, poetry); got {participating}. If this changed deliberately, update \
         this count AND the ADR 0005 amendment's VersionDiscovery participation table.",
    );
    assert!(!version_discovery_participates(&RepositoryFormat::Other(
        "some-wasm-plugin-format".to_string()
    )));
}

/// How a comparator answers the probes that tell the shipped orderings
/// apart, in the order: `1.10.0` vs `1.9.0`, `is_prerelease("1.0.0-rc.1")`,
/// `1.0.post1` vs `1.0`, `v1.0` vs `1.0`, `1.0-sp` vs `1.0`.
type Signature = (Ordering, bool, Ordering, Ordering, Ordering);

fn signature(ordering: &dyn VersionOrdering) -> Signature {
    (
        ordering.compare("1.10.0", "1.9.0"),
        ordering.is_prerelease("1.0.0-rc.1"),
        ordering.compare("1.0.post1", "1.0"),
        ordering.compare("v1.0", "1.0"),
        ordering.compare("1.0-sp", "1.0"),
    )
}

/// The signature of the comparator each protocol orders its versions
/// with, keyed by the handler's own `format_key()`.
///
/// - Every one ranks `1.10.0` above `1.9.0` — none is byte-lexical.
/// - **semver** (npm, and Cargo, whose comparator is npm's): the only one
///   that reports a prerelease; reads `1.0.post1` as a prerelease of
///   `1.0`.
/// - **PEP 440** (PyPI): a `.postN` release sorts above the release it
///   post-dates, and a `v` prefix is insignificant.
/// - **Maven** (`ComparableVersion`): the only one that ranks `sp`
///   (service pack) above the bare release; a `v` prefix is an unknown
///   qualifier and sorts below it.
fn protocol_signature(protocol: &str) -> Signature {
    use Ordering::{Equal, Greater, Less};
    match protocol {
        "npm" | "cargo" => (Greater, true, Less, Equal, Less),
        "pypi" => (Greater, false, Greater, Equal, Less),
        "maven" => (Greater, false, Greater, Less, Greater),
        other => panic!(
            "`{other}` participates in VersionDiscovery but this guard has no signature for \
             its comparator — add the probe answers that tell it apart from the others"
        ),
    }
}

/// The probes discriminate: the three distinct comparators answer them
/// three different ways, so a handler answering another protocol's
/// comparator cannot match its own protocol's signature by accident.
#[test]
fn the_probes_tell_the_shipped_comparators_apart() {
    let semver = protocol_signature("npm");
    let pep440 = protocol_signature("pypi");
    let maven = protocol_signature("maven");
    assert_ne!(semver, pep440);
    assert_ne!(semver, maven);
    assert_ne!(pep440, maven);
    assert_eq!(
        protocol_signature("cargo"),
        semver,
        "Cargo orders with npm's comparator"
    );
}

/// Every key of the compiled-in registry whose handler participates
/// answers the ordering of the protocol that handler speaks — read
/// through the registry, which is how the scheduled tick and the
/// self-service endpoint read it, so an alias key is checked against
/// its protocol's comparator. A key no handler is registered under —
/// the WASM-plugin escape hatch among them — offers no ordering at all.
#[test]
fn every_participating_registry_entry_answers_its_protocol_s_ordering() {
    let registry = hort_formats::compiled_in_format_handlers();
    let mut participants = 0;
    for (key, handler) in &registry {
        let Some(vd) = handler.version_discovery() else {
            continue;
        };
        participants += 1;
        assert_eq!(
            signature(vd.version_ordering()),
            protocol_signature(handler.format_key()),
            "`{key}` resolves the `{}` handler, whose version_ordering is not that \
             protocol's comparator",
            handler.format_key(),
        );
    }
    assert_eq!(
        participants,
        named_formats()
            .iter()
            .filter(|f| version_discovery_participates(f))
            .count(),
        "every participating declared format is a registry key with an ordering",
    );
    let plugin = RepositoryFormat::Other("some-wasm-plugin-format".to_string());
    assert!(!registry.contains_key(&plugin.to_string()));
}

/// An alias key resolves the very handler its protocol key does — the
/// same `Arc` — and so orders versions with the same comparator. Derived
/// from each handler's own `alias_formats()`, so a newly listed alias is
/// covered without an edit here.
#[test]
fn alias_keys_resolve_their_protocol_s_handler_and_ordering() {
    let registry = hort_formats::compiled_in_format_handlers();
    let mut aliases = 0;
    for (key, handler) in &registry {
        let protocol = handler.format_key();
        if key == protocol {
            continue;
        }
        aliases += 1;
        let protocol_handler = registry
            .get(protocol)
            .unwrap_or_else(|| panic!("`{key}`'s protocol `{protocol}` is registered"));
        assert!(
            Arc::ptr_eq(handler, protocol_handler),
            "`{key}` must resolve the handler registered under `{protocol}`",
        );
        if let Some(vd) = handler.version_discovery() {
            let protocol_vd = protocol_handler
                .version_discovery()
                .expect("the same handler participates under both keys");
            assert_eq!(
                signature(vd.version_ordering()),
                signature(protocol_vd.version_ordering()),
                "`{key}` must order versions as `{protocol}` does",
            );
        }
    }
    assert!(
        aliases >= 4,
        "gradle, yarn, pnpm and poetry are registered as aliases; found {aliases}"
    );
}

/// A Gradle repository orders versions through the Maven handler: the
/// registry resolves `gradle` to it, and the ordering that handler
/// answers is Maven's `ComparableVersion` — the comparator that ranks a
/// service pack above the release.
#[test]
fn a_gradle_repository_orders_versions_through_the_maven_handler() {
    let registry = hort_formats::compiled_in_format_handlers();
    let gradle = registry
        .get(&RepositoryFormat::Gradle.to_string())
        .expect("gradle is registered");
    assert_eq!(gradle.format_key(), "maven");
    let ordering = gradle
        .version_discovery()
        .expect("the Maven handler participates")
        .version_ordering();
    assert_eq!(ordering.compare("1.0-sp", "1.0"), Ordering::Greater);
    assert_eq!(ordering.compare("1.10.0", "1.9.0"), Ordering::Greater);
}

/// **Every participant refuses some path, and admits its own.**
///
/// `path_carries_dependency_specs` is the gate on the transitive
/// prefetch cascade's root enqueue: a job is enqueued only when the
/// format says an artifact at that path is the document
/// `extract_dependency_specs` reads. The failure this closes was a
/// Maven repository seeding a root job per `.jar` ingest, each one
/// guaranteed to fail because the extractor was handed a ZIP and
/// reported its header as the XML root element — and the shape of that
/// failure is a predicate that answers "yes" without looking.
///
/// So the assertion is two-sided per format. "Admits its own" alone
/// passes for a predicate hardcoded to `true`, which is exactly the
/// defect with a different author; "refuses something" is what rules
/// that out. The refused column is the neighbouring format's own
/// dependency document in every row, which also pins that no format
/// claims another's container.
///
/// The trait admits no default body, so a new participant cannot reach
/// this test without having written an answer — but it CAN write
/// `true`, and this is where that is caught.
#[test]
fn every_participant_admits_its_own_document_and_refuses_another_format_s() {
    // (format, its own dependency document, a path it must refuse)
    let table: Vec<(RepositoryFormat, Box<dyn FormatHandler>, &str, &str)> = vec![
        (
            RepositoryFormat::Npm,
            Box::new(NpmFormatHandler),
            "lodash/-/lodash-4.17.21.tgz",
            "crates/tokio/1.35.1/tokio-1.35.1.crate",
        ),
        (
            RepositoryFormat::Cargo,
            Box::new(CargoFormatHandler),
            "crates/tokio/1.35.1/tokio-1.35.1.crate",
            "lodash/-/lodash-4.17.21.tgz",
        ),
        (
            RepositoryFormat::Pypi,
            Box::new(PyPiFormatHandler),
            "simple/requests/requests-2.31.0-py3-none-any.whl",
            "com/example/lib/1.0.0/lib-1.0.0.pom",
        ),
        (
            RepositoryFormat::Maven,
            Box::new(MavenFormatHandler),
            "com/example/lib/1.0.0/lib-1.0.0.pom",
            // The measured defect: 3 of 3 jar ingests seeded a root job
            // that could not succeed.
            "com/example/lib/1.0.0/lib-1.0.0.jar",
        ),
    ];

    // One row per participating handler, not per declared format: an
    // alias reaches the predicate of the handler it resolves, which its
    // protocol's row already pins.
    assert_eq!(
        table.len(),
        handlers_with_expected_participation()
            .iter()
            .filter(|(_, participates, _)| *participates)
            .count(),
        "the table must cover every participating handler — a new participant with no row \
         here is a format whose dependency-document predicate nothing pins",
    );

    for (format, handler, own, foreign) in table {
        let vd = handler
            .version_discovery()
            .expect("the table lists participants only");
        assert!(
            vd.path_carries_dependency_specs(own),
            "{format:?} must admit its own dependency document: {own}",
        );
        assert!(
            !vd.path_carries_dependency_specs(foreign),
            "{format:?} must refuse {foreign} — a predicate that admits every path is the \
             defect this gate exists to close, not a format that warms generously",
        );
    }
}

/// A non-participant answers "no" structurally, and that is the whole
/// of its answer: there is no `extract_dependency_specs` to call for an
/// OCI blob, so a cascade root over one has no reachable outcome. A
/// caller holding `&dyn FormatHandler` reads the `None` here and never
/// reaches the predicate.
#[test]
fn a_non_participant_offers_no_predicate_to_consult() {
    assert!(OciFormatHandler.version_discovery().is_none());
}
