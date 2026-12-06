//! `VersionDiscovery` capability-group participation guard (issue #58,
//! `docs/adr/0005-wasm-format-modules-capability-taxonomy.md`).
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
//! 4. **Participation implies a version ordering.** For every variant,
//!    the handler the registry resolves declares the group iff
//!    `hort_app::use_cases::index_serve_filter::ordering_for_handler(..)`
//!    resolves for it — the comparator the scheduled tick plans with.
//!    Declaring the capability group is what opens the apply-time gate
//!    for `prefetchPolicy.triggers: [scheduled]`, and the runtime
//!    consumers cannot plan a single version without a comparator — so a
//!    format on one side of that pairing alone is a policy accepted at
//!    apply and inert at runtime (the ADR 0015 hard block). Asserting the
//!    iff here is what turns "remember to change both" into a sub-second,
//!    DB-free test failure.
//! 5. **Every participant's dependency-document predicate is
//!    two-sided.** `path_carries_dependency_specs` gates the
//!    transitive-prefetch cascade's root enqueue, and a predicate
//!    hardcoded to `true` reinstates the defect it closes while
//!    satisfying any one-sided test. Each participant is asserted to
//!    admit its own document AND refuse a neighbouring format's.

#![allow(clippy::expect_used)]

use hort_app::use_cases::index_serve_filter::{ordering_for_format, ordering_for_handler};
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::format_handler::FormatHandler;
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
/// - **Participation implies a version ordering, and vice versa.** The
///   scheduled tick plans with the comparator of the protocol the
///   resolved handler speaks (`index_serve_filter::ordering_for_handler`);
///   a participant with no comparator cannot plan a version, so the two
///   sets must be equal.
///   `version_discovery_implies_a_canonical_version_ordering` below is
///   the assertion that keeps them so.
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
/// Kept as one list so the count guard and the ordering-parity guard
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

/// The structural close: `VersionDiscovery` participation and a
/// resolvable `VersionOrdering` are the same set, across every named
/// variant plus the `Other(String)` escape hatch — both read through the
/// handler the registry resolves for the declared format, which is how
/// the scheduled tick reads them.
///
/// Changing either side alone fails here. That matters because the two
/// sides sit at opposite ends of the same operator promise: declaring
/// the capability group is what makes gitops apply ACCEPT
/// `prefetchPolicy.triggers: [scheduled]` on a repository of that
/// format, and the comparator is what the scheduled tick and the
/// self-service endpoint need to plan even one version. A format with
/// the first and not the second is a policy an operator set, Hort
/// accepted, and Hort then silently ignores.
#[test]
fn version_discovery_implies_a_canonical_version_ordering() {
    let registry = hort_formats::compiled_in_format_handlers();
    for format in named_formats() {
        let ordered = registry
            .get(&format.to_string())
            .and_then(|handler| ordering_for_handler(handler.as_ref()))
            .is_some();
        assert_eq!(
            version_discovery_participates(&format),
            ordered,
            "{format:?}: VersionDiscovery participation and \
             index_serve_filter::ordering_for_handler disagree. A format must declare both or \
             neither — declaring the capability group opens the apply-time gate for \
             `prefetchPolicy.triggers: [scheduled]`, and without a comparator the prefetch \
             consumers cannot plan a single version, so the accepted policy would be inert at \
             runtime.",
        );
    }
    assert!(
        ordering_for_format(&RepositoryFormat::Other(
            "some-wasm-plugin-format".to_string()
        ))
        .is_none(),
        "the WASM-plugin escape hatch declares no VersionDiscovery, so it must resolve no \
         ordering either",
    );
}

/// The parity above is only worth as much as the handler cross-check
/// beside it: assert the ordering side directly against every concrete
/// `FormatHandler` this crate can instantiate, so the pairing is pinned
/// to the real impls and not just to this file's classification match.
#[test]
fn every_instantiable_handler_agrees_with_the_canonical_ordering() {
    for (format, _, handler) in handlers_with_expected_participation() {
        assert_eq!(
            handler.version_discovery().is_some(),
            ordering_for_handler(handler.as_ref()).is_some(),
            "{format:?}'s FormatHandler::version_discovery() and \
             index_serve_filter::ordering_for_handler disagree",
        );
        assert_eq!(
            ordering_for_handler(handler.as_ref()).is_some(),
            ordering_for_format(&format).is_some(),
            "{format:?} is its handler's own protocol, so both lookups must agree",
        );
    }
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
