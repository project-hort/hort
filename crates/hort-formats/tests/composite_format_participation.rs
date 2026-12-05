//! Composite-capability participation guard (ADR 0064's 2026-12-05
//! amendment; ADR 0005's capability-accessor shape).
//!
//! DB-free, network-free, sub-second structural guard over which formats
//! compose their artifacts before they are assessed, through
//! [`FormatHandler::composite_format`]. The sibling of
//! `version_discovery_participation`, and built the same way.
//!
//! ## What it asserts
//!
//! 1. **Exhaustiveness.** A `match` over **every** [`RepositoryFormat`]
//!    variant, with **no `_` wildcard arm**, classifies each one as
//!    composing or not. A variant added in `hort-domain` fails to
//!    COMPILE here until someone classifies it. That OCI is the only
//!    composing format is a pinned fact, not a rule: a second composing
//!    format gets in by implementing the capability and changing this
//!    match. Nobody adds it to a reserved list.
//! 2. **Cross-check against the real handlers.** Every format this crate
//!    has a concrete handler for is checked against that handler's
//!    actual `composite_format().is_some()`, and so is every key in
//!    `compiled_in_format_handlers()`, the registry the scan path
//!    resolves a row's role through. The classification cannot drift
//!    from the implementations without failing.
//! 3. **Count.** Exactly one participating format (`oci`).
//! 4. **A non-participant has no roles.** Every row of a format without
//!    the capability answers *neither*, whatever its shape. That includes
//!    the OCI shapes themselves, through a non-composing handler that
//!    gives them.

#![allow(clippy::expect_used)]

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::types::{ArtifactKind, CompositionRole};
use hort_formats::cargo::CargoFormatHandler;
use hort_formats::maven::MavenFormatHandler;
use hort_formats::npm::NpmFormatHandler;
use hort_formats::oci::OciFormatHandler;
use hort_formats::pypi::PyPiFormatHandler;

/// Classify a [`RepositoryFormat`] by whether its artifacts are composed
/// before they are assessed.
///
/// Exhaustive on purpose, with **no `_` wildcard arm** (see the module
/// doc). `oci` composes. Every other format does not. That covers every
/// OCI-family alias with no handler of its own (`docker`, `helm_oci`, …),
/// every format not yet implemented, and the WASM-plugin `Other(String)`
/// escape hatch.
///
/// Deliberately narrow, like `version_discovery_participates`: this
/// answers "does the format an `ArtifactRepository` declares compose
/// here", not "is the protocol's package a composition in some sense". An
/// installed npm or Python tree is a composition hort never assembles,
/// and ADR 0064 leaves that question open on purpose.
fn composes(format: &RepositoryFormat) -> bool {
    match format {
        RepositoryFormat::Oci => true,
        RepositoryFormat::Maven
        | RepositoryFormat::Gradle
        | RepositoryFormat::Npm
        | RepositoryFormat::Pypi
        | RepositoryFormat::Nuget
        | RepositoryFormat::Go
        | RepositoryFormat::Rubygems
        | RepositoryFormat::Docker
        | RepositoryFormat::Helm
        | RepositoryFormat::Rpm
        | RepositoryFormat::Debian
        | RepositoryFormat::Conan
        | RepositoryFormat::Cargo
        | RepositoryFormat::Generic
        | RepositoryFormat::Podman
        | RepositoryFormat::Buildx
        | RepositoryFormat::Oras
        | RepositoryFormat::WasmOci
        | RepositoryFormat::HelmOci
        | RepositoryFormat::Poetry
        | RepositoryFormat::Conda
        | RepositoryFormat::Yarn
        | RepositoryFormat::Bower
        | RepositoryFormat::Pnpm
        | RepositoryFormat::Chocolatey
        | RepositoryFormat::Powershell
        | RepositoryFormat::Terraform
        | RepositoryFormat::Opentofu
        | RepositoryFormat::Alpine
        | RepositoryFormat::CondaNative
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

/// Every named `RepositoryFormat` variant. `Other(String)` is left out:
/// it is an open-ended escape hatch, not a set that can be listed. A
/// variant added to `hort-domain` fails `composes`' exhaustive match to
/// compile, and then belongs here too.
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
        RepositoryFormat::CondaNative,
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

/// Every [`ArtifactKind`], guarded by an exhaustive match so a new kind
/// cannot be left out of the sweeps below.
fn every_kind() -> [ArtifactKind; 9] {
    let all = [
        ArtifactKind::MavenJar,
        ArtifactKind::MavenPom,
        ArtifactKind::NpmTarball,
        ArtifactKind::CargoCrate,
        ArtifactKind::PyWheel,
        ArtifactKind::PySdist,
        ArtifactKind::OciBlob,
        ArtifactKind::OciManifest,
        ArtifactKind::Other,
    ];
    assert!(all.iter().all(|kind| match kind {
        ArtifactKind::MavenJar
        | ArtifactKind::MavenPom
        | ArtifactKind::NpmTarball
        | ArtifactKind::CargoCrate
        | ArtifactKind::PyWheel
        | ArtifactKind::PySdist
        | ArtifactKind::OciBlob
        | ArtifactKind::OciManifest
        | ArtifactKind::Other => true,
    }));
    all
}

/// Every `RepositoryFormat` this crate has a concrete handler for, with
/// that handler.
fn instantiable_handlers() -> Vec<(RepositoryFormat, Box<dyn FormatHandler>)> {
    vec![
        (RepositoryFormat::Npm, Box::new(NpmFormatHandler)),
        (RepositoryFormat::Cargo, Box::new(CargoFormatHandler)),
        (RepositoryFormat::Pypi, Box::new(PyPiFormatHandler)),
        (RepositoryFormat::Oci, Box::new(OciFormatHandler)),
        (RepositoryFormat::Maven, Box::new(MavenFormatHandler)),
    ]
}

#[test]
fn oci_composes() {
    assert!(composes(&RepositoryFormat::Oci));
    assert!(OciFormatHandler.composite_format().is_some());
}

#[test]
fn pure_classification_matches_every_instantiable_handler() {
    for (format, handler) in instantiable_handlers() {
        assert_eq!(
            handler.composite_format().is_some(),
            composes(&format),
            "{format:?}'s FormatHandler::composite_format().is_some() disagrees with the \
             exhaustive classification — the match in composes() and the real impl have \
             drifted apart",
        );
    }
}

/// The registry the scan path resolves a row's role through is keyed by
/// `RepositoryFormat::to_string()`. So every named format either has no
/// handler there, and therefore no roles, or has one whose capability
/// matches the classification. A key in the registry that no named
/// format renders to would escape this sweep, so that is asserted too.
#[test]
fn the_compiled_in_registry_agrees_with_the_classification() {
    let registry = hort_formats::compiled_in_format_handlers();
    let mut seen = 0;
    for format in named_formats() {
        match registry.get(&format.to_string()) {
            Some(handler) => {
                seen += 1;
                assert_eq!(
                    handler.composite_format().is_some(),
                    composes(&format),
                    "the registered {format} handler disagrees with the classification",
                );
            }
            None => assert!(
                !composes(&format),
                "{format} is classified as composing but has no registered handler, so the \
                 scan path would answer neither for every row of it",
            ),
        }
    }
    assert_eq!(
        seen,
        registry.len(),
        "every registry key must be a named format's rendering"
    );
}

#[test]
fn exactly_one_format_composes() {
    let composing = named_formats().iter().filter(|f| composes(f)).count();
    assert_eq!(
        composing, 1,
        "expected exactly one composing format (oci); got {composing}. If this changed \
         deliberately, update this count and ADR 0064's amendment, which records OCI's sole \
         participation as a pinned fact.",
    );
    assert!(!composes(&RepositoryFormat::Other(
        "some-wasm-plugin-format".to_string()
    )));
}

/// A format without the capability has no roles: every shape answers
/// *neither*, including the two OCI shapes. The roles live in the
/// capability, not in the shapes, so a handler that gives a row the blob
/// shape without composing cannot make that row a constituent.
#[test]
fn a_non_participant_gives_every_shape_the_role_neither() {
    let mut swept = 0;
    for (format, handler) in instantiable_handlers() {
        if composes(&format) {
            continue;
        }
        for kind in every_kind() {
            assert_eq!(
                CompositionRole::of(handler.as_ref(), kind),
                CompositionRole::Neither,
                "{format:?} composes nothing, so {kind} has no role in it",
            );
            swept += 1;
        }
    }
    assert_eq!(swept, 4 * every_kind().len(), "four non-participants swept");
}
