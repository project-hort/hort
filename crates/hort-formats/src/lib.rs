//! # hort-formats — Format Module Host
//!
//! **Status (v1): the WASM host below is a *planned* (post-v1) target, NOT
//! wired today** — there is no `wasmtime` in the build and no
//! `$WASM_PLUGIN_DIR` loading. Format handlers are currently compiled-in
//! Rust structs behind the `FormatHandler` trait (see "Compiled-in handlers"
//! below and ADR 0005). The sections that follow describe the intended WASM
//! design and are written in the future tense.
//!
//! *(Planned)* Loads deploy-time WASM format modules from `$WASM_PLUGIN_DIR`,
//! introspects their capability group declarations via the module manifest,
//! and dispatches format-specific operations (parse coords, generate index,
//! verify checksum, handle stateful protocol) to the appropriate module.
//!
//! Depends on: hort-domain (FormatPort trait, capability group types), hort-app
//! Used by:    each hort-http-<format> crate (constructs its own
//!             FormatHandler) and hort-server::composition (reconcile CLI)
//!
//! ## Capability groups
//!
//! Each WASM module declares which groups it implements in its manifest:
//! - Core (all formats): parse_coords, build_index, verify_upstream_checksum
//! - SimpleIndex: generate_index
//! - SignedIndex: generate_unsigned_index (host signs with repo key)
//! - MultiFileArtifact: classify_group_member, build_artifact_logical_path, resolve_mutable_version
//!   (realised today via the `classify_group_member`→`ArtifactGroup` push model;
//!   Maven/Gradle is the shipped instance — see ADR 0032. The earlier
//!   `file_group_key, artifact_is_complete` sketch is stale.)
//! - StatefulUpload: handle_request (OCI, Git LFS — full HTTP request/response)
//!
//! Modules in groups 1–4 receive no I/O capabilities beyond function arguments.
//! Modules in group 5 (StatefulUpload) receive a session store import scoped
//! to their own sessions within a single repository.
//!
//! ## Compiled-in handlers
//!
//! Format handlers are currently compiled-in Rust structs behind the
//! `FormatHandler` trait boundary (see explanation/format-handlers.md + ADR 0005).
//! Migration to deploy-time WASM modules is planned.
//!
//! ## Hot reload *(planned)*
//!
//! Once the WASM host ships, modules will be reloaded from disk on SIGHUP
//! without restarting the process: the host re-reads manifests and
//! re-registers routes for any changed modules. (Not implemented in v1.)

use std::collections::HashMap;
use std::sync::Arc;

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::format_handler::{protocol_format, FormatHandler};

pub mod archive_bounds;
pub mod cargo;
// Format-agnostic index-construction trait skeleton (`IndexFilter`,
// `IndexBuilder`, `VersionEntry`, `PerVersionPayload`, `BuildContext`).
// Per-format builder modules live in npm/index.rs, pypi/index.rs,
// cargo/index.rs. See explanation/index-construction.md.
pub mod index_serve;
// Maven / Gradle format handler: GA:V identity, path build/parse, multi-file
// group classification (pom/jar/sources/javadoc/module), and SNAPSHOT
// mutable-version resolution. Gradle is served by the same handler (Maven
// layout + GMM `.module` member). See explanation/format-handlers.md + the
// Maven design doc; ADR 0005 (MultiFileArtifact) / ADR 0032 / ADR 0033.
pub mod maven;
pub mod npm;
pub mod oci;
// What a published archive declares about its own identity, compared with
// the identity it is being stored under — the shared vocabulary every
// hosted publish path's divergence refusal is built from.
pub mod publish_identity;
pub mod pypi;
pub(crate) mod range_resolvers;
pub(crate) mod sbom_helpers;
// Shared streaming-port helpers for the `FormatHandler` body methods
// (`parse_upstream_checksum`, `extract_upstream_versions`,
// `extract_dependency_specs`). See ADR 0026.
pub(crate) mod stream_helpers;
// The arbitrary-width numeric component the version orderings compare.
pub(crate) mod version_number;
// The order laws every `VersionOrdering` owes its consumers, as shared
// test assertions.
#[cfg(test)]
pub(crate) mod version_ordering_laws;
// Version selection at the prefetch planner, through every format's real
// comparator, is a function of the version set and not of listing order.
#[cfg(test)]
#[path = "version_selection_tests.rs"]
mod version_selection_tests;

/// The compiled-in format-handler registry, keyed by the handler key
/// each composition root looks a format up under —
/// `RepositoryFormat::to_string()`, which is also what the ingest-time
/// scan enqueue writes onto `jobs.format`.
///
/// Each handler is registered under its own `format_key()` and under every
/// format it lists in `FormatHandler::alias_formats`, as the same `Arc`
/// ([`registry_of`]). So `gradle` resolves the Maven handler, `yarn` and
/// `pnpm` the npm handler and `poetry` the PyPI handler, by the lookup
/// every caller already makes; no caller canonicalises, and a set derived
/// from this map names an alias wherever it names the handler's own key.
/// `conda` resolves nothing: it is the native conda format, which no
/// shipped handler speaks.
///
/// Until the WASM module loader lands (ADR 0005) this is the canonical
/// list, and it lives here — in the crate that owns the handlers —
/// because every binary that needs it needs *the same* one. The scan
/// run, both directions of the policy re-evaluation pass and the
/// curator's single-artifact re-evaluation all resolve an artifact's
/// composition role through this map — its handler's `scan_kind` read
/// through that handler's composite capability — and that role decides
/// whether a stored filesystem finding gates the row it was found on
/// (ADR 0064 D2). Two registries free to drift would let a verdict
/// re-taken over stored findings read a different role for one row than
/// the scan run read.
///
/// Constructing it opens nothing: every handler is a unit struct.
#[must_use]
pub fn compiled_in_format_handlers() -> HashMap<String, Arc<dyn FormatHandler>> {
    registry_of([
        Arc::new(pypi::PyPiFormatHandler) as Arc<dyn FormatHandler>,
        Arc::new(cargo::CargoFormatHandler),
        Arc::new(npm::NpmFormatHandler),
        Arc::new(oci::OciFormatHandler),
        Arc::new(maven::MavenFormatHandler),
    ])
}

/// Build a handler registry: each handler under its own `format_key()` and
/// under every format it lists in `FormatHandler::alias_formats`, all
/// pointing at the one `Arc`.
///
/// This is the only place a registry key is derived from a handler, so
/// what a handler declares is exactly what a lookup by a repository's
/// declared format finds. An alias key is the format's
/// `RepositoryFormat::to_string()`, the same rendering every lookup keys
/// on.
///
/// # Panics
///
/// When two handlers claim one key. A map insert would let the second
/// silently replace the first, and every format that key serves would
/// then be parsed, scanned and released by a handler its operator never
/// chose. Refusing to build is the only answer that cannot be wrong.
///
/// When a handler's `format_key()` or one of its `alias_formats()` is not
/// canonical: the key it files under does not parse back to the format it
/// declares. A repository's format reaches the registry rendered, and
/// ingest admits a write when the handler declares that rendering, so a
/// declaration and its key have to name one format. `Other("conda")`
/// renders as `conda`, which parses as `Conda`: registered, it would serve
/// every `conda` repository while every typed comparison against `Conda`
/// said it does not. `conda_native` parses as `Conda`, which renders as
/// `conda`: registered, it would be a key no repository's format renders
/// to. Either is a defect in the handler, refused where it is composed.
#[must_use]
pub fn registry_of(
    handlers: impl IntoIterator<Item = Arc<dyn FormatHandler>>,
) -> HashMap<String, Arc<dyn FormatHandler>> {
    let mut registry: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
    for handler in handlers {
        let own = (
            handler.format_key().to_string(),
            protocol_format(handler.as_ref()),
        );
        let aliases = handler
            .alias_formats()
            .iter()
            .map(|alias| (alias.to_string(), alias.clone()));
        for (key, declared) in std::iter::once(own).chain(aliases) {
            refuse_non_canonical(handler.as_ref(), &key, &declared);
            if let Some(earlier) = registry.insert(key.clone(), Arc::clone(&handler)) {
                panic!(
                    "format handler registry: `{key}` is claimed by both the `{}` and the `{}` \
                     handler",
                    earlier.format_key(),
                    handler.format_key(),
                );
            }
        }
    }
    registry
}

/// [`registry_of`]'s canonical-declaration refusal: `key` is what the
/// registry files `handler` under and `declared` the format that key was
/// derived from or derived to. Canonical means each names the other —
/// `key` parses as `declared`, and `declared` renders as `key`.
fn refuse_non_canonical(handler: &dyn FormatHandler, key: &str, declared: &RepositoryFormat) {
    let Ok(parsed) = key.parse::<RepositoryFormat>();
    let rendered = declared.to_string();
    if parsed != *declared || rendered != key {
        panic!(
            "format handler registry: the `{}` handler declares {declared:?} under the key \
             `{key}`, which is not canonical: `{key}` parses as {parsed:?} and {declared:?} \
             renders as `{rendered}`",
            handler.format_key(),
        );
    }
}

// Cross-crate test fixtures for archive construction. Gated by the
// `test-support` feature so downstream test consumers (`hort-http-pypi`,
// `hort-adapters-advisory-osv`, …) can pull wheel-ZIP / OSV-ZIP builders
// without taking a direct `zip` dep — `deny.toml`'s `[bans]
// wrappers = ["hort-formats"]` rule for `zip` enforces this at the
// dep-tree level.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(test)]
mod registry_tests {
    //! The registry is what a repository's declared format resolves
    //! through, so these pin what each declared key reaches.

    use std::collections::BTreeSet;
    use std::sync::Arc;

    use hort_domain::entities::repository::RepositoryFormat;
    use hort_domain::ports::format_handler::{protocol_format, FormatHandler};

    use crate::{compiled_in_format_handlers, maven::MavenFormatHandler, registry_of};

    /// The handler a repository declared `format` resolves, by the exact
    /// lookup every composition root makes.
    fn resolve(format: &RepositoryFormat) -> Option<Arc<dyn FormatHandler>> {
        compiled_in_format_handlers()
            .get(&format.to_string())
            .cloned()
    }

    fn same_handler(alias: &RepositoryFormat, protocol: &RepositoryFormat) -> bool {
        let registry = compiled_in_format_handlers();
        Arc::ptr_eq(
            &registry[&alias.to_string()],
            &registry[&protocol.to_string()],
        )
    }

    #[test]
    fn a_gradle_repository_resolves_the_maven_handler() {
        let handler = resolve(&RepositoryFormat::Gradle).expect("gradle resolves a handler");
        assert_eq!(handler.format_key(), "maven");
        assert!(same_handler(
            &RepositoryFormat::Gradle,
            &RepositoryFormat::Maven
        ));
    }

    #[test]
    fn yarn_and_pnpm_resolve_npm_and_poetry_resolves_pypi() {
        assert!(same_handler(
            &RepositoryFormat::Yarn,
            &RepositoryFormat::Npm
        ));
        assert!(same_handler(
            &RepositoryFormat::Pnpm,
            &RepositoryFormat::Npm
        ));
        assert!(same_handler(
            &RepositoryFormat::Poetry,
            &RepositoryFormat::Pypi
        ));
    }

    /// `conda` is the native conda format (`repodata.json`, `.conda` /
    /// `.tar.bz2`), not an alias of PyPI, and no native conda handler
    /// ships — so it resolves nothing, and neither does its deprecated
    /// spelling. Resolving the PyPI handler here would make every set
    /// derived from the registry claim PyPI's capabilities for conda.
    #[test]
    fn conda_resolves_no_handler_because_it_is_not_pypi_and_no_conda_handler_ships() {
        assert!(resolve(&RepositoryFormat::Conda).is_none());
        let deprecated: RepositoryFormat = "conda_native".parse().unwrap();
        assert!(resolve(&deprecated).is_none());
    }

    /// Bower's registry resolves a package name to a Git endpoint; it
    /// serves no npm packument and no npm tarball, so the npm handler does
    /// not claim it.
    #[test]
    fn bower_resolves_no_handler_because_its_registry_protocol_is_not_npm_s() {
        assert!(resolve(&RepositoryFormat::Bower).is_none());
    }

    #[test]
    fn the_registry_holds_each_handler_s_own_key_and_its_aliases_and_nothing_else() {
        let keys: BTreeSet<String> = compiled_in_format_handlers().into_keys().collect();
        let expected: BTreeSet<String> = [
            "cargo", "gradle", "maven", "npm", "oci", "pnpm", "poetry", "pypi", "yarn",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(keys, expected);
    }

    /// Every key is reachable by `RepositoryFormat::to_string()`, the one
    /// rendering every lookup keys on, and every handler's protocol is the
    /// variant its own key names — so neither a key nor a protocol decision
    /// keyed by `protocol_format` falls through to `Other`.
    #[test]
    fn every_key_is_a_named_format_s_rendering_and_every_protocol_its_own_variant() {
        for (key, handler) in compiled_in_format_handlers() {
            let format: RepositoryFormat = key.parse().unwrap();
            assert!(!matches!(format, RepositoryFormat::Other(_)), "{key}");
            assert_eq!(format.to_string(), key);
            let protocol = protocol_format(handler.as_ref());
            assert!(!matches!(protocol, RepositoryFormat::Other(_)), "{key}");
            assert_eq!(protocol.to_string(), handler.format_key());
        }
    }

    /// Which repository formats own an upstream-index projection key,
    /// through the exact lookup the invalidator makes. The three formats
    /// that write a projection row answer, and their aliases answer with
    /// the same key shape by sharing the handler; every other registered
    /// format owns none, so evicting for it is a no-op. Bower and Conda
    /// resolve no handler at all, and so own no key.
    #[test]
    fn exactly_the_formats_that_write_a_projection_row_own_a_key() {
        let mapping = uuid::Uuid::nil();
        let registry = compiled_in_format_handlers();
        let prefix_of = |format: &str| -> Option<String> {
            registry
                .get(format)
                .and_then(|h| h.upstream_index_projection_key(mapping, "name"))
                .map(|k| k.split(':').next().unwrap().to_owned())
        };
        for (format, prefix) in [
            ("npm", "npm_packument_proj"),
            ("yarn", "npm_packument_proj"),
            ("pnpm", "npm_packument_proj"),
            ("pypi", "pypi_simple_proj"),
            ("poetry", "pypi_simple_proj"),
            ("cargo", "cargo_index_proj"),
        ] {
            assert_eq!(prefix_of(format).as_deref(), Some(prefix), "{format}");
        }
        for format in ["maven", "gradle", "oci", "bower", "conda"] {
            assert_eq!(prefix_of(format), None, "{format}");
        }
    }

    #[test]
    #[should_panic(expected = "`maven` is claimed by both the `maven` and the `maven` handler")]
    fn two_handlers_claiming_one_key_refuse_to_build() {
        let _ = registry_of([
            Arc::new(MavenFormatHandler) as Arc<dyn FormatHandler>,
            Arc::new(MavenFormatHandler),
        ]);
    }

    /// A handler declaring `key` as its own format and `aliases` as its
    /// aliases, and nothing else.
    struct Declaring {
        key: &'static str,
        aliases: Vec<RepositoryFormat>,
    }

    impl FormatHandler for Declaring {
        fn format_key(&self) -> &str {
            self.key
        }
        fn alias_formats(&self) -> &[RepositoryFormat] {
            &self.aliases
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> hort_domain::error::DomainResult<hort_domain::types::ArtifactCoords> {
            unreachable!("the registry parses no path")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_owned()
        }
    }

    fn registry_declaring(
        key: &'static str,
        aliases: Vec<RepositoryFormat>,
    ) -> std::collections::HashMap<String, Arc<dyn FormatHandler>> {
        registry_of([Arc::new(Declaring { key, aliases }) as Arc<dyn FormatHandler>])
    }

    /// `Other("conda")` renders as `conda`, the key every `conda`
    /// repository resolves by, yet compares unequal to the `Conda` such a
    /// repository's format parses as. Registering it would make the
    /// registry and a typed comparison of the same declaration disagree.
    #[test]
    #[should_panic(
        expected = "the `future` handler declares Other(\"conda\") under the key \
                               `conda`, which is not canonical"
    )]
    fn an_alias_spelled_as_other_of_a_named_format_refuses_to_build() {
        let _ = registry_declaring("future", vec![RepositoryFormat::Other("conda".into())]);
    }

    /// `conda_native` parses as `Conda`, which renders as `conda`: no
    /// repository's format renders to the key this handler would be filed
    /// under.
    #[test]
    #[should_panic(expected = "the `conda_native` handler declares Conda under the key \
                               `conda_native`, which is not canonical")]
    fn a_format_key_in_a_deprecated_spelling_refuses_to_build() {
        let _ = registry_declaring("conda_native", Vec::new());
    }

    /// A key keeps its case through `Display` but not through `FromStr`,
    /// which lowercases: `Other("Future")` would be filed under a key no
    /// parsed format renders to.
    #[test]
    #[should_panic(
        expected = "the `future` handler declares Other(\"Future\") under the key \
                               `Future`, which is not canonical"
    )]
    fn an_alias_spelled_out_of_case_refuses_to_build() {
        let _ = registry_declaring("future", vec![RepositoryFormat::Other("Future".into())]);
    }

    /// The refusal is of non-canonical declarations, not of unnamed ones:
    /// a format the enum has no variant for is declared canonically as
    /// `Other` of its lowercase name, and builds — as do the shipped
    /// handlers.
    #[test]
    fn canonical_declarations_build_named_or_not() {
        let keys: BTreeSet<String> = registry_declaring(
            "future",
            vec![
                RepositoryFormat::Other("future-alias".into()),
                RepositoryFormat::Bower,
            ],
        )
        .into_keys()
        .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "bower".to_owned(),
                "future".to_owned(),
                "future-alias".to_owned()
            ])
        );
        assert_eq!(compiled_in_format_handlers().len(), 9);
    }
}

#[cfg(test)]
mod scan_kind_classification_tests {
    //! `FormatHandler::scan_kind` classification guard.
    //!
    //! DB-free, network-free, sub-second structural guard over how each
    //! shipped format handler classifies its stored rows for content
    //! scanning — in the spirit of `version_discovery_participation` /
    //! `retention_registration_guard`, but in-crate rather than a `tests/`
    //! target: it needs nothing outside `hort-formats`, so living here lets
    //! it share the `test_support` row fixture and count toward the crate's
    //! `--lib` coverage. Its siblings below (the inherited-default guards)
    //! are the same shape.
    //!
    //! ## Why this guard exists
    //!
    //! `scan_kind` is the single point where "what are these bytes" is
    //! decided, and a scanner adapter cannot second-guess it: the whole
    //! materialisation — the file name a Java archive keeps, whether a
    //! payload is extracted, whether a scanner is invoked at all — follows
    //! from the answer. A misclassification is therefore silent: the scan
    //! still runs, still completes, and still writes a verdict; only the
    //! *evidence* behind that verdict is gone. Nothing in the type system
    //! catches that, so the classification is pinned here.
    //!
    //! ## What it asserts
    //!
    //! 1. **Exhaustiveness over [`ArtifactKind`].** [`representative_row`] is
    //!    a `match` with **no `_` arm**: every variant names a shipped
    //!    handler and a real stored path that must classify as it. A variant
    //!    added in `hort-domain` fails to COMPILE until it is consciously
    //!    placed — either with a producing handler, or as a kind no shipped
    //!    handler produces.
    //! 2. **Real stored-path shapes.** The paths are the ones the handlers'
    //!    own `build_artifact_logical_path` produces, not invented strings.
    //! 3. **Nothing claims a kind it cannot materialise.** A handler must
    //!    never claim a container the adapter has no extraction for — the
    //!    long-tail PyPI sdist containers (`.zip`, `.tar.bz2`, `.egg`) are
    //!    the live case, and they must classify as `Other`.
    //! 4. **A constituent is reachable only beside its composition, over
    //!    real rows.** The shapes the handlers give their own stored rows
    //!    are what `CompositionRole::of` reads on the scan path, so the
    //!    fail-open case — a constituent whose format supplies no
    //!    composition — is asserted unreachable over those rows and every
    //!    registered handler, not only over test doubles.
    //! 5. **Each shape's layout is the one its format declares, and the
    //!    role consumers answer per shape as they did.** The layout a
    //!    scanner executes is read off the format's own declaration
    //!    ([`payload_layout_of`]), so the declaration per shape is pinned
    //!    here — and so are the two consumers of the row's role, which a
    //!    change to how the shape is classified would move with it.

    use crate::cargo::CargoFormatHandler;
    use crate::maven::MavenFormatHandler;
    use crate::npm::NpmFormatHandler;
    use crate::oci::OciFormatHandler;
    use crate::pypi::PyPiFormatHandler;
    use crate::test_support::artifact_row_at;
    use hort_domain::ports::format_handler::{payload_layout_of, FormatHandler};
    use hort_domain::ports::scanner::NotAnalysable;
    use hort_domain::types::{
        ArchiveContainer, ArtifactKind, CompositionRole, EvidenceClass, EvidenceClasses, Finding,
        PathSegment, PayloadLayout, PayloadShape, Placement, RelativePath, RowShape,
    };

    fn handler(key: &str) -> Box<dyn FormatHandler> {
        match key {
            "maven" => Box::new(MavenFormatHandler),
            "npm" => Box::new(NpmFormatHandler),
            "cargo" => Box::new(CargoFormatHandler),
            "pypi" => Box::new(PyPiFormatHandler),
            "oci" => Box::new(OciFormatHandler),
            other => panic!("no handler registered in this guard for key {other}"),
        }
    }

    /// The `(handler key, stored path)` that must classify as `kind`.
    ///
    /// Exhaustive over [`ArtifactKind`] on purpose — **no `_` wildcard arm**.
    /// Every variant is produced by a shipped handler today; a future variant
    /// that no handler produces belongs here as a compile-forced decision
    /// (return `None` and extend the caller), not as a silent wildcard.
    fn representative_row(kind: ArtifactKind) -> (&'static str, &'static str) {
        match kind {
            ArtifactKind::MavenJar => (
                "maven",
                "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar",
            ),
            ArtifactKind::MavenPom => (
                "maven",
                "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom",
            ),
            ArtifactKind::NpmTarball => ("npm", "lodash/-/lodash-4.17.21.tgz"),
            ArtifactKind::CargoCrate => ("cargo", "crates/tokio/1.35.1/tokio-1.35.1.crate"),
            ArtifactKind::PyWheel => ("pypi", "simple/urllib3/urllib3-1.26.4-py2.py3-none-any.whl"),
            ArtifactKind::PySdist => ("pypi", "simple/urllib3/urllib3-1.26.4.tar.gz"),
            ArtifactKind::OciBlob => (
                "oci",
                "blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            ArtifactKind::OciManifest => (
                "oci",
                "manifests/sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            // A checksum sidecar: a real Maven row with no analyser.
            ArtifactKind::Other => ("maven", "com/example/lib/1.0.0/lib-1.0.0.jar.sha1"),
        }
    }

    /// Every [`ArtifactKind`], for iteration — the domain's own list, so
    /// the shapes swept here are the shapes a format's range is derived
    /// over ([`RowShape::range_of`]).
    const ALL_KINDS: &[ArtifactKind] = &ArtifactKind::ALL;

    #[test]
    fn every_artifact_kind_has_a_shipped_handler_that_produces_it() {
        for kind in ALL_KINDS {
            let (key, path) = representative_row(*kind);
            let got = handler(key).scan_kind(&artifact_row_at(path));
            assert_eq!(
                got, *kind,
                "{key} handler classified {path} as {got} — expected {kind}"
            );
        }
    }

    /// Further real stored paths per handler, beyond the one representative
    /// each kind needs: the rest of the Java-archive extension set, a scoped
    /// npm name, and every path shape that must land on `Other`.
    #[test]
    fn additional_stored_path_shapes_classify_as_expected() {
        let cases: &[(&str, &str, ArtifactKind)] = &[
            // The Java-archive extension set Trivy's JAR analyser claims.
            (
                "maven",
                "com/example/app/1.0.0/app-1.0.0.war",
                ArtifactKind::MavenJar,
            ),
            (
                "maven",
                "com/example/app/1.0.0/app-1.0.0.ear",
                ArtifactKind::MavenJar,
            ),
            (
                "maven",
                "com/example/app/1.0.0/app-1.0.0.par",
                ArtifactKind::MavenJar,
            ),
            // A classifier does not change the container.
            (
                "maven",
                "com/example/lib/1.0.0/lib-1.0.0-sources.jar",
                ArtifactKind::MavenJar,
            ),
            // Maven rows with no analyser: a Gradle module descriptor, an
            // Android archive, the A-level metadata document.
            (
                "maven",
                "com/example/lib/1.0.0/lib-1.0.0.module",
                ArtifactKind::Other,
            ),
            (
                "maven",
                "com/example/lib/1.0.0/lib-1.0.0.aar",
                ArtifactKind::Other,
            ),
            (
                "maven",
                "com/example/lib/maven-metadata.xml",
                ArtifactKind::Other,
            ),
            // npm: a scoped package keeps the `.tgz` container.
            (
                "npm",
                "@scope/pkg/-/pkg-1.0.0.tgz",
                ArtifactKind::NpmTarball,
            ),
            // Long-tail PyPI sdist containers the materialiser has no
            // extraction for. Claiming `PySdist` here would turn a clean
            // refusal into an extraction failure.
            ("pypi", "simple/legacy/legacy-1.0.zip", ArtifactKind::Other),
            (
                "pypi",
                "simple/legacy/legacy-1.0.tar.bz2",
                ArtifactKind::Other,
            ),
            (
                "pypi",
                "simple/legacy/legacy-1.0-py3.7.egg",
                ArtifactKind::Other,
            ),
            // OCI identities are digest-addressed; an unproducible path stays
            // unclassified so it cannot clear a gate.
            ("oci", "manifests/v1.2.3", ArtifactKind::Other),
            (
                "oci",
                concat!(
                    "manifests/library/nginx/sha256:",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                ),
                ArtifactKind::OciManifest,
            ),
            (
                "oci",
                concat!(
                    "blobs/library/nginx/sha256:",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                ),
                ArtifactKind::OciBlob,
            ),
            (
                "oci",
                "manifests/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ArtifactKind::OciManifest,
            ),
            (
                "oci",
                "blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ArtifactKind::OciBlob,
            ),
        ];
        for (key, path, expected) in cases {
            let got = handler(key).scan_kind(&artifact_row_at(path));
            assert_eq!(
                got, *expected,
                "{key} handler classified {path} as {got} — expected {expected}"
            );
        }
    }

    /// A format with no registered handler inherits the trait default, and
    /// the default is the refusal, not a guess. Pinned through a
    /// no-overrides stand-in so the assertion is about the trait default.
    #[test]
    fn unclaimed_formats_inherit_the_other_classification() {
        struct NoOverrides;
        impl FormatHandler for NoOverrides {
            fn format_key(&self) -> &str {
                "generic"
            }
            fn parse_download_path(
                &self,
                _path: &str,
            ) -> hort_domain::error::DomainResult<hort_domain::types::ArtifactCoords> {
                Err(hort_domain::error::DomainError::Validation("n/a".into()))
            }
            fn normalize_name(&self, name: &str) -> String {
                name.to_string()
            }
        }
        assert_eq!(
            NoOverrides.scan_kind(&artifact_row_at("anything/at/all.jar")),
            ArtifactKind::Other
        );
    }

    /// The registered handler for `key` — the one the composition roots
    /// wire, so these assertions are about the declarations production
    /// executes.
    fn registered(key: &str) -> std::sync::Arc<dyn FormatHandler> {
        crate::compiled_in_format_handlers()
            .remove(key)
            .expect("every representative row's format is compiled in")
    }

    /// The layout each shape's format declares for its representative row.
    ///
    /// Exhaustive with **no `_` arm**: a new shape states its layout here
    /// before this module compiles.
    fn expected_layout(kind: ArtifactKind) -> Option<PayloadLayout> {
        let installed = EvidenceClasses::only(EvidenceClass::Installed);
        let declaration = EvidenceClasses::only(EvidenceClass::Declaration);
        let at_root = |container| PayloadShape::Tree {
            container,
            placement: Placement::AtRoot,
        };
        match kind {
            ArtifactKind::MavenJar => Some(PayloadLayout::new(
                PayloadShape::SingleFile {
                    leaf: PathSegment::literal("log4j-core-2.14.1.jar"),
                },
                installed,
            )),
            ArtifactKind::MavenPom => Some(PayloadLayout::new(
                PayloadShape::SingleFile {
                    leaf: PathSegment::literal("pom.xml"),
                },
                declaration,
            )),
            ArtifactKind::NpmTarball => Some(PayloadLayout::new(
                PayloadShape::Tree {
                    container: ArchiveContainer::GzipTar,
                    // `artifact_row_at` names every row `fixture`.
                    placement: Placement::Under(
                        RelativePath::new(vec![
                            PathSegment::literal("node_modules"),
                            PathSegment::literal("fixture"),
                        ])
                        .expect("non-empty"),
                    ),
                },
                installed,
            )),
            ArtifactKind::CargoCrate => Some(PayloadLayout::new(
                at_root(ArchiveContainer::GzipTar),
                declaration,
            )),
            ArtifactKind::PyWheel => Some(PayloadLayout::new(
                at_root(ArchiveContainer::Zip),
                installed,
            )),
            // A source distribution: its declarations and, where a
            // setuptools build left it, its egg metadata.
            ArtifactKind::PySdist => Some(PayloadLayout::new(
                at_root(ArchiveContainer::GzipTar),
                installed.with(EvidenceClass::Declaration),
            )),
            ArtifactKind::OciBlob => Some(PayloadLayout::new(PayloadShape::Opaque, installed)),
            ArtifactKind::OciManifest | ArtifactKind::Other => None,
        }
    }

    /// The registered handler's declaration for every shape's
    /// representative row, through the resolver the scan path calls.
    #[test]
    fn every_shape_is_declared_the_layout_its_format_gives_it() {
        for kind in ALL_KINDS {
            let (key, path) = representative_row(*kind);
            let h = registered(key);
            let row = artifact_row_at(path);
            assert_eq!(
                payload_layout_of(h.as_ref(), h.scan_kind(&row), &row),
                expected_layout(*kind),
                "{key} at {path}"
            );
        }
    }

    /// **Which declared layouts are read for more than one evidence
    /// class.** A backend that maps each class to a target of its own runs
    /// one invocation per class over the one materialised tree, so the
    /// census is stated rather than left to fall out: the source
    /// distribution is read for both its declarations and the egg metadata
    /// a setuptools build leaves beside them, and every other of the seven
    /// laid-out shapes for one class.
    #[test]
    fn only_a_source_distribution_is_read_for_more_than_one_evidence_class() {
        let mut declared = 0;
        for kind in ALL_KINDS {
            let Some(layout) = expected_layout(*kind) else {
                continue;
            };
            declared += 1;
            let classes = if *kind == ArtifactKind::PySdist { 2 } else { 1 };
            assert_eq!(
                layout.evidence().iter().count(),
                classes,
                "{kind}: {:?}",
                layout.evidence()
            );
        }
        assert_eq!(declared, 7);
    }

    /// A handler that carries the capability gives at least one of its own
    /// rows a layout — a capability that answers `None` for every row would
    /// make a scanner claim a format it never reads — and every compiled-in
    /// handler carries it.
    #[test]
    fn every_registered_handler_declares_a_layout_for_one_of_its_own_rows() {
        let mut materialising = 0;
        for (key, h) in crate::compiled_in_format_handlers() {
            if h.format_key() != key {
                // An alias entry: the same handler, asserted under its own key.
                continue;
            }
            assert!(
                h.payload_materialisation().is_some(),
                "{key} lost its materialisation"
            );
            materialising += 1;
            let laid_out = ALL_KINDS
                .iter()
                .map(|kind| representative_row(*kind))
                .filter(|(row_key, _)| *row_key == key)
                .filter(|(_, path)| {
                    let row = artifact_row_at(path);
                    payload_layout_of(h.as_ref(), h.scan_kind(&row), &row).is_some()
                })
                .count();
            assert!(laid_out > 0, "{key} declares the capability and no layout");
        }
        assert_eq!(materialising, 5);
    }

    /// **The range a coverage join reads is the range the format stores.**
    /// A format's row shapes are derived from its capabilities over every
    /// [`ArtifactKind`], with no row in hand ([`RowShape::range_of`]), and a
    /// scan backend is joined to a format over that range. A handler that
    /// declared a layout or a role for a shape none of its own rows is given
    /// would put a shape in its range it never stores — and a backend that
    /// claimed only that shape would read as covering a format it never
    /// scans, which is the reach that admits a release behind no verdict.
    ///
    /// So, for every registered key (aliases included, under the handler
    /// they resolve), the derived range is exactly the shapes the handler's
    /// own representative rows have plus the unclassified shape — the
    /// shape of the rows every format stores and gives no finer one
    /// (metadata documents, sidecars, the long-tail containers above).
    /// Counter-asserted on the total, so a range that collapsed to the
    /// unclassified shape everywhere cannot make the sweep vacuously green.
    #[test]
    fn every_registered_handler_s_derived_range_is_the_shapes_its_own_rows_have() {
        let mut classified = 0;
        for (key, h) in crate::compiled_in_format_handlers() {
            let own = h.format_key().to_owned();
            let mut stored = vec![RowShape::new(CompositionRole::Neither, None)];
            for kind in ALL_KINDS {
                let (row_key, path) = representative_row(*kind);
                if row_key != own {
                    continue;
                }
                let row = artifact_row_at(path);
                let kind = h.scan_kind(&row);
                let shape = RowShape::new(
                    CompositionRole::of(h.as_ref(), kind),
                    payload_layout_of(h.as_ref(), kind, &row).as_ref(),
                );
                if !stored.contains(&shape) {
                    stored.push(shape);
                }
            }
            let derived = RowShape::range_of(h.as_ref());
            for shape in &derived {
                assert!(
                    stored.contains(shape),
                    "{key} declares {shape:?}, which none of its own rows has"
                );
            }
            for shape in &stored {
                assert!(
                    derived.contains(shape),
                    "{key} stores {shape:?}, which its derived range omits"
                );
            }
            if h.format_key() == key {
                classified += derived.len() - 1;
            }
        }
        assert_eq!(
            classified, 8,
            "the eight classified shapes the five formats store, one each"
        );
    }

    /// A filesystem-scoped finding — the one statement whose authority the
    /// row's role decides (ADR 0064 D2).
    fn filesystem_finding() -> Finding {
        serde_json::from_value(serde_json::json!({
            "purl": "pkg:generic/x@1",
            "vulnerability_id": "CVE-0000-0000",
            "severity": "High",
            "cvss_score": null,
            "title": "t",
            "fixed_versions": [],
            "source_scanner": "trivy",
            "references": [],
            "aliases": [],
            "informational_class": null,
            "statement": "filesystem",
        }))
        .expect("a valid finding")
    }

    /// **The role consumers answer per shape exactly as they did.** For
    /// every shape, through its registered handler: the row's role, whether
    /// a filesystem finding may condemn it, and whether an absent
    /// assessment of its surface holds it. The format's only input to both
    /// consumers is the role, so the role is pinned per shape and each
    /// consumer's answer beside it.
    #[test]
    fn the_role_consumers_answer_per_shape_as_they_did() {
        let finding = filesystem_finding();
        for kind in ALL_KINDS {
            let (key, path) = representative_row(*kind);
            let h = registered(key);
            let role = CompositionRole::of(h.as_ref(), h.scan_kind(&artifact_row_at(path)));
            let (expected_role, condemns, holds) = match kind {
                ArtifactKind::OciBlob => (CompositionRole::Constituent, false, false),
                ArtifactKind::OciManifest => (CompositionRole::Composition, true, true),
                ArtifactKind::MavenJar
                | ArtifactKind::MavenPom
                | ArtifactKind::NpmTarball
                | ArtifactKind::CargoCrate
                | ArtifactKind::PyWheel
                | ArtifactKind::PySdist
                | ArtifactKind::Other => (CompositionRole::Neither, true, true),
            };
            assert_eq!(role, expected_role, "{kind}");
            assert_eq!(finding.may_condemn_artifact(role), condemns, "{kind}");
            assert_eq!(
                NotAnalysable::UnsupportedContainer.gates_release(role),
                holds,
                "{kind}"
            );
        }
    }

    /// **The fail-open case, unreachable over the rows hort stores.** For
    /// every handler the composition roots register, each representative
    /// row it classifies is given the role the scan path would give it —
    /// `CompositionRole::of` over the handler's own `scan_kind`. Wherever
    /// a row comes out a constituent, the same handler must carry the
    /// composite capability **and** give one of its own rows the role
    /// *composition*: a constituent whose obligation has nowhere to go is
    /// the hole this capability exists to close. A handler without the
    /// capability gives every row *neither*.
    ///
    /// Counter-asserted, so a registry or a row table that stopped
    /// producing a constituent cannot make the sweep vacuously green.
    #[test]
    fn every_registered_handler_reaches_a_constituent_only_beside_its_composition() {
        let mut constituents = 0;
        for (key, h) in crate::compiled_in_format_handlers() {
            let roles: Vec<CompositionRole> = ALL_KINDS
                .iter()
                .map(|kind| representative_row(*kind))
                .filter(|(row_key, _)| *row_key == key)
                .map(|(_, path)| {
                    CompositionRole::of(h.as_ref(), h.scan_kind(&artifact_row_at(path)))
                })
                .collect();
            if h.composite_format().is_none() {
                assert!(
                    roles.iter().all(|r| *r == CompositionRole::Neither),
                    "{key} composes nothing, so none of its rows has a role: {roles:?}"
                );
                continue;
            }
            let here = roles
                .iter()
                .filter(|r| **r == CompositionRole::Constituent)
                .count();
            assert!(
                here == 0 || roles.contains(&CompositionRole::Composition),
                "{key} gives a row the role constituent and none of its rows the role \
                 composition — the constituent's filesystem obligation would move to \
                 nothing: {roles:?}"
            );
            constituents += here;
        }
        assert_eq!(
            constituents, 1,
            "the shipped registry has one constituent shape (the OCI blob)"
        );
    }

    /// Every composing handler's named composition is a shape that handler
    /// actually gives one of its own rows, and that row answers
    /// *composition*. Without this a capability could name a composition
    /// its format never stores, which reopens the fail-open case by the
    /// other door: the obligation would move to a row that cannot exist.
    #[test]
    fn every_composing_handler_gives_its_own_rows_its_composition_shape() {
        let mut composing = 0;
        for (key, h) in crate::compiled_in_format_handlers() {
            let Some(composite) = h.composite_format() else {
                continue;
            };
            composing += 1;
            let composition = composite.composition_kind();
            let (row_key, path) = representative_row(composition);
            assert_eq!(
                row_key, key,
                "{key} names {composition} as its composition, which no row of its own carries"
            );
            let kind = h.scan_kind(&artifact_row_at(path));
            assert_eq!(kind, composition, "{key} at {path}");
            assert_eq!(
                CompositionRole::of(h.as_ref(), kind),
                CompositionRole::Composition
            );
        }
        assert_eq!(
            composing, 1,
            "the shipped registry has one composing handler"
        );
    }
}

#[cfg(test)]
mod classify_group_member_default_tests {
    //! Regression guard: the three compiled-in format handlers (PyPI,
    //! cargo, npm) MUST inherit the trait-level default of
    //! [`FormatHandler::classify_group_member`]. That default returns
    //! `None`, which preserves their single-file artifact behaviour
    //! bit-for-bit — no groups, no stray `ArtifactGroupInitiated` events
    //! emitted at ingest time. An accidental override here would start
    //! creating groups for every upload across these formats, silently
    //! changing the event stream.
    use hort_domain::entities::repository::RepositoryFormat;
    use hort_domain::ports::format_handler::FormatHandler;
    use hort_domain::types::ArtifactCoords;

    use crate::cargo::CargoFormatHandler;
    use crate::npm::NpmFormatHandler;
    use crate::pypi::PyPiFormatHandler;

    fn coords_for(format: RepositoryFormat, path: &str) -> ArtifactCoords {
        ArtifactCoords {
            name: "pkg".into(),
            name_as_published: "pkg".into(),
            version: Some("1.0.0".into()),
            path: path.into(),
            format,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn pypi_handler_inherits_default_none() {
        let c = coords_for(RepositoryFormat::Pypi, "pkg/1.0.0/pkg-1.0.0.tar.gz");
        assert!(PyPiFormatHandler
            .classify_group_member(&c, &c.path)
            .is_none());
    }

    #[test]
    fn cargo_handler_inherits_default_none() {
        let c = coords_for(RepositoryFormat::Cargo, "pkg/1.0.0/download");
        assert!(CargoFormatHandler
            .classify_group_member(&c, &c.path)
            .is_none());
    }

    #[test]
    fn npm_handler_inherits_default_none() {
        let c = coords_for(RepositoryFormat::Npm, "pkg/-/pkg-1.0.0.tgz");
        assert!(NpmFormatHandler
            .classify_group_member(&c, &c.path)
            .is_none());
    }
}

#[cfg(test)]
mod resolve_mutable_version_default_tests {
    //! Regression guard: the three compiled-in format handlers (PyPI,
    //! cargo, npm) MUST inherit the trait-level default of
    //! [`FormatHandler::resolve_mutable_version`]. That default returns
    //! `Ok(None)` — these formats publish only immutable versions, so a
    //! version request is always already concrete and never gets rewritten.
    //! Maven SNAPSHOT is the only v1 implementer. An accidental override
    //! here would start resolving (and silently redirecting) version
    //! requests for formats that have no mutable-version concept.
    use hort_domain::ports::format_handler::FormatHandler;

    use crate::cargo::CargoFormatHandler;
    use crate::npm::NpmFormatHandler;
    use crate::pypi::PyPiFormatHandler;

    #[test]
    fn pypi_handler_inherits_default_none() {
        let r =
            PyPiFormatHandler.resolve_mutable_version("pkg-1.0.0.tar.gz", &["pkg-1.0.0.tar.gz"]);
        assert!(matches!(r, Ok(None)));
    }

    #[test]
    fn cargo_handler_inherits_default_none() {
        let r = CargoFormatHandler
            .resolve_mutable_version("pkg/1.0.0/download", &["pkg/1.0.0/download"]);
        assert!(matches!(r, Ok(None)));
    }

    #[test]
    fn npm_handler_inherits_default_none() {
        let r = NpmFormatHandler
            .resolve_mutable_version("pkg/-/pkg-1.0.0.tgz", &["pkg/-/pkg-1.0.0.tgz"]);
        assert!(matches!(r, Ok(None)));
    }
}

#[cfg(test)]
mod maven_overrides_multifile_defaults_tests {
    //! Counterpart guard to the `*_default_tests` modules above: the Maven
    //! handler is the ONE v1 format that MUST OVERRIDE the MultiFileArtifact
    //! trait members ([`FormatHandler::classify_group_member`] and
    //! [`FormatHandler::resolve_mutable_version`]) rather than inherit their
    //! inert defaults. If a refactor accidentally deleted Maven's overrides,
    //! the default `None`/`Ok(None)` would silently disable Maven grouping
    //! and SNAPSHOT resolution — these tests pin that the overrides are live.
    use hort_domain::ports::format_handler::FormatHandler;
    use hort_domain::types::ArtifactCoords;

    use crate::maven::{MavenFormatHandler, MAVEN_KIND_FILE, MAVEN_PATH_KIND_KEY};

    #[test]
    fn maven_overrides_classify_group_member() {
        // A jar file IS classified as a group member (override is live).
        let path = "com/example/foo/1.0/foo-1.0.jar";
        let coords = ArtifactCoords {
            name: "com.example:foo".into(),
            name_as_published: "com.example:foo".into(),
            version: Some("1.0".into()),
            path: path.into(),
            format: hort_domain::entities::repository::RepositoryFormat::Maven,
            metadata: serde_json::json!({ MAVEN_PATH_KIND_KEY: MAVEN_KIND_FILE }),
        };
        let m = MavenFormatHandler
            .classify_group_member(&coords, path)
            .expect("maven must classify a jar as a group member");
        assert_eq!(m.role, "jar");
        assert!(m.is_primary);
    }

    #[test]
    fn maven_overrides_resolve_mutable_version() {
        // A SNAPSHOT request resolves to a timestamped build (override live).
        let avail = ["com/example/foo/1.0-SNAPSHOT/foo-1.0-20231201.120000-1.jar"];
        let refs: Vec<&str> = avail.to_vec();
        let got = MavenFormatHandler
            .resolve_mutable_version("com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar", &refs)
            .unwrap();
        assert_eq!(got, Some(avail[0].to_string()));
    }
}
