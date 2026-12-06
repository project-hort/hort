//! Scanning-subsystem shared facts.
//!
//! Two compiled-in properties of this build — the scanning-subsystem
//! analogue of [`crate::provenance::TIER1_PROVENANCE_CAPABLE_FORMATS`]:
//!
//! 1. [`KNOWN_SCAN_BACKENDS`] — which vulnerability-scanner backends
//!    exist at all.
//! 2. The **scanner capability map** ([`ScanCoverage`]) — which of them
//!    can produce a verdict for which repository format. It is not a
//!    record kept here: it is the **join** of each backend's own claim
//!    ([`ScanBackendClaim`], declared in the backend's leaf claim crate
//!    and returned by its adapter) with the row shapes each registered
//!    format can store ([`RowShape::range_of`]). A composition root
//!    builds it from the claims and the handler registry it links, and
//!    hands it to the apply path and the scan run as a required
//!    constructor argument — so the reader that rejects a policy and the
//!    reader that pairs a backend with a row read one value, and a format
//!    or a backend that changes its declaration moves the map with no edit
//!    here.
//!
//! At runtime the map decides each configured backend's pairing with the
//! row's format ([`ScanCoverage::pairing`]); the row itself is answered by
//! the backend's own scan.
//!
//! Apply-time `ScanPolicy.scanBackends` validation
//! ([`hort_config::desired::validate_scan_policy_backends`]) checks every
//! declared backend name against [`KNOWN_SCAN_BACKENDS`] — **not** against
//! the live `scanner_registry` worker table.
//!
//! ## Why compile-time declarations, not the live registry
//!
//! Validating `scanBackends` against the *live* worker registry was a
//! boot-ordering hazard. On a fresh deployment the gitops boot applies the
//! desired config before any `hort-worker` has registered its first
//! heartbeat, so the live set is **transiently empty**. A perfectly correct
//! `scanBackends: [trivy]` policy was therefore rejected fail-closed at
//! preflight, parking the server not-ready with no retry (it serves
//! `/healthz` 200 so the kubelet never restarts it) until an operator
//! manually bounced the pod — regression **H20**, hit in production.
//!
//! Whether a backend *name* is valid, and which formats it can analyse,
//! are **permanent** properties of the build, knowable offline and
//! independent of worker-registration timing. Both are answered here from
//! values compiled into the binary: [`ScanCoverage::join`] is a pure,
//! synchronous function of `const` claims and the compiled-in handler
//! registry, with no port to read the registry through, so it cannot wait
//! on a worker that has not registered yet.
//!
//! Whether a worker advertising a given backend is actually *running* is a
//! runtime-liveness concern, surfaced by metrics/health — never a
//! gitops-apply validity error.
//!
//! When a new scanner adapter is wired (e.g. `grype`), add its `name()` to
//! [`KNOWN_SCAN_BACKENDS`] and its claim to each composition root's claim
//! list in lock-step; the roots' own tests pin the three equal.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use hort_domain::ports::format_handler::{protocol_format, FormatHandler};
use hort_domain::ports::scanner::{
    EvidenceBasis, NoAnalyzerCause, NotAnalysable, ScanBackendClaim,
};
use hort_domain::types::{ArtifactCoords, PayloadAccess, RowShape};

/// The vulnerability-scanner backend names compiled into this build.
///
/// Each entry is the `name()` returned by a wired `ScannerPort` adapter:
/// `trivy` (`hort-adapters-scanner-trivy`) and `osv`
/// (`hort-adapters-scanner-osv`).
pub const KNOWN_SCAN_BACKENDS: &[&str] = &["trivy", "osv"];

/// The **scanner capability map**: for each compiled-in backend, the
/// repository formats it can produce a verdict for.
///
/// Built by [`Self::join`], never written out. A backend covers a format
/// when its claim produces a verdict for a row shape the format's handler
/// can store — and, for a backend that reads only the supplied BOM, when
/// that handler exposes one, because the BOM is a fact about the format
/// that no row shape carries. A format is a **registry key**, alias or
/// not: a `gradle` repository resolves the Maven handler, stores the rows
/// a Maven repository stores, and is covered exactly where `maven` is.
///
/// ## The rule behind a claim
///
/// A backend's claim says "yes" for a shape only where a known-vulnerable
/// fixture of that shape, read by that backend, yields at least one
/// finding. Reading alone is not evidence — bytes reaching a scanner that
/// no analyzer claims produce the *absence* of a verdict, which is
/// precisely the inert pairing this map exists to name. The claim lives in
/// the backend's leaf claim crate and the evidence beside its adapter
/// (`hort-adapters-scanner-trivy`'s `tests/materialisation_evidence.rs`,
/// the OSV adapter's `tests/sbom_evidence.rs`), which assert it.
///
/// The map is binary. What a "yes" covers varies — Trivy on an npm
/// tarball sees the package's own identity but not its declared
/// dependency ranges, on a `.crate` only a shipped `Cargo.lock` — but a
/// third "partial" state would attach a warning to nearly every cell,
/// which is noise rather than signal. The per-cell detail belongs in the
/// documentation, not in the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCoverage {
    /// Per backend, in the order its claim was supplied, the registry keys
    /// of the formats it covers.
    backends: Vec<(&'static str, BTreeSet<String>)>,
}

impl ScanCoverage {
    /// Join each backend's `claims` with the row shapes every format in
    /// `handlers` can store.
    ///
    /// `handlers` is keyed by registry key — the repository's declared
    /// `format:` — so every key is joined, an alias under the handler it
    /// resolves. `claims` should be every backend compiled into the build,
    /// not the subset an operator enabled on one worker: coverage is a
    /// property of the build, and a backend left out here reads as covering
    /// nothing, which turns its inert pairings into "not applicable" and
    /// releases what they should hold.
    ///
    /// Pure and synchronous — no port, no I/O — which is why it is safe to
    /// call before any worker has registered (H20, see the module docs).
    #[must_use]
    pub fn join(
        claims: &[ScanBackendClaim],
        handlers: &HashMap<String, Arc<dyn FormatHandler>>,
    ) -> Self {
        let backends = claims
            .iter()
            .map(|claim| {
                let formats = handlers
                    .iter()
                    .filter(|(_, handler)| claim_covers(claim, handler.as_ref()))
                    .map(|(key, _)| key.clone())
                    .collect();
                (claim.name, formats)
            })
            .collect();
        Self { backends }
    }

    /// The backends the map was joined over, in the order their claims
    /// were supplied.
    pub fn backends(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.backends.iter().map(|(name, _)| *name)
    }

    /// Whether `backend` can produce a verdict for at least one row of
    /// `format`.
    ///
    /// `false` for a backend name the map was not joined over, and for any
    /// format no registered handler serves: neither can yield a verdict,
    /// and the map's job is to say so before a policy claims otherwise.
    #[must_use]
    pub fn covers(&self, backend: &str, format: &str) -> bool {
        self.backends
            .iter()
            .any(|(name, formats)| *name == backend && formats.contains(format))
    }

    /// The backends that can produce a verdict for `format`, in the order
    /// their claims were supplied (deterministic, so a rendered message is
    /// stable across runs).
    ///
    /// The operator-facing half of the map. A rejection that only says
    /// "this backend cannot analyse this format" leaves the operator to go
    /// find the table; naming the backends that *do* cover the format turns
    /// the rejection into the fix. Empty exactly when [`Self::any_covers`]
    /// is `false`.
    #[must_use]
    pub fn covering(&self, format: &str) -> Vec<&'static str> {
        self.backends
            .iter()
            .filter(|(_, formats)| formats.contains(format))
            .map(|(name, _)| *name)
            .collect()
    }

    /// Whether **any** backend can produce a verdict for `format`.
    ///
    /// The distinction that matters to an operator: a format no backend
    /// covers cannot be fixed by choosing a different backend, so it is a
    /// different problem from a backend pointed at the wrong format.
    #[must_use]
    pub fn any_covers(&self, format: &str) -> bool {
        self.backends
            .iter()
            .any(|(_, formats)| formats.contains(format))
    }

    /// How the map pairs the backend configured under `backend` with a row
    /// of `format`.
    ///
    /// Both questions — "does this backend cover the format?" and, when it
    /// does not, "does any backend?" — are asked **per format**, of this one
    /// map, and the row's own shape is answered by the backend's `scan`.
    /// That split is forced, not chosen. A backend's coverage is not always
    /// a fact about row shapes: a supplied-BOM backend covers "the formats
    /// whose handler exposes a BOM", which no row shape carries. Asked of
    /// the row's shape instead, a covered format's unlaid-out rows — a
    /// checksum sidecar, a module descriptor, a legacy archive — would read
    /// as "this backend cannot, and another can", and hold as an inert
    /// pairing while they are released as not applicable. Moving the
    /// fallback to the row's shape as well does not escape it, because the
    /// supplied-BOM backend's answer for that shape is still "yes".
    #[must_use]
    pub fn pairing(&self, backend: &str, format: &str) -> ScanPairing {
        if self.covers(backend, format) {
            ScanPairing::Covered
        } else if self.any_covers(format) {
            ScanPairing::Inert
        } else {
            ScanPairing::Uncovered
        }
    }
}

/// Whether `claim` covers the format `handler` serves: the claim produces a
/// verdict for one of the shapes the format can store, and — for a
/// supplied-BOM backend — the handler exposes a BOM.
fn claim_covers(claim: &ScanBackendClaim, handler: &dyn FormatHandler) -> bool {
    let reads_a_row = RowShape::range_of(handler)
        .iter()
        .any(|shape| (claim.produces_verdict_for)(shape));
    let format_half = match claim.evidence_basis {
        EvidenceBasis::MaterialisedPayload => true,
        EvidenceBasis::SuppliedSbom => exposes_sbom(handler),
    };
    reads_a_row && format_half
}

/// Whether `handler` exposes an SBOM the scan run can hand a backend, asked
/// the way the scan run asks it: the payload capability first, then the
/// metadata path.
///
/// The metadata path is probed with a coordinate set in the handler's own
/// protocol, no metadata document and no payload — the shape of a proxied
/// pull that never landed a parsed manifest. A handler that yields an SBOM
/// even there produces one for every row; one that yields nothing has no
/// SBOM source a supplied-BOM backend could read. This is the one place the
/// question is answered, for the map and for the guard that holds the map
/// to the real adapters alike.
#[must_use]
pub fn exposes_sbom(handler: &dyn FormatHandler) -> bool {
    if handler.payload_sbom().is_some() {
        return true;
    }
    let probe = ArtifactCoords {
        name: "probe".to_string(),
        name_as_published: "probe".to_string(),
        version: Some("1.0.0".to_string()),
        path: "probe/1.0.0/probe-1.0.0".to_string(),
        format: protocol_format(handler),
        metadata: serde_json::Value::Null,
    };
    matches!(
        handler.extract_sbom(&probe, &serde_json::Value::Null, PayloadAccess::Bytes(&[])),
        Ok(Some(_))
    )
}

/// How the capability map pairs one configured backend with a row's
/// format — the scan run's decision before it spends an invocation.
///
/// Public so the `hort-worker` guard that enumerates every
/// `(backend, format, row)` cell against the real adapters reads the same
/// decision the orchestrator acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanPairing {
    /// The backend covers the format: it is invoked, and answers for the
    /// row itself.
    Covered,
    /// The backend covers nothing of the format while another compiled-in
    /// backend does: the policy names the wrong backend and an expected
    /// surface goes unassessed, so the row holds (ADR 0007) — unless it is
    /// a constituent, whose obligation is its composition's
    /// (`NotAnalysable::gates_release`).
    Inert,
    /// No compiled-in backend covers the format: there is no surface any
    /// scanner could assess, so a hold would have nothing to wait on.
    Uncovered,
}

impl ScanPairing {
    /// The abstention the run records instead of invoking the backend, or
    /// `None` when it is invoked.
    #[must_use]
    pub fn abstention(self) -> Option<NotAnalysable> {
        match self {
            Self::Covered => None,
            Self::Inert => Some(NotAnalysable::NoAnalyzerMatched(
                NoAnalyzerCause::InertPairing,
            )),
            Self::Uncovered => Some(NotAnalysable::NotApplicable),
        }
    }
}

/// Stand-ins for the compiled-in claims and handlers, for the tests of the
/// map's consumers in this crate — which links neither the leaf claim
/// crates nor the format handlers.
///
/// The stand-ins state each claim the way its leaf crate does: a payload
/// backend reads the composition and every laid-out row, a supplied-BOM
/// backend every row but the composition. The real claims and handlers are
/// held to the real adapters in `hort-worker`'s parity guard.
#[cfg(test)]
pub(crate) mod doubles {
    use std::collections::HashMap;
    use std::sync::Arc;

    use hort_domain::error::{DomainError, DomainResult};
    use hort_domain::ports::format_handler::{
        CompositeFormat, FormatHandler, PayloadMaterialisation,
    };
    use hort_domain::ports::scanner::{EvidenceBasis, ScanBackendClaim};
    use hort_domain::types::{
        ArchiveContainer, ArtifactCoords, ArtifactKind, CompositionRole, EvidenceClass,
        EvidenceClasses, LayoutRule, PayloadAccess, PlacementRule, RowShape, Sbom, ShapeRule,
    };

    use super::ScanCoverage;

    /// A payload backend's claim, as Trivy's leaf crate states it.
    pub(crate) const PAYLOAD: ScanBackendClaim = ScanBackendClaim {
        name: "trivy",
        evidence_basis: EvidenceBasis::MaterialisedPayload,
        produces_verdict_for: |shape: &RowShape| {
            shape.role == CompositionRole::Composition || shape.layout.is_some()
        },
    };

    /// A supplied-BOM backend's claim, as OSV's leaf crate states it.
    pub(crate) const SUPPLIED_BOM: ScanBackendClaim = ScanBackendClaim {
        name: "osv",
        evidence_basis: EvidenceBasis::SuppliedSbom,
        produces_verdict_for: |shape: &RowShape| shape.role != CompositionRole::Composition,
    };

    /// A format whose handler declares a layout for one shape of its rows
    /// when `laid_out`, exposes a BOM when `bom`, and composes nothing.
    pub(crate) struct Stores {
        pub(crate) key: &'static str,
        pub(crate) laid_out: bool,
        pub(crate) bom: bool,
    }

    impl FormatHandler for Stores {
        fn format_key(&self) -> &str {
            self.key
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            Err(DomainError::Validation("a stand-in parses nothing".into()))
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_owned()
        }
        fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
            self.laid_out.then_some(self as &dyn PayloadMaterialisation)
        }
        fn extract_sbom(
            &self,
            _coords: &ArtifactCoords,
            _metadata: &serde_json::Value,
            _payload: PayloadAccess<'_>,
        ) -> DomainResult<Option<Sbom>> {
            Ok(self.bom.then(|| Sbom {
                subject: None,
                components: Vec::new(),
            }))
        }
    }

    impl PayloadMaterialisation for Stores {
        fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
            (kind == ArtifactKind::PyWheel).then(|| {
                LayoutRule::new(
                    ShapeRule::Tree {
                        container: ArchiveContainer::Zip,
                        placement: PlacementRule::AtRoot,
                    },
                    EvidenceClasses::only(EvidenceClass::Installed),
                )
            })
        }
    }

    /// A composing format: an opaque laid-out constituent, a composition
    /// with no layout of its own, and no BOM — the OCI shape.
    pub(crate) struct Composes;

    impl FormatHandler for Composes {
        fn format_key(&self) -> &str {
            "oci"
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            Err(DomainError::Validation("a stand-in parses nothing".into()))
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_owned()
        }
        fn composite_format(&self) -> Option<&dyn CompositeFormat> {
            Some(self)
        }
        fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
            Some(self)
        }
    }

    impl CompositeFormat for Composes {
        fn composition_kind(&self) -> ArtifactKind {
            ArtifactKind::OciManifest
        }
        fn is_constituent_kind(&self, kind: ArtifactKind) -> bool {
            kind == ArtifactKind::OciBlob
        }
    }

    impl PayloadMaterialisation for Composes {
        fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
            (kind == ArtifactKind::OciBlob).then(|| {
                LayoutRule::new(
                    ShapeRule::Opaque,
                    EvidenceClasses::only(EvidenceClass::Installed),
                )
            })
        }
    }

    /// The registry the stand-in build links: the five protocols — every
    /// one but the composing format laid out and BOM-exposing — and each
    /// alias under the handler of the protocol it speaks, as the real
    /// registry holds it.
    pub(crate) fn handlers() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut handlers: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        handlers.insert("oci".to_owned(), Arc::new(Composes));
        for (protocol, aliases) in [
            ("maven", &["gradle"][..]),
            ("npm", &["yarn", "pnpm"][..]),
            ("pypi", &["poetry"][..]),
            ("cargo", &[][..]),
        ] {
            let handler: Arc<dyn FormatHandler> = Arc::new(Stores {
                key: protocol,
                laid_out: true,
                bom: true,
            });
            for key in std::iter::once(protocol).chain(aliases.iter().copied()) {
                handlers.insert(key.to_owned(), Arc::clone(&handler));
            }
        }
        handlers
    }

    /// The map the stand-in build joins to — the shape of the compiled-in
    /// one: the payload backend covers every registered format, the
    /// supplied-BOM backend every one but `oci`, and a format no handler
    /// serves (`conda`) is covered by nobody.
    pub(crate) fn coverage() -> Arc<ScanCoverage> {
        Arc::new(ScanCoverage::join(&[PAYLOAD, SUPPLIED_BOM], &handlers()))
    }
}

#[cfg(test)]
mod tests {
    use super::doubles::{coverage, handlers, Composes, Stores, PAYLOAD, SUPPLIED_BOM};
    use super::*;
    use hort_domain::types::CompositionRole;

    const PROTOCOLS: [&str; 5] = ["oci", "maven", "pypi", "npm", "cargo"];
    const ALIASES: [&str; 4] = ["gradle", "poetry", "yarn", "pnpm"];
    const UNSERVED: [&str; 5] = ["conda", "generic", "nuget", "", "OCI"];

    /// Pin the compiled-in scanner set. Adding (or removing) a scanner
    /// adapter is a deliberate capability change that this const and the
    /// apply-time validator pick up together; the pin documents that intent
    /// and fails loudly if the set drifts silently.
    #[test]
    fn known_backends_are_trivy_and_osv() {
        assert_eq!(KNOWN_SCAN_BACKENDS, &["trivy", "osv"]);
    }

    /// The map's backends are its claims, in the order they were supplied —
    /// a backend joined over nothing still appears, covering nothing.
    #[test]
    fn the_map_lists_every_claim_in_order() {
        let map = coverage();
        assert_eq!(map.backends().collect::<Vec<_>>(), ["trivy", "osv"]);
        let none = ScanCoverage::join(&[SUPPLIED_BOM, PAYLOAD], &HashMap::new());
        assert_eq!(none.backends().collect::<Vec<_>>(), ["osv", "trivy"]);
        for format in PROTOCOLS {
            assert!(!none.any_covers(format), "{format}");
        }
    }

    /// The payload backend covers a format by a laid-out row or by its
    /// composition; the supplied-BOM backend by any non-composition row,
    /// and only where the handler exposes a BOM.
    #[test]
    fn a_claim_covers_a_format_by_a_shape_it_stores_and_the_bom_half() {
        let laid_out_with_bom = Stores {
            key: "maven",
            laid_out: true,
            bom: true,
        };
        let bare = Stores {
            key: "conda",
            laid_out: false,
            bom: false,
        };
        let bom_only = Stores {
            key: "npm",
            laid_out: false,
            bom: true,
        };
        for (handler, payload, supplied_bom) in [
            (&laid_out_with_bom as &dyn FormatHandler, true, true),
            (&bare, false, false),
            (&bom_only, false, true),
            (&Composes, true, false),
        ] {
            let key = handler.format_key();
            assert_eq!(claim_covers(&PAYLOAD, handler), payload, "payload × {key}");
            assert_eq!(
                claim_covers(&SUPPLIED_BOM, handler),
                supplied_bom,
                "supplied BOM × {key}"
            );
        }
    }

    /// A claim that reads no shape a format stores does not cover it,
    /// whatever its basis — the BOM half is a further condition, never a
    /// substitute.
    #[test]
    fn the_bom_half_never_stands_in_for_a_row_the_claim_reads() {
        let reads_nothing = ScanBackendClaim {
            name: "none",
            evidence_basis: EvidenceBasis::SuppliedSbom,
            produces_verdict_for: |_: &RowShape| false,
        };
        let handler = Stores {
            key: "maven",
            laid_out: true,
            bom: true,
        };
        assert!(exposes_sbom(&handler));
        assert!(!claim_covers(&reads_nothing, &handler));
    }

    /// A format whose BOM is read out of its payload: exposed through the
    /// payload member alone, with no metadata path at all.
    struct BomInPayload;

    impl FormatHandler for BomInPayload {
        fn format_key(&self) -> &str {
            "cargo"
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> hort_domain::error::DomainResult<ArtifactCoords> {
            Err(hort_domain::error::DomainError::Validation(
                "a stand-in parses nothing".into(),
            ))
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_owned()
        }
        fn payload_sbom(&self) -> Option<&dyn hort_domain::ports::format_handler::PayloadSbom> {
            Some(self)
        }
    }

    impl hort_domain::ports::format_handler::PayloadSbom for BomInPayload {
        fn extract_sbom_from_payload(
            &self,
            _coords: &ArtifactCoords,
            _format_metadata: &serde_json::Value,
            _payload: PayloadAccess<'_>,
        ) -> hort_domain::error::DomainResult<
            hort_domain::ports::format_handler::PayloadSbomExtraction,
        > {
            Err(hort_domain::error::DomainError::Validation(
                "a stand-in reads no payload".into(),
            ))
        }
    }

    /// A BOM is exposed through the payload capability or the metadata
    /// path; a handler with neither exposes none. The payload route is
    /// answered from the capability alone — nothing is read to ask it.
    #[test]
    fn a_bom_is_exposed_by_either_route_and_a_bare_handler_has_none() {
        assert!(exposes_sbom(&BomInPayload));
        assert!(BomInPayload
            .payload_sbom()
            .expect("the payload route")
            .extract_sbom_from_payload(
                &ArtifactCoords {
                    name: "p".into(),
                    name_as_published: "p".into(),
                    version: None,
                    path: "p".into(),
                    format: protocol_format(&BomInPayload),
                    metadata: serde_json::Value::Null,
                },
                &serde_json::Value::Null,
                PayloadAccess::Bytes(&[]),
            )
            .is_err());
        assert!(BomInPayload.parse_download_path("p").is_err());
        assert_eq!(BomInPayload.normalize_name("p"), "p");
        assert!(exposes_sbom(&Stores {
            key: "npm",
            laid_out: false,
            bom: true,
        }));
        assert!(!exposes_sbom(&Stores {
            key: "conda",
            laid_out: false,
            bom: false,
        }));
        assert!(!exposes_sbom(&Composes));
    }

    /// The cell the map exists for: the supplied-BOM backend on the
    /// composing format. It has no SBOM source, so the pairing produces no
    /// verdict — while reading, in a policy, as a second scan authority.
    #[test]
    fn the_bom_backend_does_not_cover_the_composing_format_but_the_payload_one_does() {
        let map = coverage();
        assert!(!map.covers("osv", "oci"));
        assert!(map.covers("trivy", "oci"));
        assert_eq!(map.covering("oci"), vec!["trivy"]);
    }

    /// **The four aliases are covered exactly where their protocol is.** An
    /// alias is a registry key under its protocol's handler, so the join
    /// reads the same shapes and the same BOM there — which is what a map
    /// keyed by a written-out format list never did.
    #[test]
    fn every_alias_is_covered_exactly_where_its_protocol_is() {
        let map = coverage();
        let registry = handlers();
        for alias in ALIASES {
            let protocol = registry[alias].format_key();
            assert_ne!(alias, protocol);
            assert_eq!(map.covering(alias), map.covering(protocol), "{alias}");
            assert_eq!(map.covering(alias), vec!["trivy", "osv"], "{alias}");
            for backend in KNOWN_SCAN_BACKENDS {
                assert_eq!(
                    map.pairing(backend, alias),
                    ScanPairing::Covered,
                    "{backend} × {alias}"
                );
            }
        }
    }

    /// A backend the map was not joined over has no capability at all —
    /// not even for a format every real backend covers.
    #[test]
    fn an_unknown_backend_is_false_for_every_format() {
        let map = coverage();
        for format in PROTOCOLS.into_iter().chain(ALIASES) {
            assert!(!map.covers("grype", format));
            assert!(!map.covers("", format));
            assert!(!map.covers("TRIVY", format));
        }
    }

    /// A format no registered handler serves is kind `Other` for every
    /// artifact under it, so no backend has anything to read and no SBOM
    /// to consume — and an operator is offered no alternative.
    #[test]
    fn a_format_no_handler_serves_is_covered_by_nobody() {
        let map = coverage();
        for format in UNSERVED {
            assert!(!map.any_covers(format), "{format}");
            assert!(map.covering(format).is_empty(), "{format}");
            for backend in KNOWN_SCAN_BACKENDS {
                assert!(!map.covers(backend, format));
            }
        }
    }

    /// The alternatives an operator is offered are exactly the map's "yes"
    /// cells for that format, in the claims' own order — so the rendered
    /// list is stable and never suggests a backend that would be rejected
    /// in turn — and `any_covers` is their disjunction.
    #[test]
    fn covering_backends_are_the_yes_cells_in_claim_order() {
        let map = coverage();
        for format in PROTOCOLS.into_iter().chain(ALIASES).chain(UNSERVED) {
            let yes: Vec<&str> = map.backends().filter(|b| map.covers(b, format)).collect();
            assert_eq!(map.covering(format), yes, "{format}");
            assert_eq!(map.any_covers(format), !yes.is_empty(), "{format}");
        }
    }

    /// The pairing is the map's three answers: covered, mis-paired while
    /// another backend covers the format, and covered by nobody — and a
    /// backend the map does not know covers nothing.
    #[test]
    fn a_pairing_is_covered_inert_or_uncovered_by_the_map() {
        let map = coverage();
        assert_eq!(map.pairing("trivy", "maven"), ScanPairing::Covered);
        assert_eq!(map.pairing("osv", "maven"), ScanPairing::Covered);
        assert_eq!(map.pairing("osv", "gradle"), ScanPairing::Covered);
        assert_eq!(map.pairing("osv", "oci"), ScanPairing::Inert);
        assert_eq!(map.pairing("grype", "npm"), ScanPairing::Inert);
        assert_eq!(map.pairing("trivy", "conda"), ScanPairing::Uncovered);
    }

    /// Each pairing's abstention: only the inert pairing's can hold a row.
    #[test]
    fn each_pairing_records_the_abstention_its_reading_implies() {
        assert_eq!(ScanPairing::Covered.abstention(), None);
        assert_eq!(
            ScanPairing::Inert.abstention(),
            Some(NotAnalysable::NoAnalyzerMatched(
                NoAnalyzerCause::InertPairing
            ))
        );
        assert_eq!(
            ScanPairing::Uncovered.abstention(),
            Some(NotAnalysable::NotApplicable)
        );
    }

    /// The stand-in claims answer the shapes the way their leaf crates do:
    /// the composition is the payload backend's and never the BOM
    /// backend's; an unlaid-out row is the BOM backend's alone.
    #[test]
    fn the_stand_in_claims_read_the_shapes_their_leaf_crates_read() {
        let composition = RowShape::new(CompositionRole::Composition, None);
        let unclassified = RowShape::new(CompositionRole::Neither, None);
        assert!((PAYLOAD.produces_verdict_for)(&composition));
        assert!(!(PAYLOAD.produces_verdict_for)(&unclassified));
        assert!(!(SUPPLIED_BOM.produces_verdict_for)(&composition));
        assert!((SUPPLIED_BOM.produces_verdict_for)(&unclassified));
    }

    /// The stand-ins answer the members every handler must have, so a
    /// registry of them is a registry of handlers — none of which the map
    /// reads.
    #[test]
    fn the_stand_ins_answer_their_required_members() {
        let stores = Stores {
            key: "maven",
            laid_out: false,
            bom: false,
        };
        for handler in [&stores as &dyn FormatHandler, &Composes] {
            assert!(handler.parse_download_path("any/path").is_err());
            assert_eq!(handler.normalize_name("Name"), "Name");
        }
    }

    /// The map is a value: two joins over the same inputs are equal, and a
    /// clone is the map it was cloned from.
    #[test]
    fn the_map_is_a_comparable_value() {
        let map = coverage();
        assert_eq!(*map, (*map).clone());
        assert_eq!(*map, *coverage());
        assert!(format!("{map:?}").contains("trivy"));
    }
}
