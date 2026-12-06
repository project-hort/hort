//! Scanner capability map parity guard, and the cell table it rests on.
//!
//! The capability map has two kinds of reader, and they must never
//! disagree:
//!
//! - **The per-format record** in `hort_app::scanning` — read by the
//!   **apply-time linter** in `hort-server`, which constructs no scanner
//!   adapters and has nobody to ask, and by the **scan run**, which pairs
//!   each configured backend with the row's format through it
//!   (`hort_app::scanning::scan_pairing`) before spending an invocation.
//! - **Each backend's own claim**, per row shape
//!   (`ScannerPort::produces_verdict_for`), declared in the leaf crate its
//!   adapter consumes — read by the composite path for the composition,
//!   and the truth the record is built from.
//!
//! The record is only honest if it is the join of the claims over the
//! rows each format's handler stores — plus, for a backend that reads only
//! the supplied BOM, whether that handler exposes one. A policy accepted
//! because the record said "yes" while no row of the format is one the
//! backend reads is an inert pairing that passed the very gate built to
//! reject it, and the reverse rejects a pairing that would have worked.
//! Neither is visible from either side alone.
//!
//! This crate is the one place that constructs the real adapters **and**
//! the real format-handler registry, so it is the one place the two can
//! be compared — and the one place every `(backend, format, row)` cell can
//! be enumerated against the real code: [`CELLS`] states each cell's
//! outcome as it was before the port asked per row shape, and
//! [`every_cell_is_what_the_code_now_decides`] recomputes every one from
//! the handlers, the adapters and the orchestrator's own pairing.
//!
//! No database, no binary, no network: the claims are pure functions of
//! the row's shape, the handlers classify a path without I/O, and the one
//! adapter call this file makes — a scan of a row with no layout — answers
//! before any read, which [`NoStorage`] would turn into a failure.

#![allow(clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;

use hort_adapters_scanner_osv::{OsvScannerAdapter, OsvScannerConfig};
use hort_adapters_scanner_trivy::{TrivyAdapter, TrivyConfig};
use hort_app::scanning::{
    any_scan_backend_applies_to, scan_backend_applies_to, scan_pairing, ScanPairing,
    KNOWN_SCAN_BACKENDS,
};
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::error::DomainResult;
use hort_domain::ports::format_handler::{payload_layout_of, FormatHandler};
use hort_domain::ports::scanner::{
    EvidenceBasis, LayerRole, NotAnalysable, ScanAnalysis, ScanTarget, ScanUnit, ScannerPort,
};
use hort_domain::ports::storage::{PutResult, StoragePort};
use hort_domain::ports::BoxFuture;
use hort_domain::types::{
    ArtifactCoords, ArtifactKind, ByteRange, CompositionRole, ContentHash, PayloadAccess,
    PayloadLayout, RowShape,
};
use hort_formats::test_support::artifact_row_at;
use hort_worker::composition::compiled_in_format_handlers;
use tokio::io::AsyncRead;

/// A `StoragePort` that refuses every call.
///
/// The Trivy adapter needs one to be constructed, and nothing this file
/// asks may reach it: a claim that depended on a CAS read could not be
/// given by the apply path at all, and a row with no layout is answered
/// before any read. Panicking rather than stubbing makes either a test
/// failure instead of a silent dependency.
struct NoStorage;

impl StoragePort for NoStorage {
    fn put(&self, _s: Box<dyn AsyncRead + Send + Unpin>) -> BoxFuture<'_, DomainResult<PutResult>> {
        Box::pin(async { unreachable!("the capability map reads no bytes") })
    }
    fn get(
        &self,
        _h: &ContentHash,
    ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
        Box::pin(async { unreachable!("the capability map reads no bytes") })
    }
    fn get_range(
        &self,
        _h: &ContentHash,
        _r: ByteRange,
    ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
        Box::pin(async { unreachable!("the capability map reads no bytes") })
    }
    fn exists(&self, _h: &ContentHash) -> BoxFuture<'_, DomainResult<bool>> {
        Box::pin(async { unreachable!("the capability map reads no bytes") })
    }
    fn size_of(&self, _h: &ContentHash) -> BoxFuture<'_, DomainResult<u64>> {
        Box::pin(async { unreachable!("the capability map reads no bytes") })
    }
}

/// The real adapters, constructed the way the worker constructs them
/// minus the operator-tunable knobs — no health check, no binary, no
/// storage round-trip — in [`KNOWN_SCAN_BACKENDS`] order.
fn adapters() -> Vec<Arc<dyn ScannerPort>> {
    vec![
        Arc::new(TrivyAdapter::new(
            TrivyConfig::default(),
            Arc::new(NoStorage),
        )),
        Arc::new(OsvScannerAdapter::new(OsvScannerConfig::default())),
    ]
}

/// Whether `handler` exposes an SBOM the scan orchestrator can hand to a
/// backend, asked exactly the way
/// `ScanOrchestrationUseCase::try_extract_sbom` asks it: the payload
/// capability first, then the metadata path.
///
/// The metadata call is made with a representative coordinate set and a
/// null metadata document — the shape a proxied pull that never landed
/// a parsed manifest produces. A handler that yields an SBOM even there
/// is SBOM-capable; one that yields `None` has no SBOM source at all,
/// which is the fact the `osv` row of the map is made of.
fn handler_is_sbom_capable(handler: &dyn FormatHandler, coords: &ArtifactCoords) -> bool {
    if handler.payload_sbom().is_some() {
        return true;
    }
    matches!(
        handler.extract_sbom(coords, &serde_json::Value::Null, PayloadAccess::Bytes(&[])),
        Ok(Some(_))
    )
}

/// Each registered handler once, under its own key.
///
/// The registry also holds a handler under every alias it lists
/// (`FormatHandler::alias_formats`); those entries are the same handler
/// under a declared format the capability map does not key, and
/// [`an_alias_resolves_its_protocol_s_handler_but_no_backend_reaches_it`]
/// states what they get.
fn own_keys(
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
) -> Vec<(&str, &Arc<dyn FormatHandler>)> {
    handlers
        .iter()
        .filter(|(key, handler)| key.as_str() == handler.format_key())
        .map(|(key, handler)| (key.as_str(), handler))
        .collect()
}

fn sample_coords() -> ArtifactCoords {
    ArtifactCoords {
        name: "evidence".to_string(),
        name_as_published: "evidence".to_string(),
        version: Some("1.0.0".to_string()),
        path: "evidence/1.0.0/evidence-1.0.0".to_string(),
        format: RepositoryFormat::Npm,
        metadata: serde_json::Value::Null,
    }
}

// ---------------------------------------------------------------------------
// The cell table
// ---------------------------------------------------------------------------

/// How a row reaches a backend.
#[derive(Debug, Clone, Copy)]
enum Unit {
    /// The row's own stored bytes, under the layer role hort's manifests
    /// give it — the per-row gate in the scan run's backend loop.
    Blob(LayerRole),
    /// The composition the row names, assembled — the composite path's
    /// one gate. Reached only by the composition.
    Composite,
}

/// The ordinary case: a row no manifest says anything about.
const BLOB: Unit = Unit::Blob(LayerRole::Unknown);

/// One row of the cross-product: a stored path under a declared format.
#[derive(Debug, Clone, Copy)]
struct Row {
    format: &'static str,
    path: &'static str,
    unit: Unit,
}

/// What one backend does with one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Invoked; the backend's answer for the row is the run's — a
    /// verdict, or an abstention the row itself decides.
    Invoked,
    /// Invoked on a row with no declared layout, and the adapter answers
    /// "not applicable" before any read: an invocation spent on an answer
    /// known in advance.
    InvokedNoSurface,
    /// Not invoked; recorded as not applicable, which holds nothing.
    NotApplicable,
    /// Not invoked; an inert-pairing abstention, which holds the row
    /// exactly when `holds`.
    Inert { holds: bool },
    /// Not asked to assess the composition.
    NotAsked,
}

use Outcome::{Inert, Invoked, InvokedNoSurface, NotApplicable, NotAsked};

const fn row(format: &'static str, path: &'static str) -> Row {
    Row {
        format,
        path,
        unit: BLOB,
    }
}

const MAVEN_JAR: &str = "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar";
const MAVEN_POM: &str = "org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom";
const MAVEN_SIDECAR: &str = "com/example/lib/1.0.0/lib-1.0.0.jar.sha1";
const NPM_TARBALL: &str = "lodash/-/lodash-4.17.21.tgz";
const NPM_OTHER: &str = "lodash/index.json";
const CARGO_CRATE: &str = "crates/tokio/1.35.1/tokio-1.35.1.crate";
const CARGO_OTHER: &str = "crates/tokio/1.35.1/index.json";
const PY_WHEEL: &str = "simple/urllib3/urllib3-1.26.4-py2.py3-none-any.whl";
const PY_SDIST: &str = "simple/urllib3/urllib3-1.26.4.tar.gz";
const PY_LEGACY_ZIP: &str = "simple/legacy/legacy-1.0.zip";
const OCI_BLOB: &str =
    "blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OCI_MANIFEST: &str =
    "manifests/sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Every `(format, row)` the scan run can be handed, with what each backend
/// (`[trivy, osv]`) does with it **before** the port asked per row shape —
/// the adapters answering per format — which is also what it does now:
/// [`every_cell_is_what_the_code_now_decides`] recomputes every cell from
/// the code. No cell moved.
///
/// The rows: each shape every compiled-in handler classifies under its own
/// key, including the row it classifies as `Other`; the same paths under
/// each alias, which resolve the protocol's handler; one format no handler
/// serves; and the two OCI rows the row's shape alone does not tell apart
/// from another — a blob the manifests say is not an image layer, and the
/// manifest's composition, reached through the composite path.
///
/// `oci` × `manifests/v1.2.3` is a row the OCI handler classifies but
/// never produces — its identities are digest-addressed. It is kept
/// because the pairing's answer for it is defined whether or not the row
/// can occur, and it is the one `Neither` row of the inert pairing.
#[rustfmt::skip]
const CELLS: &[(Row, [Outcome; 2])] = &[
    // maven: a Java archive, a POM, a checksum sidecar.
    (row("maven", MAVEN_JAR), [Invoked, Invoked]),
    (row("maven", MAVEN_POM), [Invoked, Invoked]),
    (row("maven", MAVEN_SIDECAR), [InvokedNoSurface, Invoked]),
    // npm: a tarball, and a row that is not one.
    (row("npm", NPM_TARBALL), [Invoked, Invoked]),
    (row("npm", NPM_OTHER), [InvokedNoSurface, Invoked]),
    // cargo: a `.crate`, and a row that is not one.
    (row("cargo", CARGO_CRATE), [Invoked, Invoked]),
    (row("cargo", CARGO_OTHER), [InvokedNoSurface, Invoked]),
    // pypi: a wheel, an sdist, a long-tail container nothing extracts.
    (row("pypi", PY_WHEEL), [Invoked, Invoked]),
    (row("pypi", PY_SDIST), [Invoked, Invoked]),
    (row("pypi", PY_LEGACY_ZIP), [InvokedNoSurface, Invoked]),
    // oci: the only inert-pairing cells, and their gating follows the
    // role — a layer does not hold, the manifest does. Reached only by a
    // policy pairing `osv` with an OCI repository that apply-time
    // validation did not reject; the run's gate is the defence in depth
    // these cells pin.
    (row("oci", OCI_BLOB), [Invoked, Inert { holds: false }]),
    (Row { format: "oci", path: OCI_BLOB, unit: Unit::Blob(LayerRole::NotAnImageLayer) },
        [Invoked, Inert { holds: false }]),
    (row("oci", OCI_MANIFEST), [InvokedNoSurface, Inert { holds: true }]),
    (Row { format: "oci", path: OCI_MANIFEST, unit: Unit::Composite }, [Invoked, NotAsked]),
    (row("oci", "manifests/v1.2.3"), [InvokedNoSurface, Inert { holds: true }]),
    // The aliases: the handler resolves and its rows have shapes both
    // backends claim, but the pairing is keyed by the declared format and
    // covers no alias, so both abstain and the row is released.
    (row("gradle", MAVEN_JAR), [NotApplicable, NotApplicable]),
    (row("gradle", MAVEN_POM), [NotApplicable, NotApplicable]),
    (row("gradle", MAVEN_SIDECAR), [NotApplicable, NotApplicable]),
    (row("yarn", NPM_TARBALL), [NotApplicable, NotApplicable]),
    (row("yarn", NPM_OTHER), [NotApplicable, NotApplicable]),
    (row("pnpm", NPM_TARBALL), [NotApplicable, NotApplicable]),
    (row("pnpm", NPM_OTHER), [NotApplicable, NotApplicable]),
    (row("poetry", PY_WHEEL), [NotApplicable, NotApplicable]),
    (row("poetry", PY_SDIST), [NotApplicable, NotApplicable]),
    (row("poetry", PY_LEGACY_ZIP), [NotApplicable, NotApplicable]),
    // A format no handler serves.
    (row("conda", "pkgs/main/noarch/thing-1.0-0.tar.bz2"), [NotApplicable, NotApplicable]),
];

/// A row as the scan run resolves it: through the handler registered
/// under its declared format, or — with none registered — as a row of no
/// shape, no role and no layout.
struct Resolved {
    kind: ArtifactKind,
    layout: Option<PayloadLayout>,
    shape: RowShape,
}

fn resolve(handlers: &HashMap<String, Arc<dyn FormatHandler>>, row: &Row) -> Resolved {
    let artifact = artifact_row_at(row.path);
    let Some(handler) = handlers.get(row.format) else {
        return Resolved {
            kind: ArtifactKind::Other,
            layout: None,
            shape: RowShape::new(CompositionRole::Neither, None),
        };
    };
    let kind = handler.scan_kind(&artifact);
    let layout = payload_layout_of(handler.as_ref(), kind, &artifact);
    let role = CompositionRole::of(handler.as_ref(), kind);
    Resolved {
        kind,
        shape: RowShape::new(role, layout.as_ref()),
        layout,
    }
}

/// What the code now does with `adapter` for `row`: the composite path's
/// one question, or the scan run's pairing and what an invocation answers.
fn outcome_now(adapter: &dyn ScannerPort, row: &Row, resolved: &Resolved) -> Outcome {
    if let Unit::Composite = row.unit {
        let composition = RowShape::new(CompositionRole::Composition, None);
        return if adapter.produces_verdict_for(&composition) {
            Invoked
        } else {
            NotAsked
        };
    }
    match scan_pairing(adapter.name(), row.format).abstention() {
        None if resolved.layout.is_none()
            && adapter.evidence_basis() == EvidenceBasis::MaterialisedPayload =>
        {
            InvokedNoSurface
        }
        None => Invoked,
        Some(NotAnalysable::NotApplicable) => NotApplicable,
        Some(why) => Inert {
            holds: why.gates_release(resolved.shape.role),
        },
    }
}

/// **The table is the code's.** Every cell is recomputed from the
/// registered handlers, the real adapters and the orchestrator's own
/// pairing, and must equal the before state the table records — so the
/// table cannot describe a state the code does not have, and a cell that
/// moves is a change this test has to move with.
#[test]
fn every_cell_is_what_the_code_now_decides() {
    let handlers = compiled_in_format_handlers();
    let adapters = adapters();
    let names: Vec<&str> = adapters.iter().map(|a| a.name()).collect();
    assert_eq!(
        names, KNOWN_SCAN_BACKENDS,
        "one column per compiled-in backend, in order"
    );

    let mut cells = 0usize;
    for (row, expected) in CELLS {
        let resolved = resolve(&handlers, row);
        for (adapter, expected) in adapters.iter().zip(expected) {
            assert_eq!(
                outcome_now(adapter.as_ref(), row, &resolved),
                *expected,
                "{} × {} {} ({}, {:?})",
                adapter.name(),
                row.format,
                row.path,
                resolved.kind,
                row.unit
            );
            cells += 1;
        }
    }
    assert_eq!(cells, 52, "26 rows × 2 backends");
}

/// **"Invoked for no surface" is measured, not assumed.** Every cell the
/// table says spent an invocation on a row with no layout is run through
/// the real adapter, against storage that fails on any read: the answer
/// is "not applicable", before any byte is read — the answer the run now
/// records without the invocation. And the blob the manifests say is no
/// image layer: a shape the backend claims, and a row it still answers
/// "not applicable" for, because the claim is about the shape and the
/// row's role refines it.
#[tokio::test]
async fn a_row_with_no_layout_is_answered_not_applicable_before_any_read() {
    let handlers = compiled_in_format_handlers();
    let trivy = &adapters()[0];
    let hash: ContentHash = "c".repeat(64).parse().expect("64 hex chars");
    let mut measured = 0usize;
    for (row, outcomes) in CELLS {
        let Unit::Blob(layer_role) = row.unit else {
            continue;
        };
        let no_surface = outcomes[0] == InvokedNoSurface;
        let not_a_layer = layer_role == LayerRole::NotAnImageLayer;
        if !no_surface && !not_a_layer {
            continue;
        }
        let resolved = resolve(&handlers, row);
        let coords = ArtifactCoords {
            path: row.path.to_string(),
            ..sample_coords()
        };
        let target = ScanTarget {
            unit: ScanUnit::Blob(&hash),
            format: row.format,
            coords: &coords,
            kind: resolved.kind,
            layout: resolved.layout.as_ref(),
            layer_role,
        };
        assert_eq!(
            trivy
                .scan(&target, None)
                .await
                .expect("answered without a read"),
            ScanAnalysis::NothingAnalysable(NotAnalysable::NotApplicable),
            "trivy × {} {}",
            row.format,
            row.path
        );
        measured += 1;
    }
    assert_eq!(
        measured, 7,
        "six rows with no layout, one blob that is not a layer"
    );
}

// ---------------------------------------------------------------------------
// The static record is the join of the claims
// ---------------------------------------------------------------------------

/// Whether `adapter` covers `format` by its own claims: a row of the
/// format the table holds is one it produces a verdict for — and, for a
/// backend that reads only the supplied BOM, the format's handler exposes
/// one, because the BOM is a fact about the format that no row shape
/// carries.
fn covers_by_its_claims(
    adapter: &dyn ScannerPort,
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
    format: &str,
) -> bool {
    let claims_a_row = CELLS
        .iter()
        .filter(|(row, _)| row.format == format && matches!(row.unit, Unit::Blob(_)))
        .any(|(row, _)| adapter.produces_verdict_for(&resolve(handlers, row).shape));
    let format_half = match adapter.evidence_basis() {
        EvidenceBasis::MaterialisedPayload => true,
        EvidenceBasis::SuppliedSbom => handlers
            .get(format)
            .is_some_and(|handler| handler_is_sbom_capable(handler.as_ref(), &sample_coords())),
    };
    claims_a_row && format_half
}

/// The guard itself: for every registered handler key × every known
/// backend, the static record says exactly what the backend's own claims
/// say over that format's rows.
#[test]
fn the_static_record_is_the_join_of_every_adapters_own_claims() {
    let handlers = compiled_in_format_handlers();
    let adapters = adapters();
    assert_eq!(
        adapters.len(),
        KNOWN_SCAN_BACKENDS.len(),
        "every compiled-in backend must be represented in this guard"
    );

    let mut checked = 0usize;
    for adapter in &adapters {
        let backend = adapter.name();
        for (key, _) in own_keys(&handlers) {
            assert!(
                CELLS.iter().any(|(row, _)| row.format == key),
                "{key} has no rows in the cell table"
            );
            assert_eq!(
                covers_by_its_claims(adapter.as_ref(), &handlers, key),
                scan_backend_applies_to(backend, key),
                "capability map disagreement on {backend} × {key}: the apply-time linter \
                 and the run's pairing read the static record, the run's row gate reads the \
                 adapter's claim, and they must never disagree"
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked,
        own_keys(&handlers).len() * KNOWN_SCAN_BACKENDS.len(),
        "every cell must be compared"
    );
}

/// Per compiled-in format, the payload backend's join is the plain rule
/// "the handler declares a layout" — because no compiled-in format
/// declares a layout Trivy does not read. A format that did would be
/// covered under the plain rule while every row of it failed closed; this
/// is where that would first show.
#[test]
fn no_compiled_in_format_declares_only_layouts_the_payload_backend_cannot_read() {
    let handlers = compiled_in_format_handlers();
    let trivy = &adapters()[0];
    for (key, handler) in own_keys(&handlers) {
        assert_eq!(
            covers_by_its_claims(trivy.as_ref(), &handlers, key),
            handler.payload_materialisation().is_some(),
            "{key}"
        );
    }
}

/// The `osv` row is not a list someone maintains — it *is* the set of
/// formats whose handler exposes an SBOM, because that is the only
/// input this backend has. A handler gaining or losing an SBOM source
/// must move the row with it. Asked of each handler under its own key.
#[test]
fn the_osv_row_is_exactly_the_sbom_capable_handlers() {
    let handlers = compiled_in_format_handlers();
    let osv = &adapters()[1];
    assert_eq!(osv.evidence_basis(), EvidenceBasis::SuppliedSbom);
    let coords = sample_coords();

    let mut sbom_capable: Vec<&str> = Vec::new();
    for (key, handler) in own_keys(&handlers) {
        let capable = handler_is_sbom_capable(handler.as_ref(), &coords);
        assert_eq!(
            covers_by_its_claims(osv.as_ref(), &handlers, key),
            capable,
            "osv × {key}: this backend reads only the SBOM, so its coverage is exactly \
             the formats whose handler exposes one"
        );
        assert_eq!(scan_backend_applies_to("osv", key), capable);
        if capable {
            sbom_capable.push(key);
        }
    }
    sbom_capable.sort_unstable();
    assert_eq!(
        sbom_capable,
        ["cargo", "maven", "npm", "pypi"],
        "the SBOM-capable set moved; the osv row and the static record must move with it"
    );
}

/// OCI is the cell the map exists to close: it has no SBOM source, so
/// `osv` on an OCI repository analyses nothing while reading, in a
/// policy, as a second scan authority. Trivy does cover it, so the
/// format is not uncovered — it is the *pairing* that is inert.
#[test]
fn oci_is_covered_by_trivy_alone_and_the_handler_confirms_it_has_no_sbom() {
    let handlers = compiled_in_format_handlers();
    let oci = handlers.get("oci").expect("oci handler is registered");
    let coords = sample_coords();

    assert!(
        !handler_is_sbom_capable(oci.as_ref(), &coords),
        "the OCI handler must expose no SBOM — the osv × oci cell rests on it"
    );
    assert!(!scan_backend_applies_to("osv", "oci"));
    assert!(scan_backend_applies_to("trivy", "oci"));
    assert!(any_scan_backend_applies_to("oci"));
}

/// The static record must not claim coverage for a format no handler
/// serves, and the claims agree: with no handler a row has no layout for
/// the payload backend to read and no BOM for the supplied-BOM one.
#[test]
fn no_backend_claims_a_format_outside_the_handler_registry() {
    let handlers = compiled_in_format_handlers();
    for format in ["conda", "bower", "generic", "nuget", "debian", ""] {
        assert!(
            !handlers.contains_key(format),
            "{format} unexpectedly has a handler; this guard's premise is stale"
        );
        assert!(!any_scan_backend_applies_to(format), "{format}");
        let shape = resolve(&handlers, &row(format, "anything/at/all")).shape;
        assert_eq!(shape, RowShape::new(CompositionRole::Neither, None));
        for adapter in &adapters() {
            assert_eq!(
                scan_pairing(adapter.name(), format),
                ScanPairing::Uncovered,
                "{} × {format}",
                adapter.name()
            );
        }
        // The payload backend reads no row without a layout; the
        // supplied-BOM backend's format half needs a handler to expose a
        // BOM, and there is none.
        assert!(!adapters()[0].produces_verdict_for(&shape), "{format}");
    }
}

/// Every registered handler's own format is covered by at least one
/// backend.
///
/// Not a tautology: a format whose handler ships without an SBOM source
/// and whose rows Trivy cannot read would be a format Hort ingests and can
/// never scan — worth failing the build over, because the honest fix is
/// either a scanner that covers it or an explicit scanning waiver, not
/// silence.
#[test]
fn every_registered_handler_format_has_at_least_one_backend() {
    let handlers = compiled_in_format_handlers();
    for (key, _) in own_keys(&handlers) {
        assert!(
            any_scan_backend_applies_to(key),
            "{key} is served by a handler but by no scanner backend"
        );
    }
}

/// An alias resolves its protocol's handler, and that handler's rows
/// have shapes each backend claims — a `gradle` jar is the same shape a
/// `maven` jar is. But the pairing is keyed by the repository's declared
/// format and names no alias, so on a `gradle`, `yarn`, `pnpm` or
/// `poetry` repository every backend abstains as not applicable, and the
/// apply-time linter names the format as one no backend covers, with the
/// scanning waiver as its remedy, rather than leaving it silent.
///
/// This is the state as it stands, pinned so that widening the pairing to
/// an alias is a change this test has to move with.
#[test]
fn an_alias_resolves_its_protocol_s_handler_but_no_backend_reaches_it() {
    let handlers = compiled_in_format_handlers();
    let adapters = adapters();
    let mut aliases: Vec<&str> = Vec::new();
    for (key, handler) in &handlers {
        if key.as_str() == handler.format_key() {
            continue;
        }
        aliases.push(key);
        assert!(
            any_scan_backend_applies_to(handler.format_key()),
            "{key}'s handler `{}` is itself covered",
            handler.format_key()
        );
        assert!(!any_scan_backend_applies_to(key), "{key}");
        for adapter in &adapters {
            assert!(
                covers_by_its_claims(adapter.as_ref(), &handlers, key),
                "{} claims {key}'s rows by their shape",
                adapter.name()
            );
            assert!(!scan_backend_applies_to(adapter.name(), key), "{key}");
        }
    }
    aliases.sort_unstable();
    assert_eq!(aliases, ["gradle", "pnpm", "poetry", "yarn"]);
}
