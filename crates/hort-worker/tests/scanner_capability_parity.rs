//! Scanner capability map parity guard, and the cell table it rests on.
//!
//! The capability map has two kinds of reader, and they must never
//! disagree:
//!
//! - **The map** ([`ScanCoverage`]) — read by the **apply-time linter** in
//!   `hort-server`, which constructs no scanner adapters and has nobody to
//!   ask, and by the **scan run**, which pairs each configured backend with
//!   the row's format through it ([`ScanCoverage::pairing`]) before
//!   spending an invocation. It is no longer a record anyone maintains:
//!   each composition root joins the build's backend claims (the leaf
//!   claim crates' `CLAIM`s) with the shapes each registered format can
//!   store, and hands the result in as a required constructor argument.
//! - **Each backend's adapter**, per row shape
//!   (`ScannerPort::produces_verdict_for`) — read by the composite path
//!   for the composition, and by the run when the backend is invoked.
//!
//! The adapters return their leaf crate's claim, so the two answer from one
//! declaration. What this file still guards is everything around it: that
//! the claims the worker joins *are* the adapters' answers; that the join
//! over the shapes a format can store, derived with no row in hand, is the
//! join over the rows the format really stores; and the whole
//! `(backend, format, row)` cross-product, which this crate is the one
//! place able to enumerate against the real code — it constructs the real
//! adapters **and** the real format-handler registry.
//!
//! [`CELLS`] states each cell's outcome **before** the map was joined over
//! registry keys — when it was two lists of protocol names — and **now**;
//! [`every_cell_is_what_the_code_decides_before_and_now`] recomputes both
//! columns from the handlers, the adapters and the orchestrator's own
//! pairing. The before column is reproduced by the same join over the
//! protocols' own keys, which is exactly what the lists held: the guard
//! this file used to carry pinned them equal to it.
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
use hort_app::scanning::{exposes_sbom, ScanCoverage, ScanPairing, KNOWN_SCAN_BACKENDS};
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::error::DomainResult;
use hort_domain::ports::format_handler::{payload_layout_of, FormatHandler};
use hort_domain::ports::scanner::{
    EvidenceBasis, LayerRole, NotAnalysable, ScanAnalysis, ScanTarget, ScanUnit, ScannerPort,
};
use hort_domain::ports::storage::{PutResult, StoragePort};
use hort_domain::ports::BoxFuture;
use hort_domain::types::{
    ArtifactCoords, ArtifactKind, ByteRange, CompositionRole, ContentHash, PayloadLayout, RowShape,
};
use hort_formats::test_support::artifact_row_at;
use hort_worker::composition::{compiled_in_format_handlers, scan_backend_claims, scan_coverage};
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

/// Each registered handler once, under its own key.
///
/// The registry also holds a handler under every alias it lists
/// (`FormatHandler::alias_formats`); those entries are the same handler
/// under a declared format, which the map now joins like any other key —
/// [`every_alias_is_covered_where_its_protocol_is_and_was_covered_by_nobody`]
/// states what that changed.
fn own_keys(
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
) -> Vec<(&str, &Arc<dyn FormatHandler>)> {
    handlers
        .iter()
        .filter(|(key, handler)| key.as_str() == handler.format_key())
        .map(|(key, handler)| (key.as_str(), handler))
        .collect()
}

/// The map as it was before it was joined over registry keys: the same
/// join over each protocol's own key alone, which is what the two lists
/// of protocol names held — the guard this file used to carry asserted
/// them equal to exactly this, cell by cell.
fn map_before(handlers: &HashMap<String, Arc<dyn FormatHandler>>) -> ScanCoverage {
    let protocols: HashMap<String, Arc<dyn FormatHandler>> = own_keys(handlers)
        .into_iter()
        .map(|(key, handler)| (key.to_owned(), Arc::clone(handler)))
        .collect();
    ScanCoverage::join(&scan_backend_claims(), &protocols)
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

/// One cell pair: what each backend (`[trivy, osv]`) does with the row.
type Backends = [Outcome; 2];

/// Every `(format, row)` the scan run can be handed, with what each backend
/// (`[trivy, osv]`) does with it **before** the map was joined over
/// registry keys and **now**. [`every_cell_is_what_the_code_decides_before_and_now`]
/// recomputes both columns from the code.
///
/// Twenty cells moved, all of them alias rows: an alias resolves its
/// protocol's handler, so its rows are the shapes its protocol's rows are,
/// and the map that is joined over its key now covers it where it covers
/// the protocol. Each moved cell went from "not applicable, released
/// unread" to the protocol's own outcome for that row. No other cell
/// moved.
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
const CELLS: &[(Row, Backends, Backends)] = &[
    // maven: a Java archive, a POM, a checksum sidecar.
    (row("maven", MAVEN_JAR), [Invoked, Invoked], [Invoked, Invoked]),
    (row("maven", MAVEN_POM), [Invoked, Invoked], [Invoked, Invoked]),
    (row("maven", MAVEN_SIDECAR), [InvokedNoSurface, Invoked], [InvokedNoSurface, Invoked]),
    // npm: a tarball, and a row that is not one.
    (row("npm", NPM_TARBALL), [Invoked, Invoked], [Invoked, Invoked]),
    (row("npm", NPM_OTHER), [InvokedNoSurface, Invoked], [InvokedNoSurface, Invoked]),
    // cargo: a `.crate`, and a row that is not one.
    (row("cargo", CARGO_CRATE), [Invoked, Invoked], [Invoked, Invoked]),
    (row("cargo", CARGO_OTHER), [InvokedNoSurface, Invoked], [InvokedNoSurface, Invoked]),
    // pypi: a wheel, an sdist, a long-tail container nothing extracts.
    (row("pypi", PY_WHEEL), [Invoked, Invoked], [Invoked, Invoked]),
    (row("pypi", PY_SDIST), [Invoked, Invoked], [Invoked, Invoked]),
    (row("pypi", PY_LEGACY_ZIP), [InvokedNoSurface, Invoked], [InvokedNoSurface, Invoked]),
    // oci: the only inert-pairing cells, and their gating follows the
    // role — a layer does not hold, the manifest does. Reached only by a
    // policy pairing `osv` with an OCI repository that apply-time
    // validation did not reject; the run's gate is the defence in depth
    // these cells pin.
    (row("oci", OCI_BLOB), [Invoked, Inert { holds: false }], [Invoked, Inert { holds: false }]),
    (Row { format: "oci", path: OCI_BLOB, unit: Unit::Blob(LayerRole::NotAnImageLayer) },
        [Invoked, Inert { holds: false }], [Invoked, Inert { holds: false }]),
    (row("oci", OCI_MANIFEST),
        [InvokedNoSurface, Inert { holds: true }], [InvokedNoSurface, Inert { holds: true }]),
    (Row { format: "oci", path: OCI_MANIFEST, unit: Unit::Composite },
        [Invoked, NotAsked], [Invoked, NotAsked]),
    (row("oci", "manifests/v1.2.3"),
        [InvokedNoSurface, Inert { holds: true }], [InvokedNoSurface, Inert { holds: true }]),
    // The aliases: the handler resolves and its rows have shapes both
    // backends claim. Before, the map named no alias, so both abstained
    // and the row was released unread; now each is its protocol's row.
    (row("gradle", MAVEN_JAR), [NotApplicable, NotApplicable], [Invoked, Invoked]),
    (row("gradle", MAVEN_POM), [NotApplicable, NotApplicable], [Invoked, Invoked]),
    (row("gradle", MAVEN_SIDECAR), [NotApplicable, NotApplicable], [InvokedNoSurface, Invoked]),
    (row("yarn", NPM_TARBALL), [NotApplicable, NotApplicable], [Invoked, Invoked]),
    (row("yarn", NPM_OTHER), [NotApplicable, NotApplicable], [InvokedNoSurface, Invoked]),
    (row("pnpm", NPM_TARBALL), [NotApplicable, NotApplicable], [Invoked, Invoked]),
    (row("pnpm", NPM_OTHER), [NotApplicable, NotApplicable], [InvokedNoSurface, Invoked]),
    (row("poetry", PY_WHEEL), [NotApplicable, NotApplicable], [Invoked, Invoked]),
    (row("poetry", PY_SDIST), [NotApplicable, NotApplicable], [Invoked, Invoked]),
    (row("poetry", PY_LEGACY_ZIP), [NotApplicable, NotApplicable], [InvokedNoSurface, Invoked]),
    // A format no handler serves.
    (row("conda", "pkgs/main/noarch/thing-1.0-0.tar.bz2"),
        [NotApplicable, NotApplicable], [NotApplicable, NotApplicable]),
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

/// What the code does with `adapter` for `row` under `map`: the composite
/// path's one question, or the scan run's pairing and what an invocation
/// answers.
fn outcome_under(
    map: &ScanCoverage,
    adapter: &dyn ScannerPort,
    row: &Row,
    resolved: &Resolved,
) -> Outcome {
    if let Unit::Composite = row.unit {
        let composition = RowShape::new(CompositionRole::Composition, None);
        return if adapter.produces_verdict_for(&composition) {
            Invoked
        } else {
            NotAsked
        };
    }
    match map.pairing(adapter.name(), row.format).abstention() {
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

/// **The table is the code's, in both columns.** Every cell is recomputed
/// from the registered handlers, the real adapters and the orchestrator's
/// own pairing — under the map the worker builds now, and under the map
/// joined over the protocols' own keys — and must equal what the table
/// records. So the table cannot describe a state the code does not have,
/// and a cell that moves is a change this test has to move with. The
/// moved cells are counted: exactly the twenty alias-row cells.
#[test]
fn every_cell_is_what_the_code_decides_before_and_now() {
    let handlers = compiled_in_format_handlers();
    let adapters = adapters();
    let names: Vec<&str> = adapters.iter().map(|a| a.name()).collect();
    assert_eq!(
        names, KNOWN_SCAN_BACKENDS,
        "one column per compiled-in backend, in order"
    );
    let now = scan_coverage(&handlers);
    let before = map_before(&handlers);

    let mut cells = 0usize;
    let mut moved: Vec<String> = Vec::new();
    for (row, was, is) in CELLS {
        let resolved = resolve(&handlers, row);
        for ((adapter, was), is) in adapters.iter().zip(was).zip(is) {
            let at = format!(
                "{} × {} {} ({}, {:?})",
                adapter.name(),
                row.format,
                row.path,
                resolved.kind,
                row.unit
            );
            assert_eq!(
                outcome_under(&before, adapter.as_ref(), row, &resolved),
                *was,
                "before: {at}"
            );
            assert_eq!(
                outcome_under(&now, adapter.as_ref(), row, &resolved),
                *is,
                "now: {at}"
            );
            if was != is {
                moved.push(format!("{} × {}", adapter.name(), row.format));
            }
            cells += 1;
        }
    }
    assert_eq!(cells, 52, "26 rows × 2 backends");
    assert_eq!(moved.len(), 20, "ten alias rows × two backends: {moved:?}");
    let aliases = ["gradle", "yarn", "pnpm", "poetry"];
    assert!(
        moved
            .iter()
            .all(|cell| aliases.iter().any(|a| cell.ends_with(&format!("× {a}")))),
        "only alias rows moved: {moved:?}"
    );
}

/// **"Invoked for no surface" is measured, not assumed.** Every cell the
/// table says now spends an invocation on a row with no layout is run
/// through the real adapter, against storage that fails on any read: the
/// answer is "not applicable", before any byte is read — the four alias
/// rows the join newly reaches among them. And the blob the manifests say
/// is no image layer: a shape the backend claims, and a row it still
/// answers "not applicable" for, because the claim is about the shape and
/// the row's role refines it.
#[tokio::test]
async fn a_row_with_no_layout_is_answered_not_applicable_before_any_read() {
    let handlers = compiled_in_format_handlers();
    let trivy = &adapters()[0];
    let hash: ContentHash = "c".repeat(64).parse().expect("64 hex chars");
    let mut measured = 0usize;
    for (row, _, now) in CELLS {
        let Unit::Blob(layer_role) = row.unit else {
            continue;
        };
        let no_surface = now[0] == InvokedNoSurface;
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
        measured, 11,
        "six protocol rows and four alias rows with no layout, one blob that is not a layer"
    );
}

// ---------------------------------------------------------------------------
// The injected join is the join of the adapters' own claims
// ---------------------------------------------------------------------------

/// Whether `adapter` covers `format` by its own answers over the rows the
/// table holds for the format: a row of it is one the adapter produces a
/// verdict for — and, for a backend that reads only the supplied BOM, the
/// format's handler exposes one, because the BOM is a fact about the format
/// that no row shape carries.
///
/// Computed from the real adapter and real stored rows, independently of
/// the map: the map is joined from the leaf claims over the shapes each
/// handler *declares* it can store, with no row in hand.
fn covers_by_its_rows(
    adapter: &dyn ScannerPort,
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
    format: &str,
) -> bool {
    let claims_a_row = CELLS
        .iter()
        .filter(|(row, _, _)| row.format == format && matches!(row.unit, Unit::Blob(_)))
        .any(|(row, _, _)| adapter.produces_verdict_for(&resolve(handlers, row).shape));
    let format_half = match adapter.evidence_basis() {
        EvidenceBasis::MaterialisedPayload => true,
        EvidenceBasis::SuppliedSbom => handlers
            .get(format)
            .is_some_and(|handler| exposes_sbom(handler.as_ref())),
    };
    claims_a_row && format_half
}

/// The guard itself: for every registered key — each protocol and each
/// alias — × every compiled-in backend, the map the worker builds says
/// exactly what the backend's adapter says over that format's real rows.
#[test]
fn the_injected_map_is_the_join_of_every_adapters_answers_over_real_rows() {
    let handlers = compiled_in_format_handlers();
    let adapters = adapters();
    let map = scan_coverage(&handlers);
    assert_eq!(
        adapters.len(),
        KNOWN_SCAN_BACKENDS.len(),
        "every compiled-in backend must be represented in this guard"
    );

    let mut checked = 0usize;
    for adapter in &adapters {
        let backend = adapter.name();
        for key in handlers.keys() {
            assert!(
                CELLS.iter().any(|(row, _, _)| row.format == key),
                "{key} has no rows in the cell table"
            );
            assert_eq!(
                covers_by_its_rows(adapter.as_ref(), &handlers, key),
                map.covers(backend, key),
                "capability map disagreement on {backend} × {key}: the apply-time linter \
                 and the run's pairing read the map, the run's row gate reads the adapter, \
                 and they must never disagree"
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked,
        handlers.len() * KNOWN_SCAN_BACKENDS.len(),
        "every cell must be compared"
    );
}

/// The claims the worker joins are the adapters' own answers — name,
/// evidence basis and the row claim on every shape any registered format
/// can store, plus the composition — in [`KNOWN_SCAN_BACKENDS`] order. A
/// claim list that drifted from the adapters would build a map the run's
/// own invocations contradict.
#[test]
fn the_joined_claims_are_what_the_adapters_answer() {
    let handlers = compiled_in_format_handlers();
    let claims = scan_backend_claims();
    let adapters = adapters();
    assert_eq!(claims.len(), adapters.len());
    let mut shapes: Vec<RowShape> = vec![RowShape::new(CompositionRole::Composition, None)];
    for handler in handlers.values() {
        for shape in RowShape::range_of(handler.as_ref()) {
            if !shapes.contains(&shape) {
                shapes.push(shape);
            }
        }
    }
    assert!(shapes.len() > 3, "the sweep reached the formats' shapes");
    for (claim, adapter) in claims.iter().zip(&adapters) {
        assert_eq!(claim.name, adapter.name());
        assert_eq!(
            claim.evidence_basis,
            adapter.evidence_basis(),
            "{}",
            claim.name
        );
        for shape in &shapes {
            assert_eq!(
                (claim.produces_verdict_for)(shape),
                adapter.produces_verdict_for(shape),
                "{} × {shape:?}",
                claim.name
            );
        }
    }
    assert!(scan_coverage(&handlers)
        .backends()
        .eq(KNOWN_SCAN_BACKENDS.iter().copied()));
}

/// **The table holds a row of every shape a format can store.** The map is
/// joined over each format's derived range; the cross-product above is only
/// a proof of that join if every shape in the range has a row here, under
/// every key the format is registered under.
#[test]
fn the_table_has_a_row_of_every_shape_every_registered_format_can_store() {
    let handlers = compiled_in_format_handlers();
    let mut shapes = 0usize;
    for (key, handler) in &handlers {
        let rows: Vec<RowShape> = CELLS
            .iter()
            .filter(|(row, _, _)| row.format == key && matches!(row.unit, Unit::Blob(_)))
            .map(|(row, _, _)| resolve(&handlers, row).shape)
            .collect();
        for shape in RowShape::range_of(handler.as_ref()) {
            assert!(
                rows.contains(&shape),
                "{key} can store {shape:?} and the table has no row of it"
            );
            shapes += 1;
        }
    }
    assert_eq!(
        shapes, 23,
        "five protocols and four aliases: 3 + 3 maven/gradle, 2 + 2 + 2 npm/yarn/pnpm, \
         2 cargo, 3 + 3 pypi/poetry, 3 oci"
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
    let map = scan_coverage(&handlers);
    for (key, handler) in &handlers {
        assert_eq!(
            map.covers("trivy", key),
            handler.payload_materialisation().is_some(),
            "{key}"
        );
    }
}

/// The `osv` row is not a list someone maintains — it *is* the set of
/// formats whose handler exposes an SBOM, because that is the only
/// input this backend has. A handler gaining or losing an SBOM source
/// moves the row with it.
#[test]
fn the_osv_row_is_exactly_the_sbom_capable_handlers() {
    let handlers = compiled_in_format_handlers();
    let osv = &adapters()[1];
    assert_eq!(osv.evidence_basis(), EvidenceBasis::SuppliedSbom);
    let map = scan_coverage(&handlers);

    for (key, handler) in &handlers {
        assert_eq!(
            map.covers("osv", key),
            exposes_sbom(handler.as_ref()),
            "osv × {key}: this backend reads only the SBOM, so its coverage is exactly \
             the formats whose handler exposes one"
        );
    }
    let mut sbom_capable: Vec<&str> = own_keys(&handlers)
        .into_iter()
        .filter(|(_, handler)| exposes_sbom(handler.as_ref()))
        .map(|(key, _)| key)
        .collect();
    sbom_capable.sort_unstable();
    assert_eq!(
        sbom_capable,
        ["cargo", "maven", "npm", "pypi"],
        "the SBOM-capable set moved; the osv row moves with it"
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
    let map = scan_coverage(&handlers);

    assert!(
        !exposes_sbom(oci.as_ref()),
        "the OCI handler must expose no SBOM — the osv × oci cell rests on it"
    );
    assert_eq!(map.covering("oci"), ["trivy"]);
    assert_eq!(map.pairing("osv", "oci"), ScanPairing::Inert);
}

/// The map must not claim coverage for a format no handler serves, and
/// the adapters agree: with no handler a row has no layout for the
/// payload backend to read and no BOM for the supplied-BOM one.
#[test]
fn no_backend_claims_a_format_outside_the_handler_registry() {
    let handlers = compiled_in_format_handlers();
    let map = scan_coverage(&handlers);
    for format in ["conda", "bower", "generic", "nuget", "debian", ""] {
        assert!(
            !handlers.contains_key(format),
            "{format} unexpectedly has a handler; this guard's premise is stale"
        );
        assert!(!map.any_covers(format), "{format}");
        let shape = resolve(&handlers, &row(format, "anything/at/all")).shape;
        assert_eq!(shape, RowShape::new(CompositionRole::Neither, None));
        for adapter in &adapters() {
            assert_eq!(
                map.pairing(adapter.name(), format),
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

/// Every registered key — each protocol and each alias — is covered by at
/// least one backend.
///
/// Not a tautology: a format whose handler ships without an SBOM source
/// and whose rows Trivy cannot read would be a format Hort ingests and can
/// never scan — worth failing the build over, because the honest fix is
/// either a scanner that covers it or an explicit scanning waiver, not
/// silence.
#[test]
fn every_registered_format_has_at_least_one_backend() {
    let handlers = compiled_in_format_handlers();
    let map = scan_coverage(&handlers);
    for key in handlers.keys() {
        assert!(
            map.any_covers(key),
            "{key} is served by a handler but by no scanner backend"
        );
    }
}

/// **The alias flip, both ways.** An alias resolves its protocol's handler,
/// and that handler's rows have shapes each backend claims — a `gradle` jar
/// is the same shape a `maven` jar is. The map joined over the registry
/// covers a `gradle`, `yarn`, `pnpm` or `poetry` repository with exactly the
/// backends that cover its protocol, so its artifacts are scanned and a
/// policy naming those backends applies clean. The map joined over the
/// protocols' own keys — the lists' keys — covered none of them: every
/// backend abstained as not applicable, and the apply-time linter named the
/// format as one no backend covers, with the scanning waiver as its remedy.
#[test]
fn every_alias_is_covered_where_its_protocol_is_and_was_covered_by_nobody() {
    let handlers = compiled_in_format_handlers();
    let adapters = adapters();
    let now = scan_coverage(&handlers);
    let before = map_before(&handlers);
    let mut aliases: Vec<&str> = Vec::new();
    for (key, handler) in &handlers {
        let protocol = handler.format_key();
        if key.as_str() == protocol {
            continue;
        }
        aliases.push(key);
        assert_eq!(now.covering(key), now.covering(protocol), "{key}");
        assert_eq!(now.covering(key), ["trivy", "osv"], "{key}");
        assert!(!before.any_covers(key), "{key}");
        assert_eq!(before.covering(protocol), now.covering(protocol), "{key}");
        for adapter in &adapters {
            assert!(
                covers_by_its_rows(adapter.as_ref(), &handlers, key),
                "{} reads {key}'s rows by their shape",
                adapter.name()
            );
        }
    }
    aliases.sort_unstable();
    assert_eq!(aliases, ["gradle", "pnpm", "poetry", "yarn"]);
}
