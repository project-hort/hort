//! Trivy [`ScannerPort`] adapter (CLI).
//!
//! `TrivyAdapter` implements [`ScannerPort`](hort_domain::ports::scanner::ScannerPort)
//! by shelling out to the `trivy` CLI. The adapter owns its workspace
//! lifecycle: it materialises the artifact's bytes into a
//! `tempfile::TempDir` (auto-removed on drop, including the panic and
//! error paths) in the shape the scanner's analyzers expect, invokes
//! `trivy`, parses the JSON output, and reports what came of it.
//!
//! # Materialisation is the evidence
//!
//! Trivy selects analyzers by file name, extension and directory layout,
//! and it does not open archives. A directory holding one opaque blob
//! therefore yields a report with no `Results` — which, read as a finding
//! list, is an empty one, indistinguishable from a clean scan. So the
//! adapter materialises each row **as its format declares**
//! ([`PayloadLayout`](hort_domain::types::PayloadLayout), carried on
//! [`ScanTarget::layout`]): a Java archive keeps its extension, a POM
//! becomes `pom.xml`, an npm tarball is planted under
//! `node_modules/<name>/`, wheels and sdists and `.crate` files are
//! extracted, an OCI layer becomes a root filesystem. The names and the
//! placements are the formats'; the bytes, the bounds and the disk are
//! this adapter's.
//!
//! The **subcommand** is this adapter's fact, chosen from what the bytes
//! are declared to be read *for*. Trivy's coverage matrix runs each
//! analyzer under only some of its four targets: a post-build artifact
//! (Java archive, wheel/egg, `package.json` under `node_modules`) is
//! claimed by the Image and Rootfs targets, a pre-build declaration
//! (`pom.xml`, lockfiles) by Filesystem and Repository. Pointing
//! `trivy fs` at a JAR runs no analyzer at all. [`workspace`] holds the
//! map and the reasoning.
//!
//! # "Nothing analysable" is not "clean"
//!
//! The adapter distinguishes three outcomes, which is why
//! [`ScannerPort::scan`] returns
//! [`ScanAnalysis`](hort_domain::ports::scanner::ScanAnalysis) rather
//! than a bare finding list:
//!
//! - **A verdict** — Trivy reported at least one analysed target. The
//!   finding list, empty or not, is the verdict.
//! - **Nothing to analyse** — the format declares no layout for the row, the
//!   payload's container could not be safely opened, a composed image
//!   could not be assembled, or every target Trivy was run under returned
//!   a report with no `Results` at all. There is no verdict. An empty
//!   report from an `fs`- or a `rootfs`-mode invocation is a surface that
//!   went unassessed — each target runs only its own analyzer set, and
//!   the other's may read the same bytes — so the orchestrator holds the
//!   artifact fail-closed (ADR 0007) rather than recording a clean scan of
//!   bytes nothing examined. On an image layer that absence is the
//!   composition's to carry, which the abstention's gate reads off the
//!   row's role (ADR 0064 D2). An empty report from an `image`-mode
//!   invocation is different: it is the analyzers agreeing the composed
//!   filesystem carries no package surface, a completed fact that needs no
//!   completeness check of its own — the only layout that invocation can
//!   be reached with is one [`oci_layout::write_image_layout`] wrote
//!   whole, so there is no unread surface for the empty report to be
//!   about.
//! - **A failure** — the binary is missing, the child timed out, the
//!   report blew its cap. `Err`, and retryable.
//!
//! A layout read for several evidence classes is read under several
//! targets — a source distribution under `fs` and `rootfs` — and every one
//! of them reads the **one** materialised tree. Their reports fold into
//! the backend's answer by the rule the orchestrator applies across
//! backends: a verdict from any target is the verdict, carrying every
//! verdict's findings; only every target abstaining is no verdict, and it
//! says so (`NoAnalyzerCause::AllTargetsAbstained`); an error from any
//! target is the backend's error.
//!
//! Module layout:
//! - [`severity`] — Trivy severity string → `SeverityThreshold` (pure)
//! - [`purl`] — Trivy `Type` + `PkgName` + `InstalledVersion` → PURL (pure)
//! - [`parse`] — Trivy JSON wire types + finding mapper (pure)
//! - [`extract`] — bounded, path-safe archive extraction
//! - [`workspace`] — materialisation of a declared layout (adapter-internal I/O)
//! - [`oci_layout`] — materialisation of a composed OCI image as an
//!   image layout, under a whole-image budget (ADR 0064 D1)
//! - this module — `TrivyAdapter` itself + the `ScannerPort` impl
//!
//! See `docs/architecture/explanation/scanning-pipeline.md`.

mod extract;
mod oci_layout;
mod parse;
mod purl;
mod severity;
mod workspace;

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::scanner::{
    EvidenceBasis, NoAnalyzerCause, NotAnalysable, ScanAnalysis, ScanTarget, ScannerPort,
    SCAN_REPORT_TOO_LARGE_MARKER,
};
use hort_domain::ports::storage::StoragePort;
use hort_domain::ports::BoxFuture;
use hort_domain::types::{Finding, RowShape, Sbom};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::parse::{aggregate_findings, parse_trivy_report};
use crate::workspace::{materialise, Materialised, ScanWorkspace};
use hort_scanner_claim_trivy::ScanMode;

/// Drain `pipe` into a `Vec`, bounded to
/// `cap + 1` bytes via [`AsyncReadExt::take`]. Returns the drained
/// buffer and whether the cap was *tripped* (i.e. the source had more
/// than `cap` bytes). Reading through `.take(cap + 1)` makes the
/// detection unambiguous and non-flaky: a report of exactly `cap` bytes
/// reads `cap` bytes, hits EOF, and yields `len == cap` (NOT tripped);
/// only a report strictly larger than `cap` yields `len == cap + 1`.
/// The buffer therefore never grows past `cap + 1`, so a runaway pipe
/// cannot OOM the worker. Mirrored verbatim in the OSV adapter (a
/// 2-instance template, per the design — not extracted to a shared
/// crate for only two call sites).
async fn drain_capped<R: AsyncRead + Unpin>(
    pipe: &mut R,
    cap: u64,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    pipe.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .await?;
    let tripped = buf.len() as u64 > cap;
    Ok((buf, tripped))
}

/// Drain both report pipes concurrently, each
/// bounded by [`drain_capped`], and return `(stdout, stderr, tripped)`
/// where `tripped` is true if EITHER pipe exceeded `cap`.
///
/// The moment one pipe trips we **return immediately** with
/// `tripped = true` and stop reading — the buffers are about to be
/// discarded (the scan fails closed), so there is nothing to gain by
/// finishing the sibling drain, and waiting for it is unsafe: a
/// cap-tripping child is wedged writing into the now-full pipe, and a
/// grandchild process (e.g. a `head` under `sh`) can keep the sibling
/// pipe's write-end open even after the parent is killed, so the
/// sibling drain might never EOF. Returning on first-trip makes the
/// cap-hit detection prompt and deadlock-free; the caller then kills
/// the child. When neither pipe trips, both drains hit a clean EOF on a
/// ≤ cap report and we return the full buffers. Mirrored verbatim in
/// the OSV adapter (2-instance template, not extracted for two call
/// sites).
async fn drain_both_capped<O, E>(
    stdout_pipe: &mut O,
    stderr_pipe: &mut E,
    cap: u64,
) -> std::io::Result<(Vec<u8>, Vec<u8>, bool)>
where
    O: AsyncRead + Unpin,
    E: AsyncRead + Unpin,
{
    let mut out_done: Option<Vec<u8>> = None;
    let mut err_done: Option<Vec<u8>> = None;
    let mut out_fut = std::pin::pin!(drain_capped(stdout_pipe, cap));
    let mut err_fut = std::pin::pin!(drain_capped(stderr_pipe, cap));
    while out_done.is_none() || err_done.is_none() {
        tokio::select! {
            r = &mut out_fut, if out_done.is_none() => {
                let (buf, tripped) = r?;
                if tripped {
                    return Ok((buf, Vec::new(), true));
                }
                out_done = Some(buf);
            }
            r = &mut err_fut, if err_done.is_none() => {
                let (buf, tripped) = r?;
                if tripped {
                    return Ok((Vec::new(), buf, true));
                }
                err_done = Some(buf);
            }
        }
    }
    Ok((
        out_done.expect("loop exits with stdout drained"),
        err_done.expect("loop exits with stderr drained"),
        false,
    ))
}

// ---------------------------------------------------------------------------
// Public parser entry point
// ---------------------------------------------------------------------------

/// Parse a `trivy <fs|rootfs|image> --format json` document and return the
/// lowered [`Finding`] list, applying the same per-field bounds
/// [`TrivyAdapter::scan`] applies.
///
/// Exposed publicly for fixture-based testing (the adapter's own
/// integration tests in `tests/` consume this) and for any future
/// caller that needs to re-parse a Trivy report archived elsewhere.
/// `Err(DomainError::Validation)` on malformed JSON, and on a reported
/// finding whose identity fields exceed the domain caps — the lowering
/// never returns a shorter finding list than the report held.
///
/// Each returned finding carries the side of ADR 0064 D2's line its
/// report section put it on; which artifact's filesystem that claim is
/// about is composed at the verdict from the row's `ArtifactKind`
/// ([`Finding::may_condemn_artifact`](hort_domain::types::Finding::may_condemn_artifact)),
/// not decided by this parse.
pub fn parse_findings_from_json(stdout: &[u8]) -> DomainResult<Vec<Finding>> {
    let report = parse_trivy_report(stdout)
        .map_err(|e| DomainError::Validation(format!("trivy adapter: malformed JSON: {e}")))?;
    aggregate_findings(&report)
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Static configuration for [`TrivyAdapter`]. The composition root
/// populates these from `HORT_SCANNER_TRIVY_*` envvars.
#[derive(Debug, Clone)]
pub struct TrivyConfig {
    /// Path to the `trivy` binary. Default: `trivy` (resolved via
    /// `PATH`).
    pub trivy_bin: PathBuf,
    /// Override path for Trivy's vulnerability DB cache. `None` →
    /// Trivy uses its compiled-in default (`~/.cache/trivy` or
    /// `/var/cache/trivy` depending on user).
    pub db_dir: Option<PathBuf>,
    /// Per-scan timeout. Passed to the `trivy --timeout` CLI flag
    /// (Trivy's own cooperative deadline) **and** used as the
    /// Rust-side `tokio::time::timeout` backstop in
    /// [`TrivyAdapter::run_scan`] — if `trivy` hangs before honouring
    /// its own `--timeout`, the adapter kills the child after this
    /// duration. Default: 5 minutes.
    pub timeout: Duration,
    /// Maximum artifact size, in bytes, that the adapter will
    /// stream into a scan workspace. `prepare_workspace` streams the
    /// CAS bytes to the temp file with a running byte count; if the
    /// copy would exceed this cap it is aborted and the artifact is
    /// rejected *pre-scan* with a `DomainError::Invariant`. This is a
    /// DoS / worker-OOM backstop — a multi-GB OCI layer (or a storage
    /// stream that never EOFs) can no longer be buffered/written
    /// unbounded. Default: 8 GiB — large enough not to false-positive
    /// on real-world OCI layers (which are typically well under 1 GiB
    /// per layer, with multi-GB layers rare and operator-tunable via
    /// `HORT_SCANNER_TRIVY_MAX_ARTIFACT_SIZE`), small enough that
    /// a single oversize artifact cannot exhaust a worker's memory or
    /// scratch disk.
    pub max_artifact_size: u64,
    /// Maximum scan-*report* size, in bytes, that the adapter will drain
    /// from the child's stdout/stderr. `run_scan` wraps each pipe in
    /// `.take(max_report_size + 1)` before `read_to_end`; if either
    /// drain reads more than the cap the child is killed and the scan is
    /// failed with a distinguishable
    /// [`SCAN_REPORT_TOO_LARGE_MARKER`](hort_domain::ports::scanner::SCAN_REPORT_TOO_LARGE_MARKER)
    /// error → `ScanIndeterminate` (fail-closed; never serve-unscanned,
    /// ADR 0007). This is the report-side complement to the input-copy
    /// cap: input is bounded during the CAS→tempfile copy; this bounds
    /// the *output* drain so a scanner emitting a huge (adversarial or
    /// buggy) report can no longer OOM the worker before the wall-clock
    /// timeout fires. Default: 256 MiB — comfortably above any
    /// legitimate findings JSON, operator-tunable via the shared
    /// `HORT_SCANNER_MAX_REPORT_SIZE` knob.
    pub max_report_size: u64,
    /// Trivy `--severity` filter. Default: every band — `CRITICAL`,
    /// `HIGH`, `MEDIUM`, `LOW`. The orchestrator further filters by
    /// `ScanPolicy.severity_threshold`; this CLI flag only trims the
    /// lower tail to keep the JSON output small.
    pub severity_filter: Vec<&'static str>,
    /// Path to a merged CA bundle (system roots + operator's
    /// `HORT_EXTRA_CA_BUNDLE` contents) that the adapter sets as
    /// `SSL_CERT_FILE` on every spawned `trivy` invocation (ADR 0010).
    /// `None` (the default) leaves the spawned process's trust store
    /// untouched — Trivy then uses Go's default
    /// `/etc/ssl/certs/ca-certificates.crt`. The worker boot path
    /// (`hort_worker::extra_ca::read_and_propagate`) is what populates
    /// this when an extra-CA bundle is configured.
    pub subprocess_ca_bundle: Option<PathBuf>,
}

impl Default for TrivyConfig {
    fn default() -> Self {
        Self {
            trivy_bin: PathBuf::from("trivy"),
            db_dir: None,
            timeout: Duration::from_secs(300),
            // 8 GiB. See field doc for the sizing rationale.
            max_artifact_size: 8 * 1024 * 1024 * 1024,
            // 256 MiB report-drain cap. See field doc.
            max_report_size: 256 * 1024 * 1024,
            severity_filter: vec!["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            subprocess_ca_bundle: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

/// Outbound adapter implementing [`ScannerPort`] via the Trivy CLI.
pub struct TrivyAdapter {
    config: TrivyConfig,
    storage: Arc<dyn StoragePort>,
}

impl TrivyAdapter {
    /// Construct the adapter from a [`TrivyConfig`] and a `StoragePort`
    /// handle.
    ///
    /// The composition root wires `storage` to the same CAS the server
    /// writes to so the worker reads identical bytes.
    pub fn new(config: TrivyConfig, storage: Arc<dyn StoragePort>) -> Self {
        Self { config, storage }
    }

    /// Build the argv vector for `trivy <fs|rootfs|image> --format json …`.
    /// Pulled out of [`Self::run_scan`] so it is unit-testable without
    /// touching the real binary.
    ///
    /// The subcommand comes from the materialisation: an extracted image
    /// layer is a root filesystem, and only `trivy rootfs` runs the
    /// OS-package analyzers over it
    /// (<https://trivy.dev/latest/docs/target/rootfs/>); a composed image
    /// is an OCI image layout, which `trivy image` reads through
    /// `--input` (<https://trivy.dev/latest/docs/target/container_image/>)
    /// — the invocation ADR 0064's measurement was taken against. Every
    /// other flag is identical across the three targets, which is what
    /// keeps the severity filter, the timeout and the DB cache from
    /// drifting per mode.
    fn scan_argv(&self, mode: ScanMode, target_dir: &str) -> Vec<String> {
        let mut argv: Vec<String> = vec![
            mode.subcommand().to_string(),
            "--format".to_string(),
            "json".to_string(),
            "--quiet".to_string(),
            "--timeout".to_string(),
            format!("{}s", self.config.timeout.as_secs()),
        ];
        if !self.config.severity_filter.is_empty() {
            argv.push("--severity".to_string());
            argv.push(self.config.severity_filter.join(","));
        }
        if let Some(db_dir) = &self.config.db_dir {
            argv.push("--cache-dir".to_string());
            argv.push(db_dir.to_string_lossy().into_owned());
        }
        // `trivy image` names its subject by *reference* positionally and
        // would try to resolve a directory path as a registry reference;
        // a local layout is handed over with `--input` instead. `fs` and
        // `rootfs` take the path positionally.
        if mode == ScanMode::Image {
            argv.push("--input".to_string());
        }
        argv.push(target_dir.to_string());
        argv
    }

    /// Build the argv for the `trivy --version` health probe.
    fn health_argv(&self) -> Vec<String> {
        vec!["--version".to_string()]
    }

    /// Apply the `subprocess_ca_bundle` (if configured) as
    /// `SSL_CERT_FILE` on the supplied [`Command`]. Centralised so
    /// the scan and health-check paths stay in sync.
    fn apply_subprocess_ca(&self, cmd: &mut Command) {
        if let Some(path) = self.config.subprocess_ca_bundle.as_ref() {
            cmd.env("SSL_CERT_FILE", path);
        }
    }

    /// Run the Trivy CLI against `target_dir`, return the parsed
    /// report.
    ///
    /// **Timeout enforcement.** Trivy's own `--timeout` CLI
    /// flag is cooperative defence-in-depth; it is the inner deadline.
    /// The outer guarantee is a Rust-side `tokio::time::timeout` of
    /// the same duration around the spawned child: if `trivy` hangs
    /// before honouring its own `--timeout`, we `child.kill().await`
    /// and surface `DomainError::Invariant("trivy adapter: scan
    /// exceeded timeout (Ns)")`. Wording is kept uniform with the OSV
    /// adapter so operators see one cross-backend surface. The shape
    /// mirrors `OsvScannerAdapter::run_scan`: spawn the child, take
    /// owned `stdout`/`stderr` pipes, race a single future that
    /// drains both pipes and awaits `child.wait()` against the
    /// timeout. The existing Trivy-side "cancel/deadline exceeded"
    /// stderr heuristic is preserved and now coexists with the hard
    /// Rust timeout (the cooperative path still produces the tuned
    /// message; the Rust timeout is the backstop for a true hang).
    /// On success returns the parsed report **and the child's stderr**.
    /// Trivy under `--quiet` still writes DB-download progress, analyzer
    /// warnings and "no such file" complaints there, and that text is the
    /// only evidence available when the report comes back with no
    /// analysed target — so it is carried out rather than dropped.
    async fn run_scan(
        &self,
        mode: ScanMode,
        target_dir: &str,
    ) -> DomainResult<(parse::TrivyReport, Vec<u8>)> {
        tracing::debug!(
            scanner = "trivy",
            bin = %self.config.trivy_bin.display(),
            subcommand = mode.subcommand(),
            "trivy adapter: invoking CLI"
        );
        let mut cmd = Command::new(&self.config.trivy_bin);
        cmd.args(self.scan_argv(mode, target_dir))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.apply_subprocess_ca(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| {
            DomainError::Invariant(format!(
                "trivy adapter: trivy binary not found at {}: {}",
                self.config.trivy_bin.display(),
                e
            ))
        })?;

        // Take owned pipe handles so `child.wait()` can run alongside
        // the drain futures without `wait_with_output` consuming the
        // Child (which would block the timeout branch from killing it).
        let mut stdout_pipe = child
            .stdout
            .take()
            .expect("Stdio::piped guarantees stdout handle");
        let mut stderr_pipe = child
            .stderr
            .take()
            .expect("Stdio::piped guarantees stderr handle");

        let timeout_duration = self.config.timeout;
        let max_report_size = self.config.max_report_size;
        // Bound BOTH report pipes. Each pipe is drained through
        // `drain_capped` (`.take(cap + 1)`); we do NOT await
        // `child.wait()` inside this race, because a cap-tripping child
        // keeps writing into a now-full pipe and never exits — racing
        // `child.wait()` here would mask the cap-hit as a wall-clock
        // timeout. A cap-tripping child also never closes the *other*
        // pipe (it is wedged on the full one), so we cannot simply
        // `join!` both drains to EOF either: the instant one drain
        // trips we must kill the child so the sibling drain unblocks.
        // `drain_both_capped` does exactly that — it returns as soon as
        // a trip is observed (after killing the child) or once both
        // pipes hit a clean EOF on a ≤ cap report.
        let drain = drain_both_capped(&mut stdout_pipe, &mut stderr_pipe, max_report_size);

        let (stdout_buf, stderr_buf, report_tripped) =
            match tokio::time::timeout(timeout_duration, drain).await {
                Ok(Ok(triple)) => triple,
                Ok(Err(e)) => {
                    let _ = child.kill().await;
                    return Err(DomainError::Invariant(format!(
                        "trivy adapter: failed to read scan output: {e}"
                    )));
                }
                Err(_elapsed) => {
                    // Rust-side timeout fired before Trivy honoured its
                    // own `--timeout` — terminate the child.
                    // `kill().await` is best-effort: even if it fails
                    // (child already exited in the race window) we
                    // still surface the timeout to the caller.
                    let _ = child.kill().await;
                    tracing::warn!(
                        scanner = "trivy",
                        timeout_secs = timeout_duration.as_secs(),
                        "trivy adapter: scan exceeded Rust-side timeout; killed child"
                    );
                    return Err(DomainError::Invariant(format!(
                        "trivy adapter: scan exceeded timeout ({}s)",
                        timeout_duration.as_secs()
                    )));
                }
            };

        if report_tripped {
            // The report drain hit the cap. Kill the child (it is
            // blocked writing into a full pipe) and fail the scan CLOSED.
            // `info!` (audit, not error): the scanner kind + the byte cap,
            // never the artifact id (high-cardinality / tracing-only).
            let _ = child.kill().await;
            tracing::info!(
                scanner = "trivy",
                max_report_bytes = max_report_size,
                "trivy adapter: scan report exceeded byte cap; killed child (fail-closed)"
            );
            return Err(DomainError::Invariant(format!(
                "trivy adapter: {SCAN_REPORT_TOO_LARGE_MARKER} ({max_report_size} bytes); killed child"
            )));
        }

        let status = match tokio::time::timeout(timeout_duration, child.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(e)) => {
                let _ = child.kill().await;
                return Err(DomainError::Invariant(format!(
                    "trivy adapter: failed to await child exit: {e}"
                )));
            }
            Err(_elapsed) => {
                let _ = child.kill().await;
                tracing::warn!(
                    scanner = "trivy",
                    timeout_secs = timeout_duration.as_secs(),
                    "trivy adapter: scan exceeded Rust-side timeout; killed child"
                );
                return Err(DomainError::Invariant(format!(
                    "trivy adapter: scan exceeded timeout ({}s)",
                    timeout_duration.as_secs()
                )));
            }
        };

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_buf).into_owned();
            // Heuristic timeout detection: Trivy emits "context
            // canceled" / "context deadline exceeded" on its own
            // `--timeout` (cooperative) path. Map those to a distinct
            // "exceeded timeout" message so operators can tune. This
            // coexists with the hard Rust timeout above — the Rust
            // timeout is the outer guarantee; this is the inner
            // cooperative-deadline message.
            let lower = stderr.to_lowercase();
            if lower.contains("cancel")
                || lower.contains("deadline exceeded")
                || lower.contains("context canceled")
            {
                return Err(DomainError::Invariant(format!(
                    "trivy adapter: scan exceeded timeout: {}",
                    stderr.trim()
                )));
            }
            return Err(DomainError::Invariant(format!(
                "trivy adapter: scan failed (exit {}): {}",
                status,
                stderr.trim()
            )));
        }

        let report = parse_trivy_report(&stdout_buf)
            .map_err(|e| DomainError::Validation(format!("trivy adapter: malformed JSON: {e}")))?;
        Ok((report, stderr_buf))
    }
}

/// Bytes of the child's stderr carried into the "no analysed target"
/// diagnostic.
const STDERR_TAIL_BYTES: usize = 1024;

/// The tail of a captured stderr buffer, for one log field.
///
/// The **tail** rather than the head because Trivy's last words are the
/// ones about the scan that just produced nothing; the earlier bytes are
/// DB bookkeeping. Lossy UTF-8 decoding is deliberate: the cut can land
/// mid-codepoint, and a replacement character at the front of a
/// diagnostic is better than dropping the diagnostic.
fn stderr_tail(stderr: &[u8]) -> String {
    let start = stderr.len().saturating_sub(STDERR_TAIL_BYTES);
    String::from_utf8_lossy(&stderr[start..]).trim().to_string()
}

/// What one target's invocation produced, before the targets are folded
/// into the backend's one answer ([`fold_targets`]).
#[derive(Debug, PartialEq)]
enum TargetReport {
    /// The report named at least one analysed target: its findings, empty
    /// or not, are this target's verdict.
    Verdict(Vec<Finding>),
    /// The report named no analysed target: the abstention that means for
    /// the target that produced it.
    Abstained(NotAnalysable),
}

/// Read one target's report over the materialised workspace.
///
/// No `Results` section at all means no analyzer claimed anything in the
/// workspace — this target found nothing to analyse, which is NOT the same
/// fact as "analysed and found no vulnerabilities" (that comes back as a
/// `Results` entry with an empty `Vulnerabilities` list). Collapsing the
/// two is the defect this distinction exists to remove: the first has no
/// verdict to give.
async fn read_report(
    target: &ScanTarget<'_>,
    ws: &ScanWorkspace,
    mode: ScanMode,
    report: &parse::TrivyReport,
    stderr: &[u8],
) -> DomainResult<TargetReport> {
    if report.results.is_empty() {
        // The two facts that make every branch's log actionable: what the
        // scanner said on its way to saying nothing, and what the tree it
        // was pointed at actually contained. Without them the outcomes
        // below are indistinguishable from a materialisation this adapter
        // got wrong — which is why the listing survives at `debug!` on the
        // arm whose outcome is not a hold.
        //
        // Both are computed *before* the macros: a `.await` inside
        // `warn!`/`info!`/`debug!` would hold the event's `Arguments`
        // across it and make the whole future non-`Send`.
        let materialised = ws.listing().await;
        // And `kind` beside them, for the same reason one level down:
        // inside a macro body the call is skipped whenever that level is
        // disabled, so the sites below would each compute it only when
        // someone is listening.
        let kind = target.kind.as_str();
        let why = match mode {
            // A composition that reports nothing is the analyzers agreeing
            // the composed filesystem carries no package surface — a
            // completed fact about the image. A from-scratch image is the
            // population: `registry.k8s.io/pause:3.10` is three blobs and
            // Trivy answers `Results: null` over it with an empty stderr
            // and exit 0.
            //
            // **"The scanner did not read what hort assembled" cannot
            // reach this line**, and that is a structural property of the
            // materialisation rather than a judgement about images:
            // [`oci_layout`]'s `write_image_layout` returns `Ok` only once
            // every constituent the manifest declared (the manifest, the
            // config and each layer) was read from CAS through the
            // verified read path and written into the layout. Every
            // failure is a `LayoutRefusal` the materialiser splits in two,
            // and neither half arrives here: a transient one becomes an
            // `Err` the orchestrator reschedules under the scan job's
            // attempt budget, and a deterministic one becomes
            // `NotAnalysable::IncompleteComposition`, which gates
            // unconditionally and is a different outcome with a different
            // name. So this arm's only reachable input is a layout that
            // was written whole, and the image is the one target here
            // that is a composition's only one: no other target's
            // analyzers read these bytes beside it.
            //
            // The listing stays available for an operator who doubts the
            // fact, at `debug!` because the outcome is not a hold; the
            // fact itself is one `info!`.
            ScanMode::Image => {
                tracing::debug!(
                    scanner = "trivy",
                    kind,
                    materialised,
                    "trivy adapter: composed image layout listing"
                );
                tracing::info!(
                    scanner = "trivy",
                    kind,
                    format = target.format,
                    subcommand = mode.subcommand(),
                    stderr_tail = stderr_tail(stderr),
                    "trivy adapter: composed image assembled whole and carries no package \
                     surface — nothing to assess"
                );
                NotAnalysable::NotApplicable
            }
            // `rootfs` runs the post-build analyzers over the whole tree,
            // and an empty report there is those analyzers claiming
            // nothing — **not** the tree having no package surface. A
            // pre-build declaration beside them (`requirements.txt`,
            // `uv.lock`) is read only under `fs`, and the OS-package
            // analyzer does not run over a package database with no OS
            // marker beside it. So it is an absence of analysis, which is
            // whose to carry the row's role decides
            // (`NotAnalysable::gates_release`): a layer's belongs to the
            // composition that binds it, while a row of its own — a Java
            // archive, a wheel, an npm tarball, an sdist — is held for it.
            //
            // `info!` rather than `warn!` because this adapter does not
            // know the role: the orchestrator logs the hold where it is
            // one. The listing rides on the line, because where it is a
            // hold it is what tells "nothing here to claim" from a tree
            // this adapter built wrong.
            ScanMode::Rootfs if ws.skipped_links() == 0 => {
                tracing::info!(
                    scanner = "trivy",
                    kind,
                    format = target.format,
                    subcommand = mode.subcommand(),
                    stderr_tail = stderr_tail(stderr),
                    materialised,
                    skipped_links = 0,
                    "trivy adapter: root filesystem walked whole and no analyzer claimed \
                     anything — no verdict from this target"
                );
                NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport)
            }
            // **Over a tree that was not materialised whole the empty
            // report is not even about the archive.** The extractor never
            // creates a symlink or hardlink entry, so a tree whose
            // `skipped_links` is nonzero is missing paths the archive
            // declared — and Trivy selects analyzers by *path*, so an
            // analyzer-visible package path that existed only as a link
            // (`var/lib/dpkg/status` -> elsewhere in the same layer) is
            // absent from what the analyzers walked. Its own cause, so an
            // operator reads which of the two happened. The link skip
            // itself stays — a link carries no bytes of its own and
            // materialising one is the escape-through-a-symlink hazard
            // the extractor exists to refuse.
            ScanMode::Rootfs => {
                tracing::warn!(
                    scanner = "trivy",
                    kind,
                    format = target.format,
                    subcommand = mode.subcommand(),
                    stderr_tail = stderr_tail(stderr),
                    materialised,
                    skipped_links = ws.skipped_links(),
                    "trivy adapter: root filesystem walked and nothing was analysed, but link \
                     entries were not materialised — the tree the analyzers saw is not the \
                     whole archive, so this is no verdict",
                );
                NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsLinksSkipped)
            }
            // `fs` reads the declarations the bytes were materialised for;
            // an empty report here means that surface went unassessed,
            // which still fails closed.
            ScanMode::Fs => {
                tracing::warn!(
                    scanner = "trivy",
                    kind,
                    format = target.format,
                    subcommand = mode.subcommand(),
                    stderr_tail = stderr_tail(stderr),
                    materialised,
                    skipped_links = ws.skipped_links(),
                    "trivy adapter: report carries no analysed target; no verdict from this \
                     target"
                );
                NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport)
            }
        };
        return Ok(TargetReport::Abstained(why));
    }

    // Lower into Vec<Finding>. A finding this adapter cannot represent
    // refuses the whole report rather than being dropped from it (see
    // `aggregate_findings`), so the `?` here is the fail-closed path —
    // never a shorter finding list than the scanner produced, and never
    // the empty one that would read as clean.
    let findings = aggregate_findings(report)?;

    tracing::info!(
        scanner = "trivy",
        content_hash = %target.subject_hash(),
        kind = target.kind.as_str(),
        subcommand = mode.subcommand(),
        analysed_targets = report.results.len(),
        finding_count = findings.len(),
        "trivy adapter: scan completed"
    );
    Ok(TargetReport::Verdict(findings))
}

/// Fold the targets' reports into the backend's one answer.
///
/// It is the rule the orchestrator already applies across backends
/// (`ScanOrchestrationUseCase::run_scan`), applied across the targets of
/// one backend, because a target is to a layout what a backend is to an
/// artifact — one reader of part of its surface:
///
/// - **One target produced a verdict → that is the verdict.** Findings
///   are unioned across every target that produced one, in target order;
///   the orchestrator's merge deduplicates an advisory two targets both
///   read. An abstention beside a verdict is not a hold: the targets are
///   complementary, and the surface it speaks for is the one its own
///   analyzers read — a setuptools sdist's egg metadata reads under
///   `rootfs` and nothing under `fs`, a flit-core one the other way
///   round.
/// - **Every target abstained → no verdict.** A single target's
///   abstention is returned as it is, so its own cause survives. Several
///   targets abstaining is [`NoAnalyzerCause::AllTargetsAbstained`], so
///   the record says every target of the layout was run and none claimed
///   anything — distinguishable from one target's own abstention, which
///   with a verdict beside it is no abstention at all.
///
/// `AllTargetsAbstained` holds exactly where any of the abstentions it
/// replaces would: a layout's targets are `fs` and `rootfs` alone
/// ([`hort_scanner_claim_trivy::target_of`]), and an empty report under
/// either is a [`NotAnalysable::NoAnalyzerMatched`] whose answer is the
/// row's role. The `image` target, whose empty report releases, is a
/// composition's only target and never has a sibling.
fn fold_targets(reports: Vec<TargetReport>) -> ScanAnalysis {
    let mut verdict: Option<Vec<Finding>> = None;
    let mut abstentions: Vec<NotAnalysable> = Vec::new();
    for report in reports {
        match report {
            TargetReport::Verdict(findings) => {
                verdict.get_or_insert_with(Vec::new).extend(findings);
            }
            TargetReport::Abstained(why) => abstentions.push(why),
        }
    }
    match (verdict, abstentions.as_slice()) {
        (Some(findings), _) => ScanAnalysis::Analysed(findings),
        (None, [why]) => ScanAnalysis::NothingAnalysable(*why),
        (None, _) => ScanAnalysis::NothingAnalysable(NotAnalysable::NoAnalyzerMatched(
            NoAnalyzerCause::AllTargetsAbstained,
        )),
    }
}

impl ScannerPort for TrivyAdapter {
    /// [`hort_scanner_claim_trivy::CLAIM`]'s name — the one a consumer that
    /// holds no adapter joins coverage under.
    fn name(&self) -> &str {
        hort_scanner_claim_trivy::CLAIM.name
    }

    /// Trivy's claim, stated in its own leaf crate and returned here
    /// unchanged: the composition by role, and any other row with a
    /// declared layout, which every target its evidence needs reads
    /// ([`hort_scanner_claim_trivy::produces_verdict_for`]). The plan this
    /// adapter executes maps classes to targets through the same leaf, so
    /// a shape claimed here is a shape [`workspace`] has a plan for.
    ///
    /// A "yes" further stands on evidence: a known-vulnerable fixture of
    /// every compiled-in format, materialised through its handler's own
    /// declaration, yields a finding (`tests/materialisation_evidence.rs`
    /// — and the place a contributed format's case goes). Materialisation
    /// alone only proves bytes reach the scanner, not that an analyzer
    /// claims them.
    fn produces_verdict_for(&self, shape: &RowShape) -> bool {
        (hort_scanner_claim_trivy::CLAIM.produces_verdict_for)(shape)
    }

    /// This adapter pulls the artifact's bytes out of `StoragePort`,
    /// materialises them into a temp tree and scans what it unpacked —
    /// so the packages it names are the ones it found in the artifact,
    /// whether or not the SBOM happens to list them.
    fn evidence_basis(&self) -> EvidenceBasis {
        hort_scanner_claim_trivy::CLAIM.evidence_basis
    }

    fn scan<'a>(
        &'a self,
        target: &'a ScanTarget<'a>,
        _sbom: Option<&'a Sbom>,
    ) -> BoxFuture<'a, DomainResult<ScanAnalysis>> {
        Box::pin(async move {
            // 1. Materialise the declared layout into a TempDir, once. RAII
            //    drop on success / error / panic removes the directory
            //    tree. A row with no layout, or a payload whose
            //    container cannot be safely opened, ends here with no
            //    verdict — never with an empty finding list.
            let (ws, targets) =
                match materialise(&self.storage, target, self.config.max_artifact_size).await? {
                    Materialised::Ready { ws, targets } => (ws, targets),
                    Materialised::Nothing(reason) => {
                        return Ok(ScanAnalysis::NothingAnalysable(reason));
                    }
                };
            let dir = ws.dir().to_string_lossy().into_owned();

            // 2. One invocation per target the layout needs, every one
            //    over the same tree: the targets run different analyzer
            //    sets over identical bytes, so a second materialisation
            //    would only double the CAS read and the disk. An error
            //    from any target is the backend's error — a verdict over
            //    some of the targets is a verdict over some of the
            //    declared surface, which is a partial assessment arriving
            //    as a whole one.
            let mut reports = Vec::with_capacity(targets.len());
            for mode in targets {
                let (report, stderr) = self.run_scan(mode, &dir).await?;
                reports.push(read_report(target, &ws, mode, &report, &stderr).await?);
            }

            // 3. ws drops at the end of this block — TempDir cleanup runs.
            Ok(fold_targets(reports))
        })
    }

    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async move {
            let mut cmd = Command::new(&self.config.trivy_bin);
            cmd.args(self.health_argv())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            self.apply_subprocess_ca(&mut cmd);
            let output = cmd.output().await.map_err(|e| {
                DomainError::Invariant(format!(
                    "trivy adapter: trivy binary not found at {}: {}",
                    self.config.trivy_bin.display(),
                    e
                ))
            })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(DomainError::Invariant(format!(
                    "trivy adapter: --version exit {} ({})",
                    output.status,
                    stderr.trim()
                )));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;

    use hort_domain::ports::scanner::{ComposedImage, ScanUnit};
    use hort_domain::ports::storage::{PutResult, StoragePort as P};
    use hort_domain::ports::BoxFuture as Bf;
    use hort_domain::types::{
        ByteRange, ContentHash as Ch, EvidenceClass, EvidenceClasses, PathSegment, PayloadLayout,
        PayloadShape,
    };
    use tokio::io::AsyncRead;

    #[test]
    fn fake_trivy_fixture_is_executable() {
        fake_trivy_fixture();
    }

    fn fake_trivy_fixture() -> PathBuf {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-trivy.sh");
        let metadata = std::fs::metadata(&path)
            .unwrap_or_else(|e| panic!("Trivy fake fixture {} is missing: {e}", path.display()));
        assert!(
            metadata.permissions().mode() & 0o111 != 0,
            "Trivy fake fixture {} must be executable",
            path.display()
        );
        path
    }

    fn fake_trivy_link(dir: &tempfile::TempDir, mode: &str) -> PathBuf {
        let path = dir.path().join(format!("fake-trivy-{mode}"));
        std::os::unix::fs::symlink(fake_trivy_fixture(), &path)
            .expect("symlink Trivy fake fixture");
        path
    }

    /// What the one test storage stub does when the adapter calls `get`.
    /// Every other `StoragePort` method is unreachable in these tests, so
    /// one impl with a behaviour selector replaces what would otherwise be
    /// five near-identical stubs.
    enum Get {
        /// Yield these bytes.
        Bytes(Vec<u8>),
        /// Fail the read, to assert the error propagates.
        NotFound,
        /// Panic — asserts a code path must not read storage at all.
        Forbidden,
        /// Yield the bytes for every hash **but one**, whose read fails
        /// as an absence; and the same with a **backend** failure. The
        /// two must not reach the same outcome, because only one of them
        /// can be different on a later attempt.
        ///
        /// One withheld constituent rather than a storage that fails
        /// every read, and that is what makes these pins pins: a
        /// composition none of whose constituents is readable cannot
        /// tell "a partial layout was refused" from "there was nothing
        /// to assemble at all", so a change that let a partial layout
        /// out as assembled would leave such a test passing.
        AllButAbsent(Vec<u8>, Ch),
        /// See [`Get::AllButAbsent`].
        AllButBroken(Vec<u8>, Ch),
    }

    struct StubStorage(Get);

    impl StubStorage {
        fn unused() -> Arc<Self> {
            Arc::new(Self(Get::Forbidden))
        }
        fn bytes(b: &[u8]) -> Arc<Self> {
            Arc::new(Self(Get::Bytes(b.to_vec())))
        }
    }

    impl P for StubStorage {
        fn put(&self, _s: Box<dyn AsyncRead + Send + Unpin>) -> Bf<'_, DomainResult<PutResult>> {
            Box::pin(async { unreachable!("tests never write") })
        }
        fn get(&self, h: &Ch) -> Bf<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
            enum Served {
                Bytes(Vec<u8>),
                Absent,
                Broken,
            }
            let served = match &self.0 {
                Get::Bytes(b) => Served::Bytes(b.clone()),
                Get::NotFound => Served::Absent,
                Get::Forbidden => panic!("this code path must not read storage"),
                Get::AllButAbsent(b, withheld) => {
                    if h == withheld {
                        Served::Absent
                    } else {
                        Served::Bytes(b.clone())
                    }
                }
                Get::AllButBroken(b, withheld) => {
                    if h == withheld {
                        Served::Broken
                    } else {
                        Served::Bytes(b.clone())
                    }
                }
            };
            Box::pin(async move {
                match served {
                    Served::Bytes(b) => {
                        let r: Box<dyn AsyncRead + Send + Unpin> = Box::new(Cursor::new(b));
                        Ok(r)
                    }
                    Served::Absent => Err(DomainError::NotFound {
                        entity: "content",
                        id: "x".into(),
                    }),
                    Served::Broken => Err(DomainError::Invariant(
                        "object store returned 503".to_string(),
                    )),
                }
            })
        }
        fn get_range(
            &self,
            _h: &Ch,
            _r: ByteRange,
        ) -> Bf<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
            Box::pin(async { unreachable!() })
        }
        fn exists(&self, _h: &Ch) -> Bf<'_, DomainResult<bool>> {
            Box::pin(async { unreachable!() })
        }
        fn size_of(&self, _h: &Ch) -> Bf<'_, DomainResult<u64>> {
            Box::pin(async { unreachable!() })
        }
    }

    /// A Maven-JAR scan target: the only `Rootfs`-mode kind whose
    /// materialisation is a single file, so the CLI paths below are
    /// exercised without also exercising archive extraction.
    fn jar_coords() -> hort_domain::types::ArtifactCoords {
        hort_domain::types::ArtifactCoords {
            name: "com.example:app".to_string(),
            name_as_published: "com.example:app".to_string(),
            version: Some("1.0.0".to_string()),
            path: "com/example/app/1.0.0/app-1.0.0.jar".to_string(),
            format: hort_domain::entities::repository::RepositoryFormat::Maven,
            metadata: serde_json::Value::Null,
        }
    }

    /// A Maven-POM scan target: the `Fs`-mode single-file counterpart to
    /// [`jar_coords`], for cases that must pin `Fs`-mode behaviour
    /// specifically rather than `Rootfs`-mode's.
    fn pom_coords() -> hort_domain::types::ArtifactCoords {
        hort_domain::types::ArtifactCoords {
            name: "com.example:app".to_string(),
            name_as_published: "com.example:app".to_string(),
            version: Some("1.0.0".to_string()),
            path: "com/example/app/1.0.0/app-1.0.0.pom".to_string(),
            format: hort_domain::entities::repository::RepositoryFormat::Maven,
            metadata: serde_json::Value::Null,
        }
    }

    fn sample_hash() -> Ch {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .expect("64 hex chars parse")
    }

    fn oci_manifest_coords() -> hort_domain::types::ArtifactCoords {
        hort_domain::types::ArtifactCoords {
            name: "library/nginx".to_string(),
            name_as_published: "library/nginx".to_string(),
            version: Some("1.27".to_string()),
            path: "manifests/sha256:aaaa".to_string(),
            format: hort_domain::entities::repository::RepositoryFormat::Oci,
            metadata: serde_json::Value::Null,
        }
    }

    /// A synthetic 64-hex digest — the shape every constituent of
    /// [`composed_image`] takes, so a test can name one of them (the
    /// one a storage stub withholds).
    fn digest(seed: char) -> Ch {
        std::iter::repeat_n(seed, 64)
            .collect::<String>()
            .parse()
            .expect("synthetic sha256")
    }

    /// [`composed_image`]'s **last** layer — the constituent the
    /// composition-refusal pins withhold, so what is refused is a layout
    /// that was already most of the way written.
    fn last_layer_of_composed_image() -> Ch {
        digest('2')
    }

    /// A two-layer composition. Only constructible through
    /// `ComposedImage::new` from an `ImageLayout`, which is what makes a
    /// malformed composite unrepresentable here as in production.
    fn composed_image() -> ComposedImage {
        ComposedImage::new(
            digest('a'),
            hort_domain::oci::ImageLayout {
                config: digest('c'),
                layers: vec![
                    hort_domain::oci::ImageLayoutLayer {
                        hash: digest('1'),
                        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
                    },
                    hort_domain::oci::ImageLayoutLayer {
                        hash: digest('2'),
                        media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
                    },
                ],
                manifest_media_type: hort_domain::oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            },
        )
    }

    /// The layouts the Maven and OCI handlers declare for the rows these
    /// fixtures stand for, spelled out because a target borrows its
    /// layout. `the_fixture_layouts_are_what_the_handlers_declare` keeps
    /// them from drifting off the declarations production executes.
    static JAR_LAYOUT: PayloadLayout = PayloadLayout::new(
        PayloadShape::SingleFile {
            leaf: PathSegment::literal("app-1.0.0.jar"),
        },
        EvidenceClasses::only(EvidenceClass::Installed),
    );
    static POM_LAYOUT: PayloadLayout = PayloadLayout::new(
        PayloadShape::SingleFile {
            leaf: PathSegment::literal("pom.xml"),
        },
        EvidenceClasses::only(EvidenceClass::Declaration),
    );
    static OCI_BLOB_LAYOUT: PayloadLayout = PayloadLayout::new(
        PayloadShape::Opaque,
        EvidenceClasses::only(EvidenceClass::Installed),
    );

    #[test]
    fn the_fixture_layouts_are_what_the_handlers_declare() {
        let jar = jar_coords();
        let pom = pom_coords();
        // The blob fixtures' path is not a digest the OCI handler parses;
        // the blob layout reads nothing off the row, so a parseable one
        // stands in for classification.
        let blob_path = format!("blobs/sha256:{}", "a".repeat(64));
        let handlers = hort_formats::compiled_in_format_handlers();
        for (format, kind, name, version, path, fixture) in [
            (
                "maven",
                hort_domain::types::ArtifactKind::MavenJar,
                &jar.name,
                &jar.version,
                &jar.path,
                &JAR_LAYOUT,
            ),
            (
                "maven",
                hort_domain::types::ArtifactKind::MavenPom,
                &pom.name,
                &pom.version,
                &pom.path,
                &POM_LAYOUT,
            ),
            (
                "oci",
                hort_domain::types::ArtifactKind::OciBlob,
                &oci_blob_coords().name,
                &None,
                &blob_path,
                &OCI_BLOB_LAYOUT,
            ),
        ] {
            let handler = handlers.get(format).expect("compiled in");
            let mut row = hort_formats::test_support::artifact_row_at(path);
            row.name.clone_from(name);
            row.version.clone_from(version);
            assert_eq!(handler.scan_kind(&row), kind, "{path}");
            assert_eq!(
                hort_domain::ports::format_handler::payload_layout_of(handler.as_ref(), kind, &row)
                    .as_ref(),
                Some(fixture),
                "{kind}"
            );
        }
    }

    fn composite_target<'a>(
        coords: &'a hort_domain::types::ArtifactCoords,
        image: &'a ComposedImage,
    ) -> ScanTarget<'a> {
        ScanTarget {
            unit: ScanUnit::Image(image),
            format: "oci",
            coords,
            kind: hort_domain::types::ArtifactKind::OciManifest,
            layout: None,
            // A manifest is the composition, not a layer of one.
            layer_role: hort_domain::ports::scanner::LayerRole::Unknown,
        }
    }

    fn jar_target<'a>(
        hash: &'a Ch,
        coords: &'a hort_domain::types::ArtifactCoords,
    ) -> ScanTarget<'a> {
        ScanTarget {
            unit: ScanUnit::Blob(hash),
            format: "maven",
            coords,
            kind: hort_domain::types::ArtifactKind::MavenJar,
            layout: Some(&JAR_LAYOUT),
            layer_role: hort_domain::ports::scanner::LayerRole::Unknown,
        }
    }

    fn pom_target<'a>(
        hash: &'a Ch,
        coords: &'a hort_domain::types::ArtifactCoords,
    ) -> ScanTarget<'a> {
        ScanTarget {
            unit: ScanUnit::Blob(hash),
            format: "maven",
            coords,
            kind: hort_domain::types::ArtifactKind::MavenPom,
            layout: Some(&POM_LAYOUT),
            layer_role: hort_domain::ports::scanner::LayerRole::Unknown,
        }
    }

    fn oci_blob_coords() -> hort_domain::types::ArtifactCoords {
        hort_domain::types::ArtifactCoords {
            name: "library/nginx".to_string(),
            name_as_published: "library/nginx".to_string(),
            version: None,
            path: "blobs/sha256:aaaa".to_string(),
            format: hort_domain::entities::repository::RepositoryFormat::Oci,
            metadata: serde_json::Value::Null,
        }
    }

    /// An OCI-layer scan target: the `Rootfs`-mode kind whose
    /// materialisation *extracts*, which is what makes the materialised
    /// tree's completeness observable to a test.
    fn oci_blob_target<'a>(
        hash: &'a Ch,
        coords: &'a hort_domain::types::ArtifactCoords,
    ) -> ScanTarget<'a> {
        ScanTarget {
            unit: ScanUnit::Blob(hash),
            format: "oci",
            coords,
            kind: hort_domain::types::ArtifactKind::OciBlob,
            layout: Some(&OCI_BLOB_LAYOUT),
            // The layer fixtures stand in for a manifest declaring these
            // bytes among an image's layers — which is the only thing
            // that earns the rootfs materialisation (ADR 0064 D6).
            layer_role: hort_domain::ports::scanner::LayerRole::ImageLayer,
        }
    }

    /// Build a gzip-tar from `(path, entry_type, body_or_link_target)`
    /// triples; a link entry carries its target in the third element and
    /// no body. Mirrors the builder in [`crate::workspace`]'s own tests —
    /// each is private to its module's `#[cfg(test)]` tree.
    fn gzip_tar_typed(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, body) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(*kind);
            header.set_mode(0o644);
            let is_link = *kind == tar::EntryType::Symlink || *kind == tar::EntryType::Link;
            let payload: &[u8] = if is_link { &[] } else { body };
            header.set_size(payload.len() as u64);
            if is_link {
                header
                    .set_link_name(std::str::from_utf8(body).expect("link name is utf-8"))
                    .expect("set_link_name");
            }
            header.set_path(path).expect("set_path");
            header.set_cksum();
            builder.append(&header, payload).expect("append");
        }
        let tar = builder.into_inner().expect("finish tar");
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&tar).expect("gz write");
        enc.finish().expect("gz finish")
    }

    fn cfg() -> TrivyConfig {
        TrivyConfig {
            trivy_bin: PathBuf::from("/usr/local/bin/trivy"),
            db_dir: Some(PathBuf::from("/var/cache/trivy")),
            timeout: Duration::from_secs(120),
            max_artifact_size: 8 * 1024 * 1024 * 1024,
            max_report_size: 256 * 1024 * 1024,
            severity_filter: vec!["CRITICAL", "HIGH"],
            subprocess_ca_bundle: None,
        }
    }

    fn trivy(config: TrivyConfig, storage: Arc<dyn P>) -> TrivyAdapter {
        TrivyAdapter::new(config, storage)
    }

    fn adapter() -> TrivyAdapter {
        trivy(cfg(), StubStorage::unused())
    }

    // -- produces_verdict_for: the leaf's claim, returned unchanged -------

    /// The member the orchestrator asks is the claim a consumer without
    /// this adapter reads — one answer, sampled here at each of the
    /// claim's rows (the leaf asserts it over every shape): the
    /// composition by role, a layout one target reads, a layout needing
    /// two, and an unlaid-out row of either other role.
    #[test]
    fn produces_verdict_for_is_the_claim_its_leaf_states() {
        use hort_domain::types::CompositionRole;

        let installed = EvidenceClasses::only(EvidenceClass::Installed);
        let jar = PayloadLayout::new(
            PayloadShape::SingleFile {
                leaf: PathSegment::literal("a-1.0.jar"),
            },
            installed,
        );
        let two_targets = PayloadLayout::new(
            PayloadShape::Opaque,
            installed.with(EvidenceClass::Declaration),
        );
        let a = adapter();
        for (shape, expected) in [
            (RowShape::new(CompositionRole::Composition, None), true),
            (RowShape::new(CompositionRole::Neither, Some(&jar)), true),
            (
                RowShape::new(CompositionRole::Neither, Some(&two_targets)),
                true,
            ),
            (RowShape::new(CompositionRole::Neither, None), false),
            (RowShape::new(CompositionRole::Constituent, None), false),
        ] {
            assert_eq!(a.produces_verdict_for(&shape), expected, "{shape:?}");
            assert_eq!(
                hort_scanner_claim_trivy::produces_verdict_for(&shape),
                expected,
                "{shape:?}"
            );
        }
        assert_eq!(a.evidence_basis(), hort_scanner_claim_trivy::EVIDENCE_BASIS);
    }

    #[test]
    fn name_is_lowercase_trivy() {
        assert_eq!(adapter().name(), "trivy");
    }

    #[test]
    fn scan_argv_starts_with_fs_subcommand() {
        let argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan");
        assert_eq!(argv[0], "fs");
    }

    #[test]
    fn scan_argv_emits_format_json() {
        let argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan");
        let i = argv.iter().position(|s| s == "--format").unwrap();
        assert_eq!(argv[i + 1], "json");
    }

    #[test]
    fn scan_argv_emits_quiet_flag() {
        let argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan");
        assert!(argv.iter().any(|s| s == "--quiet"), "argv: {argv:?}");
    }

    #[test]
    fn scan_argv_emits_severity_filter_csv() {
        let argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan");
        let i = argv.iter().position(|s| s == "--severity").unwrap();
        assert_eq!(argv[i + 1], "CRITICAL,HIGH");
    }

    #[test]
    fn scan_argv_emits_cache_dir_when_db_dir_set() {
        let argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan");
        let i = argv.iter().position(|s| s == "--cache-dir").unwrap();
        assert_eq!(argv[i + 1], "/var/cache/trivy");
    }

    #[test]
    fn scan_argv_omits_cache_dir_when_db_dir_unset() {
        let mut c = cfg();
        c.db_dir = None;
        let a = trivy(c, StubStorage::unused());
        let argv = a.scan_argv(ScanMode::Fs, "/tmp/scan");
        assert!(
            !argv.iter().any(|s| s == "--cache-dir"),
            "argv must not include --cache-dir: {argv:?}"
        );
    }

    #[test]
    fn scan_argv_target_dir_is_last_argument() {
        let argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan-here");
        assert_eq!(argv.last().map(String::as_str), Some("/tmp/scan-here"));
    }

    #[test]
    fn scan_argv_emits_timeout_in_seconds() {
        let argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan");
        let i = argv.iter().position(|s| s == "--timeout").unwrap();
        assert_eq!(argv[i + 1], "120s");
    }

    #[test]
    fn scan_argv_omits_severity_filter_when_empty() {
        let mut c = cfg();
        c.severity_filter = Vec::new();
        let a = trivy(c, StubStorage::unused());
        let argv = a.scan_argv(ScanMode::Fs, "/tmp/scan");
        assert!(!argv.iter().any(|s| s == "--severity"), "argv: {argv:?}");
    }

    #[test]
    fn scan_argv_uses_the_rootfs_subcommand_for_an_extracted_layer() {
        let argv = adapter().scan_argv(ScanMode::Rootfs, "/tmp/scan");
        assert_eq!(
            argv[0], "rootfs",
            "an extracted image layer is only read by the rootfs target"
        );
        // Every other flag is identical between the two targets, so the
        // rest of the argv must not drift from the `fs` form.
        let fs_argv = adapter().scan_argv(ScanMode::Fs, "/tmp/scan");
        assert_eq!(argv[1..], fs_argv[1..]);
    }

    /// A composed image is handed over as a local OCI layout:
    /// `trivy image --input <dir>`. The `--input` is load-bearing —
    /// `trivy image` reads a positional argument as a *registry
    /// reference* and would try to resolve the directory path as one.
    #[test]
    fn scan_argv_hands_a_composed_layout_to_the_image_target_through_input() {
        let argv = adapter().scan_argv(ScanMode::Image, "/tmp/layout");
        assert_eq!(argv[0], "image");
        assert_eq!(
            argv[argv.len() - 2..],
            ["--input".to_string(), "/tmp/layout".to_string()],
            "a local layout is an --input, never a positional reference: {argv:?}"
        );
        // Every other flag is identical to the other two targets, which
        // is what keeps the severity filter, the timeout and the DB cache
        // from drifting per mode.
        let fs_argv = adapter().scan_argv(ScanMode::Fs, "/tmp/layout");
        assert_eq!(argv[1..argv.len() - 2], fs_argv[1..fs_argv.len() - 1]);
    }

    // -- empty-report diagnostics ---------------------------------------

    #[test]
    fn stderr_tail_keeps_the_last_bytes_and_trims_whitespace() {
        assert_eq!(
            stderr_tail(b"\n  db download failed  \n"),
            "db download failed"
        );
        assert_eq!(stderr_tail(b""), "");
        let long: Vec<u8> = std::iter::repeat_n(b'a', STDERR_TAIL_BYTES)
            .chain(b"THE-LAST-WORDS".iter().copied())
            .collect();
        let tail = stderr_tail(&long);
        assert_eq!(tail.len(), STDERR_TAIL_BYTES);
        assert!(
            tail.ends_with("THE-LAST-WORDS"),
            "the tail is what Trivy said last, not what it said first"
        );
    }

    /// A cut landing mid-codepoint must not cost the diagnostic. Lossy
    /// decoding turns the partial byte into a replacement character and
    /// the rest of the text survives.
    #[test]
    fn stderr_tail_survives_a_cut_inside_a_multibyte_character() {
        let mut bytes = vec![b'z'; STDERR_TAIL_BYTES];
        bytes.extend_from_slice("é ok".as_bytes());
        let tail = stderr_tail(&bytes);
        assert!(tail.ends_with("ok"), "{tail}");
    }

    #[test]
    fn health_argv_is_just_version() {
        assert_eq!(adapter().health_argv(), vec!["--version".to_string()]);
    }

    #[test]
    fn default_config_uses_trivy_bin_and_full_severity_set() {
        let c = TrivyConfig::default();
        assert_eq!(c.trivy_bin, PathBuf::from("trivy"));
        assert!(c.db_dir.is_none());
        assert_eq!(c.timeout, Duration::from_secs(300));
        assert_eq!(c.severity_filter, vec!["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
        // Default artifact-size cap is a few GB: large enough not to
        // false-positive on real OCI layers, small enough to keep a
        // single hung/oversize artifact from OOM-ing the worker.
        assert_eq!(c.max_artifact_size, 8 * 1024 * 1024 * 1024);
        // Default report-drain cap is 256 MiB: comfortably above any
        // legitimate findings JSON, small enough that a runaway /
        // adversarial report cannot OOM the worker before the wall-clock
        // timeout fires.
        assert_eq!(c.max_report_size, 256 * 1024 * 1024);
        // Default leaves SSL_CERT_FILE untouched on spawned subprocesses.
        // Operators get the merged bundle by configuring
        // `HORT_EXTRA_CA_BUNDLE` at the worker boundary; that path is
        // wired in by the worker composition root.
        assert!(c.subprocess_ca_bundle.is_none());
    }

    /// When `subprocess_ca_bundle` is `Some`, `apply_subprocess_ca` sets
    /// `SSL_CERT_FILE` on the supplied Command. Without setting it
    /// (default = `None`), the env stays untouched.
    ///
    /// We can't easily inspect `Command`'s env map directly through
    /// the public API, but we CAN observe the effect end-to-end via
    /// a child that prints `${SSL_CERT_FILE:-unset}`. This keeps the
    /// test self-contained (no ghost-binary fixtures).
    #[tokio::test]
    async fn apply_subprocess_ca_sets_ssl_cert_file_when_configured() {
        // Build a minimal adapter with a known bundle path.
        let tmp = tempfile::NamedTempFile::new().expect("tempfile");
        let bundle_path = tmp.path().to_path_buf();
        let mut c = cfg();
        c.subprocess_ca_bundle = Some(bundle_path.clone());

        let a = trivy(c, StubStorage::unused());

        // Spawn `sh -c 'echo ${SSL_CERT_FILE:-unset}'` through
        // apply_subprocess_ca to confirm the env-var lands on the
        // child. `sh` is provided by the dev sandbox; the test gate
        // skips on hosts that lack it.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf %s \"${SSL_CERT_FILE:-unset}\""])
            .stdout(Stdio::piped());
        a.apply_subprocess_ca(&mut cmd);
        // dev host lacks `sh` → skip the test cleanly.
        let Ok(out) = cmd.output().await else { return };
        assert!(out.status.success(), "sh subprocess should succeed");
        let stdout = String::from_utf8(out.stdout).expect("utf-8");
        assert_eq!(
            stdout,
            bundle_path.to_string_lossy(),
            "SSL_CERT_FILE must reach the spawned subprocess"
        );
    }

    /// Default (no bundle) leaves SSL_CERT_FILE alone — the spawned
    /// subprocess inherits the parent process's value (or the absence
    /// of one), preserving the default behaviour for deployments that
    /// don't set `HORT_EXTRA_CA_BUNDLE`.
    #[tokio::test]
    async fn apply_subprocess_ca_default_leaves_ssl_cert_file_untouched() {
        let a = trivy(cfg(), StubStorage::unused());

        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf %s \"${SSL_CERT_FILE:-unset}\""])
            .env_remove("SSL_CERT_FILE")
            .stdout(Stdio::piped());
        a.apply_subprocess_ca(&mut cmd);
        let Ok(out) = cmd.output().await else { return };
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).expect("utf-8");
        assert_eq!(
            stdout, "unset",
            "default cfg() must leave SSL_CERT_FILE unset on the spawned subprocess"
        );
    }

    // -- scan() / health_check() runtime smoke (no real binary needed) --------

    #[tokio::test]
    async fn scan_propagates_storage_get_failure() {
        let a = trivy(TrivyConfig::default(), Arc::new(StubStorage(Get::NotFound)));
        let h = sample_hash();
        let c = jar_coords();
        let r = a.scan(&jar_target(&h, &c), None).await;
        assert!(matches!(r, Err(DomainError::NotFound { .. })));
    }

    #[tokio::test]
    async fn health_check_with_missing_binary_returns_invariant_error() {
        let c = TrivyConfig {
            trivy_bin: PathBuf::from("/no/such/trivy/binary/exists/here"),
            ..TrivyConfig::default()
        };
        let a = trivy(c, StubStorage::unused());
        let r = a.health_check().await;
        match r {
            Err(DomainError::Invariant(msg)) => {
                assert!(msg.contains("trivy adapter"), "{msg}");
                assert!(msg.contains("not found"), "{msg}");
            }
            other => panic!("expected Invariant error, got {other:?}"),
        }
    }

    // -- bounded report drain -------------------------------------------

    use hort_domain::ports::scanner::SCAN_REPORT_TOO_LARGE_MARKER;

    /// The bounded drain stops at the cap and reports the trip.
    /// A payload strictly larger than the cap is detected (`tripped ==
    /// true`) and the buffer is bounded to `cap + 1` bytes (NOT the
    /// whole input) — no unbounded allocation.
    #[tokio::test]
    async fn drain_capped_trips_and_bounds_allocation_on_over_cap_input() {
        let cap: u64 = 16;
        // 10 KiB of input — far over the 16-byte cap.
        let mut src = Cursor::new(vec![b'x'; 10 * 1024]);
        let (buf, tripped) = drain_capped(&mut src, cap).await.expect("drain");
        assert!(tripped, "an over-cap payload must trip the cap");
        assert_eq!(
            buf.len() as u64,
            cap + 1,
            "the bounded drain must read at most cap+1 bytes, not the whole 10 KiB input"
        );
    }

    /// A payload of EXACTLY the cap does NOT false-positive: it
    /// reads `cap` bytes, hits EOF, and `tripped` stays false. This is
    /// the boundary the `.take(cap + 1)` design guarantees.
    #[tokio::test]
    async fn drain_capped_exactly_cap_bytes_does_not_trip() {
        let cap: u64 = 32;
        let mut src = Cursor::new(vec![b'y'; cap as usize]);
        let (buf, tripped) = drain_capped(&mut src, cap).await.expect("drain");
        assert!(
            !tripped,
            "a report of exactly cap bytes must NOT trip (no false positive)"
        );
        assert_eq!(buf.len() as u64, cap);
    }

    /// An under-cap payload drains fully and does not trip.
    #[tokio::test]
    async fn drain_capped_under_cap_drains_fully() {
        let cap: u64 = 1024;
        let mut src = Cursor::new(b"small report".to_vec());
        let (buf, tripped) = drain_capped(&mut src, cap).await.expect("drain");
        assert!(!tripped);
        assert_eq!(buf, b"small report");
    }

    /// When the child's stdout exceeds the configured `max_report_size`,
    /// `run_scan` kills the child and returns the
    /// distinguishable "report exceeded cap" `Invariant` error (the
    /// shape the orchestrator routes to `ScanIndeterminate`). Uses a
    /// real child: the checked-in fake Trivy floods stdout when invoked
    /// through the flood symlink, regardless of argv.
    #[tokio::test]
    async fn run_scan_over_cap_stdout_kills_child_and_returns_report_too_large() {
        // Skip cleanly on hosts without `/bin/sh` (the dev sandbox has it).
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let script = fake_trivy_link(&dir, "flood");
        let c = TrivyConfig {
            trivy_bin: script.clone(),
            // 1 KiB cap, far below the ~1 MiB the script emits.
            max_report_size: 1024,
            ..TrivyConfig::default()
        };
        let a = trivy(c, StubStorage::unused());
        match a.run_scan(ScanMode::Fs, "/tmp/ignored").await {
            Err(DomainError::Invariant(msg)) => {
                assert!(
                    msg.contains(SCAN_REPORT_TOO_LARGE_MARKER),
                    "cap-hit error must carry the report-too-large marker: {msg}"
                );
                assert!(msg.contains("trivy adapter"), "{msg}");
            }
            other => panic!("expected report-too-large Invariant, got {other:?}"),
        }
    }

    // -- "nothing analysable" vs "clean" ----------------------------------

    /// Put `stdout_json` beside a symlink to the checked-in fake `trivy`,
    /// point the adapter at the symlink, and scan the given target.
    ///
    /// A real binary standing in for Trivy is what makes the
    /// `Results`-present / `Results`-absent distinction testable at all:
    /// it is a property of the report the child emits, not of anything
    /// the adapter can be asked directly.
    #[cfg(unix)]
    async fn scan_against_fake_trivy_target(
        stdout_json: &str,
        target: &ScanTarget<'_>,
    ) -> DomainResult<ScanAnalysis> {
        scan_against_fake_trivy_with_payload(stdout_json, target, b"PK\x03\x04fake payload").await
    }

    /// [`scan_against_fake_trivy_target`] with the stored payload under
    /// the adapter's control, for the targets whose materialisation
    /// *extracts* — where what the workspace ends up holding is part of
    /// what the test is asserting.
    #[cfg(unix)]
    async fn scan_against_fake_trivy_with_payload(
        stdout_json: &str,
        target: &ScanTarget<'_>,
        payload: &[u8],
    ) -> DomainResult<ScanAnalysis> {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("report.json"), format!("{stdout_json}\n"))
            .expect("write fake Trivy report");
        let script = fake_trivy_link(&dir, "report");
        let c = TrivyConfig {
            trivy_bin: script,
            ..TrivyConfig::default()
        };
        let a = trivy(c, StubStorage::bytes(payload));
        a.scan(target, None).await
    }

    /// [`scan_against_fake_trivy_target`] against a Maven-JAR (`Rootfs`
    /// mode) target — the shape most of this module's fake-Trivy tests
    /// want.
    #[cfg(unix)]
    async fn scan_against_fake_trivy(stdout_json: &str) -> DomainResult<ScanAnalysis> {
        let h = sample_hash();
        let coords = jar_coords();
        scan_against_fake_trivy_target(stdout_json, &jar_target(&h, &coords)).await
    }

    /// A report with no `Results` section means no analyzer claimed
    /// anything in the workspace. In `Rootfs` mode that is the post-build
    /// analyzers claiming nothing, not the artifact having no package
    /// surface — so over a Java archive, a row that is nobody's
    /// constituent, it holds the artifact rather than releasing it.
    ///
    /// The line it logs carries the tree it walked: where the row is held,
    /// that listing is what tells "nothing here to claim" from a tree this
    /// adapter built wrong.
    #[cfg(unix)]
    #[tracing_test::traced_test]
    #[tokio::test]
    async fn a_report_with_no_results_in_rootfs_mode_holds_a_row_of_its_own() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        for report in [r#"{}"#, r#"{"Results":null}"#, r#"{"Results":[]}"#] {
            let analysis = scan_against_fake_trivy(report)
                .await
                .expect("the child exited 0, so the scan itself succeeded");
            assert_eq!(
                as_the_gate_reads_it(&analysis),
                Err((
                    NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport),
                    true
                )),
                "report {report} over a rootfs target is an absence of analysis, which holds \
                 a JAR"
            );
        }
        assert!(logs_contain("no analyzer claimed anything"));
        assert!(logs_contain("materialised="));
    }

    /// **The S9b-2 regression.** What an empty `rootfs` report is about
    /// rests on the analyzers having walked the whole archive. The
    /// extractor never materialises a link entry, so a layer whose only
    /// analyzer-visible package path is a symlink is handed to Trivy
    /// *without that path*: the report comes back empty and is about a
    /// tree that is not the artifact, which its own cause says.
    ///
    /// The fixture is the shape that makes it concrete — a package
    /// database reachable only as `var/lib/dpkg/status`, a symlink to a
    /// regular file in the same layer. Before the fix this scan returned
    /// `NotApplicable`, which does not gate, so the layer released under
    /// `ScanSucceeded` without its package database ever being read.
    ///
    /// The two values are still different answers, and this adapter's job
    /// is to return the right one — but *what* the gating one costs the
    /// layer is `NotAnalysable::gates_release`'s call, not this
    /// assertion's, and that call reads the artifact's kind alone. On a
    /// composition constituent it no longer holds the layer, because the
    /// composition is where that symlink is materialised and the package
    /// database read (ADR 0064 D2). On every other kind it is the
    /// fail-closed hold this test was written for.
    #[cfg(unix)]
    #[tracing_test::traced_test]
    #[tokio::test]
    async fn a_rootfs_report_with_no_results_over_a_tree_missing_link_entries_is_a_hold() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let h = sample_hash();
        let coords = oci_blob_coords();
        let payload = gzip_tar_typed(&[
            (
                "usr/share/dpkg-status",
                tar::EntryType::Regular,
                b"Package: zlib1g\n",
            ),
            (
                "var/lib/dpkg/status",
                tar::EntryType::Symlink,
                b"../../../usr/share/dpkg-status",
            ),
        ]);
        let analysis = scan_against_fake_trivy_with_payload(
            r#"{"Results":[]}"#,
            &oci_blob_target(&h, &coords),
            &payload,
        )
        .await
        .expect("the child exited 0, so the scan itself succeeded");
        assert_eq!(
            analysis,
            ScanAnalysis::NothingAnalysable(NotAnalysable::NoAnalyzerMatched(
                NoAnalyzerCause::RootfsLinksSkipped,
            )),
            "an empty report over a tree whose link entries were skipped is a surface that \
             went unassessed, not a completed fact about the artifact"
        );
        assert_ne!(
            analysis,
            ScanAnalysis::NothingAnalysable(NotAnalysable::NotApplicable),
            "a partial tree's empty report is no statement that the layer has no package surface"
        );
        assert!(logs_contain("link entries were not materialised"));
        assert!(logs_contain("skipped_links=1"));
    }

    /// The other half of the same claim: an extracted layer with **no**
    /// link entries and an empty report is the plain empty-report
    /// abstention, its own value — and on a layer, whose filesystem the
    /// composition binding it assesses, it does not hold. Asserted over the
    /// same extracting target as the test above, because the single-file
    /// `jar` target cannot tell the two apart.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_rootfs_report_with_no_results_over_a_whole_tree_does_not_hold_a_layer() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let h = sample_hash();
        let coords = oci_blob_coords();
        let payload = gzip_tar_typed(&[("srv/app/readme.txt", tar::EntryType::Regular, b"hi")]);
        let analysis = scan_against_fake_trivy_with_payload(
            r#"{"Results":[]}"#,
            &oci_blob_target(&h, &coords),
            &payload,
        )
        .await
        .expect("the child exited 0, so the scan itself succeeded");
        let why = NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport);
        assert_eq!(
            analysis,
            ScanAnalysis::NothingAnalysable(why),
            "every entry was materialised, so this is the walk's own empty report"
        );
        assert!(
            !why.gates_release(hort_domain::types::CompositionRole::Constituent),
            "a layer's absent analysis belongs to the composition that binds it"
        );
    }

    /// The `Fs`-mode counterpart: one artifact's analyzer either engages
    /// or it does not, so an empty report there stays the absence of a
    /// verdict — it must NOT come back as an empty finding list (a clean
    /// verdict) nor as `NotApplicable` (no hold).
    #[cfg(unix)]
    #[tracing_test::traced_test]
    #[tokio::test]
    async fn a_report_with_no_results_in_fs_mode_is_nothing_analysable_not_clean() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let h = sample_hash();
        let coords = pom_coords();
        for report in [r#"{}"#, r#"{"Results":null}"#, r#"{"Results":[]}"#] {
            let analysis = scan_against_fake_trivy_target(report, &pom_target(&h, &coords))
                .await
                .expect("the child exited 0, so the scan itself succeeded");
            assert_eq!(
                analysis,
                ScanAnalysis::NothingAnalysable(NotAnalysable::NoAnalyzerMatched(
                    NoAnalyzerCause::FsEmptyReport
                )),
                "report {report} over an fs target must not be read as a clean verdict"
            );
        }
        assert!(logs_contain("report carries no analysed target"));
        assert!(logs_contain("subcommand=\"fs\""));
    }

    /// The composite's own answer to the same question: an assembled
    /// composition whose report names no analysed target is the
    /// analyzers agreeing the composed filesystem carries no package
    /// surface — a completed fact about the image, which does not hold
    /// it. A from-scratch image is the population:
    /// `registry.k8s.io/pause:3.10` is three blobs and the pinned Trivy
    /// answers `Results: null` over it, exit 0, empty stderr.
    ///
    /// **What makes that reading available here and not on the `fs` arm
    /// is an upstream guarantee, so it is asserted beside the two
    /// outcomes that are its complement** (the next two tests): a
    /// composed-image layout is returned whole or not at all, so "the
    /// scanner did not read what hort assembled" cannot reach this line.
    /// Were a partial layout ever returnable as assembled, those two
    /// would be the tests that notice.
    #[cfg(unix)]
    #[tracing_test::traced_test]
    #[tokio::test]
    async fn a_report_with_no_results_in_image_mode_is_a_completed_not_applicable_fact() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let coords = oci_manifest_coords();
        let image = composed_image();
        for report in [r#"{}"#, r#"{"Results":null}"#, r#"{"Results":[]}"#] {
            let analysis =
                scan_against_fake_trivy_target(report, &composite_target(&coords, &image))
                    .await
                    .expect("the child exited 0, so the scan itself succeeded");
            let why = NotAnalysable::NotApplicable;
            assert_eq!(
                analysis,
                ScanAnalysis::NothingAnalysable(why),
                "report {report} over an assembled composition is a completed fact about the \
                 image, not an unassessed surface"
            );
            assert!(
                !why.gates_release(hort_domain::types::CompositionRole::Composition),
                "an image with no package surface anywhere has nothing for a hold to wait on"
            );
        }
        assert!(logs_contain(
            "carries no package surface — nothing to assess"
        ));
        assert!(logs_contain("composed image layout listing"));
    }

    /// **Pin 1 of the guarantee the arm above rests on.** A composition
    /// whose constituents are not all in storage never reaches the CLI,
    /// and the outcome is the one no assembled composition can produce —
    /// which still gates. The bogus binary path is the proof that no
    /// invocation happened: reaching it would surface as a "not found"
    /// `Invariant`.
    ///
    /// This is the assertion that fails if a partial layout ever becomes
    /// returnable as an assembled one: the absent constituent would then
    /// reach the `image`-mode arm, and the arm above would release it.
    #[tokio::test]
    async fn an_absent_constituent_is_an_incomplete_composition_that_still_gates() {
        let c = TrivyConfig {
            trivy_bin: PathBuf::from("/no/such/trivy/binary/exists/here"),
            ..TrivyConfig::default()
        };
        let adapter = trivy(
            c,
            Arc::new(StubStorage(Get::AllButAbsent(
                b"constituent bytes".to_vec(),
                last_layer_of_composed_image(),
            ))) as Arc<dyn StoragePort>,
        );
        let coords = oci_manifest_coords();
        let image = composed_image();
        let analysis = adapter
            .scan(&composite_target(&coords, &image), None)
            .await
            .expect("an unassemblable composition is an abstention, not a backend failure");
        // Named once and asserted twice — which outcome the adapter
        // produced, and what that outcome costs the manifest. A
        // destructure would need an arm no input can reach.
        let why = NotAnalysable::IncompleteComposition;
        assert_eq!(
            analysis,
            ScanAnalysis::NothingAnalysable(why),
            "\"I could not build the image\" must not arrive looking like \
             \"I built it and it reported nothing\""
        );
        assert!(
            why.gates_release(hort_domain::types::CompositionRole::Composition),
            "an image that was never assembled is an image whose filesystem went \
             unassessed, and it is held for it"
        );
        assert_ne!(
            why,
            NotAnalysable::NotApplicable,
            "the value the assembled-and-empty arm produces must be unreachable from an \
             incomplete composition"
        );
    }

    /// **Pin 2 of the same guarantee.** The same shape of refusal with a
    /// **failed** read instead of an absence is an `Err` — the path the
    /// orchestrator already reschedules under the scan job's attempt
    /// budget — and emphatically not an abstention. Folding it into one
    /// would turn a storage hiccup into a statement about the image, and
    /// a partial layout returnable as assembled would turn it into a
    /// release.
    #[tokio::test]
    async fn a_transient_constituent_read_failure_is_an_error_not_an_abstention() {
        let c = TrivyConfig {
            trivy_bin: PathBuf::from("/no/such/trivy/binary/exists/here"),
            ..TrivyConfig::default()
        };
        let adapter = trivy(
            c,
            Arc::new(StubStorage(Get::AllButBroken(
                b"constituent bytes".to_vec(),
                last_layer_of_composed_image(),
            ))) as Arc<dyn StoragePort>,
        );
        let coords = oci_manifest_coords();
        let image = composed_image();
        let rendered = adapter
            .scan(&composite_target(&coords, &image), None)
            .await
            .expect_err("a transient refusal must not arrive as a no-verdict")
            .to_string();
        assert!(rendered.contains("did not complete"), "{rendered}");
        assert!(
            rendered.contains("object store returned 503"),
            "the backend's own words survive: {rendered}"
        );
    }

    /// The other side of the same distinction: a report that *does* carry
    /// an analysed target with no vulnerabilities IS a clean verdict.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_report_with_an_analysed_target_and_no_vulnerabilities_is_a_clean_verdict() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let report = r#"{"Results":[{"Target":"app-1.0.0.jar","Class":"lang-pkgs","Type":"jar"}]}"#;
        let analysis = scan_against_fake_trivy(report).await.expect("scan");
        assert_eq!(
            analysis,
            ScanAnalysis::clean(),
            "an analysed target with no vulnerabilities is a real clean verdict"
        );
    }

    /// And a report carrying a vulnerability lowers into findings.
    #[cfg(unix)]
    #[tracing_test::traced_test]
    #[tokio::test]
    async fn a_report_with_a_vulnerability_is_a_verdict_with_findings() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let report = r#"{"Results":[{"Target":"app-1.0.0.jar","Class":"lang-pkgs","Type":"jar",
            "Vulnerabilities":[{"VulnerabilityID":"CVE-2021-44228",
            "PkgName":"org.apache.logging.log4j:log4j-core",
            "InstalledVersion":"2.14.1","Severity":"CRITICAL"}]}]}"#;
        let analysis = scan_against_fake_trivy(report).await.expect("scan");
        match analysis {
            ScanAnalysis::Analysed(findings) => {
                assert_eq!(findings.len(), 1);
                assert_eq!(findings[0].vulnerability_id, "CVE-2021-44228");
            }
            other => panic!("expected a verdict with findings, got {other:?}"),
        }
        assert!(logs_contain("scan completed"));
        assert!(logs_contain("finding_count=1"));
    }

    // -- a source distribution: two targets over one materialisation -----

    /// What the measurement saw `rootfs` answer over a PEP 517 sdist with
    /// no egg metadata: no analysed target at all.
    const NO_RESULTS: &str = r#"{"Results":null}"#;

    /// What `fs` answers over the same tree: the declaration the project
    /// keeps beside its source, read by the analyzer the `rootfs` target
    /// does not run.
    const JINJA2_UNDER_FS: &str = r#"{"Results":[{"Target":"flask-3.1.3/requirements/docs.txt",
        "Class":"lang-pkgs","Type":"pip","Vulnerabilities":[{"VulnerabilityID":"CVE-2019-10906",
        "PkgName":"jinja2","InstalledVersion":"2.10","Severity":"HIGH"}]}]}"#;

    /// What `rootfs` answers over a setuptools sdist: the egg metadata
    /// only that target reads — here naming a vulnerable release of the
    /// distribution itself.
    const SIX_UNDER_ROOTFS: &str = r#"{"Results":[{"Target":"six-1.17.0/six.egg-info/PKG-INFO",
        "Class":"lang-pkgs","Type":"python-pkg","Vulnerabilities":[{"VulnerabilityID":"CVE-0000-0001",
        "PkgName":"six","InstalledVersion":"1.17.0","Severity":"LOW"}]}]}"#;

    /// The egg metadata analysed, with nothing to report against it.
    const SIX_CLEAN_UNDER_ROOTFS: &str = r#"{"Results":[{"Target":"six-1.17.0/six.egg-info/PKG-INFO",
        "Class":"lang-pkgs","Type":"python-pkg"}]}"#;

    /// A PyPI sdist's coordinates, as a PyPI repository stores the row.
    fn sdist_coords() -> hort_domain::types::ArtifactCoords {
        hort_domain::types::ArtifactCoords {
            name: "flask".to_string(),
            name_as_published: "flask".to_string(),
            version: Some("3.1.3".to_string()),
            path: "simple/flask/flask-3.1.3.tar.gz".to_string(),
            format: hort_domain::entities::repository::RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        }
    }

    /// The layout the PyPI handler declares for that row — read off the
    /// registered handler, never written here, so these tests exercise
    /// the declaration production executes.
    fn sdist_layout(coords: &hort_domain::types::ArtifactCoords) -> PayloadLayout {
        let handlers = hort_formats::compiled_in_format_handlers();
        let handler = handlers.get("pypi").expect("compiled in");
        let mut row = hort_formats::test_support::artifact_row_at(&coords.path);
        row.name.clone_from(&coords.name);
        row.version.clone_from(&coords.version);
        let kind = handler.scan_kind(&row);
        assert_eq!(kind, hort_domain::types::ArtifactKind::PySdist);
        hort_domain::ports::format_handler::payload_layout_of(handler.as_ref(), kind, &row)
            .expect("an sdist has a layout")
    }

    fn sdist_target<'a>(
        hash: &'a Ch,
        coords: &'a hort_domain::types::ArtifactCoords,
        layout: &'a PayloadLayout,
    ) -> ScanTarget<'a> {
        ScanTarget {
            unit: ScanUnit::Blob(hash),
            format: "pypi",
            coords,
            kind: hort_domain::types::ArtifactKind::PySdist,
            layout: Some(layout),
            layer_role: hort_domain::ports::scanner::LayerRole::Unknown,
        }
    }

    /// An sdist a PEP 517 backend that writes no `*.egg-info/` built —
    /// flit-core and hatchling among them: `PKG-INFO` at the root, the
    /// source, and the declarations the project keeps beside it. The shape
    /// `flask 3.1.3` has.
    fn pep517_sdist() -> Vec<u8> {
        let regular = tar::EntryType::Regular;
        gzip_tar_typed(&[
            (
                "flask-3.1.3/PKG-INFO",
                regular,
                b"Metadata-Version: 2.4\nName: Flask\nVersion: 3.1.3\n",
            ),
            (
                "flask-3.1.3/pyproject.toml",
                regular,
                b"[build-system]\nbuild-backend = \"flit_core.buildapi\"\n",
            ),
            (
                "flask-3.1.3/requirements/docs.txt",
                regular,
                b"jinja2==2.10\n",
            ),
            ("flask-3.1.3/src/flask/__init__.py", regular, b""),
        ])
    }

    /// [`scan_against_fake_trivy_with_payload`] with one report per
    /// subcommand, returning the fake's invocation log beside the outcome:
    /// one `<subcommand> <directory> <files>` line per invocation, in the
    /// order they ran.
    #[cfg(unix)]
    async fn scan_against_fake_trivy_per_target(
        reports: &[(&str, &str)],
        target: &ScanTarget<'_>,
        payload: &[u8],
    ) -> (DomainResult<ScanAnalysis>, Vec<String>) {
        // An assertion rather than the skip the single-report tests above
        // use: these are the evidence that an sdist's findings are
        // reachable, and a skip would report them `ok` without having run.
        assert!(
            std::path::Path::new("/bin/sh").exists(),
            "the fake Trivy is a /bin/sh script"
        );
        let dir = tempfile::tempdir().expect("tempdir");
        for (subcommand, report) in reports {
            let path = dir.path().join(format!("report-{subcommand}.json"));
            std::fs::write(path, format!("{report}\n")).expect("write fake Trivy report");
        }
        let c = TrivyConfig {
            trivy_bin: fake_trivy_link(&dir, "report"),
            ..TrivyConfig::default()
        };
        let outcome = trivy(c, StubStorage::bytes(payload))
            .scan(target, None)
            .await;
        let log = std::fs::read_to_string(dir.path().join("invocations.log")).unwrap_or_default();
        (outcome, log.lines().map(str::to_owned).collect())
    }

    /// What a scan of a row that is no composition's constituent comes to
    /// at the release gate: the advisories it produced, or the abstention
    /// and whether that abstention holds the row. One value, so a failing
    /// assertion prints the whole chain.
    fn as_the_gate_reads_it(analysis: &ScanAnalysis) -> Result<Vec<String>, (NotAnalysable, bool)> {
        match analysis {
            ScanAnalysis::Analysed(findings) => Ok(findings
                .iter()
                .map(|f| f.vulnerability_id.clone())
                .collect()),
            ScanAnalysis::NothingAnalysable(why) => Err((
                *why,
                why.gates_release(hort_domain::types::CompositionRole::Neither),
            )),
        }
    }

    /// **The measured defect.** A PEP 517 sdist carries no egg metadata,
    /// so `rootfs` — the one target the sdist used to be read under —
    /// reports no analysed target, while `fs` over the *same tree* reads
    /// the declaration beside the source and reports an advisory. The
    /// finding is one the configured scanner delivers; reading the empty
    /// `rootfs` report as "nothing to assess" released the sdist without
    /// it ever being reachable.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_pep517_sdist_yields_the_finding_its_declarations_carry() {
        let h = sample_hash();
        let coords = sdist_coords();
        let layout = sdist_layout(&coords);
        let (analysis, _) = scan_against_fake_trivy_per_target(
            &[("rootfs", NO_RESULTS), ("fs", JINJA2_UNDER_FS)],
            &sdist_target(&h, &coords, &layout),
            &pep517_sdist(),
        )
        .await;
        let analysis = analysis.expect("every child exited 0");
        assert_eq!(
            as_the_gate_reads_it(&analysis),
            Ok(vec!["CVE-2019-10906".to_string()]),
            "the advisory is reachable under `fs` over these bytes; an empty `rootfs` report \
             read as nothing to assess, which holds nothing, releases the sdist without it"
        );
    }

    /// **And when no target claims anything, the sdist is held.** Neither
    /// target's empty report is a statement that the sdist has no package
    /// surface — `fs` and `rootfs` each read only their own half of it —
    /// so every target abstaining is an expected surface nobody judged.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_sdist_no_target_claims_anything_in_is_held() {
        let h = sample_hash();
        let coords = sdist_coords();
        let layout = sdist_layout(&coords);
        let (analysis, _) = scan_against_fake_trivy_per_target(
            &[("rootfs", NO_RESULTS), ("fs", NO_RESULTS)],
            &sdist_target(&h, &coords, &layout),
            &pep517_sdist(),
        )
        .await;
        let seen = as_the_gate_reads_it(&analysis.expect("every child exited 0"));
        assert!(
            matches!(seen, Err((_, true))),
            "no target produced a verdict, so the sdist must be held, not released: {seen:?}"
        );
    }

    /// **Two invocations, one materialisation.** Both targets read the
    /// one extracted tree — the same directory, the same files — so the
    /// CAS read and the extraction happen once and the two reports cannot
    /// disagree about the bytes. `fs` runs first: targets are run in
    /// their set order.
    #[cfg(unix)]
    #[tokio::test]
    async fn both_targets_read_one_materialised_tree() {
        let h = sample_hash();
        let coords = sdist_coords();
        let layout = sdist_layout(&coords);
        let (analysis, invocations) = scan_against_fake_trivy_per_target(
            &[("rootfs", NO_RESULTS), ("fs", JINJA2_UNDER_FS)],
            &sdist_target(&h, &coords, &layout),
            &pep517_sdist(),
        )
        .await;
        analysis.expect("every child exited 0");
        let ran: Vec<(&str, &str)> = invocations
            .iter()
            .filter_map(|line| line.split_once(' '))
            .collect();
        let subcommands: Vec<&str> = ran.iter().map(|(sub, _)| *sub).collect();
        assert_eq!(subcommands, ["fs", "rootfs"], "{invocations:?}");
        assert_eq!(
            ran[0].1, ran[1].1,
            "one directory and one tree under both targets: {invocations:?}"
        );
        assert!(
            ran[0].1.contains("./flask-3.1.3/requirements/docs.txt"),
            "the tree is the extracted sdist: {invocations:?}"
        );
    }

    /// **The targets are complementary, not ranked.** A setuptools sdist
    /// ships egg metadata only `rootfs` reads, and `fs` finds nothing in
    /// it — so the verdict `rootfs` produces stands, and `fs`'s empty
    /// report beside it holds nothing. Swapping the target rather than
    /// adding one would lose exactly this.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_sdist_whose_egg_metadata_only_rootfs_reads_keeps_that_verdict() {
        let h = sample_hash();
        let coords = sdist_coords();
        let layout = sdist_layout(&coords);
        let (analysis, _) = scan_against_fake_trivy_per_target(
            &[("rootfs", SIX_CLEAN_UNDER_ROOTFS), ("fs", NO_RESULTS)],
            &sdist_target(&h, &coords, &layout),
            &pep517_sdist(),
        )
        .await;
        assert_eq!(
            as_the_gate_reads_it(&analysis.expect("every child exited 0")),
            Ok(Vec::new()),
            "one target's verdict is the verdict; the other's abstention beside it is not a hold"
        );
    }

    /// **Findings are unioned.** Each target reads its own half of the
    /// package surface, so the verdict carries both halves' advisories,
    /// in target order.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_findings_of_both_targets_are_unioned() {
        let h = sample_hash();
        let coords = sdist_coords();
        let layout = sdist_layout(&coords);
        let (analysis, _) = scan_against_fake_trivy_per_target(
            &[("rootfs", SIX_UNDER_ROOTFS), ("fs", JINJA2_UNDER_FS)],
            &sdist_target(&h, &coords, &layout),
            &pep517_sdist(),
        )
        .await;
        assert_eq!(
            as_the_gate_reads_it(&analysis.expect("every child exited 0")),
            Ok(vec![
                "CVE-2019-10906".to_string(),
                "CVE-0000-0001".to_string()
            ]),
        );
    }

    /// **"Every target abstained" is its own value**, so the record of a
    /// held sdist says that both targets ran and neither claimed anything —
    /// not one target's cause, which would read as though only that one
    /// had been run.
    #[cfg(unix)]
    #[tokio::test]
    async fn when_every_target_abstains_the_abstention_says_all_of_them_did() {
        let h = sample_hash();
        let coords = sdist_coords();
        let layout = sdist_layout(&coords);
        let (analysis, invocations) = scan_against_fake_trivy_per_target(
            &[("rootfs", NO_RESULTS), ("fs", NO_RESULTS)],
            &sdist_target(&h, &coords, &layout),
            &pep517_sdist(),
        )
        .await;
        assert_eq!(
            analysis.expect("every child exited 0"),
            ScanAnalysis::NothingAnalysable(NotAnalysable::NoAnalyzerMatched(
                NoAnalyzerCause::AllTargetsAbstained
            ))
        );
        assert_eq!(invocations.len(), 2, "{invocations:?}");
    }

    /// **A target that errors fails the backend, verdict beside it or
    /// not.** The verdict of the target that ran would be a verdict over
    /// part of the declared surface; the error takes the retry path the
    /// orchestrator already has, bounded by the scan job's attempt budget.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_target_that_fails_fails_the_scan_even_beside_a_verdict() {
        let h = sample_hash();
        let coords = sdist_coords();
        let layout = sdist_layout(&coords);
        // No `rootfs` report and no shared one: that invocation exits
        // non-zero, after `fs` has produced its verdict.
        let (analysis, invocations) = scan_against_fake_trivy_per_target(
            &[("fs", JINJA2_UNDER_FS)],
            &sdist_target(&h, &coords, &layout),
            &pep517_sdist(),
        )
        .await;
        let refused = analysis.expect_err("a partial assessment must not arrive as a whole one");
        assert!(refused.to_string().contains("scan failed"), "{refused}");
        assert_eq!(invocations.len(), 2, "{invocations:?}");
    }

    /// The fold over reports, pure: a verdict anywhere is the verdict and
    /// carries every verdict's findings; one abstention alone keeps its
    /// cause; several abstentions are all of them.
    #[test]
    fn the_fold_is_the_backend_rule_applied_to_targets() {
        let finding = |id: &str| {
            parse_findings_from_json(
                format!(
                    r#"{{"Results":[{{"Target":"t","Class":"lang-pkgs","Type":"pip",
                    "Vulnerabilities":[{{"VulnerabilityID":"{id}","PkgName":"p",
                    "InstalledVersion":"1","Severity":"LOW"}}]}}]}}"#
                )
                .as_bytes(),
            )
            .expect("a well-formed report")
        };
        let fs_empty = NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::FsEmptyReport);
        let rootfs_empty = NotAnalysable::NoAnalyzerMatched(NoAnalyzerCause::RootfsEmptyReport);
        assert_eq!(
            fold_targets(vec![
                TargetReport::Verdict(finding("A")),
                TargetReport::Abstained(rootfs_empty),
                TargetReport::Verdict(finding("B")),
            ]),
            ScanAnalysis::Analysed([finding("A"), finding("B")].concat())
        );
        assert_eq!(
            fold_targets(vec![
                TargetReport::Abstained(fs_empty),
                TargetReport::Verdict(Vec::new()),
            ]),
            ScanAnalysis::clean(),
            "an analysed target with nothing to report is a verdict, and it stands"
        );
        assert_eq!(
            fold_targets(vec![TargetReport::Abstained(rootfs_empty)]),
            ScanAnalysis::NothingAnalysable(rootfs_empty)
        );
        assert_eq!(
            fold_targets(vec![
                TargetReport::Abstained(fs_empty),
                TargetReport::Abstained(rootfs_empty),
            ]),
            ScanAnalysis::NothingAnalysable(NotAnalysable::NoAnalyzerMatched(
                NoAnalyzerCause::AllTargetsAbstained
            ))
        );
    }

    /// A row whose format declares no layout for it never spawns the CLI
    /// at all — the bogus binary path proves it, since reaching the
    /// invocation would surface as a "not found" `Invariant`.
    #[tokio::test]
    async fn a_row_without_a_layout_abstains_without_invoking_the_cli() {
        let c = TrivyConfig {
            trivy_bin: PathBuf::from("/no/such/trivy/binary/exists/here"),
            ..TrivyConfig::default()
        };
        let a = trivy(c, StubStorage::unused());
        let h = sample_hash();
        let coords = jar_coords();
        let target = ScanTarget {
            unit: ScanUnit::Blob(&h),
            format: "oci",
            coords: &coords,
            kind: hort_domain::types::ArtifactKind::OciManifest,
            layout: None,
            layer_role: hort_domain::ports::scanner::LayerRole::Unknown,
        };
        let r = a.scan(&target, None).await.expect("no CLI, no error");
        assert_eq!(
            r,
            ScanAnalysis::NothingAnalysable(NotAnalysable::NotApplicable)
        );
    }

    #[tokio::test]
    async fn scan_with_missing_binary_returns_invariant_error() {
        // Stub storage with an empty payload so we get past
        // `prepare_workspace` and into the CLI invocation.
        let c = TrivyConfig {
            trivy_bin: PathBuf::from("/no/such/trivy/binary/exists/here"),
            ..TrivyConfig::default()
        };
        let a = trivy(c, StubStorage::bytes(&[]));
        let h = sample_hash();
        let c = jar_coords();
        let r = a.scan(&jar_target(&h, &c), None).await;
        assert!(matches!(r, Err(DomainError::Invariant(_))));
    }
}
