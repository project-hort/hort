use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::entities::artifact::QuarantineStatus;
use crate::entities::scan_policy::SeverityThreshold;
use crate::error::{DomainError, DomainResult};
use crate::ports::provenance::{ProvenanceHoldReason, ProvenanceRejectReason, SignerIdentity};
use crate::retention::{ExpirationReason, HeldStateEntry};
use crate::types::checksum::HashAlgorithm;
use crate::types::{
    largest_fitting_prefix, ordered_most_severe_first, ArtifactCoords, ContentHash, Finding,
};

use super::validation::{validate_json, validate_optional_string, validate_string};
use super::{DomainEvent, MAX_EVENT_JSON_BYTES};

// ---------------------------------------------------------------------------
// Validation constants
// ---------------------------------------------------------------------------

const MAX_NAME_LEN: usize = 1024;
/// Cap on a repository-relative artifact path. Mirrors the
/// `artifacts.path character varying(2048)` column width, so a payload
/// that validates here is storable and a payload that would not fit the
/// projection is rejected before it reaches the append.
const MAX_PATH_LEN: usize = 2048;
const MAX_REASON_LEN: usize = 4096;
const MAX_SCANNER_LEN: usize = 256;
const MAX_SEVERITY_COUNT: u32 = 100_000;
const MAX_NOTES_LEN: usize = 4096;
const MAX_RULE_LEN: usize = 256;
/// Cap on `PolicyViolation.message`. Operator-readable summary —
/// 4 KiB is generous for any single violation.
const MAX_MESSAGE_LEN: usize = 4096;
/// Cap on the serialised `PolicyViolation.details` JSON blob (4 KiB).
/// A violation with megabytes of structured context is a bug; the
/// scan-result event itself carries the aggregate counts.
const MAX_VIOLATION_DETAILS_SIZE: usize = 4 * 1024;
/// Maximum nesting depth for `PolicyViolation.details`. Mirrors the
/// `MAX_JSON_DEPTH` used by `policy_events`.
const MAX_VIOLATION_DETAILS_DEPTH: usize = 10;

// ---------------------------------------------------------------------------
// ArtifactIngested
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactIngested {
    pub artifact_id: Uuid,
    pub repository_id: Uuid,
    pub name: String,
    pub version: Option<String>,
    pub sha256: ContentHash,
    pub size_bytes: i64,
    pub source: IngestSource,
    /// Format-specific upload-payload metadata captured at ingest time.
    ///
    /// Opaque JSON — each `FormatHandler` owns its own schema. The event log
    /// is the source of truth; the `artifact_metadata` projection row is
    /// rebuildable from this field.
    ///
    /// Defaults to `Value::Null` (what `serde_json::Value::default()`
    /// produces) via `#[serde(default)]` so pre-field persisted events
    /// deserialise cleanly — defence-in-depth against future schema
    /// evolution. Consumers must treat this field as opaque JSON;
    /// `Null` and `{}` are semantically equivalent at read time (both
    /// yield `None` on any `.get(key)` lookup).
    #[serde(default)]
    pub metadata: serde_json::Value,
    /// Optional reference to the full payload stored in CAS, written
    /// when the payload did not fit in this event — either past the
    /// format handler's
    /// [`inline_event_budget_bytes`](crate::ports::format_handler::MetadataStrategy::inline_event_budget_bytes)
    /// or past [`MAX_EVENT_JSON_BYTES`](crate::events::MAX_EVENT_JSON_BYTES)
    /// once this event's own fields are counted.
    ///
    /// When `None`, `metadata` carries the full payload inline. When
    /// `Some(hash)`, the full JSON payload lives at `hash` in
    /// content-addressable storage and `metadata` carries the
    /// handler-extracted summary — or `Null`, when the summary did not
    /// fit either, which is an ordinary outcome for a format whose
    /// summary is itself unbounded (npm's is three dependency maps).
    /// **A reader must therefore not treat an inline `metadata` as the
    /// payload without first consulting `metadata_blob`**, which is
    /// what `ArtifactUseCase::load_full_metadata` exists to do.
    ///
    /// `#[serde(default)]` so older persisted events — which
    /// never wrote this key — deserialise as `None` under the current
    /// code. The event log is immutable; this is the forward-compat
    /// contract that avoids rewriting historical `ArtifactIngested`
    /// events when the field landed.
    #[serde(default)]
    pub metadata_blob: Option<ContentHash>,
    /// Best-effort upstream publish-time hint captured at ingest time
    /// (packument `time[<version>]`, PyPI
    /// `upload_time_iso_8601`, cargo `.crate` tarball `Last-Modified`,
    /// OCI blob `Last-Modified`). `None` for direct uploads and for
    /// proxied ingests where the upstream omitted / served an
    /// unparseable hint.
    ///
    /// **Why on the event, not only on the projection:** the ingest path
    /// derives `quarantine_window_start` from this value under the
    /// per-upstream `trust_upstream_publish_time` opt-in. A projection
    /// rebuild from the event stream must therefore produce the *same*
    /// `Artifact.upstream_published_at` the original ingest committed —
    /// otherwise the rebuilt anchor (and the release authority that
    /// flows from it) would silently differ from the recorded history.
    /// A projection-only field would leave the event stream unable to
    /// reproduce it — the event is the source of truth.
    ///
    /// `#[serde(default)]` so older persisted events that never wrote this
    /// key deserialise as `None`. That matches the projection state of those
    /// same artifacts (the `artifacts` column was likewise `NULL` before the
    /// field was introduced) so a rebuild stays bit-identical to the live
    /// materialised row.
    #[serde(default)]
    pub upstream_published_at: Option<DateTime<Utc>>,
}

impl ArtifactIngested {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("name", &self.name, MAX_NAME_LEN)?;
        validate_optional_string("version", &self.version, MAX_NAME_LEN)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestSource {
    /// Uploaded directly by a client.
    Direct,
    /// Fetched from an upstream registry via proxy.
    Proxied,
}

// ---------------------------------------------------------------------------
// ChecksumVerified / ChecksumMismatch
// ---------------------------------------------------------------------------

/// Verification target supplied by the format handler matched the bytes
/// the storage adapter received. Lands on the `artifact:<id>` stream in
/// the same `EventStore::append` batch as `ArtifactIngested` — atomic
/// with the mint (mint-after-verify, ADR 0006).
///
/// `upstream_value` and `computed_value` are both hex-encoded; the use
/// case formats once and stores the canonical hex.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChecksumVerified {
    pub artifact_id: Uuid,
    pub algorithm: HashAlgorithm,
    pub upstream_value: String,
    pub computed_value: String,
}

impl ChecksumVerified {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

/// Verification target disagreed with the bytes the storage adapter
/// received. Lands on the `repository:<repo_id>` stream — there is NO
/// artifact id because the mismatch path never mints an artifact row
/// (mint-after-verify, ADR 0006).
///
/// `coords` carries what was attempted so the audit query
/// "show me all detected tamperings" can identify the package by name
/// rather than by an id that was never assigned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChecksumMismatch {
    pub repository_id: Uuid,
    pub coords: ArtifactCoords,
    pub format: String,
    pub algorithm: HashAlgorithm,
    pub upstream_value: String,
    pub computed_value: String,
}

impl ChecksumMismatch {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ArtifactQuarantined
// ---------------------------------------------------------------------------

/// An artifact was held under a quarantine observation window.
///
/// The payload carries the immutable observation-window **anchor**
/// (`quarantine_window_start`, ADR 0007) — `ingested_at` by default —
/// **not** a precomputed deadline. The deadline is a derived value
/// (`window_start + duration`, the duration resolved from the matched
/// `ScanPolicy`) that callers compute live via
/// [`crate::policy::effective_quarantine_deadline`]; storing it in the
/// event would freeze a stale value if the operator later changes the
/// window duration. v2 has shipped no events, so the payload shape is
/// free to carry the anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactQuarantined {
    pub artifact_id: Uuid,
    /// The immutable observation-window anchor (ADR 0007).
    pub quarantine_window_start: DateTime<Utc>,
}

impl ArtifactQuarantined {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ScanRequested / ScanCompleted
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanRequested {
    pub artifact_id: Uuid,
    pub scanner: String,
}

impl ScanRequested {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("scanner", &self.scanner, MAX_SCANNER_LEN)
    }
}

/// What kind of assessment a [`ScanCompleted`] records.
///
/// An empty `finding_count` means two very different things and the
/// audit trail has to be able to tell them apart: a backend looked at a
/// package surface and found nothing wrong, versus there was no package
/// surface to look at. Both open the release gate — an artifact that
/// structurally cannot carry a package vulnerability is outside the scan
/// axis, so the time gate alone governs it — but only the first is a
/// clean verdict, and reporting the second as one would overstate what
/// was actually checked.
///
/// The code-level definition of "nothing for this artifact to be held
/// for" is
/// [`NotAnalysable::gates_release`](crate::ports::scanner::NotAnalysable::gates_release)
/// answering `false`: always for
/// [`NotAnalysable::NotApplicable`](crate::ports::scanner::NotAnalysable::NotApplicable),
/// and for `UnsupportedContainer` / `NoAnalyzerMatched` on a constituent
/// whose composition carries the filesystem verdict (ADR 0064 D2) —
/// neither of those two says anything about the layer's bytes, and D2
/// governs the absence of an assessment exactly as it governs a finding.
/// Every other abstention is an *expected* surface that could not be
/// assessed and still fails closed, so it never reaches this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanAssessment {
    /// A backend examined the artifact. An empty finding set here **is**
    /// a clean verdict and carries the release authority of one. The
    /// `#[serde(default)]` value, so every event written before this
    /// field existed reads back as what it was: an analysed scan.
    #[default]
    Analysed,
    /// Nothing this artifact could be held for went unassessed, and so
    /// nothing was assessed either. Two populations reach it, and both
    /// are a completed assessment with nothing to assess: scan authority
    /// exists, `finding_count` is necessarily zero, and the trail says
    /// "not applicable" rather than "analysed, clean".
    ///
    /// - **No package surface by construction** — an OCI manifest row, a
    ///   non-tar OCI blob such as the image config — so every configured
    ///   backend abstained with
    ///   [`NotAnalysable::NotApplicable`](crate::ports::scanner::NotAnalysable::NotApplicable).
    /// - **A surface that is not this artifact's to assess** — an OCI
    ///   layer this adapter has no decoder for, or one whose materialised
    ///   tree no analyzer claimed, under a policy that has promoted the
    ///   composite verdict. The composition that binds the layer decodes
    ///   it, assembles it whole and carries its filesystem verdict
    ///   (ADR 0064 D2), so there is nothing here for a hold to wait on
    ///   either. The layer still releases only on its own time gate.
    NotApplicable,
}

impl ScanAssessment {
    /// Stable lowercase identifier for logs, metric labels and the job
    /// result summary. Matches the serde wire form.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Analysed => "analysed",
            Self::NotApplicable => "not_applicable",
        }
    }

    /// True when this assessment records that there was nothing to
    /// assess rather than an examination that came back clean.
    #[must_use]
    pub fn is_not_applicable(&self) -> bool {
        matches!(self, Self::NotApplicable)
    }

    /// True for the default assessment. Exists as a named predicate
    /// because it is [`ScanCompleted::assessment`]'s
    /// `skip_serializing_if` — see that field for why the default must
    /// leave no trace on the wire.
    #[must_use]
    pub fn is_analysed(&self) -> bool {
        matches!(self, Self::Analysed)
    }
}

impl std::fmt::Display for ScanAssessment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Aggregate scan-result event for a single scanner backend run against
/// an artifact. Carries fast aggregate counts (`finding_count`,
/// `severity_summary`) inline for O(1) projection updates and a
/// hash-reference (`findings_blob`) into CAS for the per-finding detail.
///
/// # Invariants (enforced by [`ScanCompleted::validate`])
///
/// - `findings_blob.is_some() == (finding_count > 0)` — clean scans never
///   reference a blob; non-clean scans always do. A `Some` paired with
///   zero findings (or a `None` paired with positive findings) is a bug.
/// - `severity_summary.sum() == finding_count` — independent invariant.
/// - `assessment == NotApplicable` implies `finding_count == 0` — there
///   was no surface to assess, so a finding attributed to it could not
///   have come from anywhere.
/// - `findings_blob_retained`, when set, is at least 1, is strictly
///   below `finding_count`, and comes with a blob — see that field.
///
/// # `findings_blob` layout
///
/// The blob is a JSON-serialised `Vec<Finding>` written to CAS via
/// `StoragePort::put` (the hash-reference pattern, mirroring
/// `ArtifactIngested.metadata_blob`). Reads stream from
/// `StoragePort::get(hash)`. hort-cli and the admin UI typically render
/// the inline `severity_summary` and only fetch the blob when an
/// operator drills into per-finding detail.
///
/// The blob holds every finding of the scan **unless
/// `findings_blob_retained` says otherwise**; the aggregates beside it
/// are always of the complete set.
///
/// # Schema evolution
///
/// `findings_blob` and `assessment` carry `#[serde(default)]` for
/// forward-compat, matching the
/// `UpstreamPublishedChecksum::deserialize_without_re_validating`
/// precedent: every event payload must accept any shape that was once
/// written, in case in-flight test fixtures or replay logs still carry
/// an older shape. An event written before `assessment` existed reads
/// back as [`ScanAssessment::Analysed`], which is what it was — and
/// re-serialises to the same bytes it was hashed with, because
/// `assessment` also carries `skip_serializing_if`. See that field for
/// why the event chain makes that mandatory rather than cosmetic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanCompleted {
    pub artifact_id: Uuid,
    pub scanner: String,
    pub finding_count: u32,
    pub severity_summary: SeveritySummary,
    /// Hash-reference to a CAS blob containing the JSON `Vec<Finding>`.
    /// `None` iff `finding_count == 0`. See type-level docs for the
    /// invariant and the `#[serde(default)]` rationale.
    #[serde(default)]
    pub findings_blob: Option<ContentHash>,
    /// The number of findings `findings_blob` holds when it holds only
    /// the **most severe** of this scan's findings; `None` when it holds
    /// all `finding_count` of them.
    ///
    /// A finding set is unbounded and the blob is capped
    /// (`QuarantineUseCase::persist_findings_blob` in `hort-app` is the
    /// single CAS write site and holds the cap). Before this field, a
    /// set whose serialisation exceeded the cap was refused and the scan
    /// that produced it ended with no verdict at all — worst for
    /// precisely the artifacts with the most findings, and measured
    /// rather than hypothetical: twelve scan jobs died terminally inside
    /// one 71-minute window on a running instance, with blobs from 1.3x
    /// to 2.3x the cap.
    ///
    /// **The aggregates do not move.** `finding_count` and
    /// `severity_summary` are of the complete set whatever this field
    /// says, so the true total always rides the event and a threshold
    /// walk over the counts is unaffected by a short blob. What this
    /// field adds is the one thing the counts cannot say: whether the
    /// per-finding evidence behind them is all of it.
    ///
    /// **A reader must not decide a CVE-level question from a blob this
    /// field marks.** The retained findings are the most severe, so they
    /// answer every *threshold* question the complete set would; they do
    /// not answer "is every finding here excluded by this operator's
    /// exclusion list", because a dropped finding names a CVE nothing in
    /// the blob mentions. `hort-app`'s `scan_history::FindingsEvidence`
    /// is where that refusal is made structural — see
    /// [`Self::findings_blob_is_complete`], which is the only place the
    /// "absent means complete" reading is spelled.
    ///
    /// `#[serde(default, skip_serializing_if = …)]` rather than a bare
    /// `#[serde(default)]`, for the reason spelled out on
    /// [`Self::assessment`]: the chain verifier re-derives a stored
    /// payload's canonical bytes by deserialising and re-serialising it,
    /// so a field that always writes a key makes every event appended
    /// before it existed re-serialise to bytes it was never hashed with
    /// — a `HashMismatch` indistinguishable from tampering. A complete
    /// blob writes no key and so is byte-identical to what it was before
    /// this field. Absent ⇒ complete is also sound for every event
    /// written before the field existed: an over-cap blob could never
    /// have been stored, so a stored blob was the whole set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_blob_retained: Option<u32>,
    /// Whether this scan examined a package surface or recorded that
    /// there was none to examine. See [`ScanAssessment`].
    ///
    /// **`skip_serializing_if` is load-bearing, not a size
    /// optimisation.** The tamper-evident event chain (ADR 0002) hashes
    /// `canonical_payload_bytes(typed DomainEvent)`, and verification
    /// *re-derives* those bytes by deserialising the stored payload and
    /// serialising it again. A field that always writes a key would
    /// therefore make every `ScanCompleted` appended before this field
    /// existed re-serialise to different bytes than it was hashed
    /// with — a `HashMismatch` on every such stream, indistinguishable
    /// from tampering, on a verifier that is default-on (ADR 0057).
    /// Skipping the default value keeps the historical payload byte-identical:
    /// only the new, non-default `not_applicable` state adds a key, and
    /// it only ever appears on events written after this field existed.
    /// Round-trip identity is preserved in both directions (absent ⇒
    /// `Analysed` ⇒ absent; present ⇒ `NotApplicable` ⇒ present), which
    /// is what `canonical_payload_bytes_round_trip_all_variants` pins.
    #[serde(default, skip_serializing_if = "ScanAssessment::is_analysed")]
    pub assessment: ScanAssessment,
}

impl ScanCompleted {
    /// Whether `findings_blob` holds every finding this scan recorded.
    ///
    /// Stated once here so that no reader re-states the "absent means
    /// complete" half of [`Self::findings_blob_retained`] and gets it
    /// half right — the half that fails open is reading a short blob as
    /// the whole set.
    #[must_use]
    pub fn findings_blob_is_complete(&self) -> bool {
        self.findings_blob_retained.is_none()
    }

    pub fn validate(&self) -> DomainResult<()> {
        validate_string("scanner", &self.scanner, MAX_SCANNER_LEN)?;
        self.severity_summary.validate()?;
        let sum = self
            .severity_summary
            .sum()
            .ok_or_else(|| DomainError::Validation("severity counts overflow u32".into()))?;
        if self.finding_count != sum {
            return Err(DomainError::Validation(format!(
                "finding_count ({}) does not equal sum of severity counts ({sum})",
                self.finding_count
            )));
        }
        // Invariant: blob presence iff non-empty findings.
        match (self.findings_blob.is_some(), self.finding_count > 0) {
            (true, false) => {
                return Err(DomainError::Validation(
                    "ScanCompleted has findings_blob but finding_count is zero".into(),
                ));
            }
            (false, true) => {
                return Err(DomainError::Validation(
                    "ScanCompleted has finding_count > 0 but no findings_blob".into(),
                ));
            }
            _ => {}
        }
        // Invariant: a retained count describes a blob that exists and
        // is genuinely short of the complete set. `Some(n)` means "there
        // were more than these n": one at or above `finding_count` is
        // not a short blob, it is two disagreeing statements about the
        // same scan, and `None` is the only spelling of a complete one.
        // Zero is excluded separately — an empty array is not evidence,
        // and the write site refuses the one input shape that would
        // produce it rather than storing it.
        if let Some(retained) = self.findings_blob_retained {
            if self.findings_blob.is_none() {
                return Err(DomainError::Validation(
                    "ScanCompleted has findings_blob_retained but no findings_blob".into(),
                ));
            }
            if retained == 0 {
                return Err(DomainError::Validation(
                    "ScanCompleted.findings_blob_retained must be at least 1; a blob \
                     holding no findings is not evidence"
                        .into(),
                ));
            }
            if retained >= self.finding_count {
                return Err(DomainError::Validation(format!(
                    "ScanCompleted.findings_blob_retained ({retained}) must be below the {} \
                     findings recorded; a complete blob records no retained count",
                    self.finding_count
                )));
            }
        }
        // Invariant: "nothing to assess" cannot carry a finding. A
        // finding attributed to an artifact with no package surface has
        // no producer that could have found it.
        if self.assessment.is_not_applicable() && self.finding_count > 0 {
            return Err(DomainError::Validation(format!(
                "ScanCompleted is not_applicable but carries {} findings",
                self.finding_count
            )));
        }
        Ok(())
    }
}

/// Counts of findings by severity level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeveritySummary {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub negligible: u32,
}

impl SeveritySummary {
    pub fn validate(&self) -> DomainResult<()> {
        for (name, val) in [
            ("critical", self.critical),
            ("high", self.high),
            ("medium", self.medium),
            ("low", self.low),
            ("negligible", self.negligible),
        ] {
            if val > MAX_SEVERITY_COUNT {
                return Err(DomainError::Validation(format!(
                    "severity_summary.{name} exceeds maximum of {MAX_SEVERITY_COUNT} (got {val})"
                )));
            }
        }
        Ok(())
    }

    /// Returns the sum of all severity counts, or `None` on overflow.
    fn sum(&self) -> Option<u32> {
        self.critical
            .checked_add(self.high)?
            .checked_add(self.medium)?
            .checked_add(self.low)?
            .checked_add(self.negligible)
    }
}

// ---------------------------------------------------------------------------
// ArtifactBecameVulnerable
// ---------------------------------------------------------------------------

/// Bytes held back from [`MAX_EVENT_JSON_BYTES`] when
/// [`ArtifactBecameVulnerable::retaining_most_severe`] fills
/// `new_findings` up to the budget.
///
/// The margin exists because the same payload is bounded by **two
/// different measurements** and the domain can only take one of them.
/// [`MAX_EVENT_JSON_BYTES`] bounds the serialised *text* of the stored
/// envelope; `migrations/004_events.sql`'s `events_event_data_check`
/// independently bounds `pg_column_size(event_data)` — the stored
/// `jsonb` *datum*, whose uncompressed binary form pays a four-byte
/// `JEntry` per key and per array element on top of the text it
/// encodes. A findings array carries a dozen keys per element, so a
/// payload filled exactly to the text cap can measure past the datum
/// CHECK, and the append this truncation exists to let through would
/// fail on the constraint instead. A producer *filling to* the limit is
/// the only caller for which that disagreement is reachable, which is
/// why the reserve is here and not in the cap.
///
/// 8 KiB is an eighth of the cap, which covers that per-element
/// overhead for this payload's shape even if the datum is stored
/// uncompressed. What the reserve costs is retained findings, and those
/// are the cheapest thing in this payload to give up: the complete set
/// is written to `scan_findings` in the same transaction, and this event
/// records the *transition*, not the evidence. (The CAS findings blob is
/// bounded the same way and by the same order — see
/// [`ScanCompleted::findings_blob_retained`] — so it is not the second
/// complete copy it once was.)
const BECAME_VULNERABLE_RESERVED_BYTES: usize = 8 * 1024;

/// The serialised-envelope budget
/// [`ArtifactBecameVulnerable::retaining_most_severe`] fills findings
/// up to: [`MAX_EVENT_JSON_BYTES`] less
/// [`BECAME_VULNERABLE_RESERVED_BYTES`]. Derived rather than typed, so
/// the reserve stays a reserve if the cap ever moves.
const BECAME_VULNERABLE_ENVELOPE_BUDGET: usize =
    MAX_EVENT_JSON_BYTES - BECAME_VULNERABLE_RESERVED_BYTES;

/// The reserve is a reserve: the fill target is strictly below the cap,
/// and the whole of the difference is the reserve. Asserted at compile
/// time rather than in a test, because the relationship between three
/// constants is decidable there — a reserve edited down to nothing
/// fails the build of every crate in the workspace, not a test run.
const _: () = assert!(
    BECAME_VULNERABLE_RESERVED_BYTES > 0
        && BECAME_VULNERABLE_ENVELOPE_BUDGET < MAX_EVENT_JSON_BYTES
        && MAX_EVENT_JSON_BYTES - BECAME_VULNERABLE_ENVELOPE_BUDGET
            == BECAME_VULNERABLE_RESERVED_BYTES
);

/// Discrete signal that a previously-clean (or differently-vulnerable)
/// artifact is now flagged with NEW findings — the unit operators
/// alarm on. Fired only when a *prior* `ScanCompleted` exists for the
/// same artifact AND the current findings contain `(purl,
/// vulnerability_id)` pairs absent from the prior scan.
///
/// First-ever scans never emit this event ("always was vulnerable, just
/// discovered now" is not a transition). The symmetric resolution event
/// (`ArtifactClearedVulnerabilities`) is deliberately not modelled.
///
/// Lands on `StreamCategory::Artifact` in the same `EventStore::append`
/// batch as the corresponding `ScanCompleted`. The delta computation
/// itself is the pure function
/// [`crate::policy::scan_delta::compute_added_findings`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactBecameVulnerable {
    pub artifact_id: Uuid,
    /// Findings present in the current scan that were absent from the
    /// most recent prior `ScanCompleted` for this artifact, keyed by
    /// `(purl, vulnerability_id)`.
    ///
    /// The **most severe** of them when `truncated_from_total` is set:
    /// see [`Self::retaining_most_severe`], the only producer.
    pub new_findings: Vec<Finding>,
    /// Timestamp of the most recent prior `ScanCompleted` event — the
    /// audit-trail anchor. The artifact was provably clean *of these
    /// specific findings* from this point until now.
    pub previously_clean_at: DateTime<Utc>,
    /// The true number of new findings when `new_findings` holds only
    /// the most severe of them; `None` when it holds all of them.
    ///
    /// The input set is unbounded and the stored envelope is capped at
    /// [`MAX_EVENT_JSON_BYTES`], so a transition with enough new
    /// findings has no complete representation. Before this field, such
    /// an event was refused on append and the scan that produced it
    /// ended with no verdict at all — worst for precisely the artifacts
    /// with the most findings. A truncation that said nothing about
    /// what it dropped would be an audit record that lies, which is
    /// worse than a short one, so the total travels with the list:
    /// [`Self::total_new_findings`] reads it, and `Some`/`None` tells a
    /// reader short from complete with nothing to recompute.
    ///
    /// Absent ⇒ complete, which is sound for every event written
    /// before this field existed: an over-cap event could never have
    /// been stored, so a stored list was the whole set.
    ///
    /// `#[serde(default, skip_serializing_if = …)]` rather than a bare
    /// `#[serde(default)]`, for the reason spelled out on
    /// [`ScanCompleted::assessment`]: the chain verifier re-derives a
    /// stored payload's canonical bytes by deserialising and
    /// re-serialising it, so a field that always writes a key makes
    /// every event appended before it existed re-serialise to bytes it
    /// was never hashed with — a `HashMismatch` indistinguishable from
    /// tampering. A complete list writes no key and so is byte-identical
    /// to what it was before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_from_total: Option<u32>,
}

impl ArtifactBecameVulnerable {
    /// The event for `new_findings`, holding as many of them as the
    /// payload budget fits, **most severe first**.
    ///
    /// The construction lives here, beside [`Self::validate`] and the
    /// [`MAX_EVENT_JSON_BYTES`] cap it has to respect, because a caller
    /// assembling the struct literal cannot be stopped from building an
    /// event no store accepts — and that is measured, not
    /// hypothetical: an unbounded `new_findings` against the fixed cap
    /// terminally failed the scans of the most vulnerable artifacts in
    /// a running fleet, eleven of them inside one quarter-hour. Keeping
    /// the construction in the domain is also what keeps the severity
    /// ranking private to it.
    ///
    /// **Order before filling**, so that what survives is what
    /// matters: [`ordered_most_severe_first`] puts the findings in the
    /// one order a retained set may be a prefix of, severity tier first.
    /// A prefix of the *input* order could drop every `Critical` and
    /// keep a pile of `Low`, which for an event whose subject is "this
    /// artifact became vulnerable" is backwards. That order is shared
    /// with the CAS findings-blob fill rather than stated here — see
    /// [`most_severe_first`](crate::types::most_severe_first) for the keys
    /// and for why the two fills must agree.
    ///
    /// **The fill is measured, not estimated**, through
    /// [`largest_fitting_prefix`] against the real
    /// [`stored_payload_envelope`](super::stored_payload_envelope), so
    /// the retained count is exact rather than conservative. The
    /// complete list is measured first and returned untouched when it
    /// fits, so nothing is dropped and no total is recorded unless the
    /// payload genuinely has no complete form.
    ///
    /// Returns [`DomainError::Validation`] when `new_findings` is empty
    /// or holds a finding [`Finding::validate`] rejects, and when the
    /// single most severe finding exceeds the budget *on its own* — the
    /// one input shape no retained set can represent. That last case is
    /// a different defect from the one this constructor exists for: a
    /// `Finding`'s `references` and `fixed_versions` entries carry no
    /// per-entry length cap, so one finding can be arbitrarily large,
    /// and the fix for it is a per-entry cap on `Finding` rather than a
    /// smaller retained set here. Every event this does return
    /// satisfies [`Self::validate`] and `validate_for_storage`.
    pub fn retaining_most_severe(
        artifact_id: Uuid,
        new_findings: &[Finding],
        previously_clean_at: DateTime<Utc>,
    ) -> DomainResult<Self> {
        let mut event = Self {
            artifact_id,
            new_findings: ordered_most_severe_first(new_findings),
            previously_clean_at,
            truncated_from_total: None,
        };
        event.validate()?;
        let total = event.new_findings.len();
        if event.fits_budget(total, None) {
            return Ok(event);
        }
        // Every probe below carries the total, so the envelope's
        // non-findings bytes are identical across them and its size is
        // strictly increasing in the retained count — which is the
        // monotonicity `largest_fitting_prefix` requires, and what makes
        // the bisection exact. The complete form is measured above
        // rather than as `retained == total` because it carries no total
        // and so is not a member of this family: dropping a finding to
        // pay for the key it adds would be a truncation the payload did
        // not need, which is also why the fill below searches
        // `1..=total - 1`.
        let recorded_total = Some(total as u32);
        let retained = largest_fitting_prefix(total - 1, |retained| {
            event.fits_budget(retained, recorded_total)
        });
        if retained == 0 {
            return Err(DomainError::Validation(format!(
                "ArtifactBecameVulnerable: the most severe of {total} new findings exceeds the \
                 {BECAME_VULNERABLE_ENVELOPE_BUDGET} byte payload budget on its own"
            )));
        }
        event.new_findings.truncate(retained);
        event.truncated_from_total = recorded_total;
        Ok(event)
    }

    /// The number of new findings this transition actually had: the
    /// recorded total when the list was truncated, the list's own
    /// length when it is complete.
    ///
    /// Stated once here so that no reader re-states the
    /// "absent means complete" half of [`Self::truncated_from_total`]
    /// and gets it half right.
    #[must_use]
    pub fn total_new_findings(&self) -> u64 {
        self.truncated_from_total
            .map_or(self.new_findings.len() as u64, u64::from)
    }

    pub fn validate(&self) -> DomainResult<()> {
        if self.new_findings.is_empty() {
            return Err(DomainError::Validation(
                "ArtifactBecameVulnerable requires at least one new finding".into(),
            ));
        }
        for f in &self.new_findings {
            f.validate()?;
        }
        // The total means "there were more than these", so one at or
        // below the retained count is not a short list — it is two
        // disagreeing statements about the same set, and `None` is the
        // only spelling of a complete one.
        if let Some(total) = self.truncated_from_total {
            let retained = self.new_findings.len() as u64;
            if u64::from(total) <= retained {
                return Err(DomainError::Validation(format!(
                    "ArtifactBecameVulnerable.truncated_from_total ({total}) must exceed the \
                     {retained} retained findings; a complete list records no total"
                )));
            }
        }
        Ok(())
    }

    /// Whether the event holding the first `retained` of this one's
    /// severity-ordered findings, recording `truncated_from_total`,
    /// fits [`BECAME_VULNERABLE_ENVELOPE_BUDGET`].
    ///
    /// Measured through
    /// [`stored_payload_envelope`](super::stored_payload_envelope) —
    /// the one producer of the bytes the store writes and the chain
    /// hashes. An estimate assembled here would be a second voice for
    /// that shape, and the reason to measure at all is that a
    /// `Finding`'s own length is not knowable from its count.
    fn fits_budget(&self, retained: usize, truncated_from_total: Option<u32>) -> bool {
        DomainEvent::ArtifactBecameVulnerable(Self {
            artifact_id: self.artifact_id,
            new_findings: self.new_findings[..retained].to_vec(),
            previously_clean_at: self.previously_clean_at,
            truncated_from_total,
        })
        .stored_envelope_len()
            <= BECAME_VULNERABLE_ENVELOPE_BUDGET
    }
}

// ---------------------------------------------------------------------------
// ArtifactReleased
// ---------------------------------------------------------------------------

/// Audit-trail event emitted when a quarantined artifact transitions
/// to `Released`. The payload carries an operator-attribution field +
/// `justification` so
/// operator overrides are attributable: auditors can reconstruct *who*
/// released the artifact and *why* without correlating against a
/// separate audit stream. The field name `released_by_user_id` is
/// authority-neutral
/// so the curator-waive surface populates the same
/// field as the admin-override surface — the variant tag carries the
/// authority distinction at the boundary
/// ([`crate::entities::artifact::ReleaseAuthorization`]).
///
/// Variant invariant — enforced by `validate()`:
/// - [`ReleaseReason::Admin`] / [`ReleaseReason::Curator`] ⇒
///   `released_by_user_id.is_some() && justification.is_some()`. Both
///   authorities carry operator attribution.
/// - [`ReleaseReason::Timer`] / [`ReleaseReason::PolicyReEvaluation`] ⇒
///   both fields `None` (system-driven transitions carry no operator
///   attribution; the actor is on the persisted-event envelope).
///
/// `justification` is capped at 512 bytes — any longer is a
/// validation error. The HTTP boundary additionally rejects empty
/// strings with 400 before reaching the use case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactReleased {
    pub artifact_id: Uuid,
    pub released_by: ReleaseReason,
    /// Operator (admin or curator) who issued the release. Populated
    /// iff `released_by ∈ { Admin, Curator }`. Authority-neutral —
    /// the variant tag on [`ReleaseReason`] (or the
    /// [`crate::entities::artifact::ReleaseAuthorization`] paired with
    /// it at the call site) carries which authority drove the release;
    /// this field carries only *who*.
    pub released_by_user_id: Option<Uuid>,
    /// Operator-supplied free-text rationale. Populated iff
    /// `released_by ∈ { Admin, Curator }`. ≤ 512 bytes.
    pub justification: Option<String>,
}

impl ArtifactReleased {
    pub fn validate(&self) -> DomainResult<()> {
        match self.released_by {
            ReleaseReason::Admin | ReleaseReason::Curator => {
                if self.released_by_user_id.is_none() {
                    return Err(DomainError::Validation(format!(
                        "ArtifactReleased {{ released_by: {:?} }} requires released_by_user_id",
                        self.released_by
                    )));
                }
                if self.justification.is_none() {
                    return Err(DomainError::Validation(format!(
                        "ArtifactReleased {{ released_by: {:?} }} requires justification",
                        self.released_by
                    )));
                }
            }
            ReleaseReason::Timer | ReleaseReason::PolicyReEvaluation => {
                if self.released_by_user_id.is_some() {
                    return Err(DomainError::Validation(format!(
                        "ArtifactReleased {{ released_by: {:?} }} must not carry released_by_user_id",
                        self.released_by
                    )));
                }
                if self.justification.is_some() {
                    return Err(DomainError::Validation(format!(
                        "ArtifactReleased {{ released_by: {:?} }} must not carry justification",
                        self.released_by
                    )));
                }
            }
        }
        validate_optional_string("justification", &self.justification, 512)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseReason {
    /// Quarantine period expired (background sweep).
    Timer,
    /// Admin explicitly released despite findings. **No path mints
    /// this any more** — one authority owns the manual release and it
    /// is the curator's (ADR 0007, "One authority owns the manual
    /// release"); the reason stays in the vocabulary because the stream
    /// is append-only (ADR 0002), historical events carry it, and
    /// [`crate::entities::artifact::ReleaseOrigin::permits_scan_reblock`]
    /// must keep honouring the decision behind one.
    Admin,
    /// Policy re-evaluation after exclusion removed the block.
    PolicyReEvaluation,
    /// A curator (`Permission::Curate`) issued an
    /// early release ("waive") via the `CurationUseCase::waive` path.
    /// Pairs ONLY with
    /// [`crate::entities::artifact::ReleaseAuthorization::CuratorWaiver`]
    /// in the deny-by-default release predicate. Attribution
    /// (released-by user id + justification) is populated by the
    /// application layer on the [`ArtifactReleased`] event, mirroring
    /// the [`ReleaseReason::Admin`] shape.
    Curator,
}

// ---------------------------------------------------------------------------
// ArtifactReEvaluated
// ---------------------------------------------------------------------------

/// Which policy-change event drove a re-evaluation pass (ADR 0041).
///
/// The re-evaluation pass generalises beyond the original
/// exclusion-add trigger to every gate-affecting `ScanPolicy` mutation.
/// This discriminator names *which* policy-change event drove the pass
/// so the audit trail answers "what loosened/tightened this artifact?"
/// without re-running the evaluator — invariant #3 (the audit names the
/// driving change).
///
/// Externally-tagged (the default serde representation) so each variant
/// serialises as `{ "ExclusionAdded": { "exclusion_id": "…" } }` etc.
/// **Back-compat (ADR 0002, append-only).** Events written before the
/// generalisation carried a bare `trigger_exclusion_id: Uuid` on
/// [`ArtifactReEvaluated`] (no `trigger` key). [`ArtifactReEvaluated`]'s
/// hand-written deserialisation maps that legacy field onto
/// [`Self::ExclusionAdded`]; no past event is rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReEvaluationTrigger {
    /// An exclusion was added to the policy (a loosen). `exclusion_id`
    /// is the just-added exclusion — the same value the pre-ADR-0041
    /// `trigger_exclusion_id` field carried, so a legacy event maps here
    /// (see [`ArtifactReEvaluated`]'s back-compat note).
    ExclusionAdded { exclusion_id: Uuid },
    /// An exclusion was removed from the policy (a tighten).
    ExclusionRemoved { exclusion_id: Uuid },
    /// The policy's gate fields changed (severity threshold, blocked
    /// classes, `negligible_action`, …) — either direction. Carries the
    /// `PolicyUpdated` event's `policy_id` for audit attribution; a
    /// single multi-field policy update coalesces to one re-evaluation
    /// pass, so this is policy-scoped, not per-field.
    PolicyUpdated { policy_id: Uuid },
    /// A curator explicitly invoked a single-artifact re-evaluation
    /// (no policy mutation, no forced outcome) — distinct from the
    /// three policy-change-driven variants above: those name *what
    /// changed on the policy*; this one has no policy-side change to
    /// name, since nothing about the policy or its exclusions moved.
    /// The curator's identity rides the append envelope's `actor`
    /// field (mirrors every other curator-attributed write in this
    /// crate), not this trigger — the trigger only needs to say
    /// "an operator asked for this," which the loosen-direction
    /// population pass can never say about itself.
    CuratorRequested,
    /// An operator invoked the corrective path out of the illegal state
    /// ADR 0039's 2026-09-12 amendment (D6) names —
    /// [`Artifact::repair_provenance_misrejection`](crate::entities::artifact::Artifact::repair_provenance_misrejection).
    /// Like [`Self::CuratorRequested`] there is no policy-side change to
    /// name: nothing about the policy or its exclusions moved, and no
    /// scan evidence was re-judged. What happened is that a `Rejected`
    /// status with no `ArtifactRejected` behind it — contradicted by a
    /// `ProvenanceVerified` on the same stream — was returned to the
    /// hold. Distinct from `CuratorRequested` so an audit query can tell
    /// "a curator asked for a re-judgement" apart from "an operator
    /// repaired a structurally invalid rejection"; the operator's
    /// identity rides the append envelope's `actor`.
    ProvenanceMisrejectionRepair,
    /// An operator asked for a **population pass** over one policy —
    /// `POST /api/v1/admin/tasks/policy-reevaluation` — with nothing about
    /// the policy or its exclusions having moved. It exists so a pass that
    /// was lost (its enqueue failed after the mutation committed, or its
    /// job ended `failed`) can be run again without changing the gate:
    /// re-applying an unchanged policy enqueues nothing.
    ///
    /// Distinct from the three policy-change variants, which name the
    /// change that drove the pass — here none did, and naming one would
    /// put a false cause on every transition the pass writes. Distinct
    /// from [`Self::CuratorRequested`], which is the **single-artifact**
    /// verb: this one walks the policy's whole in-scope population in
    /// both directions, exactly as a policy-change-driven pass does. The
    /// requesting operator rides the append envelope's `actor`
    /// (`Actor::Api`), threaded from the `jobs` row the invocation wrote;
    /// the policy is the event's own `policy_id`. Unit variant for that
    /// reason — both facts already have a home.
    ///
    /// The route stamps this variant server-side; a request body cannot
    /// choose another.
    OperatorRequestedPass,
}

impl ReEvaluationTrigger {
    /// Did the transition this trigger names **re-derive a scan verdict**
    /// over the artifact's stored findings?
    ///
    /// The release gate asks this of an [`ArtifactReEvaluated`] that
    /// returned an artifact from `Rejected` to the hold: only a
    /// re-derived verdict that no longer holds the artifact is evidence
    /// the release sweep may act on (release authority
    /// `PolicyReEvaluation`, ADR 0041's un-reject direction). The same
    /// `ArtifactReEvaluated` + `ArtifactQuarantined` pair is also what
    /// the provenance-misrejection repair appends, and that repair
    /// consulted no policy and judged no scan evidence — so the event
    /// pair alone cannot say which happened, and this discriminator is
    /// what does.
    ///
    /// - The three policy-change triggers re-ran the evaluator over the
    ///   stored findings under the changed policy.
    /// - [`Self::CuratorRequested`] re-ran the same evaluator under the
    ///   current policy, on a curator's request.
    /// - [`Self::OperatorRequestedPass`] is the policy-change pass with no
    ///   policy change behind it: the same evaluator over the same stored
    ///   findings under the current policy, on an operator's request. Who
    ///   asked does not change what the pass did, and a `false` here would
    ///   leave an operator-driven pass unable to re-judge a scan-axis
    ///   rejection — the one thing it exists to recover.
    /// - [`Self::ProvenanceMisrejectionRepair`] withdrew a structurally
    ///   invalid rejection; no verdict was reached.
    ///
    /// Exhaustive with no wildcard: a future trigger must be classified
    /// here deliberately, because answering `true` for it widens what the
    /// release sweep accepts as a re-judgement.
    pub fn re_derives_scan_verdict(&self) -> bool {
        match self {
            ReEvaluationTrigger::ExclusionAdded { .. }
            | ReEvaluationTrigger::ExclusionRemoved { .. }
            | ReEvaluationTrigger::PolicyUpdated { .. }
            | ReEvaluationTrigger::CuratorRequested
            | ReEvaluationTrigger::OperatorRequestedPass => true,
            ReEvaluationTrigger::ProvenanceMisrejectionRepair => false,
        }
    }
}

/// Audit record for a re-evaluation pass decision (ADR 0041).
///
/// Emitted on the artifact's stream when a gate-affecting `ScanPolicy`
/// change re-evaluates an in-scope artifact and transitions it — a
/// previously `Rejected` artifact back to `Quarantined` / `Released`
/// (loosen), or a previously `Released` / `Quarantined` artifact to
/// re-`Quarantined` / re-`Rejected` (tighten). The `previous_status` /
/// `new_status` pair lets audit consumers project "every transition that
/// happened" without having to correlate against
/// [`ArtifactQuarantined`] / [`ArtifactReleased`] / [`ArtifactRejected`]
/// events on the same stream.
///
/// Also emitted for the three **operator-invoked** transitions that have
/// no policy-side change to name — the curator's single-artifact
/// re-evaluation ([`ReEvaluationTrigger::CuratorRequested`]), the
/// corrective path out of D6's illegal state
/// ([`ReEvaluationTrigger::ProvenanceMisrejectionRepair`]), and an
/// operator-requested population pass
/// ([`ReEvaluationTrigger::OperatorRequestedPass`]) — so the "every
/// transition that happened" audit projection stays complete whatever
/// drove the transition.
///
/// `trigger` is the [`ReEvaluationTrigger`] discriminator naming what
/// drove the pass (invariant #3: the policy change where one drove it,
/// the requesting operator — on the append envelope's `actor` — where
/// none did) — answers "what loosened/tightened this artifact?" without
/// re-running the evaluator.
/// `policy_id` is the policy the pass evaluated against, for symmetry
/// with [`PolicyEvaluated`]. The provenance repair carries [`NO_POLICY`]
/// since no policy was consulted, and so does a curator's re-evaluation
/// of an artifact no policy covers; an operator-requested pass always
/// names the policy it walked.
///
/// # Schema evolution (ADR 0002, append-only)
///
/// The pre-ADR-0041 event was exclusion-shaped: a non-optional
/// `trigger_exclusion_id: Uuid` field, no `trigger`. The field is
/// **widened** to the `trigger` discriminator; no past event is
/// rewritten. [`Deserialize`] is hand-written so a legacy event (carrying
/// `trigger_exclusion_id`, no `trigger`) maps onto
/// [`ReEvaluationTrigger::ExclusionAdded`] — every shape that was once
/// written still parses, matching the
/// `UpstreamPublishedChecksum::deserialize_without_re_validating`
/// forward-compat precedent. New events serialise the `trigger` key only.
///
/// Pure metadata — `validate()` always returns `Ok(())`. The event lives
/// on the artifact stream alongside the companion transition event
/// ([`ArtifactQuarantined`] / [`ArtifactReleased`] / [`ArtifactRejected`]);
/// the pair is appended atomically via
/// [`crate::ports::artifact_lifecycle::ArtifactLifecyclePort::commit_transition`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ArtifactReEvaluated {
    pub artifact_id: Uuid,
    pub policy_id: Uuid,
    pub trigger: ReEvaluationTrigger,
    pub previous_status: QuarantineStatus,
    pub new_status: QuarantineStatus,
}

impl ArtifactReEvaluated {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

/// Deserialisation wire-shape for [`ArtifactReEvaluated`] that accepts
/// **both** the current (`trigger`) and legacy (`trigger_exclusion_id`)
/// shapes (ADR 0002, append-only). Both fields are `#[serde(default)]`
/// so either may be absent; the `From` conversion resolves which one was
/// present.
#[derive(Deserialize)]
struct ArtifactReEvaluatedRepr {
    artifact_id: Uuid,
    policy_id: Uuid,
    /// Current shape: the policy-change discriminator. `None` on a
    /// legacy event.
    #[serde(default)]
    trigger: Option<ReEvaluationTrigger>,
    /// Legacy shape: the bare just-added exclusion id. `None` on a
    /// current event. Mapped onto
    /// [`ReEvaluationTrigger::ExclusionAdded`] when present.
    #[serde(default)]
    trigger_exclusion_id: Option<Uuid>,
    previous_status: QuarantineStatus,
    new_status: QuarantineStatus,
}

impl From<ArtifactReEvaluatedRepr> for ArtifactReEvaluated {
    fn from(repr: ArtifactReEvaluatedRepr) -> Self {
        // Prefer the current `trigger`; fall back to the legacy
        // `trigger_exclusion_id` (mapped to ExclusionAdded). If a
        // (malformed) event carries neither, default to a nil-id
        // ExclusionAdded — an audit record must still materialise rather
        // than fail the whole stream replay; the nil id is the same
        // "no value" sentinel `PolicyEvaluated::NO_POLICY` uses.
        let trigger = repr
            .trigger
            .unwrap_or_else(|| ReEvaluationTrigger::ExclusionAdded {
                exclusion_id: repr.trigger_exclusion_id.unwrap_or_else(Uuid::nil),
            });
        ArtifactReEvaluated {
            artifact_id: repr.artifact_id,
            policy_id: repr.policy_id,
            trigger,
            previous_status: repr.previous_status,
            new_status: repr.new_status,
        }
    }
}

impl<'de> Deserialize<'de> for ArtifactReEvaluated {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        ArtifactReEvaluatedRepr::deserialize(deserializer).map(ArtifactReEvaluated::from)
    }
}

// ---------------------------------------------------------------------------
// ArtifactRejected
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactRejected {
    pub artifact_id: Uuid,
    pub rejected_by: RejectionReason,
    pub reason: String,
}

impl ArtifactRejected {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("reason", &self.reason, MAX_REASON_LEN)
    }
}

// ---------------------------------------------------------------------------
// ScanIndeterminate (fail-closed scanner, ADR 0007)
// ---------------------------------------------------------------------------

/// Terminal absence of a scan verdict: every configured backend either
/// abstained or errored through the job's retry budget. Recorded on
/// `StreamCategory::Artifact`
/// alongside the `QuarantineStatus -> ScanIndeterminate` transition via
/// `ArtifactLifecyclePort::commit_transition_with_score`. Fail-closed
/// (ADR 0007).
///
/// **Not a reuse of [`ScanCompleted`].** A terminal-failure event has no
/// findings and no scanner verdict; forcing it through `ScanCompleted(0)`
/// would be indistinguishable from a clean scan (the audit/metrics
/// conflation this design forbids) and would poison the consumer's prior-scan
/// reverse index. A distinct event drives the distinct
/// [`QuarantineStatus::ScanIndeterminate`](crate::entities::artifact::QuarantineStatus::ScanIndeterminate)
/// state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanIndeterminate {
    pub artifact_id: Uuid,
    /// Comma-joined backend names selected for this scan (e.g.
    /// `"trivy,osv"`). Mirrors [`ScanCompleted::scanner`] for audit
    /// symmetry; may be `"(none)"` if backend resolution itself failed.
    pub scanner: String,
    /// Operator-readable reason for the missing verdict, including stable
    /// per-backend cause identifiers where analysis was not possible.
    /// Length-capped at `MAX_REASON_LEN` (same cap as [`ArtifactRejected::reason`]).
    pub reason: String,
    /// Job attempt count when this verdictless result was recorded.
    /// Audit-only; no invariant.
    pub attempts: u32,
}

impl ScanIndeterminate {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("scanner", &self.scanner, MAX_SCANNER_LEN)?;
        validate_string("reason", &self.reason, MAX_REASON_LEN)
    }
}

// ---------------------------------------------------------------------------
// ProvenanceVerified / ProvenanceRejected (ADR 0027)
// ---------------------------------------------------------------------------

/// A supply-chain provenance attestation was **verified** against the
/// policy's allowed signer identities (ADR 0027).
///
/// The tamper-evident success record. Recorded on
/// `StreamCategory::Artifact` alongside the artifact's lifecycle stream.
/// Like `ScanCompleted(clean)` it is a *success record only* — it does
/// **NOT** release the artifact early. Under `Required` mode the release
/// sweep reads "a `ProvenanceVerified` exists" to compute
/// [`ProvenanceClearance::Cleared`](crate::entities::artifact::ProvenanceClearance::Cleared);
/// the timer/scan gate is otherwise unchanged.
///
/// `signer` is the verified `{issuer, san}` identity; `predicate_type` is
/// the attestation predicate URI (e.g. `https://slsa.dev/provenance/v1`),
/// `None` for a bare signature with no structured predicate.
///
/// `cascaded_from` distinguishes a **cascaded** clearance (ADR 0039
/// provenance-clearance cascade) from a direct verification: `Some(root)`
/// means no verifier ran against *this* artifact's bytes — the clearance
/// derives from the signature verified over the subject at `root`, whose
/// signed bytes bind this artifact's digest (an index's `manifests[]`
/// digests are inside the signed index bytes; a manifest's config/layer
/// digests are inside its bytes). The audit trail thus reads "cleared via
/// signature over `root`". `None` is a direct verification of this
/// artifact's own attestation (the pre-cascade shape — absent on older
/// persisted events, deserialized as `None`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceVerified {
    /// The artifact whose attestation was verified. Same UUID as the
    /// `entity_id` of the artifact stream this event lands on.
    pub artifact_id: Uuid,
    /// The CAS content hash whose attestation was verified.
    pub content_hash: ContentHash,
    /// The verifier backend that produced the verdict (`"cosign"`).
    pub backend: String,
    /// The verified signer identity (`{issuer, san}`).
    pub signer: SignerIdentity,
    /// The attestation predicate type URI, when the bundle carried a
    /// structured predicate.
    pub predicate_type: Option<String>,
    /// For a cascaded clearance: the CAS content hash of the **verified
    /// subject** whose signed bytes bind this artifact's digest. `None`
    /// for a direct verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cascaded_from: Option<ContentHash>,
}

impl ProvenanceVerified {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("backend", &self.backend, MAX_SCANNER_LEN)?;
        validate_string("signer.issuer", &self.signer.issuer, MAX_NAME_LEN)?;
        validate_string("signer.san", &self.signer.san, MAX_NAME_LEN)?;
        validate_optional_string("predicate_type", &self.predicate_type, MAX_NAME_LEN)?;
        Ok(())
    }
}

/// A supply-chain provenance check **rejected** the artifact (ADR 0027).
/// Drives `QuarantineStatus -> Rejected`
/// (`quarantine_status = 'rejected'`), terminal under the release
/// surfaces — like `ScanCompleted(findings)`.
///
/// Emitted when a present bundle is forged or untrusted. Historical
/// events can carry `Unsigned`; an absent signature now holds instead.
/// `reason` is the typed
/// [`ProvenanceRejectReason`] so an audit query can distinguish a forged
/// signature from a malformed bundle from an unsigned-under-`Required`
/// artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceRejected {
    /// The artifact rejected. Same UUID as the `entity_id` of the
    /// artifact stream this event lands on.
    pub artifact_id: Uuid,
    /// The CAS content hash that failed verification.
    pub content_hash: ContentHash,
    /// The verifier backend that produced the verdict (`"cosign"`). May be
    /// `"(policy)"` for the `Required`-mode unsigned mapping, which the
    /// orchestrator derives without a backend verdict.
    pub backend: String,
    /// The typed rejection cause.
    pub reason: ProvenanceRejectReason,
}

impl ProvenanceRejected {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("backend", &self.backend, MAX_SCANNER_LEN)
    }
}

/// A required-mode provenance check held an artifact pending a change or
/// an operator repair. Recorded only when the hold reason changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceHeld {
    /// The artifact on whose stream this event lands.
    pub artifact_id: Uuid,
    /// The CAS content hash of the held artifact.
    pub content_hash: ContentHash,
    /// The verifier backend that reached the hold.
    pub backend: String,
    /// What the hold waits for.
    pub reason: ProvenanceHoldReason,
}

impl ProvenanceHeld {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("backend", &self.backend, MAX_SCANNER_LEN)
    }
}

// ---------------------------------------------------------------------------
// ArtifactCorrupted
// ---------------------------------------------------------------------------

/// Recorded when the CAS integrity scrubber detects that a stored blob's
/// computed SHA-256 disagrees with its CAS key AND the operator has opted
/// into the `tombstone` action via `HORT_CAS_SCRUB_ACTION_ON_MISMATCH=tombstone`.
///
/// Companion to [`CasIntegrityMismatch`](super::cas_scrub_events::CasIntegrityMismatch):
/// the mismatch event is the audit-trail fact ("this blob's bytes no
/// longer match its key"); `ArtifactCorrupted` is the artifact-level
/// state transition ("this artifact has been moved to `rejected` because
/// its content is unreadable"). The two events are emitted on different
/// streams in the same scrub iteration: `CasIntegrityMismatch` lives on
/// the synthetic per-hash stream the existing flag-only scrubber uses;
/// `ArtifactCorrupted` lands on the artifact's own
/// `StreamCategory::Artifact` stream alongside the `quarantine_status`
/// transition recorded by [`crate::ports::artifact_lifecycle::ArtifactLifecyclePort::commit_transition`].
///
/// **Quarantine state vocabulary reuse:**
/// corruption is structurally identical to a disqualifying scan finding —
/// permanently bad content, time does not reverse it. The state machine
/// transitions the artifact to
/// [`QuarantineStatus::Rejected`](crate::entities::artifact::QuarantineStatus::Rejected),
/// reusing the existing vocabulary rather than introducing a fourth
/// status value. **No manual release withdraws it**: `Rejected` is not a
/// source state for `Artifact::release`, and ADR 0007 records the
/// corruption axis as the one a manual release never reaches even where
/// the state allows one — bytes that disagree with the hash naming them
/// make the curator's own instrument (this content hash against the
/// publisher's release page) answer about content hort does not hold.
/// The policy-re-evaluation override path is N/A for the same kind of
/// reason — no policy can resolve a content-hash divergence.
///
/// **No PII or admin actor.** The scrub is a system-initiated cron job;
/// the actor on the persisted-event envelope is `Actor::Internal(System)`.
/// Operator-readable identity (which scrub run, which backend) is on the
/// companion `CasIntegrityMismatch` event's `backend` label and the
/// stream's stored `correlation_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactCorrupted {
    /// Foreign key to the `artifacts` row whose content failed
    /// re-verification. The same UUID is the entity_id of the artifact
    /// stream this event lands on.
    pub artifact_id: Uuid,
    /// SHA-256 the scrubber computed by re-streaming the bytes the
    /// storage adapter returned. Disagreed with `expected_hash`.
    pub computed_hash: ContentHash,
    /// SHA-256 the CAS layer claims for this content (the CAS key
    /// the scrubber walked into). Equal to the artifact row's
    /// `sha256_checksum` at the moment of emission.
    pub expected_hash: ContentHash,
    /// Server-wall-clock at the moment the scrubber detected the
    /// mismatch. The event store assigns its own `stored_at` on
    /// append; both are preserved (one is "the corruption was
    /// detected"; the other is "the audit log recorded it"). Same
    /// convention as `AdminBootstrapped.at` and
    /// `AdminPasswordRotated.at`.
    pub detected_at: DateTime<Utc>,
}

impl ArtifactCorrupted {
    /// Validate the event payload. Today there are no string fields to
    /// length-check — `artifact_id` is a `Uuid` (always 16 bytes),
    /// both hash fields are [`ContentHash`] (validated 64 hex chars by
    /// construction), and `detected_at` is a `DateTime<Utc>`
    /// (well-formed by construction). The method is kept for symmetry
    /// with the rest of the event vocabulary so the
    /// `DomainEvent::validate()` dispatch table doesn't need a
    /// special-case arm.
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

/// Why an [`ArtifactRejected`] was emitted.
///
/// The name reflects that
/// the variant carries structured *reason* context — most notably the
/// retroactive-curation rule id that drove the transition. The
/// free-text [`ArtifactRejected::reason`] field stays as the operator-
/// readable description; this typed variant is the structured-audit
/// hook (event-store consumers query by variant kind, not by parsing
/// `reason`).
///
/// `Scanner` and `Admin` are unit variants — no extra context is needed
/// because the actor is already attached to the persisted event.
/// `CurationRetroactive` carries the matched rule id so an audit query
/// can show "this artifact was rejected by the retroactive evaluation
/// of rule X" without correlating across streams. `Curator`
/// carries the curator's user id so an audit query can show
/// "this artifact was manually blocked by curator X" without
/// correlating across streams — the typed payload mirrors the
/// `CurationRetroactive { rule_id }` shape (audit-query symmetry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectionReason {
    Scanner,
    Admin,
    /// Retroactive curation evaluation hit during gitops apply.
    /// Set by
    /// `ApplyConfigUseCase::apply_curation_rules` when a newly-created
    /// or tightened `CurationRule` matches a previously-active artifact.
    CurationRetroactive {
        rule_id: Uuid,
    },
    /// A retroactive **scan-policy** tighten re-held the artifact (ADR 0041).
    /// Set by the continuous-enforcement re-evaluation transition
    /// ([`crate::entities::artifact::Artifact::reject_from_scan_policy_retroactive`])
    /// when a gate-affecting `ScanPolicy` change re-derives a now-failing
    /// verdict from the artifact's *stored* findings and re-holds a
    /// previously `Released` / `Quarantined` artifact.
    ///
    /// A **unit variant** — symmetric to [`Scanner`](Self::Scanner): the
    /// policy that drove the tighten is attributed by the
    /// [`ArtifactReEvaluated`] audit event appended in the same
    /// `commit_transition` batch (its
    /// [`ReEvaluationTrigger::PolicyUpdated`] discriminator carries the
    /// policy-change event id), so a payload here would only duplicate
    /// that. Named distinctly from `Scanner` (a fresh-scan rejection) so
    /// an audit query can tell "a scanner found this bad at scan time"
    /// apart from "a *policy tighten* re-judged this artifact's stored
    /// evidence as now-failing" without parsing the free-text reason.
    ///
    /// **Scan-clearable (ADR 0041 invariant #6 (a)).** Like `Scanner`,
    /// this rejection is on the scan axis and a *later* policy loosen can
    /// re-release it — so
    /// [`re_evaluate`](crate::entities::artifact::Artifact::re_evaluate)'s
    /// eligibility guard admits it alongside `Scanner`. Distinct from
    /// `CurationRetroactive` (curation axis, NOT scan-clearable).
    ScanPolicyRetroactive,
    /// A curator (`Permission::Curate` or
    /// `Permission::Admin`) manually blocked the artifact via the
    /// `CurationUseCase::block` path. Carries the curator's user id so
    /// an audit query can attribute the decision without correlating
    /// across streams (mirrors the `CurationRetroactive { rule_id }`
    /// shape). Distinct from `Admin` — `Admin` is a unit variant
    /// reserved for admin-driven rejections outside the typed
    /// curator surface; `Curator { curator_id }` carries the typed
    /// curator attribution. The free-text
    /// [`ArtifactRejected::reason`] carries the curator's justification.
    Curator {
        curator_id: Uuid,
    },
    /// A **positive disproof** on the provenance axis: a signature that is
    /// present and invalid — signed by an untrusted key, bound to a
    /// different digest, a broken certificate chain, a malformed bundle.
    /// Set by
    /// [`Artifact::complete_provenance`](crate::entities::artifact::Artifact::complete_provenance)'s
    /// `Rejected` arm, which appends this `ArtifactRejected` alongside the
    /// axis-specific `ProvenanceRejected` so the terminal
    /// `quarantine_status` has a terminal event behind it (ADR 0039's
    /// 2026-09-12 amendment, D6 — a status is a projection, the stream is
    /// the record).
    ///
    /// A **missing** signature never produces this: absence of evidence is
    /// a statement about a point in time, so it holds (`Quarantined`)
    /// rather than rejecting (same amendment, D1).
    ///
    /// **Not scan-clearable (ADR 0041 invariant #6(a)).** A forged
    /// signature does not become acceptable because a scan later passed, so
    /// [`is_scan_clearable`](crate::entities::artifact::is_scan_clearable)
    /// refuses it — as it already refused the reason-less rejection this
    /// event replaces.
    Provenance,
    /// The CAS integrity scrub re-streamed the stored bytes and they did
    /// not hash to the artifact's content hash. Set by
    /// [`Artifact::tombstone_from_corruption`](crate::entities::artifact::Artifact::tombstone_from_corruption),
    /// which appends this `ArtifactRejected` alongside the axis-specific
    /// `ArtifactCorrupted` so the terminal `quarantine_status` has a
    /// terminal event behind it (ADR 0039's 2026-09-12 amendment, D6).
    ///
    /// A **unit** variant, like [`Provenance`](Self::Provenance): the
    /// mismatching hashes are on the companion
    /// [`ArtifactCorrupted`] event, so a payload here would only duplicate
    /// them.
    ///
    /// **Not scan-clearable (ADR 0041 invariant #6(a)).** Bytes that do
    /// not match their content hash do not become servable because a scan
    /// later passed — there is nothing a scanner can observe that bears on
    /// a hash mismatch at all.
    ///
    /// **And not overridable by a human either** — this is the one
    /// rejection axis the manual release never reaches
    /// ([`is_curator_overridable`](crate::entities::artifact::is_curator_overridable),
    /// ADR 0007's axis boundary). The out-of-band comparison a curator can
    /// perform — this content hash against the publisher's release page —
    /// confirms nothing here, because the bytes hort holds are by
    /// definition not the bytes that hash names, and the storage adapters'
    /// `VerifyingReader` fails the read regardless (ADR 0003's
    /// read-verification amendment). An override would not be a risky
    /// decision but a meaningless one. Recovering a false positive means
    /// re-ingesting the restored blob.
    Corruption,
}

impl RejectionReason {
    /// One sample of **every** variant, in declaration order — the single
    /// source the rejection-reason discriminator vocabulary is derived
    /// from.
    ///
    /// The curation-queue projection reads `ArtifactRejected.rejected_by`
    /// off the stream and renders a discriminator
    /// ([`Self::wire_kind`]); the admin queue's `?reason=` filter must
    /// accept exactly that vocabulary, or an operator gets a `400` for
    /// rows that demonstrably exist. Deriving both ends from this list
    /// removes the hand-copied second list that produced exactly that
    /// trap for `provenance`, `admin` and `scan_policy_retroactive`.
    ///
    /// Payload-carrying variants use nil ids: only the discriminator is
    /// read from a sample, never the payload.
    pub const ALL_KIND_SAMPLES: &'static [RejectionReason] = &[
        RejectionReason::Scanner,
        RejectionReason::Admin,
        RejectionReason::CurationRetroactive {
            rule_id: Uuid::nil(),
        },
        RejectionReason::ScanPolicyRetroactive,
        RejectionReason::Curator {
            curator_id: Uuid::nil(),
        },
        RejectionReason::Provenance,
        RejectionReason::Corruption,
    ];

    /// The **serialised** discriminator: the JSON key serde writes for
    /// this variant (a bare string for a unit variant, the single object
    /// key for a payload-carrying one). This is what the curation-queue
    /// projection reads out of the event JSONB.
    ///
    /// Exhaustive `match`, **no wildcard arm** — a new variant fails this
    /// to compile until its discriminator and its wire form are both
    /// decided here.
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::Scanner => "Scanner",
            Self::Admin => "Admin",
            Self::CurationRetroactive { .. } => "CurationRetroactive",
            Self::ScanPolicyRetroactive => "ScanPolicyRetroactive",
            Self::Curator { .. } => "Curator",
            Self::Provenance => "Provenance",
            Self::Corruption => "Corruption",
        }
    }

    /// The **operator-facing** discriminator: the lowercase / snake_case
    /// form the curation-queue row renders and the `?reason=` filter
    /// accepts. Exhaustive `match`, no wildcard arm.
    pub fn wire_kind(&self) -> &'static str {
        match self {
            Self::Scanner => "scanner",
            Self::Admin => "admin",
            Self::CurationRetroactive { .. } => "curation_retroactive",
            Self::ScanPolicyRetroactive => "scan_policy_retroactive",
            Self::Curator { .. } => "curator",
            Self::Provenance => "provenance",
            Self::Corruption => "corruption",
        }
    }

    /// Every wire discriminator the projection can emit, derived from
    /// [`Self::ALL_KIND_SAMPLES`]. Callers that need a closed accepted
    /// set (the admin queue filter) build it from here rather than
    /// restating one.
    pub fn all_wire_kinds() -> Vec<&'static str> {
        Self::ALL_KIND_SAMPLES
            .iter()
            .map(RejectionReason::wire_kind)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// PromotionRequested
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromotionRequested {
    pub artifact_id: Uuid,
    pub source_repository_id: Uuid,
    pub target_repository_id: Uuid,
}

impl PromotionRequested {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PolicyEvaluated
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyEvaluated {
    pub artifact_id: Uuid,
    /// The policy that produced this evaluation. When the evaluator
    /// fell back to [`crate::policy::scan::DefaultPolicy`] because no
    /// operator policy was active for the artifact's repository, this
    /// is set to [`NO_POLICY`] — a sentinel `Uuid::nil()` whose
    /// purpose is structural (the schema column is `NOT NULL`, and
    /// the consumer-side audit must still attribute the decision
    /// somewhere). Hard-coding `Uuid::nil()` literals at every
    /// emission site invited drift; the constant collapses those into
    /// one named anchor that downstream code can match on.
    pub policy_id: Uuid,
    pub result: PolicyResult,
    pub violations: Vec<PolicyViolation>,
}

/// Sentinel `policy_id` used on `PolicyEvaluated` when the evaluator
/// fell back to the built-in default (no operator policy resolved for
/// the repository). Equal to `Uuid::nil()`; the schema requires the
/// column be `NOT NULL` so a typed `Option<Uuid>` would force a
/// migration. The sentinel is named to
/// make the "no policy" case greppable.
pub const NO_POLICY: Uuid = Uuid::nil();

impl PolicyEvaluated {
    pub fn validate(&self) -> DomainResult<()> {
        for v in &self.violations {
            v.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyResult {
    Pass,
    Fail,
}

/// One rule-failure record produced by a policy evaluator.
///
/// The typed `severity` drives the
/// [`crate::policy::ViolationsAccumulator`] escalation, `message`
/// remains the operator-readable summary, and `details` is the
/// structured-audit JSON blob.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyViolation {
    /// Stable rule identifier — e.g. `"cve-severity-threshold"`,
    /// `"license-compliance"`, `"require-signature"`.
    pub rule: String,
    /// Severity of the offending finding. Drives the
    /// [`crate::policy::escalate_action_by_severity`] helper used by
    /// every accumulator.
    pub severity: SeverityThreshold,
    /// Operator-readable summary, e.g.
    /// `"Found 3 critical vulnerabilities (max allowed: 0)"`.
    pub message: String,
    /// Structured context for audit queries — counts, package names,
    /// matched exclusion ids, etc. Capped at
    /// [`MAX_VIOLATION_DETAILS_SIZE`] when serialised; default is
    /// `Value::Null` for evaluators that have no structured context.
    pub details: serde_json::Value,
}

impl PolicyViolation {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("rule", &self.rule, MAX_RULE_LEN)?;
        validate_string("message", &self.message, MAX_MESSAGE_LEN)?;
        validate_json(
            "details",
            &self.details,
            MAX_VIOLATION_DETAILS_SIZE,
            MAX_VIOLATION_DETAILS_DEPTH,
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ApprovalRequested
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequested {
    pub artifact_id: Uuid,
    pub source_repository_id: Uuid,
    pub target_repository_id: Uuid,
}

impl ApprovalRequested {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ApprovalDecided
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalDecided {
    pub artifact_id: Uuid,
    pub decision: ApprovalDecision,
    pub notes: Option<String>,
}

impl ApprovalDecided {
    pub fn validate(&self) -> DomainResult<()> {
        validate_optional_string("notes", &self.notes, MAX_NOTES_LEN)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecision {
    Approved,
    Rejected,
}

// ---------------------------------------------------------------------------
// ArtifactPromoted
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactPromoted {
    pub artifact_id: Uuid,
    pub source_repository_id: Uuid,
    pub target_repository_id: Uuid,
}

impl ArtifactPromoted {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PromotionRejected
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromotionRejected {
    pub artifact_id: Uuid,
    pub source_repository_id: Uuid,
    pub target_repository_id: Uuid,
    pub reason: String,
}

impl PromotionRejected {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("reason", &self.reason, MAX_REASON_LEN)
    }
}

// ---------------------------------------------------------------------------
// ArtifactExpired
// ---------------------------------------------------------------------------

/// A retention policy fired and this artifact is now eligible for purge.
///
/// Lands on the **artifact** stream
/// ([`StreamCategory::Artifact`](super::StreamCategory::Artifact)). The
/// decision is recorded **before** any storage deletion so policy
/// evaluation is auditable independently of purge success — the
/// `RetentionUseCase` / `PurgeUseCase` two-stage split. The companion
/// terminal event is [`ArtifactPurged`]; an `ArtifactExpired` with no
/// following `ArtifactPurged` is the pending-purge work item the GC
/// algorithm consumes.
///
/// # Design-vs-code divergences (intentional)
///
/// - **`policy_id` / `actor` are `Uuid`, not `PolicyId` / `ActorId`.**
///   The design writes `policy_id: PolicyId` and `Manual { actor: ActorId }`,
///   but no `PolicyId` / `ActorId` newtype exists anywhere in the
///   shipped codebase — every event payload (incl. the
///   [`ExpirationReason`], and `StreamSealed.retention_policy_id` /
///   `actor_id`) carries raw `Uuid`. Matching the shipped convention.
/// - **`reason` reuses [`ExpirationReason`]** value object
///   from `crate::retention` rather than re-declaring the inline enum
///   the design sketches. `ExpirationReason` already shipped (its module
///   docstring explicitly states "the event type itself lands on the
///   artifact stream and is wired in the retention use case"); re-declaring
///   it would duplicate the variant set and its validation. The reason
///   object already carries the `SecurityFinding` snapshot
///   (`first_detected_at` / `latest_scan_at`), so the only payload-level
///   timestamp this event adds is `eligible_at`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactExpired {
    /// The artifact this expiry decision applies to. Same UUID as the
    /// `entity_id` of the artifact stream this event lands on.
    pub artifact_id: Uuid,
    /// The retention policy whose predicate matched (foreign key into
    /// the CRUD retention-policy store).
    pub policy_id: Uuid,
    /// Denormalised policy name captured at decision time — the policy
    /// row may be archived or renamed before an auditor reads this event.
    pub policy_name: String,
    /// The discriminated reason the policy marked this artifact eligible
    /// ([`ExpirationReason`]). Snapshots the inputs that drove
    /// the decision so an audit query never re-resolves projection rows
    /// that may have shifted since.
    pub reason: ExpirationReason,
    /// Wall-clock at which the artifact became eligible for purge — the
    /// policy-evaluation timestamp. Distinct from the event store's
    /// `stored_at` (one is "the policy decided"; the other is "the audit
    /// log recorded it"), matching the `ArtifactCorrupted.detected_at`
    /// convention.
    pub eligible_at: DateTime<Utc>,
    /// The **held-state authority** for this expiry, when the artifact
    /// was in a held quarantine state at the moment the policy decided.
    ///
    /// `None` is an ordinary expiry: the artifact was `none` or
    /// `released`, five independent gates admitted it on that basis
    /// alone, and this event authorises nothing beyond what it always
    /// did. Every event written before the held-state exception
    /// existed decodes as `None` (the field is `#[serde(default)]`),
    /// and that is the right reading — a legacy event supplies **no**
    /// held-state authority.
    ///
    /// `Some` is the whole mechanism by which a held artifact can
    /// reach the purge. The purge does not consult the artifact's bare
    /// status to decide whether collecting evidence is allowed — a
    /// status says what the artifact *is*, never that anything
    /// authorised disposing of it. It consults *this*: a policy that
    /// named this held state, evaluated this artifact, and found its
    /// age bound elapsed **in that state**.
    ///
    /// ## Why the entry's stream position travels with the state
    ///
    /// All three held states are re-enterable, so the state name alone
    /// does not identify an occupancy. An artifact rejected in March,
    /// expired by a policy whose span had run, released by a curator
    /// and rejected again in September is `rejected` both times: an
    /// authority carrying only `state: Rejected` would let the March
    /// decision purge the September occupancy, whose own span has not
    /// elapsed. So the authority carries
    /// [`HeldStateEntry::entry_stream_position`] and the purge requires
    /// the artifact's **current** status and its **latest** entry event
    /// to match it before anything is deleted.
    ///
    /// Immutable, like every other field here: it snapshots what the
    /// policy saw, and a later re-read of a policy that may since have
    /// been archived or re-scoped can neither confirm nor widen it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_state_authority: Option<HeldStateEntry>,
}

impl ArtifactExpired {
    /// Validate the event payload.
    ///
    /// - `policy_name` is bounded (defence-in-depth against a malformed
    ///   emitter; reuses the shared `MAX_NAME_LEN` the rest of the
    ///   artifact-event vocabulary uses for denormalised names).
    /// - `reason` delegates to [`ExpirationReason::validate`] so the
    ///   reason invariants (non-empty `Manual` reason, self-consistent
    ///   `KeepLastN`, finite in-range `SecurityFinding` CVSS, …) are
    ///   enforced uniformly through the [`super::DomainEvent::validate`]
    ///   dispatch table.
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("policy_name", &self.policy_name, MAX_NAME_LEN)?;
        self.reason.validate()?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ArtifactPurged
// ---------------------------------------------------------------------------

/// The storage delete completed (or the blob was confirmed already
/// absent). Lands on the **artifact** stream
/// ([`StreamCategory::Artifact`](super::StreamCategory::Artifact))
/// terminating a byte-release work item — either an [`ArtifactExpired`]
/// (a retention policy decided) or an [`ArtifactDeleted`] (a caller
/// deleted the artifact). Both retire an artifact from service and both
/// release its `content_references` source edges through the one
/// storage-GC sweep.
///
/// `refs_remaining` is the **claims on `content_hash`** the sweep
/// observed under the hash-scoped blob-reclamation lock, immediately
/// before the storage decision: `0` means the blob itself was deleted;
/// `> 0` means something still holds those bytes and only **this**
/// artifact's reference was removed. See the field's own
/// documentation for which claims count.
///
/// # Idempotency
///
/// Re-emitting `ArtifactPurged` on a storage-already-absent path is
/// **correct, not an error** (the storage adapter's `delete(H)` returns
/// success on a missing key). The pure domain layer only structurally
/// validates the payload; the *idempotency property* — re-applying an
/// `ArtifactPurged` to an already-purged artifact is a no-op that does
/// not corrupt the projected state — is exercised by the replay tests
/// in this module and is a stable invariant the app/adapter layers rely
/// on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactPurged {
    /// The artifact whose reference was removed. Same UUID as the
    /// `entity_id` of the artifact stream this event lands on.
    pub artifact_id: Uuid,
    /// The CAS content hash whose reference this purge removed. A
    /// [`ContentHash`] is 64 lowercase hex chars by construction, so no
    /// extra string bound is needed.
    pub content_hash: ContentHash,
    /// **Claims on `content_hash`** observed under the hash-scoped
    /// blob-reclamation lock after this artifact's reference was
    /// removed. `0` ⇒ the blob was deleted; `> 0` ⇒ the blob stays,
    /// this ref is gone.
    ///
    /// A claim is either of:
    ///
    /// - a cross-`kind` `content_references` row still targeting the
    ///   hash (a promoted ref, an OCI `oci_subject`/`oci_layer` edge, a
    ///   sibling artifact's `primary_content`), or
    /// - when there is **no** such row, a non-deleted artifact in a
    ///   GC-protected quarantine state (`quarantined` / `rejected` /
    ///   `scan_indeterminate`) whose primary content or metadata blob
    ///   is this hash.
    ///
    /// The second kind exists because protected evidence deliberately
    /// carries no `content_references` edge — the refcount repair mints
    /// none for it, so that a repaired refcount cannot make a
    /// quarantined blob look GC-protected for the wrong reason — while
    /// CAS shares the bytes with every other artifact of the same
    /// content. A row count alone would read `0` for bytes that are
    /// being kept, which is the one thing this field may not say: it is
    /// a single number with no second field to qualify it, so `0` has
    /// to mean "deleted" on every path that emits it.
    pub refs_remaining: u32,
    /// Wall-clock at which the purge (or already-absent confirmation)
    /// completed. Distinct from the event store's `stored_at`, same
    /// convention as [`ArtifactExpired::eligible_at`].
    pub purged_at: DateTime<Utc>,
}

impl ArtifactPurged {
    /// Validate the event payload. There are no string fields to
    /// length-check — `artifact_id` is a `Uuid`, `content_hash` is a
    /// [`ContentHash`] (64 hex chars by construction), `refs_remaining`
    /// is a `u32`, and `purged_at` is a `DateTime<Utc>` (all well-formed
    /// by construction). Kept for symmetry with the rest of the event
    /// vocabulary so the [`super::DomainEvent::validate`] dispatch table
    /// has a uniform arm (mirrors [`ArtifactCorrupted::validate`]).
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ArtifactDeleted
// ---------------------------------------------------------------------------

/// An artifact was **deleted** from its repository — the terminal
/// artifact-lifecycle transition on the operator/registry-API axis.
///
/// Lands on the artifact's own stream
/// ([`StreamCategory::Artifact`](super::StreamCategory::Artifact)), like
/// [`ArtifactRejected`] and [`ArtifactPurged`], so a replay of
/// `artifact-<id>` terminates here and never reconstructs the artifact as
/// live. Deletion is **not** a new retention class — the artifact
/// category already covers it — so no new stream category exists for it.
///
/// # Soft delete, not row removal
///
/// The projection row is retained with `artifacts.deleted_at` set; the
/// CAS blob is untouched at this transition. Blob lifetime stays
/// refcount-gated GC (`content_references` → the purge path), so deleting
/// one repository's artifact can never remove bytes another artifact
/// still references.
/// The retained row keeps `checksum_sha256`, so an auditor can answer
/// "what content did this path hold when it was deleted?" from the
/// projection alone; this payload answers the same question from the
/// event log alone, without resolving a projection row that a later
/// purge may have removed.
///
/// # Also the byte-release work item
///
/// This event is what makes that refcount-gated GC actually fire. The
/// storage-GC sweep enumerates every artifact stream carrying an
/// `ArtifactExpired` **or** an `ArtifactDeleted` with no following
/// [`ArtifactPurged`], and it is the sweep — not the delete — that
/// removes the artifact's `content_references` source edges and deletes
/// the blob at refcount zero. Without that, the source edge would stand
/// forever, the refcount would never fall, and the bytes of a deleted
/// artifact would have no release path at all. An `ArtifactPurged` may
/// therefore follow an `ArtifactDeleted` on the same stream; it says
/// nothing about the catalog, which this event already settled.
///
/// # Why the payload denormalises `repository_id` / `path` /
/// `content_hash`
///
/// The stream id carries only the artifact id. An audit query
/// ("everything deleted from repository R", "was `foo/1.0.0/foo.tgz`
/// ever deleted?") must not have to join a projection row that is itself
/// deletable. Same rationale as [`ArtifactExpired::policy_name`]
/// (denormalised because the referent can disappear).
///
/// **Actor and timestamp are NOT on this struct** — they ride the
/// [`PersistedEvent`](super::PersistedEvent) envelope (`actor`,
/// `stored_at`), exactly as for [`ArtifactRejected`]. Duplicating them in
/// the payload would create two sources of truth for who deleted what and
/// when.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactDeleted {
    /// The artifact that was deleted. Same UUID as the `entity_id` of
    /// the artifact stream this event lands on.
    pub artifact_id: Uuid,
    /// The repository the artifact was deleted from.
    pub repository_id: Uuid,
    /// The repository-relative path the artifact occupied. After this
    /// event the path is free: the `artifacts` partial unique index is
    /// predicated on `deleted_at IS NULL`, so a fresh ingest at the same
    /// path mints a **new** artifact (new id, new row, new stream) rather
    /// than colliding with the deleted one.
    pub path: String,
    /// The CAS content hash the artifact pointed at. Recorded so the
    /// deleted artifact's content identity survives independently of the
    /// projection row.
    pub content_hash: ContentHash,
}

impl ArtifactDeleted {
    pub fn validate(&self) -> DomainResult<()> {
        validate_string("path", &self.path, MAX_PATH_LEN)
    }
}

// ---------------------------------------------------------------------------
// ArtifactExpired / ArtifactPurged tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod retention_event_tests {
    use super::*;
    use crate::events::DomainEvent;
    use crate::retention::ExpirationReason;

    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).unwrap()
    }

    fn sha256() -> ContentHash {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .unwrap()
    }

    fn valid_expired() -> ArtifactExpired {
        ArtifactExpired {
            held_state_authority: None,
            artifact_id: Uuid::nil(),
            policy_id: Uuid::nil(),
            policy_name: "90-day-age".into(),
            reason: ExpirationReason::AgeExceeded {
                published_at: ts(0),
                ttl_secs: 86_400,
            },
            eligible_at: ts(1000),
        }
    }

    fn valid_purged() -> ArtifactPurged {
        ArtifactPurged {
            artifact_id: Uuid::nil(),
            content_hash: sha256(),
            refs_remaining: 0,
            purged_at: ts(2000),
        }
    }

    // -- ArtifactExpired::validate — every branch -------------------------

    #[test]
    fn expired_validate_accepts_well_formed() {
        valid_expired()
            .validate()
            .expect("well-formed ArtifactExpired validates");
    }

    #[test]
    fn expired_validate_rejects_empty_policy_name() {
        let mut e = valid_expired();
        e.policy_name = String::new();
        let err = e.validate().unwrap_err();
        assert!(err.to_string().contains("policy_name"));
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn expired_validate_rejects_oversize_policy_name() {
        let mut e = valid_expired();
        // MAX_NAME_LEN is 1024 (shared artifact-event name cap).
        e.policy_name = "x".repeat(MAX_NAME_LEN + 1);
        let err = e.validate().unwrap_err();
        assert!(err.to_string().contains("policy_name"));
        assert!(err.to_string().contains("maximum length"));
    }

    #[test]
    fn expired_validate_policy_name_at_limit_ok() {
        let mut e = valid_expired();
        e.policy_name = "x".repeat(MAX_NAME_LEN);
        e.validate().expect("policy_name at the cap is accepted");
    }

    #[test]
    fn expired_validate_delegates_to_reason_validate() {
        // A structurally-invalid reason (empty Manual reason) must
        // surface through ArtifactExpired::validate — proving the
        // delegation arm is wired, not just the policy_name check.
        let mut e = valid_expired();
        e.reason = ExpirationReason::Manual {
            actor: Uuid::nil(),
            reason: String::new(),
        };
        let err = e.validate().unwrap_err();
        assert!(err.to_string().contains("must not be empty"));
    }

    #[test]
    fn expired_validate_propagates_security_finding_reason_invariant() {
        // Second reason-delegation path: a SecurityFinding with zero
        // findings violates the reason invariant; it must bubble up here too.
        let mut e = valid_expired();
        e.reason = ExpirationReason::SecurityFinding {
            max_severity: SeverityThreshold::High,
            max_cvss: Some(9.0),
            finding_count: 0,
            fix_available: true,
            known_since: Some(ts(0)),
            known_since_source: None,
            latest_scan_at: ts(10),
        };
        let err = e.validate().unwrap_err();
        assert!(err.to_string().contains("at least one finding"));
    }

    // -- ArtifactPurged::validate ----------------------------------------

    #[test]
    fn purged_validate_always_ok() {
        valid_purged()
            .validate()
            .expect("ArtifactPurged has no validation failure mode");
        // Non-zero refs_remaining (blob kept) is equally valid — the
        // domain does not constrain the count; it is a recorded fact.
        let mut p = valid_purged();
        p.refs_remaining = 7;
        p.validate()
            .expect("refs_remaining > 0 is a valid recorded fact");
    }

    // -- serde round-trip (wire stability) -------------------------------

    #[test]
    fn expired_serde_round_trips_every_reason_variant() {
        let reasons = vec![
            ExpirationReason::AgeExceeded {
                published_at: ts(1),
                ttl_secs: 86_400,
            },
            ExpirationReason::UnusedTtl {
                last_downloaded_at: Some(ts(2)),
                ttl_secs: 3600,
            },
            ExpirationReason::UnusedTtl {
                last_downloaded_at: None,
                ttl_secs: 3600,
            },
            ExpirationReason::KeepLastN {
                keep: 3,
                total: 9,
                rank: 7,
            },
            ExpirationReason::Manual {
                actor: Uuid::nil(),
                reason: "decommission".into(),
            },
            ExpirationReason::SecurityFinding {
                max_severity: SeverityThreshold::Critical,
                max_cvss: Some(9.8),
                finding_count: 4,
                fix_available: true,
                known_since: Some(ts(0)),
                known_since_source: None,
                latest_scan_at: ts(1000),
            },
        ];
        for reason in reasons {
            let mut e = valid_expired();
            e.reason = reason;
            let json = serde_json::to_value(&e).unwrap();
            let back: ArtifactExpired = serde_json::from_value(json).unwrap();
            assert_eq!(e, back);
        }
    }

    #[test]
    fn purged_serde_round_trips() {
        for refs in [0u32, 1, 42] {
            let mut p = valid_purged();
            p.refs_remaining = refs;
            let json = serde_json::to_value(&p).unwrap();
            let back: ArtifactPurged = serde_json::from_value(json).unwrap();
            assert_eq!(p, back);
        }
    }

    #[test]
    fn round_trips_through_domain_event_envelope() {
        // Mirrors the adapter's `{type,data}` reshape (the in-domain
        // half of the deferred adapter round-trip): wrap each event in
        // DomainEvent, serialize, reshape, deserialize, compare.
        for ev in [
            DomainEvent::ArtifactExpired(valid_expired()),
            DomainEvent::ArtifactPurged(valid_purged()),
        ] {
            let event_type = ev.event_type();
            let v = serde_json::to_value(&ev).unwrap();
            let payload = match v {
                serde_json::Value::Object(mut m) => {
                    m.remove(event_type).unwrap_or(serde_json::Value::Null)
                }
                other => other,
            };
            let reshaped = serde_json::json!({ event_type: payload });
            let back: DomainEvent = serde_json::from_value(reshaped).unwrap();
            assert_eq!(ev, back);
            back.validate()
                .expect("round-tripped event still validates");
        }
    }

    #[test]
    fn debug_clone_eq_cover() {
        let a = DomainEvent::ArtifactExpired(valid_expired());
        let b = a.clone();
        assert_eq!(a, b);
        assert!(format!("{a:?}").contains("ArtifactExpired"));
        let p = DomainEvent::ArtifactPurged(valid_purged());
        assert_ne!(a, p);
        assert!(format!("{p:?}").contains("ArtifactPurged"));
        assert_eq!(a.event_type(), "ArtifactExpired");
        assert_eq!(p.event_type(), "ArtifactPurged");
    }

    // -- Replay / projection over a fixture artifact stream --------------
    //
    // Idempotency: `ArtifactPurged` is idempotent — re-emitting on a
    // storage-already-absent path is correct, not an error. Modelled as
    // a minimal pure fold (test-only; production projection is the
    // deferred app/adapter layer's job) over a stream that contains
    // BOTH `ArtifactExpired` and `ArtifactPurged`, asserting the
    // terminal projected state and that a duplicate `ArtifactPurged`
    // does not corrupt it.

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum RetentionState {
        /// No retention event seen yet.
        Live,
        /// `ArtifactExpired` seen; pending purge (a GC work item).
        Expired,
        /// `ArtifactPurged` seen; terminal. `blob_deleted` records
        /// whether the last purge reported `refs_remaining == 0`.
        Purged { blob_deleted: bool },
    }

    /// Pure replay fold for the retention slice of an artifact stream.
    /// Idempotent on `ArtifactPurged`: applying it to an
    /// already-`Purged` state is a no-op-shaped transition that keeps
    /// the terminal state rather than erroring.
    fn project(events: &[DomainEvent]) -> RetentionState {
        let mut state = RetentionState::Live;
        for e in events {
            state = match (e, &state) {
                (DomainEvent::ArtifactExpired(_), RetentionState::Live) => RetentionState::Expired,
                (DomainEvent::ArtifactPurged(p), _) => RetentionState::Purged {
                    blob_deleted: p.refs_remaining == 0,
                },
                // Any other event leaves the retention slice unchanged.
                _ => state,
            };
        }
        state
    }

    #[test]
    fn replay_expired_then_purged_reaches_terminal_state() {
        let stream = vec![
            DomainEvent::ArtifactExpired(valid_expired()),
            DomainEvent::ArtifactPurged(valid_purged()),
        ];
        assert_eq!(
            project(&stream),
            RetentionState::Purged { blob_deleted: true }
        );
    }

    #[test]
    fn replay_blob_kept_when_refs_remaining_positive() {
        let mut kept = valid_purged();
        kept.refs_remaining = 2;
        let stream = vec![
            DomainEvent::ArtifactExpired(valid_expired()),
            DomainEvent::ArtifactPurged(kept),
        ];
        assert_eq!(
            project(&stream),
            RetentionState::Purged {
                blob_deleted: false
            }
        );
    }

    #[test]
    fn replay_duplicate_purged_is_idempotent() {
        // Idempotency — a second ArtifactPurged (storage already
        // absent on a retried sweep) must not corrupt the terminal
        // state. The projection stays Purged.
        let stream = vec![
            DomainEvent::ArtifactExpired(valid_expired()),
            DomainEvent::ArtifactPurged(valid_purged()),
            DomainEvent::ArtifactPurged(valid_purged()),
        ];
        assert_eq!(
            project(&stream),
            RetentionState::Purged { blob_deleted: true }
        );
        // And the duplicate is independently a valid event.
        DomainEvent::ArtifactPurged(valid_purged())
            .validate()
            .expect("duplicate ArtifactPurged is valid (idempotent path)");
    }

    #[test]
    fn replay_unrelated_events_do_not_advance_retention_slice() {
        let stream = vec![
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id: Uuid::nil(),
                quarantine_window_start: ts(5),
            }),
            DomainEvent::ArtifactExpired(valid_expired()),
            DomainEvent::ScanRequested(ScanRequested {
                artifact_id: Uuid::nil(),
                scanner: "trivy".into(),
            }),
        ];
        // Expired reached, not yet purged; the interleaved non-retention
        // events leave the slice at Expired.
        assert_eq!(project(&stream), RetentionState::Expired);
    }

    #[test]
    fn replay_empty_stream_is_live() {
        assert_eq!(project(&[]), RetentionState::Live);
    }
}

// ---------------------------------------------------------------------------
// ArtifactReEvaluated widening + serde back-compat tests (ADR 0041 Item 1)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod re_evaluated_event_tests {
    use super::*;
    use crate::events::DomainEvent;

    fn nil() -> Uuid {
        Uuid::nil()
    }

    fn sample(trigger: ReEvaluationTrigger) -> ArtifactReEvaluated {
        ArtifactReEvaluated {
            artifact_id: Uuid::from_u128(1),
            policy_id: Uuid::from_u128(2),
            trigger,
            previous_status: QuarantineStatus::Rejected,
            new_status: QuarantineStatus::Released,
        }
    }

    // ---- new shape round-trips for every trigger variant ----

    #[test]
    fn new_shape_round_trips_every_trigger_variant() {
        let triggers = [
            ReEvaluationTrigger::ExclusionAdded {
                exclusion_id: Uuid::from_u128(10),
            },
            ReEvaluationTrigger::ExclusionRemoved {
                exclusion_id: Uuid::from_u128(11),
            },
            ReEvaluationTrigger::PolicyUpdated {
                policy_id: Uuid::from_u128(12),
            },
            ReEvaluationTrigger::CuratorRequested,
            ReEvaluationTrigger::ProvenanceMisrejectionRepair,
            ReEvaluationTrigger::OperatorRequestedPass,
        ];
        for trigger in triggers {
            let ev = sample(trigger);
            let json = serde_json::to_value(&ev).unwrap();
            // Serialisation emits the new `trigger` key, never the legacy
            // `trigger_exclusion_id`.
            assert!(json.get("trigger").is_some(), "new shape carries `trigger`");
            assert!(
                json.get("trigger_exclusion_id").is_none(),
                "new shape must NOT carry the legacy `trigger_exclusion_id`"
            );
            let back: ArtifactReEvaluated = serde_json::from_value(json).unwrap();
            assert_eq!(ev, back);
            assert_eq!(back.trigger, trigger);
        }
    }

    // ---- legacy shape (bare trigger_exclusion_id) still deserialises ----

    #[test]
    fn legacy_shape_deserialises_to_exclusion_added() {
        // The exact wire form a pre-ADR-0041 event was persisted with: a
        // bare `trigger_exclusion_id`, NO `trigger` key (append-only,
        // ADR 0002 — past events are never rewritten).
        let legacy = serde_json::json!({
            "artifact_id": "00000000-0000-0000-0000-000000000001",
            "policy_id": "00000000-0000-0000-0000-000000000002",
            "trigger_exclusion_id": "00000000-0000-0000-0000-00000000000a",
            "previous_status": "Rejected",
            "new_status": "Released",
        });
        let back: ArtifactReEvaluated = serde_json::from_value(legacy).unwrap();
        assert_eq!(
            back.trigger,
            ReEvaluationTrigger::ExclusionAdded {
                exclusion_id: Uuid::from_u128(10),
            },
            "a legacy trigger_exclusion_id maps onto ExclusionAdded"
        );
        assert_eq!(back.artifact_id, Uuid::from_u128(1));
        assert_eq!(back.policy_id, Uuid::from_u128(2));
        assert_eq!(back.previous_status, QuarantineStatus::Rejected);
        assert_eq!(back.new_status, QuarantineStatus::Released);
    }

    #[test]
    fn legacy_shape_round_trips_through_re_serialisation_to_new_shape() {
        // A legacy event read back and re-serialised emits the NEW shape
        // (forward migration on read; the stored event itself is untouched).
        let legacy = serde_json::json!({
            "artifact_id": "00000000-0000-0000-0000-000000000001",
            "policy_id": "00000000-0000-0000-0000-000000000002",
            "trigger_exclusion_id": "00000000-0000-0000-0000-00000000000a",
            "previous_status": "Rejected",
            "new_status": "Quarantined",
        });
        let parsed: ArtifactReEvaluated = serde_json::from_value(legacy).unwrap();
        let reserialised = serde_json::to_value(&parsed).unwrap();
        assert!(reserialised.get("trigger").is_some());
        assert!(reserialised.get("trigger_exclusion_id").is_none());
        // And it parses back to the same value (idempotent on the new shape).
        let back: ArtifactReEvaluated = serde_json::from_value(reserialised).unwrap();
        assert_eq!(parsed, back);
    }

    #[test]
    fn missing_both_trigger_fields_falls_back_to_nil_exclusion_added() {
        // Defence-in-depth: a malformed event carrying neither key still
        // materialises (a nil-id ExclusionAdded) rather than failing the
        // whole stream replay — an audit record must not vanish.
        let neither = serde_json::json!({
            "artifact_id": "00000000-0000-0000-0000-000000000001",
            "policy_id": "00000000-0000-0000-0000-000000000002",
            "previous_status": "Rejected",
            "new_status": "Released",
        });
        let back: ArtifactReEvaluated = serde_json::from_value(neither).unwrap();
        assert_eq!(
            back.trigger,
            ReEvaluationTrigger::ExclusionAdded {
                exclusion_id: nil()
            }
        );
    }

    #[test]
    fn new_trigger_takes_precedence_over_a_stray_legacy_field() {
        // If both keys are present (should never happen in practice), the
        // current `trigger` wins — the `From` resolves it first.
        let both = serde_json::json!({
            "artifact_id": "00000000-0000-0000-0000-000000000001",
            "policy_id": "00000000-0000-0000-0000-000000000002",
            "trigger": { "PolicyUpdated": { "policy_id": "00000000-0000-0000-0000-00000000000c" } },
            "trigger_exclusion_id": "00000000-0000-0000-0000-00000000000a",
            "previous_status": "Released",
            "new_status": "Rejected",
        });
        let back: ArtifactReEvaluated = serde_json::from_value(both).unwrap();
        assert_eq!(
            back.trigger,
            ReEvaluationTrigger::PolicyUpdated {
                policy_id: Uuid::from_u128(12),
            },
        );
    }

    #[test]
    fn round_trips_through_domain_event_envelope() {
        // Mirrors the adapter's `{type,data}` reshape for the widened event.
        let ev = DomainEvent::ArtifactReEvaluated(sample(ReEvaluationTrigger::ExclusionRemoved {
            exclusion_id: Uuid::from_u128(11),
        }));
        let event_type = ev.event_type();
        let v = serde_json::to_value(&ev).unwrap();
        let payload = match v {
            serde_json::Value::Object(mut m) => {
                m.remove(event_type).unwrap_or(serde_json::Value::Null)
            }
            other => other,
        };
        let reshaped = serde_json::json!({ event_type: payload });
        let back: DomainEvent = serde_json::from_value(reshaped).unwrap();
        assert_eq!(ev, back);
        back.validate().expect("widened event validates");
    }

    #[test]
    fn validate_is_ok_and_derives_cover() {
        let ev = sample(ReEvaluationTrigger::PolicyUpdated { policy_id: nil() });
        ev.validate().expect("pure metadata always validates");
        let cloned = ev.clone();
        assert_eq!(ev, cloned);
        assert!(format!("{ev:?}").contains("ArtifactReEvaluated"));
        // ReEvaluationTrigger derives (Debug/Clone/Copy/PartialEq/Eq).
        let t = ReEvaluationTrigger::ExclusionAdded {
            exclusion_id: nil(),
        };
        let t2 = t;
        assert_eq!(t, t2);
        assert_ne!(
            t,
            ReEvaluationTrigger::ExclusionRemoved {
                exclusion_id: nil()
            }
        );
        assert!(!format!("{t:?}").is_empty());
    }

    /// `re_derives_scan_verdict` over every trigger. The four that
    /// re-ran the evaluator over stored findings answer `true`; the
    /// provenance-misrejection repair, which consulted no policy and
    /// judged no scan evidence, answers `false` — and it is the one the
    /// release gate must not mistake for a re-judgement, because it
    /// appends the identical `ArtifactReEvaluated` + `ArtifactQuarantined`
    /// pair.
    #[test]
    fn re_derives_scan_verdict_is_true_for_every_trigger_but_the_provenance_repair() {
        for (trigger, re_derives) in [
            (
                ReEvaluationTrigger::ExclusionAdded {
                    exclusion_id: Uuid::from_u128(10),
                },
                true,
            ),
            (
                ReEvaluationTrigger::ExclusionRemoved {
                    exclusion_id: Uuid::from_u128(11),
                },
                true,
            ),
            (
                ReEvaluationTrigger::PolicyUpdated {
                    policy_id: Uuid::from_u128(12),
                },
                true,
            ),
            (ReEvaluationTrigger::CuratorRequested, true),
            (ReEvaluationTrigger::OperatorRequestedPass, true),
            (ReEvaluationTrigger::ProvenanceMisrejectionRepair, false),
        ] {
            assert_eq!(
                trigger.re_derives_scan_verdict(),
                re_derives,
                "{trigger:?}.re_derives_scan_verdict()"
            );
        }
    }

    // ---- the new RejectionReason variant round-trips ----

    #[test]
    fn scan_policy_retroactive_rejection_reason_round_trips() {
        let reason = RejectionReason::ScanPolicyRetroactive;
        let json = serde_json::to_value(&reason).unwrap();
        // A unit variant serialises as the bare string discriminator.
        assert_eq!(json, serde_json::json!("ScanPolicyRetroactive"));
        let back: RejectionReason = serde_json::from_value(json).unwrap();
        assert_eq!(back, reason);
    }

    #[test]
    fn scan_policy_retroactive_round_trips_inside_artifact_rejected() {
        let ev = ArtifactRejected {
            artifact_id: Uuid::from_u128(1),
            rejected_by: RejectionReason::ScanPolicyRetroactive,
            reason: "tighten re-hold".into(),
        };
        ev.validate().expect("valid");
        let json = serde_json::to_value(&ev).unwrap();
        let back: ArtifactRejected = serde_json::from_value(json).unwrap();
        assert_eq!(ev, back);
        assert_eq!(back.rejected_by, RejectionReason::ScanPolicyRetroactive);
    }

    /// The provenance-disproof companion's wire form. A **unit** variant,
    /// so it serialises as the bare string discriminator — which is the
    /// shape the curation-queue projection's JSONB `CASE` keys on
    /// (`jsonb_typeof(... ->'rejected_by') = 'string'`); a tuple variant
    /// would land in the object branch instead.
    #[test]
    fn provenance_rejection_reason_round_trips_inside_artifact_rejected() {
        let reason = RejectionReason::Provenance;
        assert_eq!(
            serde_json::to_value(&reason).unwrap(),
            serde_json::json!("Provenance")
        );

        let ev = ArtifactRejected {
            artifact_id: Uuid::from_u128(2),
            rejected_by: reason,
            reason: "provenance verification failed (UntrustedIdentity) — backend cosign".into(),
        };
        ev.validate().expect("valid");
        let json = serde_json::to_value(&ev).unwrap();
        let back: ArtifactRejected = serde_json::from_value(json).unwrap();
        assert_eq!(ev, back);
        assert_eq!(back.rejected_by, RejectionReason::Provenance);
    }

    /// The CAS-corruption companion's wire form — the sibling of
    /// `provenance_rejection_reason_round_trips_inside_artifact_rejected`
    /// and pinned for the same reason. A **unit** variant, so it
    /// serialises as the bare string discriminator, which is the shape the
    /// curation-queue projection's JSONB `CASE` keys on
    /// (`jsonb_typeof(... ->'rejected_by') = 'string'`); a tuple variant
    /// would land in the object branch instead, and the difference is one
    /// the adapter cannot tell you about until a row exists.
    #[test]
    fn corruption_rejection_reason_round_trips_inside_artifact_rejected() {
        let reason = RejectionReason::Corruption;
        assert_eq!(
            serde_json::to_value(&reason).unwrap(),
            serde_json::json!("Corruption")
        );

        let ev = ArtifactRejected {
            artifact_id: Uuid::from_u128(3),
            rejected_by: reason,
            reason: "CAS integrity mismatch".into(),
        };
        ev.validate().expect("valid");
        let json = serde_json::to_value(&ev).unwrap();
        let back: ArtifactRejected = serde_json::from_value(json).unwrap();
        assert_eq!(ev, back);
        assert_eq!(back.rejected_by, RejectionReason::Corruption);
    }

    /// Both halves of the discriminator vocabulary agree for the new
    /// variant: the serialised form is its `variant_name()`, and the
    /// operator-facing form is its `wire_kind()`. The adapter's SQL `CASE`
    /// maps the first to the second, so a disagreement here is what makes
    /// `?reason=corruption` match nothing.
    #[test]
    fn corruption_discriminators_match_its_serialised_form() {
        let reason = RejectionReason::Corruption;
        assert_eq!(
            serde_json::to_value(&reason).unwrap(),
            serde_json::json!(reason.variant_name())
        );
        assert_eq!(reason.wire_kind(), "corruption");
        assert!(RejectionReason::all_wire_kinds().contains(&"corruption"));
    }
}

#[cfg(test)]
mod provenance_rejected_wire_tests {
    use super::*;
    use crate::ports::provenance::ProvenanceRejectReason;

    const HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// **Every reject reason that production streams already carry still
    /// loads.** The payloads below are written the way the event store
    /// holds them — a JSONB object with the reason as a bare string
    /// discriminator — so this test fails if the variant is renamed,
    /// reordered into a tuple/struct shape, or removed, each of which
    /// would make an existing `ProvenanceRejected` row unreadable.
    ///
    /// `Unsigned` is in the corpus even though nothing produces it any
    /// more: it is exactly the variant whose rows are historical, which is
    /// why it must keep deserialising. `BundleMalformed` is now in the
    /// same position — the keyless verifier's parse/decode gates and the
    /// keyed verifier's undecodable outcomes skip instead of rejecting,
    /// and the keyed digest-binding failure, its last producer, states
    /// `DigestMismatch`. The variant and its wire string stay regardless;
    /// losing a producer is not losing a reader.
    #[test]
    fn persisted_payload_loads_for_every_reject_reason() {
        let persisted = [
            ("Unsigned", ProvenanceRejectReason::Unsigned),
            (
                "UntrustedIdentity",
                ProvenanceRejectReason::UntrustedIdentity,
            ),
            ("RekorNotFound", ProvenanceRejectReason::RekorNotFound),
            ("CertChainInvalid", ProvenanceRejectReason::CertChainInvalid),
            ("BundleMalformed", ProvenanceRejectReason::BundleMalformed),
            // Forward-only: no stream carries this yet, and a build
            // predating the variant cannot read one that does. Pinned here
            // so the new reason's wire form is fixed from the start.
            ("DigestMismatch", ProvenanceRejectReason::DigestMismatch),
        ];

        for (wire, expected) in persisted {
            let payload = serde_json::json!({
                "artifact_id": "7b3f1d2e-0000-4000-8000-000000000001",
                "content_hash": HASH,
                "backend": "cosign",
                "reason": wire,
            });
            let loaded: ProvenanceRejected = serde_json::from_value(payload.clone())
                .unwrap_or_else(|e| {
                    panic!("persisted {wire} payload must still load: {e}");
                });
            assert_eq!(loaded.reason, expected);
            assert_eq!(loaded.backend, "cosign");
            assert_eq!(loaded.content_hash.to_string(), HASH);
            loaded.validate().expect("a persisted payload is valid");

            // Re-serialising gives back the same object, so a row rewritten
            // by a current build is readable by the build that wrote it.
            assert_eq!(serde_json::to_value(&loaded).unwrap(), payload);
        }
    }

    /// The whole event, through the `DomainEvent` envelope the store
    /// actually writes — the externally-tagged shape. Pinned because the
    /// envelope's variant name is a second compatibility surface, distinct
    /// from the reason string above.
    #[test]
    fn persisted_envelope_loads_through_domain_event() {
        let envelope = serde_json::json!({
            "ProvenanceRejected": {
                "artifact_id": "7b3f1d2e-0000-4000-8000-000000000002",
                "content_hash": HASH,
                "backend": "cosign-key",
                "reason": "BundleMalformed",
            }
        });
        let loaded: DomainEvent = serde_json::from_value(envelope).expect("the envelope loads");
        match loaded {
            DomainEvent::ProvenanceRejected(e) => {
                assert_eq!(e.reason, ProvenanceRejectReason::BundleMalformed);
                assert_eq!(e.backend, "cosign-key");
            }
            other => panic!("expected ProvenanceRejected, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// ArtifactBecameVulnerable — the bounded constructor
// ---------------------------------------------------------------------------

#[cfg(test)]
mod became_vulnerable_bounded_tests {
    use std::cmp::Ordering;

    use super::*;
    use crate::policy::threshold::finding_exceeds_threshold;
    use crate::types::most_severe_first;
    use crate::types::{ComponentRelation, FindingStatement, SeverityBasis};

    fn ts() -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).unwrap()
    }

    /// A finding whose bulk is its `title`, so a corpus's serialised
    /// length is a known multiple of ~1.3 KB and a set can be built just
    /// past the budget without guessing.
    fn finding(
        severity: SeverityThreshold,
        cvss: Option<f32>,
        purl: &str,
        vulnerability_id: &str,
    ) -> Finding {
        Finding {
            purl: purl.into(),
            vulnerability_id: vulnerability_id.into(),
            severity,
            cvss_score: cvss,
            title: "t".repeat(1024),
            fixed_versions: vec!["1.2.3".into()],
            source_scanner: "trivy".into(),
            references: vec!["https://example.test/advisory".into()],
            aliases: vec![],
            informational_class: None,
            severity_basis: SeverityBasis::Assessed,
            component_relation: ComponentRelation::NotEstablished,
            statement: FindingStatement::Unstated,
            advisory_published_at: None,
        }
    }

    /// The `n`-th finding at `severity`, with a unique identity key.
    fn nth(severity: SeverityThreshold, n: usize) -> Finding {
        finding(
            severity,
            Some(5.0),
            &format!("pkg:npm/p{n:04}@1.0.0"),
            &format!("CVE-2026-{n:04}"),
        )
    }

    /// `n` findings cycling through all four tiers with unique identity
    /// keys and repeating scores, so the tier decides first and the
    /// `purl` tie-break decides the rest.
    fn mixed_corpus(n: usize) -> Vec<Finding> {
        (0..n)
            .map(|i| {
                let severity = match i % 4 {
                    0 => SeverityThreshold::Low,
                    1 => SeverityThreshold::Critical,
                    2 => SeverityThreshold::Medium,
                    _ => SeverityThreshold::High,
                };
                let mut f = nth(severity, i);
                f.cvss_score = Some((i % 10) as f32);
                f
            })
            .collect()
    }

    fn key(f: &Finding) -> (String, String) {
        (f.purl.clone(), f.vulnerability_id.clone())
    }

    fn keys(e: &ArtifactBecameVulnerable) -> Vec<(String, String)> {
        e.new_findings.iter().map(key).collect()
    }

    fn envelope_len(e: &ArtifactBecameVulnerable) -> usize {
        DomainEvent::ArtifactBecameVulnerable(e.clone()).stored_envelope_len()
    }

    fn build(findings: &[Finding]) -> ArtifactBecameVulnerable {
        ArtifactBecameVulnerable::retaining_most_severe(Uuid::nil(), findings, ts())
            .expect("a corpus of ordinary findings is representable")
    }

    // -- the budget itself --------------------------------------------------

    /// A filled payload lands below the cap by the **whole reserve**,
    /// not on the cap. A producer that filled to the cap would be
    /// handing the database's own `pg_column_size(event_data)` CHECK a
    /// payload measured by a different ruler — see
    /// [`BECAME_VULNERABLE_RESERVED_BYTES`]. The arithmetic between the
    /// three constants is asserted at compile time beside them; this is
    /// the measurement on a payload the constructor actually produced.
    #[test]
    fn a_filled_payload_lands_below_the_cap_by_the_reserve() {
        let event = build(&mixed_corpus(200));
        assert!(event.truncated_from_total.is_some(), "a filled payload");
        let len = envelope_len(&event);
        assert!(
            len <= BECAME_VULNERABLE_ENVELOPE_BUDGET,
            "{len} bytes exceeds the {BECAME_VULNERABLE_ENVELOPE_BUDGET} byte budget"
        );
        assert!(
            MAX_EVENT_JSON_BYTES - len >= BECAME_VULNERABLE_RESERVED_BYTES,
            "{len} bytes leaves less than the reserve below the {MAX_EVENT_JSON_BYTES} byte cap"
        );
    }

    // -- a set that fits ---------------------------------------------------

    /// A set inside the budget is returned whole, records no total, and
    /// is ordered — not left in input order and not reordered away from
    /// the documented one.
    #[test]
    fn a_fitting_set_is_complete_and_ordered() {
        let input = vec![
            nth(SeverityThreshold::Low, 1),
            nth(SeverityThreshold::Critical, 2),
            nth(SeverityThreshold::Medium, 3),
            nth(SeverityThreshold::High, 4),
        ];
        let event = build(&input);

        assert_eq!(event.truncated_from_total, None, "nothing was dropped");
        assert_eq!(event.total_new_findings(), 4);
        assert_eq!(
            event
                .new_findings
                .iter()
                .map(|f| f.severity)
                .collect::<Vec<_>>(),
            vec![
                SeverityThreshold::Critical,
                SeverityThreshold::High,
                SeverityThreshold::Medium,
                SeverityThreshold::Low,
            ]
        );
        event.validate().unwrap();
        DomainEvent::ArtifactBecameVulnerable(event)
            .validate_for_storage()
            .unwrap();
    }

    /// One finding: complete, no total, storable.
    #[test]
    fn a_single_finding_is_complete() {
        let event = build(&[nth(SeverityThreshold::High, 1)]);
        assert_eq!(event.new_findings.len(), 1);
        assert_eq!(event.truncated_from_total, None);
        assert_eq!(event.total_new_findings(), 1);
        DomainEvent::ArtifactBecameVulnerable(event)
            .validate_for_storage()
            .unwrap();
    }

    // -- the tie-breaks ----------------------------------------------------

    /// All one severity, so the three tie-breaks are exercised on their
    /// own: score descending with an absent score last, then `purl`,
    /// then `vulnerability_id`.
    #[test]
    fn one_severity_orders_by_score_then_purl_then_vulnerability_id() {
        let input = vec![
            finding(SeverityThreshold::High, None, "pkg:npm/a@1", "CVE-0001"),
            finding(
                SeverityThreshold::High,
                Some(4.0),
                "pkg:npm/b@1",
                "CVE-0002",
            ),
            finding(
                SeverityThreshold::High,
                Some(9.8),
                "pkg:npm/z@1",
                "CVE-0003",
            ),
            // Same score as the next one — `purl` decides between them.
            finding(
                SeverityThreshold::High,
                Some(4.0),
                "pkg:npm/a@1",
                "CVE-0004",
            ),
            // Same score AND same purl as the one above — the
            // vulnerability id is the last key.
            finding(
                SeverityThreshold::High,
                Some(4.0),
                "pkg:npm/a@1",
                "CVE-0000",
            ),
        ];
        let event = build(&input);
        assert_eq!(
            event
                .new_findings
                .iter()
                .map(|f| f.vulnerability_id.as_str())
                .collect::<Vec<_>>(),
            vec!["CVE-0003", "CVE-0000", "CVE-0004", "CVE-0002", "CVE-0001"],
            "9.8 first; then the three 4.0s by purl then id; the absent score last"
        );
    }

    /// Two unscored findings fall through to the remaining keys rather
    /// than being left in arrival order. Every arm of the score
    /// comparator itself is pinned where the comparator lives
    /// (`types::finding::the_score_orders_descending_with_absent_last`).
    #[test]
    fn absent_scores_fall_through_to_the_remaining_keys() {
        let event = build(&[
            finding(SeverityThreshold::Low, None, "pkg:npm/b@1", "CVE-2"),
            finding(SeverityThreshold::Low, None, "pkg:npm/a@1", "CVE-1"),
        ]);
        assert_eq!(
            event.new_findings[0].purl, "pkg:npm/a@1",
            "two unscored findings are ordered by purl, not by arrival"
        );
    }

    /// A `NaN` score cannot make the comparator inconsistent: the sort
    /// completes and lands on the same order from either input order.
    /// `partial_cmp` would report `None` for every pair involving it,
    /// and a comparator that calls a pair it cannot order "equal" is
    /// not transitive.
    #[test]
    fn a_nan_score_still_yields_one_deterministic_order() {
        let mut input = vec![
            finding(
                SeverityThreshold::High,
                Some(f32::NAN),
                "pkg:npm/a@1",
                "CVE-1",
            ),
            finding(SeverityThreshold::High, Some(9.8), "pkg:npm/b@1", "CVE-2"),
            finding(SeverityThreshold::High, None, "pkg:npm/c@1", "CVE-3"),
            finding(SeverityThreshold::High, Some(1.0), "pkg:npm/d@1", "CVE-4"),
        ];
        let forward = build(&input);
        input.reverse();
        let backward = build(&input);
        assert_eq!(keys(&forward), keys(&backward));
        assert_eq!(
            forward
                .new_findings
                .last()
                .map(|f| f.vulnerability_id.clone()),
            Some("CVE-3".to_string()),
            "the unscored finding is last whatever NaN does above it"
        );
    }

    // -- the truncation ----------------------------------------------------

    /// A set whose complete serialisation is far past the cap becomes an
    /// event the store accepts, with the true total recorded and the
    /// truncation visible without recomputing anything.
    #[test]
    fn an_over_budget_set_becomes_a_storable_event() {
        let input = mixed_corpus(200);
        let complete_len = envelope_len(&ArtifactBecameVulnerable {
            artifact_id: Uuid::nil(),
            new_findings: input.clone(),
            previously_clean_at: ts(),
            truncated_from_total: None,
        });
        assert!(
            complete_len > MAX_EVENT_JSON_BYTES,
            "the corpus must be the defect's shape; measured {complete_len} bytes"
        );

        let event = build(&input);
        assert_eq!(event.truncated_from_total, Some(200));
        assert_eq!(event.total_new_findings(), 200);
        assert!(event.new_findings.len() < 200);
        assert!(!event.new_findings.is_empty());
        event.validate().unwrap();
        let envelope = DomainEvent::ArtifactBecameVulnerable(event.clone())
            .validate_for_storage()
            .expect("the truncated event is storable");
        assert!(envelope.to_string().len() <= BECAME_VULNERABLE_ENVELOPE_BUDGET);
    }

    /// The retained count is the largest one that fits — the fill is a
    /// measurement, not a guess. One more finding would cross the
    /// budget.
    #[test]
    fn the_retained_count_is_maximal() {
        let input = mixed_corpus(200);
        let event = build(&input);
        let retained = event.new_findings.len();
        let ordered = ordered_most_severe_first(&input);
        let probe = ArtifactBecameVulnerable {
            artifact_id: Uuid::nil(),
            new_findings: ordered,
            previously_clean_at: ts(),
            truncated_from_total: None,
        };
        assert!(probe.fits_budget(retained, Some(200)));
        assert!(
            !probe.fits_budget(retained + 1, Some(200)),
            "retaining one more finding must exceed the budget"
        );
    }

    /// **The point of the change.** A `Critical` arriving last in the
    /// input survives a truncation that drops the `Low`s ahead of it. A
    /// prefix of the input order would have kept the pile of `Low`s and
    /// thrown the `Critical` away — for an event whose subject is "this
    /// artifact became vulnerable", exactly backwards.
    #[test]
    fn a_trailing_critical_survives_a_truncation_that_drops_leading_lows() {
        let mut input: Vec<Finding> = (0..200).map(|i| nth(SeverityThreshold::Low, i)).collect();
        let critical = nth(SeverityThreshold::Critical, 999);
        input.push(critical.clone());

        let event = build(&input);

        assert_eq!(
            event.truncated_from_total,
            Some(201),
            "the set does not fit, so this is a truncation"
        );
        assert!(event.new_findings.len() < 201);
        assert_eq!(
            event.new_findings.first().map(key),
            Some(key(&critical)),
            "the only Critical must be retained, and first"
        );
        assert!(
            event.new_findings[1..]
                .iter()
                .all(|f| f.severity == SeverityThreshold::Low),
            "the rest of the retained set is the Lows that fit behind it"
        );
    }

    /// The retained set is a function of the findings, not of the order
    /// they arrived in — it is an audit record, and three permutations
    /// of one corpus must produce one event.
    #[test]
    fn the_retained_set_does_not_depend_on_input_order() {
        let base = mixed_corpus(200);
        let reference = build(&base);
        assert!(reference.truncated_from_total.is_some(), "a truncating set");

        let mut reversed = base.clone();
        reversed.reverse();

        let mut rotated = base.clone();
        rotated.rotate_left(37);

        // A stride permutation: 7 is coprime with 200, so this visits
        // every index exactly once in an order unlike the two above.
        let strided: Vec<Finding> = (0..base.len())
            .map(|i| base[(i * 7) % base.len()].clone())
            .collect();

        for (name, permutation) in [
            ("reversed", reversed),
            ("rotated", rotated),
            ("strided", strided),
        ] {
            let event = build(&permutation);
            assert_eq!(
                event, reference,
                "{name} input produced a different retained set"
            );
        }
    }

    // -- the policy-relevant axis ------------------------------------------

    /// The invariant stated on
    /// [`most_severe_first`](crate::types::most_severe_first):
    /// the severity tier outranks `cvss_score`, so a well-scored `High`
    /// never sorts ahead of a `Critical`.
    ///
    /// Every other ordering test in this module compares findings of one
    /// severity, which is the adjacent statement — what the score decides
    /// *within* a tier — and all of them stay green if the two keys are
    /// swapped. This is the one that does not: swap them and the `High`
    /// below, carrying the higher score of the two, leads the retained
    /// set.
    #[test]
    fn the_tier_outranks_the_score() {
        let critical = finding(
            SeverityThreshold::Critical,
            Some(1.0),
            "pkg:npm/z@1",
            "CVE-9999",
        );
        let high = finding(
            SeverityThreshold::High,
            Some(9.8),
            "pkg:npm/a@1",
            "CVE-0001",
        );

        assert_eq!(
            most_severe_first(&critical, &high),
            Ordering::Less,
            "the comparator must order the lower-scored Critical ahead of the \
             higher-scored High"
        );

        // Both input orders, so the answer is the comparator's and not
        // the stable sort keeping whatever arrived first.
        for input in [
            vec![high.clone(), critical.clone()],
            vec![critical.clone(), high.clone()],
        ] {
            let event = build(&input);
            assert_eq!(
                event.new_findings.first().map(key),
                Some(key(&critical)),
                "a CVSS 9.8 High must not displace a Critical"
            );
        }

        // And under a truncation, where displacing it means losing it: a
        // single Critical behind enough well-scored Highs to fill the
        // payload.
        let mut input: Vec<Finding> = (0..200)
            .map(|i| {
                let mut f = nth(SeverityThreshold::High, i);
                f.cvss_score = Some(9.8);
                f
            })
            .collect();
        input.push(critical.clone());
        let event = build(&input);
        assert_eq!(
            event.truncated_from_total,
            Some(201),
            "the corpus must truncate, or nothing is being displaced"
        );
        assert_eq!(
            event.new_findings.first().map(key),
            Some(key(&critical)),
            "the Critical must survive a truncation that keeps CVSS 9.8 Highs"
        );
    }

    /// **The general form of the requirement the truncation exists to
    /// satisfy:** for every policy threshold, if the complete set
    /// contains a finding that exceeds it, so does the retained set.
    ///
    /// The value the comparison against a repository's maximum allowed
    /// threat level reads is the severity tier and nothing else, so the
    /// property is stated through
    /// [`finding_exceeds_threshold`](crate::policy::threshold::finding_exceeds_threshold)
    /// itself rather than through a second copy of the mapping here —
    /// a re-typed copy would keep agreeing with this test while the
    /// policy moved away from both.
    ///
    /// `a_trailing_critical_survives_a_truncation_that_drops_leading_lows`
    /// pins one case of this; the loop below is the statement, over the
    /// four thresholds and over corpora whose exceeding finding is the
    /// rare one. The per-threshold `exercised` tally is what keeps it
    /// from passing vacuously: a corpus set that stopped carrying an
    /// exceeding finding for some threshold would otherwise assert
    /// nothing about it.
    #[test]
    fn the_retained_set_answers_every_threshold_as_the_complete_set_does() {
        const THRESHOLDS: [SeverityThreshold; 4] = [
            SeverityThreshold::Critical,
            SeverityThreshold::High,
            SeverityThreshold::Medium,
            SeverityThreshold::Low,
        ];

        /// 200 well-scored `Low` findings, then one poorly-scored
        /// finding at `severity`.
        ///
        /// Two ways of being the rare one at once: it arrives last, so a
        /// prefix of the *input* order drops it, and it carries the
        /// lowest `cvss_score` in the corpus, so any ordering that lets
        /// the score outrank the tier drops it too. The thresholds above
        /// `Low` have no other finding to be satisfied by.
        fn lows_then(severity: SeverityThreshold) -> Vec<Finding> {
            let mut input: Vec<Finding> = (0..200)
                .map(|i| {
                    let mut f = nth(SeverityThreshold::Low, i);
                    f.cvss_score = Some(9.8);
                    f
                })
                .collect();
            let mut rare = nth(severity, 999);
            rare.cvss_score = Some(0.1);
            input.push(rare);
            input
        }

        let corpora: [(&str, Vec<Finding>); 5] = [
            ("all four tiers interleaved", mixed_corpus(200)),
            (
                "200 lows then one critical",
                lows_then(SeverityThreshold::Critical),
            ),
            ("200 lows then one high", lows_then(SeverityThreshold::High)),
            (
                "200 lows then one medium",
                lows_then(SeverityThreshold::Medium),
            ),
            (
                "200 lows only",
                (0..200).map(|i| nth(SeverityThreshold::Low, i)).collect(),
            ),
        ];

        let mut exercised = [false; THRESHOLDS.len()];
        for (name, complete) in &corpora {
            let event = build(complete);
            assert!(
                event.truncated_from_total.is_some(),
                "{name}: the corpus must truncate, or the property is being \
                 asserted about a set nothing was dropped from"
            );

            for (slot, threshold) in THRESHOLDS.iter().enumerate() {
                let exceeds = |f: &Finding| finding_exceeds_threshold(f.severity, *threshold);
                if !complete.iter().any(exceeds) {
                    continue;
                }
                exercised[slot] = true;
                assert!(
                    event.new_findings.iter().any(exceeds),
                    "{name}: the complete set of {} findings carries one that \
                     exceeds {threshold:?}, and the {} retained do not — the \
                     truncated audit record answers the policy's question \
                     differently from the set it was taken from",
                    complete.len(),
                    event.new_findings.len(),
                );
            }
        }

        for (slot, threshold) in THRESHOLDS.iter().enumerate() {
            assert!(
                exercised[slot],
                "no corpus above carries a finding exceeding {threshold:?}, so \
                 the property is vacuously true for it"
            );
        }
    }

    // -- the refusals ------------------------------------------------------

    /// No findings is no transition — the constructor refuses it with
    /// `validate()`'s own message rather than inventing a second one.
    #[test]
    fn an_empty_set_is_refused() {
        let err = ArtifactBecameVulnerable::retaining_most_severe(Uuid::nil(), &[], ts())
            .expect_err("an empty set is not a transition");
        assert!(matches!(err, DomainError::Validation(_)));
        assert!(
            err.to_string().contains("at least one new finding"),
            "got: {err}"
        );
    }

    /// A finding `Finding::validate` rejects is refused before anything
    /// is dropped — truncating an invalid set would hide the invalid
    /// finding behind the truncation whenever it sorted low.
    #[test]
    fn an_invalid_finding_is_refused() {
        let mut bad = nth(SeverityThreshold::Low, 1);
        bad.purl = "x".repeat(600);
        let input = vec![nth(SeverityThreshold::Critical, 2), bad];
        let err = ArtifactBecameVulnerable::retaining_most_severe(Uuid::nil(), &input, ts())
            .expect_err("an invalid finding is refused");
        assert!(err.to_string().contains("purl"), "got: {err}");
    }

    /// One finding too large to store on its own is the input shape no
    /// retained set can represent, and it is refused naming that. A
    /// `Finding`'s `references` entries carry no per-entry length cap,
    /// so the finding itself is valid.
    #[test]
    fn a_single_finding_over_the_budget_is_refused() {
        let mut huge = nth(SeverityThreshold::Critical, 1);
        huge.references = (0..32).map(|_| "u".repeat(4096)).collect();
        huge.validate().expect("the finding itself is valid");

        let err =
            ArtifactBecameVulnerable::retaining_most_severe(Uuid::nil(), &[huge.clone()], ts())
                .expect_err("a finding that cannot be stored alone is refused");
        let msg = err.to_string();
        assert!(
            msg.contains("most severe of 1 new findings") && msg.contains("on its own"),
            "the refusal names the cause; got: {msg}"
        );

        // Also when it arrives beside findings that would have fit: the
        // most severe one is the one that must be kept, and it cannot
        // be.
        let input = vec![huge, nth(SeverityThreshold::Low, 2)];
        let err = ArtifactBecameVulnerable::retaining_most_severe(Uuid::nil(), &input, ts())
            .expect_err("the most severe finding is the one that must fit");
        assert!(err.to_string().contains("most severe of 2 new findings"));
    }

    // -- the recorded total ------------------------------------------------

    /// A recorded total at or below the retained count is two
    /// disagreeing statements about one set, not a short list.
    #[test]
    fn validate_rejects_a_total_that_does_not_exceed_the_retained_count() {
        for total in [0, 1] {
            let e = ArtifactBecameVulnerable {
                artifact_id: Uuid::nil(),
                new_findings: vec![nth(SeverityThreshold::High, 1)],
                previously_clean_at: ts(),
                truncated_from_total: Some(total),
            };
            let err = e
                .validate()
                .expect_err("{total} does not exceed 1 retained");
            assert!(
                err.to_string()
                    .contains("must exceed the 1 retained findings"),
                "got: {err}"
            );
        }

        let ok = ArtifactBecameVulnerable {
            artifact_id: Uuid::nil(),
            new_findings: vec![nth(SeverityThreshold::High, 1)],
            previously_clean_at: ts(),
            truncated_from_total: Some(2),
        };
        ok.validate().expect("one of two retained is a short list");
        assert_eq!(ok.total_new_findings(), 2);
    }

    /// A complete list writes no key, so an event that drops nothing
    /// serialises to exactly the bytes it did before this field existed
    /// — which is what keeps the chain verifier's re-derivation of
    /// every already-stored `ArtifactBecameVulnerable` landing on the
    /// hash it was written with.
    #[test]
    fn a_complete_list_adds_no_key_to_the_stored_payload() {
        let complete = build(&[nth(SeverityThreshold::High, 1)]);
        let envelope = crate::events::stored_payload_envelope(
            &DomainEvent::ArtifactBecameVulnerable(complete),
        );
        let data = envelope.get("data").expect("the envelope carries data");
        assert!(
            data.get("truncated_from_total").is_none(),
            "a complete list is spelled by the key's absence: {data}"
        );

        let truncated = build(&mixed_corpus(200));
        let envelope = crate::events::stored_payload_envelope(
            &DomainEvent::ArtifactBecameVulnerable(truncated),
        );
        assert_eq!(
            envelope
                .get("data")
                .and_then(|d| d.get("truncated_from_total")),
            Some(&serde_json::json!(200)),
            "a truncation says so in the payload"
        );
    }

    /// A payload written before the field existed reads as complete,
    /// which is sound: an over-cap event could never have been stored,
    /// so a stored list was the whole set.
    #[test]
    fn a_payload_without_the_key_reads_as_complete() {
        let complete = build(&[nth(SeverityThreshold::High, 1)]);
        let mut value = serde_json::to_value(&complete).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("truncated_from_total");
        let back: ArtifactBecameVulnerable = serde_json::from_value(value).unwrap();
        assert_eq!(back.truncated_from_total, None);
        assert_eq!(back.total_new_findings(), 1);
        assert_eq!(back, complete);
    }

    /// A truncated event round-trips through the stored envelope: the
    /// total survives the trip, so the audit record a reader gets back
    /// is the one that was written.
    #[test]
    fn a_truncated_event_round_trips_through_serde() {
        let event = DomainEvent::ArtifactBecameVulnerable(build(&mixed_corpus(200)));
        let back: DomainEvent = serde_json::from_str(&serde_json::to_string(&event).unwrap())
            .expect("a truncated event round-trips");
        assert_eq!(back, event);
    }

    /// The measurement the bisection fills to is the one the cap
    /// refuses on — [`DomainEvent::stored_envelope_len`] is the length
    /// of the very envelope `validate_for_storage` returns.
    #[test]
    fn the_measured_length_is_the_stored_envelope_length() {
        let event = DomainEvent::ArtifactBecameVulnerable(build(&mixed_corpus(200)));
        let envelope = event.validate_for_storage().unwrap();
        assert_eq!(event.stored_envelope_len(), envelope.to_string().len());
        assert!(event.fits_storage_cap());
    }
}
