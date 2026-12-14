use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use tokio::io::AsyncRead;
use uuid::Uuid;

use hort_domain::entities::artifact::{Artifact, ArtifactMetadata, QuarantineStatus};
use hort_domain::entities::repository::{Repository, RepositoryFormat};
use hort_domain::entities::scan_policy::{ProvenanceMode, ScanPolicyProjection};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::{
    Actor, ApiActor, ArtifactIngested, ChecksumMismatch, ChecksumVerified, DomainEvent,
    IngestSource, PersistedEvent, ScanRequested, StreamId,
};
use hort_domain::policy::curation::{evaluate_curation, CurationOutcome};
use hort_domain::policy::effective_quarantine_deadline;
use hort_domain::policy::quarantine_anchor::{AnchorSource, DerivedAnchor};
use hort_domain::policy::scan::DefaultPolicy;
use hort_domain::ports::artifact_lifecycle::{ArtifactLifecyclePort, IngestEnqueue};
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::content_reference_index::{
    ContentReference, ContentReferenceClaim, ContentReferenceIndex,
};
use hort_domain::ports::curation_rule_repository::CurationRuleRepository;
use hort_domain::ports::event_store::{AppendEvents, EventToAppend, ExpectedVersion};

use crate::event_store_publisher::EventStorePublisher;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::jobs_repository::{JobsRepository, TriggerSource};
use hort_domain::ports::policy_projection_repository::PolicyProjectionRepository;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::storage::{PutResult, StoragePort};
use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
use hort_domain::types::task_tier::{queue_priority, scan_queue_priority};
use hort_domain::types::{ArtifactCoords, ContentHash, PayloadAccess};

use crate::error::{AppError, AppResult};
use crate::metrics::{
    emit_policy_evaluation, emit_policy_violations, emit_upstream_checksum, labels,
    policy_decision_point, values, IngestResult, PolicyEvaluationResult, UpstreamChecksumResult,
};
use crate::use_cases::artifact_group_use_case::ArtifactGroupUseCase;
use crate::use_cases::multi_hash::{
    Sha1DigestHandle, Sha1HashingRead, Sha512DigestHandle, Sha512HashingRead,
};
use crate::use_cases::policy_resolution::resolve_active_policy_for_repo;
use crate::use_cases::provenance_cascade::ProvenanceCascade;
use crate::use_cases::quarantine_anchor_assembly::{derive_mint_anchor, MintEvidence};
use crate::use_cases::quarantine_hold::{resolve_transient_hold, TransientHold};
use crate::use_cases::{
    append_any_with_conflict_retry, event_append_backoff, read_unpaired_append_version,
    ArtifactAtVersion, OverCapStream, UnpairedAppend, EVENT_APPEND_RETRY_ATTEMPTS,
};

/// `jobs.kind` of the provenance gate (ADR 0027) — what
/// `IngestEnqueue::ProvenanceVerify` lands, and what the
/// signature-arrival hook and the expiry backstop enqueue directly.
pub(crate) const PROVENANCE_VERIFY_KIND: &str = "provenance-verify";

/// `jobs.kind` of the transitive prefetch cascade driver.
const PREFETCH_DEPENDENCIES_KIND: &str = "prefetch-dependencies";

/// `producer` log field on the two entry points that mint a cascade
/// root. Both stamp the same `jobs` row and take the same decisions;
/// the field is what lets an operator tell a root minted over a push
/// from one minted over content already in CAS.
const CASCADE_PRODUCER_INGEST: &str = "ingest";
/// See [`CASCADE_PRODUCER_INGEST`].
const CASCADE_PRODUCER_REGISTER_BY_HASH: &str = "register_by_hash";

/// `jobs.trigger_source` every enqueue this use case makes at ingest
/// time carries, taken from the one definition of the set
/// ([`hort_domain::ports::jobs_repository::TriggerSource`]). The
/// `register_by_hash` path stamps one of the two below instead, because
/// its caller class is what distinguishes it.
pub(crate) const INGEST_TRIGGER_SOURCE: &str = TriggerSource::Ingest.as_str();

/// `jobs.trigger_source` on the enqueues `register_by_hash` makes for a
/// caller that supplies **no** quarantine-anchor override: the OCI
/// cross-repository blob mount and the cross-repository pull-dedup
/// followers.
///
/// Distinct from [`INGEST_TRIGGER_SOURCE`] because the caller class is
/// what separates a mount or a coalesced follower from an ordinary
/// ingest in the audit trail. The literal had no CHECK entry until
/// migration 036, which is why the mount answered `500` whenever the
/// target repository's gate requested a scan.
pub(crate) const REGISTER_BY_HASH_TRIGGER_SOURCE: &str = TriggerSource::RegisterByHash.as_str();

/// `jobs.trigger_source` on the enqueues `register_by_hash` makes for a
/// caller that **does** supply a quarantine-anchor override — the
/// `hort-server seed-import` cutover, whose own `jobs` row carries the
/// same literal.
pub(crate) const SEED_IMPORT_TRIGGER_SOURCE: &str = TriggerSource::SeedImport.as_str();

/// `jobs.trigger_source` on a **clearance-gating** `provenance-verify`
/// — the last thing between an artifact already held and a release
/// decision. Two producers stamp it: the `ingest_signature_manifest`
/// re-verify below (a subject-based signature referrer just landed, so
/// the held subject can clear now rather than at its window edge) and
/// `QuarantineUseCase::enqueue_final_provenance_verify` (the window
/// elapsed with the candidate still `Pending`).
///
/// Distinct from [`INGEST_TRIGGER_SOURCE`], which both producers
/// borrowed because it was the only CHECK-valid literal that came
/// close. The ingest-time verify is one per ingest and so *is* the
/// backlog; a clearance verify is one per held artifact reaching its
/// window. The pair `('provenance-verify', 'ingest')` could say neither,
/// which is why each producer used to name its own ordinal — the one
/// violation of ADR 0066 D6 ("no producer names a number") that
/// survived the vocabulary step.
pub(crate) const CLEARANCE_TRIGGER_SOURCE: &str = TriggerSource::Clearance.as_str();

/// Request payload for [`IngestUseCase::ingest`].
///
/// Bundled into a struct rather than positional arguments because the
/// parameter list had grown to eight (and was due to grow further for the
/// declared-hash reorder). A struct makes new fields read as first-class
/// concerns at each call site, avoids stacking
/// `#[allow(clippy::too_many_arguments)]` on public APIs, and eliminates
/// the arg-ordering mistakes that long positional lists invite.
///
/// `stream` is deliberately NOT on the struct. `Box<dyn AsyncRead + Send +
/// Unpin>` is not `Clone` and must be consumed by value; keeping it as a
/// separate argument makes that lifecycle explicit.
#[derive(Debug)]
pub struct IngestRequest {
    pub repository_id: Uuid,
    pub coords: ArtifactCoords,
    pub content_type: String,
    /// Seed-import quarantine anchor override.
    ///
    /// When `Some(anchor)`, the `register_by_hash` path appends an
    /// `ArtifactQuarantined` event with `quarantine_window_start =
    /// anchor` after the ingest commit lands. The
    /// `SeedImportUseCase` backdates the anchor so the *computed*
    /// deadline (`anchor + effective_duration`) is
    /// already at or before `now()`; the next sweep / scan-complete
    /// fast path can then release the artifact as soon as a clean
    /// scan lands.
    ///
    /// The `ingest_inner` path does NOT consume this field — every
    /// `ingest_inner` quarantine is policy-driven (operator
    /// `ScanPolicy.quarantineDuration` or
    /// [`DefaultPolicy::quarantine_duration_secs`]). The override is
    /// scoped to `register_by_hash`'s seed-import cutover only.
    ///
    /// Precedence is **absolute**: an explicit anchor short-circuits the
    /// derived minimum entirely and is never overridden by a derived
    /// value, in either direction (ADR 0054).
    ///
    /// `None` for every non-seed-import caller (OCI cross-mount,
    /// `ingest_verified_sha256_published`,
    /// `ingest_verified_sha512`). The field name `*_override` makes
    /// the seed-import semantics explicit at every call site.
    ///
    /// Removal of this field was
    /// re-examined and **rejected** because
    /// `register_existing_cas_blob` is a live consumer; re-propose
    /// removal only after the seed-import anchor path has been
    /// refactored to pass the anchor through `register_by_hash`'s
    /// own signature instead of riding `IngestRequest`.
    pub quarantine_anchor_override: Option<DateTime<Utc>>,
    pub actor: ApiActor,
    /// Optional SHA-1 hex — protocol-echo metadata for npm `dist.shasum`.
    /// Written onto the Artifact row in the same atomic `commit_transition`
    /// as the SHA-256; deliberately absent from the `ArtifactIngested`
    /// event payload.
    pub legacy_sha1: Option<String>,
    /// Optional MD5 hex — protocol-echo metadata (Maven etc.). Same storage
    /// and event-exclusion story as `legacy_sha1`.
    pub legacy_md5: Option<String>,
    /// Caller-declared SHA-256 of the content, when the protocol exposes it
    /// (PyPI multipart `sha256_digest`, cargo `cksum`, npm `dist.integrity`,
    /// Maven `.sha256` sidecar). Used to short-circuit duplicate and
    /// conflict decisions at the `find_by_path` step — before any bytes
    /// flow to storage — so a mismatched-path request cannot create a CAS
    /// orphan. See `docs/architecture/explanation/cas-storage.md`
    /// §"Orphaned content".
    ///
    /// `None` is safe: the path-conflict check still runs **after** `put`
    /// as before, and the duplicate/conflict decision is unchanged
    /// semantically. Setting `Some(hash)` is purely an optimisation and a
    /// safety net.
    pub declared_sha256: Option<ContentHash>,
    /// Format-specific upload-payload metadata, captured at the upload
    /// boundary (e.g. PyPI multipart fields, cargo `PublishMetadata`, npm
    /// packument excerpt). Routed to `ArtifactIngested.metadata` on the
    /// event log and to the `ArtifactMetadata` 1:1 projection row via
    /// `ArtifactLifecyclePort::commit_transition`.
    ///
    /// Opaque JSON — each `FormatHandler` owns its own schema. Defaults to
    /// `Value::Null` for callers that have nothing to persist (proxy
    /// fetches with unreadable bodies, legacy handlers that have not yet
    /// been taught to extract metadata). `#[tracing::instrument(skip)]`
    /// covers the whole request, so this field never leaks into logs.
    ///
    /// Distinct from [`ArtifactCoords::metadata`], which is the opaque
    /// output of `FormatHandler::parse_download_path` and has a different
    /// lifecycle — see the coords type's docstring.
    pub payload_metadata: serde_json::Value,
    /// Content-reference edges the artifact this request mints claims on
    /// **foreign** bytes — bytes some other artifact's row owns.
    ///
    /// The minting path always claims its own content (and its CAS-resident
    /// metadata blob, and a PEP 658 METADATA blob when it extracted one);
    /// those it derives itself and no caller supplies them. What a caller
    /// supplies here is what only the caller can know: an OCI manifest's
    /// `subject.digest`, its config and layer descriptors, an image index's
    /// children — relationships read out of the body being ingested.
    ///
    /// They are [`ContentReferenceClaim`]s rather than
    /// [`ContentReference`](hort_domain::ports::content_reference_index::ContentReference)s
    /// because the source artifact does not exist yet; `ingest_inner` and
    /// `register_by_hash_inner` resolve each against the row they mint and
    /// commit the result in that row's own transaction. A
    /// `content_references` row is the claim that keeps bytes alive, so an
    /// edge inserted after its referrer committed is a window in which the
    /// claim does not exist and the storage GC may collect the bytes with
    /// the referrer live — and for an edge onto foreign bytes nothing
    /// repairs it (the refcount-reconcile sweep derives `primary_content` /
    /// `metadata_blob` from the artifact row and mints no tree edge).
    ///
    /// Empty for every caller that claims nothing beyond its own content.
    pub claimed_edges: Vec<ContentReferenceClaim>,
}

/// Internal context threaded through `ingest_with_verification` so the
/// success path can emit `ChecksumVerified` with the right algorithm
/// and upstream-value labels.
///
/// `sha512_handle` is `Some` for the SHA-512 verification arm
/// (`UpstreamPublished(Sha512)` — npm SRI); `sha1_handle` is `Some` for
/// the SHA-1 transfer-verification *floor* arm
/// (`UpstreamPublished(Sha1)` — the Maven `.sha1` sidecar, ADR 0033). At
/// most one of the two is `Some` (a single algorithm verifies a single
/// ingest). For whichever is set, `ingest_inner` finalises the handle
/// post-put to recover the digest hex of the bytes that flowed through
/// the wrapped stream; the hex is then both compared to `upstream_value`
/// (mismatch → rollback + `Conflict`) and embedded as
/// `ChecksumVerified.computed_value` on the success path. SHA-256 paths
/// leave both handles `None` and `ingest_inner` falls back to using
/// `artifact.sha256_checksum` as the computed value (the storage CAS
/// hash IS the verification hash for the SHA-256 arms).
///
/// Neither handle is ever a CAS key: SHA-512 and SHA-1 are
/// verification-only digests at the ingest boundary; the content-address
/// stays SHA-256 (ADR 0003 / ADR 0033).
#[derive(Clone)]
struct VerificationContext {
    algorithm: HashAlgorithm,
    upstream_value: String,
    sha512_handle: Option<Sha512DigestHandle>,
    sha1_handle: Option<Sha1DigestHandle>,
}

impl VerificationContext {
    /// Whether this request declared an upstream-published digest whose
    /// comparison lives in the post-`storage.put` arms
    /// ([`IngestUseCase::verify_sha512_upstream`] /
    /// [`IngestUseCase::verify_sha1_upstream`]) rather than in the
    /// declared-SHA-256 decision.
    ///
    /// The SHA-256 arms leave both handles `None` and are verified by the
    /// `declared_sha256` machinery — which a same-path dedup decision
    /// performs itself, because a dedup hit *is* `existing.sha256_checksum
    /// == declared` and that stored value is the CAS hash of the stored
    /// bytes. A handle-bearing arm has no such shortcut: its digest only
    /// exists once the bytes have flowed through the hashing wrapper.
    fn has_pending_upstream_digest(&self) -> bool {
        self.sha512_handle.is_some() || self.sha1_handle.is_some()
    }
}

/// Lowercase-hex-encode a byte slice. Used for SHA-512 digest values
/// emitted onto domain events and into Conflict messages — both must
/// match the lowercase-hex convention enforced by
/// `UpstreamPublishedChecksum::new` so a byte-for-byte equality
/// comparison against `upstream_value` is the right comparison.
fn lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Request payload for `IngestUseCase::ingest_direct`.
///
/// Mirrors [`IngestRequest`] minus `declared_sha256` — direct uploads
/// without a digest the protocol can verify against. The
/// `declared_sha256`-bearing path belongs to
/// [`VerifiedIngestRequest`]; this type plus `ingest_direct` is what's
/// left when the verification target is absent.
#[derive(Debug)]
pub struct DirectIngestRequest {
    pub repository_id: Uuid,
    pub coords: ArtifactCoords,
    pub content_type: String,
    pub actor: ApiActor,
    pub legacy_sha1: Option<String>,
    pub legacy_md5: Option<String>,
    pub payload_metadata: serde_json::Value,
}

/// Request payload for [`IngestUseCase::register_existing_cas_blob`].
///
/// Bundled into a struct for the same reason [`IngestRequest`] and
/// [`DirectIngestRequest`] are: it keeps the public API off the
/// `clippy::too_many_arguments` `#[allow]` treadmill the
/// [`IngestRequest`] docstring calls out, and makes each field read
/// as a first-class concern at the (five identical) post-coalesce
/// call sites.
///
/// Deliberately omits `declared_sha256`,
/// `quarantine_anchor_override`, `legacy_sha1`, `legacy_md5`: the
/// content is already CAS-present and checksum-verified (ADR 0006), so
/// `content_hash` is authoritative (the delegated
/// [`IngestUseCase::register_by_hash`] ignores `declared_sha256`
/// anyway) and the follower mirrors the leader's no-quarantine /
/// no-legacy-echo proxy-ingest shape.
#[derive(Debug)]
pub struct RegisterExistingCasBlobRequest {
    pub repository_id: Uuid,
    pub coords: ArtifactCoords,
    pub content_type: String,
    pub actor: ApiActor,
    pub payload_metadata: serde_json::Value,
    pub content_hash: ContentHash,
    /// Seed-import cutover path.
    ///
    /// When `Some(anchor)`, after the `ArtifactIngested` commit the
    /// register path appends an `ArtifactQuarantined` event with
    /// `quarantine_window_start = anchor`. The caller backdates the
    /// anchor far enough that the computed deadline
    /// (`anchor + effective_duration`) is already at or
    /// before `now()`, so the next sweep / fast-path can release the
    /// artifact as soon as a clean scan lands. The artifact is
    /// `Quarantined`-but-window-elapsed, **not** `ScanWaived` and
    /// **not** permissive — a dirty scan still transitions to
    /// `Rejected`.
    ///
    /// `None` for every existing caller (OCI cross-mount,
    /// post-coalesce follower) — backwards-compatible.
    pub seed_import_quarantine_anchor: Option<DateTime<Utc>>,
    /// Content-reference edges the registered row claims on **foreign**
    /// bytes — see [`IngestRequest::claimed_edges`], which this field is
    /// forwarded to verbatim.
    ///
    /// Registering an existing CAS blob is mostly a claim on nothing but
    /// its own content, and most callers pass `Vec::new()`. The exception
    /// is the OCI pull-through's coalesced follower: it mints a manifest
    /// row, and a manifest's `oci_config` / `oci_layer` /
    /// `oci_index_member` edges are claims on OTHER artifacts' bytes which
    /// no reconcile sweep re-derives. The follower reads the manifest from
    /// CAS before this call and hands the derived claims in here, so they
    /// commit in the row's own transaction rather than beside it.
    ///
    /// A required field rather than a `Default`: an optional edge-carrying
    /// parameter that callers forget is how edges came to be written after
    /// their referrer in the first place, so every call site names it —
    /// including the majority that pass an empty set.
    pub claimed_edges: Vec<ContentReferenceClaim>,
}

/// Request payload for `IngestUseCase::ingest_verified` (ADR 0006).
///
/// Two variants only — `ProtocolNative` and `UpstreamPublished`. The
/// design rejects an `Unverified` variant: the type system records at
/// compile time which paths verify, and "ingest with a digest field
/// but skip the comparison" is unrepresentable. There is no operator
/// opt-in.
///
/// The variant name reflects what the request expresses (verification
/// target present), not the byte source — both pull-through fetches
/// and direct uploads with a client-supplied digest land here.
#[derive(Debug)]
pub enum VerifiedIngestRequest {
    /// Protocol embeds the digest in the request itself — covers OCI
    /// direct upload (digest in URL/header/session), OCI pull-through
    /// (digest from manifest descriptor or upstream
    /// `Docker-Content-Digest` header), AND PyPI direct upload (the
    /// client-declared `sha256_digest` field on the twine legacy upload
    /// form). One verification mechanism for every byte
    /// source whose digest the request carries directly — distinct from
    /// [`Self::UpstreamPublished`], which recovers the digest by parsing
    /// upstream metadata and is therefore pull-through only.
    ProtocolNative {
        repository_id: Uuid,
        coords: ArtifactCoords,
        content_type: String,
        actor: ApiActor,
        payload_metadata: serde_json::Value,
        upstream_digest: ContentHash,
        /// Best-effort upstream publish timestamp.
        /// Format adapters that can extract a publish hint from
        /// upstream metadata or response headers populate this; absent
        /// or unparseable yields `None` and never fails the ingest.
        /// Recorded onto `Artifact.upstream_published_at` audit-only;
        /// use of the value is gated behind
        /// `RepositoryUpstreamMapping.trust_upstream_publish_time`.
        upstream_published_at: Option<DateTime<Utc>>,
        /// The serving `RepositoryUpstreamMapping`'s
        /// `trust_upstream_publish_time` opt-in flag. The
        /// inbound-HTTP adapter that resolved the mapping passes its
        /// value here; **direct uploads** (no serving mapping) pass
        /// `false`. When `true` AND `upstream_published_at.is_some()`,
        /// `ingest_inner` anchors the quarantine window at
        /// `min(upstream_published_at, ingested_at)` (the `min` is the
        /// future-skew clamp); otherwise the anchor stays
        /// `ingested_at`. The bool
        /// collapses the "direct upload vs. pull-through" + "opted-in
        /// vs. not" disambiguation into a single load-bearing signal —
        /// direct uploads always send `false`, so the use case never
        /// has to reason about the request's byte source.
        trust_upstream_publish_time: bool,
    },
    /// Verification target was recovered by parsing upstream metadata
    /// (Cargo `cksum`, PyPI `digests.sha256`, npm `dist.integrity`,
    /// Maven `.sha256`, Helm `digest`, …). Pull-through only — direct
    /// upload does not fetch metadata and does not produce this
    /// variant.
    UpstreamPublished {
        repository_id: Uuid,
        coords: ArtifactCoords,
        content_type: String,
        actor: ApiActor,
        payload_metadata: serde_json::Value,
        upstream_checksum: UpstreamPublishedChecksum,
        /// Best-effort upstream publish timestamp.
        /// Same semantics as the [`Self::ProtocolNative`] arm:
        /// extracted from the metadata body that produced
        /// `upstream_checksum` (npm packument `time[<version>]`, PyPI
        /// `upload_time_iso_8601`) or — for response-header anchored
        /// formats — from the artifact-fetch response. Best-effort:
        /// `None` is fine, never fails the ingest.
        upstream_published_at: Option<DateTime<Utc>>,
        /// Serving `RepositoryUpstreamMapping`'s
        /// `trust_upstream_publish_time` opt-in. The
        /// `UpstreamPublished` arm is **pull-through only** (direct
        /// upload does not parse upstream metadata and never produces
        /// this variant), so the inbound-HTTP caller always has a
        /// serving mapping in scope and threads its flag here. When
        /// `true` AND `upstream_published_at.is_some()`, `ingest_inner`
        /// anchors the quarantine window at
        /// `min(upstream_published_at, ingested_at)`; otherwise the
        /// anchor stays `ingested_at`. See [`Self::ProtocolNative`]
        /// for the full rationale.
        trust_upstream_publish_time: bool,
    },
}

/// Success envelope returned by [`IngestUseCase::ingest`] and
/// [`IngestUseCase::register_by_hash`].
///
/// Carries the persisted `Artifact` alongside `ingested_event_id` — the
/// `EventToAppend::event_id` that the use case threaded through
/// `ArtifactLifecyclePort::commit_transition`. Callers that emit further
/// events in the same composition (the OCI
/// `OciManifestUseCase::put_manifest` is the primary consumer — it issues
/// `ArtifactGroupUseCase::add_member` calls once per manifest member) use
/// this id as the `causation_id` so the event chain resolves to the
/// `ArtifactIngested` event that produced this artifact.
///
/// **Dedup / register-by-hash semantics:** on the dedup path of
/// [`IngestUseCase::ingest`] — same hash at same path, no new event
/// committed — `ingested_event_id` is a freshly-minted `Uuid` that points
/// at no persisted event. The field type is non-optional by design: the
/// downstream causation chain is a best-effort metadata hint, not a
/// correctness primitive, and the OCI `add_member` adapter's
/// same-member-idempotence rule makes a retry-on-dedup
/// semantically a no-op regardless of what the causation_id points at.
#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub artifact: Artifact,
    pub ingested_event_id: Uuid,
    /// Number of caller-supplied content claims written by this ingest.
    /// A fresh transition commits the whole claim set atomically; a dedup
    /// reports the insert-only port's affected-row count, which is zero
    /// when all claims already exist.
    pub claimed_edges_written: u64,
}

/// Map an error returned from the ingest pipeline to an `IngestResult`
/// used as the `result` label of `hort_ingest_total`.
/// Map an [`ApiActor`] to the persisted `Artifact.uploaded_by` column.
///
/// Server-initiated ingest paths (OCI manifest / blob pull-through —
/// see `crates/hort-http-oci/src/blobs.rs::try_upstream_blob_pull` and
/// `crates/hort-http-oci/src/manifests.rs::try_upstream_manifest_pull`)
/// have no human caller and pass `ApiActor { user_id: Uuid::nil() }`
/// as the established system-actor sentinel. The persisted column is
/// `uploaded_by UUID REFERENCES users(id) ON DELETE SET NULL` —
/// nullable, so writing `None` for the sentinel satisfies the FK
/// where writing the literal nil uuid does not (no `users` row owns
/// that id, surfaced as `artifacts_uploaded_by_fkey` in the
/// mirror smoke).
///
/// Real (non-nil) user ids round-trip onto the column verbatim; the
/// audit join on `uploaded_by → users.id` keeps working for human
/// uploads, only proxied content drops the attribution.
fn actor_to_uploaded_by(actor: &ApiActor) -> Option<Uuid> {
    if actor.user_id.is_nil() {
        None
    } else {
        Some(actor.user_id)
    }
}

fn classify_ingest_error(err: &AppError) -> IngestResult {
    match err {
        AppError::Storage(_) => IngestResult::StorageError,
        AppError::Domain(DomainError::Conflict(_)) => IngestResult::Conflict,
        AppError::Domain(DomainError::Validation(_)) => IngestResult::ValidationError,
        AppError::Domain(DomainError::NotFound { entity, .. }) if *entity == "Repository" => {
            IngestResult::RepositoryNotFound
        }
        // All other error variants surface as generic conflict/validation in the
        // current pipeline; classify as ValidationError by default so the
        // ingest_total counter does not silently mis-attribute unexpected errors
        // to a success-adjacent bucket.
        _ => IngestResult::ValidationError,
    }
}

/// Transient flow-control type carrying a metadata-strategy decision from
/// the outer `ingest` dispatch to `ingest_inner`. `Pending` defers the
/// `storage.put` until after dedup checks have cleared so a duplicate
/// re-publish does not orphan a just-written blob in CAS.
enum MetadataDecision {
    /// Full payload is within the strategy's inline budget. The `Value`
    /// goes into both `ArtifactIngested.metadata` and
    /// `ArtifactMetadata.metadata` — unless
    /// [`IngestUseCase::resolve_metadata_decision`] finds the event
    /// carrying it still over the cap once the event's own fields are
    /// counted, in which case it spills after all. A budget bounds a
    /// payload; only the event can answer for an envelope.
    Inline(serde_json::Value),
    /// Over the budget: blob write deferred until after dedup. `bytes`
    /// is the serialised full payload; `summary` is the
    /// handler-extracted subset that will ride inline alongside the
    /// `Some(hash)` produced by the deferred `storage.put` — if it
    /// fits, which is the same question asked of the same event.
    Pending {
        bytes: Vec<u8>,
        summary: serde_json::Value,
    },
}

/// Internal classification of `ingest_inner`'s error path. Replaces
/// the substring discriminator that previously coupled audit-emission
/// to inner `Conflict` message phrasing — a future reword of either
/// the verification-mismatch or path-conflict message would have
/// silently disabled `ChecksumMismatch` emission for the affected arm.
/// The enum makes the discriminator type-driven instead.
enum InnerIngestError {
    /// Verification target (declared SHA-256 or upstream-published
    /// SHA-512) disagreed with the computed hash. The outer layer
    /// emits `ChecksumMismatch` to the repository audit stream using
    /// the typed fields below — the `source` `AppError` is preserved
    /// verbatim so the existing wire-response shape, the
    /// `hort_ingest_total{result=...}` label, and the `classify_ingest_error`
    /// taxonomy see exactly the same value as today.
    VerificationMismatch {
        algorithm: HashAlgorithm,
        upstream_value: String,
        computed_value: String,
        /// The originating `AppError::Domain(Conflict(...))` — preserved
        /// so existing classification / wire-response paths see the
        /// same value as before this refactor.
        source: AppError,
    },
    /// Any other error: path conflict, storage failure, domain error,
    /// curation block, etc. Outer layer propagates without emitting
    /// `ChecksumMismatch`.
    Other(AppError),
}

/// `ingest_inner`'s error shape: the classified error, the repository key
/// once resolved (`None` before that), and the `IngestResult` metric label
/// for the arms that need one.
///
/// Boxed because the unboxed tuple is 152 bytes — `InnerIngestError`
/// carries an `AppError` plus the two rendered checksums — and it is the
/// `Err` arm of a dozen helpers that `?`-propagate up the ingest path, so
/// every successful return would move those bytes too. The allocation
/// lands only on the error path (`clippy::result_large_err`).
type IngestInnerError = Box<(InnerIngestError, Option<String>, Option<IngestResult>)>;

/// `ingest_inner`'s success shape: `(artifact, was_duplicate, repo_key,
/// ingested_event_id)` — see [`IngestUseCase::ingest_inner`] docstring.
type IngestInnerOk = (Artifact, bool, String, Uuid);

/// Whether `handler` declares `format`, as its own `format_key` or one of
/// its `alias_formats` — the admission half of
/// [`IngestUseCase::verify_repository_and_format`].
///
/// The relation is the handler registry's own: the registry files a handler
/// under its `format_key` and under every alias's `to_string()`, and a
/// repository resolves its handler by its format's `to_string()`. So both
/// halves compare the rendered key. Typed containment of the aliases is a
/// different relation — `RepositoryFormat::Other("conda")` and
/// `RepositoryFormat::Conda` render to one key yet compare unequal — and so
/// is parsing `format_key` back into a `RepositoryFormat`, which maps a
/// deprecated spelling onto a variant the registry files under another key.
///
/// What it proves is that *this* handler declares the format, not that a
/// registered one does: the use case is handed a handler, never the
/// registry it came from.
fn handler_declares_format(handler: &dyn FormatHandler, format: &RepositoryFormat) -> bool {
    let key = format.to_string();
    handler.format_key() == key
        || handler
            .alias_formats()
            .iter()
            .any(|alias| alias.to_string() == key)
}

/// Output of [`IngestUseCase::resolve_scan_and_provenance_decision`]: the
/// scan/provenance decisions for one ingest, resolved from a single
/// `ScanPolicy` snapshot so the appended events and the post-commit job
/// enqueues never race against a policy change.
struct ScanProvenanceDecision {
    /// `Some(ScanRequested)` iff `scan_will_run` — ready to push onto the
    /// ingest's `events` batch.
    scan_requested_event: Option<EventToAppend>,
    scan_will_run: bool,
    provenance_mode: ProvenanceMode,
    provenance_will_run: bool,
    /// `true` iff no operator `ScanPolicy` matched and the hardcoded
    /// `DefaultPolicy` resolved this ingest's decisions.
    policy_source_is_default: bool,
    /// The quarantine-window duration this ingest's decision resolved to;
    /// `> 0` means [`IngestUseCase::decide_and_apply_quarantine`] fires.
    effective_duration_secs: i64,
}

impl InnerIngestError {
    /// Project back to the underlying `AppError`. Used by callers that
    /// do not consume the `VerificationMismatch` variant for audit
    /// emission — only `ingest_with_verification` does that, gated on
    /// a non-`None` `VerificationContext`. Other callers (the public
    /// `ingest`) still want the existing `AppError`-shaped match arms
    /// for metric classification, so they map back to `AppError` at
    /// the await boundary.
    fn into_app_error(self) -> AppError {
        match self {
            InnerIngestError::VerificationMismatch { source, .. } => source,
            InnerIngestError::Other(err) => err,
        }
    }
}

/// Orchestrates artifact ingestion: store content, emit events, optionally quarantine.
pub struct IngestUseCase {
    storage: Arc<dyn StoragePort>,
    lifecycle: Arc<dyn ArtifactLifecyclePort>,
    artifacts: Arc<dyn ArtifactRepository>,
    repositories: Arc<dyn RepositoryRepository>,
    events: Arc<EventStorePublisher>,
    /// Pre-storage curation gate. The
    /// `IngestUseCase::ingest` first step calls
    /// [`CurationRuleRepository::list_for_repo`] for the inbound
    /// repository and runs
    /// [`hort_domain::policy::curation::evaluate_curation`]. `Block`
    /// outcomes return [`DomainError::CurationBlocked`] before any
    /// CAS or event work; `Warn` outcomes log `tracing::warn!` and
    /// continue; `Allow` is silent. Empty rule lists fast-path to
    /// `Allow` (the evaluator's empty-loop branch).
    curation_rules: Arc<dyn CurationRuleRepository>,
    /// Artifact-group write path. After
    /// `lifecycle.commit_transition` lands the `ArtifactIngested` event,
    /// the ingest hook asks `handler.classify_group_member(...)` whether
    /// the uploaded file belongs to a group; on `Some`, the membership
    /// is routed through this use case's `add_member(...)`. Stays an
    /// `Arc` because a single ingest transaction may recurse through
    /// different code paths that each need the use case by handle.
    group_use_case: Arc<ArtifactGroupUseCase>,
    /// Cardinality safety valve mirroring the `METRICS_INCLUDE_REPOSITORY_LABEL`
    /// env var. When false, every metric emission from this use case sets
    /// `repository = "_all"` ([`values::REPOSITORY_ALL`]) regardless of the
    /// actual repo key.
    include_repository_label: bool,
    /// Per-format operator overrides for the upload-payload metadata size
    /// cap — the third layer of the three-layer cap model (handler
    /// default → per-format env override → global blob cap).
    /// Keyed by `FormatHandler::format_key()` (e.g. `"pypi"`, `"npm"`,
    /// `"cargo"`). When a key is absent, the effective cap falls through
    /// to `handler.metadata_expected_max_bytes()`. Populated from
    /// `METADATA_CAP_BYTES_<FORMAT>` environment variables at startup.
    metadata_caps: HashMap<String, usize>,
    /// Global safety cap on the size of a metadata blob written to CAS
    /// by the HashReference strategy. Populated from
    /// `HORT_METADATA_BLOB_MAX_SIZE` (default 10 MB). `0` means "accept
    /// anything" — a documented escape hatch used primarily by tests
    /// that exercise the CAS round-trip without worrying about ceilings.
    metadata_blob_max_bytes: usize,
    /// Refcount index — **read-only** from this use case. Every edge any
    /// minting path in here records rides
    /// `commit_transition_with_enqueues`, so it commits in the transaction
    /// of the artifact that claims it (see [`Self::ingest_edges`]: a
    /// committed artifact with no row claiming its bytes is a blob the
    /// storage GC may delete, which is why a failed edge fails the ingest).
    /// That covers all three minting entry points — `ingest_inner`,
    /// `register_by_hash_inner` and `ingest_signature_manifest` — and the
    /// foreign-byte claims their callers declare on
    /// [`IngestRequest::claimed_edges`].
    ///
    /// The reads are the quarantine-anchor carve-out's inbound-reference
    /// lookup and the provenance parent-gate predicate.
    ///
    /// Held as the raw port handle (not via
    /// `ContentReferenceUseCase`) because `ContentReferenceUseCase` is
    /// constructed AFTER `IngestUseCase` in the composition root —
    /// `IngestUseCase`'s established pattern is to hold raw port handles
    /// for primitives it must call without authz.
    content_references: Arc<dyn ContentReferenceIndex>,
    /// Ingest-time scan auto-enqueue. When the
    /// inbound artifact's repository matches an active `ScanPolicy`
    /// (repo-scoped takes precedence over `Global`), the ingest path
    /// appends `ScanRequested` atomically alongside `ArtifactIngested`
    /// and `ChecksumVerified`, then inserts a `jobs` row via
    /// [`Self::jobs`] so the worker picks the scan up on its next
    /// poll. When no policy matches, no scan is requested and the
    /// existing ingest behaviour is unchanged.
    policy_projections: Arc<dyn PolicyProjectionRepository>,
    /// Counterpart to [`Self::policy_projections`].
    ///
    /// The release-gating ingest enqueues — the auto-scan (`ScanRequested`)
    /// and the provenance gate (`provenance-verify`) — do **not** go through
    /// this field. They are committed **atomically** with the ingest
    /// transition via
    /// [`ArtifactLifecyclePort::commit_transition_with_enqueues`] (no
    /// event-without-job strand; ADR 0002/0004). This field is retained for
    /// the **best-effort, non-gating** post-commit enqueues — the
    /// `prefetch-dependencies` transitive-cascade hook — which are
    /// deliberately eventually-consistent (a lost cascade row strands
    /// nothing; the next pull re-triggers), so warn-and-continue is the
    /// correct posture for them.
    jobs: Arc<dyn JobsRepository>,
    /// The provenance capability set: the repository formats some verifier
    /// compiled into the build `applies_to`, joined from the verifiers'
    /// claims over the format registry
    /// ([`crate::provenance::provenance_capable_formats`]).
    ///
    /// A **required** [`Self::new`] parameter, for the reason the apply
    /// path's copy is one: an empty set is safe — nothing is enqueued and
    /// a `Required` artifact simply stays held — but it is wrong, and a
    /// composition root that could leave it out would boot happily into
    /// artifacts that never clear. The server and the worker each pass the
    /// set their composition derives from the same leaf claims, so the
    /// ingest-time `provenance-verify` enqueue gate and the late-joiner
    /// self-clear (ADR 0039 §11) run identically wherever an ingest commits
    /// a quarantine.
    ///
    /// Drives the `provenance-verify` enqueue gate: a job is enqueued
    /// **only when** the resolved `ScanPolicy.provenance_mode != Off` AND
    /// `provenance_capable_formats.contains(format)`. Gating on
    /// `mode != Off` alone would enqueue a no-op
    /// `provenance-verify` job for every non-OCI ingest under the default
    /// `VerifyIfPresent` (the Tier-1 cosign verifier applies only to
    /// `"oci"`), which the gate avoids: non-applicable ingests are
    /// genuinely zero-overhead (no row), and the set auto-activates when a
    /// Tier-2 verifier later registers (no migration).
    provenance_capable_formats: Arc<HashSet<String>>,
    /// Shared provenance-clearance cascade machinery (ADR 0039 §11),
    /// built from the port handles above. Drives the **late-joiner**
    /// trigger end: a constituent that lands after its subject was
    /// already verified clears itself against that subject's signed
    /// bytes at its own quarantine-commit time. Constructed here rather
    /// than injected because every port it needs (`storage`,
    /// `lifecycle`, `artifacts`, `events`, `content_references`) is
    /// already a field — it adds no dependency to the composition root
    /// and no new decision surface, only a shared walk.
    provenance_cascade: ProvenanceCascade,
}

impl IngestUseCase {
    /// Construct the ingest use case.
    ///
    /// `metadata_blob_max_bytes` is the global safety cap on payloads the
    /// HashReference strategy would otherwise persist to CAS. `0` is
    /// treated as "accept anything" — a documented escape hatch for
    /// tests that must exercise the CAS round-trip without policing
    /// size. Production ingests the same way: the
    /// per-format metadata cap already guards against pathological
    /// inputs before
    /// the strategy dispatch runs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        storage: Arc<dyn StoragePort>,
        lifecycle: Arc<dyn ArtifactLifecyclePort>,
        artifacts: Arc<dyn ArtifactRepository>,
        repositories: Arc<dyn RepositoryRepository>,
        events: Arc<EventStorePublisher>,
        curation_rules: Arc<dyn CurationRuleRepository>,
        group_use_case: Arc<ArtifactGroupUseCase>,
        include_repository_label: bool,
        metadata_caps: HashMap<String, usize>,
        metadata_blob_max_bytes: usize,
        content_references: Arc<dyn ContentReferenceIndex>,
        policy_projections: Arc<dyn PolicyProjectionRepository>,
        jobs: Arc<dyn JobsRepository>,
        provenance_capable_formats: Arc<HashSet<String>>,
    ) -> Self {
        let provenance_cascade = ProvenanceCascade::new(
            Arc::clone(&artifacts),
            Arc::clone(&storage),
            Arc::clone(&lifecycle),
            Arc::clone(&events),
            Arc::clone(&content_references),
        );
        Self {
            storage,
            lifecycle,
            artifacts,
            repositories,
            events,
            curation_rules,
            group_use_case,
            include_repository_label,
            metadata_caps,
            metadata_blob_max_bytes,
            content_references,
            policy_projections,
            jobs,
            provenance_capable_formats,
            provenance_cascade,
        }
    }

    /// Resolve the `repository` metric label. When the repository-label flag
    /// is disabled, returns the [`values::REPOSITORY_ALL`] sentinel; otherwise
    /// returns the provided key or [`values::REPOSITORY_UNKNOWN`] when the
    /// repository could not be resolved.
    fn repo_label(&self, repo_key: Option<&str>) -> String {
        if !self.include_repository_label {
            values::REPOSITORY_ALL.to_string()
        } else {
            repo_key.unwrap_or(values::REPOSITORY_UNKNOWN).to_string()
        }
    }

    /// Late-joiner provenance self-clear (ADR 0039 §11, constituent
    /// end) — the post-commit hook of every quarantine-committing ingest
    /// path.
    ///
    /// The verify-time cascade clears the constituents a signed subject
    /// binds *that already exist when the subject verifies*. A
    /// constituent that lands afterwards — a foreign-platform child
    /// manifest or one of its blobs pulled through on a later
    /// `skopeo copy --all` — has no clearance path of its own under
    /// `Required`: cosign signs only the top-level digest, so its own
    /// verify finds no bundle, and the referenced-tree-descendant hold
    /// keeps it `Pending` indefinitely. This is the symmetric second
    /// trigger end; a standing cross-artifact lifecycle dependency needs
    /// a trigger at BOTH ends or one arrival order strands.
    ///
    /// **Best-effort, post-commit, never gating.** The quarantine
    /// transition is already durable when this runs; nothing here can
    /// fail or delay the ingest, and no failure inside it changes the
    /// outcome — the artifact simply stays held exactly as it would have
    /// without the attempt (fail-closed in every direction).
    ///
    /// Gated on `Required` AND a provenance-capable format: under
    /// `Off`/`VerifyIfPresent` no constituent carries a pending
    /// provenance gate at all, and a format no verifier acts on can
    /// never have a signed subject to clear against.
    async fn resolve_late_joiner_clearance(
        &self,
        artifact: &Artifact,
        provenance_mode: ProvenanceMode,
        quarantined: bool,
        format: &str,
    ) {
        if !quarantined
            || provenance_mode != ProvenanceMode::Required
            || !self.provenance_capable_formats.contains(format)
        {
            return;
        }
        if let Some(cleared) = self
            .provenance_cascade
            .resolve_late_joiner_clearance(artifact)
            .await
        {
            crate::metrics::emit_provenance_late_joiner_cleared(&cleared.backend);
        }
    }

    /// Compute the effective upload-payload metadata cap for the given
    /// handler, honouring the operator override when present and falling
    /// back to the format-declared expected max otherwise (three-layer
    /// model). The DB absolute ceiling is not enforced here — the
    /// event-payload column's `CHECK` catches that as a defence-in-depth
    /// layer regardless of whatever operator value was configured.
    fn effective_metadata_cap(&self, handler: &dyn FormatHandler) -> usize {
        self.metadata_caps
            .get(handler.format_key())
            .copied()
            .unwrap_or_else(|| handler.metadata_expected_max_bytes())
    }

    /// Serialise `payload_metadata` once and enforce the three-layer cap
    /// (handler default → per-format env override → global blob cap)
    /// against
    /// the handler's effective cap. Returns the serialised bytes (or
    /// `None` for the `Value::Null` fast path) so callers that have
    /// additional work to do on the payload (strategy dispatch inside
    /// [`Self::ingest`]) do not pay a second `serde_json::to_vec` hop.
    ///
    /// On a cap miss, returns
    /// `Err(AppError::Domain(DomainError::Validation(…)))` — the exact
    /// same shape the `ingest` outer would have produced. Metric
    /// emission is NOT performed here; callers that need the
    /// `metadata_too_large` result label on `hort_ingest_total` classify
    /// the error themselves so the counter exit point stays a single
    /// unified site per entry method.
    ///
    /// The rule is about a **field**, not a list of methods: every
    /// entry point that accepts a `payload_metadata` and writes it into
    /// `ArtifactIngested.metadata` plus the `artifact_metadata`
    /// projection row calls this BEFORE doing any storage or event
    /// work. That is [`Self::ingest_direct`], [`Self::ingest_verified`],
    /// [`Self::ingest_signature_manifest`] and
    /// [`Self::register_by_hash`] — the last of which
    /// [`Self::register_existing_cas_blob`] delegates to, so it reaches
    /// the cap through one mechanism rather than a second check of its
    /// own.
    ///
    /// Censusing the field's writers is what makes the enforcement
    /// uniform, and naming methods instead is what broke it: stated as
    /// "shared by `ingest` and `register_by_hash`", the sentence was
    /// true of those two and false of the field, because
    /// `ingest_verified` and `ingest_signature_manifest` passed a
    /// `payload_metadata` straight through with no layer of the
    /// three-layer model bounding it.
    fn enforce_metadata_cap(
        &self,
        handler: &dyn FormatHandler,
        payload_metadata: &serde_json::Value,
    ) -> AppResult<Option<Vec<u8>>> {
        let cap = self.effective_metadata_cap(handler);
        let serialized: Option<Vec<u8>> = if payload_metadata.is_null() {
            None
        } else {
            Some(serde_json::to_vec(payload_metadata).map_err(|e| {
                AppError::Domain(DomainError::Invariant(format!(
                    "payload_metadata JSON serialisation failed: {e}"
                )))
            })?)
        };
        let metadata_bytes = serialized.as_ref().map_or(0, Vec::len);
        if metadata_bytes > cap {
            // Log the cap (public) and format only — never the payload
            // itself and never its actual byte length. Size profiles
            // per package are sensitive; the cap is not.
            tracing::info!(
                format = %handler.format_key(),
                cap,
                "metadata-too-large"
            );
            return Err(AppError::Domain(DomainError::Validation(
                "upload-payload metadata exceeds configured cap".into(),
            )));
        }
        Ok(serialized)
    }

    /// Ingest an artifact into a repository.
    ///
    /// Flow:
    /// 1. Verify repository exists
    /// 2. Store content via CAS → hash + size
    /// 3. Duplicate check by path — idempotent on same hash, conflict on different
    /// 4. Build Artifact entity + emit ArtifactIngested
    /// 5. Quarantine if the resolved policy carries
    ///    `quarantine_duration_secs > 0` — operator `ScanPolicy` wins;
    ///    no policy → `DefaultPolicy::quarantine_duration_secs` (24h)
    ///    fires; operator `0` honoured as the permissive opt-out.
    ///
    /// See [`IngestRequest`] for the shape of `request`. `stream` is a
    /// separate argument because `Box<dyn AsyncRead>` is not `Clone` and
    /// must be consumed by value.
    ///
    /// `legacy_sha1` / `legacy_md5` on the request are **metadata** that
    /// legacy protocols (e.g. npm `shasum`) must echo back to clients. They
    /// are written onto the `Artifact` row in the same atomic
    /// `commit_transition` as the primary `sha256_checksum`, but are
    /// deliberately absent from the `ArtifactIngested` domain event — the
    /// event carries only SHA-256 so cross-format consumers do not need to
    /// reason about legacy hashes. Callers that have no legacy checksum
    /// (PyPI, cargo) pass `None` for both fields.
    #[tracing::instrument(skip(self, request, stream, handler))]
    pub async fn ingest_direct(
        &self,
        request: DirectIngestRequest,
        stream: Box<dyn AsyncRead + Send + Unpin>,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        let DirectIngestRequest {
            repository_id,
            coords,
            content_type,
            actor,
            legacy_sha1,
            legacy_md5,
            payload_metadata,
        } = request;
        // Direct ingest never carries a verification target — that's
        // what `ingest_verified` is for. The internal
        // pipeline keeps the `declared_sha256` parameter so the same
        // helper serves both public entry points.
        let declared_sha256: Option<ContentHash> = None;
        let format = coords.format.to_string();
        let started = Instant::now();

        // Pre-storage curation gate.
        //
        // FIRST step of `ingest`, BEFORE the metadata cap check, so a
        // blocked package never streams a byte to storage and never pays
        // the JSON-serialise hop. Empty rule list (the common case for
        // repos with no curation declared) hits the evaluator's
        // empty-loop fast path and falls through immediately.
        //
        // `Block` returns `DomainError::CurationBlocked`; the per-format
        // inbound HTTP layer maps it to 403 by default and to 404 on
        // pull-through fetch handlers. `Warn` logs `tracing::warn!` and
        // continues — no event emission yet (`CurationApplied` covers
        // the audit surface for v2). `Allow`
        // is silent so the high-volume happy path stays log-free.
        let rules = self
            .curation_rules
            .list_for_repo(repository_id)
            .await
            .map_err(AppError::Domain)?;
        match evaluate_curation(&coords, &rules) {
            CurationOutcome::Allow => {
                // Curation Allow is the high-volume happy path; the
                // counter still ticks (with `result=pass`) so dashboards
                // see the denominator. No `tracing` emission, no
                // violations counter.
                emit_policy_evaluation(
                    policy_decision_point::CURATION,
                    PolicyEvaluationResult::Pass,
                );
            }
            CurationOutcome::Warn { rule_name, reason } => {
                tracing::warn!(
                    rule = %rule_name,
                    reason = %reason,
                    format = %format,
                    name = %coords.name,
                    "curation rule warned at ingest"
                );
                emit_policy_evaluation(
                    policy_decision_point::CURATION,
                    PolicyEvaluationResult::Warn,
                );
                emit_policy_violations(
                    policy_decision_point::CURATION,
                    &[hort_domain::events::PolicyViolation {
                        rule: "curation-warn".to_string(),
                        severity: hort_domain::entities::scan_policy::SeverityThreshold::Low,
                        message: reason,
                        details: serde_json::Value::Null,
                    }],
                );
            }
            CurationOutcome::Block {
                rule_name,
                rule_id,
                reason,
            } => {
                tracing::info!(
                    rule = %rule_name,
                    %rule_id,
                    reason = %reason,
                    format = %format,
                    name = %coords.name,
                    "curation blocked ingest"
                );
                emit_policy_evaluation(
                    policy_decision_point::CURATION,
                    PolicyEvaluationResult::Block,
                );
                emit_policy_violations(
                    policy_decision_point::CURATION,
                    &[hort_domain::events::PolicyViolation {
                        rule: "curation-block".to_string(),
                        severity: hort_domain::entities::scan_policy::SeverityThreshold::High,
                        message: reason.clone(),
                        details: serde_json::Value::Null,
                    }],
                );
                return Err(AppError::Domain(DomainError::CurationBlocked {
                    rule_name,
                    rule_id,
                    reason,
                }));
            }
        }

        // Registration-collision gate (publish path only).
        //
        // `ingest_direct` is the DIRECT-upload/publish path; pull-through
        // goes through `ingest_verified`, where the upstream registry has
        // already enforced its own uniqueness rule — so this gate belongs
        // here, not there. It is FORMAT-DRIVEN: `collision_key` is `Some`
        // only for a format whose registry forbids names that differ solely
        // by a fold the LOOKUP path does not apply. cargo is the only such
        // v1 format (crates.io folds `-`/`_` for registration uniqueness
        // while the index lookup preserves separators); npm (case-sensitive)
        // and pypi (PEP 503 already collapses at the identity layer) return
        // `None` and skip this block with zero behaviour change. Runs before
        // the metadata cap + storage so a collision never streams a byte.
        if let Some(key) = handler.collision_key(&coords.name_as_published) {
            if let Some(existing) = self
                .artifacts
                .find_canonical_name_by_collision_key(repository_id, &key)
                .await
                .map_err(AppError::Domain)?
            {
                // A row sharing the collision key whose canonical name
                // DIFFERS from the one being published is a true collision
                // (`foo_bar` vs an existing `foo-bar`). An equal canonical
                // name is the SAME crate (a new version, or a case variant
                // that already collapsed) — allowed.
                if existing != coords.name {
                    tracing::info!(
                        %repository_id,
                        format = %format,
                        existing_crate = %existing,
                        collision_key = %key,
                        "publish rejected: a crate differing only in \
                         hyphen/underscore already exists in this repository",
                    );
                    return Err(AppError::Domain(DomainError::InvalidState(format!(
                        "a crate differing only in hyphen/underscore already exists \
                         in this repository: '{existing}'"
                    ))));
                }
            }
        }

        // Metadata size cap — middle + operator layer of the three-layer
        // model (see `enforce_metadata_cap`). Runs BEFORE `ingest_inner`
        // so an oversized payload never reaches storage, event append, or
        // the lifecycle port. Rejection is NOT routed through
        // `classify_ingest_error`: that would reclassify a
        // `DomainError::Validation` as `IngestResult::ValidationError`,
        // silently erasing the `metadata_too_large` label. Instead, emit
        // the counter directly here with the correct result label and
        // return an `AppError` carrying a terse message.
        //
        // Serialise the payload once via the shared helper — the returned
        // `Option<Vec<u8>>` is consumed by the HashReference strategy
        // dispatch below. `to_vec` and `to_string` emit compact JSON
        // with identical lengths, so the cap comparison is byte-accurate
        // either way.
        let serialized_metadata: Option<Vec<u8>> =
            match self.enforce_metadata_cap(handler, &payload_metadata) {
                Ok(bytes) => bytes,
                Err(cap_err) => {
                    // Resolve the repository key for the metric label if the
                    // repo exists; fall back to `REPOSITORY_UNKNOWN` otherwise.
                    // A cap miss is a deterministic request-shape decision —
                    // we pay one extra lookup to keep the metric label
                    // bounded and consistent with other ingest-failure
                    // emissions.
                    let repo_key = self
                        .repositories
                        .find_by_id(repository_id)
                        .await
                        .ok()
                        .map(|r| r.key);
                    let elapsed = started.elapsed().as_secs_f64();
                    metrics::counter!(
                        "hort_ingest_total",
                        labels::FORMAT => format.clone(),
                        labels::REPOSITORY => self.repo_label(repo_key.as_deref()),
                        labels::RESULT => IngestResult::MetadataTooLarge.as_str(),
                    )
                    .increment(1);
                    metrics::histogram!(
                        "hort_ingest_duration_seconds",
                        labels::FORMAT => format,
                    )
                    .record(elapsed);
                    return Err(cap_err);
                }
            };
        // Metadata strategy dispatch. The pre-dispatch metadata cap
        // check above has already rejected pathological payloads; the
        // decision here is purely about where the payload-bearing bytes
        // live — full payload in the event + projection row, or full
        // payload in CAS with the handler-extracted summary inline
        // beside a `ContentHash` pointing at it.
        //
        // ONE decision, for every strategy: the strategy supplies the
        // budget (`MetadataStrategy::inline_event_budget_bytes`, which
        // is where a handler-declared threshold is related to the event
        // cap) and nothing else. A branch per strategy is what let
        // npm declare a 256 KB inline threshold against a 64 KB event
        // cap and `MetadataStrategy::Inline` declare none at all: both
        // produced `Inline` decisions for payloads no event could
        // carry, and the publish failed at the append with the content
        // already in CAS.
        //
        // Over the budget, the blob put is deferred until after the
        // dedup checks in `ingest_inner` have cleared, so a duplicate
        // re-publish does not orphan a just-written CAS object (see
        // `MetadataDecision`).
        //
        // The blob-cap rejection reuses the `MetadataTooLarge` IngestResult
        // label — it is the same semantic failure at a different storage
        // layer, and splitting cardinality further buys no dashboard value.
        // The tracing log carries `reason="blob-too-large"` to disambiguate
        // from the pre-dispatch cap (which uses `reason="metadata-too-large"`
        // implicitly via the log message string).
        //
        // `had_payload_metadata` gates whether the strategy counter fires
        // at all — the metric answers "how many ingests used each
        // strategy to persist payload metadata", so callers that passed
        // `Value::Null` (proxy fetches, handlers that have nothing to
        // extract) must not tick the counter. Captured here so
        // `ingest_inner` can consume `payload_metadata` / the decision
        // by value. The actual `strategy_label` is chosen inside
        // `ingest_inner` AFTER dedup clears, because the blob put that
        // determines whether a split really happened is deferred.
        let had_payload_metadata = !payload_metadata.is_null();
        let strategy = handler.metadata_strategy();
        let inline_budget = strategy.inline_event_budget_bytes();
        // Reuse the already-serialised bytes from the cap check above.
        // For `Value::Null` payloads the serialisation was skipped
        // (0 bytes) — they always hit the inline fast path.
        let metadata_decision: MetadataDecision = match serialized_metadata {
            None => MetadataDecision::Inline(payload_metadata),
            Some(bytes) if bytes.len() <= inline_budget => {
                // Within the budget — no CAS round-trip needed.
                // Labelled `inline` downstream because no split
                // happened: the counter answers "how many ingests
                // split" not "how many declared HashReference".
                MetadataDecision::Inline(payload_metadata)
            }
            Some(bytes) => {
                // Blob safety cap. `0` is the documented "accept
                // anything" escape hatch used by tests; any
                // non-zero value rejects payloads exceeding it
                // with the same `metadata_too_large` counter
                // label as the pre-dispatch metadata cap.
                if self.metadata_blob_max_bytes > 0 && bytes.len() > self.metadata_blob_max_bytes {
                    let repo_key = self
                        .repositories
                        .find_by_id(repository_id)
                        .await
                        .ok()
                        .map(|r| r.key);
                    let elapsed = started.elapsed().as_secs_f64();
                    metrics::counter!(
                        "hort_ingest_total",
                        labels::FORMAT => format.clone(),
                        labels::REPOSITORY => self.repo_label(repo_key.as_deref()),
                        labels::RESULT => IngestResult::MetadataTooLarge.as_str(),
                    )
                    .increment(1);
                    metrics::histogram!(
                        "hort_ingest_duration_seconds",
                        labels::FORMAT => format,
                    )
                    .record(elapsed);
                    // Public info: blob cap. Explicit `reason`
                    // label distinguishes this from the
                    // pre-dispatch `metadata-too-large` log
                    // which shares the counter label but is a
                    // different code path.
                    tracing::info!(
                        format = %handler.format_key(),
                        blob_cap = self.metadata_blob_max_bytes,
                        reason = "blob-too-large",
                        "metadata-blob-too-large"
                    );
                    return Err(AppError::Domain(DomainError::Validation(
                        "upload-payload metadata exceeds blob cap".into(),
                    )));
                }
                // Defer the CAS write: compute the handler's
                // summary now (cheap, pure) and hand the
                // serialised bytes to `ingest_inner` alongside
                // it. The blob is only put AFTER dedup clears.
                let summary = handler.extract_metadata_summary(&payload_metadata);
                MetadataDecision::Pending { bytes, summary }
            }
        };

        // Decision log — no payload bytes, no actual sizes (both are
        // tenant-sensitive). `strategy` is the handler's declared mode;
        // `split` reflects whether a blob WILL be written (post-dedup).
        tracing::debug!(
            strategy = ?strategy,
            split = matches!(metadata_decision, MetadataDecision::Pending { .. }),
            format = %handler.format_key(),
            "metadata-strategy-decision"
        );

        // This call site does not consume the typed-variant
        // discriminator: the public `ingest` path does not emit
        // `ChecksumMismatch` to the repository audit stream — only
        // `ingest_with_verification` does that, gated on a non-`None`
        // `VerificationContext`. `ingest_inner` may still return a
        // `VerificationMismatch` here when the caller-supplied
        // `declared_sha256` disagrees with the
        // computed hash, but the only thing the metric path needs is
        // the underlying `AppError`. Project back to `AppError` at
        // the await boundary via `into_app_error` so the existing
        // classification match arms below stay unchanged.
        let result = self
            .ingest_inner(
                repository_id,
                coords,
                stream,
                content_type,
                actor,
                format.clone(),
                legacy_sha1,
                legacy_md5,
                declared_sha256,
                // A direct upload declares no relationship to other
                // artifacts' bytes — `DirectIngestRequest` carries no claim
                // field at all, and the artifact's own content edge is
                // derived inside.
                &[],
                metadata_decision,
                had_payload_metadata,
                handler,
                None,
                // Direct-upload path has no upstream
                // metadata, so the upstream-publish hint is always
                // `None` here. The four format pull-through paths set
                // `Some(_)` via `ingest_with_verification`.
                None,
                // Direct-upload path has no serving
                // `RepositoryUpstreamMapping`, so the per-upstream
                // opt-in cannot apply; pass `false` unconditionally.
                // Pull-through paths thread the flag via
                // `ingest_with_verification`.
                false,
                // Direct uploads are a SEED (never a cascade-internal leaf),
                // so never suppress the seed hook.
                false,
            )
            .await
            .map_err(|boxed| {
                let (err, repo_key, preclassified) = *boxed;
                (err.into_app_error(), repo_key, preclassified)
            });

        // Emit metrics on every exit path. The `repository` label must stay
        // bounded cardinality — use REPOSITORY_UNKNOWN when the repo lookup
        // failed (the sentinel label value is REPOSITORY_UNKNOWN).
        let elapsed = started.elapsed().as_secs_f64();
        let (result_label, repository_label, size_emitted): (&'static str, String, Option<u64>) =
            match &result {
                Ok(((artifact, was_duplicate, repo_key, _), _)) => {
                    let label = if *was_duplicate {
                        IngestResult::Duplicate.as_str()
                    } else {
                        IngestResult::Success.as_str()
                    };
                    (
                        label,
                        self.repo_label(Some(repo_key)),
                        Some(artifact.size_bytes as u64),
                    )
                }
                Err((err, repo_key, preclassified)) => {
                    // When `ingest_inner` has already chosen the metric
                    // label (declared-hash mismatch
                    // is the first consumer), honour it instead
                    // of running the error through `classify_ingest_error`.
                    // Keeps the error-shape-to-label mapping in the
                    // emission site that owns the contextual knowledge.
                    // `IngestResult` is `Copy` so the borrow is cheap to
                    // promote.
                    let ingest_result = preclassified
                        .as_ref()
                        .copied()
                        .unwrap_or_else(|| classify_ingest_error(err));
                    (
                        ingest_result.as_str(),
                        self.repo_label(repo_key.as_deref()),
                        None,
                    )
                }
            };

        metrics::counter!(
            "hort_ingest_total",
            labels::FORMAT => format.clone(),
            labels::REPOSITORY => repository_label,
            labels::RESULT => result_label,
        )
        .increment(1);
        metrics::histogram!(
            "hort_ingest_duration_seconds",
            labels::FORMAT => format.clone(),
        )
        .record(elapsed);
        if let Some(size) = size_emitted {
            metrics::histogram!(
                "hort_ingest_size_bytes",
                labels::FORMAT => format,
            )
            .record(size as f64);
        }

        match result {
            Ok(((artifact, _duplicate, _repo_key, ingested_event_id), claimed_edges_written)) => {
                Ok(IngestOutcome {
                    artifact,
                    ingested_event_id,
                    claimed_edges_written,
                })
            }
            Err((err, _repo_key, _preclassified)) => Err(err),
        }
    }

    /// Verified-ingest entry point (ADR 0006).
    ///
    /// Two arms:
    ///
    /// - **`ProtocolNative`** — the protocol embeds the digest in the
    ///   request itself (OCI direct upload + pull-through). Compares
    ///   `put_result.hash` against `upstream_digest`.
    /// - **`UpstreamPublished`** — the format handler parsed an
    ///   upstream metadata body to recover the published checksum
    ///   (Cargo `cksum`, PyPI `digests.sha256`, npm `dist.integrity`,
    ///   …). Compares `put_result.hash` (sha256) or
    ///   [`super::multi_hash::Sha512HashingRead::finalize`] (sha512)
    ///   against `upstream_checksum.hex`.
    ///
    /// Mint-after-verify: the `Artifact` row is
    /// minted only on the success path. The mismatch path appends
    /// `ChecksumMismatch` to the repository stream
    /// (`StreamId::repository(repo_id)` — never the artifact stream;
    /// no row was minted), rolls back the CAS blob via
    /// `StoragePort::delete` (guarded by `find_by_checksum` empty so
    /// shared blobs are not corrupted), and returns
    /// `AppError::Domain(DomainError::Conflict(_))`.
    ///
    /// On the success path, `ChecksumVerified` is appended to the
    /// **same `commit_transition` batch** as `ArtifactIngested` —
    /// atomic with the mint. The audit invariant: every artifact
    /// ingested via `ingest_verified` has exactly one
    /// `ChecksumVerified` event in its stream.
    ///
    /// # `claimed_edges`
    ///
    /// The content-reference edges this artifact claims on bytes it does
    /// **not** own — an OCI manifest's `subject.digest`, its config and
    /// layer descriptors, an image index's children. The artifact's own
    /// `primary_content` (and `metadata_blob`, and PEP 658
    /// `wheel_metadata`) edges are derived inside and are never a caller's
    /// business; these are the ones only the caller can read out of the
    /// body it is handing over.
    ///
    /// Every caller names the parameter, including the overwhelming
    /// majority that pass `&[]`, because the alternative — an edge-less
    /// convenience entry point beside an edge-carrying one — is how the
    /// hazard this parameter exists to close got everywhere in the first
    /// place: a `content_references` row is the claim that keeps bytes
    /// alive, the storage GC deletes a CAS blob exactly when no row targets
    /// its hash, and a caller that writes its edge *after* this call
    /// returns has a live referrer and a collectable target. Passing the
    /// claims here puts them in the minting transaction, so the referrer
    /// and its claims commit together or not at all.
    #[tracing::instrument(skip(self, request, claimed_edges, stream, handler))]
    pub async fn ingest_verified(
        &self,
        request: VerifiedIngestRequest,
        claimed_edges: &[ContentReferenceClaim],
        stream: Box<dyn AsyncRead + Send + Unpin>,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        // Upload-payload metadata cap (`Self::enforce_metadata_cap`).
        // Above the `match` so one site covers `ProtocolNative` and all
        // three `UpstreamPublished` algorithms: the cap bounds a field,
        // and which digest verifies the bytes beside it is not a
        // property of that field. Here it also lands before
        // `storage.put` and before any event is built, which is what
        // the cap is for.
        //
        // No layer of the three-layer model used to reach this path. An
        // over-cap payload was accepted, and one past the event store's
        // 64 KB bound was spilled to CAS by `resolve_metadata_decision`
        // rather than refused — so a client-authored payload (PyPI's
        // hosted publication harvests one from the upload's multipart
        // fields) got an unbounded CAS write and the operator's
        // configured cap said nothing about it.
        //
        // The serialised bytes the helper returns are discarded: nothing
        // downstream re-serialises from this scope.
        // `ingest_with_verification` hands `ingest_inner` a
        // `MetadataDecision::Inline` holding the `Value` itself, and the
        // one arm that does serialise
        // (`resolve_metadata_decision`'s spill) serialises the `Value`
        // it owns.
        let (cap_repository_id, cap_format, cap_payload_metadata) = match &request {
            VerifiedIngestRequest::ProtocolNative {
                repository_id,
                coords,
                payload_metadata,
                ..
            }
            | VerifiedIngestRequest::UpstreamPublished {
                repository_id,
                coords,
                payload_metadata,
                ..
            } => (repository_id, &coords.format, payload_metadata),
        };
        if let Err(cap_err) = self.enforce_metadata_cap(handler, cap_payload_metadata) {
            // Classified here, in this entry point's own
            // `hort_ingest_total` shape: the counter and nothing else,
            // which is all `ingest_with_verification`'s unified exit
            // emits on any verified-ingest path (no duration and no size
            // histogram). The label is set directly rather than run
            // through `classify_ingest_error`, which maps a
            // `DomainError::Validation` to `validation_error` and would
            // leave `metadata_too_large` unable to fire.
            //
            // One repository lookup for a bounded `repository` label,
            // the same trade `ingest_direct`'s cap rejection makes: a
            // cap miss is a deterministic request-shape decision, so the
            // extra read is paid only on the refusal.
            let repo_key = self
                .repositories
                .find_by_id(*cap_repository_id)
                .await
                .ok()
                .map(|r| r.key);
            metrics::counter!(
                "hort_ingest_total",
                labels::FORMAT => cap_format.to_string(),
                labels::REPOSITORY => self.repo_label(repo_key.as_deref()),
                labels::RESULT => IngestResult::MetadataTooLarge.as_str(),
            )
            .increment(1);
            return Err(cap_err);
        }

        match request {
            VerifiedIngestRequest::ProtocolNative {
                repository_id,
                coords,
                content_type,
                actor,
                payload_metadata,
                upstream_digest,
                upstream_published_at,
                trust_upstream_publish_time,
            } => {
                // Sha256 (ContentHash) digest comparison — handled by
                // the existing `ingest_inner` declared-hash path.
                self.ingest_verified_sha256(
                    repository_id,
                    coords,
                    content_type,
                    actor,
                    payload_metadata,
                    upstream_digest,
                    HashAlgorithm::Sha256,
                    upstream_published_at,
                    trust_upstream_publish_time,
                    claimed_edges,
                    stream,
                    handler,
                )
                .await
            }
            VerifiedIngestRequest::UpstreamPublished {
                repository_id,
                coords,
                content_type,
                actor,
                payload_metadata,
                upstream_checksum,
                upstream_published_at,
                trust_upstream_publish_time,
            } => match upstream_checksum.algorithm() {
                HashAlgorithm::Sha256 => {
                    let digest: ContentHash = upstream_checksum.hex().parse().map_err(|e| {
                        AppError::Domain(DomainError::Validation(format!(
                            "upstream sha256 checksum is not a valid ContentHash: {e}"
                        )))
                    })?;
                    self.ingest_verified_sha256(
                        repository_id,
                        coords,
                        content_type,
                        actor,
                        payload_metadata,
                        digest,
                        HashAlgorithm::Sha256,
                        upstream_published_at,
                        trust_upstream_publish_time,
                        claimed_edges,
                        stream,
                        handler,
                    )
                    .await
                }
                HashAlgorithm::Sha512 => {
                    self.ingest_verified_sha512(
                        repository_id,
                        coords,
                        content_type,
                        actor,
                        payload_metadata,
                        upstream_checksum.hex().to_string(),
                        upstream_published_at,
                        trust_upstream_publish_time,
                        claimed_edges,
                        stream,
                        handler,
                    )
                    .await
                }
                // The SHA-1 transfer-verification *floor* (Maven `.sha1`
                // sidecar, ADR 0033 — the only universally-available
                // protocol-native digest on Maven Central). Dispatched on
                // the *algorithm*, never the format: any handler emitting
                // an `UpstreamPublished{Sha1}` uses this path. Mirrors the
                // SHA-512 arm — `ingest_verified_sha1` wraps the stream in
                // `Sha1HashingRead`, compares the finalised hex to the
                // upstream value, rolls back the CAS blob + returns
                // `Conflict` on mismatch, and appends `ChecksumVerified`
                // atomically on success. The CAS key stays SHA-256.
                HashAlgorithm::Sha1 => {
                    self.ingest_verified_sha1(
                        repository_id,
                        coords,
                        content_type,
                        actor,
                        payload_metadata,
                        upstream_checksum.hex().to_string(),
                        upstream_published_at,
                        trust_upstream_publish_time,
                        claimed_edges,
                        stream,
                        handler,
                    )
                    .await
                }
            },
        }
    }

    /// Narrow create for a pushed cosign
    /// **signature** manifest (a pure Sigstore-bundle referrer). Stores the
    /// manifest in CAS and emits a single `ArtifactIngested` event with
    /// `quarantine_status = None`, and — crucially — does **NOT** enqueue a
    /// scan, does **NOT** enqueue a `provenance-verify` job, and does **NOT**
    /// quarantine.
    ///
    /// **Why this exists, not `ingest_verified`.** Quarantine is an
    /// *observation window* for content whose safety is uncertain at ingest
    /// and resolves over time (a scan or advisory may land afterwards). A
    /// Sigstore signature's validity is **deterministic and immediate** —
    /// there is nothing to observe — so quarantining it is a *category
    /// error*. It happens today only because every manifest rides
    /// `ingest_verified` (which quarantines + scans + provenance-enqueues).
    /// This method is the narrow path the OCI push handler routes a
    /// pure-bundle referrer to instead, after
    /// [`hort_domain::oci::is_pure_sigstore_bundle`] confirms the manifest
    /// carries *nothing but* bundle layers (the anti-scan-evasion guard —
    /// a mixed bundle+`tar+gzip` manifest stays on `ingest_verified`).
    ///
    /// Returns the same [`IngestOutcome`] shape as [`Self::ingest_verified`]
    /// so the caller can thread `ingested_event_id` as the `oci_subject`
    /// content-reference causation and use `artifact.id` as the
    /// `source_artifact_id`.
    ///
    /// `declared_digest` is the manifest's own SHA-256 (the PUT reference /
    /// computed body hash). The manifest is content-addressed: `storage.put`
    /// returns the SHA-256 of what actually arrived, which **must** equal
    /// `declared_digest` — a mismatch is a [`DomainError::Conflict`]
    /// (fail-closed, the same posture the verified path takes on a
    /// declared-digest disagreement). The CAS hash is the OCI digest, so the
    /// Origin-pillar checksum invariant holds without the verification
    /// pipeline.
    /// `subject_content_hash` is the manifest's `subject.digest` — the
    /// content hash of the **subject image** this referrer signs, within
    /// the same repository (`Some` iff the manifest carried a `subject`;
    /// always `Some` on the hosted keyed-signing push path since OCI
    /// referrers mode sets it, ADR 0039 §8 / design §2 S3). When present,
    /// the S3 hook (design §2 S3) resolves that subject artifact and
    /// enqueues a best-effort `provenance-verify` for it so a held image
    /// can reach `Cleared` within seconds of `cosign sign`, rather than
    /// waiting for the expiry backstop (S4). A `None`, an unresolvable
    /// subject, or an enqueue failure is a warn-and-continue no-op — the
    /// signature manifest ingest itself never fails on the hook, and the
    /// S4 expiry backstop covers a lost enqueue.
    ///
    /// `claimed_edges` carries the content-reference edges the pushed
    /// manifest claims on bytes it does not own — on this path, the
    /// `oci_subject` edge onto the subject image. Same contract as
    /// [`Self::ingest_verified`]'s parameter of the same name: they ride the
    /// minting transition rather than being written after it, because a
    /// `content_references` row is the claim that keeps bytes alive and
    /// nothing re-derives a tree edge for an artifact that committed
    /// without one.
    ///
    /// `handler` is here for one reason: it is what
    /// [`Self::enforce_metadata_cap`] resolves this format's effective
    /// `payload_metadata` cap from. The narrow path consults the handler
    /// for nothing else — no strategy dispatch, no summary extraction —
    /// but it does write the field, and a writer of the field enforces
    /// the cap on it.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip(self, payload_metadata, claimed_edges, stream, handler))]
    pub async fn ingest_signature_manifest(
        &self,
        repository_id: Uuid,
        coords: ArtifactCoords,
        content_type: String,
        actor: ApiActor,
        payload_metadata: serde_json::Value,
        declared_digest: ContentHash,
        subject_content_hash: Option<ContentHash>,
        claimed_edges: &[ContentReferenceClaim],
        stream: Box<dyn AsyncRead + Send + Unpin>,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        // 0a. Repository exists, the coords describe it, and `handler`
        //     declares its format — the same primitive `ingest_direct`,
        //     `ingest_verified` and `register_by_hash` run, and before any
        //     byte is stored so a refusal cannot leave a CAS orphan. The
        //     route stamps the coords from the repository it resolved, so
        //     they say nothing about which repositories its protocol
        //     serves: the handler's own declaration is what keeps a
        //     repository the OCI handler does not serve from acquiring a
        //     signature manifest here.
        self.verify_repository_and_format(repository_id, &coords, handler)
            .await
            .map_err(|e| e.0.into_app_error())?;

        // 0. Upload-payload metadata cap (`Self::enforce_metadata_cap`),
        //    before the CAS put below. This method writes
        //    `payload_metadata` into `ArtifactIngested.metadata` and the
        //    `artifact_metadata` row itself, which makes it one of the
        //    field's writers and so subject to the cap like every other.
        //
        //    Before the put, specifically, because this path builds its
        //    event by hand and has no rollback: an over-cap payload
        //    reached `commit_transition_with_enqueues`, was refused there
        //    by the event store's own 64 KB bound, and left the
        //    already-stored manifest bytes in CAS with no row
        //    referencing them. The caller saw the same refusal either
        //    way; the orphan is the difference.
        //
        //    No `hort_ingest_total` tick. This method emits that counter
        //    on no exit path, success included, so a cap-only emission
        //    would make every sample it ever produced a failure and an
        //    error-rate panel read 100%. The refusal is observable in
        //    the `metadata-too-large` log line
        //    `enforce_metadata_cap` writes.
        //
        //    The serialised bytes are discarded: the payload rides the
        //    event and the projection row as a `Value` and nothing here
        //    re-serialises it.
        self.enforce_metadata_cap(handler, &payload_metadata)?;

        // 1. Store the manifest bytes in CAS. `put` returns the SHA-256 of
        //    what actually arrived.
        let put_result = self
            .storage
            .put(stream)
            .await
            .map_err(|e| AppError::Storage(e.to_string()))?;

        // 2. Content-address check: the stored hash must equal the
        //    manifest's declared digest (fail-closed Conflict on mismatch —
        //    the manifest is content-addressed, a lie about the digest must
        //    not land). Mirrors `ingest_verified`'s declared-digest posture.
        if put_result.hash != declared_digest {
            return Err(AppError::Domain(DomainError::Conflict(format!(
                "signature manifest content hash {} does not match declared digest {}",
                put_result.hash, declared_digest
            ))));
        }

        // 3. Build the referrer-manifest Artifact aggregate — an internal
        //    provenance-bookkeeping artifact, deliberately OUTSIDE the
        //    scan/quarantine/provenance lifecycle (`quarantine_status =
        //    None`, no window).
        let artifact_id = Uuid::new_v4();
        let now = Utc::now();
        let artifact = Artifact {
            id: artifact_id,
            repository_id,
            name: coords.name.clone(),
            name_as_published: coords.name_as_published.clone(),
            version: coords.version.clone(),
            path: coords.path.clone(),
            size_bytes: put_result.size_bytes as i64,
            sha256_checksum: put_result.hash.clone(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type,
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: actor_to_uploaded_by(&actor),
            created_at: now,
            updated_at: now,
        };

        // 4. Emit `ArtifactIngested` + persist the artifact and its
        //    content-reference edges atomically via
        //    `commit_transition_with_enqueues` — the SAME create primitive
        //    the verified path uses, with an empty enqueue set: NO
        //    `jobs.enqueue_*` (scan / provenance) and NO quarantine
        //    transition, which is the entire point of this narrow path.
        //
        //    The edges are not optional bookkeeping. The storage GC deletes
        //    a CAS blob exactly when no `content_references` row targets its
        //    hash, so this artifact needs its own `primary_content` claim —
        //    a signature manifest's bytes are CAS bytes like any other, and
        //    an artifact that counts zero against its own content is
        //    collectable the moment a sibling sharing those bytes is purged.
        //    The caller's `oci_subject` claim rides the same transaction for
        //    the sharper version of the same reason: it claims the SUBJECT
        //    image's bytes, which no reconcile re-derives, so a referrer
        //    committed without it is a live signature over a collectable
        //    subject.
        let stream_id = StreamId::artifact(artifact_id);
        let ingested_event_id = Uuid::new_v4();
        let ingested_event = ArtifactIngested {
            artifact_id,
            repository_id,
            name: artifact.name.clone(),
            version: artifact.version.clone(),
            sha256: put_result.hash,
            size_bytes: artifact.size_bytes,
            source: IngestSource::Direct,
            metadata: payload_metadata.clone(),
            metadata_blob: None,
            upstream_published_at: None,
        };

        let artifact_metadata = ArtifactMetadata {
            artifact_id,
            format: coords.format,
            metadata: payload_metadata,
            metadata_blob: None,
            properties: serde_json::Value::Object(Default::default()),
        };

        // ONCE-ONLY-APPEND: a genesis append. `artifact_id` was minted
        // in this call, so the stream does not exist yet and the batch
        // below is its first event — a stream of length zero cannot be
        // taken past the cap. The `enforce_cap` argument above stays
        // `true` as the net for a mint that somehow collided with an
        // existing stream.
        let expected_version = read_unpaired_append_version(
            &*self.events,
            &stream_id,
            true,
            UnpairedAppend::GenesisAppend,
        )
        .await?;

        let edges = Self::ingest_edges(&artifact, repository_id, None, claimed_edges, now);

        self.lifecycle
            .commit_transition_with_enqueues(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events: vec![EventToAppend {
                        event_id: ingested_event_id,
                        event: DomainEvent::ArtifactIngested(ingested_event),
                    }],
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: Actor::Api(actor),
                },
                Some(artifact_metadata),
                // No ingest-time jobs: a Sigstore bundle's validity is
                // deterministic, so there is no scan and no provenance gate
                // to enqueue (see this method's docstring).
                &[],
                &edges,
            )
            .await
            .map_err(AppError::Domain)?;

        // S3 — re-verify the subject on signature arrival (design §2 S3).
        //
        // A subject-based signature referrer just landed. Resolve the
        // subject image (repo + `subject.digest` content hash → its
        // artifact UUID) and enqueue a `provenance-verify` for THAT
        // artifact so, if it is held `Pending` under `provenance_mode:
        // Required`, the just-arrived signature clears it promptly rather
        // than waiting for the S4 expiry backstop.
        //
        // Best-effort, NON-gating (mirrors the prefetch-cascade posture,
        // NOT the release-gating atomic ingest enqueues): it rides the
        // raw `jobs` handle, runs strictly AFTER the signature-manifest
        // commit, and warn-and-continues on any failure — a lost enqueue
        // strands nothing because the S4 expiry backstop
        // (`QuarantineUseCase::release_expired`) re-drives the terminal
        // decision at the window edge. A signature with no resolvable
        // subject artifact (upstream-only subject, cross-repo, or a
        // manifest with no `subject`) is a no-op, not an error.
        if let Some(subject_hash) = subject_content_hash {
            match self
                .artifacts
                .find_by_repo_and_checksum(repository_id, &subject_hash)
                .await
            {
                Ok(Some(subject)) => {
                    let params = serde_json::json!({ "artifact_id": subject.id });
                    match self
                        .jobs
                        .enqueue_task(
                            PROVENANCE_VERIFY_KIND,
                            &params,
                            None, // actor_id: system-driven signature-arrival hook
                            // Clearance-gating, so the row says so and
                            // the ordinal follows from it: this verify
                            // preempts the bulk ingest backlog, because
                            // a signature-arrival verify ranked with
                            // every ingest-time scan makes a signed
                            // image's release lag by the queue depth
                            // rather than by the verify's own cost.
                            queue_priority(PROVENANCE_VERIFY_KIND, CLEARANCE_TRIGGER_SOURCE),
                            CLEARANCE_TRIGGER_SOURCE,
                            None, // no idempotency key — a re-verify is harmless (idempotent verdict)
                        )
                        .await
                    {
                        Ok(outcome) => tracing::info!(
                            signature_artifact_id = %artifact_id,
                            subject_artifact_id = %subject.id,
                            repository_id = %repository_id,
                            ?outcome,
                            "signature arrival: enqueued provenance-verify for subject artifact",
                        ),
                        Err(e) => tracing::warn!(
                            signature_artifact_id = %artifact_id,
                            subject_artifact_id = %subject.id,
                            repository_id = %repository_id,
                            error = %e,
                            "signature arrival: subject provenance-verify enqueue failed \
                             (best-effort — the S4 expiry backstop re-drives the decision)",
                        ),
                    }
                }
                Ok(None) => tracing::warn!(
                    signature_artifact_id = %artifact_id,
                    repository_id = %repository_id,
                    subject_hash = %subject_hash,
                    "signature arrival: no subject artifact resolves for subject.digest \
                     in this repository; skipping re-verify (no-op)",
                ),
                Err(e) => tracing::warn!(
                    signature_artifact_id = %artifact_id,
                    repository_id = %repository_id,
                    error = %e,
                    "signature arrival: subject artifact lookup failed; \
                     skipping re-verify (best-effort — S4 backstop covers it)",
                ),
            }
        }

        Ok(IngestOutcome {
            artifact,
            ingested_event_id,
            claimed_edges_written: claimed_edges.len() as u64,
        })
    }

    /// Sha256 verification path: shared by `ProtocolNative` and
    /// `UpstreamPublished(Sha256)`. The verification target is a
    /// `ContentHash`; comparison is `put_result.hash == upstream`,
    /// implemented today by the existing `declared_sha256` path of
    /// `ingest_inner`. The mismatch-emission machinery (rollback,
    /// `ChecksumMismatch` on the repository stream, metric tick) lives
    /// uniformly in [`Self::ingest_with_verification`] and is shared
    /// with the SHA-512 arm.
    #[allow(clippy::too_many_arguments)]
    async fn ingest_verified_sha256(
        &self,
        repository_id: Uuid,
        coords: ArtifactCoords,
        content_type: String,
        actor: ApiActor,
        payload_metadata: serde_json::Value,
        upstream_digest: ContentHash,
        algorithm: HashAlgorithm,
        // Best-effort upstream publish timestamp;
        // threaded onto Artifact.upstream_published_at by ingest_inner.
        upstream_published_at: Option<DateTime<Utc>>,
        // Serving mapping's opt-in flag; consumed by
        // ingest_inner's quarantine-anchor resolution.
        trust_upstream_publish_time: bool,
        // Forwarded onto the synthesised `IngestRequest`; see
        // [`Self::ingest_verified`] for what a claim is and why it cannot
        // be written after this call returns.
        claimed_edges: &[ContentReferenceClaim],
        stream: Box<dyn AsyncRead + Send + Unpin>,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        // Reuse `ingest_direct`'s wiring (curation gate, metadata cap,
        // strategy dispatch) by routing through a thin shim. We need a
        // declared_sha256 to enable the existing verification logic in
        // `ingest_inner`, so we synthesise an `IngestRequest` with the
        // upstream digest as the declared hash.
        let upstream_value = upstream_digest.to_string();

        let req = IngestRequest {
            repository_id,
            coords,
            content_type,
            // Verified-ingest paths never carry a seed-import anchor;
            // policy resolution inside `ingest_inner` drives the
            // quarantine decision.
            quarantine_anchor_override: None,
            actor,
            legacy_sha1: None,
            legacy_md5: None,
            declared_sha256: Some(upstream_digest),
            payload_metadata,
            claimed_edges: claimed_edges.to_vec(),
        };

        self.ingest_with_verification(
            req,
            stream,
            handler,
            Some(VerificationContext {
                algorithm,
                upstream_value,
                sha512_handle: None,
                sha1_handle: None,
            }),
            upstream_published_at,
            trust_upstream_publish_time,
        )
        .await
    }

    /// Sha512 verification path. Stream is wrapped in
    /// [`Sha512HashingRead`]; the wrapper's [`Sha512DigestHandle`] is
    /// threaded through `ingest_with_verification` and into
    /// `ingest_inner`, which finalises it post-`storage.put` and
    /// compares the resulting hex to `upstream_value`. The CAS hash
    /// remains SHA-256 (SHA-512 is
    /// verification-only state at the boundary, never persisted as a
    /// primary key — ADR 0003).
    ///
    /// - Mismatch: rollback CAS (guarded by `find_by_checksum` empty so
    ///   shared blobs are not corrupted), append `ChecksumMismatch` to
    ///   `StreamId::repository(repo_id)`, return `Conflict`. **No
    ///   Artifact row is minted** (mint-after-verify).
    /// - Match: mint Artifact, append `ArtifactIngested` and
    ///   `ChecksumVerified { algorithm: Sha512, … }` in the same
    ///   `commit_transition` batch on `StreamId::artifact(artifact_id)`
    ///   — atomic with the mint.
    #[allow(clippy::too_many_arguments)]
    async fn ingest_verified_sha512(
        &self,
        repository_id: Uuid,
        coords: ArtifactCoords,
        content_type: String,
        actor: ApiActor,
        payload_metadata: serde_json::Value,
        upstream_value: String,
        // Best-effort upstream publish timestamp;
        // threaded onto Artifact.upstream_published_at by ingest_inner.
        upstream_published_at: Option<DateTime<Utc>>,
        // Serving mapping's opt-in flag; consumed by
        // ingest_inner's quarantine-anchor resolution.
        trust_upstream_publish_time: bool,
        // Forwarded onto the synthesised `IngestRequest`; see
        // [`Self::ingest_verified`] for what a claim is and why it cannot
        // be written after this call returns.
        claimed_edges: &[ContentReferenceClaim],
        stream: Box<dyn AsyncRead + Send + Unpin>,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        // Wrap the input stream so SHA-512 is computed incrementally as
        // bytes flow through the wrapper into `storage.put`. The
        // digest handle survives the boxing (the hasher state lives in
        // an `Arc<Mutex<Sha512>>` shared between wrapper and handle);
        // `ingest_inner` finalises the handle post-put to recover the
        // SHA-512 hex without buffering bytes anywhere.
        let wrapped = Sha512HashingRead::new(stream);
        let handle = wrapped.digest_handle();
        let stream: Box<dyn AsyncRead + Send + Unpin> = Box::new(wrapped);

        // The SHA-512 verification arm does NOT use `declared_sha256` —
        // the storage CAS hash (SHA-256) is not the verification target.
        // `declared_sha256: None` lets the SHA-256 short-circuit logic
        // in `ingest_inner` stay inert; the SHA-512 comparison lives on
        // its own branch keyed off `verification.sha512_handle.is_some()`.
        let req = IngestRequest {
            repository_id,
            coords: coords.clone(),
            content_type,
            // SHA-512 verified-ingest path (npm SRI); no seed-import
            // anchor override applies here.
            quarantine_anchor_override: None,
            actor: actor.clone(),
            legacy_sha1: None,
            legacy_md5: None,
            declared_sha256: None,
            payload_metadata,
            claimed_edges: claimed_edges.to_vec(),
        };

        self.ingest_with_verification(
            req,
            stream,
            handler,
            Some(VerificationContext {
                algorithm: HashAlgorithm::Sha512,
                upstream_value,
                sha512_handle: Some(handle),
                sha1_handle: None,
            }),
            upstream_published_at,
            trust_upstream_publish_time,
        )
        .await
    }

    /// Sha1 transfer-verification *floor* path (ADR 0033 — the Maven
    /// `.sha1` sidecar, the only universally-available protocol-native
    /// digest on Maven Central). The SHA-1 sibling of
    /// [`Self::ingest_verified_sha512`]: the stream is wrapped in
    /// [`Sha1HashingRead`]; the wrapper's [`Sha1DigestHandle`] is threaded
    /// through `ingest_with_verification` and into `ingest_inner`, which
    /// finalises it post-`storage.put` and compares the resulting hex to
    /// `upstream_value`. The CAS hash remains SHA-256 — SHA-1 is
    /// verification-only state at the boundary, **never** a content-address
    /// (ADR 0003 / ADR 0033). SHA-1 is collision-broken; this floor catches
    /// transport corruption + casual tampering, with TLS (system trust +
    /// `HORT_EXTRA_CA_BUNDLE`) as the real transport-integrity control.
    ///
    /// - Mismatch: rollback CAS (guarded by `find_by_checksum` empty so
    ///   shared blobs are not corrupted), append `ChecksumMismatch` to
    ///   `StreamId::repository(repo_id)`, return `Conflict`. **No
    ///   Artifact row is minted** (mint-after-verify).
    /// - Match: mint Artifact, append `ArtifactIngested` and
    ///   `ChecksumVerified { algorithm: Sha1, … }` in the same
    ///   `commit_transition` batch on `StreamId::artifact(artifact_id)`
    ///   — atomic with the mint.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip(self, payload_metadata, stream, handler))]
    async fn ingest_verified_sha1(
        &self,
        repository_id: Uuid,
        coords: ArtifactCoords,
        content_type: String,
        actor: ApiActor,
        payload_metadata: serde_json::Value,
        upstream_value: String,
        // Best-effort upstream publish timestamp;
        // threaded onto Artifact.upstream_published_at by ingest_inner.
        upstream_published_at: Option<DateTime<Utc>>,
        // Serving mapping's opt-in flag; consumed by
        // ingest_inner's quarantine-anchor resolution.
        trust_upstream_publish_time: bool,
        // Forwarded onto the synthesised `IngestRequest`; see
        // [`Self::ingest_verified`] for what a claim is and why it cannot
        // be written after this call returns.
        claimed_edges: &[ContentReferenceClaim],
        stream: Box<dyn AsyncRead + Send + Unpin>,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        // Audit signal (design §8/§12): record that this artifact's
        // transfer was verified against the *weaker* SHA-1 floor — the
        // format-forced acceptance ADR 0033 documents. `info!`, never
        // `err`: the floor verification is a normal, expected path, not an
        // error condition. A mismatch still surfaces as the Conflict +
        // `ChecksumMismatch` audit event below; this log is the
        // floor-was-used breadcrumb.
        tracing::info!(
            repository_id = %repository_id,
            name = %coords.name,
            version = ?coords.version,
            "verifying upstream transfer against the SHA-1 floor (ADR 0033)"
        );

        // Wrap the input stream so SHA-1 is computed incrementally as
        // bytes flow through the wrapper into `storage.put`. The digest
        // handle survives the boxing (the hasher state lives in an
        // `Arc<Mutex<Sha1>>` shared between wrapper and handle);
        // `ingest_inner` finalises the handle post-put to recover the
        // SHA-1 hex without buffering bytes anywhere. Mirrors the SHA-512
        // path exactly.
        let wrapped = Sha1HashingRead::new(stream);
        let handle = wrapped.digest_handle();
        let stream: Box<dyn AsyncRead + Send + Unpin> = Box::new(wrapped);

        // The SHA-1 verification arm does NOT use `declared_sha256` — the
        // storage CAS hash (SHA-256) is not the verification target.
        // `declared_sha256: None` lets the SHA-256 short-circuit logic in
        // `ingest_inner` stay inert; the SHA-1 comparison lives on its own
        // branch keyed off `verification.sha1_handle.is_some()`.
        let req = IngestRequest {
            repository_id,
            coords: coords.clone(),
            content_type,
            // SHA-1 floor verified-ingest path (Maven pull-through); no
            // seed-import anchor override applies here.
            quarantine_anchor_override: None,
            actor: actor.clone(),
            legacy_sha1: None,
            legacy_md5: None,
            declared_sha256: None,
            payload_metadata,
            claimed_edges: claimed_edges.to_vec(),
        };

        self.ingest_with_verification(
            req,
            stream,
            handler,
            Some(VerificationContext {
                algorithm: HashAlgorithm::Sha1,
                upstream_value,
                sha512_handle: None,
                sha1_handle: Some(handle),
            }),
            upstream_published_at,
            trust_upstream_publish_time,
        )
        .await
    }

    /// Internal shim that runs `ingest_inner` with the
    /// [`VerificationContext`] threaded through so `ingest_inner` can
    /// inject `ChecksumVerified` into the same `commit_transition`
    /// batch as `ArtifactIngested` — atomic with the
    /// mint. The artifact_id and computed_value are
    /// filled in inline by `ingest_inner` once the row is minted; the
    /// caller supplies only the static parts (algorithm + upstream
    /// value).
    async fn ingest_with_verification(
        &self,
        request: IngestRequest,
        stream: Box<dyn AsyncRead + Send + Unpin>,
        handler: &dyn FormatHandler,
        verification: Option<VerificationContext>,
        // Best-effort upstream publish timestamp; the
        // verified-ingest call sites that constructed `IngestRequest`
        // pass the value extracted from `VerifiedIngestRequest` here.
        // `ingest_inner` writes it onto `Artifact.upstream_published_at`
        // before `commit_transition`, unconditionally and audit-only.
        // Whether it also becomes a candidate in the quarantine-anchor
        // minimum is gated on the per-upstream opt-in flag below.
        upstream_published_at: Option<DateTime<Utc>>,
        // Serving `RepositoryUpstreamMapping`'s
        // `trust_upstream_publish_time` flag. Threaded into
        // `ingest_inner`, which admits `upstream_published_at` into the
        // quarantine-anchor derivation only when it is `true`. Direct
        // uploads pass `false`; pull-through paths pass the mapping's
        // value.
        trust_upstream_publish_time: bool,
    ) -> AppResult<IngestOutcome> {
        let IngestRequest {
            repository_id,
            coords,
            content_type,
            // The verified-ingest paths (OCI direct upload, pull-through
            // for OCI/npm/cargo/pypi) never set the seed-import anchor
            // override — they construct `IngestRequest` with this field
            // hard-coded to `None`. `ingest_inner` ignores the field;
            // only the `register_by_hash` consumer below threads it
            // through to stamp the seed-import quarantine event.
            quarantine_anchor_override: _,
            actor,
            legacy_sha1,
            legacy_md5,
            declared_sha256,
            payload_metadata,
            claimed_edges,
        } = request;
        let format = coords.format.to_string();

        // Curation gate (mirror of `ingest_direct`).
        let rules = self
            .curation_rules
            .list_for_repo(repository_id)
            .await
            .map_err(AppError::Domain)?;
        match evaluate_curation(&coords, &rules) {
            CurationOutcome::Allow => {
                emit_policy_evaluation(
                    policy_decision_point::CURATION,
                    PolicyEvaluationResult::Pass,
                );
            }
            CurationOutcome::Warn { rule_name, reason } => {
                tracing::warn!(
                    rule = %rule_name,
                    reason = %reason,
                    format = %format,
                    name = %coords.name,
                    "curation rule warned at verified ingest"
                );
                emit_policy_evaluation(
                    policy_decision_point::CURATION,
                    PolicyEvaluationResult::Warn,
                );
                emit_policy_violations(
                    policy_decision_point::CURATION,
                    &[hort_domain::events::PolicyViolation {
                        rule: "curation-warn".to_string(),
                        severity: hort_domain::entities::scan_policy::SeverityThreshold::Low,
                        message: reason,
                        details: serde_json::Value::Null,
                    }],
                );
            }
            CurationOutcome::Block {
                rule_name,
                rule_id,
                reason,
            } => {
                tracing::info!(
                    rule = %rule_name,
                    %rule_id,
                    reason = %reason,
                    format = %format,
                    name = %coords.name,
                    "curation rule blocked verified ingest"
                );
                emit_policy_evaluation(
                    policy_decision_point::CURATION,
                    PolicyEvaluationResult::Block,
                );
                return Err(AppError::Domain(DomainError::CurationBlocked {
                    rule_name,
                    rule_id,
                    reason,
                }));
            }
        }

        // Verified ingest does not run the handler's
        // `metadata_strategy()` dispatch: it passes `Inline` and the
        // original payload, and the split it still gets is the
        // cap-driven one in `resolve_metadata_decision` — whose
        // `Inline` arm spills whatever will not fit an event. So the
        // declared inline threshold (npm's, say) is not consulted here
        // and the event cap is the inline budget instead. That is a
        // choice about where bytes live and nothing a reader can
        // observe: `ArtifactUseCase::load_full_metadata` follows a
        // `metadata_blob` reference transparently.
        //
        // The *cap* is a different matter and is NOT skipped —
        // `Self::ingest_verified` enforces it before this call, because
        // it bounds a field this path writes and the admission decision
        // cannot be left to the strategy dispatch this path declines to
        // run. A verified caller's payload is usually a two-field
        // derived object or `Value::Null`, but PyPI's hosted
        // publication harvests its payload from the upload's multipart
        // fields, so "verified flows carry compact metadata" is not a
        // premise the cap may rest on.
        let metadata_decision = MetadataDecision::Inline(payload_metadata.clone());
        let had_payload_metadata = !matches!(payload_metadata, serde_json::Value::Null);

        // A CASCADE-INTERNAL leaf-ingest tags its payload_metadata with
        // `cascade_internal: true` so `ingest_inner` skips the depth-0 seed
        // hook (its parent's depth-carrying child row already walks this
        // artifact). Absent / non-leaf / seed ingests leave it unset →
        // `false` → the seed hook fires as before.
        let suppress_cascade_seed = payload_metadata
            .get("cascade_internal")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        // Preserve the audit identity (`coords`, `actor`) for the
        // mismatch-emission path, which runs AFTER `ingest_inner`
        // returns. The algorithm + upstream_value + computed_value
        // come back as typed fields on `InnerIngestError::VerificationMismatch`
        // (we do not parse the inner Conflict
        // message string to recover them). The audit identity still
        // has to be captured pre-call because `coords` and `actor`
        // are moved into `ingest_inner` below.
        let mismatch_audit = verification
            .as_ref()
            .map(|_| (coords.clone(), actor.clone()));

        let verified_metric_target = verification
            .as_ref()
            .map(|_| UpstreamChecksumResult::Verified);
        let result = self
            .ingest_inner(
                repository_id,
                coords,
                stream,
                content_type,
                actor,
                format.clone(),
                legacy_sha1,
                legacy_md5,
                declared_sha256,
                &claimed_edges,
                metadata_decision,
                had_payload_metadata,
                handler,
                verification,
                upstream_published_at,
                trust_upstream_publish_time,
                suppress_cascade_seed,
            )
            .await;

        // Emit hort_ingest_total on every exit path — the OCI uploads tests
        // assert this fires for both success and failure. Mirror the
        // shape used by ingest_direct.
        let emit_ingest_total = |result_label: &str, repo_key: Option<&str>| {
            metrics::counter!(
                "hort_ingest_total",
                labels::FORMAT => format.clone(),
                labels::REPOSITORY => self.repo_label(repo_key),
                labels::RESULT => result_label.to_string(),
            )
            .increment(1);
        };

        match result {
            Ok(((artifact, was_duplicate, repo_key, ingested_event_id), claimed_edges_written)) => {
                let result_label = if was_duplicate {
                    IngestResult::Duplicate.as_str()
                } else {
                    IngestResult::Success.as_str()
                };
                emit_ingest_total(result_label, Some(&repo_key));
                if verified_metric_target.is_some() {
                    emit_upstream_checksum(&format, UpstreamChecksumResult::Verified);
                }
                Ok(IngestOutcome {
                    artifact,
                    ingested_event_id,
                    claimed_edges_written,
                })
            }
            Err(boxed) => {
                let (inner_err, repo_key, preclassified) = *boxed;
                // Verification mismatch emission. A substring
                // discriminator (`msg.contains("computed=")` against
                // the inner `Conflict` message) is deliberately avoided
                // in favour of this typed-enum
                // dispatch: `InnerIngestError::VerificationMismatch`
                // carries algorithm/upstream/computed as first-class
                // fields, and `Other` is everything else (path
                // conflict, storage failure, domain error, curation
                // block, …). Audit-emission is now a type-driven
                // decision, no longer coupled to the wording of the
                // inner Conflict string.
                match inner_err {
                    InnerIngestError::VerificationMismatch {
                        algorithm,
                        upstream_value,
                        computed_value,
                        source,
                    } => {
                        // `source` is the original
                        // `AppError::Domain(Conflict(...))` so
                        // `classify_ingest_error` and the wire-response
                        // shape see the same value as before this
                        // refactor.
                        let ingest_result = preclassified
                            .as_ref()
                            .copied()
                            .unwrap_or_else(|| classify_ingest_error(&source));
                        emit_ingest_total(ingest_result.as_str(), repo_key.as_deref());
                        emit_upstream_checksum(&format, UpstreamChecksumResult::Mismatch);

                        // The audit identity (`coords` + `actor`) was
                        // captured pre-call because `ingest_inner`
                        // consumes `coords` and `actor` by value. The
                        // verification-mismatch arm by definition sees
                        // a non-`None` `verification`, so
                        // `mismatch_audit` is `Some` here — we expect
                        // the pair to be present. If it is somehow
                        // `None` (defensive), skip audit emission and
                        // log; do NOT panic.
                        if let Some((mismatch_coords, mismatch_actor)) = mismatch_audit {
                            let evt = ChecksumMismatch {
                                repository_id,
                                coords: mismatch_coords,
                                format: format.clone(),
                                algorithm,
                                upstream_value: upstream_value.clone(),
                                computed_value,
                            };
                            if let Err(append_err) = self
                                .append_repository_event(
                                    repository_id,
                                    DomainEvent::ChecksumMismatch(evt),
                                    Actor::Api(mismatch_actor),
                                )
                                .await
                            {
                                tracing::warn!(
                                    error = %append_err,
                                    repo_id = %repository_id,
                                    format = %format,
                                    "failed to append ChecksumMismatch to repository stream"
                                );
                            }
                            // `upstream_value` is on the ChecksumMismatch
                            // event for audit; the warn line carries the
                            // labels needed to grep across stream-store and
                            // tracing. NEVER `artifact_id` — none was
                            // minted (mint-after-verify).
                            tracing::warn!(
                                repo_id = %repository_id,
                                format = %format,
                                algorithm = ?algorithm,
                                upstream_value = %upstream_value,
                                "verified ingest rejected: checksum mismatch"
                            );
                        } else {
                            tracing::warn!(
                                repo_id = %repository_id,
                                format = %format,
                                "VerificationMismatch returned without captured audit identity; \
                                 skipping ChecksumMismatch emission"
                            );
                        }
                        Err(source)
                    }
                    InnerIngestError::Other(err) => {
                        let ingest_result = preclassified
                            .as_ref()
                            .copied()
                            .unwrap_or_else(|| classify_ingest_error(&err));
                        emit_ingest_total(ingest_result.as_str(), repo_key.as_deref());
                        Err(err)
                    }
                }
            }
        }
    }

    /// Roll back a freshly-written CAS blob whose verification target
    /// disagreed with the computed hash, but **only if no other
    /// artifact row references the hash**. Shared by the
    /// `declared_sha256` mismatch arm and the
    /// SHA-512 verification arm — both arms have the same
    /// rollback semantics from `crates/hort-domain/src/ports/storage.rs`
    /// lines 55-64: deleting a shared blob would corrupt the
    /// referencing row, so the `find_by_checksum` empty-set guard is
    /// load-bearing.
    ///
    /// Lookup-failure path: a transient `find_by_checksum` error means
    /// we cannot prove the blob is unreferenced, so the rollback is
    /// skipped conservatively (fail-*safe* — never delete a possibly
    /// shared blob). Delete-failure path: same best-effort handling —
    /// the hash is logged and the write is left in place.
    ///
    /// Either skip leaves a content-addressed blob unreferenced. There
    /// is **no orphan reaper**: `CasScrubUseCase` is integrity-only
    /// (re-hash + `Alert`-by-default) and never deletes/reclaims a
    /// blob. The blob accumulates *harmlessly* — content-addressing
    /// means it can never collide with or corrupt a future write, and a
    /// later organic re-upload of the same bytes dedupes straight onto
    /// it. So this is a bounded storage-reclamation residual, not a
    /// correctness, deletion, or divergence risk.
    ///
    /// **Accepted residual.** This
    /// row-less orphan — a `put` that succeeded but whose artifact row /
    /// `content_references` row was never committed — is *not* reclaimed
    /// by storage-GC: `PurgeUseCase::process_expired`
    /// walks expired **artifact rows** and decrements their
    /// `content_references`, so a blob with no row is never enumerated.
    /// A bounded reaper was considered and rejected — it would need a
    /// full-storage walk cross-referenced against `content_references`
    /// plus an age grace-period to avoid racing an in-flight ingest's
    /// not-yet-committed blob (a TOCTOU delete hazard), which is not
    /// justified by a residual that is rare (rollback-delete failure
    /// only), bounded by the failure rate, and collision-free by
    /// construction. The growth bound + operator guidance live in
    /// `docs/architecture/explanation/cas-storage.md` §"Orphaned
    /// content".
    ///
    /// `context_label` carries the originating arm's name into the
    /// `warn!` log line so an operator can grep "which verification
    /// arm tripped this rollback?" without correlating across spans.
    async fn rollback_unreferenced_cas(&self, hash: &ContentHash, context_label: &str) {
        let shared = match self.artifacts.find_by_checksum(hash).await {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(e) => {
                tracing::warn!(
                    %hash,
                    err = ?e,
                    context = %context_label,
                    "find_by_checksum failed during verification rollback; \
                     skipping delete (fail-safe: blob may be shared). \
                     Unreferenced blob accumulates harmlessly; accepted \
                     bounded residual, no reaper"
                );
                true
            }
        };
        if !shared {
            if let Err(e) = self.storage.delete(hash).await {
                tracing::warn!(
                    %hash,
                    err = ?e,
                    context = %context_label,
                    "cas rollback failed on verification mismatch; \
                     unreferenced blob accumulates harmlessly; accepted \
                     bounded residual, no reaper"
                );
            }
        }
    }

    /// Append a single event to a repository-aggregate stream
    /// (verification audit-event helper).
    // pub(crate) for the audit-stream-uncapped regression test
    pub(crate) async fn append_repository_event(
        &self,
        repository_id: Uuid,
        event: DomainEvent,
        actor: Actor,
    ) -> AppResult<()> {
        // Repository streams are long-lived aggregates that accumulate
        // audit events forever. The workspace-wide `STREAM_EVENT_CAP`
        // is calibrated for *artifact* streams (finite lifecycle, ~5–10
        // events). Capping the audit stream silently drops
        // `ChecksumMismatch` events past that cap — exactly when an
        // audit trail matters most (sustained tampering = many events).
        // The "auditors run … get zero rows by design" invariant
        // requires uncapped emission on the repository aggregate.
        //
        // Issue #88: this unbounded stream must NOT derive its append
        // version from `read_unpaired_append_version`'s capped forward-scan —
        // past the cap (exactly the "sustained tampering"
        // case above) that read returns a STALE position and every
        // subsequent append fails `Conflict` deterministically and
        // permanently (the #87-class bug, on this stream instead of the
        // per-user one). This append protects no decision made from the
        // stream's content (a generic single-event audit append), so it
        // uses `ExpectedVersion::Any` + bounded conflict-retry instead —
        // no client-side expected-version read at all.
        let stream_id = StreamId::repository(repository_id);
        let correlation_id = Uuid::new_v4();
        append_any_with_conflict_retry(
            &*self.events,
            EVENT_APPEND_RETRY_ATTEMPTS,
            event_append_backoff,
            || AppendEvents {
                stream_id: stream_id.clone(),
                expected_version: ExpectedVersion::Any,
                events: vec![EventToAppend {
                    event_id: Uuid::new_v4(),
                    event: event.clone(),
                }],
                correlation_id,
                causation_id: None,
                actor: actor.clone(),
            },
        )
        .await
        .map_err(AppError::Domain)?;
        Ok(())
    }

    /// Steps 1-2: the repository exists, and the request may write into it.
    /// The single site of two independent refusals, run by every
    /// `IngestUseCase` entry point that creates an artifact, and run BEFORE
    /// `storage.put` so a refused request cannot create a CAS orphan. The
    /// repo is needed both for the `repository` metric label and for
    /// downstream quarantine emission.
    ///
    /// One creator of an `artifacts` row runs no part of it:
    /// `ProvenanceOrchestration::commit_referrer_manifest` builds a referrer
    /// manifest's row against the lifecycle port and holds no
    /// `FormatHandler`. It needs no check, because it writes only beside an
    /// artifact that already exists, into that artifact's repository: it
    /// adds no artifact to a repository that did not already hold one, and
    /// the three creators checked here decide which repositories those are.
    /// A creator that chooses its own repository has no such premise and
    /// belongs behind this check.
    ///
    /// - **Consistency** — `coords.format` is the repository's format: the
    ///   coordinates describe this repository. A caller that stamps them
    ///   from the resolved repository satisfies it by construction; one
    ///   that takes the format from elsewhere (seed import takes it from
    ///   the operator's input) is held to the repository by it.
    /// - **Admission** — `handler` declares the repository's format, as its
    ///   own `format_key` or one of its `alias_formats`: a protocol writes
    ///   only into a repository its handler serves. This cannot be read off
    ///   the coordinates, because a caller stamping them from the
    ///   repository copies the very value it would be compared against. So
    ///   a repository whose format no shipped handler declares — `bower`,
    ///   `conda`, `generic` — acquires no artifact, and a PyPI handler
    ///   cannot write into an npm repository.
    ///
    /// Consistency is checked first: coordinates that do not describe the
    /// repository are the caller's defect whichever handler it passed.
    async fn verify_repository_and_format(
        &self,
        repository_id: Uuid,
        coords: &ArtifactCoords,
        handler: &dyn FormatHandler,
    ) -> Result<Repository, IngestInnerError> {
        let repo = self
            .repositories
            .find_by_id(repository_id)
            .await
            .map_err(|e| (InnerIngestError::Other(AppError::Domain(e)), None, None))?;

        let refusal = if coords.format != repo.format {
            Some(format!(
                "format mismatch: repository {} is {}, coords declare {}",
                repo.key, repo.format, coords.format
            ))
        } else if !handler_declares_format(handler, &repo.format) {
            Some(format!(
                "format mismatch: repository {} is {}, which the {} handler does not serve",
                repo.key,
                repo.format,
                handler.format_key()
            ))
        } else {
            None
        };
        if let Some(message) = refusal {
            return Err(Box::new((
                InnerIngestError::Other(AppError::Domain(DomainError::Validation(message))),
                Some(repo.key.clone()),
                None,
            )));
        }

        Ok(repo)
    }

    /// Build the success tuple for a same-path dedup hit — the **single
    /// construction site** of a deduplicated `ingest_inner` success, and
    /// the reason a dedup hit can no longer report a verification it did
    /// not perform.
    ///
    /// A dedup hit returns `Ok` to a caller that declared an
    /// upstream-published checksum, and `ingest_with_verification` ticks
    /// `hort_upstream_checksum_total{result=verified}` on that `Ok`. ADR
    /// 0006 admits no operator opt-out and no "already verified once, by
    /// someone else" clause: the bytes in CAS were verified against
    /// whatever digest the FIRST ingest declared, which says nothing about
    /// the algorithm or value THIS request declared. So the comparison
    /// runs here, on the dedup path, before the success exists.
    ///
    /// It is free. Both arms read a digest the `Sha512HashingRead` /
    /// `Sha1HashingRead` wrapper already accumulated while `storage.put`
    /// drained the request's own stream — `finalize()` plus a hex encode,
    /// no CAS read and no second pass over the bytes. The `put_hash` the
    /// arms take for their rollback guard is `existing.sha256_checksum`,
    /// which on a hit is by definition the hash just computed; the guard
    /// (`find_by_checksum`) therefore finds the existing row and skips the
    /// delete, so a refusal here never removes the blob a live row is
    /// serving.
    ///
    /// Calling this from a point where the stream has NOT been drained
    /// compares against the digest of the empty input and refuses a
    /// legitimate ingest — loudly, and fail-closed. That asymmetry is
    /// deliberate: the hazard a dedup short-circuit creates is a *success*
    /// that compared nothing, and routing every such success through here
    /// makes that unreachable.
    async fn dedup_ok(
        &self,
        existing: Artifact,
        repo_key: &str,
        verification: Option<&VerificationContext>,
    ) -> Result<IngestInnerOk, IngestInnerError> {
        let stored_hash = existing.sha256_checksum.clone();
        self.verify_sha512_upstream(verification, &stored_hash, repo_key)
            .await?;
        self.verify_sha1_upstream(verification, &stored_hash, repo_key)
            .await?;
        Ok((existing, true, repo_key.to_string(), Uuid::new_v4()))
    }

    /// Step 3: look up any existing artifact at the same logical path
    /// BEFORE writing bytes. When the caller supplies `declared_sha256`,
    /// this short-circuits both the dedup and conflict decisions with zero
    /// storage I/O — and, critically, a conflict decision no longer
    /// requires uploading the content first (the most common source of
    /// avoidable orphans). When the caller supplies no declared hash, the
    /// existing post-put comparison in [`Self::put_and_check_post_dedup`]
    /// still runs as before. See
    /// `docs/architecture/explanation/cas-storage.md` §"Orphaned content".
    ///
    /// Returns `ControlFlow::Break` with `ingest_inner`'s full success
    /// tuple on a declared-hash dedup hit, `ControlFlow::Continue` with the
    /// looked-up (possibly `None`) existing artifact otherwise.
    ///
    /// Nothing has been read at this point, so a request that ALSO
    /// declared a handle-bearing upstream digest (SHA-512 / SHA-1) cannot
    /// have it compared here: the handle has seen zero bytes, and
    /// finalising it would yield the digest of the EMPTY input rather than
    /// of the stored content. Such a request therefore does not get the
    /// short-circuit — it falls through to the normal path, which drains
    /// the stream and reaches the comparison in
    /// [`Self::put_and_check_post_dedup`]. The declared SHA-256 needs no
    /// such treatment: the hit *is* `existing.sha256_checksum ==
    /// declared`, and that stored value is the CAS hash of the stored
    /// bytes, so the comparison this request asked for has been performed
    /// against the bytes it asked about.
    async fn find_existing_and_check_declared_dedup(
        &self,
        repository_id: Uuid,
        coords: &ArtifactCoords,
        declared_sha256: Option<&ContentHash>,
        verification: Option<&VerificationContext>,
        repo_key: &str,
    ) -> Result<ControlFlow<IngestInnerOk, Option<Artifact>>, IngestInnerError> {
        let existing = self
            .artifacts
            .find_by_path(repository_id, &coords.path)
            .await
            .map_err(|e| {
                (
                    InnerIngestError::Other(AppError::Domain(e)),
                    Some(repo_key.to_string()),
                    None,
                )
            })?;

        if let (Some(existing), Some(declared)) = (existing.as_ref(), declared_sha256) {
            if existing.sha256_checksum == *declared {
                if verification.is_some_and(VerificationContext::has_pending_upstream_digest) {
                    // An upstream digest is declared and uncomparable
                    // here. Decline the short-circuit rather than return a
                    // success that claims it: the fall-through pays one
                    // `storage.put` of bytes the request is already
                    // streaming, and the comparison then runs for free.
                    return Ok(ControlFlow::Continue(Some(existing.clone())));
                }
                let early_ok = self
                    .dedup_ok(existing.clone(), repo_key, verification)
                    .await?;
                tracing::debug!(
                    artifact_id = %existing.id,
                    "deduplicated via declared hash"
                );
                return Ok(ControlFlow::Break(early_ok));
            }
            return Err(Box::new((
                InnerIngestError::Other(AppError::Domain(DomainError::Conflict(format!(
                    "path {} already exists with different content (existing={}, declared={})",
                    coords.path, existing.sha256_checksum, declared
                )))),
                Some(repo_key.to_string()),
                None,
            )));
        }

        Ok(ControlFlow::Continue(existing))
    }

    /// Step 4: store content — CAS computes hash + size. Wrap the storage
    /// error explicitly so metric classification can distinguish storage
    /// failures from domain errors.
    ///
    /// Step 5: post-put duplicate check by path — reached when the caller
    /// supplied no `declared_sha256`, when `declared_sha256` was set but
    /// [`Self::find_existing_and_check_declared_dedup`] found no existing
    /// row to compare against, and when that function declined to claim a
    /// hit because an upstream-published digest was still uncompared.
    ///
    /// The dedup hit is claimed through [`Self::dedup_ok`], which runs the
    /// request's upstream comparison: `storage.put` above has drained the
    /// stream through the `Sha512HashingRead` / `Sha1HashingRead` wrapper,
    /// so the digest already exists and the comparison costs one
    /// `finalize()` — the dedup hit still performs no CAS read.
    ///
    /// Returns `ControlFlow::Break` with `ingest_inner`'s full success
    /// tuple on a post-put dedup hit, `ControlFlow::Continue` with the
    /// `PutResult` otherwise.
    async fn put_and_check_post_dedup(
        &self,
        stream: Box<dyn AsyncRead + Send + Unpin>,
        existing: Option<Artifact>,
        coords_path: &str,
        verification: Option<&VerificationContext>,
        repo_key: &str,
    ) -> Result<ControlFlow<IngestInnerOk, PutResult>, IngestInnerError> {
        let put_result = self.storage.put(stream).await.map_err(|e| {
            (
                InnerIngestError::Other(AppError::Storage(e.to_string())),
                Some(repo_key.to_string()),
                None,
            )
        })?;

        if let Some(existing) = existing {
            if existing.sha256_checksum == put_result.hash {
                // Log the dedup AFTER the comparison clears: a refused
                // hit is not a deduplication, and a log line that says it
                // was would be the same false claim in the trace that
                // this path no longer makes in its return value.
                let artifact_id = existing.id;
                let early_ok = self.dedup_ok(existing, repo_key, verification).await?;
                tracing::debug!(artifact_id = %artifact_id, "deduplicated");
                return Ok(ControlFlow::Break(early_ok));
            }
            return Err(Box::new((
                InnerIngestError::Other(AppError::Domain(DomainError::Conflict(format!(
                    "path {} already exists with different content (existing={}, new={})",
                    coords_path, existing.sha256_checksum, put_result.hash
                )))),
                Some(repo_key.to_string()),
                None,
            )));
        }

        Ok(ControlFlow::Continue(put_result))
    }

    /// Step 5a: fresh-insert path — verify the caller-declared hash matches
    /// the hash just computed while streaming to CAS. `declared_sha256` is
    /// a client-side integrity contract — the OCI monolithic PUT, PUT
    /// finalize, and manifest-digest PUT all depend on this check
    /// returning `Conflict` on mismatch.
    ///
    /// On mismatch: roll back the freshly-written CAS blob via
    /// `StoragePort::delete` ONLY IF no other artifact row references the
    /// hash. The dedup guard uses `ArtifactRepository::find_by_checksum`; a
    /// hit means the hash is shared with another repository (cross-mount,
    /// organic re-upload) and deleting would corrupt the referencing row.
    /// Rollback failures (backend I/O, port lookup error) log `warn!` and
    /// continue — the uncommitted blob is left unreferenced. No orphan
    /// reaper exists (`CasScrubUseCase` is integrity-only, never deletes);
    /// a content-addressed blob is collision-free so this accumulates
    /// harmlessly. This row-less orphan is an accepted bounded residual:
    /// storage-GC walks expired artifact rows and does NOT reclaim a blob
    /// with no row; a reaper was considered and rejected — see
    /// `rollback_unreferenced_cas` docs.
    ///
    /// Typed-variant dispatch on mismatch: the outer
    /// `ingest_with_verification` peels `VerificationMismatch` to decide
    /// whether to emit `ChecksumMismatch` to the repository audit stream. A
    /// string discriminator like `msg.contains("computed=")` would
    /// silently disable audit emission on any reword of the inner Conflict
    /// message. The `source` field is preserved verbatim so wire-response
    /// shape, metric labels, and `classify_ingest_error` taxonomy do not
    /// change.
    async fn verify_declared_sha256(
        &self,
        declared_sha256: Option<&ContentHash>,
        put_hash: &ContentHash,
        repo_key: &str,
    ) -> Result<(), IngestInnerError> {
        let Some(declared) = declared_sha256 else {
            return Ok(());
        };
        if *declared == *put_hash {
            return Ok(());
        }
        self.rollback_unreferenced_cas(put_hash, "declared_sha256 mismatch")
            .await;
        let source = AppError::Domain(DomainError::Conflict(format!(
            "declared sha256 does not match computed hash (declared={declared}, computed={put_hash})",
        )));
        Err(Box::new((
            InnerIngestError::VerificationMismatch {
                algorithm: HashAlgorithm::Sha256,
                upstream_value: declared.to_string(),
                computed_value: put_hash.to_string(),
                source,
            },
            Some(repo_key.to_string()),
            Some(IngestResult::DeclaredHashMismatch),
        )))
    }

    /// Step 5b: SHA-512 verification arm. Reached only for the npm SRI
    /// path; SHA-256 verification piggybacks on the `declared_sha256`
    /// machinery in [`Self::verify_declared_sha256`]. Finalising the
    /// digest handle here also resets the shared hasher (see
    /// `Sha512DigestHandle::finalize` docstring), so the value is returned
    /// for reuse when constructing `ChecksumVerified` further down. See
    /// [`Self::verify_declared_sha256`] for the mismatch/rollback
    /// rationale, which this arm mirrors.
    async fn verify_sha512_upstream(
        &self,
        verification: Option<&VerificationContext>,
        put_hash: &ContentHash,
        repo_key: &str,
    ) -> Result<Option<String>, IngestInnerError> {
        let Some(VerificationContext {
            sha512_handle: Some(handle),
            upstream_value,
            ..
        }) = verification
        else {
            return Ok(None);
        };
        let computed = lower_hex(&handle.finalize());
        if computed == *upstream_value {
            return Ok(Some(computed));
        }
        self.rollback_unreferenced_cas(put_hash, "sha512 upstream mismatch")
            .await;
        let source = AppError::Domain(DomainError::Conflict(format!(
            "upstream sha512 does not match computed hash \
             (upstream={upstream_value}, computed={computed})"
        )));
        Err(Box::new((
            InnerIngestError::VerificationMismatch {
                algorithm: HashAlgorithm::Sha512,
                upstream_value: upstream_value.clone(),
                computed_value: computed.clone(),
                source,
            },
            Some(repo_key.to_string()),
            Some(IngestResult::DeclaredHashMismatch),
        )))
    }

    /// Step 5c: SHA-1 transfer-verification *floor* arm (ADR 0033 — the
    /// Maven `.sha1` sidecar). The SHA-1 sibling of
    /// [`Self::verify_sha512_upstream`]; reached only for the
    /// `UpstreamPublished(Sha1)` path. The CAS key remains SHA-256 — SHA-1
    /// is the transfer comparison only, never a content-address.
    /// Finalising the handle resets the shared hasher (see
    /// `Sha1DigestHandle::finalize`), so the value is returned for reuse
    /// when constructing `ChecksumVerified`. At most one of
    /// `sha512_handle` / `sha1_handle` is `Some`, so the two arms are
    /// mutually exclusive.
    async fn verify_sha1_upstream(
        &self,
        verification: Option<&VerificationContext>,
        put_hash: &ContentHash,
        repo_key: &str,
    ) -> Result<Option<String>, IngestInnerError> {
        let Some(VerificationContext {
            sha1_handle: Some(handle),
            upstream_value,
            ..
        }) = verification
        else {
            return Ok(None);
        };
        let computed = lower_hex(&handle.finalize());
        if computed == *upstream_value {
            return Ok(Some(computed));
        }
        self.rollback_unreferenced_cas(put_hash, "sha1 upstream mismatch")
            .await;
        let source = AppError::Domain(DomainError::Conflict(format!(
            "upstream sha1 does not match computed hash \
             (upstream={upstream_value}, computed={computed})"
        )));
        Err(Box::new((
            InnerIngestError::VerificationMismatch {
                algorithm: HashAlgorithm::Sha1,
                upstream_value: upstream_value.clone(),
                computed_value: computed.clone(),
                source,
            },
            Some(repo_key.to_string()),
            Some(IngestResult::DeclaredHashMismatch),
        )))
    }

    /// Resolve the deferred metadata decision into the `(inline
    /// metadata, blob reference, strategy label)` triple the
    /// `ArtifactIngested` event and its projection row carry. The
    /// blob's `storage.put` happens HERE — AFTER both dedup returns in
    /// [`Self::find_existing_and_check_declared_dedup`] /
    /// [`Self::put_and_check_post_dedup`] — so a duplicate re-publish never
    /// orphans a fresh CAS object. See `MetadataDecision` docstring.
    ///
    /// `candidate` builds the event that *would* be appended for a
    /// given `(metadata, metadata_blob)` pair, and the caller builds
    /// the real one with the same closure — so the question asked here
    /// ("does this fit in an event?") is asked of the event that is
    /// actually committed, from one struct literal. That is what makes
    /// an inline outcome *imply* "fits in an event": the budget the
    /// outer dispatch applied bounds the payload, the cap bounds the
    /// whole envelope, and the difference is the event's own fields —
    /// which only the event knows.
    ///
    /// Whatever does not fit goes to CAS, and that is invisible to
    /// every reader: `ArtifactUseCase::load_full_metadata` follows a
    /// `metadata_blob` reference transparently, so this is a choice
    /// about where bytes live and never about which fields a client
    /// sees.
    async fn resolve_metadata_decision(
        &self,
        metadata_decision: MetadataDecision,
        repo_key: &str,
        handler: &dyn FormatHandler,
        candidate: &(dyn Fn(&serde_json::Value, Option<&ContentHash>) -> DomainEvent + Sync),
    ) -> Result<(serde_json::Value, Option<ContentHash>, &'static str), IngestInnerError> {
        match metadata_decision {
            // A `Value::Null` payload cannot be what pushes an envelope
            // past the cap, and there would be nothing to spill if it
            // were: the fit question only arises where there are
            // payload bytes to answer it with.
            MetadataDecision::Inline(value) if value.is_null() => {
                Ok((value, None, values::STRATEGY_INLINE))
            }
            MetadataDecision::Inline(value) if candidate(&value, None).fits_storage_cap() => {
                Ok((value, None, values::STRATEGY_INLINE))
            }
            MetadataDecision::Inline(value) => {
                // Inside the handler's inline budget and still over the
                // cap, so the event's own fields are what tip it. Spill
                // rather than refuse — the alternative is a publish that
                // fails after the content is already in CAS, which is
                // what this path did for every payload in the band
                // between the budget and the cap.
                //
                // Serialising here rather than carrying the bytes down
                // from the outer dispatch keeps the cost on this arm
                // alone: it is reached only when a payload lands within
                // one event's worth of fields of the cap. `to_string`
                // rather than `serde_json::to_vec` because a `Value`
                // always renders — both emit the same compact JSON, and
                // the infallible one leaves no error arm here that no
                // input can reach.
                let bytes = value.to_string().into_bytes();
                let summary = handler.extract_metadata_summary(&value);
                self.spill_metadata(bytes, summary, repo_key, candidate)
                    .await
            }
            MetadataDecision::Pending { bytes, summary } => {
                self.spill_metadata(bytes, summary, repo_key, candidate)
                    .await
            }
        }
    }

    /// Write the full payload to CAS and decide what rides the event
    /// beside the reference.
    ///
    /// The summary is **not** a special case: it is another payload that
    /// may not fit, decided by the same question against the same
    /// candidate event. A summary over the cap used to make the whole
    /// ingest fail — npm's summary is a per-version block's
    /// `dependencies` / `devDependencies` / `peerDependencies` maps, and
    /// a package with a few thousand entries exceeds 64 KB on its own —
    /// and trimming it is not available: its key list is what an
    /// installer needs to resolve a tree without the full packument, so
    /// serving less makes every version look dependency-free to a
    /// fresh, non-lockfile install.
    ///
    /// So when it does not fit, nothing but the reference rides the
    /// event. That costs the read path one CAS round-trip and costs a
    /// reader nothing at all: `load_full_metadata` returns the same
    /// fields either way, and that is the only guarantee the summary
    /// ever carried.
    async fn spill_metadata(
        &self,
        bytes: Vec<u8>,
        summary: serde_json::Value,
        repo_key: &str,
        candidate: &(dyn Fn(&serde_json::Value, Option<&ContentHash>) -> DomainEvent + Sync),
    ) -> Result<(serde_json::Value, Option<ContentHash>, &'static str), IngestInnerError> {
        let put_result = self
            .storage
            .put(Box::new(std::io::Cursor::new(bytes)))
            .await
            .map_err(|e| {
                (
                    InnerIngestError::Other(AppError::Storage(e.to_string())),
                    Some(repo_key.to_string()),
                    None,
                )
            })?;
        let hash = put_result.hash;
        let inline = if candidate(&summary, Some(&hash)).fits_storage_cap() {
            summary
        } else {
            serde_json::Value::Null
        };
        Ok((inline, Some(hash), values::STRATEGY_HASH_REFERENCE))
    }

    /// Resolve the `ScanPolicy` governing this ingest and the decisions
    /// derived from it: whether a scan runs and its `ScanRequested`
    /// event, the provenance mode/gate, whether the resolved policy is the
    /// hardcoded default, and the effective quarantine-window duration. A
    /// repo-scoped or global operator policy wins; no operator policy
    /// means the hardcoded `DefaultPolicy` applies. Captured in one place
    /// so the appended `ScanRequested` event and the post-commit
    /// `enqueue_scan` / quarantine decision all see the same policy
    /// snapshot (no race where the policy is archived in between).
    ///
    /// Policy-lookup failure is non-fatal: log + treat as "no policy
    /// applies". The artifact still ingests; an operator can manually
    /// rescan once the projection is back. Aborting the ingest on a
    /// projection-read failure would make scanning a hard dependency of
    /// ingest, which the design explicitly avoids.
    ///
    /// Scan resolution: a matched operator policy decides via its own
    /// `scan_backends` (an empty list = scanning waived by the operator);
    /// with no operator policy the hardcoded `DefaultPolicy` applies
    /// (`["trivy"]`), so out-of-the-box deployments scan with Trivy.
    /// Mirrors the already-correct resolution in
    /// `ScanOrchestrationUseCase`.
    ///
    /// Provenance gate mirrors ADR 0027: enqueue iff `mode != Off` AND a
    /// registered verifier `applies_to(format)` — gating on `mode != Off`
    /// alone would enqueue a no-op for every non-OCI ingest under the
    /// default `VerifyIfPresent` (Tier-1 cosign applies only to `"oci"`);
    /// the `provenance_capable_formats` set carries exactly the formats
    /// some registered port can act on, and the gate auto-activates when a
    /// Tier-2 verifier later registers (no migration). An absent policy
    /// resolves to the `ProvenanceMode` default (`VerifyIfPresent`).
    ///
    /// Quarantine-by-default (ADR 0007): the matched
    /// `ScanPolicy.quarantine_duration_secs` is the single source of truth
    /// for the observation-window length; with NO matched policy,
    /// [`DefaultPolicy::quarantine_duration_secs`] (24h) fires. `Some(0)`
    /// on an operator policy is the explicit **permissive** opt-out and is
    /// honoured verbatim — it does NOT fall back to the default. The
    /// `.map(...).unwrap_or_else(default)` shape below is what ensures
    /// `Some(0)` on an operator policy stays at 0 — only an *absent*
    /// policy falls through to the Default.
    async fn resolve_scan_and_provenance_decision(
        &self,
        repository_id: Uuid,
        artifact_id: Uuid,
        scan_enqueue_format: &str,
    ) -> ScanProvenanceDecision {
        let matched_policy: Option<ScanPolicyProjection> =
            resolve_active_policy_for_repo(&*self.policy_projections, repository_id)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(
                        artifact_id = %artifact_id,
                        repository_id = %repository_id,
                        error = %e,
                        "ingest: policy_projections.list_active failed; \
                         skipping scan auto-enqueue (artifact still ingests)",
                    );
                    None
                });

        let scan_will_run = match matched_policy.as_ref() {
            Some(p) => !p.scan_backends.is_empty(),
            None => !DefaultPolicy::block_on_critical_default_backends().is_empty(),
        };
        // `scanner` is informational on the event payload; the actual
        // backends resolve at orchestration time from the resolved
        // policy's `scan_backends`. Use the operator policy name, or
        // "default" when the hardcoded `DefaultPolicy` drove the scan, so
        // a reader of the event log can correlate the request.
        let scan_requested_event = scan_will_run.then(|| EventToAppend {
            event_id: Uuid::new_v4(),
            event: DomainEvent::ScanRequested(ScanRequested {
                artifact_id,
                scanner: matched_policy
                    .as_ref()
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| "default".to_string()),
            }),
        });

        let provenance_mode = matched_policy
            .as_ref()
            .map(|p| p.provenance_mode)
            .unwrap_or_default();
        let provenance_will_run = provenance_mode != ProvenanceMode::Off
            && self
                .provenance_capable_formats
                .contains(scan_enqueue_format);

        let policy_source_is_default = matched_policy.is_none();
        let effective_duration_secs: i64 = matched_policy
            .as_ref()
            .map(|p| p.quarantine_duration_secs)
            .unwrap_or_else(DefaultPolicy::quarantine_duration_secs);

        ScanProvenanceDecision {
            scan_requested_event,
            scan_will_run,
            provenance_mode,
            provenance_will_run,
            policy_source_is_default,
            effective_duration_secs,
        }
    }

    /// Step 6: quarantine decision — resolved BEFORE the first commit so
    /// `ArtifactIngested` + `ScanRequested` (+ provenance-gate enqueue) +
    /// `ArtifactQuarantined` land in ONE atomic transition (issue #90,
    /// TOCTOU fix). This used to be a SEPARATE commit made after the
    /// ingest transition had already landed; a scan/provenance-verify
    /// worker could pick up the just-enqueued job in the gap between the
    /// two commits and observe an anchor-less, `None`-status artifact that
    /// was actually seconds away from being quarantined — the no-strand
    /// crash-gap guarantee `commit_transition_with_enqueues` gives the
    /// enqueues now also covers this transition, since it rides the same
    /// append. Mutates `artifact` in place (via `Artifact::quarantine`)
    /// and pushes `ArtifactQuarantined` onto `events` when it fires;
    /// returns `None` in permissive mode (`effective_duration_secs == 0`
    /// on an operator policy) — the artifact stays in `None`, downloadable,
    /// per `Artifact::is_downloadable`.
    ///
    /// Referenced-tree descendant zero-window carve-out. A SCOPED
    /// carve-out of ADR 0007, NOT a reversal, and **conditional on
    /// inherited trust**: it applies to an artifact that is already a
    /// `content_references` **target** of some other, already-ingested
    /// artifact — a child manifest (`kind = "oci_index_member"`), a
    /// referrer's subject (`kind = "oci_subject"`), or a config/layer
    /// blob (`kind = "oci_config"` / `"oci_layer"`) — **of which at least
    /// one referencing parent is itself `Released`**. A descendant whose
    /// parents are all still held keeps the full window: on a cold pull
    /// parent and constituents are minted seconds apart against the same
    /// advisory data, so there is no earlier trusted assessment for the
    /// descendant's own scan to be fresher than.
    ///
    /// The topology half lives in
    /// [`crate::use_cases::referenced_descendant::is_referenced_tree_descendant`]
    /// — see that module for why the self-referential kinds are
    /// excluded. The parents' statuses are I/O, so the whole condition is
    /// resolved by
    /// [`crate::use_cases::referenced_descendant::resolve_released_parent_trust_fail_safe`],
    /// which the shared mint assembly calls on behalf of both minting
    /// paths: the two cannot drift, and both lookups degrade toward the
    /// FULL window on error. That lookup does NOT depend on this
    /// ingest's OWN `content_references` rows — those are resolved
    /// further down and committed by the transition itself, so nothing
    /// this ingest claims is visible to it. It only ever matches rows
    /// written by OTHER, already-ingested artifacts.
    ///
    /// Resolves the quarantine-window anchor (`quarantine_window_start`)
    /// as the MINIMUM of the applicable age sources (ADR 0054), through
    /// [`crate::use_cases::quarantine_anchor_assembly::derive_mint_anchor`]
    /// — the one place a mint's evidence is assembled, which
    /// `register_by_hash_inner` also calls and which is what makes the
    /// two minting paths derive identically. Every source is a "the world
    /// has already had this long to look" argument, so the honest
    /// composition is the earliest deadline any applicable rule would set
    /// on its own; see `hort_domain::policy::quarantine_anchor` for the
    /// full rationale, including why the descendant carve-out composes
    /// rather than overrides. The sources, and what this function
    /// contributes to each:
    ///
    /// - The ingest instant, unconditional — so a missing or unreadable
    ///   source degrades to a FULL window, never a shorter one.
    /// - The live content-level age evidence: the earliest moment hort
    ///   observed these bytes in ANY of its own repositories. An
    ///   observation hort generates itself, so it needs no operator
    ///   opt-in — an upstream claim can be backdated, an observation
    ///   cannot.
    /// - The upstream publish hint, but ONLY when the serving
    ///   `RepositoryUpstreamMapping` — THIS repository's own mapping — has
    ///   `trust_upstream_publish_time` enabled. The opt-in is a
    ///   per-mapping trust statement and does not transit repositories:
    ///   passing `None` when the flag is off is the whole of that rule,
    ///   because the derivation has no other channel for an upstream
    ///   assertion. An unfiltered minimum over every repository's claims
    ///   would let a repository proxying an untrusted mirror shorten the
    ///   window of one proxying the genuine upstream — the ADR 0016
    ///   cross-opt-in collapse pattern, in the weakening direction.
    /// - The referenced-tree-descendant carve-out's `ingested_at -
    ///   effective_duration`, i.e. a window that is already over —
    ///   contributed only when a referencing parent is `Released`, so
    ///   what the descendant skips is a wait on exposure the parent's
    ///   release already stood for. The RELEASE PREDICATE is completely
    ///   unchanged (`Artifact::release` still requires its own
    ///   `ScanSucceeded`/`ScanWaived` authority — ADR 0007's two
    ///   impossible failure modes stay impossible); this only removes the
    ///   *timer* wait, so the descendant's own clean scan trips the
    ///   existing event-driven fast-path release in
    ///   `QuarantineUseCase::record_scan_result`.
    ///
    /// Invariant: store the **anchor**, never a precomputed deadline. The
    /// release sweep and the proxy-503 read path compute the deadline live
    /// via `effective_quarantine_deadline(anchor, duration)`, so a later
    /// policy edit of `quarantineDuration` takes effect on the existing
    /// artifact's window without a backfill migration.
    ///
    /// That invariant is about what reaches the *store*, and it leaves the
    /// in-memory row this returns free to carry the derived value: the
    /// transient `quarantine_deadline` / `provenance_hold_indefinite` pair
    /// is stamped through the shared
    /// [`resolve_transient_hold`] — the same expression the read-path
    /// hydration uses — so the artifact handed back to a caller that renders
    /// a `503` reports the real remaining window instead of that caller's
    /// "deadline unknown" fallback. Neither field is a column (both are
    /// `#[serde(skip)]`, and the artifact UPSERT does not name them), so
    /// setting them before `commit_transition` persists nothing.
    #[allow(clippy::too_many_arguments)]
    async fn decide_and_apply_quarantine(
        &self,
        artifact: &mut Artifact,
        now: DateTime<Utc>,
        effective_duration_secs: i64,
        provenance_mode: ProvenanceMode,
        repository_id: Uuid,
        trust_upstream_publish_time: bool,
        upstream_published_at: Option<DateTime<Utc>>,
        events: &mut Vec<EventToAppend>,
        repo_key: &str,
    ) -> Result<Option<DerivedAnchor>, IngestInnerError> {
        if effective_duration_secs <= 0 {
            return Ok(None);
        }

        let derived = derive_mint_anchor(
            &*self.artifacts,
            &*self.content_references,
            MintEvidence {
                minted_at: now,
                window_secs: effective_duration_secs,
                // `ingest_inner` never carries the seed-import override
                // (the request field is destructured away above and
                // threaded to `register_by_hash` instead).
                explicit_override: None,
                trusted_upstream_published_at: trust_upstream_publish_time
                    .then_some(upstream_published_at)
                    .flatten(),
                repository_id,
                artifact_id: artifact.id,
                sha256: &artifact.sha256_checksum,
            },
        )
        .await;
        let anchor = derived.anchor();

        let quarantine_event = artifact.quarantine(anchor).map_err(|e| {
            (
                InnerIngestError::Other(AppError::Domain(e)),
                Some(repo_key.to_string()),
                None,
            )
        })?;
        events.push(EventToAppend::new(DomainEvent::ArtifactQuarantined(
            quarantine_event,
        )));
        self.stamp_transient_hold(artifact, anchor, effective_duration_secs, provenance_mode)
            .await;

        Ok(Some(derived))
    }

    /// Fill in the transient, non-persisted hold pair on a row this ingest
    /// has just quarantined, from the anchor and duration already in hand.
    ///
    /// Shared by both mint paths ([`Self::decide_and_apply_quarantine`] and
    /// [`Self::register_by_hash_inner`]) and delegating to the same
    /// [`resolve_transient_hold`] the read-path hydration uses, so one
    /// artifact cannot be described by two different remaining windows
    /// depending on which leg of a pull-through returned it.
    ///
    /// Costs no policy resolution — the caller already resolved the window
    /// in order to decide the quarantine. The bounded clearance-stream read
    /// behind `provenance_hold_indefinite` fires only for a
    /// `provenance_mode: Required` repo whose freshly-derived deadline is
    /// already in the past (an inherited anchor older than the window, or
    /// the referenced-tree-descendant carve-out), which is exactly the state
    /// where advertising a retry schedule would be a lie.
    ///
    /// **Infallible, and deliberately so.** A failed clearance read degrades
    /// to "the computed deadline is the whole story" — the field's own
    /// documented safe default — and the ingest continues. Propagating here
    /// would make a transient event-store read a reason for an otherwise
    /// complete ingest to fail, which is the posture every other
    /// non-essential read on this path already declines to take (the
    /// age-evidence read, the descendant lookup, and the policy resolution
    /// all warn and continue). The deadline itself needs no I/O and is
    /// always computed.
    async fn stamp_transient_hold(
        &self,
        artifact: &mut Artifact,
        anchor: DateTime<Utc>,
        effective_duration_secs: i64,
        provenance_mode: ProvenanceMode,
    ) {
        let duration = chrono::Duration::seconds(effective_duration_secs);
        let hold = resolve_transient_hold(
            artifact.id,
            anchor,
            duration,
            provenance_mode,
            Some(&*self.events),
        )
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(
                artifact_id = %artifact.id,
                error = %e,
                "provenance-clearance read failed while stamping the quarantine hold; \
                 advertising the computed deadline (artifact still registers)"
            );
            TransientHold {
                deadline: effective_quarantine_deadline(anchor, duration),
                hold_indefinite: false,
            }
        });
        artifact.quarantine_deadline = Some(hold.deadline);
        artifact.provenance_hold_indefinite = hold.hold_indefinite;
    }

    /// The refcount edges this ingest's artifact claims: its own content
    /// (`primary_content`); when the metadata strategy split the payload into
    /// CAS, the metadata blob (`metadata_blob`); and whatever the caller
    /// declared in [`IngestRequest::claimed_edges`] — the foreign bytes only
    /// the caller can know this artifact claims (an OCI manifest's subject,
    /// config, layers, an index's children).
    ///
    /// Built for — not written by — the artifact's own transition. A
    /// `content_references` row is a **claim on bytes**: the storage GC
    /// deletes a CAS blob exactly when no row targets its hash. So a missing
    /// row does not postpone collection, it brings it forward. The artifact
    /// counts zero against its own content, and because CAS deduplicates, a
    /// released sibling carrying the same bytes drives the observed count to
    /// zero and authorises the delete — leaving a live, servable artifact
    /// pointing at bytes that are gone.
    ///
    /// These edges therefore ride `commit_transition_with_enqueues`, which
    /// commits them in the same transaction as the events, the artifact row,
    /// its metadata and its job-queue rows, or commits nothing at all. A
    /// failed edge fails the ingest: the upload is retriable, an edgeless
    /// committed artifact is not.
    fn ingest_edges(
        artifact: &Artifact,
        repository_id: Uuid,
        metadata_blob: Option<ContentHash>,
        claimed: &[ContentReferenceClaim],
        recorded_at: DateTime<Utc>,
    ) -> Vec<ContentReference> {
        let edge = |target_content_hash: ContentHash, kind: &str| ContentReference {
            source_artifact_id: artifact.id,
            target_content_hash,
            kind: kind.to_string(),
            metadata: serde_json::Value::Object(serde_json::Map::new()),
            repository_id,
            recorded_at,
        };
        let mut edges = vec![edge(artifact.sha256_checksum.clone(), "primary_content")];
        if let Some(blob_hash) = metadata_blob {
            edges.push(edge(blob_hash, "metadata_blob"));
        }
        // The caller's claims last and resolved against the row just minted:
        // the artifact's own bookkeeping is derived here and cannot be
        // overridden by a caller, and a claim that happens to name the same
        // `(target, kind)` as a sibling is an upsert at the adapter rather
        // than a duplicate-key failure.
        edges.extend(
            claimed
                .iter()
                .map(|c| c.resolve(artifact.id, repository_id, recorded_at)),
        );
        edges
    }

    /// PEP 658 wheel-metadata extraction hook.
    ///
    /// Re-read the just-stored content from CAS, hand it to
    /// `FormatHandler::extract_wheel_metadata_bytes`, and on a
    /// `Some(bytes)` return: stream the bytes into CAS via
    /// `StoragePort::put` and build the `kind = "wheel_metadata"` edge that
    /// links them back to the parent wheel. Returns the edge and the METADATA
    /// byte count (for the log the caller emits once the edge is durable), or
    /// `None` when PEP 658 does not apply to this artifact.
    ///
    /// **Runs before the artifact's transition commits, and returns the edge
    /// instead of writing it.** Nothing here needs the artifact to be
    /// persisted: the primary `storage.put` has already happened, so the
    /// wheel's bytes are in CAS, and the extraction is otherwise a pure
    /// handler call plus a CAS write. The edge is a claim on bytes against
    /// the storage GC, so it belongs in the transaction that creates the
    /// artifact claiming them, exactly like `primary_content` — see
    /// [`Self::ingest_edges`]. Writing it afterwards left the one case where
    /// the edge insert failed with a durable wheel and an `Err` to the
    /// caller: an artifact serving bytes it did not count.
    ///
    /// The re-read from CAS is unavoidable: the upstream `storage.put`
    /// consumed the inbound stream, and the existing
    /// `prefetch-dependencies` task handler establishes the same
    /// precedent (read the just-ingested bytes back from CAS by
    /// `artifact.sha256_checksum`). It is, however, **spilled rather
    /// than buffered** — see the read site below for why holding the
    /// wheel in memory is not an option a bound can be put on.
    ///
    /// **Path-gated** — only `.whl`-suffixed paths invoke the trait
    /// method. Sdists, non-PyPI artifacts, and any other path skip the
    /// re-read entirely (the default `extract_wheel_metadata_bytes`
    /// returns `Ok(None)` anyway, so the only thing avoided is the CAS
    /// round-trip cost). This matches the PyPI handler's own first-line
    /// `.whl` short-circuit and keeps non-wheel ingests paying zero new
    /// I/O.
    ///
    /// **No new domain event.** The metadata blob is a *derived
    /// projection* of the wheel content — re-derivable on demand from
    /// `ArtifactIngested` + `content_references`; the event stream
    /// deliberately stays lean.
    ///
    /// **Failure semantics:**
    /// - `Ok(None)` (sdist / corrupt wheel / no METADATA member) → no edge;
    ///   the wheel ingest proceeds and PEP 658 simply does not apply for
    ///   this artifact.
    /// - `Err(DomainError::Validation(_))` (oversized METADATA per the
    ///   extractor's 1 MiB cap) → `warn!` + tick
    ///   `hort_ingest_total{result="wheel_metadata_extract_failed"}`.
    ///   Non-fatal — the wheel ingest stays successful, with no edge.
    /// - `Err(_)` (infrastructure-class) → propagate, and the ingest fails
    ///   before anything is committed. Same shape for a CAS `storage.put`
    ///   failure on the METADATA bytes.
    ///
    /// A METADATA `put` that lands and is then followed by a failure leaves
    /// bytes in CAS that nothing references — exactly the posture every
    /// failed ingest already has, because the primary content's own
    /// `storage.put` likewise precedes the commit. Nothing reclaims such
    /// bytes today: the CAS scrubber checks integrity, and the storage GC
    /// walks artifacts rather than the object store. Deferring the METADATA
    /// `put` to after the commit would avoid the orphan at the cost of
    /// putting the edge back outside the transaction, which is the whole
    /// hazard being closed — so the orphan is the deliberate side the
    /// trade-off falls on.
    #[allow(clippy::too_many_arguments)]
    async fn extract_wheel_metadata_edge(
        &self,
        coords: &ArtifactCoords,
        handler: &dyn FormatHandler,
        artifact: &Artifact,
        repository_id: Uuid,
        repo_key: &str,
        format: &str,
        recorded_at: DateTime<Utc>,
    ) -> Result<Option<(ContentReference, usize)>, IngestInnerError> {
        if !coords.path.ends_with(".whl") {
            return Ok(None);
        }

        // Re-read the just-ingested content, spilled to a temporary file
        // rather than buffered. The 1 MiB cap on METADATA is enforced
        // *inside* `extract_wheel_metadata_bytes` on the ZIP entry's
        // header, and it is a cap on the member — not on the wheel the
        // member sits in.
        //
        // Nothing caps the wheel. There is no per-format ingest size
        // ceiling anywhere in this use case or in `FormatHandler`: the
        // only size bound on the artifact's own bytes is the inbound
        // `DefaultBodyLimit` on each publish route, which does not exist
        // on the pull-through path at all. So a buffer here would be
        // sized by whatever an upstream chose to serve, and a `Vec` of
        // that size cannot be given an honest bound either — a ceiling
        // low enough to protect the process would silently stop
        // advertising PEP 658 metadata for exactly the large wheels whose
        // whole-wheel download it exists to avoid.
        //
        // A spill makes the question moot: memory is the copy buffer, and
        // the ZIP central directory then decides how much of the file is
        // read back (the member, not the archive). Reading the stream to
        // EOF is also what keeps ADR 0003's read-verification in play —
        // `StoragePort::get` compares the delivered bytes against the
        // hash they are stored under, and only at EOF.
        let read_result = match self.storage.get(&artifact.sha256_checksum).await {
            Ok(mut stream) => crate::seekable_spill::spill_to_seekable(&mut *stream)
                .await
                .map_err(|e| {
                    DomainError::Invariant(format!(
                        "wheel-metadata extract: CAS re-read stream failed: {e}"
                    ))
                }),
            Err(e) => Err(e),
        };
        match read_result {
            Ok(wheel) => {
                let extract = handler
                    .extract_wheel_metadata_bytes(coords, PayloadAccess::ReadSeek(Box::new(wheel)));
                match extract {
                    Ok(Some(metadata_bytes)) => {
                        let metadata_len = metadata_bytes.len();
                        // CAS-write the METADATA bytes (idempotent on
                        // identical content per `StoragePort::put`
                        // contract).
                        let metadata_hash = match self
                            .storage
                            .put(Box::new(std::io::Cursor::new(metadata_bytes)))
                            .await
                        {
                            Ok(put_result) => put_result.hash,
                            Err(e) => {
                                return Err(Box::new((
                                    InnerIngestError::Other(AppError::Storage(e.to_string())),
                                    Some(repo_key.to_string()),
                                    None,
                                )));
                            }
                        };
                        // The link back to the parent wheel. Handed to the
                        // caller rather than written here, so it commits
                        // with the artifact that claims those bytes.
                        Ok(Some((
                            ContentReference {
                                source_artifact_id: artifact.id,
                                target_content_hash: metadata_hash,
                                kind: "wheel_metadata".to_string(),
                                metadata: serde_json::Value::Object(serde_json::Map::new()),
                                repository_id,
                                recorded_at,
                            },
                            metadata_len,
                        )))
                    }
                    Ok(None) => {
                        // Sdist / corrupt wheel / no METADATA member — no
                        // edge. The wheel ingest proceeds; PEP 658 is
                        // simply not advertised for this artifact.
                        Ok(None)
                    }
                    Err(DomainError::Validation(reason)) => {
                        tracing::warn!(
                            artifact_id = %artifact.id,
                            repository_id = %repository_id,
                            reason = %reason,
                            "wheel_metadata extract failed (validation); \
                             PEP 658 advertisement unavailable for this wheel"
                        );
                        metrics::counter!(
                            "hort_ingest_total",
                            labels::FORMAT => format.to_string(),
                            labels::REPOSITORY => self.repo_label(Some(repo_key)),
                            labels::RESULT => IngestResult::WheelMetadataExtractFailed.as_str(),
                        )
                        .increment(1);
                        Ok(None)
                    }
                    Err(e) => Err(Box::new((
                        InnerIngestError::Other(AppError::Domain(e)),
                        Some(repo_key.to_string()),
                        None,
                    ))),
                }
            }
            Err(e) => {
                // Infrastructure-class CAS read failure — propagate. The
                // wheel-metadata extraction pipeline could not run, and
                // nothing has been committed, so the ingest fails whole
                // and the client retries.
                Err(Box::new((
                    InnerIngestError::Other(AppError::Domain(e)),
                    Some(repo_key.to_string()),
                    None,
                )))
            }
        }
    }

    /// Post-commit group-membership hook.
    ///
    /// Runs AFTER `ArtifactIngested` has landed. Crucially, the
    /// `ArtifactLifecyclePort::commit_transition` in `ingest_inner` and
    /// the `ArtifactGroupUseCase::add_member` call here are TWO separate
    /// transactions. `add_member` itself now retries a losing
    /// member-append conflict against the refreshed group state (bounded),
    /// so an ordinary concurrent-membership race resolves inside this call
    /// and never reaches the warn branch below. The warn branch is the
    /// CRASH-WINDOW backstop: if the process dies between the two
    /// transactions, or the retry budget is genuinely exhausted, the
    /// artifact is already persisted-and-valid and just unlinked from its
    /// group. We log `warn!` and return `Ok` from `ingest` (the ingest
    /// itself succeeded). The group-reconcile sweep remains the healing
    /// path for that crash window — it replays `ArtifactIngested` events
    /// and re-runs `classify_group_member` at rest.
    ///
    /// Do NOT try to merge the two transactions or compensate on failure.
    /// Cross-aggregate atomicity is not worth the coupling cost.
    #[allow(clippy::too_many_arguments)]
    async fn link_group_membership(
        &self,
        handler: &dyn FormatHandler,
        coords: &ArtifactCoords,
        repository_id: Uuid,
        artifact: &Artifact,
        actor_for_group: ApiActor,
        correlation_id: Uuid,
        artifact_ingested_event_id: Uuid,
        repo_key: &str,
        format: &str,
    ) {
        let Some(membership) = handler.classify_group_member(coords, &coords.path) else {
            return;
        };
        let group_result = self
            .group_use_case
            .add_member(
                repository_id,
                membership.group_coords.clone(),
                membership.role.clone(),
                artifact.id,
                membership.is_primary,
                Actor::Api(actor_for_group),
                correlation_id,
                Some(artifact_ingested_event_id),
                Some(repo_key),
                format,
            )
            .await;
        match group_result {
            Ok(()) => tracing::info!(
                artifact_id = %artifact.id,
                group_coords_name = %membership.group_coords.name,
                role = %membership.role,
                "group membership committed post-ingest"
            ),
            Err(e) => tracing::warn!(
                artifact_id = %artifact.id,
                error = %e,
                "group membership commit failed; artifact ingested but unlinked"
            ),
        }
    }

    /// Quarantine observability. The transition itself already landed
    /// atomically with `ArtifactIngested` (+ `ScanRequested` /
    /// provenance-gate enqueue) in the single commit in `ingest_inner` —
    /// see [`Self::decide_and_apply_quarantine`] (issue #90). Only the
    /// logs/metrics fire here, gated on whether that decision actually
    /// quarantined (`Some`).
    ///
    /// The default-policy fire gets a distinct `policy_source` tag so
    /// operators can dashboard "how many repos still have no ScanPolicy
    /// and are leaning on the default 24h window" — the field is
    /// `policy_source`, NOT `source`; the `source` axis is reserved for
    /// the *anchor-source* distinction (`ingest` vs `upstream` under
    /// `trust_upstream_publish_time`).
    ///
    /// The `anchor_source` debug line fires whenever a source OTHER than
    /// the ingest instant won the minimum — rare per-artifact but
    /// high-volume on busy upstreams, so it stays at `debug!`; the
    /// policy-source `info!` lines above already carry the resolved
    /// `anchor` for the default observability dashboard. The axis reports
    /// which source WON the minimum, not merely which one was applicable —
    /// with a minimum, several can apply at once and only one decides.
    /// `upstream_clamp_fired` is reported independently, because a claimed
    /// publish time after the ingest instant is an operator signal about
    /// the upstream whether or not the clamped value went on to win.
    #[allow(clippy::too_many_arguments)]
    fn log_quarantine_observability(
        &self,
        quarantine_fired: Option<DerivedAnchor>,
        artifact_id: Uuid,
        repository_id: Uuid,
        effective_duration_secs: i64,
        policy_source_is_default: bool,
        now: DateTime<Utc>,
        upstream_published_at: Option<DateTime<Utc>>,
        format: String,
        repo_key: &str,
    ) {
        let Some(derived) = quarantine_fired else {
            return;
        };
        let DerivedAnchor {
            source: anchor_source,
            upstream_clamp_fired,
            ..
        } = derived;
        let anchor = derived.anchor();

        if policy_source_is_default {
            tracing::info!(
                %artifact_id,
                %repository_id,
                window_duration_secs = effective_duration_secs,
                anchor = %anchor,
                policy_source = "default_policy",
                "quarantine triggered on ingest (default policy)"
            );
        } else {
            tracing::info!(
                %artifact_id,
                anchor = %anchor,
                window_duration_secs = effective_duration_secs,
                "quarantine triggered on ingest"
            );
        }

        match anchor_source {
            AnchorSource::Mint | AnchorSource::Override => {}
            AnchorSource::FirstSeen => tracing::debug!(
                %artifact_id,
                %repository_id,
                ingested_at = %now,
                chosen_anchor = %anchor,
                anchor_source = "content_first_seen",
                "quarantine anchor resolved via hort's own earlier observation of this \
                 content (release still requires this artifact's own \
                 ScanSucceeded/ScanWaived)"
            ),
            AnchorSource::TrustedUpstreamPublish => tracing::debug!(
                %artifact_id,
                %repository_id,
                upstream_published_at = ?upstream_published_at,
                ingested_at = %now,
                chosen_anchor = %anchor,
                clamp_fired = upstream_clamp_fired,
                anchor_source = "upstream_published",
                "quarantine anchor resolved via upstream publish time \
                 (trust_upstream_publish_time opt-in)"
            ),
            // The referenced-tree-descendant zero-window fire. The
            // release predicate is untouched — this only records that the
            // *window*, not the *release authority*, collapsed.
            AnchorSource::ReferencedDescendant => tracing::debug!(
                %artifact_id,
                %repository_id,
                ingested_at = %now,
                chosen_anchor = %anchor,
                window_duration_secs = effective_duration_secs,
                anchor_source = "referenced_descendant",
                "quarantine window collapsed to zero: artifact is a content_references \
                 target of an already-ingested manifest/index with at least one RELEASED \
                 referencing parent, whose trust it inherits (scoped ADR 0007 carve-out; \
                 release still requires this artifact's own ScanSucceeded/ScanWaived)"
            ),
        }

        // A future-dated upstream claim is worth surfacing on its own
        // axis: it says the upstream's clock or its metadata is wrong,
        // regardless of which source ended up anchoring the window.
        if upstream_clamp_fired {
            tracing::debug!(
                %artifact_id,
                %repository_id,
                upstream_published_at = ?upstream_published_at,
                ingested_at = %now,
                "trusted upstream publish time claimed an instant after ingest and was \
                 clamped; it cannot extend this artifact's quarantine into the future"
            );
        }

        metrics::counter!(
            "hort_quarantine_triggered_total",
            labels::FORMAT => format,
            labels::REPOSITORY => self.repo_label(Some(repo_key)),
        )
        .increment(1);
    }

    /// Whether the artifact stored at `path` is the document a
    /// `prefetch-dependencies` walk would read — the format's own
    /// answer, through
    /// [`VersionDiscovery::path_carries_dependency_specs`].
    ///
    /// **A format that does not declare the capability group answers
    /// "no" structurally.** `version_discovery()` is `None` for oci,
    /// helm, rpm, debian and generic, which means there is no
    /// `extract_dependency_specs` for a walk to call at all: a root job
    /// over such an artifact has no reachable outcome, so the `is_some`
    /// arm here is the gate rather than a convenience. Apply-time
    /// linting already refuses the `transitive_deps` trigger on such a
    /// format, which makes this the second layer and not the first —
    /// but a projection written before that rule existed, or any path
    /// to a policy that does not transit gitops apply, reaches here
    /// instead.
    ///
    /// Per-format knowledge — which stored suffix carries declarations
    /// — stays behind the port in `hort-formats` (ADR 0008). This
    /// function reads an answer and spells no suffix of its own; the
    /// media type is deliberately not consulted, because a stored
    /// `Content-Type` is a copy of an inbound adapter's presentation
    /// default and a read decision must not move when a MIME type is
    /// adjusted.
    fn artifact_carries_dependency_specs(handler: &dyn FormatHandler, path: &str) -> bool {
        handler
            .version_discovery()
            .is_some_and(|vd| vd.path_carries_dependency_specs(path))
    }

    /// Transitive prefetch cascade enqueue hook. Fires per-ingest when the
    /// repository's `prefetch_policy.triggers` contained `TransitiveDeps`
    /// (`prefetch_transitive_deps_triggered`, precomputed by the caller
    /// before `repo.format` is moved into `ArtifactMetadata`); enqueues a
    /// root `prefetch-dependencies` job that the worker dispatches to
    /// `PrefetchDependenciesHandler` to walk the just-ingested artifact's
    /// manifest, resolve declared runtime deps, and seed the cascade.
    ///
    /// The trigger absence (the default `PrefetchPolicy`) is the absence
    /// of the enqueue — operators opt in per-repo. Best-effort: enqueue
    /// failure logs `warn!` and the ingest's success path is unaffected
    /// (the cascade is eventually-consistent — the next pull re-triggers).
    /// Mirrors the shape of the `content_references_insert` and
    /// group-membership post-hooks (warn-and-continue, runs strictly after
    /// `commit_transition` so a failed commit does not leak a cascade
    /// enqueue).
    ///
    /// `suppress_cascade_seed` is set by a CASCADE-INTERNAL `prefetch`
    /// leaf-ingest (trigger_source "prefetch"): the artifact it just
    /// ingested is already covered by its parent walk's depth-carrying
    /// child `prefetch-dependencies` row, so firing this depth-0 seed hook
    /// would double-walk it AND reset the cascade depth to 0 (defeating
    /// the transitive_depth / max_descendants caps). Seeds (client pulls,
    /// self-service ROOT leaves) leave it `false` so the hook fires as
    /// before.
    ///
    /// `artifact_carries_dependency_specs` is the format's own answer to
    /// "is this artifact the document the walk would read", precomputed
    /// by the caller via [`Self::artifact_carries_dependency_specs`] for
    /// the same reason `prefetch_transitive_deps_triggered` is: the
    /// handler is borrowed by the caller, and the enqueue reaches for no
    /// port of its own.
    ///
    /// `producer` names the entry point for the log line only — the two
    /// producers of a cascade root (`ingest_inner` and
    /// `register_by_hash_inner`) share every decision this method makes,
    /// and an operator still needs to tell a root minted over a push
    /// from one minted over content already in CAS.
    #[allow(clippy::too_many_arguments)]
    async fn enqueue_prefetch_cascade(
        &self,
        suppress_cascade_seed: bool,
        prefetch_transitive_deps_triggered: bool,
        artifact_carries_dependency_specs: bool,
        artifact_id: Uuid,
        repository_id: Uuid,
        format: &str,
        producer: &'static str,
    ) {
        if suppress_cascade_seed || !prefetch_transitive_deps_triggered {
            return;
        }

        // No job here, and the absence IS the answer rather than a gap:
        // the format has said that an artifact at this path does not
        // declare dependencies, so a `prefetch-dependencies` walk over
        // it has nothing to read and the row it would claim could only
        // fail. The extractor's refusal is deliberate — `Err` there
        // means "these bytes are not the manifest", which is what keeps
        // a genuinely corrupt manifest distinguishable from a file that
        // was never one — so the question has to be asked before the
        // enqueue, not survived after it. A format that does not
        // declare the capability group at all lands here too: there is
        // no extractor for the walk to call.
        //
        // Counted, never logged per artifact: a Maven repository holds
        // far more jars than poms, so this is the ordinary case and an
        // `info!` per skip would turn every jar ingest into log volume.
        if !artifact_carries_dependency_specs {
            metrics::counter!(
                "hort_prefetch_cascade_seed_skipped_total",
                labels::FORMAT => format.to_string(),
            )
            .increment(1);
            return;
        }

        let params = serde_json::json!({
            "artifact_id": artifact_id,
            "current_depth": 0u32,
        });
        // `trigger_source = "ingest"` — the cascade is event-driven by the
        // ingest; the CHECK in migration 009 lists `ingest` as a valid
        // trigger source. The ordinal the table answers for that pair is
        // the bottom band all the same: the cascade is a warm-up walk and
        // the push it rides on has already answered, so the root ranks
        // with the children the walk enqueues rather than with the gates
        // the push is actually waiting on.
        match self
            .jobs
            .enqueue_task(
                PREFETCH_DEPENDENCIES_KIND,
                &params,
                None, // actor_id: system-driven post-ingest hook
                queue_priority(PREFETCH_DEPENDENCIES_KIND, INGEST_TRIGGER_SOURCE),
                INGEST_TRIGGER_SOURCE,
                None, // non-destructive task — no DB-side idempotency key (ADR 0028)
            )
            .await
        {
            Ok(outcome) => tracing::debug!(
                artifact_id = %artifact_id,
                repository_id = %repository_id,
                producer,
                ?outcome,
                "prefetch cascade: enqueued prefetch-dependencies root job",
            ),
            Err(e) => tracing::warn!(
                artifact_id = %artifact_id,
                repository_id = %repository_id,
                producer,
                error = %e,
                "prefetch cascade: prefetch-dependencies enqueue failed; \
                 cascade skipped (best-effort — next pull re-triggers)",
            ),
        }
    }

    /// Inner ingest implementation. Returns
    /// `(artifact, was_duplicate, repo_key, ingested_event_id)` on success
    /// and `(error, Some(repo_key))` on failure once the repository has been
    /// resolved (or `None` when it has not).
    ///
    /// `ingested_event_id` is the `EventToAppend::event_id` committed via
    /// `ArtifactLifecyclePort::commit_transition` on the fresh-ingest path,
    /// and a freshly-minted `Uuid` on the dedup path (see [`IngestOutcome`]
    /// docstring for why the type is non-optional).
    ///
    /// `metadata_decision` is the deferred output of the outer `ingest`
    /// method's strategy dispatch. For Inline-strategy
    /// handlers — and HashReference handlers whose payload stayed under
    /// the inline threshold — the variant is `Inline(full_payload)` and
    /// no blob is written. For HashReference handlers that are actually
    /// splitting, the variant is `Pending { bytes, summary }`: the blob
    /// is put to CAS ONLY AFTER the dedup checks below have cleared, so
    /// a duplicate re-publish does not orphan a just-written CAS
    /// object.
    ///
    /// The body below is a flat pipeline over the numbered steps
    /// documented on the extracted stage methods (`verify_repository_and_format`
    /// through `enqueue_prefetch_cascade`); their call order is the
    /// load-bearing gate/event/commit sequence.
    #[allow(clippy::too_many_arguments)]
    async fn ingest_inner(
        &self,
        repository_id: Uuid,
        coords: ArtifactCoords,
        stream: Box<dyn AsyncRead + Send + Unpin>,
        content_type: String,
        actor: ApiActor,
        format: String,
        legacy_sha1: Option<String>,
        legacy_md5: Option<String>,
        declared_sha256: Option<ContentHash>,
        // The foreign-byte claims the caller declared on the request
        // ([`IngestRequest::claimed_edges`]). Resolved against the minted
        // row and committed in its transaction by [`Self::ingest_edges`] —
        // never written beside it, because a `content_references` row is the
        // claim that keeps bytes alive and nothing re-derives a tree edge
        // for an artifact that committed without one.
        claimed_edges: &[ContentReferenceClaim],
        metadata_decision: MetadataDecision,
        // Whether the caller passed payload
        // metadata at all. Gates emission of
        // `hort_ingest_metadata_strategy_total` — callers with nothing
        // to persist (proxy fetches, `Value::Null` payloads) do NOT
        // tick the counter.
        had_payload_metadata: bool,
        // Consulted post-commit to classify the
        // uploaded file into an artifact group. Passed as
        // `&dyn FormatHandler` (not cloned) — the handler is borrowed
        // for the duration of the call from the outer `ingest`.
        handler: &dyn FormatHandler,
        // When present, `ChecksumVerified` is
        // appended to the same `commit_transition` batch as
        // `ArtifactIngested` — atomic with the mint. The artifact_id
        // and computed_value can only be filled in once `ingest_inner`
        // has minted the row, so the caller passes the static parts
        // (algorithm + upstream value) as `VerificationContext` and
        // `ingest_inner` constructs the full event inline. `None` for
        // the direct-upload path.
        verification: Option<VerificationContext>,
        // Best-effort upstream publish timestamp.
        // Stamped onto `Artifact.upstream_published_at` (audit only)
        // before `commit_transition`; recorded unconditionally —
        // recording an untrusted, clearly-labelled value is not trusting
        // it. Whether it also enters the quarantine-anchor derivation is
        // gated on `trust_upstream_publish_time` below.
        upstream_published_at: Option<DateTime<Utc>>,
        // Serving `RepositoryUpstreamMapping`'s
        // `trust_upstream_publish_time` opt-in — THIS repository's own
        // mapping. Gates whether `upstream_published_at` becomes a
        // candidate in the quarantine-anchor minimum below (ADR 0054):
        //
        // - `false` (direct upload OR pull-through with the flag off):
        //   the upstream assertion is not a candidate at all. The
        //   anchor still derives from the remaining sources — notably
        //   hort's own earlier observation of this content, which needs
        //   no opt-in.
        // - `true` AND `upstream_published_at.is_some()`: the value
        //   joins the minimum, future-skew-clamped to the ingest instant
        //   first (a claimed publish time *after* ingest is physically
        //   impossible, so a buggy/malicious upstream cannot extend its
        //   own quarantine into the future via the opt-in). It can move
        //   the anchor earlier, never later.
        // - `true` AND `upstream_published_at.is_none()`: nothing to
        //   contribute; best-effort, no candidate.
        //
        // Passing `None` when the flag is off is the WHOLE of the
        // "does not transit repositories" rule — the derivation has no
        // other channel for an upstream assertion, and takes no
        // repository identity with which to reach for one.
        //
        // Direct uploads always pass `false` from the inbound HTTP
        // adapter (no serving mapping in scope), so this single flag
        // collapses the "direct vs pull-through" + "opted-in vs not"
        // disambiguation into a single signal that `ingest_inner`
        // consumes without having to inspect the request's byte source.
        trust_upstream_publish_time: bool,
        // When `true`, skip the post-commit transitive-prefetch
        // *seed* hook (the depth-0 `prefetch-dependencies` enqueue). Set by a
        // CASCADE-INTERNAL `prefetch` leaf-ingest, whose artifact is already
        // walked by its parent's depth-carrying child row; firing the seed
        // hook there would double-walk and reset the cascade depth to 0.
        // Direct uploads + client-pull + self-service ROOT leaves pass
        // `false` (they ARE the seed). Derived from the verified request's
        // `payload_metadata.cascade_internal` in `ingest_with_verification`.
        suppress_cascade_seed: bool,
    ) -> Result<(IngestInnerOk, u64), IngestInnerError> {
        let repo = self
            .verify_repository_and_format(repository_id, &coords, handler)
            .await?;
        let repo_key = repo.key.clone();

        let existing = match self
            .find_existing_and_check_declared_dedup(
                repository_id,
                &coords,
                declared_sha256.as_ref(),
                verification.as_ref(),
                &repo_key,
            )
            .await?
        {
            ControlFlow::Break(early_ok) => {
                let written = self
                    .reconcile_claimed_edges(&early_ok.0, claimed_edges)
                    .await
                    .map_err(|e| (InnerIngestError::Other(e), Some(repo_key.clone()), None))?;
                return Ok((early_ok, written));
            }
            ControlFlow::Continue(existing) => existing,
        };

        let put_result = match self
            .put_and_check_post_dedup(
                stream,
                existing,
                &coords.path,
                verification.as_ref(),
                &repo_key,
            )
            .await?
        {
            ControlFlow::Break(early_ok) => {
                let written = self
                    .reconcile_claimed_edges(&early_ok.0, claimed_edges)
                    .await
                    .map_err(|e| (InnerIngestError::Other(e), Some(repo_key.clone()), None))?;
                return Ok((early_ok, written));
            }
            ControlFlow::Continue(put_result) => put_result,
        };

        self.verify_declared_sha256(declared_sha256.as_ref(), &put_result.hash, &repo_key)
            .await?;
        let computed_sha512_hex = self
            .verify_sha512_upstream(verification.as_ref(), &put_result.hash, &repo_key)
            .await?;
        let computed_sha1_hex = self
            .verify_sha1_upstream(verification.as_ref(), &put_result.hash, &repo_key)
            .await?;

        // 4. Build Artifact entity.
        //
        // Retain `coords` by cloning into the
        // Artifact's fields (rather than moving) so the post-commit
        // group-membership hook below can classify against the
        // original coords + path. The clone is cheap relative to the
        // storage round-trip we just completed; the alternative of
        // reconstructing from `artifact` would lose `coords.format`
        // and `coords.metadata` (format is trivially recoverable from
        // `repo.format`; `coords.metadata` — a format-handler opaque
        // blob that `parse_download_path` may have populated — is not).
        let artifact_id = Uuid::new_v4();
        let now = Utc::now();
        let mut artifact = Artifact {
            id: artifact_id,
            repository_id,
            name: coords.name.clone(),
            name_as_published: coords.name_as_published.clone(),
            version: coords.version.clone(),
            path: coords.path.clone(),
            size_bytes: put_result.size_bytes as i64,
            sha256_checksum: put_result.hash.clone(),
            sha1_checksum: legacy_sha1,
            md5_checksum: legacy_md5,
            content_type,
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            // Record the upstream-asserted publish
            // hint unconditionally (audit only). Anchor resolution is
            // gated separately on the per-upstream opt-in.
            upstream_published_at,
            uploaded_by: actor_to_uploaded_by(&actor),
            created_at: now,
            updated_at: now,
        };

        // 5. Emit ArtifactIngested + save artifact.
        let stream_id = StreamId::artifact(artifact_id);
        let correlation_id = Uuid::new_v4();
        // Pre-mint the ArtifactIngested event_id locally so it doubles
        // as the `causation_id` on the post-commit
        // `ArtifactGroupMemberAdded`. The adapter binds
        // this id verbatim (via `EventToAppend`), so the value landed
        // here is the same value persisted in `events.event_id` — the
        // ingest-path causation chain now resolves.
        let artifact_ingested_event_id = Uuid::new_v4();
        // Clone the ApiActor before moving it into `AppendEvents` below —
        // the post-commit group hook needs `Actor::Api(actor.clone())`
        // to thread the same caller identity into `ArtifactGroupMemberAdded`.
        let actor_for_group = actor.clone();

        // THE construction of this ingest's `ArtifactIngested` — used
        // twice, for the same reason it is a closure rather than a
        // struct literal. `resolve_metadata_decision` below asks a
        // candidate `(metadata, metadata_blob)` pair whether the event
        // carrying it fits inside `MAX_EVENT_JSON_BYTES`, and the event
        // that is actually appended is built from this same closure
        // with the pair it chose. So the fit question is asked of the
        // event that gets committed, not of a second description of
        // one: a field added to `ArtifactIngested` enters the decision
        // automatically, with no shape to keep in step.
        let make_ingested_event =
            |metadata: &serde_json::Value, metadata_blob: Option<&ContentHash>| ArtifactIngested {
                artifact_id,
                repository_id,
                name: artifact.name.clone(),
                version: artifact.version.clone(),
                // The CAS hash the content was stored under —
                // `artifact.sha256_checksum` is `put_result.hash`, written
                // onto the row a few lines above.
                sha256: artifact.sha256_checksum.clone(),
                size_bytes: artifact.size_bytes,
                source: IngestSource::Direct,
                metadata: metadata.clone(),
                metadata_blob: metadata_blob.cloned(),
                // Record the upstream-asserted
                // publish hint on the *event* alongside the projection
                // (it is written onto `Artifact.upstream_published_at`
                // too; the event is the rebuild source of truth, so
                // both must carry the same value). The opt-in path makes
                // this
                // value load-bearing for `quarantine_window_start`; a
                // projection rebuild that lost the hint would silently
                // shift release authority on every replay.
                upstream_published_at,
            };

        // Resolve where the payload metadata lives. The blob put (if
        // any) happens here, AFTER both dedup returns above, so a
        // duplicate re-publish never orphans a fresh CAS object.
        let (final_metadata, final_blob, strategy_label) = self
            .resolve_metadata_decision(metadata_decision, &repo_key, handler, &|metadata, blob| {
                DomainEvent::ArtifactIngested(make_ingested_event(metadata, blob))
            })
            .await?;

        // Snapshot the metadata-blob hash before it's moved
        // into the projection row below. Used to build the
        // `kind = "metadata_blob"` refcount edge (Some) or omit it from the
        // transition's edge set (None).
        let metadata_blob_for_refcount = final_blob.clone();

        // `final_metadata` is the resolver's output: the full payload
        // when it fits in an event, the handler summary when the
        // payload spilled and the summary fits, and `Null` when
        // neither does — in which case `final_blob` is the only route
        // to the metadata, which is what `load_full_metadata` is for.
        let ingested_event = make_ingested_event(&final_metadata, final_blob.as_ref());

        // 1:1 projection row sharing the event's metadata verbatim. The
        // repository's `format` is the authority here — coords.format has
        // already been validated to match at step 2, so either source would
        // yield the same value; repo.format is the documented write site
        // for the projection.
        //
        // `metadata_blob` matches the event's — the projection row is a
        // materialised view of the event stream and must not diverge.
        // Snapshot `repo.format` BEFORE the move
        // into `ArtifactMetadata` below. The post-commit
        // `enqueue_scan` call needs the format string for the jobs
        // row; `RepositoryFormat` is `!Copy` so the move below would
        // make `repo.format` unreachable from here on.
        let scan_enqueue_format = repo.format.to_string();

        // `prefetch_transitive_deps_triggered` MUST be captured before
        // `repo.format` is moved into `artifact_metadata` below —
        // `RepositoryFormat` is `!Copy`, so that move partially consumes
        // `repo` and a later `&repo` (e.g. for a whole-struct borrow) would
        // no longer compile. Direct field access to `repo.prefetch_policy`
        // stays legal after the move; this just does it early.
        let prefetch_transitive_deps_triggered = repo
            .prefetch_policy
            .triggers
            .contains(&hort_domain::entities::repository::PrefetchTrigger::TransitiveDeps);

        // The second half of the cascade-seed gate, precomputed here for
        // the same reason as the trigger above: `handler` is borrowed
        // from the outer `ingest` for the duration of this call, and the
        // post-commit hook takes the answer rather than the port. The
        // path is the row's own — `artifact.path` is built from
        // `coords.path` below, so the two cannot disagree.
        let artifact_carries_dependency_specs =
            Self::artifact_carries_dependency_specs(handler, &coords.path);

        let artifact_metadata = ArtifactMetadata {
            artifact_id,
            format: repo.format,
            metadata: final_metadata,
            metadata_blob: final_blob,
            properties: serde_json::Value::Object(Default::default()),
        };

        // ONCE-ONLY-APPEND: a genesis append. `artifact_id` was minted
        // in this call, so the stream does not exist yet and everything
        // this ingest appends — `ArtifactIngested`, the optional
        // `ChecksumVerified`, `ScanRequested`, the quarantine transition
        // — is its first handful of events. The `enforce_cap` argument
        // stays `true` as the net for a mint that somehow collided with
        // an existing stream.
        let expected_version = read_unpaired_append_version(
            &*self.events,
            &stream_id,
            true,
            UnpairedAppend::GenesisAppend,
        )
        .await
        .map_err(|e| (InnerIngestError::Other(e), Some(repo_key.clone()), None))?;

        let mut events = vec![EventToAppend {
            event_id: artifact_ingested_event_id,
            event: DomainEvent::ArtifactIngested(ingested_event),
        }];
        if let Some(ctx) = verification.as_ref() {
            // For SHA-256 verification, the storage CAS hash IS the
            // verification hash, so `artifact.sha256_checksum` is the
            // computed value. For SHA-512 the value was finalised at step
            // 5b (pinned into `computed_sha512_hex`); for the SHA-1 floor
            // at step 5c (pinned into `computed_sha1_hex`) — both because
            // the streaming hasher cannot be re-read after the boxed
            // stream has been consumed. At most one of the two is `Some`
            // (one algorithm verifies one ingest), so the precedence is
            // unambiguous; SHA-256 is the `None`/`None` fallthrough.
            let computed_value = computed_sha512_hex
                .clone()
                .or_else(|| computed_sha1_hex.clone())
                .unwrap_or_else(|| artifact.sha256_checksum.to_string());
            events.push(EventToAppend {
                event_id: Uuid::new_v4(),
                event: DomainEvent::ChecksumVerified(ChecksumVerified {
                    artifact_id,
                    algorithm: ctx.algorithm,
                    upstream_value: ctx.upstream_value.clone(),
                    computed_value,
                }),
            });
        }

        // Resolve the scan/provenance decisions the appended events and
        // the ingest-time job enqueues both derive from — captured once so
        // `ScanRequested` (pushed into `events` below) and the `jobs` rows
        // enqueued below see the same policy snapshot (no race where the
        // policy is archived in between). See
        // `resolve_scan_and_provenance_decision` for the full resolution
        // rationale.
        let scan_decision = self
            .resolve_scan_and_provenance_decision(repository_id, artifact_id, &scan_enqueue_format)
            .await;
        events.extend(scan_decision.scan_requested_event);

        // `Some(derived_anchor)` iff this ingest quarantines. Threaded to
        // the post-commit observability call further down — the
        // transition itself lands atomically with `ArtifactIngested` in
        // the single commit below; only the logs/metrics fire late. See
        // `decide_and_apply_quarantine` for the full quarantine-by-default
        // (ADR 0007) rationale and the referenced-tree-descendant
        // carve-out, which waives the window only on inherited trust.
        let quarantine_fired = self
            .decide_and_apply_quarantine(
                &mut artifact,
                now,
                scan_decision.effective_duration_secs,
                scan_decision.provenance_mode,
                repository_id,
                trust_upstream_publish_time,
                upstream_published_at,
                &mut events,
                &repo_key,
            )
            .await?;

        let mut enqueues: Vec<IngestEnqueue> = Vec::new();
        if scan_decision.scan_will_run {
            enqueues.push(IngestEnqueue::Scan {
                format: scan_enqueue_format.clone(),
                priority: scan_queue_priority(INGEST_TRIGGER_SOURCE),
                trigger_source: INGEST_TRIGGER_SOURCE.to_string(),
            });
        }
        if scan_decision.provenance_will_run {
            enqueues.push(IngestEnqueue::ProvenanceVerify {
                priority: queue_priority(PROVENANCE_VERIFY_KIND, INGEST_TRIGGER_SOURCE),
                trigger_source: INGEST_TRIGGER_SOURCE.to_string(),
            });
        }

        // The artifact's claims on the bytes it serves — its own content,
        // the CAS-resident metadata blob when the strategy split, and the
        // PEP 658 wheel METADATA when the format extracted one. Resolved
        // BEFORE the commit so they ride it: see [`Self::ingest_edges`] for
        // why an edge written afterwards is not a lagging projection but a
        // blob the GC may collect out from under a live artifact.
        //
        // The wheel extraction needs only the bytes the primary
        // `storage.put` already placed in CAS, so there is nothing here that
        // has to wait for the artifact row.
        let mut edges = Self::ingest_edges(
            &artifact,
            repository_id,
            metadata_blob_for_refcount,
            claimed_edges,
            now,
        );
        let wheel_metadata = self
            .extract_wheel_metadata_edge(
                &coords,
                handler,
                &artifact,
                repository_id,
                &repo_key,
                &format,
                now,
            )
            .await?;
        edges.extend(wheel_metadata.as_ref().map(|(edge, _)| edge.clone()));

        // Ingest-time job enqueues and refcount edges, committed
        // **atomically** with the transition (ADR 0002/0004 no-strand):
        // `commit_transition_with_enqueues`
        // lands the `ScanRequested` / provenance-gate events, the artifact
        // projection, these `jobs` rows and these `content_references` rows
        // in one transaction, so a
        // crash/failure can never leave the artifact ingested-but-unscanned
        // (the dual-write strand that previously needed an operator manual
        // rescan to recover) and can never leave it ingested without the row
        // that keeps its bytes out of the storage GC. The scan enqueue is
        // idempotent at the adapter
        // (`ON CONFLICT DO NOTHING`) and so is the edge upsert; any other
        // enqueue or edge failure aborts the
        // whole ingest (retriable by the client), never a partial commit.
        self.lifecycle
            .commit_transition_with_enqueues(
                &artifact,
                AppendEvents {
                    stream_id: stream_id.clone(),
                    expected_version,
                    events,
                    correlation_id,
                    causation_id: None,
                    actor: Actor::Api(actor),
                },
                Some(artifact_metadata),
                &enqueues,
                &edges,
            )
            .await
            .map_err(|e| {
                (
                    InnerIngestError::Other(AppError::Domain(e)),
                    Some(repo_key.clone()),
                    None,
                )
            })?;

        if let Some((edge, metadata_len)) = wheel_metadata {
            tracing::info!(
                artifact_id = %artifact.id,
                %repository_id,
                metadata_hash = %edge.target_content_hash,
                metadata_bytes = metadata_len,
                "wheel_metadata extracted and persisted (PEP 658)"
            );
        }

        // Late-joiner provenance self-clear. Runs AFTER the quarantine
        // transition is durable, so a constituent that arrives once its
        // subject is already verified clears itself instead of stranding
        // `Pending` (see the helper for the full contract).
        self.resolve_late_joiner_clearance(
            &artifact,
            scan_decision.provenance_mode,
            quarantine_fired.is_some(),
            &scan_enqueue_format,
        )
        .await;

        self.link_group_membership(
            handler,
            &coords,
            repository_id,
            &artifact,
            actor_for_group,
            correlation_id,
            artifact_ingested_event_id,
            &repo_key,
            &format,
        )
        .await;

        // Split-rate observability. Fires ONLY on a
        // successful `commit_transition` that actually carried payload
        // metadata. Placed here — not in the tail metric-emission block —
        // so a failed commit does not tick the counter, and a
        // `Value::Null` payload is filtered out upstream via
        // `had_payload_metadata`. `strategy_label` is a `&'static str`
        // from `values::STRATEGY_*`, enforced at the signature level.
        if had_payload_metadata {
            metrics::counter!(
                "hort_ingest_metadata_strategy_total",
                labels::FORMAT => format.clone(),
                labels::STRATEGY => strategy_label,
            )
            .increment(1);
        }

        tracing::info!(
            %artifact_id,
            %repository_id,
            hash = %artifact.sha256_checksum,
            name = %artifact.name,
            version = ?artifact.version,
            "ingested"
        );

        self.log_quarantine_observability(
            quarantine_fired,
            artifact_id,
            repository_id,
            scan_decision.effective_duration_secs,
            scan_decision.policy_source_is_default,
            now,
            upstream_published_at,
            format,
            &repo_key,
        );

        self.enqueue_prefetch_cascade(
            suppress_cascade_seed,
            prefetch_transitive_deps_triggered,
            artifact_carries_dependency_specs,
            artifact_id,
            repository_id,
            &scan_enqueue_format,
            CASCADE_PRODUCER_INGEST,
        )
        .await;

        Ok((
            (artifact, false, repo_key, artifact_ingested_event_id),
            claimed_edges.len() as u64,
        ))
    }

    /// Reassert foreign-byte claims on an existing artifact without a new
    /// artifact transition. The storage GC lock and inserted-row count are
    /// supplied by the index port; the row shape stays `ingest_edges`'s.
    pub async fn reconcile_claimed_edges(
        &self,
        artifact: &Artifact,
        claimed_edges: &[ContentReferenceClaim],
    ) -> AppResult<u64> {
        if claimed_edges.is_empty() {
            return Ok(0);
        }
        let edges = Self::ingest_edges(
            artifact,
            artifact.repository_id,
            None,
            claimed_edges,
            Utc::now(),
        );
        // `ingest_edges` emits `primary_content` first, and the existing row
        // already owns that edge; only its foreign-byte claims can be missing.
        self.content_references
            .insert_missing(&edges[1..])
            .await
            .map_err(AppError::Domain)
    }

    /// Register a pre-existing CAS object into the target repository by
    /// its content hash — no re-streaming, no `declared_sha256`
    /// verification (the hash IS the source of truth).
    ///
    /// Primary consumer is the OCI cross-repo blob mount
    /// (`POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<src>`): the
    /// source repository has already ingested and stored the bytes; the
    /// target repository needs a fresh metadata row + event pointing at
    /// the same `ContentHash`. Future consumers include Phase 4
    /// proxy-fetch promotion and cross-mesh replication.
    ///
    /// ## Authorisation branches
    ///
    /// - `source_repo = Some(src)` —
    ///   `artifacts.find_by_repo_and_checksum(src, &hash)` must return
    ///   an `Artifact`. The repo-scoped port method guarantees the
    ///   returned row belongs to `src`; no caller-side post-filter is
    ///   required (a bare `find_by_checksum` would
    ///   return an arbitrary row when the same SHA-256 lived in
    ///   multiple repos).
    /// - `source_repo = None` — only `storage.exists(&hash)` is checked.
    ///   Caller owns authorisation (Phase 4 proxy fetches, replication,
    ///   promotion — contexts where the authz decision has already been
    ///   made upstream).
    ///
    /// ## Idempotence
    ///
    /// Calling this method twice with the same `(repository_id,
    /// coords.path, existing_hash)` is safe: the second call returns
    /// the previously-committed artifact (same `artifact.id`, freshly-
    /// minted `ingested_event_id`) and emits `hort_ingest_total{result=
    /// "duplicate"}`. Different hash at the same path returns
    /// `DomainError::Conflict`. Mirrors [`Self::ingest`]'s dedup
    /// semantics so retries on a lossy network do not corrupt the
    /// aggregate. A duplicate also inserts any missing caller-supplied
    /// foreign-byte claims without appending another artifact event; a
    /// failed claim insert fails the call so another retry can repair it.
    ///
    /// **Dedup-path `ingested_event_id` caveat.** On the same-path-
    /// same-hash dedup return, the `ingested_event_id` is a freshly-
    /// minted `Uuid` that points at NO persisted event. Callers
    /// threading it as `causation_id` on a downstream emission produce
    /// a standalone event chain — acceptable
    /// (same-member-idempotence on `add_member` makes the retry a
    /// no-op regardless).
    ///
    /// ## Size resolution
    ///
    /// `size_bytes` on the new artifact row is sourced authoritatively:
    /// the `Some(src)` branch uses the repo-scoped artifact's
    /// `size_bytes`; the `None` branch calls `storage.size_of(&hash)`
    /// on the CAS itself. There is no "fall through to 0 when no
    /// artifact row references the hash" path.
    ///
    /// ## Metrics
    ///
    /// `hort_ingest_total` + `hort_ingest_duration_seconds` are emitted on
    /// EVERY exit (success, domain rejection, infrastructure failure).
    /// Success uses `result="registered_by_hash"`; the dedup path uses
    /// `result="duplicate"`; errors are classified via
    /// `classify_ingest_error` so the taxonomy matches
    /// [`Self::ingest`].
    ///
    /// `hort_ingest_size_bytes` is emitted on success with the resolved
    /// size so the histogram covers both streaming ingests and
    /// hash-only registrations.
    ///
    /// ## Non-invocations
    ///
    /// This method does NOT invoke `handler.classify_group_member` —
    /// group attachment for cross-mounted blobs is the caller's
    /// responsibility (OCI composes groups on manifest PUT, not on blob
    /// mount).
    ///
    /// `declared_sha256` on `req` is also ignored; the method's
    /// `existing_hash` parameter is authoritative.
    #[tracing::instrument(skip(self, handler))]
    pub async fn register_by_hash(
        &self,
        req: IngestRequest,
        existing_hash: ContentHash,
        source_repo: Option<Uuid>,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        let format = req.coords.format.to_string();
        let claimed_count = req.claimed_edges.len() as u64;
        let started = Instant::now();

        let result = self
            .register_by_hash_inner(req, existing_hash, source_repo, handler)
            .await;

        // Unified metric-emission exit. Mirrors `ingest`'s contract:
        // EVERY exit (success, dedup, domain reject, infrastructure
        // failure) fires `hort_ingest_total` +
        // `hort_ingest_duration_seconds`. Labels: success →
        // `registered_by_hash`; same-path-same-hash dedup →
        // `duplicate`; metadata cap rejection → `metadata_too_large`
        // (carried via `RegisterError::MetadataTooLarge`); everything
        // else goes through `classify_ingest_error` with the same
        // taxonomy `ingest` uses.
        let elapsed = started.elapsed().as_secs_f64();
        let (result_label, repository_label, size_emitted): (&'static str, String, Option<i64>) =
            match &result {
                Ok(RegisterOutcome::Fresh {
                    artifact, repo_key, ..
                }) => (
                    IngestResult::RegisteredByHash.as_str(),
                    self.repo_label(Some(repo_key)),
                    Some(artifact.size_bytes),
                ),
                Ok(RegisterOutcome::Duplicate {
                    artifact, repo_key, ..
                }) => (
                    IngestResult::Duplicate.as_str(),
                    self.repo_label(Some(repo_key)),
                    Some(artifact.size_bytes),
                ),
                Err(RegisterError::MetadataTooLarge { repo_key, .. }) => (
                    IngestResult::MetadataTooLarge.as_str(),
                    self.repo_label(repo_key.as_deref()),
                    None,
                ),
                Err(RegisterError::Other { err, repo_key }) => {
                    let ingest_result = classify_ingest_error(err);
                    (
                        ingest_result.as_str(),
                        self.repo_label(repo_key.as_deref()),
                        None,
                    )
                }
            };

        metrics::counter!(
            "hort_ingest_total",
            labels::FORMAT => format.clone(),
            labels::REPOSITORY => repository_label,
            labels::RESULT => result_label,
        )
        .increment(1);
        metrics::histogram!(
            "hort_ingest_duration_seconds",
            labels::FORMAT => format.clone(),
        )
        .record(elapsed);
        if let Some(size) = size_emitted {
            metrics::histogram!(
                "hort_ingest_size_bytes",
                labels::FORMAT => format,
            )
            .record(size as f64);
        }

        match result {
            Ok(RegisterOutcome::Fresh {
                artifact,
                ingested_event_id,
                ..
            }) => Ok(IngestOutcome {
                artifact,
                ingested_event_id,
                claimed_edges_written: claimed_count,
            }),
            Ok(RegisterOutcome::Duplicate {
                artifact,
                claimed_edges_written,
                ..
            }) => Ok(IngestOutcome {
                artifact,
                // Dedup path: caller-visible id is a fresh uuid that
                // points at no persisted event. See method docstring.
                ingested_event_id: Uuid::new_v4(),
                claimed_edges_written,
            }),
            Err(RegisterError::MetadataTooLarge { err, .. }) => Err(err),
            Err(RegisterError::Other { err, .. }) => Err(err),
        }
    }

    /// Idempotently register a per-repo artifact row for content that
    /// is **already present and verified in CAS** — the cross-repo
    /// post-coalesce follower primitive.
    ///
    /// ## Why this exists
    ///
    /// `DedupKey::blob_by_hash` is cross-repo by design: two callers
    /// pulling the same upstream artifact into *different*
    /// repositories share one coalesce window so the upstream is hit
    /// once and the CAS write happens once (the bytes are
    /// content-addressed and checksum-verified inside the leader's
    /// `ingest_verified` — sharing the write is sound). The **leader**
    /// ingests into its own repo and gets its artifact row. A
    /// **follower** that joined that window from a *different* repo
    /// receives only the post-verification `content_hash`; its
    /// post-coalesce repo-scoped lookup
    /// (`ArtifactUseCase::find_in_repo_by_hash(repo, hash)`) returns
    /// `None` because the leader only minted *its* repo's row. Previously
    /// that `None` was mapped to a hard `Internal` and the
    /// follower's pull failed closed. This method is what the
    /// follower calls instead: it idempotently mints the follower's
    /// OWN per-repo row pointing at the already-CAS-present hash.
    ///
    /// ## Reuses the leader's exact primitive — no new event
    ///
    /// This is a thin entrypoint over [`Self::register_by_hash`] with
    /// `source_repo = None`. That is the **same** registration path
    /// the leader's non-concurrent cross-repo dedup already uses (the
    /// established OCI cross-repo blob-mount / Phase-4 proxy-promotion
    /// path): it emits exactly one `ArtifactIngested`
    /// (`IngestSource::Direct`) — the same domain event, no new event
    /// kind, no silent `UPDATE`; the event-sourcing invariant holds
    /// (state change ⇒ domain event). The `None` branch:
    ///
    /// * verifies the bytes are CAS-present via `storage.exists` —
    ///   it does **not** re-fetch from upstream;
    /// * sources `size_bytes` authoritatively via `storage.size_of` —
    ///   it does **not** re-`storage.put`;
    /// * is idempotent: a second/Nth follower (or a retried follower
    ///   after a lossy network) at the same `(repo, path, hash)` hits
    ///   `register_by_hash`'s same-path-same-hash dedup and the
    ///   already-registered row is returned with no second event.
    ///
    /// Genuine failures (CAS-absent content, unknown target repo,
    /// metadata-cap violation, lifecycle/infra errors) propagate from
    /// the delegate unchanged so the calling site's existing error
    /// mapping for real failures is preserved.
    ///
    /// `#[tracing::instrument]` deliberately omits `err` — a follower
    /// fallback that fails is reported by the caller's existing
    /// mapping, not double-logged here. `handler` (not `Debug`) and
    /// `req` (carries opaque caller JSON `payload_metadata` — same
    /// never-logged contract as [`IngestRequest::payload_metadata`])
    /// are skipped, mirroring [`Self::register_by_hash`]'s
    /// `skip(self, handler)`.
    ///
    /// Tracked follow-up (NOT a data-integrity or security risk — do not
    /// block on it): two concurrent same-repo-B
    /// followers cannot create duplicate rows — the DB constraint
    /// `artifacts_repository_id_path_key UNIQUE (repository_id, path)`
    /// (`migrations/003_artifacts_cas.sql`) structurally
    /// prevents it, and the audit-mandated cross-repo case is tested.
    /// The only residual is error-contract polish: the loser of that
    /// same-repo race currently maps the `unique_violation` to a raw
    /// `Internal` (500) rather than a clean `Conflict` / idempotent
    /// re-resolve. Recorded for a future error-mapping
    /// pass; the security/correctness property
    /// holds today regardless.
    #[tracing::instrument(skip(self, req, handler))]
    pub async fn register_existing_cas_blob(
        &self,
        req: RegisterExistingCasBlobRequest,
        handler: &dyn FormatHandler,
    ) -> AppResult<IngestOutcome> {
        let RegisterExistingCasBlobRequest {
            repository_id,
            coords,
            content_type,
            actor,
            payload_metadata,
            content_hash,
            seed_import_quarantine_anchor,
            claimed_edges,
        } = req;

        // Audit (not error): a follower registering its own per-repo
        // row for a coalesced cross-repo hash is a security-relevant
        // state change. Logged at info; the dedup re-entry below stays
        // silent (it commits nothing).
        tracing::info!(
            %repository_id,
            hash = %content_hash,
            "register_existing_cas_blob: follower registering own per-repo row for coalesced cross-repo CAS hash"
        );

        // `source_repo = None` — the caller (the post-coalesce site)
        // has already had its repo authorised by the inbound request
        // pipeline, and there is no guaranteed source artifact row in
        // any repo (the leader may have ingested into a different
        // repo). The `None` branch's `storage.exists` check is the
        // authoritative CAS-presence guard. `declared_sha256` is
        // ignored by `register_by_hash` (the `content_hash` argument
        // is authoritative), so it is left `None` here.
        // The seed-import cutover path threads its
        // backdated `quarantine_window_start`
        // anchor into `register_by_hash` via
        // `IngestRequest.quarantine_anchor_override`. The field is
        // stamped as the artifact's `quarantine_window_start` anchor
        // by `Artifact::quarantine` — backdating it makes the
        // *computed* deadline (`anchor + effective_duration`)
        // already-elapsed, so the next sweep / scan-complete fast path
        // releases as soon as a clean scan lands. `None` for every
        // existing caller (OCI cross-mount, post-coalesce follower) —
        // backwards-compatible.
        //
        // Naming: `quarantine_anchor_override` (formerly
        // `quarantine_until`) — the name states the field's actual
        // semantics: the seed-import quarantine-window anchor
        // (commit 3160f6e9).
        self.register_by_hash(
            IngestRequest {
                repository_id,
                coords,
                content_type,
                quarantine_anchor_override: seed_import_quarantine_anchor,
                actor,
                legacy_sha1: None,
                legacy_md5: None,
                declared_sha256: None,
                payload_metadata,
                // Forwarded, not derived here: the cross-mount and
                // seed-import callers register bytes and claim nothing
                // beyond their own content, while the coalesced follower
                // registers a MANIFEST and so claims its config / layer /
                // index-member bytes. Only the caller knows which it is.
                claimed_edges,
            },
            content_hash,
            None,
            handler,
        )
        .await
    }

    /// Inner body of [`Self::register_by_hash`]. Returns one of four
    /// outcomes — fresh commit, same-path-same-hash dedup, a metadata
    /// cap rejection (distinguished so the outer can tag the metric
    /// with `metadata_too_large`), or any other classified error — so
    /// the outer method can emit metrics on every exit in a single
    /// site.
    async fn register_by_hash_inner(
        &self,
        req: IngestRequest,
        existing_hash: ContentHash,
        source_repo: Option<Uuid>,
        handler: &dyn FormatHandler,
    ) -> Result<RegisterOutcome, RegisterError> {
        let IngestRequest {
            repository_id,
            coords,
            content_type,
            quarantine_anchor_override,
            actor,
            legacy_sha1,
            legacy_md5,
            declared_sha256: _,
            payload_metadata,
            claimed_edges,
        } = req;

        // Metadata size cap — mirror of `ingest`'s pre-dispatch check.
        // Same cap semantics, same error shape; metric classification
        // is retained as `metadata_too_large` via
        // `RegisterError::MetadataTooLarge`. The repo key is best-
        // effort-looked-up so the `repository` label lands correctly
        // when the repo exists.
        if let Err(err) = self.enforce_metadata_cap(handler, &payload_metadata) {
            let repo_key = self
                .repositories
                .find_by_id(repository_id)
                .await
                .ok()
                .map(|r| r.key);
            return Err(RegisterError::MetadataTooLarge { err, repo_key });
        }

        // Resolve the target repo — needed for the `repository` metric
        // label — through the one check every `IngestUseCase` entry point
        // that creates an artifact runs: the coords describe the
        // repository, and `handler` declares its format. Rejected before
        // any authorisation or event work; a mis-routed mount is a caller
        // bug, not a security-sensitive state transition.
        let repo = self
            .verify_repository_and_format(repository_id, &coords, handler)
            .await
            .map_err(|refused| {
                let (err, repo_key, _) = *refused;
                RegisterError::Other {
                    err: err.into_app_error(),
                    repo_key,
                }
            })?;
        let repo_key = repo.key.clone();

        // Captured now (not read off `repo.format` again later) because
        // `ArtifactMetadata { format: repo.format, .. }` below MOVES
        // `repo.format` out of `repo` (`RepositoryFormat` is `Clone`, not
        // `Copy`). Mirrors `ingest_inner`'s own early
        // `scan_enqueue_format` capture (~line 2662) — same reason there.
        let scan_enqueue_format = repo.format.to_string();

        // The `jobs.trigger_source` for whatever this call enqueues:
        // `"seed-import"` when the caller supplied a backdated anchor,
        // `"register-by-hash"` otherwise (the mount + follower callers,
        // which always pass `None`). Resolved here rather than beside the
        // mint's gate below because a repeat's catch-up enqueues under the
        // same vocabulary: the value names the CALLER class, and a repeat
        // is the same caller making the same request a second time.
        let trigger_source = if quarantine_anchor_override.is_some() {
            SEED_IMPORT_TRIGGER_SOURCE
        } else {
            REGISTER_BY_HASH_TRIGGER_SOURCE
        };

        // Idempotence guard — same-path dedup. If an artifact already
        // sits at `(repository_id, coords.path)`, we must not emit a
        // second `ArtifactIngested` for the same logical location.
        // Mirror `ingest`'s `find_by_path` guard exactly.
        let existing_at_path = self
            .artifacts
            .find_by_path(repository_id, &coords.path)
            .await
            .map_err(|e| RegisterError::Other {
                err: AppError::Domain(e),
                repo_key: Some(repo_key.clone()),
            })?;
        if let Some(existing) = existing_at_path {
            if existing.sha256_checksum == existing_hash {
                tracing::debug!(
                    artifact_id = %existing.id,
                    "register_by_hash deduplicated via same-path-same-hash"
                );
                // ...and the dedup is GATE-AWARE: a row whose gate never
                // landed gets it now instead of a repeat that reports
                // success and changes nothing. The criterion for "no gate
                // result" and why each of its three parts is load-bearing
                // live on the method.
                // Unlike the gate catch-up below, a failed claim repair
                // fails the call. The two heals sit one line apart and have
                // opposite failure policies on purpose: a missing gate
                // result leaves a servable row whose verdict the next
                // repeat can still land, while a missing claim lets the
                // storage GC collect the bytes this row serves. So the
                // gate's "never turn a 201 into a 500" does not carry
                // here — reporting success over an unclaimed blob is how
                // the content goes away, not just the evidence.
                let claimed_edges_written = self
                    .reconcile_claimed_edges(&existing, &claimed_edges)
                    .await
                    .map_err(|err| RegisterError::Other {
                        err,
                        repo_key: Some(repo_key.clone()),
                    })?;
                let artifact = self
                    .dedup_or_catch_up_gate(
                        existing,
                        quarantine_anchor_override,
                        trigger_source,
                        &scan_enqueue_format,
                        &actor,
                    )
                    .await;
                return Ok(RegisterOutcome::Duplicate {
                    artifact,
                    repo_key,
                    claimed_edges_written,
                });
            }
            return Err(RegisterError::Other {
                err: AppError::Domain(DomainError::Conflict(format!(
                    "path {} already exists with different content (existing={}, new={})",
                    coords.path, existing.sha256_checksum, existing_hash
                ))),
                repo_key: Some(repo_key),
            });
        }

        // Authorisation + authoritative size resolution.
        //
        // `Some(src)` — repo-scoped lookup closes the multi-repo
        // ambiguity: the port method's `WHERE repository_id
        // = $1 AND checksum_sha256 = $2` guarantees the row belongs to
        // `src` (no caller-side post-filter needed). `None` — stat the
        // CAS itself for an authoritative `size_bytes`; there is no
        // `.unwrap_or(0)` fallback on "no artifact row references this
        // hash".
        let size_bytes: i64 = match source_repo {
            Some(src) => match self
                .artifacts
                .find_by_repo_and_checksum(src, &existing_hash)
                .await
            {
                // Refuse a terminally-blocked source (issue #107 Item 2,
                // design §2 D2): re-minting a known-bad blob into ANOTHER
                // repo is a laundering vector, even though the target
                // copy is itself quarantine+scan gated by Item 1 — a
                // `Rejected`/`ScanIndeterminate` source must not be
                // mountable AT ALL. Collapses to the SAME `NotFound` the
                // `Ok(None)` arm below already returns (anti-enumeration:
                // the caller cannot distinguish "no such blob" from
                // "terminally blocked blob"), so `handle_cross_mount`'s
                // existing NotFound -> initiate fall-through handles this
                // with NO handler change. NOT `Conflict`/`409` — ADR 0025
                // covers explicit state-precondition endpoints (e.g.
                // admin release), not this anti-enumeration collapse.
                //
                // `Quarantined` stays mountable — the target copy is
                // itself gated by Item 1, so re-minting a still-under-
                // observation blob is not a laundering bypass. `Released`
                // and the (structurally unreachable here) `None` also
                // proceed unchanged.
                //
                // "Terminally blocked" is read through
                // `QuarantineStatus::is_terminal` rather than re-matched
                // here: the class has one wildcard-free definition in the
                // domain, so a future sixth variant forces a decision
                // there instead of silently joining the mountable side at
                // each site that re-spells it.
                Ok(Some(a)) if a.quarantine_status.is_terminal() => {
                    tracing::info!(
                        source_repository_id = %src,
                        hash = %existing_hash,
                        source_status = %a.quarantine_status,
                        "register_by_hash: refused mount source (terminally blocked, \
                         issue #107 Item 2 anti-laundering gate)"
                    );
                    return Err(RegisterError::Other {
                        err: AppError::Domain(DomainError::NotFound {
                            entity: "Artifact",
                            id: existing_hash.to_string(),
                        }),
                        repo_key: Some(repo_key),
                    });
                }
                Ok(Some(a)) => a.size_bytes,
                Ok(None) => {
                    return Err(RegisterError::Other {
                        err: AppError::Domain(DomainError::NotFound {
                            entity: "Artifact",
                            id: existing_hash.to_string(),
                        }),
                        repo_key: Some(repo_key),
                    });
                }
                Err(e) => {
                    return Err(RegisterError::Other {
                        err: AppError::Domain(e),
                        repo_key: Some(repo_key),
                    });
                }
            },
            None => {
                let exists = self.storage.exists(&existing_hash).await.map_err(|e| {
                    RegisterError::Other {
                        err: AppError::Domain(e),
                        repo_key: Some(repo_key.clone()),
                    }
                })?;
                if !exists {
                    return Err(RegisterError::Other {
                        err: AppError::Domain(DomainError::NotFound {
                            entity: "ContentHash",
                            id: existing_hash.to_string(),
                        }),
                        repo_key: Some(repo_key),
                    });
                }
                match self.storage.size_of(&existing_hash).await {
                    Ok(s) => s as i64,
                    // `exists == true` but `size_of == NotFound` is
                    // infrastructure inconsistency (stat raced with a
                    // GC, or the adapter disagrees with itself).
                    // Surface as Invariant — loud, unexpected, not a
                    // user-facing domain error.
                    Err(DomainError::NotFound { .. }) => {
                        return Err(RegisterError::Other {
                            err: AppError::Domain(DomainError::Invariant(format!(
                                "storage.exists(&{existing_hash}) was true but size_of returned NotFound"
                            ))),
                            repo_key: Some(repo_key),
                        });
                    }
                    Err(e) => {
                        return Err(RegisterError::Other {
                            err: AppError::Domain(e),
                            repo_key: Some(repo_key),
                        });
                    }
                }
            }
        };

        // Build the new artifact row + event. Fresh ids — this is a
        // new registration in a new repository, not a duplicate of the
        // source row.
        let artifact_id = Uuid::new_v4();
        let now = Utc::now();
        // Bound `mut`: every caller (seed-import, OCI cross-repo blob
        // mount, and the cross-repo pull-dedup followers) may transition
        // the artifact to `Quarantined` before it is committed, per the
        // generalized gate below, so the single commit persists the gated
        // state rather than this permissive initial one. Only a
        // `quarantineDuration: 0` policy leaves it `None`.
        let mut artifact = Artifact {
            id: artifact_id,
            repository_id,
            name: coords.name.clone(),
            name_as_published: coords.name_as_published.clone(),
            version: coords.version.clone(),
            path: coords.path.clone(),
            size_bytes,
            sha256_checksum: existing_hash.clone(),
            sha1_checksum: legacy_sha1,
            md5_checksum: legacy_md5,
            content_type,
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: actor_to_uploaded_by(&actor),
            created_at: now,
            updated_at: now,
        };

        let stream_id = StreamId::artifact(artifact_id);
        let correlation_id = Uuid::new_v4();
        let ingested_event_id = Uuid::new_v4();
        let ingested_event = ArtifactIngested {
            artifact_id,
            repository_id,
            name: artifact.name.clone(),
            version: artifact.version.clone(),
            sha256: existing_hash,
            size_bytes: artifact.size_bytes,
            source: IngestSource::Direct,
            metadata: payload_metadata.clone(),
            // `register_by_hash` never splits — the bytes-payload is
            // already in CAS owned by the source; the per-artifact
            // payload_metadata stays inline.
            metadata_blob: None,
            // `register_by_hash` mints a per-repo row over
            // a CAS blob that already exists; there is no upstream
            // fetch on this path, so no Last-Modified hint to thread.
            // `None` matches the artifact row above; event + projection
            // stay bit-identical for projection-rebuild semantics.
            upstream_published_at: None,
        };

        let artifact_metadata = ArtifactMetadata {
            artifact_id,
            format: repo.format,
            metadata: payload_metadata,
            metadata_blob: None,
            properties: serde_json::Value::Object(Default::default()),
        };

        // ONCE-ONLY-APPEND: a genesis append. The register path reaches
        // here only for a freshly minted `artifact_id` — a repeat
        // registration of an existing row takes the dedup / catch-up-gate
        // branch instead — so the stream does not exist yet.
        let expected_version = read_unpaired_append_version(
            &*self.events,
            &stream_id,
            true,
            UnpairedAppend::GenesisAppend,
        )
        .await
        .map_err(|e| RegisterError::Other {
            err: e,
            repo_key: Some(repo_key.clone()),
        })?;

        // Everything from here to the single commit below resolves the
        // gate; the mint's own event is pushed onto `events` inside it, and
        // the commit carries both. The edges are built down there too, so
        // they ride the same call.

        // Quarantine-by-default, generalized to EVERY
        // `register_by_hash_inner` caller (issue #107 Item 1).
        //
        // Originally (#115 Item 1) this gate ran ONLY when
        // `quarantine_anchor_override = Some(anchor)` — exclusively the
        // seed-import path (`SeedImportUseCase` via
        // `RegisterExistingCasBlobRequest.seed_import_quarantine_anchor`).
        // Every OTHER caller — OCI cross-repo blob mount
        // (`handle_cross_mount`) and the cross-repo pull-dedup follower
        // re-registration (five call sites: OCI blobs/manifests +
        // pypi/npm/cargo/maven `upstream_pull.rs`) — passed `None` and
        // fell straight through to `RegisterOutcome::Fresh` with the row
        // still at `QuarantineStatus::None`: no policy resolution, no
        // scan enqueue, immediately downloadable (issue #107, HIGH). This
        // hoists the SAME gate out of the anchor-override branch so it
        // runs unconditionally:
        //
        // 1. Resolve the target repo's active policy (identical
        //    derivation to `ingest_inner`, ~line 2714 — same non-fatal
        //    fail-open-to-"no policy" handling on a projection-read
        //    error: aborting registration on a transient policy-read
        //    failure would make scanning a hard dependency of every
        //    mount/follower/seed registration, which the design
        //    explicitly avoids; the artifact still registers and an
        //    operator can manually rescan once the projection is back).
        // 2. Derive `scan_will_run` / `provenance_will_run` /
        //    `effective_duration_secs` — EXACT same derivations as
        //    `ingest_inner` (~lines 2739, 2787, 2826).
        // 3. `effective_duration_secs > 0`: transition `None ->
        //    Quarantined`, anchoring the window through the SAME shared
        //    `derive_quarantine_anchor` `ingest_inner` calls, over the
        //    same sources (ADR 0054). An explicit
        //    `quarantine_anchor_override` — the seed-import cutover's
        //    backdated anchor — short-circuits it and wins absolutely;
        //    otherwise the anchor is the minimum of the registration
        //    instant, the live content-level age evidence, and the
        //    referenced-tree-descendant carve-out's `now -
        //    effective_duration`. The carve-out uses the same shared
        //    resolver (`resolve_released_parent_trust_fail_safe`) — so
        //    the same conditional-on-inherited-trust condition and the
        //    same fail-safe-on-lookup-error posture: a failed topology
        //    lookup degrades to "not a descendant" and a failed parent
        //    read to "that parent is not released", both of which mean
        //    the full window, never the zero window.
        //
        //    Sharing the derivation is what makes the invariant hold:
        //    one artifact in one repository gets ONE quarantine window,
        //    whether its row was minted by `ingest_inner` (the leader of
        //    a pull-through coalesce), by a coalesced follower
        //    re-registering here, or by a cross-repo mount. Both inputs
        //    are caller-independent — the carve-out reads the repo's
        //    own topology ("is this content already a
        //    `content_references` target of some other already-ingested
        //    artifact in THIS repo") and those parents' own statuses,
        //    and the age evidence is content-level. Anything
        //    caller-dependent would make the hold depend on which racer
        //    won the dedup.
        //
        //    The trusted-upstream source is absent on this path: it mints
        //    a per-repo row over content already in CAS with no upstream
        //    fetch, so there is no publish-time hint in scope
        //    (`upstream_published_at` is `None` on both the row and the
        //    event, above). Reaching for the value the LEADER observed
        //    through ITS mapping is exactly the cross-repository transit
        //    the model forbids.
        //    `effective_duration_secs == 0` (operator permissive
        //    opt-out): skip the quarantine transition — the artifact
        //    stays `None`/downloadable — but `ScanRequested` +
        //    the job-row enqueues below still fire per `scan_will_run` /
        //    `provenance_will_run`, mirroring `ingest_inner`'s identical
        //    permissive-mode behaviour (bad findings still reject via
        //    `Artifact::reject_from_scan`).
        // 4. Land whatever combination of `ArtifactQuarantined` +
        //    `ScanRequested` + the `Scan`/`ProvenanceVerify` job-row
        //    enqueues applies on the SAME commit as the mint — one
        //    `commit_transition_with_enqueues` for `ArtifactIngested`, the
        //    gate's events, the artifact row in its final gated state, its
        //    metadata, the job rows and the `primary_content` edge (ADR
        //    0002/0004 no-strand), which is `ingest_inner`'s own shape. The
        //    atomicity has to span the mint, not just the gate: a gate in
        //    its own commit is atomic with itself while the mint it follows
        //    has already published a servable artifact, so its failure
        //    leaves one behind that is never scanned and owes a verdict
        //    nothing records. See the commit site for that remainder in
        //    full.
        //    `trigger_source` on the enqueued jobs distinguishes the caller
        //    class: `"seed-import"` when the caller supplied a backdated
        //    anchor, `"register-by-hash"` otherwise (mount + follower
        //    callers, which always pass `None`). A fully waived policy —
        //    `quarantineDuration: 0` AND `scanBackends: []` AND
        //    `provenanceMode: off` — appends and enqueues nothing, so the
        //    commit carries the bare mint and the artifact stays `None`,
        //    matching `ingest_inner`'s identical case.
        //
        // **Not** `ScanWaived`, **not** permissive (when duration > 0). A
        // dirty scan still transitions the artifact to `Rejected` via
        // `Artifact::reject_from_scan`; the release authority gate is
        // unchanged. This path stamps the *time* anchor AND requests the
        // scan/provenance verdicts that authority depends on.
        //
        // Consequence (intentional and policy-consistent, not a bug):
        // registering unsigned content into a repo with
        // `provenance_mode: Required` and a provenance-capable format
        // leaves the artifact HELD (`Quarantined`, 503, `Pending` at the
        // release gate) until a signature arrives — indefinitely if none
        // ever does. The observation window is not a signing deadline
        // (ADR 0039's 2026-09-12 amendment, D1/D4), so the anchor this fn
        // stamps does not bound the provenance axis.
        //
        // Both halves are shared with the catch-up a repeat runs
        // ([`Self::dedup_or_catch_up_gate`]) rather than re-derived there:
        // the gate a repeat lands has to be the gate the mint would have
        // landed, and two copies of this derivation could disagree about
        // the same policy.
        let gate = self
            .resolve_register_gate(repository_id, artifact_id, &scan_enqueue_format)
            .await;

        // The batch opens with the mint's own genesis event and the gate
        // appends to it, so the artifact's first and only commit carries
        // its final gated state.
        let mut events: Vec<EventToAppend> = vec![EventToAppend {
            event_id: ingested_event_id,
            event: DomainEvent::ArtifactIngested(ingested_event),
        }];
        let applied = self
            .apply_register_gate(
                &mut artifact,
                &gate,
                quarantine_anchor_override,
                trigger_source,
                &scan_enqueue_format,
                now,
            )
            .await
            .map_err(|e| RegisterError::Other {
                err: AppError::Domain(e),
                repo_key: Some(repo_key.clone()),
            })?;
        events.extend(applied.events);
        let enqueues = applied.enqueues;

        // The registration's refcount edges, committed WITH the row that
        // claims them. This path mints a per-repo artifact over a CAS blob
        // the source repository's artifact already holds, so the new row
        // needs its own `primary_content` claim: CAS deduplicates, and
        // without this edge the new artifact counts zero against bytes it
        // shares with the source. Release and purge that sibling and the
        // storage GC's count reaches zero with this artifact still live and
        // servable — a missing edge does not delay collection, it brings it
        // forward. No `metadata_blob` edge: `register_by_hash` never splits
        // (the bytes are already in CAS, owned by the source).
        //
        // A failed edge now fails the registration, which is the recoverable
        // direction: the mount/follower/seed caller retries, where an
        // edgeless committed artifact cannot be repaired from the artifact
        // row alone by anything in the request path.
        let edges = Self::ingest_edges(
            &artifact,
            repository_id,
            // `register_by_hash` never splits the payload metadata into CAS.
            None,
            &claimed_edges,
            now,
        );

        // ONE commit, carrying the mint AND the gate it resolved above:
        // `ArtifactIngested`, the `ArtifactQuarantined` / `ScanRequested`
        // the gate produced, the artifact row in its final gated state,
        // its metadata, the `Scan` / `ProvenanceVerify` job rows and the
        // `primary_content` edge land in one transaction or none at all
        // (ADR 0002/0004 no-strand), exactly as `ingest_inner`'s own
        // single commit does.
        //
        // Splitting this — minting first and gating in a follow-on commit
        // — is what the shape must never go back to. The mint alone
        // publishes a SERVABLE artifact: `QuarantineStatus::None` is the
        // most permissive state in the system, `Artifact::is_downloadable`
        // admits it and the default `ReleasedOnly` index mode serves it.
        // So a failure of the second commit leaves exactly the remainder
        // nothing in the request path can repair — a servable artifact
        // with one `ArtifactIngested` on its stream, no quarantine anchor,
        // and no `jobs` row to make anyone aware a verdict is owed. The
        // atomicity that matters is therefore between the mint and the
        // gate, not merely within the gate.
        self.lifecycle
            .commit_transition_with_enqueues(
                &artifact,
                AppendEvents {
                    stream_id,
                    expected_version,
                    events,
                    correlation_id,
                    causation_id: None,
                    actor: Actor::Api(actor),
                },
                Some(artifact_metadata),
                &enqueues,
                &edges,
            )
            .await
            .map_err(|e| RegisterError::Other {
                err: AppError::Domain(e),
                repo_key: Some(repo_key.clone()),
            })?;

        // Emitted only when the gate resolved to something, so a fully
        // waived policy (nothing appended, nothing enqueued) stays silent.
        if gate.quarantined || gate.scan_will_run || gate.provenance_will_run {
            tracing::info!(
                %artifact_id,
                trigger_source,
                quarantined = gate.quarantined,
                anchor_source = ?applied.anchor_source,
                scan_will_run = gate.scan_will_run,
                provenance_will_run = gate.provenance_will_run,
                "register_by_hash: quarantine/scan/provenance gate resolved"
            );
        }

        // Late-joiner provenance self-clear — the same post-commit hook
        // `ingest_inner` runs, behind this path's own single commit, so the
        // quarantine it may clear is already durable. The OCI cross-repo
        // blob mount lands a fresh per-repo row over content whose subject
        // may already be verified in this repo.
        self.resolve_late_joiner_clearance(
            &artifact,
            gate.provenance_mode,
            gate.quarantined,
            &scan_enqueue_format,
        )
        .await;

        tracing::info!(
            %artifact_id,
            %repository_id,
            hash = %artifact.sha256_checksum,
            ?source_repo,
            "registered_by_hash"
        );

        // Transitive prefetch cascade enqueue hook — the second
        // producer of a cascade root, behind the SAME gate as
        // `ingest_inner`'s: the repository's `TransitiveDeps` trigger
        // AND the format's answer to whether this artifact is the
        // document a walk would read. Covers the OCI cross-repo
        // blob-mount and any future hash-only registration path, so the
        // cascade is event-driven uniformly across both ingest entry
        // points.
        //
        // Delegated rather than mirrored. The two hooks' only
        // requirement has always been that they agree — a root minted
        // over content already in CAS is the same warm-up walk, stamping
        // the same pair — and a copy is how they stop agreeing: this one
        // was a copy, and it would have been the half of the gate a
        // reader could not find. `suppress_cascade_seed` is `false`
        // because registration has no cascade-internal caller: a
        // `prefetch` leaf-ingest goes through `ingest_with_verification`,
        // never through here, so this path is always a seed.
        self.enqueue_prefetch_cascade(
            false,
            repo.prefetch_policy
                .triggers
                .contains(&hort_domain::entities::repository::PrefetchTrigger::TransitiveDeps),
            Self::artifact_carries_dependency_specs(handler, &artifact.path),
            artifact.id,
            repository_id,
            &scan_enqueue_format,
            CASCADE_PRODUCER_REGISTER_BY_HASH,
        )
        .await;

        Ok(RegisterOutcome::Fresh {
            artifact,
            ingested_event_id,
            repo_key,
        })
    }

    /// Resolve the target repository's active policy and the three gate
    /// axes derived from it — identical derivation to `ingest_inner`'s
    /// [`Self::resolve_scan_and_provenance_decision`], over the same
    /// sources.
    ///
    /// Policy-lookup failure is non-fatal: log and treat as "no policy
    /// applies". Aborting a registration on a transient projection-read
    /// failure would make scanning a hard dependency of every mount /
    /// follower / seed registration, which the design explicitly avoids —
    /// the artifact still registers and an operator can rescan once the
    /// projection is back.
    ///
    /// Shared by the mint and by the catch-up a repeat runs, so the gate a
    /// repeat lands is the gate the mint would have landed: two copies of
    /// this derivation could disagree about the same policy, and then
    /// "this artifact has no gate result" would be answered against a
    /// different gate from the one that runs.
    async fn resolve_register_gate(
        &self,
        repository_id: Uuid,
        artifact_id: Uuid,
        scan_enqueue_format: &str,
    ) -> RegisterGate {
        let matched_policy: Option<ScanPolicyProjection> =
            resolve_active_policy_for_repo(&*self.policy_projections, repository_id)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(
                        artifact_id = %artifact_id,
                        repository_id = %repository_id,
                        error = %e,
                        "register_by_hash: policy_projections.list_active failed; \
                         skipping scan auto-enqueue (artifact still registers)",
                    );
                    None
                });

        let scan_will_run = match matched_policy.as_ref() {
            Some(p) => !p.scan_backends.is_empty(),
            None => !DefaultPolicy::block_on_critical_default_backends().is_empty(),
        };
        let provenance_mode = matched_policy
            .as_ref()
            .map(|p| p.provenance_mode)
            .unwrap_or_default();
        let provenance_will_run = provenance_mode != ProvenanceMode::Off
            && self
                .provenance_capable_formats
                .contains(scan_enqueue_format);
        let effective_duration_secs: i64 = matched_policy
            .as_ref()
            .map(|p| p.quarantine_duration_secs)
            .unwrap_or_else(DefaultPolicy::quarantine_duration_secs);

        RegisterGate {
            matched_policy,
            scan_will_run,
            provenance_mode,
            provenance_will_run,
            effective_duration_secs,
            quarantined: effective_duration_secs > 0,
        }
    }

    /// Apply a resolved [`RegisterGate`] to `artifact`: transition it to
    /// `Quarantined` when the window applies, and build the events the
    /// gate appends plus the job rows it enqueues.
    ///
    /// Returns them rather than committing, because they belong in the
    /// caller's single [`ArtifactLifecyclePort::commit_transition_with_enqueues`]
    /// — the mint's, carrying `ArtifactIngested` alongside them, or a
    /// catch-up's, carrying them alone.
    async fn apply_register_gate(
        &self,
        artifact: &mut Artifact,
        gate: &RegisterGate,
        quarantine_anchor_override: Option<DateTime<Utc>>,
        trigger_source: &str,
        scan_enqueue_format: &str,
        now: DateTime<Utc>,
    ) -> DomainResult<AppliedRegisterGate> {
        let artifact_id = artifact.id;
        let repository_id = artifact.repository_id;
        // Threaded out to the caller's gate log so an operator can tell
        // WHICH source anchored the window without reconstructing the
        // evidence.
        let mut anchor_source = AnchorSource::Mint;
        let mut events: Vec<EventToAppend> = Vec::new();

        if gate.quarantined {
            // The SAME assembly `ingest_inner` runs, over the same
            // sources — which is what makes the leader/follower asymmetry
            // disappear as a property of the model rather than as a patch
            // at each call site. A follower minting its row over
            // already-resident CAS content reads the same content-level
            // age evidence the leader read, so the two agree on the
            // anchor whichever of them won the dedup race.
            //
            // That includes the descendant carve-out's two halves — the
            // TOPOLOGY question ("is this content already a
            // `content_references` target of some OTHER already-ingested
            // artifact in this repository") and the TRUST question ("is
            // at least one of those referencing parents `Released`").
            // Neither is a fact about the minting path, which is what
            // lets the mint (whose edges ride the commit this feeds) and
            // a catch-up (whose row has carried its edges since its mint)
            // share one resolver: `is_referenced_tree_descendant` filters
            // `primary_content` / `metadata_blob` out as
            // self-referential, so the topology answers the same whether
            // or not this artifact's own edges are written yet.
            //
            // It is also why a catch-up does not punish content that has
            // been resident for weeks with a fresh full window: the row's
            // own `created_at` is part of the content-level age evidence
            // by the time a repeat runs, so the window is anchored on when
            // hort first held these bytes and the artifact becomes
            // releasable as soon as the verdict this gate requests lands.
            //
            // `trusted_upstream_published_at` is unconditionally `None`
            // here: this path mints a per-repo row over content already
            // in CAS with no upstream fetch, so there is no publish-time
            // hint in scope (`upstream_published_at` is `None` on both
            // the row and the event). Reaching for the value the LEADER
            // observed through ITS repository's mapping is exactly the
            // transit this model forbids — the opt-in is a per-mapping
            // trust statement, and an untrusted mirror's claim must not
            // shorten a repository proxying the genuine upstream.
            let derived = derive_mint_anchor(
                &*self.artifacts,
                &*self.content_references,
                MintEvidence {
                    minted_at: now,
                    window_secs: gate.effective_duration_secs,
                    // The seed-import cutover's backdated anchor. Absolute
                    // precedence: an explicit anchor is never overridden by
                    // a derived one, in either direction — and it skips
                    // both of the assembly's own probes, which could only
                    // spend round-trips on values nothing reads.
                    explicit_override: quarantine_anchor_override,
                    trusted_upstream_published_at: None,
                    repository_id,
                    artifact_id,
                    sha256: &artifact.sha256_checksum,
                },
            )
            .await;
            let anchor = derived.anchor();
            anchor_source = derived.source;
            let quarantine_event = artifact.quarantine(anchor)?;
            events.push(EventToAppend::new(DomainEvent::ArtifactQuarantined(
                quarantine_event,
            )));
            // Same stamp `ingest_inner`'s mint applies: the row this
            // method's caller returns is rendered straight into a `503` by
            // the post-coalesce cross-repo branch of every format's
            // pull-through, so it has to carry the window just derived.
            self.stamp_transient_hold(
                artifact,
                anchor,
                gate.effective_duration_secs,
                gate.provenance_mode,
            )
            .await;
        }
        if gate.scan_will_run {
            events.push(EventToAppend {
                event_id: Uuid::new_v4(),
                event: DomainEvent::ScanRequested(ScanRequested {
                    artifact_id,
                    scanner: gate
                        .matched_policy
                        .as_ref()
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| "default".to_string()),
                }),
            });
        }

        let mut enqueues: Vec<IngestEnqueue> = Vec::new();
        if gate.scan_will_run {
            enqueues.push(IngestEnqueue::Scan {
                format: scan_enqueue_format.to_string(),
                priority: scan_queue_priority(trigger_source),
                trigger_source: trigger_source.to_string(),
            });
        }
        if gate.provenance_will_run {
            enqueues.push(IngestEnqueue::ProvenanceVerify {
                priority: queue_priority(PROVENANCE_VERIFY_KIND, trigger_source),
                trigger_source: trigger_source.to_string(),
            });
        }

        Ok(AppliedRegisterGate {
            events,
            enqueues,
            anchor_source,
        })
    }

    /// The answer a same-path-same-hash repeat gets: `Duplicate`, or — when
    /// the row it found has no gate result — the gate it never got, landed
    /// now.
    ///
    /// # Why the dedup check is gate-aware at all
    ///
    /// The guard above answers `Duplicate` *before* any policy resolution
    /// and before the gate, and the OCI mount maps that to `201`. So an
    /// artifact whose gate commit never landed stayed ungated **forever,
    /// even if the same mount was repeated**: a `skopeo copy` or a re-tag
    /// somebody ran again reported success and changed nothing. The
    /// resulting row is servable, carries one `ArtifactIngested` and
    /// nothing else, and owes a scan verdict that nothing records — in a
    /// repository whose policy both quarantines and scans.
    ///
    /// Making the repeat heal the row is what removes the need for a
    /// backfill sweep over existing installations: the healing rides the
    /// path that is repeated anyway.
    ///
    /// # The criterion: what "no gate result" means
    ///
    /// Three conjuncts. Each carries a different part of the question, and
    /// none of them is redundant.
    ///
    /// 1. **`quarantine_status == None`.** The cheap necessary condition,
    ///    and it costs nothing: the dedup hit already carries the whole
    ///    row. A gate that ran with `quarantine_duration_secs > 0` left
    ///    `Quarantined`, and every later lifecycle transition moves the
    ///    column further (`Released` / `Rejected` / `ScanIndeterminate`) —
    ///    no transition in the domain ever returns it to `None`. So a
    ///    non-`None` status is itself gate output. It is also the
    ///    fail-closed direction: whatever decided a terminal state decided
    ///    it on evidence, and a mount must not undo that with a late
    ///    window. Only the permissive case (`duration == 0`) leaves a
    ///    gated row at `None`, which is why this is necessary and not
    ///    sufficient.
    ///
    /// 2. **No `ArtifactQuarantined` and no `ScanRequested` on the
    ///    artifact's own stream.** These two are the gate's entire durable
    ///    output. Its `Scan` / `ProvenanceVerify` job rows are **not**
    ///    evidence: the scan-row retention sweep deletes them once the
    ///    scan is done, so wherever job rows are pruned a missing
    ///    `kind='scan'` row is just as true of an artifact that was
    ///    scanned and rejected as of one that was never gated. The
    ///    missing *event* is the evidence; the missing row is not.
    ///
    ///    Deliberately not "has anything at all happened to this
    ///    artifact": a `ScanCompleted` that a `cronRescanTick` drove is
    ///    not this gate, and the observation window the gate owed is still
    ///    missing. What protects a verdict another mechanism reached is
    ///    conjunct 1, re-read inside the pairing below.
    ///
    /// 3. **The policy governing the row now expects at least one of those
    ///    two events** ([`RegisterGate::appends_a_durable_event`]). The
    ///    question is per axis because the gate is: a fully waived policy
    ///    (`quarantineDuration: 0` AND `scanBackends: []`) legitimately
    ///    appends nothing, so by conjuncts 1 and 2 alone its rows are
    ///    indistinguishable from a broken one — and re-gating them would
    ///    turn every mount into a re-gate. That row is healthy and looks
    ///    the most like the broken one; this conjunct is what separates
    ///    them.
    ///
    ///    It is also what makes the criterion **self-extinguishing**, which
    ///    is what keeps idempotence: the catch-up appends at least one of
    ///    the two events conjunct 2 looks for, so conjunct 2 is false for
    ///    every later repeat. The provenance axis is excluded for exactly
    ///    that reason and not as an oversight — `provenance_will_run`
    ///    enqueues a job row and appends **no** event, so a criterion that
    ///    admitted it would re-run the gate on every repeat of a
    ///    scan-waived, provenance-only policy and never terminate.
    ///
    /// ## What the scan axis does and does not carve out for constituents
    ///
    /// The provenance axis has a constituent carve-out —
    /// [`is_parent_gated_blob_constituent`](crate::use_cases::referenced_descendant::is_parent_gated_blob_constituent):
    /// a config/layer blob can never carry an attestation of its own, so
    /// it legitimately has no verdict and its clearance comes from the
    /// parent's cascade. **The scan axis has no equivalent, and this
    /// criterion deliberately does not invent one.** `scan_will_run` is
    /// `!scan_backends.is_empty()` at both mint sites and at neither is it
    /// conditioned on membership, so every row minted into a scanning
    /// repository gets its *own* `ScanRequested`. A constituent without
    /// one was therefore not gated either, and healing it once is correct.
    /// Because the criterion self-extinguishes, "once" is the whole cost
    /// even where the population is large.
    ///
    /// The two axes are asymmetric **by nature** and not merely in the
    /// current implementation, which is why there is nothing here to
    /// mirror. The provenance carve-out rests on a blob never being able
    /// to *acquire* an attestation — the OCI referrers `subject` is a
    /// manifest descriptor and cosign signs manifest digests — so the
    /// verify has no reachable outcome. A blob is the opposite case for
    /// scanning: `OciFormatHandler::scan_kind` classifies it
    /// `ArtifactKind::OciBlob` precisely because its bytes are the
    /// package surface a scanner examines. A layer blob can reach a
    /// verdict, so it is owed one.
    ///
    /// ## The one shape this criterion cannot tell apart
    ///
    /// [`Self::ingest_signature_manifest`] deliberately mints a pure
    /// Sigstore-bundle referrer at `quarantine_status = None` with no
    /// `ScanRequested` — quarantining a signature is a category error —
    /// and that row is state-identical to a broken one. It is not
    /// reachable here today: the cross-mount caller registers under the
    /// `blobs/` path prefix and a signature manifest lives under
    /// `manifests/` (disjoint by construction), the coalesced-follower
    /// manifest registration only runs when no row in the repository holds
    /// those bytes at all, the non-OCI follower paths have no signature
    /// manifests, and seed-import builds `<name>/<version>`. A future
    /// `register_by_hash` caller that CAN land on a pure-signature
    /// manifest's `(path, hash)` has to re-open this: the heal would
    /// quarantine it once.
    ///
    /// # Concurrency, and what the loser answers
    ///
    /// The decision is derived from stored evidence and committed behind
    /// an optimistic append, which is [`ArtifactAtVersion`]'s contract, so
    /// the version is read **beside** the evidence and never through
    /// [`read_unpaired_append_version`]. `load` (not `pair`) re-reads the
    /// artifact row *after* the version, so a verdict that landed between
    /// the two is in the row — conjunct 1 is re-checked on it — and a
    /// verdict that lands after both fails this append. Two simultaneous
    /// repeats therefore land ONE gate: the second fails the version
    /// check instead of adding a second window and a second scan request.
    ///
    /// **Every failure from here answers `Duplicate`** — the pairing, the
    /// gate, the commit, the `Conflict` a concurrent repeat earns. That is
    /// the answer this path gave before the catch-up existed, over a row
    /// the winner has already healed: the registration is complete and the
    /// caller's mount succeeded, so an opportunistic heal must never turn
    /// a `201` into a `500`. A repeat is a retry by nature, and the next
    /// one retries the heal too.
    async fn dedup_or_catch_up_gate(
        &self,
        existing: Artifact,
        quarantine_anchor_override: Option<DateTime<Utc>>,
        trigger_source: &str,
        scan_enqueue_format: &str,
        actor: &ApiActor,
    ) -> Artifact {
        // Conjunct 1, on the row the dedup already holds — free, and it
        // short-circuits every gated row in a quarantining repository
        // before any further I/O.
        if existing.quarantine_status != QuarantineStatus::None {
            return existing;
        }

        let artifact_id = existing.id;
        let repository_id = existing.repository_id;

        // The evidence, the append version and a re-read of the row, from
        // ONE observation. `OverCapStream::Tolerate` here with the refusal
        // left to `evidence()` below: an over-cap stream is a stream whose
        // tail a capped read cannot prove it reached, and a prefix cannot
        // show that the gate's events are absent — only that they are
        // absent from the oldest `STREAM_EVENT_CAP` of them.
        let paired = match ArtifactAtVersion::load(
            &*self.artifacts,
            &*self.events,
            artifact_id,
            OverCapStream::Tolerate,
        )
        .await
        {
            Ok(paired) => paired,
            Err(e) => {
                tracing::warn!(
                    %artifact_id,
                    error = %e,
                    "register_by_hash: could not read the deduplicated row's stream, so \
                     whether its gate ran is unknown; answering duplicate unchanged \
                     (the next repeat re-checks)"
                );
                return existing;
            }
        };

        // Conjunct 1 again, on the freshly loaded row: a verdict that
        // landed between the version read and the row read is here and not
        // in the version, so this is the half of the fail-closed pair
        // `load` provides (the append losing is the other).
        if paired.artifact().quarantine_status != QuarantineStatus::None {
            return paired.into_artifact();
        }

        // Conjunct 2.
        let gate_output_present = match paired.evidence() {
            Ok(stream) => carries_register_gate_output(stream),
            Err(e) => {
                tracing::warn!(
                    %artifact_id,
                    error = %e,
                    "register_by_hash: the deduplicated row's stream breached the event cap, \
                     so a capped read cannot show its gate is missing; answering duplicate \
                     unchanged"
                );
                true
            }
        };
        if gate_output_present {
            return paired.into_artifact();
        }

        // Conjunct 3.
        let gate = self
            .resolve_register_gate(repository_id, artifact_id, scan_enqueue_format)
            .await;
        if !gate.appends_a_durable_event() {
            return paired.into_artifact();
        }

        // Applying the gate and committing it are ONE fallible step with
        // ONE answer, rather than two arms: everything that can go wrong
        // from here leaves the row exactly as the caller already had it,
        // and says the same thing about it.
        let (artifact, anchor_source) = match self
            .commit_catch_up_gate(
                &paired,
                &gate,
                quarantine_anchor_override,
                trigger_source,
                scan_enqueue_format,
                actor,
            )
            .await
        {
            Ok(healed) => healed,
            Err(e) => {
                tracing::warn!(
                    %artifact_id,
                    error = %e,
                    "register_by_hash: the gate catch-up did not land (a Conflict is a \
                     concurrent repeat that landed the same gate first); answering \
                     duplicate unchanged"
                );
                return paired.into_artifact();
            }
        };

        tracing::info!(
            %artifact_id,
            %repository_id,
            trigger_source,
            quarantined = gate.quarantined,
            anchor_source = ?anchor_source,
            scan_will_run = gate.scan_will_run,
            provenance_will_run = gate.provenance_will_run,
            "register_by_hash: repeat caught up the missing quarantine/scan gate"
        );

        // The same post-commit hook the mint runs, behind this path's own
        // single commit, so the quarantine it may clear is already durable.
        self.resolve_late_joiner_clearance(
            &artifact,
            gate.provenance_mode,
            gate.quarantined,
            scan_enqueue_format,
        )
        .await;

        // `Duplicate`, still: no second `ArtifactIngested` and no second
        // row, so the metric label stays truthful about the registration.
        // The artifact returned is the HEALED row — every format's
        // post-coalesce cross-repo branch renders exactly this row into
        // its `503`, and the pre-catch-up row would advertise a
        // deadline-unknown constant over a window that now exists.
        artifact
    }

    /// The catch-up's whole write: apply `gate` to a clone of the paired
    /// row and commit it as **one** transition. Returns the healed row and
    /// the anchor source for the caller's log.
    ///
    /// ONE commit, exactly as the mint's gate is one commit: the
    /// `ArtifactQuarantined` / `ScanRequested` the gate produced, the row
    /// in its gated state and the `Scan` / `ProvenanceVerify` job rows land
    /// together or not at all (ADR 0002/0004 no-strand). An `Err` therefore
    /// means nothing of the gate landed and the row is untouched, which is
    /// what lets the caller answer `Duplicate` over it.
    ///
    /// No edges and no metadata, which is not an omission: this is the
    /// gate, not the mint. The row's `primary_content` claim and its
    /// `artifact_metadata` row committed with its own `ArtifactIngested` —
    /// a row that lost only its gate is repairable precisely because the
    /// mint's own claims are already durable. Re-claiming *this repeat's*
    /// edges would instead write a set the row never claimed.
    ///
    /// The `expected_version` is the paired read's, not a fresh one: it is
    /// what makes a verdict committed since that read fail this append
    /// rather than be overwritten by it, and it is the whole reason two
    /// simultaneous repeats land one gate.
    async fn commit_catch_up_gate(
        &self,
        paired: &ArtifactAtVersion,
        gate: &RegisterGate,
        quarantine_anchor_override: Option<DateTime<Utc>>,
        trigger_source: &str,
        scan_enqueue_format: &str,
        actor: &ApiActor,
    ) -> DomainResult<(Artifact, AnchorSource)> {
        // ONCE-ONLY-APPEND: the gate's own output is what gates it.
        // `carries_register_gate_output` refuses this path for any stream
        // that already holds an `ArtifactQuarantined` or a
        // `ScanRequested`, and those are exactly the events the batch
        // below appends — so the gate runs at most once per artifact, and
        // the simultaneous-repeat case the paired version exists for
        // lands one of them and conflicts the other.
        let mut artifact = paired.artifact().clone();
        let applied = self
            .apply_register_gate(
                &mut artifact,
                gate,
                quarantine_anchor_override,
                trigger_source,
                scan_enqueue_format,
                Utc::now(),
            )
            .await?;
        self.lifecycle
            .commit_transition_with_enqueues(
                &artifact,
                AppendEvents {
                    stream_id: paired.stream_id().clone(),
                    expected_version: paired.expected_version(),
                    events: applied.events,
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: Actor::Api(actor.clone()),
                },
                None,
                &applied.enqueues,
                &[],
            )
            .await?;
        Ok((artifact, applied.anchor_source))
    }
}

/// Does this artifact's stream carry the `register_by_hash` gate's own
/// output?
///
/// `ArtifactQuarantined` (the observation window) and `ScanRequested` (the
/// verdict the release authority depends on) are the gate's entire durable
/// trace, which is why the question is asked of the *events* and not of
/// the `jobs` table — see
/// [`IngestUseCase::dedup_or_catch_up_gate`] for the criterion this
/// answers conjunct 2 of, and for why a `ScanCompleted` some other
/// mechanism drove is deliberately not counted here.
///
/// The stream is read through [`ArtifactAtVersion`], whose `stream_id` is
/// built by [`StreamId::artifact`]. That constructor is the only correct
/// way to reach these events: `events.stream_id` carries an `artifact-`
/// prefix, so a lookup by the bare UUID matches nothing and returns a
/// silent zero — which would read here as "the gate never ran" for every
/// artifact in the system.
fn carries_register_gate_output(stream: &[PersistedEvent]) -> bool {
    stream.iter().any(|persisted| {
        matches!(
            persisted.event,
            DomainEvent::ArtifactQuarantined(_) | DomainEvent::ScanRequested(_)
        )
    })
}

/// The `register_by_hash` gate's policy-derived decisions, resolved once by
/// [`IngestUseCase::resolve_register_gate`] and applied by
/// [`IngestUseCase::apply_register_gate`].
struct RegisterGate {
    /// The matched operator policy, or `None` when the hardcoded
    /// `DefaultPolicy` applies. Retained because the `ScanRequested`
    /// payload carries its name.
    matched_policy: Option<ScanPolicyProjection>,
    /// The operator's `scan_backends` is non-empty (an empty list is
    /// scanning waived), or no policy matched and `DefaultPolicy` scans.
    scan_will_run: bool,
    /// The resolved provenance mode — threaded to the hold stamp and the
    /// post-commit late-joiner clearance.
    provenance_mode: ProvenanceMode,
    /// `mode != Off` AND some registered verifier applies to this format.
    provenance_will_run: bool,
    /// The observation-window length. `0` is the operator's explicit
    /// permissive opt-out and is honoured verbatim.
    effective_duration_secs: i64,
    /// `effective_duration_secs > 0`.
    quarantined: bool,
}

impl RegisterGate {
    /// Does this gate append at least one event to the artifact's stream?
    ///
    /// The **only** half of the gate a later reader can observe, and so the
    /// only half a "did this artifact's gate ever run" question may rest
    /// on. The provenance axis is absent on purpose: it enqueues a job row
    /// and appends nothing, and job rows are pruned — see conjunct 3 on
    /// [`IngestUseCase::dedup_or_catch_up_gate`] for why admitting it
    /// would make the catch-up non-terminating.
    fn appends_a_durable_event(&self) -> bool {
        self.quarantined || self.scan_will_run
    }
}

/// What applying a [`RegisterGate`] produced, for the caller's single
/// commit to carry.
struct AppliedRegisterGate {
    /// `ArtifactQuarantined` and/or `ScanRequested`, in that order.
    events: Vec<EventToAppend>,
    /// The `Scan` / `ProvenanceVerify` job rows.
    enqueues: Vec<IngestEnqueue>,
    /// Which source anchored the window — observability only.
    anchor_source: AnchorSource,
}

/// Internal return shape for [`IngestUseCase::register_by_hash_inner`].
/// Lets the outer wrapper distinguish fresh commits from same-path-
/// same-hash dedup hits for metric classification — the dedup path
/// emits `hort_ingest_total{result="duplicate"}`, the fresh path emits
/// `result="registered_by_hash"`.
enum RegisterOutcome {
    Fresh {
        artifact: Artifact,
        ingested_event_id: Uuid,
        repo_key: String,
    },
    Duplicate {
        artifact: Artifact,
        repo_key: String,
        claimed_edges_written: u64,
    },
}

/// Internal error shape for [`IngestUseCase::register_by_hash_inner`].
///
/// `MetadataTooLarge` is broken out as its own variant so the outer
/// wrapper can tag `hort_ingest_total{result="metadata_too_large"}`
/// directly — routing it through `classify_ingest_error` would
/// reclassify `DomainError::Validation` as `ValidationError` and
/// silently erase the cap-miss label (same reason `ingest`'s outer
/// short-circuits its own cap emission — see the comment above
/// `ingest`'s cap check).
///
/// `Other` carries a classified `AppError`; the outer runs it through
/// `classify_ingest_error` and emits the result label with the
/// standard ingest-error taxonomy.
enum RegisterError {
    MetadataTooLarge {
        err: AppError,
        repo_key: Option<String>,
    },
    Other {
        err: AppError,
        repo_key: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use metrics::{Key, SharedString};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use metrics_util::{CompositeKey, MetricKind};

    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::repository::{Repository, RepositoryFormat};
    use hort_domain::events::{DomainEvent, MAX_EVENT_JSON_BYTES};
    use hort_domain::ports::format_handler::{GroupMembership, MetadataStrategy};

    use super::*;
    use crate::metrics::capture_metrics;
    use crate::use_cases::test_support::*;

    // -- Metric assertion helpers -------------------------------------------

    type MetricEntry = (
        CompositeKey,
        Option<metrics::Unit>,
        Option<SharedString>,
        DebugValue,
    );

    fn find_metric<'a>(
        entries: &'a [MetricEntry],
        kind: MetricKind,
        metric_name: &str,
        expected_labels: &[(&str, &str)],
    ) -> Option<&'a MetricEntry> {
        entries.iter().find(|(ck, _, _, _)| {
            ck.kind() == kind
                && ck.key().name() == metric_name
                && expected_labels.iter().all(|(k, v)| {
                    ck.key()
                        .labels()
                        .any(|label| label.key() == *k && label.value() == *v)
                })
        })
    }

    /// Assert that the snapshot contains a counter with the given name, labels,
    /// and value. Labels are matched as a superset (all expected labels must
    /// match; extra labels permitted).
    fn assert_counter(
        entries: &[MetricEntry],
        metric_name: &str,
        expected_labels: &[(&str, &str)],
        expected_value: u64,
    ) {
        match find_metric(entries, MetricKind::Counter, metric_name, expected_labels) {
            Some((_, _, _, DebugValue::Counter(got))) => assert_eq!(
                *got, expected_value,
                "counter {metric_name} with {expected_labels:?} had value {got}, expected {expected_value}"
            ),
            Some(_) => panic!("metric {metric_name} is not a counter"),
            None => {
                let names: Vec<&str> = entries.iter().map(|(ck, _, _, _)| ck.key().name()).collect();
                panic!(
                    "expected counter {metric_name} with {expected_labels:?} not found; seen: {names:?}"
                );
            }
        }
    }

    /// Assert that the snapshot contains a histogram with the given name and
    /// labels and that at least one sample was recorded.
    fn assert_histogram_has_sample(
        entries: &[MetricEntry],
        metric_name: &str,
        expected_labels: &[(&str, &str)],
    ) {
        match find_metric(entries, MetricKind::Histogram, metric_name, expected_labels) {
            Some((_, _, _, DebugValue::Histogram(samples))) => assert!(
                !samples.is_empty(),
                "histogram {metric_name} with {expected_labels:?} has no samples"
            ),
            Some(_) => panic!("metric {metric_name} is not a histogram"),
            None => panic!("expected histogram {metric_name} with {expected_labels:?} not found"),
        }
    }

    /// Assert that NO metric in the snapshot has the given name.
    fn assert_metric_absent(entries: &[MetricEntry], metric_name: &str) {
        let found = entries
            .iter()
            .any(|(ck, _, _, _)| ck.key().name() == metric_name);
        assert!(
            !found,
            "metric {metric_name} unexpectedly present in snapshot"
        );
    }

    // Ensure `Key` stays imported — it's implicitly used via `CompositeKey.key()`.
    #[allow(dead_code)]
    fn _suppress_unused_key(_k: Key) {}

    /// Build a permissive global `ScanPolicyProjection`
    /// (`quarantine_duration_secs = 0`) and seed it onto the supplied
    /// projections mock so tests that don't exercise
    /// quarantine-by-default keep a no-quarantine baseline:
    /// no matched policy → Default fires → +1 `ArtifactQuarantined`
    /// transition. Seeding a permissive operator policy honours
    /// `Some(0)` and keeps the no-quarantine ingest path the test
    /// baseline.
    ///
    /// Tests that explicitly want to exercise the Default-policy fire
    /// construct their own use case
    /// without this seed.
    fn permissive_global_policy_projection() -> ScanPolicyProjection {
        use hort_domain::entities::scan_policy::{
            NegligibleAction, ProvenanceMode, ScanEnforcement, SeverityThreshold,
        };
        use hort_domain::events::PolicyScope;
        ScanPolicyProjection {
            policy_id: Uuid::from_u128(0x0046_0002_0000_0000_0000_0000_0000_0001),
            name: "permissive-test-default".to_string(),
            scope: PolicyScope::Global,
            severity_threshold: SeverityThreshold::Critical,
            quarantine_duration_secs: 0, // permissive — no quarantine on ingest
            require_approval: false,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            provenance_backends: vec!["cosign".to_string()],
            provenance_identities: Vec::new(),
            max_artifact_age_secs: None,
            license_policy: serde_json::Value::Null,
            archived: false,
            scan_backends: vec!["trivy".to_string()],
            rescan_interval_hours: 24,
            negligible_action: NegligibleAction::Ignore,
            enforcement: ScanEnforcement::Reject,
            stream_version: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// Seed the permissive global policy onto a fresh projections
    /// mock — keeps every existing test that does not explicitly
    /// seed its own policy on the no-quarantine baseline.
    fn seed_permissive_global_policy(projections: &MockPolicyProjectionRepository) {
        projections.insert(permissive_global_policy_projection());
    }

    #[allow(clippy::type_complexity)]
    fn make_use_case() -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
    ) {
        make_use_case_with_flag(true)
    }

    /// The lifecycle double every harness in this module wires, with the
    /// two pairings an ingest / register test needs: the `content_references`
    /// edges a commit carries are actually applied, and the events it
    /// carries become readable off `events` afterwards.
    ///
    /// The second pairing is the Postgres adapter's own semantics (its
    /// `commit_*` appends to the event store inside the same transaction
    /// as the artifact row) and the gate-aware dedup depends on it: that
    /// path asks whether a deduplicated row's stream carries the gate's
    /// events, and an unpaired double would answer "no" for every row
    /// this harness itself gated.
    fn mock_lifecycle(
        artifacts: &Arc<MockArtifactRepository>,
        events: &Arc<MockEventStore>,
        content_references: &Arc<MockContentReferenceIndex>,
    ) -> Arc<MockArtifactLifecycle> {
        Arc::new(
            MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                .with_content_references(content_references.clone()),
        )
    }

    #[allow(clippy::type_complexity)]
    fn make_use_case_with_flag(
        include_repository_label: bool,
    ) -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
    ) {
        make_use_case_with_caps(include_repository_label, HashMap::new())
    }

    /// Variant that lets tests supply a specific operator-cap map — the
    /// key handle for the metadata-cap boundary tests, which
    /// pin the effective cap to an exact byte count regardless of the
    /// stub handler's declared max.
    ///
    /// Uses `metadata_blob_max_bytes = 0` (unbounded) — tests that
    /// specifically need to exercise the blob cap use
    /// [`make_use_case_with_caps_and_blob_max`] instead.
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_caps(
        include_repository_label: bool,
        metadata_caps: HashMap<String, usize>,
    ) -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
    ) {
        make_use_case_with_caps_and_blob_max(include_repository_label, metadata_caps, 0)
    }

    /// Variant that lets tests pin the blob safety cap
    /// (`HORT_METADATA_BLOB_MAX_SIZE`). `0` means
    /// "accept anything" — production defaults to 10 MB via
    /// `Config::from_env`. Tests that exercise the blob-cap
    /// rejection path set an explicit small value here.
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_caps_and_blob_max(
        include_repository_label: bool,
        metadata_caps: HashMap<String, usize>,
        metadata_blob_max_bytes: usize,
    ) -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
    ) {
        let (uc, artifacts, events, lifecycle, storage, repos, _group_lifecycle) =
            make_use_case_with_group_lifecycle(
                include_repository_label,
                metadata_caps,
                metadata_blob_max_bytes,
            );
        (uc, artifacts, events, lifecycle, storage, repos)
    }

    /// Extended helper: returns the
    /// `MockArtifactGroupLifecyclePort` alongside the other mocks so
    /// post-commit hook tests can assert on (or inject into) the
    /// group-add path. Existing ingest tests keep their 6-tuple shape
    /// via [`make_use_case_with_caps_and_blob_max`].
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_group_lifecycle(
        include_repository_label: bool,
        metadata_caps: HashMap<String, usize>,
        metadata_blob_max_bytes: usize,
    ) -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
        Arc<MockArtifactGroupLifecyclePort>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(
            groups,
            group_lifecycle.clone(),
            include_repository_label,
        ));
        // Empty curation port wired in by
        // default. The existing test suite intentionally never seeds
        // a rule, so the gate hits its empty-rule fast-path and the
        // body of the rest of `ingest` runs unchanged. The
        // gate-coverage tests use the dedicated helper below
        // (`make_use_case_with_curation`).
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        // Refcount projection mock. The default empty
        // `MockContentReferenceIndex` is fine for every existing test
        // that does not specifically assert on the refcount surface;
        // tests that DO assert use `make_use_case_with_content_refs`.
        // Seed a permissive global policy so tests that don't
        // exercise quarantine-by-default keep
        // a no-quarantine-on-ingest baseline. Tests
        // that exercise the Default-policy fire must construct their
        // own use case via the dedicated helper below (the projections
        // mock there is intentionally empty).
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        seed_permissive_global_policy(&policy_projections);
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            curation_rules,
            group_use_case,
            include_repository_label,
            metadata_caps,
            metadata_blob_max_bytes,
            content_references,
            policy_projections,
            jobs,
            provenance_capable_formats(),
        );

        (
            uc,
            artifacts,
            events,
            lifecycle,
            storage,
            repos,
            group_lifecycle,
        )
    }

    /// Extended helper that hands the
    /// `MockCurationRuleRepository` back so tests can seed curation
    /// rules against the inbound `repository_id`. Mirrors
    /// [`make_use_case_with_group_lifecycle`] but stops at the
    /// six-tuple shape and adds the curation handle.
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_curation(
        include_repository_label: bool,
    ) -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
        Arc<MockCurationRuleRepository>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(
            groups,
            group_lifecycle,
            include_repository_label,
        ));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        // Permissive global policy seed; mirrors
        // `make_use_case_with_group_lifecycle`.
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        seed_permissive_global_policy(&policy_projections);
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            curation_rules.clone(),
            group_use_case,
            include_repository_label,
            HashMap::new(),
            0,
            content_references,
            policy_projections,
            jobs,
            provenance_capable_formats(),
        );

        (
            uc,
            artifacts,
            events,
            lifecycle,
            storage,
            repos,
            curation_rules,
        )
    }

    /// Extended helper that hands the
    /// `MockContentReferenceIndex` back so tests can assert on the
    /// refcount-projection writes the ingest path performs. Mirrors
    /// [`make_use_case_with_curation`] but with the refcount mock in
    /// the trailing slot.
    #[allow(clippy::type_complexity)]
    fn make_use_case_with_content_refs(
        include_repository_label: bool,
    ) -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockEventStore>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
        Arc<MockContentReferenceIndex>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(
            groups,
            group_lifecycle,
            include_repository_label,
        ));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());

        // Permissive global policy seed; mirrors
        // `make_use_case_with_group_lifecycle`.
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        seed_permissive_global_policy(&policy_projections);
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            curation_rules,
            group_use_case,
            include_repository_label,
            HashMap::new(),
            0,
            content_references.clone(),
            policy_projections,
            jobs,
            provenance_capable_formats(),
        );

        (
            uc,
            artifacts,
            events,
            lifecycle,
            storage,
            repos,
            content_references,
        )
    }

    /// Shared `FormatHandler` instance used by all ingest tests that don't
    /// specifically care about cap behaviour. `format_key = "pypi"` lines
    /// up with `sample_coords().format = Pypi`; the 10 MB max ensures the
    /// default cap path never accidentally triggers `metadata_too_large`
    /// for the small payloads these tests build.
    fn test_handler() -> StubFormatHandler {
        StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024)
    }

    /// [`test_handler`] for a test that must reach the cascade-seed
    /// enqueue: the stub admits `sample_coords`' sdist suffix as its
    /// dependency document, which is half of the hook's gate (the
    /// repository's `TransitiveDeps` trigger is the other half). The
    /// default stub admits nothing, so a cascade test that did not say
    /// this would be asserting over a refusal it did not mean to
    /// configure.
    fn test_handler_carrying_dependency_specs() -> StubFormatHandler {
        test_handler().with_dependency_document_suffixes(vec![".tar.gz"])
    }

    fn sample_coords() -> ArtifactCoords {
        ArtifactCoords {
            name: "my-package".into(),
            name_as_published: "My_Package".into(),
            version: Some("1.0.0".into()),
            path: "my-package/1.0.0/my-package-1.0.0.tar.gz".into(),
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        }
    }

    fn content_stream(data: &[u8]) -> Box<dyn AsyncRead + Send + Unpin> {
        Box::new(std::io::Cursor::new(data.to_vec()))
    }

    /// Thin wrapper over [`sample_repository`] that aligns the repository
    /// format with [`sample_coords`] (both Pypi). Every ingest-success path
    /// in this module needs the two to match — without this helper every
    /// test would have to remember `repo.format = RepositoryFormat::Pypi`
    /// after the format-mismatch check was added.
    fn pypi_repository() -> Repository {
        let mut repo = sample_repository();
        repo.format = RepositoryFormat::Pypi;
        repo
    }

    /// Default-shaped [`DirectIngestRequest`] for tests. Fields that
    /// most tests don't care about (content_type, actor, legacy
    /// hashes) get sensible defaults; specific tests override via
    /// struct-update syntax (`DirectIngestRequest { payload_metadata:
    /// ..., ..req(...) }`).
    fn req(repo_id: Uuid) -> DirectIngestRequest {
        DirectIngestRequest {
            repository_id: repo_id,
            coords: sample_coords(),
            content_type: "application/gzip".into(),
            actor: api_actor(),
            legacy_sha1: None,
            legacy_md5: None,
            payload_metadata: serde_json::Value::Null,
        }
    }

    /// Helper for `register_by_hash` tests, which still take the legacy
    /// `IngestRequest` type. `register_by_hash` is a separate use-case
    /// path (cross-mount dedup) —
    /// it has no verification target because the hash is supplied
    /// directly by the caller.
    fn req_legacy(repo_id: Uuid) -> IngestRequest {
        IngestRequest {
            repository_id: repo_id,
            coords: sample_coords(),
            content_type: "application/gzip".into(),
            quarantine_anchor_override: None,
            actor: api_actor(),
            legacy_sha1: None,
            legacy_md5: None,
            declared_sha256: None,
            payload_metadata: serde_json::Value::Null,
            claimed_edges: Vec::new(),
        }
    }

    /// Default-shaped [`RegisterExistingCasBlobRequest`] for the
    /// follower-registration tests. Mirrors
    /// [`req_legacy`]'s defaults so the cross-repo path lines up with
    /// the existing `register_by_hash` fixtures.
    fn recb_req(repo_id: Uuid, content_hash: ContentHash) -> RegisterExistingCasBlobRequest {
        RegisterExistingCasBlobRequest {
            repository_id: repo_id,
            coords: sample_coords(),
            content_type: "application/gzip".into(),
            actor: api_actor(),
            payload_metadata: serde_json::Value::Null,
            content_hash,
            // Existing recb tests are not seed-import
            // exercises; quarantine stays untouched (legacy behaviour).
            seed_import_quarantine_anchor: None,
            claimed_edges: Vec::new(),
        }
    }

    #[test]
    fn ingest_success() {
        // Pre-construct the repo outside the closure so repo.key is visible
        // to the outer assertion scope without cross-test env-var smuggling.
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                let artifact = uc
                    .ingest_direct(
                        req(repo_id),
                        content_stream(b"hello world"),
                        &test_handler(),
                    )
                    .await
                    .unwrap()
                    .artifact;

                assert_eq!(artifact.repository_id, repo_id);
                assert_eq!(artifact.name, "my-package");
                assert_eq!(artifact.version, Some("1.0.0".into()));
                assert_eq!(artifact.size_bytes, 11);
                assert_eq!(artifact.quarantine_status, QuarantineStatus::None);

                // Verify ArtifactIngested event was emitted.
                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1);
                assert!(matches!(
                    &transitions[0].1.events[0].event,
                    DomainEvent::ArtifactIngested(_)
                ));
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
        assert_histogram_has_sample(&entries, "hort_ingest_size_bytes", &[("format", "pypi")]);
        assert_metric_absent(&entries, "hort_quarantine_triggered_total");
    }

    /// `ingest` returns `IngestOutcome` carrying
    /// both the persisted `Artifact` and the `EventToAppend::event_id` the
    /// use case committed for `ArtifactIngested`. Downstream composers
    /// (the OCI manifest-PUT) thread that id as `causation_id`
    /// on subsequent events — the contract is that it equals the id the
    /// adapter persisted, which equals the id the use case minted locally
    /// and handed to `commit_transition`.
    #[test]
    fn ingest_outcome_exposes_artifact_and_ingested_event_id() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let outcome = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"hello world"),
                    &test_handler(),
                )
                .await
                .expect("fresh ingest must succeed");

            // Artifact is present and non-nil.
            assert_ne!(outcome.artifact.id, Uuid::nil());
            assert_eq!(outcome.artifact.repository_id, repo_id);

            // `ingested_event_id` equals the exact `EventToAppend::event_id`
            // threaded through `commit_transition`. A future refactor that
            // minted a fresh uuid at the return site (not the append site)
            // would dangle the causation chain — this assertion pins that.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let appended = &transitions[0].1.events[0];
            assert_ne!(appended.event_id, Uuid::nil());
            assert_eq!(outcome.ingested_event_id, appended.event_id);
        });
    }

    /// Server-initiated ingest (OCI manifest /
    /// blob pull-through) hands `IngestRequest::actor =
    /// ApiActor { user_id: Uuid::nil() }` because there is no human
    /// caller. The persisted artifact's `uploaded_by` column is a
    /// FK → users(id); writing the nil uuid violated the constraint
    /// because no user row owns the nil id, and the e2e mirror smoke
    /// failed with `artifacts_uploaded_by_fkey`. The use case must
    /// treat the nil-uuid `ApiActor` as "system-initiated" and persist
    /// `uploaded_by = NULL` so the FK is satisfied (nullable column,
    /// `ON DELETE SET NULL`).
    ///
    /// Sentinel rationale: introducing a richer `Actor` enum on
    /// `IngestRequest` would touch every caller of `ingest()`. The
    /// nil-uuid sentinel is already established in the pull-through
    /// paths (see `crates/hort-http-oci/src/blobs.rs:512` +
    /// `crates/hort-http-oci/src/manifests.rs::try_upstream_manifest_pull`)
    /// — the use case just needs to honour it on the persistence
    /// boundary.
    #[test]
    fn ingest_with_nil_uuid_actor_persists_uploaded_by_as_null() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let mut request = req(repo_id);
            request.actor = ApiActor {
                user_id: Uuid::nil(),
            };

            let outcome = uc
                .ingest_direct(request, content_stream(b"system-ingested"), &test_handler())
                .await
                .expect("system-actor ingest must succeed");

            assert_eq!(
                outcome.artifact.uploaded_by, None,
                "nil-uuid ApiActor is the system-actor sentinel; \
                 uploaded_by must be NULL so the FK to users(id) is satisfied"
            );
        });
    }

    /// Regression guard for the previous test: a real (non-nil) user id
    /// must still round-trip onto the persisted `uploaded_by`. If a
    /// future refactor of the nil-uuid sentinel started writing `None`
    /// for every actor, this test would fail.
    #[test]
    fn ingest_with_real_user_actor_persists_uploaded_by_as_some_uid() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let user_id = Uuid::new_v4();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let mut request = req(repo_id);
            request.actor = ApiActor { user_id };

            let outcome = uc
                .ingest_direct(request, content_stream(b"human-ingested"), &test_handler())
                .await
                .expect("real-user ingest must succeed");

            assert_eq!(
                outcome.artifact.uploaded_by,
                Some(user_id),
                "real-user ApiActor must persist verbatim onto uploaded_by"
            );
        });
    }

    // -- Cargo registration-collision gate ------------------------------------

    /// Build a cargo `DirectIngestRequest` for `name`@`version` with an
    /// explicit canonical cargo path. `name` doubles as the published name.
    fn cargo_req(repo_id: Uuid, name: &str, version: &str) -> DirectIngestRequest {
        let mut request = req(repo_id);
        request.coords = ArtifactCoords {
            name: name.into(),
            name_as_published: name.into(),
            version: Some(version.into()),
            path: format!("crates/{name}/{version}/{name}-{version}.crate"),
            format: RepositoryFormat::Cargo,
            metadata: serde_json::Value::Null,
        };
        request
    }

    fn seed_crate(artifacts: &MockArtifactRepository, repo_id: Uuid, name: &str, version: &str) {
        let mut a = sample_artifact(QuarantineStatus::Released);
        a.repository_id = repo_id;
        a.name = name.into();
        a.name_as_published = name.into();
        a.version = Some(version.into());
        a.path = format!("crates/{name}/{version}/{name}-{version}.crate");
        artifacts.insert(a);
    }

    fn cargo_repo() -> Repository {
        let mut repo = sample_repository();
        repo.format = RepositoryFormat::Cargo;
        repo
    }

    /// (a) Publishing `foo_bar` when `foo-bar` already exists → 409-class
    /// `InvalidState`. The two differ only by `-`/`_`, which crates.io
    /// forbids; the gate rejects before any byte reaches storage.
    #[test]
    fn ingest_direct_rejects_cargo_separator_collision() {
        let repo = cargo_repo();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);
            seed_crate(&artifacts, repo_id, "foo-bar", "1.0.0");

            let handler = StubFormatHandler::new("cargo")
                .with_max_bytes(10 * 1024 * 1024)
                .with_collision_fold();
            let err = uc
                .ingest_direct(
                    cargo_req(repo_id, "foo_bar", "1.0.0"),
                    content_stream(b"crate-bytes"),
                    &handler,
                )
                .await
                .unwrap_err();
            match err {
                AppError::Domain(DomainError::InvalidState(msg)) => {
                    assert!(
                        msg.contains("foo-bar") && msg.contains("hyphen/underscore"),
                        "message must name the existing crate + the rule: {msg}"
                    );
                }
                other => panic!("expected InvalidState collision, got {other:?}"),
            }
        });
    }

    /// (b) Publishing a NEW VERSION of the SAME crate (`foo-bar` 2.0.0 when
    /// `foo-bar` 1.0.0 exists) is NOT a collision — the existing canonical
    /// name equals the new one, so the gate passes and ingest proceeds.
    #[test]
    fn ingest_direct_allows_same_canonical_new_version() {
        let repo = cargo_repo();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);
            seed_crate(&artifacts, repo_id, "foo-bar", "1.0.0");

            let handler = StubFormatHandler::new("cargo")
                .with_max_bytes(10 * 1024 * 1024)
                .with_collision_fold();
            let outcome = uc
                .ingest_direct(
                    cargo_req(repo_id, "foo-bar", "2.0.0"),
                    content_stream(b"crate-v2"),
                    &handler,
                )
                .await;
            assert!(
                outcome.is_ok(),
                "same canonical name (new version) must not be a collision: {outcome:?}"
            );
        });
    }

    /// (c) Publishing a CASE variant (`Foo-Bar`) of an existing `foo-bar`
    /// is allowed — it collapses to the same canonical name. This pins the
    /// load-bearing coupling that the comparison is against the NORMALIZED
    /// `coords.name`: production sets `coords.name = normalize_name(raw)`
    /// (lowercased) while `name_as_published` keeps the raw case. A
    /// regression that compared `name_as_published` (or set `coords.name`
    /// to the raw form) would 409 here — a false positive — while test (b)
    /// still passed. So (c), not (b), is the guard for that coupling.
    #[test]
    fn ingest_direct_allows_case_variant_same_canonical() {
        let repo = cargo_repo();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);
            seed_crate(&artifacts, repo_id, "foo-bar", "1.0.0");

            // Production shape: `name` normalized, `name_as_published` raw.
            let mut request = req(repo_id);
            request.coords = ArtifactCoords {
                name: "foo-bar".into(),              // = normalize_name("Foo-Bar")
                name_as_published: "Foo-Bar".into(), // raw publish name
                version: Some("2.0.0".into()),
                path: "crates/foo-bar/2.0.0/foo-bar-2.0.0.crate".into(),
                format: RepositoryFormat::Cargo,
                metadata: serde_json::Value::Null,
            };

            let handler = StubFormatHandler::new("cargo")
                .with_max_bytes(10 * 1024 * 1024)
                .with_collision_fold();
            let outcome = uc
                .ingest_direct(request, content_stream(b"crate-Foo-Bar"), &handler)
                .await;
            assert!(
                outcome.is_ok(),
                "case-variant republish (same canonical name) must be allowed: {outcome:?}"
            );
        });
    }

    /// (d) A format whose `collision_key` is `None` (the default — npm,
    /// pypi) skips the gate entirely: publishing `foo_bar` alongside an
    /// existing `foo-bar` proceeds, even though they would fold together.
    /// Pins that the gate is keyed on `collision_key`, not hardcoded.
    #[test]
    fn ingest_direct_skips_gate_when_collision_key_is_none() {
        let repo = cargo_repo();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);
            seed_crate(&artifacts, repo_id, "foo-bar", "1.0.0");

            // No `.with_collision_fold()` → collision_key returns None.
            let handler = StubFormatHandler::new("cargo").with_max_bytes(10 * 1024 * 1024);
            let outcome = uc
                .ingest_direct(
                    cargo_req(repo_id, "foo_bar", "1.0.0"),
                    content_stream(b"crate-bytes"),
                    &handler,
                )
                .await;
            assert!(
                outcome.is_ok(),
                "a None collision_key must skip the gate (no rejection): {outcome:?}"
            );
        });
    }

    #[test]
    fn ingest_duplicate_same_hash_returns_existing() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                // First ingest.
                let first = uc
                    .ingest_direct(
                        req(repo_id),
                        content_stream(b"hello world"),
                        &test_handler(),
                    )
                    .await
                    .unwrap()
                    .artifact;

                // Second ingest with same content at same path — dedup returns
                // the existing artifact.
                let second = uc
                    .ingest_direct(
                        req(repo_id),
                        content_stream(b"hello world"),
                        &test_handler(),
                    )
                    .await
                    .unwrap()
                    .artifact;

                assert_eq!(first.id, second.id);
            });
        });

        let entries = snap.into_vec();
        // Success on first call + Duplicate on second.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "duplicate"),
            ],
            1,
        );
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
        assert_histogram_has_sample(&entries, "hort_ingest_size_bytes", &[("format", "pypi")]);
    }

    #[test]
    fn ingest_duplicate_different_hash_returns_conflict() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                // First ingest.
                uc.ingest_direct(
                    req(repo_id),
                    content_stream(b"hello world"),
                    &test_handler(),
                )
                .await
                .unwrap();

                // Second ingest with different content at same path.
                let err = uc
                    .ingest_direct(
                        req(repo_id),
                        content_stream(b"different content"),
                        &test_handler(),
                    )
                    .await
                    .unwrap_err();

                assert!(err
                    .to_string()
                    .contains("already exists with different content"));
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "conflict"),
            ],
            1,
        );
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
    }

    #[test]
    fn ingest_repository_not_found() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, _repos) = make_use_case();

                let err = uc
                    .ingest_direct(
                        req(Uuid::new_v4()),
                        content_stream(b"data"),
                        &test_handler(),
                    )
                    .await
                    .unwrap_err();

                assert!(err.to_string().contains("not found"));
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", "unknown"),
                ("result", "repository_not_found"),
            ],
            1,
        );
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
        // No size_bytes on error.
        assert_metric_absent(&entries, "hort_ingest_size_bytes");
    }

    /// A repository whose format no handler declares cannot hold an
    /// artifact. The serving routes stamp their coordinates from the
    /// repository they resolved, so the coordinates always describe it and
    /// cannot say which repositories the route's protocol serves. What
    /// refuses the write is the admission half of the one check every
    /// `IngestUseCase` entry point that creates an artifact runs: the
    /// handler the route hands over must declare the repository's format,
    /// as its own key or one of its aliases. It refuses before any byte is
    /// stored or event written, on all three paths that run the check:
    /// `ingest_inner` (the upload and pull-through leader path),
    /// `register_by_hash_inner` (the mount and follower path) and the
    /// signature-manifest path, which builds its artifact by hand. Those are
    /// the three creators in `IngestUseCase`; an entry point added beside
    /// them belongs in this test too. The fourth creator of an `artifacts`
    /// row, `ProvenanceOrchestration::commit_referrer_manifest`, runs no
    /// check and needs none: it writes only into the repository of an
    /// artifact one of these three already admitted (see
    /// `verify_repository_and_format`).
    ///
    /// The formats driven include the OCI-family names no handler declares:
    /// `docker`, the name an operator is likeliest to give an OCI registry,
    /// and `helm_oci` and `wasm_oci`, whose keys end in the OCI handler's
    /// own — so a comparison looser than equality on the handler's key
    /// would admit them.
    ///
    /// Every submission below is one a route makes: coordinates stamped
    /// from the resolved repository, handed with that route's handler to
    /// the entry point the route calls — the pull-through leader and
    /// follower on every protocol, the hosted publish on the three that
    /// publish through `ingest_direct`, and OCI's cross-repository mount
    /// and signature manifest. The stubs declare exactly what the shipped
    /// handlers declare; one declaring more would admit a write production
    /// refuses.
    ///
    /// The upstream-index cache invalidator relies on exactly this: it is
    /// entered only after an `ArtifactRejected` on an existing artifact,
    /// so it never has to evict for a format no handler resolves. If this
    /// check were weakened, such a repository could gain an artifact whose
    /// rejection leaves its cached index live until TTL, with nothing
    /// naming the row.
    #[test]
    fn a_repository_no_handler_serves_cannot_hold_an_artifact() {
        // Every shipped protocol, by its handler's key, with whether its
        // hosted publish calls `ingest_direct` — a fact of the serving
        // crate, not of the handler. Each stub declares what its handler
        // declares, read from the one table that states it.
        const PUBLISHES_DIRECT: [(&str, bool); 5] = [
            ("npm", true),
            ("pypi", false),
            ("maven", true),
            ("cargo", true),
            ("oci", false),
        ];
        let mut covered: Vec<&str> = PUBLISHES_DIRECT.iter().map(|(key, _)| *key).collect();
        covered.sort_unstable();
        let mut shipped: Vec<&str> = SHIPPED_PROTOCOLS.iter().map(|p| p.key).collect();
        shipped.sort_unstable();
        assert_eq!(
            covered, shipped,
            "a shipped protocol this test does not drive"
        );
        let protocols = PUBLISHES_DIRECT
            .map(|(key, publishes_direct)| (StubFormatHandler::shipped(key), publishes_direct));
        let refused_for_admission = |err: AppError, what: &str| {
            assert!(
                matches!(&err, AppError::Domain(DomainError::Validation(m))
                    if m.contains("handler does not serve")),
                "{what}: {err:?}"
            );
        };

        for repo_format in [
            RepositoryFormat::Bower,
            RepositoryFormat::Conda,
            RepositoryFormat::Generic,
            RepositoryFormat::Podman,
            RepositoryFormat::Docker,
            RepositoryFormat::HelmOci,
            RepositoryFormat::WasmOci,
        ] {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
                let mut repo = sample_repository();
                repo.format = repo_format.clone();
                let repo_id = repo.id;
                // What every serving route hands ingest: the coordinates
                // carry the format of the repository it resolved.
                let route_coords = ArtifactCoords {
                    format: repo.format.clone(),
                    ..sample_coords()
                };
                repos.insert(repo);
                let hash: ContentHash = EMPTY_HASH.parse().unwrap();
                storage.insert_content(hash.clone(), b"bytes another repository holds".to_vec());

                for (handler, publishes_direct) in &protocols {
                    let what = format!("{repo_format} through the {} route", handler.key);

                    let leader = VerifiedIngestRequest::ProtocolNative {
                        repository_id: repo_id,
                        coords: route_coords.clone(),
                        content_type: "application/octet-stream".into(),
                        actor: sample_actor(),
                        payload_metadata: serde_json::Value::Null,
                        upstream_digest: sha256_of(b"never stored").parse().unwrap(),
                        upstream_published_at: None,
                        trust_upstream_publish_time: false,
                    };
                    let err = uc
                        .ingest_verified(leader, &[], content_stream(b"never stored"), handler)
                        .await
                        .expect_err("the pull-through leader must be refused");
                    refused_for_admission(err, &format!("{what}, leader"));

                    let follower = RegisterExistingCasBlobRequest {
                        coords: route_coords.clone(),
                        ..recb_req(repo_id, hash.clone())
                    };
                    let err = uc
                        .register_existing_cas_blob(follower, handler)
                        .await
                        .expect_err("the pull-through follower must be refused");
                    refused_for_admission(err, &format!("{what}, follower"));

                    if *publishes_direct {
                        let publish = DirectIngestRequest {
                            coords: route_coords.clone(),
                            ..req(repo_id)
                        };
                        let err = uc
                            .ingest_direct(publish, content_stream(b"never stored"), handler)
                            .await
                            .expect_err("the hosted publish must be refused");
                        refused_for_admission(err, &format!("{what}, publish"));
                    }
                }

                let oci = &protocols[4].0;
                let mount = IngestRequest {
                    coords: route_coords.clone(),
                    ..req_legacy(repo_id)
                };
                let err = uc
                    .register_by_hash(mount, hash.clone(), None, oci)
                    .await
                    .expect_err("the OCI cross-repository mount must be refused");
                refused_for_admission(err, &format!("{repo_format}, OCI mount"));

                let err = uc
                    .ingest_signature_manifest(
                        repo_id,
                        route_coords.clone(),
                        "application/vnd.oci.image.manifest.v1+json".into(),
                        sample_actor(),
                        serde_json::Value::Null,
                        EMPTY_HASH.parse().unwrap(),
                        None,
                        &[],
                        content_stream(b"never stored"),
                        oci,
                    )
                    .await
                    .expect_err("the OCI signature manifest must be refused");
                refused_for_admission(err, &format!("{repo_format}, OCI signature"));

                assert_eq!(storage.put_call_count(), 0, "{repo_format}");
                assert!(
                    lifecycle.committed_transitions().is_empty(),
                    "{repo_format}: no artifact row may be minted"
                );
            });
        }
    }

    /// Admission is the handler registry's own relation — the rendered
    /// key, on both halves — and not one that merely agrees with it on the
    /// shipped handlers. Typed containment of the aliases would refuse the
    /// first case (`Other("conda")` and `Conda` compare unequal yet render
    /// to one key, the key a `conda` repository resolves its handler by);
    /// parsing the handler's key into a format would admit the second
    /// (`conda_native` parses as `Conda`, but the registry files that
    /// handler under `conda_native`, which no repository's format renders
    /// to).
    ///
    /// `registry_of` refuses both declarations, so neither handler can be
    /// registered. The use case is handed a handler, never the registry,
    /// so the relation it applies is pinned here on its own.
    #[test]
    fn admission_compares_the_rendered_key_the_registry_resolves_by() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            let mut repo = sample_repository();
            repo.format = RepositoryFormat::Conda;
            let repo_id = repo.id;
            repos.insert(repo);
            let conda_coords = |path: &str| ArtifactCoords {
                path: path.into(),
                format: RepositoryFormat::Conda,
                ..sample_coords()
            };

            let alias_spelled_as_other = StubFormatHandler::new("future")
                .with_alias_formats(vec![RepositoryFormat::Other("conda".into())])
                .with_max_bytes(10 * 1024 * 1024);
            let admitted = DirectIngestRequest {
                coords: conda_coords("admitted/1.0.0/admitted-1.0.0.tar.gz"),
                ..req(repo_id)
            };
            uc.ingest_direct(
                admitted,
                content_stream(b"admitted"),
                &alias_spelled_as_other,
            )
            .await
            .expect("the registry resolves this handler for a `conda` repository");

            let key_in_a_deprecated_spelling =
                StubFormatHandler::new("conda_native").with_max_bytes(10 * 1024 * 1024);
            let refused = DirectIngestRequest {
                coords: conda_coords("refused/1.0.0/refused-1.0.0.tar.gz"),
                ..req(repo_id)
            };
            let err = uc
                .ingest_direct(
                    refused,
                    content_stream(b"refused"),
                    &key_in_a_deprecated_spelling,
                )
                .await
                .expect_err("the registry resolves no `conda` repository to this handler");
            assert!(
                matches!(&err, AppError::Domain(DomainError::Validation(m))
                    if m.contains("the conda_native handler does not serve")),
                "{err:?}"
            );

            assert_eq!(
                storage.put_call_count(),
                1,
                "only the admitted write stored bytes"
            );
            assert_eq!(lifecycle.committed_transitions().len(), 1);
        });
    }

    /// A repository declared with a format other than the route's cannot
    /// acquire a signature manifest either. `ingest_signature_manifest` is
    /// the third `IngestUseCase` entry point that creates an artifact, and
    /// it must refuse mismatched coords before the CAS put — otherwise a
    /// repository no handler serves is inert on the upload and mount paths
    /// yet still takes an artifact row through the one route branch that
    /// creates signatures, and the refusal would leave the manifest bytes
    /// unreferenced in CAS.
    #[test]
    fn a_signature_manifest_cannot_enter_a_repository_of_another_format() {
        let content: &[u8] = b"cosign bundle referrer manifest bytes";
        let declared: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, lifecycle, storage, repos, _projections, jobs, _artifacts, _refs) =
                sig_make_use_case();
            let mut repo = oci_repo();
            repo.format = RepositoryFormat::Npm;
            let repo_id = repo.id;
            repos.insert(repo);

            let err = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    declared,
                    None,
                    &[],
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect_err("the signature path must refuse a repository of another format");

            assert!(
                matches!(&err, AppError::Domain(DomainError::Validation(m))
                    if m.contains("format mismatch")),
                "expected Validation(format mismatch), got {err:?}"
            );
            assert_eq!(
                storage.put_call_count(),
                0,
                "storage.put must not run on a format mismatch — orphan prevention"
            );
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no artifact row may be minted"
            );
            assert!(jobs.enqueue_calls().is_empty());
        });
    }

    /// coords.format must match repo.format, and the check must fire BEFORE
    /// `storage.put` so a mis-routed request cannot
    /// create a CAS orphan. The `put_call_count` assertion is the
    /// load-bearing check — merely returning `Err` would be satisfied by any
    /// number of later error paths.
    #[test]
    fn ingest_format_mismatch_rejects_before_storage_put() {
        // Repo is npm, coords claim Pypi — a mis-routed request shape.
        let mut repo = sample_repository();
        repo.format = RepositoryFormat::Npm;
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            // sample_coords() has format = Pypi; repo is Npm above → mismatch.
            let err = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"should never reach storage"),
                    &test_handler(),
                )
                .await
                .unwrap_err();

            // Validation error, not Storage or Conflict.
            assert!(
                matches!(err, AppError::Domain(DomainError::Validation(_))),
                "expected Validation error, got {err:?}"
            );
            let msg = err.to_string();
            assert!(msg.contains("format mismatch"), "unexpected message: {msg}");
            assert!(msg.contains("pypi"), "expected coords format named: {msg}");
            assert!(msg.contains("npm"), "expected repo format named: {msg}");

            // Load-bearing: storage.put was NOT invoked. A return-Err from any
            // later code path would trivially satisfy the error assertion, so
            // this counter is the only proof the short-circuit fired.
            assert_eq!(
                storage.put_call_count(),
                0,
                "storage.put must not be called on format mismatch — orphan prevention"
            );
        });

        // Metric side-check: the failure is classified as ValidationError
        // (see `classify_ingest_error`), and the repository label resolves
        // correctly because the repo WAS looked up successfully — the
        // mismatch is a domain fact about coords, not an unknown repo.
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                let mut repo = sample_repository();
                repo.format = RepositoryFormat::Npm;
                repo.key = repo_key.clone();
                let repo_id = repo.id;
                repos.insert(repo);

                let _ = uc
                    .ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
                    .await;
            });
        });
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "validation_error"),
            ],
            1,
        );
        // No size metric on error (no bytes were stored).
        assert_metric_absent(&entries, "hort_ingest_size_bytes");
    }

    // Quarantine resolution tests.
    //
    // An earlier `ingest_with_quarantine` test exercised a
    // caller-supplied `DirectIngestRequest.quarantine_until` override.
    // That field is gone: the only ingest-time quarantine paths now
    // are policy-driven (operator `ScanPolicy.quarantineDuration`,
    // or `DefaultPolicy::quarantine_duration_secs` on no-policy
    // fallback). The three tests below pin the three resolution
    // cases: default-fires, operator-strict, operator-permissive.

    #[test]
    fn ingest_default_no_policy_quarantines() {
        // No matched ScanPolicy → DefaultPolicy (24h) fires →
        // artifact transitions to Quarantined with
        // `quarantine_window_start = ingested_at`.
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                // make_scan_gated_use_case() does NOT pre-seed a permissive
                // policy — its projections mock is the right fixture
                // for Default-policy-fire assertions.
                let (uc, _artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                    make_scan_gated_use_case();
                repos.insert(repo);

                let before = Utc::now();
                let artifact = uc
                    .ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
                    .await
                    .unwrap()
                    .artifact;
                let after = Utc::now();

                assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
                // Anchor is `now` (the ingest time stamped inside
                // `ingest_inner`), NOT a precomputed deadline.
                let anchor = artifact
                    .quarantine_window_start
                    .expect("quarantine_window_start set under Default policy");
                assert!(
                    anchor >= before && anchor <= after,
                    "quarantine anchor {anchor:?} must be the ingest timestamp \
                     (between {before:?} and {after:?})"
                );

                // Single transition (issue #90): ArtifactIngested +
                // ScanRequested (DefaultPolicy scans by default) +
                // ArtifactQuarantined all land in ONE atomic
                // commit_transition_with_enqueues append — no job
                // enqueued by this commit can ever observe an
                // anchor-less snapshot.
                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1);
                let events = &transitions[0].1.events;
                assert!(matches!(events[0].event, DomainEvent::ArtifactIngested(_)));
                let Some(q_event) = events.iter().find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                }) else {
                    panic!("expected ArtifactQuarantined in the single transition")
                };
                // The persisted event must carry the anchor (not the
                // deadline) — the fast-path / sweep both
                // recompute the deadline live from this value.
                assert_eq!(q_event.quarantine_window_start, anchor);
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_quarantine_triggered_total",
            &[("format", "pypi"), ("repository", repo_key.as_str())],
            1,
        );
    }

    #[test]
    fn ingest_operator_strict_policy_quarantines() {
        // Matched ScanPolicy with quarantine_duration_secs = 7200 (2h)
        // → artifact quarantined; anchor is the ingest timestamp; the
        // duration is NOT persisted (no `quarantine_deadline` on the
        // event).
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, lifecycle, _storage, repos, policies, _jobs) =
                    make_scan_gated_use_case();
                repos.insert(repo);
                let mut strict = global_scan_policy();
                strict.quarantine_duration_secs = 7200;
                policies.insert(strict);

                let before = Utc::now();
                let artifact = uc
                    .ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
                    .await
                    .unwrap()
                    .artifact;
                let after = Utc::now();

                assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
                let anchor = artifact
                    .quarantine_window_start
                    .expect("quarantine_window_start set under strict policy");
                assert!(anchor >= before && anchor <= after);

                // Single transition (issue #90) — see
                // `ingest_default_no_policy_quarantines` for the full
                // rationale.
                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1);
                assert!(transitions[0]
                    .1
                    .events
                    .iter()
                    .any(|e| matches!(e.event, DomainEvent::ArtifactQuarantined(_))));
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_quarantine_triggered_total",
            &[("format", "pypi"), ("repository", repo_key.as_str())],
            1,
        );
    }

    #[test]
    fn ingest_operator_permissive_zero_stays_permissive() {
        // Matched ScanPolicy with `quarantine_duration_secs = 0`
        // (explicit operator opt-out) → artifact ingests with
        // QuarantineStatus::None; the Default policy must NOT
        // override this. Critical override case — confirms that
        // `Some(0)` is honoured and does not fall through to the
        // 24h default.
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, lifecycle, _storage, repos, policies, _jobs) =
                    make_scan_gated_use_case();
                repos.insert(repo);
                let mut permissive = global_scan_policy();
                permissive.quarantine_duration_secs = 0;
                policies.insert(permissive);

                let artifact = uc
                    .ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
                    .await
                    .unwrap()
                    .artifact;

                // Critical assertion: an explicit operator zero MUST
                // stay permissive. A regression here would mean an
                // operator's deliberate permissive opt-out got
                // overridden by the Default — the bug whose
                // resolution shape (`map().unwrap_or_else`) is
                // designed to prevent.
                assert_eq!(artifact.quarantine_status, QuarantineStatus::None);
                assert_eq!(artifact.quarantine_window_start, None);

                let transitions = lifecycle.committed_transitions();
                assert_eq!(
                    transitions.len(),
                    1,
                    "permissive policy: only ArtifactIngested, no quarantine"
                );
            });
        });

        let entries = snap.into_vec();
        assert_metric_absent(&entries, "hort_quarantine_triggered_total");
        // Sanity check on the ingest path's success label.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
    }

    // Transient hold pair on the artifact a mint hands back.
    //
    // `quarantine_deadline` / `provenance_hold_indefinite` are not columns
    // — they are derived so a later `quarantineDuration` edit lands without
    // a backfill — so a caller that renders a `503` off an ingest outcome
    // has nothing to report unless the mint fills them in. The tests below
    // pin the value, the inherited-anchor case, the elapsed-window
    // suppression, and the fail-safe on an unreadable clearance.

    /// A quarantining mint reports the window it just derived, so a caller
    /// rendering the `503` does not have to fall back on a constant.
    #[tokio::test]
    async fn ingest_quarantine_stamps_the_derived_deadline_on_the_returned_artifact() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let (uc, _artifacts, _lifecycle, _storage, repos, policies, _jobs) =
            make_scan_gated_use_case();
        repos.insert(repo);
        let mut strict = global_scan_policy();
        strict.quarantine_duration_secs = 7200;
        policies.insert(strict);

        let artifact = uc
            .ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
            .await
            .unwrap()
            .artifact;

        let anchor = artifact
            .quarantine_window_start
            .expect("a quarantining mint carries the anchor");
        assert_eq!(
            artifact.quarantine_deadline,
            Some(anchor + chrono::Duration::seconds(7200)),
            "the returned row must carry `anchor + resolved duration`"
        );
        assert!(
            !artifact.provenance_hold_indefinite,
            "a hold still inside its window has a real deadline to advertise"
        );
    }

    /// **The inherited-anchor case.** ADR 0054 anchors the window on the
    /// earliest applicable age evidence, so content Hort already observed
    /// two hours ago inherits a two-hour-old anchor and its window is
    /// correspondingly shorter. The mint must report the window that is
    /// LEFT, not the policy duration.
    ///
    /// A fixture whose anchor is the mint instant cannot distinguish
    /// `anchor + duration` from `now + duration`; this one can, and the
    /// difference is the whole defect.
    #[tokio::test]
    async fn ingest_quarantine_deadline_is_measured_from_an_inherited_anchor() {
        const WINDOW_SECS: i64 = 7200;
        const INHERITED_AGE_SECS: i64 = 3600;

        let repo = pypi_repository();
        let repo_id = repo.id;
        let (uc, artifacts, _lifecycle, _storage, repos, policies, _jobs) =
            make_scan_gated_use_case();
        repos.insert(repo);
        let mut strict = global_scan_policy();
        strict.quarantine_duration_secs = WINDOW_SECS;
        policies.insert(strict);

        // The age evidence: the same bytes, already held by another
        // repository, first observed an hour ago.
        let content: &[u8] = b"x";
        let mut seen_before = sample_artifact(QuarantineStatus::Released);
        seen_before.repository_id = Uuid::new_v4();
        seen_before.sha256_checksum = sha256_of(content).parse().unwrap();
        seen_before.created_at = Utc::now() - chrono::Duration::seconds(INHERITED_AGE_SECS);
        artifacts.insert(seen_before.clone());

        let before = Utc::now();
        let artifact = uc
            .ingest_direct(req(repo_id), content_stream(content), &test_handler())
            .await
            .unwrap()
            .artifact;

        assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(
            artifact.quarantine_window_start,
            Some(seen_before.created_at),
            "the window must anchor on the inherited age evidence"
        );
        let deadline = artifact
            .quarantine_deadline
            .expect("a quarantining mint carries the derived deadline");
        assert_eq!(
            deadline,
            seen_before.created_at + chrono::Duration::seconds(WINDOW_SECS)
        );
        // The two wrong answers, stated as bounds: the full policy duration
        // from now (which looks right on freshly-seen content), and the
        // consuming handler's deadline-unknown constant.
        assert!(
            deadline < before + chrono::Duration::seconds(WINDOW_SECS),
            "reporting `now + duration` would advertise a window that is \
             already {INHERITED_AGE_SECS}s spent"
        );
        let remaining = (deadline - Utc::now()).num_seconds();
        let expected = WINDOW_SECS - INHERITED_AGE_SECS;
        assert!(
            (expected - 5..=expected).contains(&remaining),
            "remaining window {remaining}s must be ~{expected}s"
        );
    }

    /// An already-elapsed window on a `provenance_mode: Required` repo is
    /// waiting on a signature, not on the clock — ADR 0039 D5 says such a
    /// hold advertises no retry schedule, and the mint has to say so or the
    /// `503` will advertise one. The elapsed deadline here comes from the
    /// referenced-tree-descendant carve-out, which anchors at
    /// `now - effective_duration`.
    #[tokio::test]
    async fn ingest_quarantine_marks_an_elapsed_required_hold_as_indefinite() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let (
            uc,
            artifacts,
            _lifecycle,
            _storage,
            repos,
            policies,
            _jobs,
            content_references,
            _events,
        ) = make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        let mut required = global_scan_policy();
        required.quarantine_duration_secs = 7200;
        required.provenance_mode = ProvenanceMode::Required;
        policies.insert(required);

        // A `content_references` row naming these bytes as a member of an
        // already-ingested RELEASED parent makes this ingest a
        // trust-inheriting referenced-tree descendant, whose carve-out
        // anchors the window so it is already over.
        let content: &[u8] = b"held-descendant-bytes";
        let target_hash: ContentHash = sha256_of(content).parse().unwrap();
        content_references
            .insert(ContentReference {
                source_artifact_id: seed_released_parent(&artifacts, repo_id),
                target_content_hash: target_hash,
                kind: "oci_index_member".into(),
                metadata: serde_json::Value::Null,
                repository_id: repo_id,
                recorded_at: Utc::now(),
            })
            .await
            .unwrap();

        let artifact = uc
            .ingest_direct(req(repo_id), content_stream(content), &test_handler())
            .await
            .unwrap()
            .artifact;

        assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
        let deadline = artifact
            .quarantine_deadline
            .expect("a quarantining mint carries the derived deadline");
        assert!(
            deadline <= Utc::now(),
            "the descendant carve-out's window is already over"
        );
        assert!(
            artifact.provenance_hold_indefinite,
            "an elapsed window with a Pending Required-mode clearance has no \
             self-resolving deadline"
        );
    }

    /// A failed clearance read must not cost the caller its ingest. The
    /// deadline needs no I/O and is still reported; only the "no
    /// self-resolving deadline" marker degrades to its documented safe
    /// default (`false` — the computed deadline is the whole story). Same
    /// warn-and-continue posture the age-evidence read, the descendant
    /// lookup and the policy resolution on this path already take.
    #[tokio::test]
    async fn ingest_quarantine_survives_a_failed_clearance_read() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let (uc, artifacts, _lifecycle, _storage, repos, policies, _jobs, content_refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        let mut required = global_scan_policy();
        required.quarantine_duration_secs = 7200;
        required.provenance_mode = ProvenanceMode::Required;
        policies.insert(required);

        // Descendant carve-out off a released parent → the derived window
        // is already over, which is the only state that reaches the
        // clearance read at all.
        let content: &[u8] = b"descendant-with-a-broken-event-store";
        content_refs
            .insert(ContentReference {
                source_artifact_id: seed_released_parent(&artifacts, repo_id),
                target_content_hash: sha256_of(content).parse().unwrap(),
                kind: "oci_index_member".into(),
                metadata: serde_json::Value::Null,
                repository_id: repo_id,
                recorded_at: Utc::now(),
            })
            .await
            .unwrap();
        // Call 0 is `read_unpaired_append_version`'s own read; call 1 is the
        // clearance lookup. Failing call 0 instead would abort the ingest
        // before the quarantine decision — a different path.
        events.fail_read_stream_at(1, DomainError::Invariant("event store down".into()));

        let artifact = uc
            .ingest_direct(req(repo_id), content_stream(content), &test_handler())
            .await
            .expect("a failed clearance read must not fail the ingest")
            .artifact;

        assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
        assert!(
            artifact.quarantine_deadline.is_some(),
            "the deadline needs no I/O and must still be reported"
        );
        assert!(
            !artifact.provenance_hold_indefinite,
            "an unreadable clearance degrades to the safe default, not to a \
             suppressed Retry-After"
        );
        // Pins the armed index against a future reordering: the same setup
        // WITHOUT the armed failure yields `true` (see
        // `ingest_quarantine_marks_an_elapsed_required_hold_as_indefinite`),
        // so the assertion above is only meaningful if the clearance read
        // was actually reached and actually failed.
        assert!(
            events.read_stream_call_count() >= 2,
            "the clearance read must have been reached for this to be the \
             fail-safe arm rather than a path that never asked"
        );
    }

    #[test]
    fn ingest_without_quarantine() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
                let repo = pypi_repository();
                let repo_id = repo.id;
                repos.insert(repo);

                let artifact = uc
                    .ingest_direct(
                        req(repo_id),
                        content_stream(b"no quarantine"),
                        &test_handler(),
                    )
                    .await
                    .unwrap()
                    .artifact;

                assert_eq!(artifact.quarantine_status, QuarantineStatus::None);

                // Only one transition: ArtifactIngested.
                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1);
            });
        });

        // hort_quarantine_triggered_total must NOT fire when no quarantine was requested.
        let entries = snap.into_vec();
        assert_metric_absent(&entries, "hort_quarantine_triggered_total");
    }

    // -- payload_metadata routing ----------------------------------------------

    /// When the caller leaves `payload_metadata` at its default (`Value::Null`),
    /// the event and the `ArtifactMetadata` handed to the lifecycle port must
    /// both reflect that absence. The lifecycle mock records the
    /// `Option<ArtifactMetadata>` as its third tuple element — the test
    /// inspects it directly so a future accidental `None` or stray override
    /// fails here.
    #[test]
    fn ingest_payload_metadata_absent_is_routed_as_null() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let artifact = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"no metadata"),
                    &test_handler(),
                )
                .await
                .unwrap()
                .artifact;

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);

            // Event payload carries Value::Null.
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    assert_eq!(ev.metadata, serde_json::Value::Null);
                }
                other => panic!("expected ArtifactIngested, got: {other:?}"),
            }

            // The lifecycle port saw Some(ArtifactMetadata) keyed to the
            // artifact_id, with metadata=Null and properties={}. We always
            // pass Some(...) from the use case because the row is 1:1 with
            // the artifact and the projection must stay consistent; the
            // `None` slot is reserved for callers (e.g. quarantine-only
            // transitions) that do not carry metadata.
            let metadata = transitions[0]
                .2
                .as_ref()
                .expect("lifecycle must receive ArtifactMetadata on ingest");
            assert_eq!(metadata.artifact_id, artifact.id);
            assert_eq!(metadata.format, RepositoryFormat::Pypi);
            assert_eq!(metadata.metadata, serde_json::Value::Null);
            assert_eq!(
                metadata.properties,
                serde_json::Value::Object(Default::default())
            );
        });
    }

    /// When the caller supplies a non-trivial payload metadata object, the
    /// exact JSON must flow through to both the `ArtifactIngested` event and
    /// the `ArtifactMetadata` argument on `commit_transition` — no mutation,
    /// no normalisation. The domain treats the payload as opaque.
    #[test]
    fn ingest_payload_metadata_present_is_routed_to_event_and_lifecycle() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let payload = serde_json::json!({
            "pkg_info": {
                "requires_python": ">=3.8",
                "summary": "A sample package",
            },
            "classifiers": ["License :: OSI Approved", "Programming Language :: Rust"],
        });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let artifact = uc
                .ingest_direct(
                    DirectIngestRequest {
                        payload_metadata: payload.clone(),
                        ..req(repo_id)
                    },
                    content_stream(b"with metadata"),
                    &test_handler(),
                )
                .await
                .unwrap()
                .artifact;

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);

            // Event carries the payload verbatim.
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    assert_eq!(ev.metadata, payload);
                }
                other => panic!("expected ArtifactIngested, got: {other:?}"),
            }

            // Lifecycle port receives an ArtifactMetadata bound to this
            // artifact, carrying the same payload.
            let metadata = transitions[0]
                .2
                .as_ref()
                .expect("lifecycle must receive ArtifactMetadata on ingest");
            assert_eq!(metadata.artifact_id, artifact.id);
            assert_eq!(metadata.format, RepositoryFormat::Pypi);
            assert_eq!(metadata.metadata, payload);
            assert_eq!(
                metadata.properties,
                serde_json::Value::Object(Default::default())
            );
        });
    }

    // -- Additional coverage for result mapping arms --------------------------

    /// Storage port that always fails `put` — exercises the StorageError arm.
    struct FailingStoragePort;

    impl StoragePort for FailingStoragePort {
        fn put(
            &self,
            _stream: Box<dyn AsyncRead + Send + Unpin>,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<PutResult>> {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "storage write failed: disk full".into(),
                ))
            })
        }

        fn get(
            &self,
            _hash: &ContentHash,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>>
        {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "storage read failed: disk failure".into(),
                ))
            })
        }

        fn get_range(
            &self,
            _hash: &ContentHash,
            _range: hort_domain::types::ByteRange,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>>
        {
            Box::pin(async { unreachable!("FailingStoragePort.get_range not exercised") })
        }

        fn exists(
            &self,
            _hash: &ContentHash,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<bool>> {
            Box::pin(async { Ok(false) })
        }

        fn size_of(
            &self,
            _hash: &ContentHash,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<u64>> {
            Box::pin(async { Ok(0) })
        }
    }

    use hort_domain::ports::storage::PutResult;

    #[test]
    fn ingest_storage_error_maps_to_storage_error_result() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let artifacts = Arc::new(MockArtifactRepository::new());
                let events = Arc::new(MockEventStore::new());
                let content_references = Arc::new(MockContentReferenceIndex::new());
                let lifecycle = Arc::new(
                    MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                        .with_content_references(content_references.clone()),
                );
                let storage: Arc<dyn StoragePort> = Arc::new(FailingStoragePort);
                let repos = Arc::new(MockRepositoryRepository::new());
                let groups = Arc::new(MockArtifactGroupRepository::new());
                let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
                let group_use_case =
                    Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
                let curation_rules = Arc::new(MockCurationRuleRepository::new());

                // Permissive global policy seed
                // (the storage-error test asserts only on the error
                // path; the Default-policy fire would never be
                // reached because storage put fails first, but the
                // permissive seed keeps this test on the same
                // resolution path as the rest of the inline tests
                // for consistency).
                let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
                seed_permissive_global_policy(&policy_projections);
                let jobs = Arc::new(MockJobsRepository::default());
                let uc = IngestUseCase::new(
                    storage,
                    lifecycle,
                    artifacts,
                    repos.clone(),
                    crate::event_store_publisher::wrap_for_test(events),
                    curation_rules,
                    group_use_case,
                    true,
                    HashMap::new(),
                    0,
                    content_references,
                    policy_projections,
                    jobs,
                    provenance_capable_formats(),
                );
                repos.insert(repo);

                let err = uc
                    .ingest_direct(req(repo_id), content_stream(b"anything"), &test_handler())
                    .await
                    .unwrap_err();
                assert!(err.to_string().contains("storage"));
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "storage_error"),
            ],
            1,
        );
    }

    // -- declared_sha256 early-decision ------------------------------------

    const SAMPLE_PATH: &str = "my-package/1.0.0/my-package-1.0.0.tar.gz";

    /// Pre-seed a PyPI artifact at `SAMPLE_PATH` with the given SHA-256 so
    /// `find_by_path` returns it. No storage content inserted — the tests
    /// below assert `storage.put` is NEVER called when the path-match
    /// branch short-circuits, so the lack of content is load-bearing.
    fn insert_existing_artifact(
        artifacts: &MockArtifactRepository,
        repo_id: Uuid,
        sha256_hex: &str,
    ) -> Artifact {
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.name = "my-package".into();
        a.version = Some("1.0.0".into());
        a.path = SAMPLE_PATH.into();
        a.sha256_checksum = sha256_hex.parse().unwrap();
        artifacts.insert(a.clone());
        a
    }

    // The declared-hash branch tests
    // (`ingest_declared_hash_matches_computed_on_fresh_insert_succeeds`,
    // `ingest_declared_hash_mismatch_on_fresh_insert_returns_conflict`,
    // `ingest_declared_hash_mismatch_rolls_back_cas_blob_when_not_referenced`)
    // moved to `ingest_verified` — they exercise the declared-hash
    // verification path owned by `VerifiedIngestRequest::ProtocolNative`.

    // The remaining declared-hash branch tests
    // (`ingest_declared_hash_matches_existing_short_circuits_put` and
    // `ingest_declared_hash_differs_from_existing_early_conflict_no_put`)
    // moved to `ingest_verified` — declared-hash semantics belong on the
    // verification path.

    /// Branch (d) regression: existing row + NO declared hash → fall
    /// through to post-put behaviour. This path is already covered by
    /// `ingest_duplicate_same_hash_returns_existing` and
    /// `ingest_duplicate_different_hash_returns_conflict`; re-assert
    /// explicitly that `put` IS called (because we have no short-circuit
    /// signal without a declared hash), as a regression guard against
    /// accidentally short-circuiting the no-declared-hash path too.
    #[test]
    fn ingest_no_declared_hash_with_existing_row_still_calls_put() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let existing_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);
            insert_existing_artifact(&artifacts, repo_id, existing_hash);

            // declared_sha256 is None (via req()); content bytes differ from
            // the existing hash, so the post-put check should yield Conflict.
            let err = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"different content"),
                    &test_handler(),
                )
                .await
                .unwrap_err();
            assert!(matches!(err, AppError::Domain(DomainError::Conflict(_))));
            assert_eq!(
                storage.put_call_count(),
                1,
                "put MUST run when no declared hash is supplied (no short-circuit possible)"
            );
        });
    }

    // -- legacy checksum parameters -----------------------------------------

    /// The default path — both parameters are `None` — must leave
    /// `sha1_checksum` and `md5_checksum` unset on the persisted artifact.
    /// This guards against accidentally writing `Some("")` or a default hash.
    #[test]
    fn ingest_with_no_legacy_checksums_leaves_fields_none() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(b"payload"), &test_handler())
                .await
                .unwrap()
                .artifact;

            let persisted = artifacts.get(artifact.id).unwrap();
            assert_eq!(persisted.sha1_checksum, None);
            assert_eq!(persisted.md5_checksum, None);
        });
    }

    /// When the caller supplies `legacy_sha1` / `legacy_md5`, those values
    /// must land on the persisted `Artifact` in the same atomic commit as
    /// `sha256_checksum` — no second round-trip, no UPDATE after the event.
    #[test]
    fn ingest_with_legacy_checksums_persists_them_on_artifact() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let artifact = uc
                .ingest_direct(
                    DirectIngestRequest {
                        legacy_sha1: Some("1111222233334444555566667777888899990000".into()),
                        legacy_md5: Some("aaaabbbbccccddddeeeeffffgggghhhh".into()),
                        ..req(repo_id)
                    },
                    content_stream(b"payload"),
                    &test_handler(),
                )
                .await
                .unwrap()
                .artifact;

            let persisted = artifacts.get(artifact.id).unwrap();
            assert_eq!(
                persisted.sha1_checksum.as_deref(),
                Some("1111222233334444555566667777888899990000")
            );
            assert_eq!(
                persisted.md5_checksum.as_deref(),
                Some("aaaabbbbccccddddeeeeffffgggghhhh")
            );
        });
    }

    /// The `ArtifactIngested` domain event must never carry the legacy
    /// checksums — they are row metadata for protocol compatibility, not
    /// part of the event contract that cross-format consumers read from.
    /// Regression test guards against a future change that adds them to
    /// the event payload.
    #[test]
    fn ingest_event_payload_does_not_carry_legacy_checksums() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            uc.ingest_direct(
                DirectIngestRequest {
                    legacy_sha1: Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into()),
                    legacy_md5: Some("11223344556677889900aabbccddeeff".into()),
                    ..req(repo_id)
                },
                content_stream(b"with legacy"),
                &test_handler(),
            )
            .await
            .unwrap();

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            // The event shape is a hard contract — inspect it directly so any
            // future addition of legacy_sha1/legacy_md5 to ArtifactIngested
            // fails this test.
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    // ArtifactIngested has these fields and ONLY these fields
                    // relevant to hashing: `sha256`. It carries no sha1/md5.
                    let _ = ev.sha256.clone();
                }
                other => panic!("expected ArtifactIngested, got: {other:?}"),
            }
        });
    }

    // -- Metadata-cap enforcement ------------------------------------------------
    //
    // The cap is computed in the OUTER `ingest` method before `ingest_inner`.
    // Tests verify:
    //
    // 1. A payload at exactly the cap reaches `ingest_inner` (succeeds).
    // 2. A payload one byte over the cap is rejected without touching
    //    storage or the lifecycle port.
    // 3. Rejection emits `hort_ingest_total{result="metadata_too_large"}` —
    //    NOT `validation_error`. This is the key load-bearing assertion:
    //    if anyone in the future accidentally routes the rejection
    //    through `classify_ingest_error`, the latter would reclassify
    //    `DomainError::Validation` as `ValidationError` and the new
    //    label would silently never fire.
    // 4. The operator override (`metadata_caps` map) takes precedence
    //    over the handler's `metadata_expected_max_bytes()`.

    /// Build an `IngestRequest` whose `payload_metadata.to_string()` has
    /// exactly `target_bytes` bytes. The payload shape is
    /// `{"pad":"aaaa..."}` — the `{"pad":"..."}` wrapper is 10 bytes plus
    /// `target_bytes - 10` filler `a`s, producing a serialised string of
    /// exactly `target_bytes`.
    fn req_with_metadata_bytes(repo_id: Uuid, target_bytes: usize) -> DirectIngestRequest {
        DirectIngestRequest {
            payload_metadata: pad_metadata_to(target_bytes),
            ..req(repo_id)
        }
    }

    /// A `payload_metadata` value whose serialised form is exactly
    /// `target_bytes` bytes — the unit every cap boundary test is stated
    /// in, for whichever entry point writes the field.
    ///
    /// `to_string()` on a `Value` serialises without whitespace, so the
    /// wrapper `{"pad":""}` is 10 bytes and (target - 10) filler `a`s
    /// inside the string hit the exact count. The assertion makes a
    /// harness slip a failure here rather than an off-by-one in whichever
    /// boundary the caller meant to sit on.
    fn pad_metadata_to(target_bytes: usize) -> serde_json::Value {
        assert!(target_bytes >= 10, "cap test requires at least 10 bytes");
        let filler = "a".repeat(target_bytes - 10);
        let value = serde_json::json!({ "pad": filler });
        let actual = value.to_string().len();
        assert_eq!(
            actual, target_bytes,
            "test harness wrong — generated {actual} bytes, wanted {target_bytes}"
        );
        value
    }

    #[test]
    fn ingest_payload_metadata_at_cap_is_accepted() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 128);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) =
                make_use_case_with_caps(true, caps);
            repos.insert(repo);

            // Handler declared max (10 MB) is deliberately permissive —
            // the operator override (128 bytes) is what matters.
            let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);

            let req_at_cap = req_with_metadata_bytes(repo_id, 128);
            let artifact = uc
                .ingest_direct(req_at_cap, content_stream(b"payload"), &handler)
                .await
                .expect("at-cap payload must succeed")
                .artifact;

            // Reached `ingest_inner`: storage saw a put, lifecycle saw a
            // commit. Without this we'd only prove "didn't return Err",
            // which the cap-bypass regression would satisfy trivially.
            assert_eq!(storage.put_call_count(), 1);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            assert_eq!(transitions[0].0.id, artifact.id);
        });
    }

    #[test]
    fn ingest_payload_metadata_one_byte_over_cap_is_rejected() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 128);

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, storage, repos) =
                    make_use_case_with_caps(true, caps);
                repos.insert(repo);

                let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);

                let req_over_cap = req_with_metadata_bytes(repo_id, 129);
                let err = uc
                    .ingest_direct(req_over_cap, content_stream(b"payload"), &handler)
                    .await
                    .expect_err("one-byte-over payload must be rejected");

                // Terse validation-shaped error — deliberately does NOT
                // include the cap value or the payload size to avoid
                // leaking tenant-specific package characteristics.
                assert!(
                    matches!(err, AppError::Domain(DomainError::Validation(_))),
                    "expected Domain(Validation), got {err:?}"
                );
                assert!(err.to_string().contains("metadata"));

                // Load-bearing: the cap check fired BEFORE `ingest_inner`
                // — no storage put, no lifecycle commit. Without these
                // checks, a classify-error misclassification still
                // returns Err and the test would pass vacuously.
                assert_eq!(
                    storage.put_call_count(),
                    0,
                    "storage.put must not run on cap rejection"
                );
                assert_eq!(
                    lifecycle.committed_transitions().len(),
                    0,
                    "no lifecycle commit on cap rejection"
                );
            });
        });

        let entries = snap.into_vec();
        // The new label fires with the correct cardinality-bounded
        // repository label.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "metadata_too_large"),
            ],
            1,
        );
        // Critical regression guard: the cap rejection is NOT routed
        // through `classify_ingest_error`. If it were, the
        // `validation_error` counter would tick instead and the new
        // `metadata_too_large` label would silently never fire.
        assert!(
            find_metric(
                &entries,
                MetricKind::Counter,
                "hort_ingest_total",
                &[("result", "validation_error")],
            )
            .is_none(),
            "validation_error counter ticked — cap rejection leaked into classify_ingest_error"
        );
        // Duration histogram fires on every exit path.
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
        // No size bytes histogram — the payload never reached storage.
        assert_metric_absent(&entries, "hort_ingest_size_bytes");
    }

    /// When no operator override is configured, the effective cap falls
    /// through to `FormatHandler::metadata_expected_max_bytes()`. Here
    /// the stub declares 64 bytes; a 65-byte payload is rejected even
    /// though no env-var override exists.
    #[test]
    fn ingest_cap_falls_through_to_handler_declared_max_when_no_override() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            // Empty caps map — only the handler's declared value applies.
            let (uc, _artifacts, _events, lifecycle, storage, repos) =
                make_use_case_with_caps(true, HashMap::new());
            repos.insert(repo);

            // Handler declares 64 bytes as its expected max.
            let handler = StubFormatHandler::new("pypi").with_max_bytes(64);

            let req_over = req_with_metadata_bytes(repo_id, 65);
            let err = uc
                .ingest_direct(req_over, content_stream(b"p"), &handler)
                .await
                .expect_err("handler-declared cap must still reject");
            assert!(matches!(err, AppError::Domain(DomainError::Validation(_))));

            assert_eq!(storage.put_call_count(), 0);
            assert_eq!(lifecycle.committed_transitions().len(), 0);
        });
    }

    // -- Metadata-cap enforcement: the other writers of the field ----------------
    //
    // `payload_metadata` is written into `ArtifactIngested.metadata` and
    // the `artifact_metadata` projection row by four entry points, and the
    // cap is a property of that field rather than of the method that
    // happens to carry it. The `ingest_direct` tests above and the
    // `register_by_hash` ones further down cover two of them; these cover
    // `ingest_verified` and `ingest_signature_manifest`, which had no
    // check at all — an over-cap payload was accepted on both, and on the
    // verified path a payload past the event store's 64 KB bound was
    // spilled to CAS by `resolve_metadata_decision` instead of refused, so
    // nothing bounded a client-authored payload at any of the three
    // layers.

    /// `ingest_verified` refuses a payload one byte past the effective cap
    /// before `storage.put` and before any event is built, and classifies
    /// the refusal as `metadata_too_large` on `hort_ingest_total` — the
    /// same label `ingest_direct` and `register_by_hash` produce.
    ///
    /// The put-count and transition-count assertions are what make this
    /// test about the cap rather than about any refusal: the pre-fix path
    /// *also* failed for a sufficiently large payload, but only after the
    /// bytes were already in CAS.
    #[test]
    fn ingest_verified_payload_metadata_one_byte_over_cap_is_rejected() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        let content: &[u8] = b"hello world";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();

        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 128);

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, lifecycle, storage, repos) =
                    make_use_case_with_caps(true, caps);
                repos.insert(repo);

                // Handler-declared max is deliberately permissive (10 MB,
                // above the 64 KB event cap as every real handler's is) so
                // the operator override is the bound under test.
                let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);

                let req = VerifiedIngestRequest::ProtocolNative {
                    repository_id: repo_id,
                    coords: sample_coords(),
                    content_type: "application/octet-stream".into(),
                    actor: api_actor(),
                    payload_metadata: pad_metadata_to(129),
                    upstream_digest,
                    upstream_published_at: None,
                    trust_upstream_publish_time: false,
                };

                let err = uc
                    .ingest_verified(req, &[], content_stream(content), &handler)
                    .await
                    .expect_err("one-byte-over payload must be rejected");

                assert!(
                    matches!(err, AppError::Domain(DomainError::Validation(_))),
                    "expected Domain(Validation) — the shape the two already-capped \
                     entry points produce, got {err:?}"
                );
                assert!(err.to_string().contains("metadata"));

                // No CAS object: the refusal is ahead of `storage.put`,
                // which is the whole difference from the event store's own
                // 64 KB refusal downstream of it.
                assert_eq!(
                    storage.put_call_count(),
                    0,
                    "storage.put must not run on cap rejection"
                );
                // No artifact row, read from the repository rather than
                // inferred: the lifecycle mock persists the row, so an
                // empty transition list and an absent row are two
                // statements about the same commit and both are cheap.
                assert_eq!(
                    lifecycle.committed_transitions().len(),
                    0,
                    "no lifecycle commit on cap rejection"
                );
                assert!(
                    artifacts
                        .find_by_path(repo_id, &sample_coords().path)
                        .await
                        .expect("repository read must succeed")
                        .is_none(),
                    "no artifact row may exist after a cap rejection"
                );
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "metadata_too_large"),
            ],
            1,
        );
        // The same regression guard the `ingest_direct` cap test carries:
        // routed through `classify_ingest_error` the `DomainError::Validation`
        // becomes `validation_error` and `metadata_too_large` never fires.
        assert!(
            find_metric(
                &entries,
                MetricKind::Counter,
                "hort_ingest_total",
                &[("result", "validation_error")],
            )
            .is_none(),
            "validation_error counter ticked — cap rejection leaked into classify_ingest_error"
        );
        // `ingest_with_verification`'s unified exit emits the counter and
        // nothing else on every verified-ingest path, so the cap rejection
        // emits the counter and nothing else too. Pinned so a later edit
        // that adds a histogram here has to add it to the success path as
        // well, rather than leaving the two exits emitting different sets.
        assert_metric_absent(&entries, "hort_ingest_duration_seconds");
        assert_metric_absent(&entries, "hort_ingest_size_bytes");
    }

    /// The cap sits above `ingest_verified`'s `match request`, so it
    /// covers every algorithm arm and not just the SHA-256 one both
    /// request variants route to. Asserted on `UpstreamPublished(Sha512)`
    /// — the arm that reaches `ingest_verified_sha512`, a different
    /// function — so moving the check down into one arm fails here.
    #[test]
    fn ingest_verified_cap_covers_the_sha512_arm_too() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let upstream_checksum =
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, sha512_of(content)).unwrap();

        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 128);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) =
                make_use_case_with_caps(true, caps);
            repos.insert(repo);
            let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);

            let req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: pad_metadata_to(129),
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let err = uc
                .ingest_verified(req, &[], content_stream(content), &handler)
                .await
                .expect_err("the sha512 arm must reject an over-cap payload too");
            assert!(matches!(err, AppError::Domain(DomainError::Validation(_))));
            assert_eq!(storage.put_call_count(), 0);
            assert_eq!(lifecycle.committed_transitions().len(), 0);
        });
    }

    /// The honest path is untouched: a payload at exactly the cap still
    /// ingests through `ingest_verified`, reaching storage and the
    /// lifecycle commit.
    #[test]
    fn ingest_verified_payload_metadata_at_cap_is_accepted() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();

        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 128);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) =
                make_use_case_with_caps(true, caps);
            repos.insert(repo);
            let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: pad_metadata_to(128),
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &handler)
                .await
                .expect("at-cap payload must still ingest");

            assert_eq!(outcome.artifact.sha256_checksum, upstream_digest);
            // Reached the pipeline rather than merely "not returned Err":
            // one content put, one commit.
            assert_eq!(storage.put_call_count(), 1);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            assert_eq!(transitions[0].0.id, outcome.artifact.id);
        });
    }

    /// `ingest_signature_manifest` refuses an over-cap payload before the
    /// CAS put. This path builds its `ArtifactIngested` by hand and has no
    /// rollback, so without the check an over-cap payload reached the
    /// commit, was refused by the event store's 64 KB bound, and left the
    /// stored manifest bytes unreferenced.
    #[test]
    fn ingest_signature_manifest_payload_metadata_over_cap_is_rejected_before_the_put() {
        let content: &[u8] = b"cosign bundle referrer manifest bytes";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, lifecycle, storage, repos, _projections, jobs, artifacts, refs) =
                    sig_make_use_case();
                let repo = oci_repo();
                let repo_id = repo.id;
                repos.insert(repo);

                // The handler-declared layer is the bound here —
                // `sig_make_use_case` configures no operator override, and
                // the cap resolution falls through to the handler exactly
                // as it does for a format with no `HORT_METADATA_*` entry.
                let handler = StubFormatHandler::new("oci").with_max_bytes(128);

                let err = uc
                    .ingest_signature_manifest(
                        repo_id,
                        oci_coords(),
                        "application/vnd.oci.image.manifest.v1+json".into(),
                        sample_actor(),
                        pad_metadata_to(129),
                        upstream_digest,
                        None,
                        &[],
                        content_stream(content),
                        &handler,
                    )
                    .await
                    .expect_err("one-byte-over payload must be rejected");

                assert!(
                    matches!(err, AppError::Domain(DomainError::Validation(_))),
                    "expected Domain(Validation) — the shape the already-capped \
                     entry points produce, got {err:?}"
                );
                assert!(err.to_string().contains("metadata"));

                // No orphan: the manifest bytes never reached CAS.
                assert_eq!(
                    storage.put_call_count(),
                    0,
                    "storage.put must not run on cap rejection — a put here with no \
                     commit behind it is the unreferenced blob this check exists to \
                     prevent"
                );
                assert!(
                    lifecycle.committed_transitions().is_empty(),
                    "no lifecycle commit on cap rejection"
                );
                assert!(
                    artifacts
                        .find_by_path(repo_id, &oci_coords().path)
                        .await
                        .expect("repository read must succeed")
                        .is_none(),
                    "no artifact row may exist after a cap rejection"
                );
                // Nothing downstream of the commit ran either.
                assert!(jobs.enqueue_calls().is_empty());
                assert_eq!(refs.entry_count(), 0);
            });
        });

        // This entry point emits `hort_ingest_total` on NO exit path,
        // success included, so the cap refusal emits none either: a
        // counter whose only samples were failures would make every
        // error-rate panel over it read 100%. Pinned here so adding the
        // label means adding the success tick beside it.
        assert_metric_absent(&snap.into_vec(), "hort_ingest_total");
    }

    /// The honest path is untouched on the signature side too: a payload
    /// at exactly the cap still ingests, reaching storage and the commit.
    #[test]
    fn ingest_signature_manifest_payload_metadata_at_cap_is_accepted() {
        let content: &[u8] = b"cosign bundle referrer manifest bytes";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, lifecycle, storage, repos, _projections, _jobs, _artifacts, _refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            let handler = StubFormatHandler::new("oci").with_max_bytes(128);

            let payload = pad_metadata_to(128);
            let outcome = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    payload.clone(),
                    upstream_digest.clone(),
                    None,
                    &[],
                    content_stream(content),
                    &handler,
                )
                .await
                .expect("at-cap payload must still ingest");

            assert_eq!(outcome.artifact.sha256_checksum, upstream_digest);
            assert_eq!(storage.put_call_count(), 1);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            // The admitted payload is what the write carries, verbatim:
            // the cap bounds the field, it does not edit it.
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(kinds, vec!["ArtifactIngested"]);
            assert_eq!(
                transitions[0].2.as_ref().map(|m| &m.metadata),
                Some(&payload),
                "the admitted payload rides the `artifact_metadata` projection row unchanged"
            );
        });
    }

    /// `effective_metadata_cap` returns the operator override when one is
    /// configured for the handler's format key, regardless of the
    /// handler's own declared max. Direct unit test so the precedence
    /// rule is asserted even if nobody exercises it via `ingest` later.
    #[test]
    fn effective_metadata_cap_prefers_operator_override() {
        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 42);
        let (uc, _, _, _, _, _) = make_use_case_with_caps(true, caps);

        // Handler declares 10 MB; override says 42. 42 wins.
        let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);
        assert_eq!(uc.effective_metadata_cap(&handler), 42);
    }

    #[test]
    fn effective_metadata_cap_falls_through_when_format_absent_from_map() {
        let mut caps = HashMap::new();
        // Override is keyed to a different format — stays inert for pypi.
        caps.insert("cargo".to_string(), 42);
        let (uc, _, _, _, _, _) = make_use_case_with_caps(true, caps);

        let handler = StubFormatHandler::new("pypi").with_max_bytes(777);
        assert_eq!(uc.effective_metadata_cap(&handler), 777);
    }

    // -- classify_ingest_error direct unit tests ----------------------------
    //
    // Full ingest flow paths to Validation / Forbidden / Invariant errors are
    // not reachable with the current mock set — exercise the classifier
    // directly so every `IngestResult` arm of `classify_ingest_error` is
    // covered (hort-app 100% coverage target).

    #[test]
    fn classify_conflict_domain_error() {
        let err = AppError::Domain(DomainError::Conflict("x".into()));
        assert_eq!(classify_ingest_error(&err), IngestResult::Conflict);
    }

    #[test]
    fn classify_validation_domain_error() {
        let err = AppError::Domain(DomainError::Validation("x".into()));
        assert_eq!(classify_ingest_error(&err), IngestResult::ValidationError);
    }

    #[test]
    fn classify_storage_app_error() {
        let err = AppError::Storage("x".into());
        assert_eq!(classify_ingest_error(&err), IngestResult::StorageError);
    }

    #[test]
    fn classify_repository_not_found_domain_error() {
        let err = AppError::Domain(DomainError::NotFound {
            entity: "Repository",
            id: "id".into(),
        });
        assert_eq!(
            classify_ingest_error(&err),
            IngestResult::RepositoryNotFound
        );
    }

    #[test]
    fn classify_other_not_found_falls_through_to_validation_error() {
        // Generic NotFound for a non-Repository entity (defensive fallback).
        let err = AppError::Domain(DomainError::NotFound {
            entity: "Artifact",
            id: "id".into(),
        });
        assert_eq!(classify_ingest_error(&err), IngestResult::ValidationError);
    }

    #[test]
    fn classify_forbidden_falls_through_to_validation_error() {
        let err = AppError::Domain(DomainError::Forbidden("x".into()));
        assert_eq!(classify_ingest_error(&err), IngestResult::ValidationError);
    }

    #[test]
    fn classify_invariant_falls_through_to_validation_error() {
        let err = AppError::Domain(DomainError::Invariant("x".into()));
        assert_eq!(classify_ingest_error(&err), IngestResult::ValidationError);
    }

    #[test]
    fn classify_repository_app_error_falls_through_to_validation_error() {
        let err = AppError::Repository("x".into());
        assert_eq!(classify_ingest_error(&err), IngestResult::ValidationError);
    }

    /// `classify_ingest_error` MUST NOT have a `MetadataTooLarge` arm —
    /// the outer `ingest` method emits that label directly, outside the
    /// classifier. If a future refactor adds an arm here and removes
    /// the direct emission, the regression shows up as this fallback
    /// returning `MetadataTooLarge` instead of `ValidationError`. Guard
    /// by asserting the current fall-through behaviour.
    #[test]
    fn classify_metadata_validation_still_falls_through_to_validation_error() {
        // The `ingest` method converts its cap rejection into a
        // `Domain(Validation(_))`. Routing that through classify would
        // produce `ValidationError` — which is exactly why the cap emission
        // does NOT go through classify. This test pins the current arm
        // and fails loudly if someone adds a `MetadataTooLarge` arm here
        // without updating the cap-emission path.
        let err = AppError::Domain(DomainError::Validation(
            "upload-payload metadata exceeds configured cap".into(),
        ));
        assert_eq!(classify_ingest_error(&err), IngestResult::ValidationError);
    }

    // -- repo_label: cardinality-safety-valve sentinel ------------------------

    /// `FailingStoragePort` is only used by the `ingest_storage_error_*`
    /// test, which exercises `put`. `get`, `exists`, and `size_of` are
    /// trait-required stubs — exercise them directly so the full
    /// `StoragePort` impl is covered.
    #[test]
    fn failing_storage_port_get_and_exists_stubs_are_exercised() {
        use hort_domain::ports::storage::StoragePort as _;
        let port = FailingStoragePort;
        let hash: ContentHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            match port.get(&hash).await {
                Err(e) => assert!(e.to_string().contains("storage read failed")),
                Ok(_) => panic!("expected Err from FailingStoragePort::get stub"),
            }
            let exists = port.exists(&hash).await.unwrap();
            assert!(!exists);
            let size = port.size_of(&hash).await.unwrap();
            assert_eq!(size, 0);
        });
    }

    /// When `include_repository_label = false`, the label collapses to
    /// `REPOSITORY_ALL` regardless of the caller-supplied key. This is the
    /// cardinality-safety valve; handler-level tests already cover it
    /// end-to-end, but a direct unit test on `repo_label` keeps
    /// `ingest_use_case.rs:121` in the covered set even when the handler
    /// suite is skipped.
    #[test]
    fn repo_label_collapses_to_all_when_flag_disabled() {
        let (uc_disabled, _, _, _, _, _) = make_use_case_with_flag(false);
        assert_eq!(uc_disabled.repo_label(Some("repo-key")), "_all");
        assert_eq!(uc_disabled.repo_label(None), "_all");

        let (uc_enabled, _, _, _, _, _) = make_use_case_with_flag(true);
        assert_eq!(uc_enabled.repo_label(Some("repo-key")), "repo-key");
        assert_eq!(uc_enabled.repo_label(None), "unknown");
    }

    // -- Metadata-strategy dispatch ----------------------------------------------
    //
    // The outer `ingest` method consults `handler.metadata_strategy()` after
    // the metadata cap check and before `ingest_inner`. Four cells to
    // cover:
    //
    //   Inline                             → blob=None, metadata=full
    //   HashReference under threshold      → blob=None, metadata=full
    //   HashReference over threshold       → blob=Some(h), metadata=summary
    //   HashReference over threshold AND
    //     over blob cap                    → AppError, storage.put NOT called
    //
    // The over-blob-cap path emits `hort_ingest_total{result="metadata_too_large"}`
    // directly — not via `classify_ingest_error`. That's the same label as
    // the pre-dispatch cap (by design — one counter bucket for
    // all metadata-size failures). The tracing log disambiguates via
    // `reason="blob-too-large"`.

    /// Inline-strategy handler under the per-format cap: event and
    /// projection carry the full payload verbatim; `metadata_blob` is
    /// `None` on both. One storage put — the artifact content only, no
    /// metadata blob.
    #[test]
    fn ingest_inline_strategy_does_not_write_metadata_blob() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let payload = serde_json::json!({ "pad": "a".repeat(100) });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            // Inline is the trait default; `test_handler()` does not
            // override — this is the current production shape for
            // every compiled-in handler.
            let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);
            assert_eq!(handler.metadata_strategy(), MetadataStrategy::Inline);

            uc.ingest_direct(
                DirectIngestRequest {
                    payload_metadata: payload.clone(),
                    ..req(repo_id)
                },
                content_stream(b"payload"),
                &handler,
            )
            .await
            .expect("inline ingest must succeed");

            // One put — the artifact content. No metadata blob put.
            assert_eq!(
                storage.put_call_count(),
                1,
                "inline strategy must not round-trip metadata through CAS"
            );
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);

            // Event carries the full payload, no blob.
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    assert_eq!(ev.metadata, payload);
                    assert!(ev.metadata_blob.is_none());
                }
                other => panic!("expected ArtifactIngested, got: {other:?}"),
            }

            // Projection row matches.
            let md = transitions[0].2.as_ref().expect("metadata row present");
            assert_eq!(md.metadata, payload);
            assert!(md.metadata_blob.is_none());
        });
    }

    /// HashReference strategy, payload under the inline threshold: no
    /// CAS round-trip for metadata; the event + projection carry the
    /// full payload verbatim and `metadata_blob` is `None`. This is the
    /// inline-fallback path that keeps small packuments cheap.
    #[test]
    fn ingest_hash_reference_under_threshold_stays_inline() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // 100-byte payload, 1 KB threshold — well under.
        let payload = serde_json::json!({ "pad": "a".repeat(100) });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 1024,
                })
                // Summary sentinel should NOT appear in the event —
                // under-threshold path never calls extract_metadata_summary.
                .with_summary(serde_json::json!({ "sentinel": "must-not-appear" }));

            uc.ingest_direct(
                DirectIngestRequest {
                    payload_metadata: payload.clone(),
                    ..req(repo_id)
                },
                content_stream(b"payload"),
                &handler,
            )
            .await
            .expect("under-threshold ingest must succeed");

            // One put — content only. The metadata blob path was NOT
            // taken because the payload was under the threshold.
            assert_eq!(
                storage.put_call_count(),
                1,
                "under-threshold HashReference must not round-trip metadata through CAS"
            );

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    // Full payload, not the sentinel summary.
                    assert_eq!(ev.metadata, payload);
                    assert!(ev.metadata_blob.is_none());
                }
                other => panic!("expected ArtifactIngested, got: {other:?}"),
            }
            let md = transitions[0].2.as_ref().expect("metadata row present");
            assert_eq!(md.metadata, payload);
            assert!(md.metadata_blob.is_none());
        });
    }

    /// HashReference strategy, payload OVER the inline threshold: the
    /// full payload goes to CAS; the event + projection carry the
    /// handler-extracted summary plus a `Some(hash)` reference to the
    /// blob. Two storage puts total — artifact content AND metadata blob.
    #[test]
    fn ingest_hash_reference_over_threshold_splits_payload() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // Payload comfortably over the 128-byte threshold below.
        let payload = serde_json::json!({ "pad": "a".repeat(500) });
        let serialised = serde_json::to_vec(&payload).unwrap();
        let expected_hash: ContentHash = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&serialised))
                .parse()
                .unwrap()
        };

        let summary = serde_json::json!({ "pad-summary": "x" });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 128,
                })
                .with_summary(summary.clone());

            uc.ingest_direct(
                DirectIngestRequest {
                    payload_metadata: payload.clone(),
                    ..req(repo_id)
                },
                content_stream(b"payload"),
                &handler,
            )
            .await
            .expect("over-threshold ingest must succeed");

            // Two puts — artifact content AND the metadata blob.
            assert_eq!(
                storage.put_call_count(),
                2,
                "HashReference split must write metadata blob to CAS"
            );
            // The metadata blob's hash is present in the storage mock —
            // proves the `put` received the full serialised payload
            // (the mock hashes whatever bytes flow through).
            assert!(
                storage.stored_hashes().contains(&expected_hash),
                "expected blob hash {expected_hash} not found among {:?}",
                storage.stored_hashes()
            );

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    // Event carries the SUMMARY, not the full payload.
                    assert_eq!(ev.metadata, summary);
                    assert_eq!(ev.metadata_blob, Some(expected_hash.clone()));
                }
                other => panic!("expected ArtifactIngested, got: {other:?}"),
            }
            let md = transitions[0].2.as_ref().expect("metadata row present");
            assert_eq!(md.metadata, summary);
            assert_eq!(md.metadata_blob, Some(expected_hash));
        });
    }

    // -- "what stays inline fits in an event" --------------------------------
    //
    // The decision's budget (`MetadataStrategy::inline_event_budget_bytes`)
    // bounds the PAYLOAD; `MAX_EVENT_JSON_BYTES` bounds the whole
    // ENVELOPE. The three tests below cover the implication the ingest
    // path owes the event store across that gap, the summary that used
    // to collapse it, and the strategy that declared no threshold at
    // all.

    /// The boundary from both sides, at the level that decides whether a
    /// package can be published: not which variant the dispatch chose
    /// but what the committed event holds.
    ///
    /// A payload's serialised length is not its envelope's — the
    /// event's own fields (ids, name, version, checksum) sit beside it —
    /// so the exact byte at which inlining stops being possible is a
    /// property of the event and not a number this test can name. It
    /// sweeps across it instead and asserts the implication directly:
    /// every size publishes, and every size that stayed inline produced
    /// an event the store accepts.
    #[test]
    fn an_inline_decision_implies_the_event_fits() {
        let mut inlined = 0_usize;
        let mut spilled = 0_usize;

        for target in [
            MAX_EVENT_JSON_BYTES - 1024,
            MAX_EVENT_JSON_BYTES - 512,
            MAX_EVENT_JSON_BYTES - 64,
            MAX_EVENT_JSON_BYTES - 1,
            MAX_EVENT_JSON_BYTES,
            MAX_EVENT_JSON_BYTES + 1,
            MAX_EVENT_JSON_BYTES + 512,
        ] {
            let repo = pypi_repository();
            let repo_id = repo.id;

            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                // A threshold far above the cap — the shape npm
                // shipped, and the one the clamp exists to answer.
                let handler = StubFormatHandler::new("pypi")
                    .with_max_bytes(10 * 1024 * 1024)
                    .with_strategy(MetadataStrategy::HashReference {
                        inline_threshold_bytes: 4 * MAX_EVENT_JSON_BYTES,
                    });

                uc.ingest_direct(
                    req_with_metadata_bytes(repo_id, target),
                    content_stream(b"payload"),
                    &handler,
                )
                .await
                .unwrap_or_else(|e| panic!("a {target}-byte payload must publish, got {e:?}"));

                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1);
                let event = &transitions[0].1.events[0].event;
                let DomainEvent::ArtifactIngested(ingested) = event else {
                    panic!("expected ArtifactIngested, got: {event:?}")
                };
                if ingested.metadata_blob.is_none() {
                    inlined += 1;
                    assert!(
                        event.fits_storage_cap(),
                        "a {target}-byte payload stayed inline in an event no store                          will hold — the decision did not see the cap"
                    );
                } else {
                    spilled += 1;
                }
            });
        }

        // Counter-assertion: the sweep crossed the boundary. Entirely on
        // one side of it, the assertion above would be about nothing.
        assert!(
            inlined > 0 && spilled > 0,
            "the sweep must land on both sides of the boundary —              {inlined} inlined, {spilled} spilled"
        );
    }

    /// A summary over the event cap is a successful ingest, not a
    /// refusal. The summary is not a special case: it is another payload
    /// that may not fit, and when it does not, the reference is all that
    /// rides the event and `load_full_metadata` serves the full payload
    /// from CAS.
    ///
    /// npm's summary is a per-version block's dependency maps, which a
    /// package with a few thousand entries pushes over 64 KB on its
    /// own, and its key list is not negotiable — serving less makes
    /// every version look dependency-free to a fresh, non-lockfile
    /// install.
    #[test]
    fn a_summary_over_the_event_cap_still_ingests() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // Over the 128-byte threshold, so the payload spills; the
        // stub's summary is then what would ride the event, and it does
        // not fit either.
        let payload = serde_json::json!({ "pad": "a".repeat(500) });
        let serialised = serde_json::to_vec(&payload).unwrap();
        let expected_hash: ContentHash = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&serialised))
                .parse()
                .unwrap()
        };
        let oversize_summary = serde_json::json!({ "deps": "d".repeat(MAX_EVENT_JSON_BYTES) });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 128,
                })
                .with_summary(oversize_summary);

            uc.ingest_direct(
                DirectIngestRequest {
                    payload_metadata: payload,
                    ..req(repo_id)
                },
                content_stream(b"payload"),
                &handler,
            )
            .await
            .expect("an oversize summary must not refuse the ingest");

            // Content and metadata blob — the full payload is in CAS.
            assert_eq!(storage.put_call_count(), 2);
            assert!(storage.stored_hashes().contains(&expected_hash));

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let event = &transitions[0].1.events[0].event;
            let DomainEvent::ArtifactIngested(ingested) = event else {
                panic!("expected ArtifactIngested, got: {event:?}")
            };
            assert_eq!(
                ingested.metadata,
                serde_json::Value::Null,
                "a summary that does not fit does not ride the event"
            );
            assert_eq!(ingested.metadata_blob, Some(expected_hash.clone()));
            assert!(event.fits_storage_cap());

            // The projection row is the event's materialised view and
            // must not diverge from it.
            let md = transitions[0].2.as_ref().expect("metadata row present");
            assert_eq!(md.metadata, serde_json::Value::Null);
            assert_eq!(md.metadata_blob, Some(expected_hash));
        });
    }

    /// `MetadataStrategy::Inline` declares no threshold, and two
    /// compiled-in handlers declare a `metadata_expected_max_bytes`
    /// above the event cap (pypi 128 KB, cargo 8 MB) — so the arm that
    /// had no threshold to clamp is the one that could inline a payload
    /// no event can carry. It spills instead of refusing, through the
    /// same decision.
    #[test]
    fn an_inline_strategy_payload_over_the_cap_spills_rather_than_failing() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            // The trait default strategy, which is what every
            // compiled-in handler but npm declares.
            let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);
            assert_eq!(handler.metadata_strategy(), MetadataStrategy::Inline);

            uc.ingest_direct(
                req_with_metadata_bytes(repo_id, 100 * 1024),
                content_stream(b"payload"),
                &handler,
            )
            .await
            .expect("a payload over the cap must publish, not fail at the append");

            assert_eq!(storage.put_call_count(), 2);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let event = &transitions[0].1.events[0].event;
            let DomainEvent::ArtifactIngested(ingested) = event else {
                panic!("expected ArtifactIngested, got: {event:?}")
            };
            assert!(ingested.metadata_blob.is_some());
            assert!(event.fits_storage_cap());
        });
    }

    /// The metadata blob's CAS write is the one fallible step the spill
    /// adds, and a failure there fails the ingest with nothing
    /// committed — the same disposition as the wheel-METADATA blob
    /// (`ingest_wheel_metadata_cas_put_failure_propagates_err`). It must
    /// not commit an event carrying a reference to a blob that was never
    /// written: `load_full_metadata` would then answer `AppError::Storage`
    /// for every read of that artifact's metadata, for good.
    ///
    /// Targets the SECOND put via `fail_put_after_calls` — the first is
    /// the artifact content, and failing that fails the ingest before the
    /// spill is reached.
    #[test]
    fn a_metadata_blob_put_failure_commits_nothing() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 128,
                });

            storage.fail_put_after_calls(
                1,
                DomainError::Invariant("synthetic CAS failure: metadata_blob put".into()),
            );

            let err = uc
                .ingest_direct(
                    DirectIngestRequest {
                        payload_metadata: serde_json::json!({ "pad": "a".repeat(500) }),
                        ..req(repo_id)
                    },
                    content_stream(b"payload"),
                    &handler,
                )
                .await
                .expect_err("a metadata-blob CAS failure must propagate");

            assert!(
                matches!(err, AppError::Storage(_)),
                "expected AppError::Storage(_), got {err:?}"
            );
            assert_eq!(
                lifecycle.committed_transitions().len(),
                0,
                "no event may reference a blob the spill failed to write"
            );
        });
    }

    // -- content_references refcount writes -----------------------------------
    //
    // Every successful `ArtifactIngested` writes one `kind =
    // "primary_content"` row pointing at `artifact.sha256_checksum`.
    // HashReference-strategy ingests additionally write a
    // `kind = "metadata_blob"` row pointing at the metadata-blob hash.
    // Inline / under-threshold-HashReference paths write only the
    // primary_content row.

    /// `ingest_direct` always writes a `primary_content` refcount row
    /// pointing at `artifact.sha256_checksum`.
    #[test]
    fn ingest_direct_writes_primary_content_refcount() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            uc.ingest_direct(
                req(repo_id),
                content_stream(b"hello-init27"),
                &test_handler(),
            )
            .await
            .expect("ingest_direct must succeed");

            assert_eq!(
                content_refs.entry_count(),
                1,
                "exactly one refcount row per ArtifactIngested when no metadata blob"
            );

            // Validate the row's shape: kind = "primary_content";
            // target = artifact.sha256_checksum.
            let transitions = lifecycle.committed_transitions();
            let artifact = &transitions[0].0;
            let rows = content_refs
                .find_by_target(repo_id, &artifact.sha256_checksum, Some("primary_content"))
                .await
                .unwrap();
            assert_eq!(rows.len(), 1, "exactly one primary_content row");
            assert_eq!(rows[0].source_artifact_id, artifact.id);
            assert_eq!(rows[0].kind, "primary_content");
            assert_eq!(rows[0].target_content_hash, artifact.sha256_checksum);
            assert_eq!(rows[0].repository_id, repo_id);
        });
    }

    /// HashReference path with payload over the inline threshold writes
    /// TWO refcount rows: one `primary_content` pointing at the artifact
    /// content, one `metadata_blob` pointing at the metadata-blob hash.
    #[test]
    fn ingest_with_metadata_blob_writes_two_refcount_rows() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // Payload comfortably over the 128-byte threshold.
        let payload = serde_json::json!({ "pad": "a".repeat(500) });
        let serialised = serde_json::to_vec(&payload).unwrap();
        let expected_blob_hash: ContentHash = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&serialised))
                .parse()
                .unwrap()
        };
        let summary = serde_json::json!({ "pad-summary": "x" });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 128,
                })
                .with_summary(summary);

            uc.ingest_direct(
                DirectIngestRequest {
                    payload_metadata: payload,
                    ..req(repo_id)
                },
                content_stream(b"split-payload"),
                &handler,
            )
            .await
            .expect("over-threshold ingest must succeed");

            assert_eq!(
                content_refs.entry_count(),
                2,
                "HashReference split must write two refcount rows: primary_content + metadata_blob"
            );

            let transitions = lifecycle.committed_transitions();
            let artifact = &transitions[0].0;

            let primary_rows = content_refs
                .find_by_target(repo_id, &artifact.sha256_checksum, Some("primary_content"))
                .await
                .unwrap();
            assert_eq!(primary_rows.len(), 1, "one primary_content row");
            assert_eq!(primary_rows[0].source_artifact_id, artifact.id);

            let blob_rows = content_refs
                .find_by_target(repo_id, &expected_blob_hash, Some("metadata_blob"))
                .await
                .unwrap();
            assert_eq!(blob_rows.len(), 1, "one metadata_blob row");
            assert_eq!(blob_rows[0].source_artifact_id, artifact.id);
            assert_eq!(blob_rows[0].kind, "metadata_blob");
            assert_eq!(blob_rows[0].target_content_hash, expected_blob_hash);
        });
    }

    /// Inline (or under-threshold HashReference) ingest writes ONLY the
    /// `primary_content` row — `final_blob` is `None`, so no
    /// `metadata_blob` row is written.
    #[test]
    fn ingest_with_inline_metadata_writes_only_primary_content() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // Inline strategy with a real (non-null) payload — the inline
        // path writes the payload verbatim into the event/projection
        // and the refcount writer must NOT additionally emit a
        // metadata_blob row.
        let payload = serde_json::json!({ "name": "small", "version": "1.0.0" });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, _storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            // Default `test_handler()` declares MetadataStrategy::Inline,
            // so the resolved decision is Inline regardless of payload
            // size.
            uc.ingest_direct(
                DirectIngestRequest {
                    payload_metadata: payload,
                    ..req(repo_id)
                },
                content_stream(b"inline-payload"),
                &test_handler(),
            )
            .await
            .expect("inline ingest must succeed");

            assert_eq!(
                content_refs.entry_count(),
                1,
                "inline path writes exactly one refcount row (primary_content)"
            );
        });
    }

    /// HashReference over inline threshold AND over the blob safety cap:
    /// rejected before `storage.put`, `hort_ingest_total{result="metadata_too_large"}`
    /// increments directly (not via `classify_ingest_error`), and no
    /// lifecycle commit fires.
    #[test]
    fn ingest_hash_reference_over_blob_cap_is_rejected() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        // 500-byte payload; blob cap set to 200 bytes (deliberately
        // lower than the 10 MB default to trigger the rejection).
        let payload = serde_json::json!({ "pad": "a".repeat(500) });

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, storage, repos) =
                    make_use_case_with_caps_and_blob_max(true, HashMap::new(), 200);
                repos.insert(repo);

                let handler = StubFormatHandler::new("pypi")
                    .with_max_bytes(10 * 1024 * 1024)
                    .with_strategy(MetadataStrategy::HashReference {
                        inline_threshold_bytes: 128,
                    });

                let err = uc
                    .ingest_direct(
                        DirectIngestRequest {
                            payload_metadata: payload.clone(),
                            ..req(repo_id)
                        },
                        content_stream(b"payload"),
                        &handler,
                    )
                    .await
                    .expect_err("blob-cap-exceeding ingest must be rejected");

                // Validation-shaped error; terse message, never a byte
                // count or the payload itself.
                assert!(
                    matches!(err, AppError::Domain(DomainError::Validation(_))),
                    "expected Domain(Validation), got {err:?}"
                );

                // Load-bearing: zero storage puts (not content, not
                // metadata blob) and no lifecycle commit. Without these
                // assertions the test would pass vacuously on any Err.
                assert_eq!(
                    storage.put_call_count(),
                    0,
                    "blob-cap rejection must short-circuit before any storage put"
                );
                assert_eq!(
                    lifecycle.committed_transitions().len(),
                    0,
                    "no lifecycle commit on blob-cap rejection"
                );
            });
        });

        let entries = snap.into_vec();
        // The counter tick uses `metadata_too_large` — the same label as
        // the pre-dispatch cap, by design. Splitting the
        // cardinality further would bloat series without dashboard value.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "metadata_too_large"),
            ],
            1,
        );
        // Regression guard — if a future refactor routes the blob-cap
        // rejection through `classify_ingest_error`, `validation_error`
        // would tick instead and the metadata_too_large label would
        // silently never fire. This matches the pre-dispatch cap test.
        assert!(
            find_metric(
                &entries,
                MetricKind::Counter,
                "hort_ingest_total",
                &[
                    ("format", "pypi"),
                    ("repository", repo_key.as_str()),
                    ("result", "validation_error"),
                ],
            )
            .is_none(),
            "blob-cap rejection must NOT tick validation_error — \
             that would mean it flowed through classify_ingest_error"
        );
    }

    /// Blob cap set to 0 ("accept anything") allows a payload that
    /// would otherwise be rejected. This pins the documented escape
    /// hatch behaviour — useful for tests and for operators who want
    /// to bypass the blob ceiling, and ensures a future `> 0` guard
    /// addition doesn't silently change the zero semantics.
    #[test]
    fn ingest_hash_reference_with_zero_blob_cap_accepts_anything() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let payload = serde_json::json!({ "pad": "a".repeat(500) });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) =
                make_use_case_with_caps_and_blob_max(true, HashMap::new(), 0);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 128,
                });

            uc.ingest_direct(
                DirectIngestRequest {
                    payload_metadata: payload.clone(),
                    ..req(repo_id)
                },
                content_stream(b"payload"),
                &handler,
            )
            .await
            .expect("zero blob cap must accept any payload size");

            // Both puts ran — content and metadata blob.
            assert_eq!(storage.put_call_count(), 2);
            assert_eq!(lifecycle.committed_transitions().len(), 1);
        });
    }

    // -- hort_ingest_metadata_strategy_total ------------------------------------
    //
    // The split-rate counter. One label decision per ingest, decided at
    // dispatch and emitted AFTER a successful `commit_transition` so
    // failures do not tick the counter.
    //
    // Five assertions to cover the contract:
    //   1. Inline-format + real payload     → strategy=inline, count=1
    //   2. HashReference + split            → strategy=hash_reference
    //   3. HashReference under threshold    → strategy=inline (NOT
    //      hash_reference — the counter answers "did this ingest split?",
    //      not "does this format CAN split?")
    //   4. Inline + Value::Null payload     → counter does NOT fire
    //      (nothing to persist → nothing to observe)
    //   5. Failed ingest (storage error)    → counter does NOT fire

    /// Inline handler with a real payload: the counter ticks once with
    /// `strategy=inline`. `had_payload_metadata = true` lets the emission
    /// run; the strategy label reflects what was actually used.
    #[test]
    fn ingest_metadata_strategy_counter_fires_inline_for_inline_handler() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let payload = serde_json::json!({ "pkg_info": { "summary": "s" } });

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);
                assert_eq!(handler.metadata_strategy(), MetadataStrategy::Inline);

                uc.ingest_direct(
                    DirectIngestRequest {
                        payload_metadata: payload.clone(),
                        ..req(repo_id)
                    },
                    content_stream(b"payload"),
                    &handler,
                )
                .await
                .expect("inline ingest must succeed");
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_metadata_strategy_total",
            &[("format", "pypi"), (labels::STRATEGY, "inline")],
            1,
        );
        // Parallel success tick on hort_ingest_total — the strategy counter
        // does not replace the existing ingest outcome counter, it sits
        // alongside it.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
    }

    /// HashReference handler with a payload over the inline threshold:
    /// the counter ticks once with `strategy=hash_reference`. This is
    /// the only cell that should ever emit that label — all other
    /// cells emit `inline`.
    #[test]
    fn ingest_metadata_strategy_counter_fires_hash_reference_on_split() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let payload = serde_json::json!({ "pad": "a".repeat(500) });

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                let handler = StubFormatHandler::new("pypi")
                    .with_max_bytes(10 * 1024 * 1024)
                    .with_strategy(MetadataStrategy::HashReference {
                        inline_threshold_bytes: 128,
                    })
                    .with_summary(serde_json::json!({ "pad-summary": "x" }));

                uc.ingest_direct(
                    DirectIngestRequest {
                        payload_metadata: payload.clone(),
                        ..req(repo_id)
                    },
                    content_stream(b"payload"),
                    &handler,
                )
                .await
                .expect("split ingest must succeed");
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_metadata_strategy_total",
            &[("format", "pypi"), (labels::STRATEGY, "hash_reference")],
            1,
        );
        // And critically NOT the inline label — the dispatch must have
        // taken the HashReference branch.
        assert!(
            find_metric(
                &entries,
                MetricKind::Counter,
                "hort_ingest_metadata_strategy_total",
                &[("format", "pypi"), (labels::STRATEGY, "inline")],
            )
            .is_none(),
            "hash_reference split must not also tick strategy=inline"
        );
    }

    /// HashReference handler whose payload stayed under the threshold:
    /// NO split happened, so the counter ticks with `strategy=inline`
    /// — NOT `hash_reference`. The label tracks what actually occurred,
    /// not what the format CAN do. If this test ever flips to
    /// `hash_reference`, the split-rate dashboard would over-count and
    /// operators would think npm was spilling to CAS far more often
    /// than reality.
    #[test]
    fn ingest_metadata_strategy_counter_fires_inline_when_hash_reference_stays_inline() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // 100-byte payload under a 1 KB threshold — HashReference's
        // inline fallback path.
        let payload = serde_json::json!({ "pad": "a".repeat(100) });

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                let handler = StubFormatHandler::new("pypi")
                    .with_max_bytes(10 * 1024 * 1024)
                    .with_strategy(MetadataStrategy::HashReference {
                        inline_threshold_bytes: 1024,
                    });

                uc.ingest_direct(
                    DirectIngestRequest {
                        payload_metadata: payload.clone(),
                        ..req(repo_id)
                    },
                    content_stream(b"payload"),
                    &handler,
                )
                .await
                .expect("under-threshold HashReference must succeed");
            });
        });

        let entries = snap.into_vec();
        // Load-bearing: label is `inline`, NOT `hash_reference`.
        assert_counter(
            &entries,
            "hort_ingest_metadata_strategy_total",
            &[("format", "pypi"), (labels::STRATEGY, "inline")],
            1,
        );
        assert!(
            find_metric(
                &entries,
                MetricKind::Counter,
                "hort_ingest_metadata_strategy_total",
                &[("format", "pypi"), (labels::STRATEGY, "hash_reference")],
            )
            .is_none(),
            "under-threshold HashReference must NOT tick hash_reference — the counter \
             answers 'did this ingest split?', not 'does this format declare split-capable?'"
        );
    }

    /// `payload_metadata = Value::Null` — the default for callers with
    /// nothing to persist (proxy fetches, handlers that have not been
    /// taught to extract). The strategy counter MUST NOT fire: the
    /// metric answers "how many ingests used each strategy to persist
    /// payload metadata", and there was no metadata to persist. This
    /// matches the `hort_ingest_total` success path — a null-metadata
    /// ingest is still a success, it just doesn't contribute to the
    /// strategy histogram.
    #[test]
    fn ingest_metadata_strategy_counter_does_not_fire_when_payload_is_null() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);

                // req() defaults payload_metadata to Value::Null.
                uc.ingest_direct(
                    req(repo_id),
                    content_stream(b"no metadata"),
                    &test_handler(),
                )
                .await
                .expect("null-payload ingest must succeed");
            });
        });

        let entries = snap.into_vec();
        // Counter is entirely absent from the snapshot — not just
        // "present with zero", but no series emitted at all.
        assert_metric_absent(&entries, "hort_ingest_metadata_strategy_total");
    }

    /// Failed ingest: the storage port rejects the artifact-content put.
    /// The commit_transition never runs; the strategy counter therefore
    /// never ticks. Critical invariant — if a future refactor moved the
    /// emission to before commit_transition (e.g. to the tail metric
    /// block alongside hort_ingest_total), failed-but-attempted ingests
    /// would inflate the split-rate dashboard with no actual splits.
    #[test]
    fn ingest_metadata_strategy_counter_does_not_fire_on_failed_ingest() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let payload = serde_json::json!({ "pkg_info": { "summary": "s" } });

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let artifacts = Arc::new(MockArtifactRepository::new());
                let events = Arc::new(MockEventStore::new());
                let content_references = Arc::new(MockContentReferenceIndex::new());
                let lifecycle = Arc::new(
                    MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                        .with_content_references(content_references.clone()),
                );
                let storage: Arc<dyn StoragePort> = Arc::new(FailingStoragePort);
                let repos = Arc::new(MockRepositoryRepository::new());
                let groups = Arc::new(MockArtifactGroupRepository::new());
                let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
                let group_use_case =
                    Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
                let curation_rules = Arc::new(MockCurationRuleRepository::new());

                // Permissive global policy seed
                // (storage-failure test; permissive keeps the inline
                // test consistent with the centralised helpers).
                let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
                seed_permissive_global_policy(&policy_projections);
                let jobs = Arc::new(MockJobsRepository::default());
                let uc = IngestUseCase::new(
                    storage,
                    lifecycle,
                    artifacts,
                    repos.clone(),
                    crate::event_store_publisher::wrap_for_test(events),
                    curation_rules,
                    group_use_case,
                    true,
                    HashMap::new(),
                    0,
                    content_references,
                    policy_projections,
                    jobs,
                    provenance_capable_formats(),
                );
                repos.insert(repo);

                let err = uc
                    .ingest_direct(
                        DirectIngestRequest {
                            payload_metadata: payload.clone(),
                            ..req(repo_id)
                        },
                        content_stream(b"anything"),
                        &test_handler(),
                    )
                    .await
                    .expect_err("storage-failing port must produce Err");
                // Sanity: the failure IS a storage error, not something
                // that short-circuited before `put`.
                assert!(matches!(err, AppError::Storage(_)), "got: {err:?}");
            });
        });

        let entries = snap.into_vec();
        // Load-bearing: no strategy counter tick. The success-adjacent
        // counter (`hort_ingest_total{result="storage_error"}`) still
        // ticks — that's the tail-block emission, which is unrelated
        // to the strategy counter.
        assert_metric_absent(&entries, "hort_ingest_metadata_strategy_total");
    }

    // -- blob-orphan regression ------------------------------------------------
    //
    // The blob's `storage.put` MUST be deferred until after both dedup
    // checks have cleared. A duplicate re-publish with a field-reshuffled
    // metadata body (byte-different JSON → CAS dedup misses) would
    // otherwise orphan a fresh blob. See `MetadataDecision` docstring.
    // These two tests guard both dedup short-circuits — via
    // `declared_sha256` (pre-put) and via the post-put path hash.

    // The declared-hash dedup test
    // (`ingest_hash_reference_duplicate_via_declared_sha256_does_not_put_blob`)
    // moved to `ingest_verified` — its semantics belong on the
    // verification path, not the direct-upload path.

    /// Post-put dedup: no declared hash supplied, so the tarball IS
    /// put (that's how this dedup branch discovers the match), but
    /// the metadata blob MUST NOT be put — its write is deferred to
    /// after this check. `put_call_count == 1` (only the tarball),
    /// not 2.
    #[test]
    fn ingest_hash_reference_duplicate_via_post_put_does_not_put_blob() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(content))
        };

        let payload = serde_json::json!({ "pad": "a".repeat(4096) });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);
            let existing = insert_existing_artifact(&artifacts, repo_id, &hash_hex);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 1024,
                })
                .with_summary(serde_json::json!({ "pad-summary": "x" }));

            let returned = uc
                .ingest_direct(
                    DirectIngestRequest {
                        // No declared_sha256 — forces the post-put path.
                        payload_metadata: payload,
                        ..req(repo_id)
                    },
                    content_stream(content),
                    &handler,
                )
                .await
                .expect("post-put dedup must succeed")
                .artifact;

            assert_eq!(returned.id, existing.id);

            // Load-bearing: ONLY the tarball was put (the post-put
            // dedup branch requires that to discover the match). The
            // metadata blob was never put, because its write is
            // deferred to AFTER this check. A regression that
            // re-introduces the pre-dedup blob put would make this 2.
            assert_eq!(
                storage.put_call_count(),
                1,
                "post-put dedup must keep blob put deferred — only tarball put, not blob"
            );
        });
    }

    // -----------------------------------------------------------------
    // post-commit group-membership hook
    // -----------------------------------------------------------------
    //
    // Acceptance:
    // - default `None` handler emits NO group events (regression guard);
    // - stub-`Some` handler triggers the expected
    //   ArtifactGroupInitiated + ArtifactGroupMemberAdded commit with
    //   the ingest's correlation_id and `Some(<ArtifactIngested event_id>)`
    //   as causation;
    //   atomicity-boundary rule: a failing group commit must NOT take
    //   the ingest down — the artifact IS persisted and `ingest` returns
    //   Ok (the unlinked artifact is healed by the group-reconcile sweep).
    //
    // These tests deliberately use `make_use_case_with_group_lifecycle`
    // so they can inspect / inject on the mock group port alongside the
    // artifact lifecycle port.

    fn group_coords() -> ArtifactCoords {
        // Canonical group coords per the `GroupMembership` docstring:
        // only identity fields populated; `path` empty, `metadata`
        // Null.  A divergence here (e.g. a non-empty `path`) would
        // create duplicate groups in the registry.
        ArtifactCoords {
            name: "my-package".into(),
            name_as_published: "My_Package".into(),
            version: Some("1.0.0".into()),
            path: String::new(),
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        }
    }

    #[tokio::test]
    async fn ingest_with_none_handler_emits_no_group_events() {
        // Default `classify_group_member` returns `None` — the hook
        // MUST short-circuit and never call the group port. Regression
        // guard against an accidental default-override.
        let repo = pypi_repository();
        let repo_id = repo.id;

        let (uc, _artifacts, _events, _lifecycle, _storage, repos, group_lifecycle) =
            make_use_case_with_group_lifecycle(true, HashMap::new(), 0);
        repos.insert(repo);

        // StubFormatHandler without `.with_group_membership(...)` —
        // the stub inherits the trait-level `None` default.
        let handler = StubFormatHandler::new("pypi").with_max_bytes(10 * 1024 * 1024);

        uc.ingest_direct(req(repo_id), content_stream(b"hello"), &handler)
            .await
            .unwrap();

        assert_eq!(
            group_lifecycle.commit_call_count(),
            0,
            "None classification must not invoke the group port"
        );
        assert!(group_lifecycle.recorded_commits().is_empty());
    }

    #[tokio::test]
    async fn ingest_with_some_handler_triggers_group_commit_with_correlation_and_causation() {
        // Stub returns `Some(GroupMembership { is_primary: true, ... })`
        // — the ingest hook routes through `ArtifactGroupUseCase::add_member`,
        // which on a fresh group emits `ArtifactGroupInitiated +
        // ArtifactGroupMemberAdded` inside the same lifecycle call.
        let repo = pypi_repository();
        let repo_id = repo.id;

        let (uc, _artifacts, _events, lifecycle, _storage, repos, group_lifecycle) =
            make_use_case_with_group_lifecycle(true, HashMap::new(), 0);
        repos.insert(repo);

        let handler = StubFormatHandler::new("pypi")
            .with_max_bytes(10 * 1024 * 1024)
            .with_group_membership(GroupMembership {
                group_coords: group_coords(),
                role: "sdist".into(),
                is_primary: true,
            });

        uc.ingest_direct(req(repo_id), content_stream(b"hello"), &handler)
            .await
            .unwrap();

        // Exactly ONE group commit on the happy path.
        assert_eq!(group_lifecycle.commit_call_count(), 1);
        let commits = group_lifecycle.recorded_commits();
        assert_eq!(commits.len(), 1);
        let c = &commits[0];

        // First-placement: new_group_id present, Initiated + MemberAdded fire.
        assert!(
            c.new_group_id.is_some(),
            "first add_member to a fresh group must initiate"
        );
        assert_eq!(c.member_role, "sdist");
        // Two events: Initiated then MemberAdded.
        assert_eq!(c.batch.events.len(), 2);
        assert!(matches!(
            c.batch.events[0].event,
            DomainEvent::ArtifactGroupInitiated(_)
        ));
        assert!(matches!(
            c.batch.events[1].event,
            DomainEvent::ArtifactGroupMemberAdded(_)
        ));
        // Stream id targets the ArtifactGroup aggregate.
        assert_eq!(c.batch.stream_id.category, StreamCategory::ArtifactGroup);

        // Causation chain: the group commit's `causation_id` MUST equal
        // the caller-supplied `event_id` of the persisted
        // `ArtifactIngested` event. Since the adapter binds
        // `EventToAppend::event_id` verbatim, that id is what lands in
        // `events.event_id` — so the chain now resolves. Previously the
        // use case minted a separate placeholder UUID and the chain
        // dangled; this assertion is the regression guard.
        let ingest_transitions = lifecycle.committed_transitions();
        assert_eq!(ingest_transitions.len(), 1);
        let ingest_batch = &ingest_transitions[0].1;
        assert_eq!(
            c.batch.correlation_id, ingest_batch.correlation_id,
            "group commit and ArtifactIngested must share correlation_id"
        );
        let causation = c
            .batch
            .causation_id
            .expect("causation_id must be Some(<ArtifactIngested event id>)");
        assert_ne!(causation, Uuid::nil());
        assert_ne!(
            causation, ingest_batch.correlation_id,
            "causation_id is the ArtifactIngested event id, NOT the correlation_id"
        );
        // Two events in the ingest batch: ArtifactIngested then
        // ScanRequested (DefaultPolicy fallback). The
        // causation chain still anchors on events[0] = ArtifactIngested.
        assert_eq!(ingest_batch.events.len(), 2);
        assert!(matches!(
            ingest_batch.events[0].event,
            DomainEvent::ArtifactIngested(_)
        ));
        assert_eq!(
            causation, ingest_batch.events[0].event_id,
            "causation_id must equal the ArtifactIngested EventToAppend::event_id"
        );
    }

    #[tokio::test]
    async fn ingest_continues_when_group_commit_fails() {
        // Atomicity-boundary rule: if the group commit fails AFTER
        // `ArtifactIngested` has landed, `ingest` still returns `Ok` —
        // the artifact is valid, just unlinked. The group-reconcile sweep
        // heals orphans at rest.
        let repo = pypi_repository();
        let repo_id = repo.id;

        let (uc, _artifacts, _events, lifecycle, _storage, repos, group_lifecycle) =
            make_use_case_with_group_lifecycle(true, HashMap::new(), 0);
        repos.insert(repo);
        // Inject a Conflict on the first (and only) group commit call
        // — simulates a primary-role-race loss or any adapter-side
        // Conflict surfaced as `Err(DomainError::Conflict)`.
        group_lifecycle.inject(GroupCommitInjection::Conflict {
            reason: "simulated group commit failure".into(),
        });

        let handler = StubFormatHandler::new("pypi")
            .with_max_bytes(10 * 1024 * 1024)
            .with_group_membership(GroupMembership {
                group_coords: group_coords(),
                role: "sdist".into(),
                is_primary: true,
            });

        let artifact = uc
            .ingest_direct(req(repo_id), content_stream(b"hello"), &handler)
            .await
            .expect("ingest must return Ok even when group commit fails")
            .artifact;

        // ArtifactIngested landed.
        let transitions = lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1);
        assert_eq!(transitions[0].0.id, artifact.id);
        assert!(matches!(
            transitions[0].1.events[0].event,
            DomainEvent::ArtifactIngested(_)
        ));

        // The group port was consulted (attempted commit) but the
        // injection short-circuited before any recorded commit — so
        // `recorded_commits` is empty AND `commit_call_count` is 1.
        assert_eq!(group_lifecycle.commit_call_count(), 1);
        assert!(group_lifecycle.recorded_commits().is_empty());
    }

    // -----------------------------------------------------------------
    // register_by_hash
    // -----------------------------------------------------------------

    /// Valid SHA-256 hex — all-zero is accepted by the validator (64
    /// lowercase hex chars). Used by tests that only care about the
    /// `ContentHash` wrapper, not the underlying bytes.
    const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    /// A second distinct valid SHA-256 hex — the `empty string` hash.
    /// Used alongside [`ZERO_HASH`] when a test needs two mutually
    /// non-matching hashes.
    const EMPTY_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// Insert an artifact in `src_repo_id` with sha256 = `hash_hex` so
    /// `find_by_checksum(hash)` returns `Some(artifact)` whose
    /// `repository_id == src_repo_id`. Used by the `Some(src)` branch
    /// tests to set up source repos.
    fn seed_source_artifact(
        artifacts: &MockArtifactRepository,
        src_repo_id: Uuid,
        hash_hex: &str,
        size_bytes: i64,
    ) -> Artifact {
        seed_source_artifact_with_status(
            artifacts,
            src_repo_id,
            hash_hex,
            size_bytes,
            QuarantineStatus::None,
        )
    }

    /// [`seed_source_artifact`] variant that lets the caller pin the
    /// source row's `quarantine_status` — the #107 Item 2 mount-source
    /// refusal tests need `Rejected`/`ScanIndeterminate`/`Quarantined`/
    /// `Released` sources, not just the default `None`.
    fn seed_source_artifact_with_status(
        artifacts: &MockArtifactRepository,
        src_repo_id: Uuid,
        hash_hex: &str,
        size_bytes: i64,
        status: QuarantineStatus,
    ) -> Artifact {
        let mut a = sample_artifact(status);
        a.repository_id = src_repo_id;
        a.sha256_checksum = hash_hex.parse().unwrap();
        a.size_bytes = size_bytes;
        artifacts.insert(a.clone());
        a
    }

    /// Happy-path: `source_repo = Some(src)` with the source artifact
    /// present in `src` — the method emits `ArtifactIngested` for the
    /// target, propagates the existing size, and labels the metric
    /// `registered_by_hash`.
    #[test]
    fn register_by_hash_some_src_happy_path() {
        let target = pypi_repository();
        let target_id = target.id;
        let target_key = target.key.clone();
        let src_id = Uuid::new_v4();
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, lifecycle, _storage, repos) = make_use_case();
                repos.insert(target);
                let src = seed_source_artifact(&artifacts, src_id, EMPTY_HASH, 4242);

                let payload = serde_json::json!({"oci_media_type": "application/vnd.oci.image.manifest.v1+json"});
                let outcome = uc
                    .register_by_hash(
                        IngestRequest {
                            payload_metadata: payload.clone(),
                            ..req_legacy(target_id)
                        },
                        hash.clone(),
                        Some(src_id),
                        &test_handler(),
                    )
                    .await
                    .expect("Some(src) with matching source artifact must succeed");

                // Artifact is new (distinct id from source), scoped to
                // target, carries the source's hash + size.
                assert_ne!(outcome.artifact.id, src.id);
                assert_eq!(outcome.artifact.repository_id, target_id);
                assert_eq!(outcome.artifact.sha256_checksum, hash);
                assert_eq!(outcome.artifact.size_bytes, 4242);

                // ONE transition carrying the mint and the generalized
                // gate together — the shared permissive-global test policy
                // has `quarantine_duration_secs: 0` (no quarantine) but
                // `scan_backends: ["trivy"]` (non-empty), so `ScanRequested`
                // + a `Scan` job enqueue ride the same commit as
                // `ArtifactIngested`. `ingested_event_id` equals the id on
                // the event actually committed (same contract as `ingest`).
                let transitions = lifecycle.committed_transitions();
                assert_eq!(transitions.len(), 1, "{transitions:?}");
                let appended = &transitions[0].1.events[0];
                assert!(matches!(appended.event, DomainEvent::ArtifactIngested(_)));
                assert_eq!(outcome.ingested_event_id, appended.event_id);
                assert!(matches!(
                    transitions[0].1.events[1].event,
                    DomainEvent::ScanRequested(_)
                ));

                // Metadata round-trips onto the event (and the 1:1
                // projection row handed to the lifecycle port).
                match &appended.event {
                    DomainEvent::ArtifactIngested(ev) => {
                        assert_eq!(ev.metadata, payload);
                        assert_eq!(ev.sha256, hash);
                        assert_eq!(ev.size_bytes, 4242);
                        // Source labelled Direct — the caller is
                        // explicit about using this for cross-mount
                        // style registrations, not proxy fetches.
                        assert!(matches!(ev.source, IngestSource::Direct));
                    }
                    other => panic!("expected ArtifactIngested, got {other:?}"),
                }
                assert_eq!(
                    transitions[0].2.as_ref().unwrap().metadata,
                    payload
                );
            });
        });

        // Metric labelled `registered_by_hash` — the new catalog value.
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", target_key.as_str()),
                ("result", "registered_by_hash"),
            ],
            1,
        );
    }

    /// `source_repo = Some(src)` but `find_by_checksum` returns an
    /// artifact whose `repository_id != src` — the scoping rule must
    /// reject with `NotFound`. This is the OCI cross-mount authz
    /// invariant: the client cannot mount a blob it doesn't own in the
    /// declared `from` repo.
    #[test]
    fn register_by_hash_some_src_foreign_repo_returns_not_found() {
        let target = pypi_repository();
        let target_id = target.id;
        let declared_src_id = Uuid::new_v4();
        let actual_owner_id = Uuid::new_v4();
        assert_ne!(declared_src_id, actual_owner_id);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(target);

            // The artifact exists — but in a DIFFERENT repo than what
            // the caller declared in `source_repo`.
            let _unrelated = seed_source_artifact(&artifacts, actual_owner_id, EMPTY_HASH, 10);

            let hash: ContentHash = EMPTY_HASH.parse().unwrap();
            let err = uc
                .register_by_hash(
                    req_legacy(target_id),
                    hash,
                    Some(declared_src_id),
                    &test_handler(),
                )
                .await
                .expect_err("foreign-repo source must be rejected");

            assert!(
                matches!(
                    err,
                    AppError::Domain(DomainError::NotFound {
                        entity: "Artifact",
                        ..
                    })
                ),
                "expected NotFound(Artifact), got {err:?}"
            );
            // No event committed — the rejection happens before any
            // lifecycle port call.
            assert!(lifecycle.committed_transitions().is_empty());
        });
    }

    // -----------------------------------------------------------------
    // #107 Item 2 — refuse a terminally-blocked mount source
    // (Rejected/ScanIndeterminate), even though the target copy is
    // itself gated by Item 1. Four-arm matrix: Rejected -> NotFound,
    // ScanIndeterminate -> NotFound, Quarantined -> allowed, Released ->
    // allowed. (`None` is covered separately below — no source ROW to
    // inspect on that branch at all.)
    // -----------------------------------------------------------------

    /// `Rejected` source -> `NotFound` (anti-enumeration collapse — the
    /// caller cannot distinguish "no such blob" from "terminally blocked
    /// blob"). No lifecycle commit; the mount never mints a target row
    /// from a known-bad source.
    #[test]
    fn register_by_hash_some_src_rejected_source_returns_not_found() {
        let target = pypi_repository();
        let target_id = target.id;
        let src_id = Uuid::new_v4();
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(target);
            seed_source_artifact_with_status(
                &artifacts,
                src_id,
                EMPTY_HASH,
                4242,
                QuarantineStatus::Rejected,
            );

            let err = uc
                .register_by_hash(req_legacy(target_id), hash, Some(src_id), &test_handler())
                .await
                .expect_err("a Rejected mount source must be refused");

            assert!(
                matches!(
                    err,
                    AppError::Domain(DomainError::NotFound {
                        entity: "Artifact",
                        ..
                    })
                ),
                "expected NotFound(Artifact) — anti-enumeration collapse, not a distinct \
                 error shape a caller could use to infer the source is blocked: got {err:?}"
            );
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "a Rejected source must never mint a target row — laundering the blocked \
                 content into another repo, even quarantined-and-scanned, is exactly what \
                 this gate prevents"
            );
        });
    }

    /// `ScanIndeterminate` source -> `NotFound`, same as `Rejected` — the
    /// scanner's inability to decide is fail-closed (ADR 0007), and that
    /// posture must hold across a cross-repo mount too.
    #[test]
    fn register_by_hash_some_src_scan_indeterminate_source_returns_not_found() {
        let target = pypi_repository();
        let target_id = target.id;
        let src_id = Uuid::new_v4();
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(target);
            seed_source_artifact_with_status(
                &artifacts,
                src_id,
                EMPTY_HASH,
                4242,
                QuarantineStatus::ScanIndeterminate,
            );

            let err = uc
                .register_by_hash(req_legacy(target_id), hash, Some(src_id), &test_handler())
                .await
                .expect_err("a ScanIndeterminate mount source must be refused");

            assert!(
                matches!(
                    err,
                    AppError::Domain(DomainError::NotFound {
                        entity: "Artifact",
                        ..
                    })
                ),
                "expected NotFound(Artifact), got {err:?}"
            );
            assert!(lifecycle.committed_transitions().is_empty());
        });
    }

    /// `Quarantined` source stays mountable — the target copy is itself
    /// quarantine+scan gated by Item 1, so re-minting a still-under-
    /// observation blob is not a laundering bypass (only a TERMINAL bad
    /// verdict is refused).
    #[test]
    fn register_by_hash_some_src_quarantined_source_is_still_mountable() {
        let target = pypi_repository();
        let target_id = target.id;
        let src_id = Uuid::new_v4();
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(target);
            seed_source_artifact_with_status(
                &artifacts,
                src_id,
                EMPTY_HASH,
                4242,
                QuarantineStatus::Quarantined,
            );

            let outcome = uc
                .register_by_hash(
                    req_legacy(target_id),
                    hash.clone(),
                    Some(src_id),
                    &test_handler(),
                )
                .await
                .expect("a Quarantined mount source must remain mountable");

            assert_eq!(outcome.artifact.repository_id, target_id);
            assert_eq!(outcome.artifact.sha256_checksum, hash);
            assert!(
                !lifecycle.committed_transitions().is_empty(),
                "the mount must proceed and mint a target row"
            );
        });
    }

    /// `Released` source stays mountable — a fully cleared blob is the
    /// unremarkable common case.
    #[test]
    fn register_by_hash_some_src_released_source_is_still_mountable() {
        let target = pypi_repository();
        let target_id = target.id;
        let src_id = Uuid::new_v4();
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(target);
            seed_source_artifact_with_status(
                &artifacts,
                src_id,
                EMPTY_HASH,
                4242,
                QuarantineStatus::Released,
            );

            let outcome = uc
                .register_by_hash(
                    req_legacy(target_id),
                    hash.clone(),
                    Some(src_id),
                    &test_handler(),
                )
                .await
                .expect("a Released mount source must remain mountable");

            assert_eq!(outcome.artifact.repository_id, target_id);
            assert_eq!(outcome.artifact.sha256_checksum, hash);
            assert!(!lifecycle.committed_transitions().is_empty());
        });
    }

    /// `source_repo = None` (e.g. a pull-dedup follower statting CAS
    /// directly) has no source ROW to inspect at all — Item 2's refusal
    /// gate does not apply on this branch; Item 1 already gates the
    /// follower's OWN target-repo row. Regression pin that the new
    /// `Some(src)`-only match arm did not accidentally widen to affect
    /// the `None` branch.
    #[test]
    fn register_by_hash_none_source_is_unaffected_by_item2_refusal_gate() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(target);
            storage.insert_content(hash.clone(), b"blob bytes".to_vec());

            let outcome = uc
                .register_by_hash(req_legacy(target_id), hash.clone(), None, &test_handler())
                .await
                .expect("the None-source branch has no status to refuse");

            assert_eq!(outcome.artifact.repository_id, target_id);
            assert!(!lifecycle.committed_transitions().is_empty());
        });
    }

    /// `source_repo = None` and `storage.exists(hash) == true` — the
    /// method succeeds without consulting `find_by_checksum`'s authz
    /// assertion. Primary use case: Phase 4 proxy-fetch promotion, where
    /// the caller has already done authz.
    #[test]
    fn register_by_hash_none_with_exists_succeeds() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(target);
            // Storage has the bytes — exists() returns true. Note we do
            // NOT insert an Artifact row anywhere; the `None` branch
            // does not depend on an existing projection row.
            storage.insert_content(hash.clone(), b"blob bytes".to_vec());

            let outcome = uc
                .register_by_hash(req_legacy(target_id), hash.clone(), None, &test_handler())
                .await
                .expect("None + storage.exists == true must succeed");

            assert_eq!(outcome.artifact.sha256_checksum, hash);
            assert_eq!(outcome.artifact.repository_id, target_id);

            // ONE transition — see the identical note in
            // `register_by_hash_some_src_happy_path` (the shared
            // permissive-global test policy still scans even though it does
            // not quarantine, and that `ScanRequested` rides the mint).
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");
            assert!(matches!(
                transitions[0].1.events[0].event,
                DomainEvent::ArtifactIngested(_)
            ));
            assert!(matches!(
                transitions[0].1.events[1].event,
                DomainEvent::ScanRequested(_)
            ));
        });
    }

    /// `source_repo = None` and `storage.exists(hash) == false` — the
    /// method must reject with `NotFound(ContentHash)`. Prevents the
    /// caller from creating an artifact row that points at a hash the
    /// CAS has never seen.
    #[test]
    fn register_by_hash_none_without_exists_returns_not_found() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(target);
            // storage.insert_content is NOT called — exists() returns false.

            let err = uc
                .register_by_hash(req_legacy(target_id), hash, None, &test_handler())
                .await
                .expect_err("None + storage.exists == false must fail");

            assert!(
                matches!(
                    err,
                    AppError::Domain(DomainError::NotFound {
                        entity: "ContentHash",
                        ..
                    })
                ),
                "expected NotFound(ContentHash), got {err:?}"
            );
            assert!(lifecycle.committed_transitions().is_empty());
        });
    }

    // -----------------------------------------------------------------
    // register_existing_cas_blob: the cross-repo post-coalesce
    // follower-registration primitive.
    // -----------------------------------------------------------------

    /// Cross-repo two-caller concurrency test.
    ///
    /// Models the scenario where a single upstream artifact is
    /// pulled concurrently into TWO different repositories sharing one
    /// `DedupKey::blob_by_hash` window.
    ///
    /// * The **leader** ingests into repo A — it ends up with a
    ///   repo-A artifact row and the bytes land in CAS.
    /// * The **follower** joined repo A's coalesce window from repo B.
    ///   It receives only the post-verification `content_hash`. Its
    ///   post-coalesce repo-scoped lookup
    ///   `find_in_repo_by_hash(repoB, hash)` returns `None` — there is
    ///   no repo-B row (the leader only minted repo A's).
    ///
    /// Previously the follower's site mapped that `None` to a hard
    /// `Internal` ("post-coalesce artifact lookup found no row") and
    /// the follower's pull failed closed. After the fix the follower calls
    /// [`IngestUseCase::register_existing_cas_blob`] and idempotently
    /// registers its OWN repo-B row pointing at the same CAS hash.
    ///
    /// Asserts: BOTH callers succeed; leader has its repo-A row;
    /// follower ends with a DISTINCT repo-B row (its own
    /// `repository_id`, a new `artifact.id`); both rows carry the same
    /// `sha256_checksum`; the follower path performs ZERO
    /// `storage.put` (content already CAS-present — the whole point).
    #[test]
    fn register_existing_cas_blob_cross_repo_two_caller_follower_gets_own_repo_row() {
        let repo_a = pypi_repository();
        let repo_a_id = repo_a.id;
        let repo_b = pypi_repository();
        let repo_b_id = repo_b.id;
        assert_ne!(repo_a_id, repo_b_id);
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo_a);
            repos.insert(repo_b);

            // --- Leader: ingest into repo A. Bytes land in CAS, a
            //     repo-A artifact row exists. We model the leader's
            //     completed cross-repo dedup state directly (its own
            //     correctness is covered by the ingest_verified
            //     suite); this test is solely about the FOLLOWER path.
            storage.insert_content(hash.clone(), b"shared upstream bytes".to_vec());
            let mut leader_row = sample_artifact(QuarantineStatus::None);
            leader_row.repository_id = repo_a_id;
            leader_row.sha256_checksum = hash.clone();
            artifacts.insert(leader_row.clone());

            // Sanity: the leader's repo-scoped lookup hits its row;
            // the leader path is unchanged (no follower fallback).
            let leader_resolved = uc
                .register_existing_cas_blob(recb_req(repo_a_id, hash.clone()), &test_handler())
                .await
                .expect("leader: repo-A registration must succeed");
            assert_eq!(leader_resolved.artifact.repository_id, repo_a_id);
            assert_eq!(leader_resolved.artifact.sha256_checksum, hash);

            let put_before_follower = storage.put_call_count();

            // --- Follower: repo B, post-coalesce `None` (no repo-B
            //     row). The site now calls register_existing_cas_blob
            //     instead of erroring.
            let follower = uc
                .register_existing_cas_blob(recb_req(repo_b_id, hash.clone()), &test_handler())
                .await
                .expect(
                    "follower: cross-repo register_existing_cas_blob must succeed, not Internal",
                );

            // Follower owns a DISTINCT repo-B row pointing at the same
            // CAS hash.
            assert_eq!(follower.artifact.repository_id, repo_b_id);
            assert_ne!(
                follower.artifact.id, leader_row.id,
                "follower must mint its OWN row, not alias the leader's"
            );
            assert_eq!(
                follower.artifact.sha256_checksum, hash,
                "follower row must point at the same CAS content hash"
            );

            // The follower path NEVER re-`storage.put`s — the content
            // is already CAS-present (the key cross-repo dedup property).
            assert_eq!(
                storage.put_call_count(),
                put_before_follower,
                "follower registration must not call storage.put"
            );

            // One commit per caller, each carrying its own mint AND its own
            // gate — the shared permissive-global test policy still scans
            // even though it does not quarantine, so `ScanRequested` rides
            // the `ArtifactIngested` batch. Leader: transitions[0].
            // Follower's own repo-B mint: transitions[1].
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                2,
                "one commit for the leader's resolve, one for the follower's \
                 repo-B mint: {transitions:?}"
            );
            assert!(matches!(
                transitions[1].1.events[0].event,
                DomainEvent::ArtifactIngested(_)
            ));
            assert!(matches!(
                transitions[1].1.events[1].event,
                DomainEvent::ScanRequested(_)
            ));
        });
    }

    /// Idempotent re-entry: a second (or Nth) follower in the SAME
    /// repo B — or a retry of the same follower after a lossy
    /// network — must NOT mint a second row or emit a second event.
    /// `register_existing_cas_blob` returns the already-registered
    /// row (delegates to `register_by_hash`'s same-path-same-hash
    /// dedup). Covers the concurrent-follower / retry arm.
    #[test]
    fn register_existing_cas_blob_is_idempotent_on_repeat() {
        let repo_b = pypi_repository();
        let repo_b_id = repo_b.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo_b);
            storage.insert_content(hash.clone(), b"shared upstream bytes".to_vec());

            let first = uc
                .register_existing_cas_blob(recb_req(repo_b_id, hash.clone()), &test_handler())
                .await
                .expect("first follower registration must succeed");

            let second = uc
                .register_existing_cas_blob(recb_req(repo_b_id, hash.clone()), &test_handler())
                .await
                .expect("second concurrent follower / retry must dedup, not fail");

            assert_eq!(
                first.artifact.id, second.artifact.id,
                "idempotent: same repo-B row returned, no second mint"
            );
            // One commit for the FIRST call (`ArtifactIngested` +
            // `ScanRequested` in one batch); the second call
            // short-circuits on the same-path-same-hash dedup guard before
            // ever reaching the gate, so it adds none.
            assert_eq!(
                lifecycle.committed_transitions().len(),
                1,
                "same-path-same-hash dedup must not emit a second commit"
            );
        });
    }

    /// A follower can find an existing manifest row whose foreign-byte
    /// claims were absent at mint time. Its repeat has the manifest body
    /// again, so it must restore those claims without minting another row.
    #[tokio::test]
    async fn register_existing_cas_blob_repeat_restores_missing_manifest_claims() {
        let repo = oci_repo();
        let repo_id = repo.id;
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();
        let layer: ContentHash = ZERO_HASH.parse().unwrap();
        let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs, refs, _events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        seed_permissive_global_policy(&policies);
        storage.insert_content(hash.clone(), b"manifest".to_vec());

        let mut first_req = recb_req(repo_id, hash.clone());
        first_req.coords = oci_coords();
        let first = uc
            .register_existing_cas_blob(first_req, &oci_test_handler())
            .await
            .expect("initial follower registration succeeds");
        assert!(
            refs.find_by_target(repo_id, &layer, Some("oci_layer"))
                .await
                .unwrap()
                .is_empty(),
            "the first registration has no foreign-byte claim"
        );

        let claimed_layer = ContentReferenceClaim {
            target_content_hash: layer.clone(),
            kind: "oci_layer".into(),
            metadata: serde_json::json!({}),
        };
        let mut repeat_req = recb_req(repo_id, hash.clone());
        repeat_req.coords = oci_coords();
        repeat_req.claimed_edges = vec![claimed_layer.clone()];
        let repeat = uc
            .register_existing_cas_blob(repeat_req, &oci_test_handler())
            .await
            .expect("repeat follower registration restores the missing claim");

        assert_eq!(first.artifact.id, repeat.artifact.id);
        assert_eq!(repeat.claimed_edges_written, 1);
        assert_eq!(lifecycle.committed_transitions().len(), 1);
        let claims = refs
            .find_by_target(repo_id, &layer, Some("oci_layer"))
            .await
            .unwrap();
        assert_eq!(claims.len(), 1, "the layer is no longer GC-eligible");
        assert_eq!(claims[0].source_artifact_id, first.artifact.id);

        let mut third_req = recb_req(repo_id, hash);
        third_req.coords = oci_coords();
        third_req.claimed_edges = vec![claimed_layer];
        let third = uc
            .register_existing_cas_blob(third_req, &oci_test_handler())
            .await
            .expect("already-restored claim stays idempotent");
        assert_eq!(third.claimed_edges_written, 0);
    }

    /// A failed repair cannot claim success: the missing edge is still
    /// absent, and the next repeat must be able to write it.
    #[tokio::test]
    async fn register_existing_cas_blob_repeat_retries_failed_claim_repair() {
        let repo = oci_repo();
        let repo_id = repo.id;
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();
        let layer: ContentHash = ZERO_HASH.parse().unwrap();
        let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs, refs, _events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        seed_permissive_global_policy(&policies);
        storage.insert_content(hash.clone(), b"manifest".to_vec());

        let claim = ContentReferenceClaim {
            target_content_hash: layer.clone(),
            kind: "oci_layer".into(),
            metadata: serde_json::json!({}),
        };
        let request = |claimed_edges| {
            let mut req = recb_req(repo_id, hash.clone());
            req.coords = oci_coords();
            req.claimed_edges = claimed_edges;
            req
        };
        uc.register_existing_cas_blob(request(Vec::new()), &oci_test_handler())
            .await
            .expect("initial registration succeeds");
        refs.fail_next_insert_for_kind(
            "oci_layer",
            DomainError::Invariant("synthetic claim repair failure".into()),
        );

        let err = uc
            .register_existing_cas_blob(request(vec![claim.clone()]), &oci_test_handler())
            .await
            .expect_err("a failed repair must fail the duplicate call");
        assert!(matches!(err, AppError::Domain(DomainError::Invariant(_))));
        assert!(
            refs.find_by_target(repo_id, &layer, Some("oci_layer"))
                .await
                .unwrap()
                .is_empty(),
            "a failed repair leaves the foreign bytes GC-eligible"
        );
        assert_eq!(lifecycle.committed_transitions().len(), 1);

        let retry = uc
            .register_existing_cas_blob(request(vec![claim]), &oci_test_handler())
            .await
            .expect("next repeat repairs the claim");
        assert_eq!(retry.claimed_edges_written, 1);
        assert_eq!(
            refs.find_by_target(repo_id, &layer, Some("oci_layer"))
                .await
                .unwrap()
                .len(),
            1
        );
    }

    // ----- register_by_hash: the gate-aware dedup ------------------------
    //
    // A repeat of a mount whose gate never landed runs the gate instead of
    // reporting success and changing nothing. The criterion, and why each
    // of its three conjuncts is load-bearing, is on
    // `IngestUseCase::dedup_or_catch_up_gate`; these tests pin the three,
    // the idempotence that has to survive them, and what a losing
    // concurrent repeat answers.

    /// A `PersistedEvent` carrying `event` at `stream_position` on the
    /// artifact's own stream.
    ///
    /// Addressed through [`StreamId::artifact`] and never by the bare
    /// UUID: `events.stream_id` carries an `artifact-` prefix, so a stream
    /// addressed by the UUID alone matches nothing and reads back **empty**
    /// — which the gate-aware dedup would take as "the gate never ran",
    /// for every artifact in the system. The catch-up assertions below
    /// carry a positive control against exactly that: the committed
    /// batch's `ExpectedVersion::Exact(0)` is reachable only if the seeded
    /// genesis event was really read, where an unreadable stream would
    /// have produced `NoStream`.
    fn persisted_on_artifact_stream(
        artifact_id: Uuid,
        stream_position: u64,
        event: DomainEvent,
    ) -> PersistedEvent {
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: StreamId::artifact(artifact_id),
            stream_position,
            global_position: stream_position,
            event,
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: Actor::Api(api_actor()),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    /// The genesis event of `artifact`, as its own mint wrote it.
    fn genesis_event_of(artifact: &Artifact) -> DomainEvent {
        DomainEvent::ArtifactIngested(ArtifactIngested {
            artifact_id: artifact.id,
            repository_id: artifact.repository_id,
            name: artifact.name.clone(),
            version: artifact.version.clone(),
            sha256: artifact.sha256_checksum.clone(),
            size_bytes: artifact.size_bytes,
            source: IngestSource::Direct,
            metadata: serde_json::Value::Null,
            metadata_blob: None,
            upstream_published_at: None,
        })
    }

    /// An artifact row at [`sample_coords`]'s path, in whatever
    /// quarantine state the caller names.
    fn row_at_sample_coords(
        repository_id: Uuid,
        hash: &ContentHash,
        quarantine_status: QuarantineStatus,
    ) -> Artifact {
        let coords = sample_coords();
        let now = Utc::now();
        Artifact {
            id: Uuid::new_v4(),
            repository_id,
            name: coords.name,
            name_as_published: coords.name_as_published,
            version: coords.version,
            path: coords.path,
            size_bytes: 21,
            sha256_checksum: hash.clone(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/gzip".into(),
            quarantine_status,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Seed the row the two-commit gate split left behind: minted,
    /// servable, `quarantine_status` NULL, one `ArtifactIngested` on its
    /// stream and nothing else — the gate-less genesis row the catch-up
    /// has to recognise.
    fn seed_gate_less_row(
        artifacts: &MockArtifactRepository,
        events: &MockEventStore,
        repository_id: Uuid,
        hash: &ContentHash,
    ) -> Artifact {
        let artifact = row_at_sample_coords(repository_id, hash, QuarantineStatus::None);
        artifacts.insert(artifact.clone());
        events.set_stream(
            &StreamId::artifact(artifact.id),
            vec![persisted_on_artifact_stream(
                artifact.id,
                0,
                genesis_event_of(&artifact),
            )],
        );
        artifact
    }

    /// A policy with every axis waived — `quarantineDuration: 0` AND
    /// `scanBackends: []` AND `provenanceMode: off`. Its rows are
    /// legitimately gate-less, which makes them the healthy shape that
    /// looks most like the broken one.
    fn fully_waived_policy() -> ScanPolicyProjection {
        ScanPolicyProjection {
            quarantine_duration_secs: 0,
            scan_backends: Vec::new(),
            provenance_mode: ProvenanceMode::Off,
            ..global_scan_policy()
        }
    }

    /// The event type names of a committed batch, in order.
    fn committed_event_types(batch: &AppendEvents) -> Vec<&str> {
        batch.events.iter().map(|e| e.event.event_type()).collect()
    }

    // -- conjunct 2's evidence predicate --------------------------------

    #[test]
    fn an_empty_stream_carries_no_gate_output() {
        assert!(!carries_register_gate_output(&[]));
    }

    #[test]
    fn a_genesis_only_stream_carries_no_gate_output() {
        let artifact = row_at_sample_coords(
            Uuid::new_v4(),
            &ZERO_HASH.parse().unwrap(),
            QuarantineStatus::None,
        );
        let stream = vec![persisted_on_artifact_stream(
            artifact.id,
            0,
            genesis_event_of(&artifact),
        )];
        assert!(!carries_register_gate_output(&stream));
    }

    #[test]
    fn an_artifact_quarantined_is_gate_output() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![persisted_on_artifact_stream(
            artifact_id,
            0,
            DomainEvent::ArtifactQuarantined(hort_domain::events::ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: Utc::now(),
            }),
        )];
        assert!(carries_register_gate_output(&stream));
    }

    #[test]
    fn a_scan_requested_is_gate_output() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![persisted_on_artifact_stream(
            artifact_id,
            0,
            DomainEvent::ScanRequested(ScanRequested {
                artifact_id,
                scanner: "osv".into(),
            }),
        )];
        assert!(carries_register_gate_output(&stream));
    }

    /// A `ScanCompleted` is deliberately **not** gate output. A rescan
    /// sweep drove it — `cronRescanTick`'s `select_eligible` catches
    /// `quarantine_status IS NULL` rows — and the observation window the
    /// gate owed is still missing. Counting it would make the criterion
    /// answer "has anything happened to this artifact" instead of "did
    /// the gate run".
    #[test]
    fn a_scan_completed_from_another_mechanism_is_not_gate_output() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![persisted_on_artifact_stream(
            artifact_id,
            0,
            DomainEvent::ScanCompleted(hort_domain::events::ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 0,
                severity_summary: hort_domain::events::SeveritySummary {
                    critical: 0,
                    high: 0,
                    medium: 0,
                    low: 0,
                    negligible: 0,
                },
                findings_blob: None,
                findings_blob_retained: None,
                assessment: hort_domain::events::ScanAssessment::Analysed,
            }),
        )];
        assert!(!carries_register_gate_output(&stream));
    }

    // -- conjunct 3's per-axis expectation ------------------------------

    #[test]
    fn a_gate_that_quarantines_appends_a_durable_event() {
        let gate = RegisterGate {
            matched_policy: None,
            scan_will_run: false,
            provenance_mode: ProvenanceMode::Off,
            provenance_will_run: false,
            effective_duration_secs: 3600,
            quarantined: true,
        };
        assert!(gate.appends_a_durable_event());
    }

    #[test]
    fn a_gate_that_only_scans_appends_a_durable_event() {
        let gate = RegisterGate {
            matched_policy: None,
            scan_will_run: true,
            provenance_mode: ProvenanceMode::Off,
            provenance_will_run: false,
            effective_duration_secs: 0,
            quarantined: false,
        };
        assert!(gate.appends_a_durable_event());
    }

    /// The fully waived policy: nothing appended, so its rows stay
    /// `Duplicate` forever. A criterion that could not see this would
    /// re-gate a healthy artifact on every mount.
    #[test]
    fn a_fully_waived_gate_appends_no_durable_event() {
        let gate = RegisterGate {
            matched_policy: None,
            scan_will_run: false,
            provenance_mode: ProvenanceMode::Off,
            provenance_will_run: false,
            effective_duration_secs: 0,
            quarantined: false,
        };
        assert!(!gate.appends_a_durable_event());
    }

    /// The provenance axis is excluded on purpose: it enqueues a job row
    /// and appends **no** event, so a catch-up driven by it would leave
    /// the criterion that selected it still true and re-run on every
    /// later repeat — an idempotence defect, not a heal.
    #[test]
    fn a_provenance_only_gate_appends_no_durable_event() {
        let gate = RegisterGate {
            matched_policy: None,
            scan_will_run: false,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            provenance_will_run: true,
            effective_duration_secs: 0,
            quarantined: false,
        };
        assert!(
            !gate.appends_a_durable_event(),
            "a gate whose only output is a job row leaves no evidence a \
             later repeat could read, so it must not found a catch-up"
        );
    }

    // -- the catch-up ---------------------------------------------------

    /// **The heal.** A repeat of the same mount over a gate-less row runs
    /// the gate: ONE commit carrying `ArtifactQuarantined` +
    /// `ScanRequested` and the scan job row, over the row that already
    /// exists — no second `ArtifactIngested`, no second row.
    #[tokio::test]
    async fn a_repeat_over_a_gate_less_row_catches_up_the_window_and_the_scan() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        let existing = seed_gate_less_row(&artifacts, &events, repo_id, &hash);

        let outcome = uc
            .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("the repeat must succeed, not fail");

        assert_eq!(
            outcome.artifact.id, existing.id,
            "the repeat is still a dedup: no second row"
        );
        assert_eq!(
            outcome.artifact.quarantine_status,
            QuarantineStatus::Quarantined,
            "the row handed back is the HEALED one — every format's \
             post-coalesce cross-repo branch renders exactly this row into \
             its 503"
        );
        assert!(
            outcome.artifact.quarantine_window_start.is_some(),
            "the healed row carries the window the gate just derived"
        );

        let commits = lifecycle.committed_transitions();
        assert_eq!(commits.len(), 1, "the catch-up is ONE commit: {commits:?}");
        let (committed, batch, metadata) = &commits[0];
        assert_eq!(committed.id, existing.id);
        assert!(
            metadata.is_none(),
            "the gate writes no metadata row — the mint's own commit did"
        );
        // POSITIVE CONTROL on the `artifact-` prefix trap: `Exact(0)` is
        // reachable only because the seeded genesis `ArtifactIngested` was
        // really read back. A stream the read could not find would have
        // produced `NoStream` here and the assertion below would still
        // have passed.
        assert_eq!(
            batch.expected_version,
            ExpectedVersion::Exact(0),
            "the catch-up's version comes from the SAME read its evidence \
             did, and that read saw the genesis event"
        );
        assert_eq!(
            committed_event_types(batch),
            vec!["ArtifactQuarantined", "ScanRequested"],
            "the gate's own two events and nothing else"
        );

        let enqueues = lifecycle.ingest_enqueues();
        assert_eq!(enqueues.len(), 1, "{enqueues:?}");
        assert!(
            enqueues[0].1.iter().any(|e| matches!(
                e,
                IngestEnqueue::Scan { trigger_source, .. }
                    if trigger_source == REGISTER_BY_HASH_TRIGGER_SOURCE
            )),
            "the catch-up enqueues the scan under the same trigger_source \
             the mint would have: {:?}",
            enqueues[0].1
        );
        let edges = lifecycle.ingest_edges();
        assert_eq!(edges.len(), 1);
        assert!(
            edges[0].1.is_empty(),
            "the catch-up claims no bytes: the row's primary_content edge \
             committed with its own mint, and re-claiming this repeat's \
             edges would write a set the row never claimed: {:?}",
            edges[0].1
        );
    }

    /// A second repeat after the heal adds nothing: the catch-up appended
    /// the very events conjunct 2 looks for, so the criterion is
    /// **self-extinguishing**. This is the property that keeps the heal
    /// from becoming an idempotence defect however large the broken
    /// population is.
    #[tokio::test]
    async fn the_catch_up_runs_once_and_a_further_repeat_is_a_plain_duplicate() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        seed_gate_less_row(&artifacts, &events, repo_id, &hash);

        for attempt in 1..=3 {
            uc.register_by_hash(req_legacy(repo_id), hash.clone(), None, &test_handler())
                .await
                .unwrap_or_else(|e| panic!("repeat {attempt} must succeed: {e:?}"));
        }

        assert_eq!(
            lifecycle.committed_transitions().len(),
            1,
            "three repeats, one gate"
        );
    }

    /// Conjunct 1. A row whose gate ran with a window keeps answering
    /// `Duplicate` — and the cheap status check is what gets it there
    /// without any further I/O.
    #[tokio::test]
    async fn a_repeat_over_a_quarantined_row_stays_a_plain_duplicate() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, _events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        artifacts.insert(row_at_sample_coords(
            repo_id,
            &hash,
            QuarantineStatus::Quarantined,
        ));

        uc.register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("the repeat must succeed");

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a gated row must not be re-gated"
        );
    }

    /// Conjunct 1, fail-closed direction. A `Rejected` row is terminal:
    /// whatever rejected it decided on evidence, and a mount must not undo
    /// that decision with a late quarantine.
    #[tokio::test]
    async fn a_repeat_over_a_rejected_row_never_re_gates_it() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, _events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        artifacts.insert(row_at_sample_coords(
            repo_id,
            &hash,
            QuarantineStatus::Rejected,
        ));

        uc.register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("the repeat must succeed");

        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// Conjunct 2 under the permissive window. `quarantineDuration: 0`
    /// leaves a correctly-gated row at `QuarantineStatus::None`, so
    /// conjunct 1 cannot separate it — its `ScanRequested` is what does.
    #[tokio::test]
    async fn a_repeat_over_a_permissive_row_that_has_its_scan_request_stays_a_duplicate() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        let mut permissive = global_scan_policy();
        permissive.quarantine_duration_secs = 0;
        policies.insert(permissive);
        let existing = seed_gate_less_row(&artifacts, &events, repo_id, &hash);
        // ...and its gate's `ScanRequested`, which is all a permissive
        // policy's gate appends.
        events.set_stream(
            &StreamId::artifact(existing.id),
            vec![
                persisted_on_artifact_stream(existing.id, 0, genesis_event_of(&existing)),
                persisted_on_artifact_stream(
                    existing.id,
                    1,
                    DomainEvent::ScanRequested(ScanRequested {
                        artifact_id: existing.id,
                        scanner: "osv".into(),
                    }),
                ),
            ],
        );

        uc.register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("the repeat must succeed");

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a permissive row that already has its scan request must not be \
             re-gated"
        );
    }

    /// Conjunct 3. The fully waived policy — `quarantineDuration: 0` AND
    /// `scanBackends: []` AND `provenanceMode: off` — legitimately appends
    /// nothing, so its rows are indistinguishable from a broken one by
    /// conjuncts 1 and 2 alone. This is the healthy row that looks most
    /// like the broken one, and re-gating it would turn every mount into a
    /// re-gate.
    #[tokio::test]
    async fn a_repeat_under_a_fully_waived_policy_stays_a_plain_duplicate() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(fully_waived_policy());
        seed_gate_less_row(&artifacts, &events, repo_id, &hash);

        let outcome = uc
            .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("the repeat must succeed");

        assert_eq!(outcome.artifact.quarantine_status, QuarantineStatus::None);
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a fully waived policy's row is gate-less BY POLICY and must \
             keep answering duplicate"
        );
        assert!(
            lifecycle.ingest_enqueues().is_empty(),
            "and it enqueues nothing"
        );
    }

    /// Conjunct 3's provenance exclusion, end to end. A scan-waived,
    /// zero-window policy on a provenance-capable format would have the
    /// gate enqueue a `provenance-verify` and append nothing — so a
    /// catch-up founded on it could never extinguish itself. It must
    /// answer `Duplicate`.
    #[tokio::test]
    async fn a_repeat_under_a_provenance_only_policy_stays_a_plain_duplicate() {
        let mut repo = sample_repository();
        repo.format = RepositoryFormat::Oci;
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(ScanPolicyProjection {
            quarantine_duration_secs: 0,
            scan_backends: Vec::new(),
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            ..global_scan_policy()
        });
        seed_gate_less_row(&artifacts, &events, repo_id, &hash);

        let mut req = req_legacy(repo_id);
        req.coords.format = RepositoryFormat::Oci;
        uc.register_by_hash(req, hash, None, &oci_test_handler())
            .await
            .expect("the repeat must succeed");

        assert!(
            lifecycle.committed_transitions().is_empty(),
            "the provenance axis leaves no durable evidence, so it must not \
             drive a catch-up that would repeat forever"
        );
    }

    /// **A concurrent double repeat lands one gate, not two.** Both
    /// repeats observe "no gate result"; the version read beside that
    /// evidence is what makes the second append lose. The loser answers
    /// `Duplicate` — the answer this path gave before the catch-up
    /// existed, over a row the winner has already healed.
    ///
    /// The interleaving is forced rather than hoped for:
    /// `set_stream_after_next_read` serves the gate-less stream to this
    /// call's read and installs the winner's gated stream behind it, which
    /// is exactly "a concurrent repeat committed between our read and our
    /// append".
    #[tokio::test]
    async fn the_losing_half_of_a_concurrent_double_repeat_answers_duplicate() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = Arc::new(
            MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                .with_content_references(content_references.clone())
                // The optimistic-concurrency check the Postgres adapter
                // gets for free from the event-store append inside its
                // transaction.
                .with_optimistic_concurrency(),
        );
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let uc = IngestUseCase::new(
            Arc::new(MockStoragePort::new()),
            lifecycle.clone(),
            artifacts.clone(),
            {
                let repos = Arc::new(MockRepositoryRepository::new());
                repos.insert(repo);
                repos
            },
            crate::event_store_publisher::wrap_for_test(events.clone()),
            Arc::new(MockCurationRuleRepository::new()),
            Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true)),
            true,
            HashMap::new(),
            0,
            content_references,
            policies.clone(),
            Arc::new(MockJobsRepository::default()),
            provenance_capable_formats(),
        );
        policies.insert(global_scan_policy());

        let existing = seed_gate_less_row(&artifacts, &events, repo_id, &hash);
        let stream_id = StreamId::artifact(existing.id);
        // The winner's commit, landing between this call's stream read and
        // its append.
        events.set_stream_after_next_read(
            &stream_id,
            vec![
                persisted_on_artifact_stream(existing.id, 0, genesis_event_of(&existing)),
                persisted_on_artifact_stream(
                    existing.id,
                    1,
                    DomainEvent::ArtifactQuarantined(hort_domain::events::ArtifactQuarantined {
                        artifact_id: existing.id,
                        quarantine_window_start: Utc::now(),
                    }),
                ),
                persisted_on_artifact_stream(
                    existing.id,
                    2,
                    DomainEvent::ScanRequested(ScanRequested {
                        artifact_id: existing.id,
                        scanner: "osv".into(),
                    }),
                ),
            ],
        );

        let outcome = uc
            .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("the loser answers duplicate, never an error");

        assert_eq!(
            outcome.artifact.id, existing.id,
            "the loser hands back the deduplicated row, not a new one"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "the loser's append failed the version check, so nothing of its \
             gate was recorded: {:?}",
            lifecycle.committed_transitions()
        );
        assert_eq!(
            events.stream_snapshot(&stream_id).len(),
            3,
            "the winner's three events and no fourth — one gate, not two"
        );
    }

    /// A stream read that fails leaves whether the gate ran **unknown**,
    /// and an unknown answers `Duplicate`: the registration is complete
    /// and the caller's mount succeeded, so an opportunistic heal must
    /// never turn that into an error.
    #[tokio::test]
    async fn a_repeat_whose_stream_read_fails_answers_duplicate_unchanged() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        let existing = seed_gate_less_row(&artifacts, &events, repo_id, &hash);
        events.fail_next_read_stream(DomainError::Invariant("event store down".into()));

        let outcome = uc
            .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("a failed heal must not fail the registration");

        assert_eq!(outcome.artifact.id, existing.id);
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// An over-cap stream cannot show that the gate's events are absent —
    /// only that they are absent from the oldest `STREAM_EVENT_CAP`. The
    /// pairing refuses to answer and the repeat stays a `Duplicate`.
    #[tokio::test]
    async fn a_repeat_over_an_over_cap_stream_answers_duplicate_unchanged() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        let existing = seed_gate_less_row(&artifacts, &events, repo_id, &hash);
        let over_cap: Vec<PersistedEvent> = (0..=crate::use_cases::STREAM_EVENT_CAP)
            .map(|position| {
                persisted_on_artifact_stream(existing.id, position, genesis_event_of(&existing))
            })
            .collect();
        events.set_stream(&StreamId::artifact(existing.id), over_cap);

        let outcome = uc
            .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("the repeat must succeed");

        assert_eq!(outcome.artifact.id, existing.id);
        assert!(lifecycle.committed_transitions().is_empty());
    }

    /// Conjunct 1 is checked **twice**, on two different reads of the row,
    /// and the second check is the one this pins. `ArtifactAtVersion::load`
    /// reads the version first and the artifact row after, so a verdict
    /// that committed between the dedup's `find_by_path` and the pairing is
    /// in the fresh row while the version still predates it — and without
    /// the re-check the catch-up would quarantine an artifact something
    /// else has already terminalised, with an append that does **not**
    /// conflict.
    ///
    /// The race is expressed directly: `existing` is the dedup's earlier,
    /// now-stale read, and the repository holds the same row at the verdict
    /// that landed since. A rescan sweep reaches exactly this state —
    /// `cronRescanTick` selects on `quarantine_status IS NULL`, so a
    /// gate-less row can acquire a `ScanCompleted` and an
    /// `ArtifactRejected` while carrying neither of the gate's own events.
    #[tokio::test]
    async fn a_repeat_whose_row_was_terminalised_since_the_dedup_read_does_not_re_gate_it() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        let existing = seed_gate_less_row(&artifacts, &events, repo_id, &hash);

        // The verdict that landed since the dedup read it: terminal on the
        // row, and with neither of the gate's own events on the stream, so
        // conjunct 2 cannot see it either.
        let mut rejected_since = existing.clone();
        rejected_since.quarantine_status = QuarantineStatus::Rejected;
        artifacts.insert(rejected_since);

        let artifact = uc
            .dedup_or_catch_up_gate(
                // The dedup's own, now-stale read.
                existing.clone(),
                None,
                REGISTER_BY_HASH_TRIGGER_SOURCE,
                "pypi",
                &api_actor(),
            )
            .await;
        assert_eq!(
            artifact.quarantine_status,
            QuarantineStatus::Rejected,
            "and the row handed back is the FRESH one, not the stale read"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "a late quarantine must never overwrite a verdict that is              already durable"
        );
    }

    /// A commit failure that is not a `Conflict` answers the same way, for
    /// the same reason: the mount succeeded, the heal did not, and the
    /// next repeat retries it.
    #[tokio::test]
    async fn a_repeat_whose_catch_up_commit_fails_answers_duplicate_unchanged() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, artifacts, lifecycle, _storage, repos, policies, _jobs, _refs, events) =
            make_scan_gated_use_case_with_content_references();
        repos.insert(repo);
        policies.insert(global_scan_policy());
        let existing = seed_gate_less_row(&artifacts, &events, repo_id, &hash);
        lifecycle.fail_next_commit(DomainError::Invariant("database down".into()));

        let outcome = uc
            .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
            .await
            .expect("a failed heal must not fail the registration");

        assert_eq!(
            outcome.artifact.id, existing.id,
            "the row handed back is the UNHEALED one the caller already had"
        );
        assert_eq!(
            outcome.artifact.quarantine_status,
            QuarantineStatus::None,
            "and it must not advertise a window that never committed"
        );
    }

    /// The cross-repo follower's row is the one artifact every format's
    /// pull-through renders **directly** into its `503` — the post-coalesce
    /// `find_in_repo_by_hash` returned `None`, so there is no later read to
    /// hydrate it. It therefore has to leave this method carrying the window
    /// the gate just derived, or the follower's `503` advertises the
    /// consuming handler's deadline-unknown constant while the leader's
    /// `503` for the same bytes advertises the truth.
    #[tokio::test]
    async fn register_existing_cas_blob_returns_a_row_carrying_its_derived_deadline() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let (uc, _artifacts, _lifecycle, storage, repos, policies, _jobs) =
            make_scan_gated_use_case();
        repos.insert(repo);
        let mut strict = global_scan_policy();
        strict.quarantine_duration_secs = 7200;
        policies.insert(strict);
        storage.insert_content(hash.clone(), b"shared upstream bytes".to_vec());

        let outcome = uc
            .register_existing_cas_blob(recb_req(repo_id, hash), &test_handler())
            .await
            .expect("follower registration must succeed");

        assert_eq!(
            outcome.artifact.quarantine_status,
            QuarantineStatus::Quarantined
        );
        let anchor = outcome
            .artifact
            .quarantine_window_start
            .expect("the follower row carries its own anchor");
        assert_eq!(
            outcome.artifact.quarantine_deadline,
            Some(anchor + chrono::Duration::seconds(7200)),
            "the follower row must carry `anchor + resolved duration`"
        );
    }

    /// Error path: content NOT present in CAS → `NotFound(ContentHash)`
    /// (delegated `register_by_hash` `None`-branch `storage.exists`
    /// guard). The follower must never create a row pointing at a
    /// hash the CAS has never seen — this is the fail-closed half of
    /// the cross-repo dedup fix that must be preserved.
    #[test]
    fn register_existing_cas_blob_missing_cas_content_is_not_found() {
        let repo_b = pypi_repository();
        let repo_b_id = repo_b.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo_b);
            // storage.insert_content NOT called — exists() == false.

            let err = uc
                .register_existing_cas_blob(recb_req(repo_b_id, hash), &test_handler())
                .await
                .expect_err("CAS-absent content must fail closed");

            assert!(
                matches!(
                    err,
                    AppError::Domain(DomainError::NotFound {
                        entity: "ContentHash",
                        ..
                    })
                ),
                "expected NotFound(ContentHash), got {err:?}"
            );
            assert!(lifecycle.committed_transitions().is_empty());
        });
    }

    /// Error path: the target repo does not exist → the delegated
    /// `register_by_hash` surfaces the repository `NotFound` (mapped
    /// from `RegisterError::Other`). Confirms the new wrapper does
    /// not swallow the delegate's domain rejections.
    #[test]
    fn register_existing_cas_blob_unknown_repo_propagates_error() {
        let unknown_repo_id = Uuid::new_v4();
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, _repos) = make_use_case();
            // Repo intentionally NOT inserted.
            storage.insert_content(hash.clone(), b"bytes".to_vec());

            let err = uc
                .register_existing_cas_blob(recb_req(unknown_repo_id, hash), &test_handler())
                .await
                .expect_err("unknown target repo must propagate the delegate error");

            assert!(
                matches!(err, AppError::Domain(_)),
                "expected a domain error from the delegate, got {err:?}"
            );
            assert!(lifecycle.committed_transitions().is_empty());
        });
    }

    // -----------------------------------------------------------------
    // #115 Item 1 — seed cutover (`seed_import_quarantine_anchor:
    // Some(anchor)`) policy-lookup-failure fail-open branch.
    //
    // The other seed-branch acceptance tests (scan enqueued under a
    // scanning policy, nothing enqueued under scan_backends:[],
    // provenance enqueued iff mode != Off && capable format, atomicity)
    // live in `seed_import_use_case.rs`, driven through
    // `SeedImportUseCase::run` end-to-end. THIS ONE test calls
    // `register_existing_cas_blob` directly instead: `SeedImportUseCase
    // ::run_one` performs its OWN, EARLIER `resolve_active_policy_for_repo`
    // call (for the backdated-anchor duration) before ever reaching
    // `register_by_hash_inner`, and `MockPolicyProjectionRepository::
    // fail_next_list_active` is single-shot — injecting a failure through
    // `SeedImportUseCase::run` would be consumed by that unrelated earlier
    // call, never reaching the branch this item actually added. Calling
    // `register_existing_cas_blob` directly isolates the ONE
    // `resolve_active_policy_for_repo` call this item's code makes.
    // -----------------------------------------------------------------

    /// Error path: a policy-projection lookup failure inside the seed
    /// cutover's enqueue-gate resolution degrades to "no policy"
    /// (`matched_policy = None`) — same non-fatal fail-open handling as
    /// `ingest_inner`'s identical branch (~line 2705). The artifact still
    /// quarantines (the quarantine transition itself does not depend on
    /// policy resolution), and the DEFAULT policy's non-empty
    /// `scan_backends` (`["trivy"]`) still fires — a transient
    /// projection-read hiccup must never silently strand a fresh
    /// seed-imported artifact with no scan ever requested (the exact
    /// defect this item closes).
    #[test]
    fn seed_cutover_policy_lookup_failure_falls_back_to_default_scan() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            storage.insert_content(hash.clone(), b"seed-bytes".to_vec());
            policies.fail_next_list_active(DomainError::Invariant("db timeout".into()));

            let anchor = Utc::now() - chrono::Duration::seconds(90_000); // well past any duration
            let outcome = uc
                .register_existing_cas_blob(
                    RegisterExistingCasBlobRequest {
                        seed_import_quarantine_anchor: Some(anchor),
                        ..recb_req(repo_id, hash)
                    },
                    &test_handler(),
                )
                .await
                .expect("policy-lookup failure must not abort the seed cutover");

            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::Quarantined,
                "the lookup failure must not prevent the quarantine transition"
            );

            // One commit — ArtifactIngested and the quarantine transition
            // in the same `commit_transition_with_enqueues`.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");

            // Default policy (no operator policy resolved — the lookup
            // failed) still scans by default, and that enqueue rides the
            // one commit alongside the `primary_content` edge.
            let enqueues = lifecycle.ingest_enqueues();
            assert_eq!(enqueues.len(), 1, "{enqueues:?}");
            assert!(
                enqueues[0].1.iter().any(|e| matches!(
                    e,
                    IngestEnqueue::Scan { trigger_source, .. } if trigger_source == "seed-import"
                )),
                "policy-lookup failure must still fall back to the scanning DefaultPolicy: {:?}",
                enqueues[0].1
            );
        });
    }

    /// Separate metadata round-trip regression test, structurally
    /// independent of the happy path so a change to the happy path's
    /// metadata handling cannot silently break this contract. The
    /// payload supplied on `IngestRequest` must land verbatim on BOTH
    /// the committed `ArtifactIngested` event AND the
    /// `ArtifactMetadata` projection row handed to the lifecycle port.
    #[test]
    fn register_by_hash_routes_metadata_to_event_and_lifecycle() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        let payload = serde_json::json!({
            "oci_media_type": "application/vnd.oci.image.layer.v1.tar+gzip",
            "oci_mount_from": "dockerhub-mirror",
        });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(target);
            storage.insert_content(hash.clone(), b"blob bytes".to_vec());

            let _outcome = uc
                .register_by_hash(
                    IngestRequest {
                        payload_metadata: payload.clone(),
                        ..req_legacy(target_id)
                    },
                    hash,
                    None,
                    &test_handler(),
                )
                .await
                .expect("metadata round-trip path must succeed");

            // One transition, carrying `ArtifactIngested` (asserted below)
            // and the gate's `ScanRequested` in the same batch (the shared
            // permissive-global test policy still scans even though it does
            // not quarantine). Only the mint event is this test's concern.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");

            // Event payload carries the exact JSON the caller supplied.
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    assert_eq!(ev.metadata, payload);
                    // `metadata_blob` is never set by register_by_hash
                    // — there is no payload to split (no bytes stream).
                    assert!(ev.metadata_blob.is_none());
                }
                other => panic!("expected ArtifactIngested, got {other:?}"),
            }

            // Projection row carries the same payload verbatim.
            let metadata = transitions[0]
                .2
                .as_ref()
                .expect("lifecycle must receive ArtifactMetadata");
            assert_eq!(metadata.metadata, payload);
            assert!(metadata.metadata_blob.is_none());
        });
    }

    // -- register_by_hash hardening regressions --------------------------------
    //
    // Acceptance tests for the repo-scoped-lookup / metadata-cap / metric /
    // dedup / size-resolution hardening of `register_by_hash`. This block
    // drives them from the outside.

    /// `find_by_repo_and_checksum` is repo-scoped, so
    /// `register_by_hash(Some(src))` is not fooled when the same SHA-256
    /// lives on multiple rows across repositories. Seed TWO artifact
    /// rows with an identical hash (one owned by `src`, one owned by an
    /// unrelated repo), call `register_by_hash` with `Some(src_repo)`,
    /// and assert the `src`-owned row was used — via the committed
    /// artifact's `size_bytes` matching the `src` row's size (the
    /// unrelated row was seeded with a distinct size so this assertion
    /// cannot pass by accident). Prior `find_by_checksum` returned an
    /// arbitrary row; this test would fail against the earlier code
    /// whenever the "wrong" row sorted first in the adapter's response.
    #[test]
    fn register_by_hash_some_src_finds_correct_artifact_across_multi_repo_shared_hash() {
        let target = pypi_repository();
        let target_id = target.id;
        let src_id = Uuid::new_v4();
        let unrelated_id = Uuid::new_v4();
        assert_ne!(src_id, unrelated_id);
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(target);

            // Seed the SAME hash in two repositories with DISTINCT
            // sizes. Prior `find_by_checksum(hash)` would return
            // whichever one happened to land first; the new
            // `find_by_repo_and_checksum(src, hash)` is unambiguous.
            let src_size = 777;
            let unrelated_size = 999;
            let src_artifact = seed_source_artifact(&artifacts, src_id, EMPTY_HASH, src_size);
            let _unrelated =
                seed_source_artifact(&artifacts, unrelated_id, EMPTY_HASH, unrelated_size);

            let outcome = uc
                .register_by_hash(
                    req_legacy(target_id),
                    hash.clone(),
                    Some(src_id),
                    &test_handler(),
                )
                .await
                .expect("Some(src) with matching src artifact must succeed");

            // The new artifact carries the SOURCE's size — not the
            // unrelated row's. Under the old unscoped `find_by_checksum`,
            // this could resolve to either size with non-deterministic
            // ordering.
            assert_eq!(
                outcome.artifact.size_bytes, src_size,
                "register_by_hash must use the SRC-owned row's size, not an unrelated repo's"
            );
            assert_ne!(
                outcome.artifact.size_bytes, unrelated_size,
                "register_by_hash resolved to the wrong row — repo-scoping broke"
            );
            assert_ne!(
                outcome.artifact.id, src_artifact.id,
                "new artifact is a fresh row"
            );

            // One transition — see the identical note in
            // `register_by_hash_some_src_happy_path`.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");
        });
    }

    /// `register_by_hash` must enforce the per-format metadata cap
    /// the same way `ingest` does. Any OCI manifest PUT composing
    /// `register_by_hash` with an oversized `payload_metadata` would
    /// otherwise silently defeat the operator metadata caps.
    #[test]
    fn register_by_hash_rejects_oversized_payload_metadata() {
        let target = pypi_repository();
        let target_id = target.id;
        let target_key = target.key.clone();
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        // Pin the pypi cap low enough that a tiny JSON payload trips it.
        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 5); // 5 bytes — anything non-trivial fails

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, storage, repos) =
                    make_use_case_with_caps(true, caps);
                repos.insert(target);
                storage.insert_content(hash.clone(), b"bytes".to_vec());

                let big = serde_json::json!({"oci_media_type": "application/vnd.oci.image.manifest.v1+json"});
                let err = uc
                    .register_by_hash(
                        IngestRequest {
                            payload_metadata: big,
                            ..req_legacy(target_id)
                        },
                        hash,
                        None,
                        &test_handler(),
                    )
                    .await
                    .expect_err("oversized payload_metadata must be rejected");

                assert!(
                    matches!(err, AppError::Domain(DomainError::Validation(ref m)) if m.contains("metadata exceeds configured cap")),
                    "expected metadata-cap Validation error, got {err:?}"
                );

                // No commit_transition — cap rejection runs before any
                // storage or event work.
                assert!(
                    lifecycle.committed_transitions().is_empty(),
                    "cap rejection must short-circuit before lifecycle commit"
                );
            });
        });

        // Metric tie-in: metric emission must carry the
        // `metadata_too_large` label, not `validation_error`.
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", target_key.as_str()),
                ("result", "metadata_too_large"),
            ],
            1,
        );
    }

    /// Foreign-repo `Some(src)` rejections must emit
    /// `hort_ingest_total` with a classified error label. Under the
    /// pre-fix code the counter was never incremented on this path, so
    /// dashboards would miss every cross-mount authz failure.
    #[test]
    fn register_by_hash_emits_not_found_on_foreign_repo_src() {
        let target = pypi_repository();
        let target_id = target.id;
        let target_key = target.key.clone();
        let declared_src_id = Uuid::new_v4();
        let actual_owner_id = Uuid::new_v4();
        assert_ne!(declared_src_id, actual_owner_id);

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(target);
                let _unrelated = seed_source_artifact(&artifacts, actual_owner_id, EMPTY_HASH, 10);

                let hash: ContentHash = EMPTY_HASH.parse().unwrap();
                let _ = uc
                    .register_by_hash(
                        req_legacy(target_id),
                        hash,
                        Some(declared_src_id),
                        &test_handler(),
                    )
                    .await;
            });
        });

        let entries = snap.into_vec();
        // `DomainError::NotFound { entity: "Artifact", .. }` falls
        // through `classify_ingest_error` to `ValidationError` — that's
        // the existing taxonomy and the established pattern for non-
        // `Repository` NotFound variants (see `classify_other_not_
        // found_falls_through_to_validation_error`). The point of the
        // test is that the counter fires AT ALL on the failure exit.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", target_key.as_str()),
                ("result", "validation_error"),
            ],
            1,
        );
        // duration histogram fires on failure paths too.
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
    }

    /// Both of the format refusals on the mount path name the repository
    /// they refused in `hort_ingest_total`: the repository was found, so the
    /// refusal is a fact about it, not about an unknown one — the label
    /// `ingest_direct` gives the same refusal
    /// (`ingest_format_mismatch_rejects_before_storage_put`).
    #[test]
    fn register_by_hash_format_refusals_are_labelled_with_the_repository() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, storage, repos) = make_use_case();
                let hash: ContentHash = EMPTY_HASH.parse().unwrap();
                storage.insert_content(hash.clone(), Vec::new());

                // Consistency: `pypi` coordinates for an `npm` repository.
                let mut npm = sample_repository();
                npm.format = RepositoryFormat::Npm;
                npm.key = "npm-mount-target".into();
                let npm_id = npm.id;
                repos.insert(npm);
                let err = uc
                    .register_by_hash(req_legacy(npm_id), hash.clone(), None, &test_handler())
                    .await
                    .expect_err("coordinates that do not describe the repository");
                assert!(err.to_string().contains("coords declare pypi"), "{err}");

                // Admission: coordinates that describe a `bower` repository,
                // through a handler that does not declare it.
                let mut bower = sample_repository();
                bower.format = RepositoryFormat::Bower;
                bower.key = "bower-mount-target".into();
                let bower_id = bower.id;
                repos.insert(bower);
                let mount = IngestRequest {
                    coords: ArtifactCoords {
                        format: RepositoryFormat::Bower,
                        ..sample_coords()
                    },
                    ..req_legacy(bower_id)
                };
                let err = uc
                    .register_by_hash(mount, hash, None, &StubFormatHandler::new("npm"))
                    .await
                    .expect_err("a repository the handler does not declare");
                assert!(err.to_string().contains("handler does not serve"), "{err}");
            });
        });

        let entries = snap.into_vec();
        for (format, repository) in [
            ("pypi", "npm-mount-target"),
            ("bower", "bower-mount-target"),
        ] {
            assert_counter(
                &entries,
                "hort_ingest_total",
                &[
                    ("format", format),
                    ("repository", repository),
                    ("result", "validation_error"),
                ],
                1,
            );
        }
    }

    /// Pin that `register_by_hash` emits `metadata_too_large` on the
    /// cap-miss path. Structurally independent of the cap-rejection test;
    /// this one is the metric-emission regression witness.
    #[test]
    fn register_by_hash_emits_metadata_too_large_on_cap_violation() {
        let target = pypi_repository();
        let target_id = target.id;
        let target_key = target.key.clone();
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let mut caps = HashMap::new();
        caps.insert("pypi".to_string(), 4);

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) =
                    make_use_case_with_caps(true, caps);
                repos.insert(target);

                let payload = serde_json::json!({"k": "oversized-for-cap-4"});
                let _ = uc
                    .register_by_hash(
                        IngestRequest {
                            payload_metadata: payload,
                            ..req_legacy(target_id)
                        },
                        hash,
                        None,
                        &test_handler(),
                    )
                    .await;
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", target_key.as_str()),
                ("result", "metadata_too_large"),
            ],
            1,
        );
    }

    /// Infrastructure failure on `lifecycle.commit_transition` must still
    /// tick `hort_ingest_total`. Seeded via the
    /// `MockArtifactLifecycle::fail_next_commit` injection shim so the test
    /// exercises the actual error-path metric emission.
    #[test]
    fn register_by_hash_emits_internal_on_lifecycle_failure() {
        let target = pypi_repository();
        let target_id = target.id;
        let target_key = target.key.clone();
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
                repos.insert(target);
                storage.insert_content(hash.clone(), b"blob bytes".to_vec());

                // Seed a single failure on the next commit. Any error
                // variant is fine — the point is the outer METRIC path,
                // not the classifier's mapping, which has its own
                // dedicated unit tests further up this module.
                lifecycle
                    .fail_next_commit(DomainError::Invariant("simulated commit failure".into()));

                let err = uc
                    .register_by_hash(req_legacy(target_id), hash, None, &test_handler())
                    .await
                    .expect_err("lifecycle failure must propagate");
                assert!(
                    err.to_string().contains("simulated commit failure"),
                    "unexpected error: {err}"
                );
            });
        });

        let entries = snap.into_vec();
        // `DomainError::Invariant` falls through `classify_ingest_error`
        // to `ValidationError` (see `classify_invariant_falls_through_
        // to_validation_error`). The taxonomy is deliberately reused —
        // no new `internal` label is introduced on the catalog; the
        // assertion here is that the counter fires at all.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", target_key.as_str()),
                ("result", "validation_error"),
            ],
            1,
        );
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
    }

    /// Pin the duration histogram emission on the happy path so a future
    /// refactor removing the histogram call fails loudly.
    #[test]
    fn register_by_hash_records_duration_histogram_on_success() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, storage, repos) = make_use_case();
                repos.insert(target);
                storage.insert_content(hash.clone(), b"x".to_vec());

                uc.register_by_hash(req_legacy(target_id), hash, None, &test_handler())
                    .await
                    .expect("happy path succeeds");
            });
        });
        let entries = snap.into_vec();
        assert_histogram_has_sample(
            &entries,
            "hort_ingest_duration_seconds",
            &[("format", "pypi")],
        );
        // And the size histogram — to match `ingest`'s metric coverage.
        assert_histogram_has_sample(&entries, "hort_ingest_size_bytes", &[("format", "pypi")]);
    }

    /// Pin the "no re-streaming" property of `register_by_hash` with a
    /// direct `put_call_count() == 0` assertion on both success branches.
    /// A future refactor that accidentally adds a `storage.put` call would
    /// fail this test; the existing behavioural assertions would silently
    /// accept the regression.
    #[test]
    fn register_by_hash_some_src_happy_path_never_calls_storage_put() {
        let target = pypi_repository();
        let target_id = target.id;
        let src_id = Uuid::new_v4();
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(target);
            let _src = seed_source_artifact(&artifacts, src_id, EMPTY_HASH, 4242);

            let _ = uc
                .register_by_hash(req_legacy(target_id), hash, Some(src_id), &test_handler())
                .await
                .expect("Some(src) happy path");

            assert_eq!(
                storage.put_call_count(),
                0,
                "register_by_hash must never call storage.put — load-bearing no-re-streaming property"
            );
        });
    }

    /// Same assertion for the `None` branch. The `storage.exists(&hash)`
    /// check must NOT promote itself to a `put` call regardless of what
    /// the stored bytes are.
    #[test]
    fn register_by_hash_none_with_exists_never_calls_storage_put() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(target);
            storage.insert_content(hash.clone(), b"bytes".to_vec());
            // Reset any put count accumulated by insert_content — it
            // doesn't go through `put`, but confirm by reading the
            // counter BEFORE the register_by_hash call.
            let before = storage.put_call_count();

            let _ = uc
                .register_by_hash(req_legacy(target_id), hash, None, &test_handler())
                .await
                .expect("None + exists happy path");

            assert_eq!(
                storage.put_call_count(),
                before,
                "register_by_hash must never call storage.put — None branch"
            );
        });
    }

    /// Two sequential `register_by_hash` calls with the same
    /// `(repository_id, coords.path, hash)` produce exactly ONE
    /// `commit_transition`; the second call returns the existing
    /// artifact's id. Prior code would emit a second `ArtifactIngested`
    /// for the same path — a fan-out that downstream projections and
    /// group-add composers are not prepared for.
    #[test]
    fn register_by_hash_is_idempotent_on_same_path_same_hash() {
        let target = pypi_repository();
        let target_id = target.id;
        let target_key = target.key.clone();
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
                repos.insert(target);
                storage.insert_content(hash.clone(), b"bytes".to_vec());

                let first = uc
                    .register_by_hash(req_legacy(target_id), hash.clone(), None, &test_handler())
                    .await
                    .expect("first call succeeds");

                let second = uc
                    .register_by_hash(req_legacy(target_id), hash.clone(), None, &test_handler())
                    .await
                    .expect("second call must dedup, not fail");

                // Same artifact row — idempotent on the aggregate id.
                assert_eq!(first.artifact.id, second.artifact.id);

                // One commit total: `ArtifactIngested` + the gate's
                // `ScanRequested` in one batch, for the FIRST call only —
                // the second call's dedup path short-circuits before the
                // lifecycle port (and before the gate) entirely.
                let transitions = lifecycle.committed_transitions();
                assert_eq!(
                    transitions.len(),
                    1,
                    "same-path-same-hash dedup must not emit a second commit"
                );
            });
        });

        // Metric side-check — first call is `registered_by_hash`,
        // second is `duplicate` (mirrors `ingest`'s dedup taxonomy).
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", target_key.as_str()),
                ("result", "registered_by_hash"),
            ],
            1,
        );
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", target_key.as_str()),
                ("result", "duplicate"),
            ],
            1,
        );
    }

    /// Same path, DIFFERENT hash → `DomainError::Conflict`.
    /// The `(repository_id, path)` UNIQUE constraint is honoured by
    /// the idempotence guard; a client mounting a fresh digest onto
    /// the same logical path must be told about the collision up front
    /// (before any authz or storage work) rather than failing at the
    /// database layer mid-commit.
    #[test]
    fn register_by_hash_rejects_same_path_different_hash() {
        let target = pypi_repository();
        let target_id = target.id;
        let first_hash: ContentHash = ZERO_HASH.parse().unwrap();
        let second_hash: ContentHash = EMPTY_HASH.parse().unwrap();
        assert_ne!(first_hash, second_hash);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(target);
            storage.insert_content(first_hash.clone(), b"first".to_vec());
            storage.insert_content(second_hash.clone(), b"second".to_vec());

            uc.register_by_hash(req_legacy(target_id), first_hash, None, &test_handler())
                .await
                .expect("first placement succeeds");

            let err = uc
                .register_by_hash(req_legacy(target_id), second_hash, None, &test_handler())
                .await
                .expect_err("different hash at same path must conflict");
            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "expected Conflict, got {err:?}"
            );

            // One commit from the first (successful) placement only —
            // `ArtifactIngested` + the gate's `ScanRequested` in one
            // batch; the conflict rejection on the second call did not
            // emit any event.
            assert_eq!(lifecycle.committed_transitions().len(), 1);
        });
    }

    /// The `None` branch uses the authoritative
    /// `storage.size_of(&hash)` result when no `Artifact` row
    /// references the hash yet (proxy/replication path). Prior
    /// code silently stored `0` via `.unwrap_or(0)` on a missing
    /// artifact row; this test seeds storage with a known byte count
    /// and asserts the committed artifact's `size_bytes` reflects it.
    #[test]
    fn register_by_hash_none_branch_uses_authoritative_size_from_storage() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();
        let expected_size: usize = 37; // arbitrary non-zero, non-power-of-2

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(target);
            // Seed storage at the synthetic `ZERO_HASH`. The mock
            // doesn't require the bytes to actually hash to that value;
            // the test is about `size_of` returning the stored length.
            storage.insert_content(hash.clone(), vec![0u8; expected_size]);

            let outcome = uc
                .register_by_hash(req_legacy(target_id), hash, None, &test_handler())
                .await
                .expect("None branch with stored bytes must succeed");

            assert_eq!(
                outcome.artifact.size_bytes, expected_size as i64,
                "register_by_hash must source size_bytes authoritatively from storage.size_of"
            );
            // Event payload carries the same authoritative size. One
            // transition total — see the identical note in
            // `register_by_hash_some_src_happy_path`; only the mint event
            // is this test's concern.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");
            match &transitions[0].1.events[0].event {
                DomainEvent::ArtifactIngested(ev) => {
                    assert_eq!(ev.size_bytes, expected_size as i64);
                }
                other => panic!("expected ArtifactIngested, got {other:?}"),
            }
        });
    }

    /// `register_by_hash`
    /// (the OCI cross-repo blob mount path) writes one
    /// `kind = "primary_content"` row pointing at the artifact's
    /// `sha256_checksum`. No `metadata_blob` row — the path never
    /// splits (the bytes already live in CAS owned by the source
    /// repository). Mirrors `ingest_direct_writes_primary_content_refcount`
    /// in shape but exercises the `register_by_hash_inner` write site.
    #[test]
    fn register_by_hash_writes_primary_content_refcount() {
        let target = pypi_repository();
        let target_id = target.id;
        let target_key = target.key.clone();
        let _ = target_key; // metric assertion not needed here
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(target);
            // None-source branch: storage has the bytes, exists() ==
            // true. The path that consumes the refcount writer.
            storage.insert_content(hash.clone(), b"already-in-cas".to_vec());

            let outcome = uc
                .register_by_hash(req_legacy(target_id), hash.clone(), None, &test_handler())
                .await
                .expect("register_by_hash None branch must succeed");

            // Exactly one refcount row: primary_content. The path
            // does NOT split metadata, so no metadata_blob row.
            assert_eq!(
                content_refs.entry_count(),
                1,
                "register_by_hash writes exactly one refcount row (primary_content)"
            );

            // One transition — see the identical note in
            // `register_by_hash_some_src_happy_path`.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");
            let artifact = &transitions[0].0;

            let rows = content_refs
                .find_by_target(
                    target_id,
                    &artifact.sha256_checksum,
                    Some("primary_content"),
                )
                .await
                .unwrap();
            assert_eq!(rows.len(), 1, "exactly one primary_content row");
            assert_eq!(rows[0].source_artifact_id, artifact.id);
            assert_eq!(rows[0].kind, "primary_content");
            assert_eq!(rows[0].target_content_hash, hash);
            assert_eq!(rows[0].repository_id, target_id);

            // No metadata_blob row exists for this path.
            let blob_rows = content_refs
                .find_by_target(target_id, &artifact.sha256_checksum, Some("metadata_blob"))
                .await
                .unwrap();
            assert_eq!(
                blob_rows.len(),
                0,
                "register_by_hash never writes metadata_blob"
            );

            // Sanity: the outcome's artifact id matches the row's source.
            assert_eq!(outcome.artifact.id, artifact.id);
        });
    }

    // -- the refcount edges ride the artifact's transition

    /// **Acceptance.** A failing `primary_content` edge fails the whole
    /// ingest: no artifact, no event, no row.
    ///
    /// This replaces the warn-and-continue posture it used to pin. That
    /// posture rested on a claim that reads backwards — "a missing refcount
    /// row only delays GC" — when in fact the storage GC deletes a blob
    /// exactly when no `content_references` row targets its hash, so a
    /// missing row makes the bytes collectable *sooner*: the artifact counts
    /// zero against its own content, and a released sibling carrying the
    /// same bytes (CAS deduplicates) drives the count to zero. A failed
    /// upload is retriable; a live artifact whose bytes the GC is free to
    /// delete is not.
    #[test]
    fn ingest_direct_primary_content_edge_failure_aborts_the_ingest() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            // Arm a one-shot insert failure — this is the FIRST edge
            // committed for the inline path (only `primary_content`; no
            // metadata blob), so the toggle hits exactly that arm.
            content_refs.fail_next_insert(DomainError::Invariant(
                "synthetic failure: primary_content insert".into(),
            ));

            let err = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"hello-edge-in-transaction"),
                    &test_handler(),
                )
                .await
                .expect_err("a failed primary_content edge must fail the ingest");
            assert!(
                matches!(err, AppError::Domain(DomainError::Invariant(_))),
                "expected AppError::Domain(Invariant), got {err:?}"
            );

            // Nothing committed. Not "the row is missing" — the transition
            // never happened, so there is no artifact for the GC to outlive.
            assert_eq!(
                lifecycle.committed_transitions().len(),
                0,
                "the transition must roll back with the failed edge"
            );
            assert_eq!(
                content_refs.entry_count(),
                0,
                "and no edge row survives either"
            );
        });
    }

    /// **Acceptance.** The same rollback when the FIRST edge is fine and a
    /// LATER one fails: the HashReference-strategy split path commits
    /// `primary_content` *and* `metadata_blob`, and a failure on the second
    /// must take the first with it. This is the case a per-edge write would
    /// have left half-applied.
    ///
    /// Uses the kind-targeted toggle (`fail_next_insert_for_kind`)
    /// so the failure fires precisely on the metadata_blob edge,
    /// without contaminating the preceding primary_content one.
    #[test]
    fn ingest_direct_metadata_blob_edge_failure_aborts_the_ingest() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // Payload comfortably over the 128-byte threshold so the
        // HashReference split fires and the second insert call is
        // the metadata_blob arm.
        let payload = serde_json::json!({ "pad": "a".repeat(500) });
        let expected_blob_hash: ContentHash = {
            let serialised = serde_json::to_vec(&payload).unwrap();
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&serialised))
                .parse()
                .unwrap()
        };
        let summary = serde_json::json!({ "pad-summary": "x" });

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 128,
                })
                .with_summary(summary);

            // Arm a kind-targeted failure: the primary_content edge
            // (committed first) passes through; the metadata_blob edge
            // (committed second) consumes the toggle and returns Err.
            content_refs.fail_next_insert_for_kind(
                "metadata_blob",
                DomainError::Invariant("synthetic failure: metadata_blob insert".into()),
            );

            let err = uc
                .ingest_direct(
                    DirectIngestRequest {
                        payload_metadata: payload.clone(),
                        ..req(repo_id)
                    },
                    content_stream(b"split-payload"),
                    &handler,
                )
                .await
                .expect_err("a failed metadata_blob edge must fail the ingest");
            assert!(
                matches!(err, AppError::Domain(DomainError::Invariant(_))),
                "expected AppError::Domain(Invariant), got {err:?}"
            );

            assert_eq!(
                lifecycle.committed_transitions().len(),
                0,
                "the transition must roll back with the failed metadata_blob edge"
            );

            // Zero rows, not one: the `primary_content` edge that was
            // written before the `metadata_blob` edge failed goes back with
            // it. One row here would be the half-applied edge set the
            // transaction exists to make unreachable.
            assert_eq!(
                content_refs.entry_count(),
                0,
                "the earlier primary_content edge rolls back with the failed one"
            );
            let blob_rows = content_refs
                .find_by_target(repo_id, &expected_blob_hash, Some("metadata_blob"))
                .await
                .unwrap();
            assert!(
                blob_rows.is_empty(),
                "and the metadata_blob edge itself never landed"
            );
        });
    }

    /// The happy-path counterpart of the two rollback pins above: the
    /// HashReference split commits BOTH edges with the artifact, in one
    /// lifecycle call. Without this the rollback assertions would hold just
    /// as well against an ingest that had stopped writing edges at all.
    #[test]
    fn ingest_direct_commits_both_refcount_edges_with_the_transition() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let payload = serde_json::json!({ "pad": "a".repeat(500) });
        let expected_blob_hash: ContentHash = {
            let serialised = serde_json::to_vec(&payload).unwrap();
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&serialised))
                .parse()
                .unwrap()
        };

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_strategy(MetadataStrategy::HashReference {
                    inline_threshold_bytes: 128,
                })
                .with_summary(serde_json::json!({ "pad-summary": "x" }));

            let outcome = uc
                .ingest_direct(
                    DirectIngestRequest {
                        payload_metadata: payload.clone(),
                        ..req(repo_id)
                    },
                    content_stream(b"split-payload"),
                    &handler,
                )
                .await
                .expect("ingest_direct must succeed");
            let artifact = outcome.artifact;

            // ONE lifecycle call carrying BOTH edges — not two calls, and
            // not edges written beside the transition.
            let edges = lifecycle.ingest_edges();
            assert_eq!(edges.len(), 1, "one transition carries the whole edge set");
            assert_eq!(
                lifecycle.ingest_edge_kinds(),
                vec![
                    (
                        artifact.id,
                        "primary_content".to_string(),
                        artifact.sha256_checksum.as_ref().to_owned()
                    ),
                    (
                        artifact.id,
                        "metadata_blob".to_string(),
                        expected_blob_hash.as_ref().to_owned()
                    ),
                ],
                "both edges commit with the artifact, each targeting its own hash"
            );
            // And they reached the projection.
            assert_eq!(content_refs.entry_count(), 2);
        });
    }

    // ------------------------------------------------------------------
    // `extract_wheel_metadata_bytes` ingest hook
    // ------------------------------------------------------------------
    //
    // These tests pin the post-`ArtifactIngested` extract → CAS →
    // ContentReference pipeline added in `ingest_inner`. Each test uses
    // a `.whl`-suffixed `coords.path` to drive the hook's path gate; a
    // sdist test verifies the gate's negative arm.

    /// Path-gated `.whl` filename used by the wheel-metadata ingest-hook
    /// tests.
    /// The hook in `ingest_inner` short-circuits on a non-`.whl`
    /// suffix, so every happy-path / failure-path test must use a
    /// wheel-shaped path. Filename is wheel-spec-shaped but the test
    /// uses synthetic content bytes (the StubFormatHandler is what
    /// drives the extract response).
    const WHEEL_PATH: &str = "my-package/1.0.0/my_package-1.0.0-py3-none-any.whl";

    /// Build a `.whl`-shaped `DirectIngestRequest` for the wheel-metadata
    /// ingest-hook tests. Mirrors [`req`] but pins `coords.path` to a
    /// PEP 427-shaped wheel filename so the extraction hook's
    /// `coords.path.ends_with(".whl")` gate fires.
    fn req_wheel(repo_id: Uuid) -> DirectIngestRequest {
        DirectIngestRequest {
            repository_id: repo_id,
            coords: ArtifactCoords {
                path: WHEEL_PATH.into(),
                ..sample_coords()
            },
            content_type: "application/zip".into(),
            actor: api_actor(),
            legacy_sha1: None,
            legacy_md5: None,
            payload_metadata: serde_json::Value::Null,
        }
    }

    /// The extraction hook must not read the artifact back whole.
    ///
    /// `PayloadAccess::Bytes` can only be constructed from a slice the
    /// caller already materialised, so the variant the hook hands the
    /// handler *is* the observable: `Bytes` means a whole-artifact
    /// `Vec<u8>` exists at that moment, `ReadSeek` means it does not.
    /// A size assertion could not separate them — the buffer is the
    /// artifact's size either way, which is the defect.
    ///
    /// The counter-assertion keeps the recorder honest: the stub
    /// distinguishes all three variants, so this test fails if the hook
    /// regresses to `Bytes` rather than passing vacuously on an empty
    /// recording.
    #[test]
    fn ingest_wheel_hands_the_handler_a_seekable_payload_not_a_whole_buffer() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, _storage, repos, _content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_wheel_metadata(WheelMetadataStubBehaviour::EmitBytes(b"Name: x\n".to_vec()));
            let shapes = handler.wheel_payload_shapes();

            uc.ingest_direct(
                req_wheel(repo_id),
                content_stream(b"fake-wheel-bytes"),
                &handler,
            )
            .await
            .expect("wheel ingest must succeed");

            let seen = shapes.lock().unwrap().clone();
            assert_eq!(
                seen,
                vec![WheelPayloadShape::ReadSeek],
                "the ingest hook must hand the handler a seekable payload, not a \
                 materialised whole-artifact buffer",
            );
        });
    }

    /// Happy path — a PyPI wheel ingest whose
    /// `FormatHandler::extract_wheel_metadata_bytes` returns
    /// `Ok(Some(bytes))` produces a `wheel_metadata` ContentReference
    /// row pointing at the CAS hash of the extracted METADATA bytes.
    #[test]
    fn ingest_wheel_emits_wheel_metadata_content_reference() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        // Synthetic METADATA bytes — the test does not care about the
        // PEP 566 grammar; the hook just streams them into CAS.
        let metadata_bytes = b"Metadata-Version: 2.1\nName: my-package\nVersion: 1.0.0\n".to_vec();
        let expected_metadata_hash: ContentHash = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&metadata_bytes))
                .parse()
                .unwrap()
        };

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_wheel_metadata(WheelMetadataStubBehaviour::EmitBytes(
                    metadata_bytes.clone(),
                ));

            uc.ingest_direct(
                req_wheel(repo_id),
                content_stream(b"fake-wheel-bytes"),
                &handler,
            )
            .await
            .expect("wheel ingest must succeed");

            // Two CAS puts: (1) the wheel content, (2) the
            // extracted METADATA bytes.
            assert_eq!(
                storage.put_call_count(),
                2,
                "wheel CAS put + extracted-metadata CAS put"
            );

            // The METADATA bytes landed in CAS at the expected hash.
            assert!(
                storage.stored_hashes().contains(&expected_metadata_hash),
                "expected metadata hash {expected_metadata_hash} not in CAS; \
                 stored: {:?}",
                storage.stored_hashes()
            );

            // Two ContentReference rows: primary_content + wheel_metadata.
            assert_eq!(
                content_refs.entry_count(),
                2,
                "exactly two ContentReference rows: primary_content + wheel_metadata"
            );

            let transitions = lifecycle.committed_transitions();
            let artifact = &transitions[0].0;

            let wheel_metadata_rows = content_refs
                .find_by_target(repo_id, &expected_metadata_hash, Some("wheel_metadata"))
                .await
                .unwrap();
            assert_eq!(wheel_metadata_rows.len(), 1, "one wheel_metadata row");
            assert_eq!(wheel_metadata_rows[0].kind, "wheel_metadata");
            assert_eq!(wheel_metadata_rows[0].source_artifact_id, artifact.id);
            assert_eq!(
                wheel_metadata_rows[0].target_content_hash, expected_metadata_hash,
                "wheel_metadata row points at the CAS hash of the extracted METADATA"
            );
            assert_eq!(wheel_metadata_rows[0].repository_id, repo_id);
        });
    }

    /// Sdist (non-`.whl` path) ingest skips the hook
    /// entirely: no CAS re-read, no extraction call, no
    /// `wheel_metadata` ContentReference row. The
    /// `coords.path.ends_with(".whl")` gate fires negative.
    #[test]
    fn ingest_sdist_skips_wheel_metadata_hook() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            // The stub is armed with EmitBytes — if the hook fired
            // it would write the METADATA blob too. The test proves
            // the gate prevents the call by asserting put_call_count
            // and entry_count below.
            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_wheel_metadata(WheelMetadataStubBehaviour::EmitBytes(
                    b"never-read".to_vec(),
                ));

            // Default `req` uses a .tar.gz (sdist) path.
            uc.ingest_direct(req(repo_id), content_stream(b"sdist-bytes"), &handler)
                .await
                .expect("sdist ingest must succeed");

            // Single CAS put — only the primary wheel/sdist content.
            assert_eq!(
                storage.put_call_count(),
                1,
                "sdist must NOT trigger the wheel-metadata CAS put"
            );

            // Single ContentReference row — primary_content only.
            assert_eq!(
                content_refs.entry_count(),
                1,
                "sdist must NOT produce a wheel_metadata ContentReference"
            );
        });
    }

    /// A wheel-shaped path whose handler returns
    /// `Ok(None)` (corrupt wheel ZIP, no METADATA member) takes the
    /// silent no-op branch: ingest succeeds, no metadata CAS put, no
    /// `wheel_metadata` row, and crucially NO metric tick (the
    /// `wheel_metadata_extract_failed` label fires ONLY on
    /// `Err(Validation)`, not on `Ok(None)`).
    #[test]
    fn ingest_wheel_with_extract_none_is_silent_noop() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, storage, repos, content_refs) =
                    make_use_case_with_content_refs(true);
                repos.insert(repo);

                let handler = StubFormatHandler::new("pypi")
                    .with_max_bytes(10 * 1024 * 1024)
                    .with_wheel_metadata(WheelMetadataStubBehaviour::None);

                uc.ingest_direct(
                    req_wheel(repo_id),
                    content_stream(b"corrupt-wheel"),
                    &handler,
                )
                .await
                .expect("wheel ingest must succeed even when extract returns None");

                // Only the primary-content CAS put — no metadata blob.
                assert_eq!(
                    storage.put_call_count(),
                    1,
                    "Ok(None) extract must NOT trigger the metadata CAS put"
                );

                // Only the primary_content ContentReference — no
                // wheel_metadata row.
                assert_eq!(
                    content_refs.entry_count(),
                    1,
                    "Ok(None) extract must NOT produce a wheel_metadata row"
                );
            });
        });

        // Metric assertion: the success result ticks, but
        // wheel_metadata_extract_failed does NOT.
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
        // Crucially: no wheel_metadata_extract_failed tick.
        let failed_tick = entries.iter().any(|(ck, _, _, _)| {
            let key = ck.key();
            key.name() == "hort_ingest_total"
                && key
                    .labels()
                    .any(|l| l.key() == "result" && l.value() == "wheel_metadata_extract_failed")
        });
        assert!(
            !failed_tick,
            "Ok(None) must NOT emit wheel_metadata_extract_failed"
        );
    }

    /// Oversized METADATA (handler returns
    /// `Err(DomainError::Validation)`) is non-fatal: the wheel ingest
    /// succeeds, no `wheel_metadata` row is written, and the
    /// `hort_ingest_total{format="pypi", result="wheel_metadata_extract_failed"}`
    /// counter ticks exactly once. The only
    /// production path that surfaces `Err(Validation)` today is the
    /// extractor's 1 MiB cap.
    #[test]
    fn ingest_wheel_with_extract_validation_error_ticks_metric() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, lifecycle, storage, repos, content_refs) =
                    make_use_case_with_content_refs(true);
                repos.insert(repo);

                let handler = StubFormatHandler::new("pypi")
                    .with_max_bytes(10 * 1024 * 1024)
                    .with_wheel_metadata(WheelMetadataStubBehaviour::Validation(
                        "synthetic oversized METADATA",
                    ));

                uc.ingest_direct(
                    req_wheel(repo_id),
                    content_stream(b"oversized-metadata-wheel"),
                    &handler,
                )
                .await
                .expect(
                    "wheel ingest must remain successful when wheel-metadata extract \
                     fails validation",
                );

                // Wheel ingest itself committed — ArtifactIngested
                // landed on the stream.
                assert_eq!(
                    lifecycle.committed_transitions().len(),
                    1,
                    "ArtifactIngested commits even when wheel-metadata extract validation-fails"
                );

                // Only the primary-content CAS put — no metadata blob.
                assert_eq!(
                    storage.put_call_count(),
                    1,
                    "validation-failed extract must NOT trigger the metadata CAS put"
                );

                // Only the primary_content row — no wheel_metadata row.
                assert_eq!(
                    content_refs.entry_count(),
                    1,
                    "validation-failed extract must NOT produce a wheel_metadata row"
                );
            });
        });

        let entries = snap.into_vec();
        // The success tick is also present (the wheel ingest succeeded).
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
        // Load-bearing: the new label value increments exactly once.
        assert_counter(
            &entries,
            "hort_ingest_total",
            &[
                ("format", "pypi"),
                ("repository", repo_key.as_str()),
                ("result", "wheel_metadata_extract_failed"),
            ],
            1,
        );
    }

    /// A CAS write failure on the extracted-METADATA blob fails the ingest
    /// before anything is committed. The extraction now runs ahead of the
    /// transition (it needs only the bytes the primary `storage.put` already
    /// placed in CAS), so an infrastructure-class failure here leaves no
    /// artifact and no event — where it used to leave a durable
    /// `ArtifactIngested` plus an `Err` to the caller.
    ///
    /// Targets the SECOND put (the wheel-metadata CAS write) via
    /// [`MockStoragePort::fail_put_after_calls`] — `fail_next_put`
    /// would consume on the wheel's primary content put and fail the
    /// wheel ingest itself before the hook runs.
    #[test]
    fn ingest_wheel_metadata_cas_put_failure_propagates_err() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let metadata_bytes = b"Metadata-Version: 2.1\nName: pkg\nVersion: 1.0.0\n".to_vec();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_wheel_metadata(WheelMetadataStubBehaviour::EmitBytes(metadata_bytes));

            // Skip 1 put (the wheel content), fail the next one (the
            // wheel-metadata CAS write).
            storage.fail_put_after_calls(
                1,
                DomainError::Invariant("synthetic CAS failure: wheel_metadata put".into()),
            );

            let err = uc
                .ingest_direct(req_wheel(repo_id), content_stream(b"wheel-bytes"), &handler)
                .await
                .expect_err("wheel-metadata CAS put failure must propagate from ingest_direct");

            assert!(
                matches!(err, AppError::Storage(_)),
                "expected AppError::Storage(_), got {err:?}"
            );

            // Nothing committed: the extraction runs before the transition,
            // so its failure takes the whole ingest with it and the client
            // retries a clean upload.
            assert_eq!(
                lifecycle.committed_transitions().len(),
                0,
                "the wheel-metadata put failure must abort before the transition"
            );
            assert_eq!(
                content_refs.entry_count(),
                0,
                "and no edge of any kind survives"
            );
        });
    }

    /// **Acceptance** for the third edge: a failing `wheel_metadata` edge
    /// rolls the whole ingest back, the same as `primary_content` and
    /// `metadata_blob`. The edge rides the artifact's transition rather than
    /// following it, so the wheel is not committed either.
    ///
    /// The METADATA bytes did reach CAS before the failure and nothing now
    /// references them — the same orphan every failed ingest already leaves
    /// behind through the primary content's own pre-commit `put`. See
    /// [`IngestUseCase::extract_wheel_metadata_edge`] for why that side of
    /// the trade-off is the chosen one.
    #[test]
    fn ingest_wheel_metadata_edge_failure_aborts_the_ingest() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        let metadata_bytes = b"Metadata-Version: 2.1\nName: pkg\nVersion: 1.0.0\n".to_vec();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(repo);

            let handler = StubFormatHandler::new("pypi")
                .with_max_bytes(10 * 1024 * 1024)
                .with_wheel_metadata(WheelMetadataStubBehaviour::EmitBytes(metadata_bytes));

            // Arm a kind-targeted failure: the `primary_content` edge
            // (committed first) succeeds; the next with
            // `kind = "wheel_metadata"` consumes the toggle and
            // returns Err. The `metadata_blob` arm is not in scope
            // because the payload is `Value::Null` (Inline strategy,
            // no blob).
            content_refs.fail_next_insert_for_kind(
                "wheel_metadata",
                DomainError::Invariant("synthetic failure: wheel_metadata insert".into()),
            );

            let err = uc
                .ingest_direct(req_wheel(repo_id), content_stream(b"wheel-bytes"), &handler)
                .await
                .expect_err("a failed wheel_metadata edge must fail the ingest");

            // Port returns DomainError → wrapped as AppError::Domain.
            assert!(
                matches!(err, AppError::Domain(DomainError::Invariant(_))),
                "expected AppError::Domain(Invariant), got {err:?}"
            );

            assert_eq!(
                lifecycle.committed_transitions().len(),
                0,
                "the transition must roll back with the failed wheel_metadata edge"
            );
            assert_eq!(
                content_refs.entry_count(),
                0,
                "the earlier primary_content edge rolls back with it"
            );
        });
    }

    /// **The acceptance.** A failed `primary_content` edge rolls the whole
    /// registration back: no artifact, no event, no edge — not a warn and a
    /// committed row.
    ///
    /// The `register_by_hash` path commits a single edge (it never splits
    /// metadata), so a one-shot toggle targets exactly it. What the test
    /// proves is not that the edge is missing — it is that nothing is left
    /// behind that could out-live it. A committed artifact with no row
    /// claiming its bytes is a blob the storage GC may delete: CAS
    /// deduplicates, so this registration shares its bytes with the source
    /// repository's artifact, and once that sibling is released and purged
    /// the observed count reaches zero while this row is still live and
    /// servable. The failed registration is retriable by its caller
    /// (mount / coalesce follower / seed import); the edgeless committed
    /// artifact was not repairable from the request path at all.
    #[test]
    fn register_by_hash_refcount_failure_rolls_back_the_registration() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, events, lifecycle, storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(target);
            storage.insert_content(hash.clone(), b"already-in-cas".to_vec());

            content_refs.fail_next_insert(DomainError::Invariant(
                "synthetic failure: register_by_hash insert".into(),
            ));

            let err = uc
                .register_by_hash(req_legacy(target_id), hash.clone(), None, &test_handler())
                .await
                .expect_err("a failed primary_content edge must fail the registration");
            assert!(
                matches!(err, AppError::Domain(DomainError::Invariant(_))),
                "expected AppError::Domain(Invariant), got {err:?}"
            );

            assert_eq!(
                lifecycle.committed_transitions().len(),
                0,
                "no transition may commit — the edge rides the same call as the \
                 mint and the gate, so a failed edge takes all three with it"
            );
            assert_eq!(
                content_refs.entry_count(),
                0,
                "the failed edge leaves no row"
            );
            assert!(
                artifacts
                    .find_by_repo_and_checksum(target_id, &hash)
                    .await
                    .unwrap()
                    .is_none(),
                "no artifact row may survive the rolled-back registration"
            );
            assert!(
                events.appended_batches().is_empty(),
                "no event may survive the rolled-back registration"
            );
        });
    }

    /// The counter-assertion to the rollback above: on the happy path ONE
    /// lifecycle call carries the artifact AND its `primary_content` edge.
    /// Without this, the rollback test would pass just as well against a
    /// registration that never recorded an edge at all.
    #[test]
    fn register_by_hash_commits_its_primary_content_edge_with_the_transition() {
        let target = pypi_repository();
        let target_id = target.id;
        let hash: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos, content_refs) =
                make_use_case_with_content_refs(true);
            repos.insert(target);
            storage.insert_content(hash.clone(), b"already-in-cas".to_vec());

            let outcome = uc
                .register_by_hash(req_legacy(target_id), hash.clone(), None, &test_handler())
                .await
                .expect("register_by_hash must succeed");
            let artifact = outcome.artifact;

            // One call carries the whole registration, the edge included —
            // there is no second commit for an edge to be topped up on.
            assert_eq!(
                lifecycle.ingest_edge_kinds(),
                vec![(
                    artifact.id,
                    "primary_content".to_string(),
                    artifact.sha256_checksum.as_ref().to_owned()
                )],
                "exactly one edge, on the transition that minted the row"
            );
            assert_eq!(content_refs.entry_count(), 1, "and it reached the index");
        });
    }

    // -----------------------------------------------------------------------
    // pre-storage curation gate
    // -----------------------------------------------------------------------

    /// Build a curation rule for the gate-coverage tests below.
    fn curation_rule(
        name: &str,
        format: Option<RepositoryFormat>,
        pattern: &str,
        action: hort_domain::entities::curation_rule::CurationRuleAction,
    ) -> hort_domain::entities::curation_rule::CurationRule {
        hort_domain::entities::curation_rule::CurationRule {
            id: Uuid::new_v4(),
            name: name.into(),
            format,
            package_pattern: pattern.into(),
            action,
            reason: format!("reason-{name}"),
            managed_by: hort_domain::entities::managed_by::ManagedBy::GitOps,
            managed_by_digest: Some([0xab; 32]),
        }
    }

    #[test]
    fn curation_no_rules_fast_path_proceeds_to_ingest() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, _curation) =
                make_use_case_with_curation(true);
            repos.insert(repo);

            let outcome = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"package-bytes"),
                    &test_handler(),
                )
                .await
                .expect("empty curation rules → fast-path Allow → ingest succeeds");

            // Storage + lifecycle moved past the gate.
            assert!(!outcome.artifact.id.is_nil());
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "Allow path must commit exactly one ArtifactIngested transition"
            );
        });
    }

    #[test]
    fn curation_block_rule_returns_curation_blocked_before_storage() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        // The rule's name pattern matches `sample_coords().name = "my-package"`.
        let rule = curation_rule(
            "block-my-package",
            None,
            "my-package",
            hort_domain::entities::curation_rule::CurationRuleAction::Block,
        );
        let expected_rule_id = rule.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos, curation) =
                make_use_case_with_curation(true);
            repos.insert(repo);
            curation.set_rules_for_repo(repo_id, vec![rule]);

            let err = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"package-bytes"),
                    &test_handler(),
                )
                .await
                .expect_err("Block rule must return CurationBlocked");

            match err {
                AppError::Domain(DomainError::CurationBlocked {
                    rule_name,
                    rule_id,
                    reason,
                }) => {
                    assert_eq!(rule_name, "block-my-package");
                    assert_eq!(rule_id, expected_rule_id);
                    assert_eq!(reason, "reason-block-my-package");
                }
                other => panic!("expected CurationBlocked, got {other:?}"),
            }

            // Storage must NOT have been touched — the gate runs BEFORE
            // any byte hits CAS.
            assert_eq!(
                storage.put_call_count(),
                0,
                "Block path must short-circuit before storage.put"
            );
            // Lifecycle must NOT have committed an ingestion event.
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "Block path must short-circuit before lifecycle.commit_transition"
            );
        });
    }

    #[test]
    fn curation_warn_rule_logs_and_continues_to_ingest() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let rule = curation_rule(
            "warn-my-package",
            None,
            "my-package",
            hort_domain::entities::curation_rule::CurationRuleAction::Warn,
        );

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, curation) =
                make_use_case_with_curation(true);
            repos.insert(repo);
            curation.set_rules_for_repo(repo_id, vec![rule]);

            let outcome = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"package-bytes"),
                    &test_handler(),
                )
                .await
                .expect("Warn rule must NOT abort ingest");

            // The artifact must have been ingested — Warn is non-blocking.
            assert!(!outcome.artifact.id.is_nil());
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "Warn path must still commit ArtifactIngested"
            );
        });
    }

    #[test]
    fn curation_allow_rule_short_circuits_subsequent_block_and_proceeds() {
        // Allow-list override semantics: an explicit Allow rule on a
        // specific package must beat a later broader Block rule, mirroring
        // the truth-table case in the domain evaluator's tests.
        let repo = pypi_repository();
        let repo_id = repo.id;
        let allow_rule = curation_rule(
            "allow-my-package",
            None,
            "my-package",
            hort_domain::entities::curation_rule::CurationRuleAction::Allow,
        );
        let block_rule = curation_rule(
            "block-everything",
            None,
            "*",
            hort_domain::entities::curation_rule::CurationRuleAction::Block,
        );

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos, curation) =
                make_use_case_with_curation(true);
            repos.insert(repo);
            // Order matters: allow first.
            curation.set_rules_for_repo(repo_id, vec![allow_rule, block_rule]);

            let outcome = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"package-bytes"),
                    &test_handler(),
                )
                .await
                .expect("Allow override must short-circuit later Block");

            assert!(!outcome.artifact.id.is_nil());
            assert_eq!(lifecycle.committed_transitions().len(), 1);
        });
    }

    /// The curation gate emits the policy-evaluation
    /// counter for every outcome, plus the violations counter on
    /// non-Allow paths. Three sub-cases (Allow/Pass, Warn, Block) keep
    /// the test fixture small.
    #[test]
    fn curation_gate_emits_evaluation_metrics_per_outcome() {
        // -- Block: emits result=block plus rule=curation-block.
        let snap_block = capture_metrics(|| {
            let repo = pypi_repository();
            let repo_id = repo.id;
            let rule = curation_rule(
                "block-my-package",
                None,
                "my-package",
                hort_domain::entities::curation_rule::CurationRuleAction::Block,
            );
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos, curation) =
                    make_use_case_with_curation(true);
                repos.insert(repo);
                curation.set_rules_for_repo(repo_id, vec![rule]);
                let _ = uc
                    .ingest_direct(
                        req(repo_id),
                        content_stream(b"package-bytes"),
                        &test_handler(),
                    )
                    .await;
            });
        });
        let entries = snap_block.into_vec();
        assert!(
            entries.iter().any(|(ck, _, _, _)| {
                ck.key().name() == "hort_policy_evaluation_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "decision_point" && l.value() == "curation")
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "result" && l.value() == "block")
            }),
            "block outcome must emit decision_point=curation, result=block"
        );
        assert!(
            entries.iter().any(|(ck, _, _, _)| {
                ck.key().name() == "hort_policy_violations_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "rule" && l.value() == "curation-block")
            }),
            "block outcome must emit rule=curation-block"
        );

        // -- Allow: emits result=pass and NO violations.
        let snap_allow = capture_metrics(|| {
            let repo = pypi_repository();
            let repo_id = repo.id;
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos, _curation) =
                    make_use_case_with_curation(true);
                repos.insert(repo);
                // No rules → CurationOutcome::Allow.
                let _ = uc
                    .ingest_direct(
                        req(repo_id),
                        content_stream(b"package-bytes"),
                        &test_handler(),
                    )
                    .await;
            });
        });
        let entries = snap_allow.into_vec();
        assert!(
            entries.iter().any(|(ck, _, _, _)| {
                ck.key().name() == "hort_policy_evaluation_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "decision_point" && l.value() == "curation")
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "result" && l.value() == "pass")
            }),
            "Allow outcome must emit result=pass"
        );
        assert!(
            !entries.iter().any(|(ck, _, _, _)| {
                ck.key().name() == "hort_policy_violations_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == "decision_point" && l.value() == "curation")
            }),
            "Allow outcome must NOT emit a violations counter"
        );
    }

    #[test]
    fn curation_list_for_repo_failure_propagates_as_app_error() {
        // A lookup failure on the curation port must NOT silently fall
        // through to Allow — that would defeat the gate. The use case
        // wraps the DomainError into AppError::Domain and returns it.
        let repo = pypi_repository();
        let repo_id = repo.id;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos, curation) =
                make_use_case_with_curation(true);
            repos.insert(repo);
            curation.fail_next_list_for_repo(DomainError::Invariant("port blew up".into()));

            let err = uc
                .ingest_direct(
                    req(repo_id),
                    content_stream(b"package-bytes"),
                    &test_handler(),
                )
                .await
                .expect_err("port failure must propagate");

            match err {
                AppError::Domain(DomainError::Invariant(msg)) => {
                    assert!(msg.contains("port blew up"));
                }
                other => panic!("expected propagated Invariant, got {other:?}"),
            }

            // Gate failure short-circuits before storage / lifecycle.
            assert_eq!(storage.put_call_count(), 0);
            assert!(lifecycle.committed_transitions().is_empty());
        });
    }

    // ---------------------------------------------------------------------
    // DirectIngestRequest / VerifiedIngestRequest
    // ---------------------------------------------------------------------

    fn sample_actor() -> ApiActor {
        ApiActor {
            user_id: Uuid::new_v4(),
        }
    }

    #[test]
    fn direct_ingest_request_constructs_without_declared_sha256() {
        let req = DirectIngestRequest {
            repository_id: Uuid::new_v4(),
            coords: sample_coords(),
            content_type: "application/x-gzip".into(),
            actor: sample_actor(),
            legacy_sha1: None,
            legacy_md5: None,
            payload_metadata: serde_json::Value::Null,
        };
        assert_eq!(req.coords.name, "my-package");
        assert!(req.legacy_sha1.is_none());
    }

    #[test]
    fn verified_ingest_request_protocol_native_pattern_matches() {
        let digest: ContentHash =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .parse()
                .unwrap();
        let req = VerifiedIngestRequest::ProtocolNative {
            repository_id: Uuid::new_v4(),
            coords: sample_coords(),
            content_type: "application/octet-stream".into(),
            actor: sample_actor(),
            payload_metadata: serde_json::Value::Null,
            upstream_digest: digest.clone(),
            upstream_published_at: None,
            trust_upstream_publish_time: false,
        };
        match req {
            VerifiedIngestRequest::ProtocolNative {
                upstream_digest, ..
            } => assert_eq!(upstream_digest, digest),
            VerifiedIngestRequest::UpstreamPublished { .. } => {
                panic!("expected ProtocolNative variant")
            }
        }
    }

    #[test]
    fn verified_ingest_request_upstream_published_pattern_matches() {
        use hort_domain::types::checksum::HashAlgorithm;
        let cs = UpstreamPublishedChecksum::new(
            HashAlgorithm::Sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap();
        let req = VerifiedIngestRequest::UpstreamPublished {
            repository_id: Uuid::new_v4(),
            coords: sample_coords(),
            content_type: "application/octet-stream".into(),
            actor: sample_actor(),
            payload_metadata: serde_json::Value::Null,
            upstream_checksum: cs.clone(),
            upstream_published_at: None,
            trust_upstream_publish_time: false,
        };
        match req {
            VerifiedIngestRequest::UpstreamPublished {
                upstream_checksum, ..
            } => {
                assert_eq!(upstream_checksum, cs);
                assert_eq!(upstream_checksum.algorithm(), HashAlgorithm::Sha256);
            }
            VerifiedIngestRequest::ProtocolNative { .. } => {
                panic!("expected UpstreamPublished variant")
            }
        }
    }

    /// Construction with a Sha512 algorithm requires the matching
    /// 128-char hex; mismatched hex length fails at the
    /// UpstreamPublishedChecksum constructor.
    #[test]
    fn upstream_published_with_wrong_length_hex_for_algorithm_is_rejected() {
        // 64-char (sha256-length) hex with sha512 algorithm.
        let err = UpstreamPublishedChecksum::new(
            HashAlgorithm::Sha512,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap_err();
        assert!(matches!(err, DomainError::Validation(_)));
    }

    // ---------------------------------------------------------------------
    // IngestUseCase::ingest_verified
    // ---------------------------------------------------------------------

    use hort_domain::events::StreamCategory;

    fn sha256_of(bytes: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(bytes))
    }

    /// ProtocolNative: hash matches → success. Asserts that
    /// (a) the artifact is minted, (b) ChecksumVerified is emitted on
    /// the artifact stream, (c) put was called once.
    #[test]
    fn ingest_verified_protocol_native_success_emits_checksum_verified() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest should succeed when hashes match");

            assert_eq!(storage.put_call_count(), 1);
            assert_eq!(outcome.artifact.sha256_checksum, upstream_digest);

            // ChecksumVerified appended atomically alongside
            // ArtifactIngested in the same `commit_transition` batch
            // — query the lifecycle mock, not the raw EventStore mock.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let (_artifact, batch, _meta) = &transitions[0];
            assert_eq!(batch.stream_id.category, StreamCategory::Artifact);
            let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ChecksumVerified", "ScanRequested"],
                "ingest batch: ArtifactIngested + ChecksumVerified + ScanRequested \
                 (DefaultPolicy fallback), in order",
            );
        });
    }

    /// `VerifiedIngestRequest.upstream_published_at`
    /// threads onto `Artifact.upstream_published_at` at
    /// `commit_transition`. The field is audit-only for anchor
    /// resolution unless the per-upstream opt-in gates
    /// publish-anchoring on. Coverage:
    /// `ProtocolNative` arm carries `Some(ts)` → minted artifact
    /// reflects it.
    #[test]
    fn ingest_verified_records_upstream_published_at_when_provided() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();
        let published_at: DateTime<Utc> = DateTime::parse_from_rfc3339("2023-05-22T15:12:42Z")
            .unwrap()
            .with_timezone(&Utc);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: Some(published_at),
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest should succeed when hashes match");

            assert_eq!(
                outcome.artifact.upstream_published_at,
                Some(published_at),
                "VerifiedIngestRequest.upstream_published_at \
                 must thread onto Artifact.upstream_published_at"
            );

            // Cross-check the persisted artifact on the lifecycle mock.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let (persisted, _batch, _meta) = &transitions[0];
            assert_eq!(
                persisted.upstream_published_at,
                Some(published_at),
                "the Artifact passed to commit_transition must carry the \
                 upstream-asserted publish timestamp"
            );
        });
    }

    /// `VerifiedIngestRequest.upstream_published_at`
    /// defaulting to `None` (direct uploads, formats that could not
    /// extract a hint, the verified-paths that haven't been taught to
    /// populate it yet) round-trips onto `Artifact.upstream_published_at`
    /// as `None`. The absent-hint path must NOT fail the ingest.
    #[test]
    fn ingest_verified_records_upstream_published_at_none_when_absent() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest should succeed with absent publish hint");

            assert_eq!(outcome.artifact.upstream_published_at, None);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            assert_eq!(transitions[0].0.upstream_published_at, None);
        });
    }

    /// `UpstreamPublished` arm (the SHA-256 variant —
    /// Cargo / PyPI shape) also threads the publish-time hint onto the
    /// minted artifact. Coverage: confirms the field is plumbed
    /// uniformly across BOTH `VerifiedIngestRequest` variants.
    #[test]
    fn ingest_verified_upstream_published_sha256_records_publish_time() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let cs = UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, &hash_hex).unwrap();
        let published_at: DateTime<Utc> = DateTime::parse_from_rfc3339("2021-02-20T15:42:16.891Z")
            .unwrap()
            .with_timezone(&Utc);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum: cs,
                upstream_published_at: Some(published_at),
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("upstream-published sha256 ingest should succeed");

            assert_eq!(outcome.artifact.upstream_published_at, Some(published_at));
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            assert_eq!(transitions[0].0.upstream_published_at, Some(published_at));
        });
    }

    /// Pin that `ArtifactIngested` event payload carries
    /// `upstream_published_at` alongside the projection. The event is
    /// the source of truth for projection rebuild; without this, an
    /// `artifacts`-table rebuild from the event stream would silently
    /// produce `None` for every artifact ingested before the field
    /// landed in the projection. This test pins that the write also
    /// reaches the event payload so the publish-anchoring consumer —
    /// which derives
    /// `quarantine_window_start` from the value — sees the same
    /// number on a rebuild that it saw on the live row.
    #[test]
    fn ingest_verified_records_upstream_published_at_on_event_payload() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();
        let published_at: DateTime<Utc> = DateTime::parse_from_rfc3339("2024-12-31T23:59:59Z")
            .unwrap()
            .with_timezone(&Utc);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: Some(published_at),
                trust_upstream_publish_time: false,
            };

            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest should succeed when hashes match");

            // The commit goes through `commit_transition`, which records
            // the `AppendEvents` batch (containing the `ArtifactIngested`
            // event) alongside the Artifact projection. Walk the recorded
            // transitions for the event payload — this is the bit
            // (the projection bit was already pinned by
            // the pre-existing sibling test on `Artifact.upstream_published_at`).
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let ingested_payloads: Vec<_> = transitions[0]
                .1
                .events
                .iter()
                .filter_map(|e| match &e.event {
                    DomainEvent::ArtifactIngested(p) => Some(p.upstream_published_at),
                    _ => None,
                })
                .collect();
            assert_eq!(
                ingested_payloads.len(),
                1,
                "expected exactly one ArtifactIngested in the committed batch"
            );
            assert_eq!(
                ingested_payloads[0],
                Some(published_at),
                "ArtifactIngested.upstream_published_at must mirror \
                 Artifact.upstream_published_at so projection-rebuild stays \
                 bit-identical to the live row (required because publish-anchoring \
                 makes the value load-bearing for release authority)"
            );
        });
    }

    /// Same as above but for the `None` case. Pre-existing events
    /// deserialise via `#[serde(default)]` → `None`; this test pins
    /// that newer events also carry `None` cleanly when no upstream
    /// hint is available (direct uploads, format handlers that don't
    /// surface one).
    #[test]
    fn ingest_verified_records_upstream_published_at_none_on_event_payload() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest should succeed with absent publish hint");

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let ingested_payloads: Vec<_> = transitions[0]
                .1
                .events
                .iter()
                .filter_map(|e| match &e.event {
                    DomainEvent::ArtifactIngested(p) => Some(p.upstream_published_at),
                    _ => None,
                })
                .collect();
            assert_eq!(ingested_payloads.len(), 1);
            assert_eq!(
                ingested_payloads[0], None,
                "absent hint must round-trip as None on the event payload"
            );
        });
    }

    /// Backward-compat: a pre-existing `ArtifactIngested` event
    /// JSON (without the `upstream_published_at` key) must deserialise
    /// as `None` via `#[serde(default)]`. This pins the forward-compat
    /// contract: an existing event store doesn't need a rewrite when
    /// this field lands, and a projection rebuild over pre-fix events
    /// produces `Artifact.upstream_published_at = None` — matching the
    /// state of those same artifacts' `artifacts` rows (which were
    /// likewise `NULL` before the column existed).
    #[test]
    fn artifact_ingested_pre_fix_json_deserialises_with_none_publish_time() {
        // JSON shape that pre-dates the upstream_published_at field —
        // every persisted ArtifactIngested before this commit looked
        // exactly like this.
        let pre_fix_json = r#"{
            "artifact_id": "00000000-0000-0000-0000-000000000000",
            "repository_id": "00000000-0000-0000-0000-000000000000",
            "name": "pkg",
            "version": "1.0.0",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "size_bytes": 1,
            "source": "Direct",
            "metadata": null,
            "metadata_blob": null
        }"#;
        let event: ArtifactIngested =
            serde_json::from_str(pre_fix_json).expect("pre-fix JSON must still deserialise");
        assert_eq!(
            event.upstream_published_at, None,
            "#[serde(default)] on a new event field must produce None \
             for pre-fix persisted events — otherwise an existing event store \
             would need a rewrite, which is not on the table"
        );
    }

    // ---------------------------------------------------------------------
    // opt-in-gated publish-anchored quarantine window
    //
    // Pins: the per-upstream opt-in + `min` future-skew clamp, and "store
    // the
    // anchor, never the deadline". Six
    // acceptance tests. The fixture is `make_scan_gated_use_case` (no pre-seeded
    // permissive policy) so the `DefaultPolicy`-24h fire actually runs and
    // produces an `ArtifactQuarantined` event for the assertions to walk.
    // ---------------------------------------------------------------------

    /// Opt-in `true` + recent `Some(upstream_published_at)`
    /// (1h before ingest). The resolved anchor is the upstream publish time
    /// (the `min` clamp picks the smaller value; the upstream value is the
    /// smaller, so it wins). The persisted `ArtifactQuarantined` event must
    /// carry the publish-time anchor — that's what the sweep fast-path reads.
    #[test]
    fn ingest_opted_in_recent_upstream_publish_uses_publish_anchor() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);

            let before = Utc::now();
            let upstream_ts = before - chrono::Duration::hours(1);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest,
                upstream_published_at: Some(upstream_ts),
                trust_upstream_publish_time: true,
            };

            let artifact = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest must succeed")
                .artifact;

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("publish-anchored quarantine must set quarantine_window_start");
            assert_eq!(
                anchor, upstream_ts,
                "anchor must be the upstream publish timestamp (1h before ingest) — the `min` clamp \
                 picks the smaller value; the upstream value is smaller, so it wins"
            );

            // Walk the persisted ArtifactQuarantined event — this is the
            // value the sweep fast-path reads; projection
            // identity follows from the event payload.
            let transitions = lifecycle.committed_transitions();
            let quarantine_batch = transitions
                .iter()
                .find(|(_a, batch, _meta)| {
                    batch
                        .events
                        .iter()
                        .any(|e| matches!(e.event, DomainEvent::ArtifactQuarantined(_)))
                })
                .expect("a quarantine transition must have been committed");
            let q_event = quarantine_batch
                .1
                .events
                .iter()
                .find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                q_event.quarantine_window_start, upstream_ts,
                "ArtifactQuarantined event must carry the publish-time anchor — \
                 projection rebuild from the event stream must produce the same \
                 quarantine_window_start as the live row"
            );
        });
    }

    /// Opt-in `true` + `Some(upstream_published_at)` set
    /// 90 days in the past. The anchor is the upstream publish time (90
    /// days ago). The computed deadline (anchor + 24h default duration)
    /// would already be elapsed — but this path only stores the anchor; the
    /// deadline-elapsed effect (early release / fast-path) is the sweep's
    /// territory. This test pins the anchor exclusively.
    #[test]
    fn ingest_opted_in_long_ago_publish_collapses_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);

            let before = Utc::now();
            let upstream_ts = before - chrono::Duration::days(90);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest,
                upstream_published_at: Some(upstream_ts),
                trust_upstream_publish_time: true,
            };

            let artifact = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest must succeed")
                .artifact;

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("publish-anchored quarantine must set quarantine_window_start");
            assert_eq!(
                anchor, upstream_ts,
                "long-ago upstream publish (90 days) is the anchor verbatim — \
                 the anchor is stored here; the deadline-elapsed effect is the sweep's job"
            );

            let transitions = lifecycle.committed_transitions();
            let q_event = transitions
                .iter()
                .flat_map(|(_a, batch, _m)| batch.events.iter())
                .find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                })
                .expect("ArtifactQuarantined must be on the stream");
            assert_eq!(q_event.quarantine_window_start, upstream_ts);
        });
    }

    /// The **future-skew clamp**. Opt-in `true` +
    /// `Some(upstream_published_at)` 1h *after* ingest (physically
    /// impossible but a buggy or malicious upstream might send it). The
    /// `min(upstream, ingested)` clamp picks the smaller value (ingest)
    /// — a buggy upstream cannot extend its own quarantine into the
    /// future via the opt-in. The anchor must be the ingest timestamp.
    #[test]
    fn ingest_opted_in_future_skew_clamped_to_ingested_at() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);

            let before = Utc::now();
            // 1h in the future — physically impossible.
            let upstream_ts = before + chrono::Duration::hours(1);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest,
                upstream_published_at: Some(upstream_ts),
                trust_upstream_publish_time: true,
            };

            let artifact = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest must succeed")
                .artifact;
            let after = Utc::now();

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine must be set");
            // Anchor must be the ingest timestamp (the `min` clamp
            // picked it because the upstream value was larger). The
            // upstream `+1h` value MUST NOT appear anywhere.
            assert!(
                anchor >= before && anchor <= after,
                "future-skew clamp must pick `ingested_at` ({before:?} .. {after:?}), \
                 not the bogus future upstream value ({upstream_ts:?}); got anchor {anchor:?}"
            );
            assert!(
                anchor < upstream_ts,
                "anchor {anchor:?} must be strictly before the bogus upstream value {upstream_ts:?} — \
                 otherwise the clamp didn't fire"
            );

            let transitions = lifecycle.committed_transitions();
            let q_event = transitions
                .iter()
                .flat_map(|(_a, batch, _m)| batch.events.iter())
                .find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                })
                .expect("ArtifactQuarantined must be on the stream");
            assert_eq!(
                q_event.quarantine_window_start, anchor,
                "event payload must carry the clamped anchor, not the bogus upstream value"
            );
        });
    }

    /// Opt-in `true` + `None` upstream. Best-effort:
    /// the opt-in is on but the format adapter couldn't extract a hint
    /// for this artifact (an old release with no upload_time, a
    /// response without `Last-Modified`, etc.). Degrades to the ingest
    /// anchor; **never fails the ingest**.
    #[test]
    fn ingest_opted_in_absent_upstream_ts_uses_ingest_anchor() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);

            let before = Utc::now();

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest,
                upstream_published_at: None,
                trust_upstream_publish_time: true,
            };

            let artifact = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest must succeed — None upstream hint is best-effort")
                .artifact;
            let after = Utc::now();

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine must be set");
            assert!(
                anchor >= before && anchor <= after,
                "absent upstream hint degrades to the ingest anchor ({before:?} .. {after:?}); \
                 got {anchor:?}"
            );

            let transitions = lifecycle.committed_transitions();
            let q_event = transitions
                .iter()
                .flat_map(|(_a, batch, _m)| batch.events.iter())
                .find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                })
                .expect("ArtifactQuarantined must be on the stream");
            assert_eq!(q_event.quarantine_window_start, anchor);
        });
    }

    /// Opt-in `false` + `Some(upstream_published_at)`.
    /// The recording of `upstream_published_at` onto
    /// `Artifact.upstream_published_at` is **unconditional**;
    /// **use** of the value behind `quarantine_window_start` is gated
    /// on the per-upstream opt-in. With the flag off, the anchor MUST
    /// stay at `ingested_at` regardless of the upstream hint.
    #[test]
    fn ingest_not_opted_in_uses_ingest_anchor_regardless() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);

            let before = Utc::now();
            let upstream_ts = before - chrono::Duration::days(30);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest,
                upstream_published_at: Some(upstream_ts),
                trust_upstream_publish_time: false,
            };

            let artifact = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest must succeed")
                .artifact;
            let after = Utc::now();

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine must be set");
            assert!(
                anchor >= before && anchor <= after,
                "anchor must be `ingested_at` ({before:?} .. {after:?}) — \
                 the opt-in is OFF so the upstream value ({upstream_ts:?}) must NOT be used; \
                 got {anchor:?}"
            );

            // Recording vs use — the upstream value still rounds onto
            // `Artifact.upstream_published_at` for audit; only
            // the *anchor consumer* is gated.
            assert_eq!(
                artifact.upstream_published_at,
                Some(upstream_ts),
                "upstream_published_at is recorded unconditionally; \
                 only its consumption as the quarantine anchor is gated by the trust opt-in"
            );

            let transitions = lifecycle.committed_transitions();
            let q_event = transitions
                .iter()
                .flat_map(|(_a, batch, _m)| batch.events.iter())
                .find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                })
                .expect("ArtifactQuarantined must be on the stream");
            assert_eq!(
                q_event.quarantine_window_start, anchor,
                "event payload must carry the ingest anchor"
            );
        });
    }

    /// Direct upload. The `ingest_direct` path passes
    /// `trust_upstream_publish_time = false` unconditionally
    /// (constructed at the `ingest_inner` call site — direct uploads
    /// have no serving `RepositoryUpstreamMapping`). Anchor is the
    /// ingest timestamp; the operator's trust signal does not apply
    /// because pull-through is not in play.
    #[test]
    fn ingest_direct_upload_uses_ingest_anchor() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);

            let before = Utc::now();
            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
                .await
                .expect("direct ingest must succeed")
                .artifact;
            let after = Utc::now();

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine must be set");
            assert!(
                anchor >= before && anchor <= after,
                "direct upload always anchors to `ingested_at` ({before:?} .. {after:?}); \
                 got {anchor:?}"
            );

            let transitions = lifecycle.committed_transitions();
            let q_event = transitions
                .iter()
                .flat_map(|(_a, batch, _m)| batch.events.iter())
                .find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                })
                .expect("ArtifactQuarantined must be on the stream");
            assert_eq!(q_event.quarantine_window_start, anchor);
        });
    }

    // ---------------------------------------------------------------------
    // ADR 0054 — the anchor is the minimum over the applicable age
    // sources, derived live
    //
    // The primary source is hort's own earliest observation of the
    // content (`MIN(created_at)` over the artifact rows sharing the hash,
    // read through `ArtifactRepository::first_seen_for_checksum`). These
    // tests pin the properties the model rests on: that the observation
    // moves the anchor, that BOTH minting paths derive the same anchor
    // from it, that a trusted upstream claim never transits repositories,
    // that a seed-import anchor still wins absolutely, and that missing
    // or unreadable evidence lengthens the window rather than shortening
    // it. The pure composition rules (clamping, tie-breaks, `min`
    // ordering) are pinned exhaustively in
    // `hort_domain::policy::quarantine_anchor`; these are the wiring.
    // ---------------------------------------------------------------------

    /// Seed one PRIOR observation of `sha256_hex` — an artifact row in
    /// some OTHER repository, created at `observed_at`, optionally
    /// carrying the upstream publish time that repository recorded.
    ///
    /// `upstream_published_at` is the load-bearing parameter for the
    /// non-transit test below: it models a repository whose own mapping
    /// had `trust_upstream_publish_time` enabled and which therefore
    /// stored an upstream-asserted (hence attacker-influenceable) value
    /// on its row.
    fn seed_prior_observation(
        artifacts: &MockArtifactRepository,
        sha256_hex: &str,
        observed_at: DateTime<Utc>,
        upstream_published_at: Option<DateTime<Utc>>,
    ) {
        let mut a = sample_artifact(QuarantineStatus::Released);
        a.repository_id = Uuid::new_v4();
        a.path = format!("elsewhere/{}.tar.gz", a.id);
        a.sha256_checksum = sha256_hex.parse().unwrap();
        a.created_at = observed_at;
        a.upstream_published_at = upstream_published_at;
        artifacts.insert(a);
    }

    /// Seed an already-ingested parent in `repo_id` at `status` and
    /// return its id, for use as a `content_references` row's
    /// `source_artifact_id`.
    ///
    /// The descendant carve-out is conditional on inherited trust
    /// (ADR 0007): the window is waived only for a target of which at
    /// least one referencing parent is itself `Released`. So a test about
    /// the waived window has to put a real parent row behind the edge,
    /// and a test about the full window states the parent's status
    /// instead of leaving the row absent.
    ///
    /// The parent carries its own checksum and path so it is neither
    /// age evidence for the descendant nor a path collision with it.
    fn seed_parent(
        artifacts: &MockArtifactRepository,
        repo_id: Uuid,
        status: QuarantineStatus,
    ) -> Uuid {
        let mut parent = sample_artifact(status);
        parent.repository_id = repo_id;
        parent.path = format!("parents/{}/manifest.json", parent.id);
        parent.sha256_checksum = sha256_of(format!("parent-manifest-{}", parent.id).as_bytes())
            .parse()
            .expect("valid sha256 hex");
        let id = parent.id;
        artifacts.insert(parent);
        id
    }

    /// [`seed_parent`] at the one status that grants the carve-out.
    fn seed_released_parent(artifacts: &MockArtifactRepository, repo_id: Uuid) -> Uuid {
        seed_parent(artifacts, repo_id, QuarantineStatus::Released)
    }

    /// Build the ProtocolNative request the tests below ingest through,
    /// varying only the two publish-time knobs.
    fn native_req(
        repo_id: Uuid,
        upstream_digest: ContentHash,
        upstream_published_at: Option<DateTime<Utc>>,
        trust_upstream_publish_time: bool,
    ) -> VerifiedIngestRequest {
        VerifiedIngestRequest::ProtocolNative {
            repository_id: repo_id,
            coords: sample_coords(),
            content_type: "application/octet-stream".into(),
            actor: api_actor(),
            payload_metadata: serde_json::Value::Null,
            upstream_digest,
            upstream_published_at,
            trust_upstream_publish_time,
        }
    }

    /// hort saw these exact bytes 30 days ago in another repository, so
    /// the ecosystem has already had 30 days to look at them: the anchor
    /// is that observation, not this ingest instant. No opt-in is
    /// involved — the evidence is hort's own, and an observation cannot
    /// be backdated the way an upstream claim can.
    #[test]
    fn ingest_anchors_on_horts_own_earlier_observation_of_the_content() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"already-seen-bytes";
        let hash_hex = sha256_of(content);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);

            let observed_at = Utc::now() - chrono::Duration::days(30);
            seed_prior_observation(&artifacts, &hash_hex, observed_at, None);

            let artifact = uc
                .ingest_verified(
                    native_req(repo_id, hash_hex.parse().unwrap(), None, false),
                    &[],
                    content_stream(content),
                    &test_handler(),
                )
                .await
                .expect("verified ingest must succeed")
                .artifact;

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            assert_eq!(
                artifact.quarantine_window_start,
                Some(observed_at),
                "the anchor is hort's own earliest observation of this content"
            );

            // The persisted event carries the same anchor — that is what
            // the release sweep and the scan fast-path actually read.
            let transitions = lifecycle.committed_transitions();
            let q_event = transitions
                .iter()
                .flat_map(|(_a, batch, _m)| batch.events.iter())
                .find_map(|e| match &e.event {
                    DomainEvent::ArtifactQuarantined(q) => Some(q),
                    _ => None,
                })
                .expect("ArtifactQuarantined must be on the stream");
            assert_eq!(q_event.quarantine_window_start, observed_at);
        });
    }

    /// **The second source never transits repositories.**
    ///
    /// Another repository proxying an untrusted mirror recorded an
    /// upstream-asserted publish time five years in the past on its row
    /// for this content — the forged-old-metadata case
    /// `trust_upstream_publish_time` is a per-mapping opt-in to bound in
    /// the first place. That claim must not reach THIS repository's
    /// anchor, whatever this repository's own opt-in says: the anchor
    /// here is hort's own observation of the content, which is 30 days
    /// old, not five years.
    ///
    /// Both settings of this repository's own flag are asserted. With it
    /// off the rule is obvious; with it ON is the sharp case — an
    /// implementation that reached for "any trusted upstream value known
    /// for this hash" instead of "the value THIS request's own mapping
    /// supplied" would pass the off-case and fail here. That collapse is
    /// the ADR 0016 cross-opt-in pattern in the weakening direction: a
    /// repository proxying an untrusted mirror would shorten the window
    /// of one proxying the genuine upstream.
    #[test]
    fn another_repositorys_upstream_claim_never_reaches_this_repositorys_anchor() {
        let content: &[u8] = b"claimed-ancient-bytes";
        let hash_hex = sha256_of(content);

        for own_opt_in in [false, true] {
            let repo = pypi_repository();
            let repo_id = repo.id;

            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, artifacts, _lifecycle, _storage, repos, _policies, _jobs) =
                    make_scan_gated_use_case();
                repos.insert(repo);

                let observed_at = Utc::now() - chrono::Duration::days(30);
                let forged_publish_time = Utc::now() - chrono::Duration::days(365 * 5);
                seed_prior_observation(
                    &artifacts,
                    &hash_hex,
                    observed_at,
                    Some(forged_publish_time),
                );

                let artifact = uc
                    .ingest_verified(
                        // This request supplies NO publish-time hint of
                        // its own — the only such value anywhere in the
                        // instance is the other repository's.
                        native_req(repo_id, hash_hex.parse().unwrap(), None, own_opt_in),
                        &[],
                        content_stream(content),
                        &test_handler(),
                    )
                    .await
                    .expect("verified ingest must succeed")
                    .artifact;

                assert_eq!(
                    artifact.quarantine_window_start,
                    Some(observed_at),
                    "own opt-in = {own_opt_in}: the anchor is hort's own observation, \
                     never another repository's upstream claim"
                );
            });
        }
    }

    /// **Both minting paths derive one anchor.** The leader ingests the
    /// bytes into one repository; a follower registers the very same CAS
    /// content into another. They read the same age evidence through the
    /// same derivation, so they agree — the leader/follower asymmetry
    /// disappears as a property of the model rather than being patched at
    /// each call site.
    #[test]
    fn both_minting_paths_derive_the_same_anchor_for_the_same_content() {
        let leader_repo = pypi_repository();
        let leader_repo_id = leader_repo.id;
        let follower_repo = pypi_repository();
        let follower_repo_id = follower_repo.id;
        let content: &[u8] = b"coalesced-content-bytes";
        let hash_hex = sha256_of(content);
        let hash: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(leader_repo);
            repos.insert(follower_repo);

            let observed_at = Utc::now() - chrono::Duration::days(30);
            seed_prior_observation(&artifacts, &hash_hex, observed_at, None);

            // Leg 1: `ingest_inner`, via the pull-through verified path.
            let leader = uc
                .ingest_verified(
                    native_req(leader_repo_id, hash.clone(), None, false),
                    &[],
                    content_stream(content),
                    &test_handler(),
                )
                .await
                .expect("leader ingest must succeed")
                .artifact;

            // Leg 2: `register_by_hash_inner`, over the CAS content the
            // leader just stored.
            let follower = uc
                .register_existing_cas_blob(recb_req(follower_repo_id, hash), &test_handler())
                .await
                .expect("follower registration must succeed")
                .artifact;

            assert_eq!(
                leader.quarantine_window_start, follower.quarantine_window_start,
                "one content, one anchor — whichever path minted the row"
            );
            assert_eq!(
                follower.quarantine_window_start,
                Some(observed_at),
                "and that anchor is the shared age evidence, not either path's mint instant"
            );
        });
    }

    /// **Seed-import precedence is absolute.** The cutover supplies an
    /// explicit backdated anchor; age evidence five years older exists
    /// for the same content. The explicit anchor stands — a derived
    /// value never overrides it, in either direction.
    #[test]
    fn a_seed_import_anchor_is_never_overridden_by_derived_age_evidence() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _lifecycle, storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            storage.insert_content(hash.clone(), b"seed-bytes".to_vec());
            seed_prior_observation(
                &artifacts,
                hash.as_ref(),
                Utc::now() - chrono::Duration::days(365 * 5),
                None,
            );

            let seed_anchor = Utc::now() - chrono::Duration::seconds(90_000);
            let artifact = uc
                .register_existing_cas_blob(
                    RegisterExistingCasBlobRequest {
                        seed_import_quarantine_anchor: Some(seed_anchor),
                        ..recb_req(repo_id, hash)
                    },
                    &test_handler(),
                )
                .await
                .expect("seed cutover must succeed")
                .artifact;

            assert_eq!(
                artifact.quarantine_window_start,
                Some(seed_anchor),
                "an explicit seed anchor wins absolutely over any derived value"
            );
        });
    }

    /// **A failed age-evidence read lengthens the window, never shortens
    /// it.** The port errors; the derivation falls back on the ingest
    /// instant and holds the content for a full window, even though
    /// evidence of a 30-day-old observation exists and would have
    /// collapsed it. "The read failed" and "hort has no such
    /// observation" resolve identically on purpose — inventing an
    /// earlier instant for content whose age hort cannot vouch for would
    /// shorten a security window on no evidence.
    #[test]
    fn a_failed_age_evidence_read_falls_back_on_the_ingest_instant() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"unreadable-evidence-bytes";
        let hash_hex = sha256_of(content);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _lifecycle, _storage, repos, _policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_prior_observation(
                &artifacts,
                &hash_hex,
                Utc::now() - chrono::Duration::days(30),
                None,
            );
            artifacts.fail_next_first_seen(DomainError::Invariant("db timeout".into()));

            let before = Utc::now();
            let artifact = uc
                .ingest_verified(
                    native_req(repo_id, hash_hex.parse().unwrap(), None, false),
                    &[],
                    content_stream(content),
                    &test_handler(),
                )
                .await
                .expect("an evidence-read failure must never abort the ingest")
                .artifact;
            let after = Utc::now();

            let anchor = artifact
                .quarantine_window_start
                .expect("the artifact still quarantines");
            assert!(
                anchor >= before && anchor <= after,
                "a failed evidence read must anchor on the ingest instant \
                 ({before:?} .. {after:?}) — a FULL window; got {anchor:?}"
            );
        });
    }

    /// **The descendant carve-out composes by `min`, it does not
    /// override.** This artifact is both a referenced-tree descendant
    /// (which alone would set a zero-length window, i.e. an anchor one
    /// full duration back) and content hort observed far earlier still.
    /// The earlier source keeps its earlier deadline: both are "shorten
    /// the window" arguments, so the honest composition is the earliest
    /// deadline any applicable rule would set on its own. An override
    /// model would silently LENGTHEN the window relative to a rule that
    /// already applied.
    #[test]
    fn an_earlier_observation_composes_with_the_descendant_carve_out() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"descendant-and-long-known-bytes";
        let hash_hex = sha256_of(content);
        let target_hash: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                artifacts,
                _lifecycle,
                _storage,
                repos,
                _policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);

            // An already-ingested RELEASED parent references this hash —
            // the carve-out applies.
            content_refs
                .insert(ContentReference {
                    source_artifact_id: seed_released_parent(&artifacts, repo_id),
                    target_content_hash: target_hash,
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            // …and hort saw the content 30 days ago, far earlier than the
            // carve-out's one-duration backdate (the default window is
            // 24h).
            let observed_at = Utc::now() - chrono::Duration::days(30);
            seed_prior_observation(&artifacts, &hash_hex, observed_at, None);

            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .expect("direct ingest must succeed")
                .artifact;

            assert_eq!(
                artifact.quarantine_window_start,
                Some(observed_at),
                "the earliest applicable rule wins; the carve-out does not override it"
            );
        });
    }

    // ---------------------------------------------------------------------
    // Referenced-tree descendant zero-window carve-out
    //
    // A scoped carve-out of ADR 0007, conditional on inherited trust: a
    // `content_references` TARGET of which at least one referencing
    // parent is itself `Released` gets its quarantine anchor backdated so
    // the live-computed deadline (`anchor + duration`) equals
    // `ingested_at` — a zero-length window — while the RELEASE PREDICATE
    // stays completely untouched (still requires the descendant's own
    // `ScanSucceeded`/`ScanWaived` authority; see
    // `record_scan_result_zero_window_descendant_with_findings_still_rejects`
    // in `quarantine_use_case.rs` for the fail-closed-intact proof).
    //
    // The first two tests below are the decision, as the two anchors an
    // operator can observe: released parent → zero window, held parent →
    // full window. The rest pin the surrounding shape — non-target → full
    // window; the `primary_content`/`metadata_blob` self-reference
    // exclusion (the bug a naive "any kind" check would introduce, since
    // every artifact's own ingest writes a self-targeting
    // `primary_content` row); and the lookup-failure fail-safe. Every arm
    // and error direction of the resolver itself is driven in
    // `referenced_descendant.rs`, against the same mocks.
    // ---------------------------------------------------------------------

    /// A `content_references` target (an already-ingested parent
    /// manifest/index references this artifact's hash) gets a
    /// zero-length window: the anchor is backdated so `anchor +
    /// effective_duration == ingested_at`. The artifact is still
    /// `Quarantined` right after ingest — the zero window does NOT
    /// itself release anything (acceptance #4: no timer-only release,
    /// `ingest_direct` never calls a scan).
    #[test]
    fn ingest_direct_referenced_target_gets_zero_length_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"child-manifest-bytes";
        let target_hash: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                artifacts,
                _lifecycle,
                _storage,
                repos,
                _policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);

            // Simulate an already-ingested, already-RELEASED parent (e.g.
            // an OCI index an operator released) referencing this
            // artifact's hash BEFORE this artifact is ingested — exactly
            // the shape the OCI membership-edge writers produce, plus the
            // inherited trust the carve-out is conditional on.
            content_refs
                .insert(ContentReference {
                    source_artifact_id: seed_released_parent(&artifacts, repo_id),
                    target_content_hash: target_hash,
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let before = Utc::now();
            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .unwrap()
                .artifact;
            let after = Utc::now();

            assert_eq!(
                artifact.quarantine_status,
                QuarantineStatus::Quarantined,
                "zero window must NOT itself release the artifact (acceptance #4)"
            );
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine_window_start set for a referenced-tree descendant");
            let duration = chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs());
            let deadline = anchor + duration;
            assert!(
                deadline >= before && deadline <= after,
                "deadline (anchor + duration) {deadline:?} must equal ingested_at \
                 (between {before:?} and {after:?}) — a zero-length window"
            );
        });
    }

    /// The other half of the decision, and the same fixture with one
    /// field changed: the referencing parent is still `Quarantined`, so
    /// there is no trust to inherit and the descendant keeps the FULL
    /// window — anchored at `ingested_at`, not backdated.
    ///
    /// This is the cold-pull shape. An index and its children are minted
    /// seconds apart against the same advisory data, with the index's own
    /// window still running, so the descendant's first-touch scan is not
    /// "fresher than an assessment the operator already trusted" — there
    /// is no such assessment. Pre-amendment this artifact was served by
    /// digest while its own index answered `503`.
    #[test]
    fn ingest_direct_held_parent_keeps_the_full_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"child-manifest-of-a-held-index";
        let target_hash: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                artifacts,
                _lifecycle,
                _storage,
                repos,
                _policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);

            content_refs
                .insert(ContentReference {
                    source_artifact_id: seed_parent(
                        &artifacts,
                        repo_id,
                        QuarantineStatus::Quarantined,
                    ),
                    target_content_hash: target_hash,
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let before = Utc::now();
            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .unwrap()
                .artifact;
            let after = Utc::now();

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine_window_start set under Default policy");
            assert!(
                anchor >= before && anchor <= after,
                "a descendant of a HELD parent must keep the full window — the anchor \
                 must be the ingest timestamp, not backdated by a duration: \
                 {anchor:?} not in [{before:?}, {after:?}]"
            );
        });
    }

    /// The zero-window fire is the one anchor an operator is told about
    /// on its own line, and the line has to name the condition that
    /// produced it: `anchor_source = "referenced_descendant"` with a
    /// message saying a RELEASED referencing parent's trust was
    /// inherited. Without this the only operator-visible account of the
    /// carve-out is a message describing the pre-amendment rule.
    #[test]
    fn ingest_direct_zero_window_logs_the_inherited_trust_condition() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"logged-descendant-bytes";
        let target_hash: ContentHash = sha256_of(content).parse().unwrap();

        let (_, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime");
            rt.block_on(async {
                let (
                    uc,
                    artifacts,
                    _lifecycle,
                    _storage,
                    repos,
                    _policies,
                    _jobs,
                    content_refs,
                    _events,
                ) = make_scan_gated_use_case_with_content_references();
                repos.insert(repo);
                content_refs
                    .insert(ContentReference {
                        source_artifact_id: seed_released_parent(&artifacts, repo_id),
                        target_content_hash: target_hash,
                        kind: "oci_index_member".into(),
                        metadata: serde_json::Value::Null,
                        repository_id: repo_id,
                        recorded_at: Utc::now(),
                    })
                    .await
                    .unwrap();
                uc.ingest_direct(req(repo_id), content_stream(content), &test_handler())
                    .await
                    .unwrap()
                    .artifact
            })
        });

        let lines: Vec<_> = captured
            .iter()
            .filter(|e| {
                e.target.starts_with("hort_app::use_cases::ingest_use_case")
                    && e.fields.get("anchor_source").map(String::as_str)
                        == Some("referenced_descendant")
            })
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "the zero-window fire must be reported exactly once: {captured:#?}"
        );
        assert!(
            lines[0].message().contains("RELEASED"),
            "the line must say the waiver rests on a released referencing parent, \
             not merely on being a target: {:#?}",
            lines[0]
        );
    }

    /// A non-target artifact (no `content_references` row targets its
    /// hash) keeps the full `ingested_at + quarantineDuration` window —
    /// unchanged from pre-Item-2 behaviour (acceptance #2). A row exists
    /// in the mock, but for a DIFFERENT hash — proves the target-check
    /// discriminates by hash, not merely "the table is non-empty".
    #[test]
    fn ingest_direct_non_target_keeps_full_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"standalone-artifact-bytes";
        let other_hash: ContentHash = sha256_of(b"someone-elses-child-manifest").parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                _artifacts,
                _lifecycle,
                _storage,
                repos,
                _policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);

            content_refs
                .insert(ContentReference {
                    source_artifact_id: Uuid::new_v4(),
                    target_content_hash: other_hash,
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let before = Utc::now();
            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .unwrap()
                .artifact;
            let after = Utc::now();

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine_window_start set under Default policy");
            assert!(
                anchor >= before && anchor <= after,
                "non-target anchor must be the ingest timestamp (full window), \
                 not backdated: {anchor:?} not in [{before:?}, {after:?}]"
            );
        });
    }

    /// A hash that carries ONLY `primary_content`/`metadata_blob`
    /// `content_references` rows (the self-referencing refcount kinds,
    /// not an external reference) is NOT treated as a descendant — the
    /// exclusion this implementation depends on to avoid every artifact
    /// matching its OWN `primary_content` row (written earlier in the
    /// same `ingest_inner` call) as if it were referenced by something
    /// else.
    #[test]
    fn ingest_direct_self_reference_kinds_do_not_count_as_target() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"artifact-with-only-refcount-rows";
        let hash: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                _artifacts,
                _lifecycle,
                _storage,
                repos,
                _policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);

            // Pre-seed ONLY the two self-referencing kinds against this
            // artifact's own future hash — simulates a coincidence (or a
            // stale row); neither is "some other already-ingested
            // artifact references me".
            content_refs
                .insert(ContentReference {
                    source_artifact_id: Uuid::new_v4(),
                    target_content_hash: hash.clone(),
                    kind: "primary_content".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();
            content_refs
                .insert(ContentReference {
                    source_artifact_id: Uuid::new_v4(),
                    target_content_hash: hash,
                    kind: "metadata_blob".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let before = Utc::now();
            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .unwrap()
                .artifact;
            let after = Utc::now();

            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine_window_start set under Default policy");
            assert!(
                anchor >= before && anchor <= after,
                "primary_content/metadata_blob rows must NOT count as a target — \
                 anchor must be the ingest timestamp (full window): \
                 {anchor:?} not in [{before:?}, {after:?}]"
            );
        });
    }

    /// A `find_by_target` port error degrades to "not a descendant" —
    /// fail-safe (full window), never fail-open into a zero window from
    /// an infra hiccup. Covers the `Err(e)` branch for `hort-app`'s
    /// 100% coverage requirement.
    #[test]
    fn ingest_direct_target_lookup_failure_degrades_to_full_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"lookup-failure-bytes";

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                _artifacts,
                _lifecycle,
                _storage,
                repos,
                _policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            content_refs.fail_next_find_by_target(DomainError::Invariant(
                "simulated content_references lookup failure (test fixture)".into(),
            ));

            let before = Utc::now();
            let artifact = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .unwrap()
                .artifact;
            let after = Utc::now();

            assert_eq!(artifact.quarantine_status, QuarantineStatus::Quarantined);
            let anchor = artifact
                .quarantine_window_start
                .expect("quarantine_window_start set under Default policy");
            assert!(
                anchor >= before && anchor <= after,
                "a lookup failure must degrade to full window (fail-safe), not zero window: \
                 {anchor:?} not in [{before:?}, {after:?}]"
            );
        });
    }

    /// ProtocolNative: hash mismatch → Conflict, ChecksumMismatch on
    /// repository stream, no artifact row minted, CAS rolled back.
    #[test]
    fn ingest_verified_protocol_native_mismatch_emits_repository_event_and_rolls_back() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"actual content";

        // upstream_digest is NOT the hash of content.
        let upstream_digest: ContentHash =
            "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let err = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect_err("mismatch must fail");

            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "expected Conflict, got {err:?}"
            );

            // No artifact row was minted (mint-after-verify) —
            // commit_transition was never called.
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no commit_transition should run on the mismatch path"
            );

            // Storage rolled back.
            assert_eq!(storage.put_call_count(), 1, "put ran to compute the hash");
            assert_eq!(storage.delete_call_count(), 1, "rollback must delete CAS");

            // ChecksumMismatch on the REPOSITORY stream.
            let batches = events.appended_batches();
            let mismatch_count = batches
                .iter()
                .filter(|b| b.stream_id.category == StreamCategory::Repository)
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ChecksumMismatch(_)))
                .count();
            assert_eq!(
                mismatch_count, 1,
                "exactly one ChecksumMismatch must land on the repository stream"
            );

            // ChecksumVerified must NOT have fired.
            let verified_count = batches
                .iter()
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ChecksumVerified(_)))
                .count();
            assert_eq!(
                verified_count, 0,
                "ChecksumVerified must NOT fire on the mismatch path"
            );
        });
    }

    /// UpstreamPublished(Sha256): same shape as ProtocolNative — the
    /// arms differ only in where the verification target came from.
    #[test]
    fn ingest_verified_upstream_published_sha256_success() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_checksum =
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, hash_hex.clone()).unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("upstream-published sha256 success");

            assert_eq!(storage.put_call_count(), 1);
            assert_eq!(outcome.artifact.sha256_checksum.to_string(), hash_hex);
            // Atomic emission: ChecksumVerified rides in the same
            // commit_transition batch as ArtifactIngested; ScanRequested
            // joins it via the DefaultPolicy fallback (see
            // `docs/architecture/explanation/scanning-pipeline.md`).
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ChecksumVerified", "ScanRequested"],
            );
        });
    }

    /// SHA-512 of `content` (hex-encoded, lowercase). Used by the
    /// SHA-512 verification-path tests below to construct correct
    /// upstream-published checksums and to assert against the
    /// `computed_value` recorded in the emitted events.
    fn sha512_of(content: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha512::digest(content))
    }

    /// UpstreamPublished(Sha512) success: the stream is wrapped in
    /// `Sha512HashingRead` so the use case can finalise the SHA-512
    /// after `storage.put` consumes the boxed reader; the finalised
    /// hex must match the upstream value, the artifact row must be
    /// minted, and `ArtifactIngested + ChecksumVerified` must land in
    /// the same `commit_transition` batch on the artifact stream
    /// (ADR 0006 atomic emission rule).
    #[test]
    fn ingest_verified_upstream_published_sha512_success() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let sha512_hex = sha512_of(content);
        let sha256_hex = sha256_of(content);
        let upstream_checksum =
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, sha512_hex.clone()).unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("sha512 success path");

            // Storage saw the bytes once.
            assert_eq!(storage.put_call_count(), 1);
            assert_eq!(storage.delete_call_count(), 0);

            // CAS hash on the row is the SHA-256 — the
            // CAS key remains SHA-256, SHA-512 is verification-only.
            assert_eq!(outcome.artifact.sha256_checksum.to_string(), sha256_hex);

            // Artifact row was minted — the repo can find it by id.
            let row = artifacts.find_by_id(outcome.artifact.id).await.unwrap();
            assert_eq!(row.id, outcome.artifact.id);

            // Atomic emission: ArtifactIngested + ChecksumVerified land
            // in the same `commit_transition` batch on the artifact
            // stream. The SHA-512 path must mirror the SHA-256 path
            // exactly here — that is the audit invariant.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let (_artifact, batch, _meta) = &transitions[0];
            assert_eq!(batch.stream_id.category, StreamCategory::Artifact);
            let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ChecksumVerified", "ScanRequested"],
                "ArtifactIngested + ChecksumVerified + ScanRequested (DefaultPolicy \
                 fallback) must land in the same batch",
            );

            // ChecksumVerified carries the algorithm + finalised hex.
            let verified = batch
                .events
                .iter()
                .find_map(|e| match &e.event {
                    DomainEvent::ChecksumVerified(v) => Some(v.clone()),
                    _ => None,
                })
                .expect("ChecksumVerified must be present");
            assert_eq!(verified.algorithm, HashAlgorithm::Sha512);
            assert_eq!(verified.upstream_value, sha512_hex);
            assert_eq!(verified.computed_value, sha512_hex);
            assert_eq!(verified.artifact_id, outcome.artifact.id);
        });
    }

    /// Lowercase-hex SHA-1 of `content`. Mirrors `sha512_of` for the
    /// SHA-1 transfer-verification *floor* tests (ADR 0033) — used to
    /// construct correct upstream-published checksums and to assert the
    /// `computed_value` recorded in the emitted events.
    fn sha1_of(content: &[u8]) -> String {
        use sha1::Digest;
        hex::encode(sha1::Sha1::digest(content))
    }

    /// UpstreamPublished(**Sha1**) success — the SHA-1 transfer floor
    /// (ADR 0033, Maven `.sha1` sidecar). The stream is wrapped in
    /// `Sha1HashingRead` so the use case can finalise the SHA-1 after
    /// `storage.put` consumes the boxed reader; the finalised hex must
    /// match the upstream value, the artifact row must be minted, and
    /// `ArtifactIngested + ChecksumVerified` must land in the same
    /// `commit_transition` batch on the artifact stream (ADR 0006 atomic
    /// emission rule). **Crucially the CAS key stays SHA-256** — SHA-1 is
    /// transfer-verification only, never a content-address.
    #[test]
    fn ingest_verified_upstream_published_sha1_success() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let sha1_hex = sha1_of(content);
        let sha256_hex = sha256_of(content);
        let upstream_checksum =
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha1, sha1_hex.clone()).unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("sha1 floor success path");

            // Storage saw the bytes once; no rollback.
            assert_eq!(storage.put_call_count(), 1);
            assert_eq!(storage.delete_call_count(), 0);

            // The CAS hash on the row is the SHA-256 of the bytes — the
            // CAS key remains SHA-256, SHA-1 is verification-only. This is
            // the load-bearing assertion: the floor never becomes a
            // content-address.
            assert_eq!(outcome.artifact.sha256_checksum.to_string(), sha256_hex);
            assert_ne!(
                outcome.artifact.sha256_checksum.to_string(),
                sha1_hex,
                "CAS key must never be the SHA-1 floor value"
            );

            // Artifact row was minted — the repo can find it by id.
            let row = artifacts.find_by_id(outcome.artifact.id).await.unwrap();
            assert_eq!(row.id, outcome.artifact.id);

            // Atomic emission: ArtifactIngested + ChecksumVerified land in
            // the same `commit_transition` batch on the artifact stream.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let (_artifact, batch, _meta) = &transitions[0];
            assert_eq!(batch.stream_id.category, StreamCategory::Artifact);
            let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ChecksumVerified", "ScanRequested"],
                "ArtifactIngested + ChecksumVerified + ScanRequested (DefaultPolicy \
                 fallback) must land in the same batch",
            );

            // ChecksumVerified carries the SHA-1 algorithm + finalised hex.
            let verified = batch
                .events
                .iter()
                .find_map(|e| match &e.event {
                    DomainEvent::ChecksumVerified(v) => Some(v.clone()),
                    _ => None,
                })
                .expect("ChecksumVerified must be present");
            assert_eq!(verified.algorithm, HashAlgorithm::Sha1);
            assert_eq!(verified.upstream_value, sha1_hex);
            assert_eq!(
                verified.computed_value, sha1_hex,
                "computed_value records the finalised SHA-1, not the CAS SHA-256"
            );
            assert_eq!(verified.artifact_id, outcome.artifact.id);
        });
    }

    /// UpstreamPublished(**Sha1**) mismatch — the finalised SHA-1
    /// disagrees with the upstream-published hex. `Conflict` must surface,
    /// no artifact row may be minted (mint-after-verify), `ChecksumMismatch`
    /// must land on the **repository** stream, the CAS blob must be rolled
    /// back via `storage.delete`, and `ChecksumVerified` must NOT fire.
    /// Mirrors the SHA-512 mismatch test.
    #[test]
    fn ingest_verified_upstream_published_sha1_mismatch_emits_repository_event_and_rolls_back() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"actual content";

        // 40 hex chars of zero — structurally valid, but definitely not
        // the SHA-1 of `content`.
        let bad_sha1_hex = "0".repeat(40);
        let upstream_checksum =
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha1, bad_sha1_hex.clone()).unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let err = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect_err("sha1 floor mismatch must fail");

            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "expected Conflict, got {err:?}"
            );

            // No artifact row was minted (mint-after-verify).
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no commit_transition must run on the sha1 mismatch path"
            );

            // Storage put ran (to compute the SHA-256 CAS hash and feed
            // bytes through the SHA-1 hasher), then was rolled back.
            assert_eq!(storage.put_call_count(), 1, "put ran to compute hashes");
            assert_eq!(
                storage.delete_call_count(),
                1,
                "rollback must delete the CAS blob"
            );

            // `ChecksumMismatch` lands on the REPOSITORY stream — no
            // artifact stream because no row was minted.
            let batches = events.appended_batches();
            let mismatch_events: Vec<_> = batches
                .iter()
                .filter(|b| b.stream_id.category == StreamCategory::Repository)
                .flat_map(|b| b.events.iter())
                .filter_map(|e| match &e.event {
                    DomainEvent::ChecksumMismatch(m) => Some(m.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                mismatch_events.len(),
                1,
                "exactly one ChecksumMismatch must land on the repository stream"
            );
            let mm = &mismatch_events[0];
            assert_eq!(mm.algorithm, HashAlgorithm::Sha1);
            assert_eq!(mm.upstream_value, bad_sha1_hex);
            assert_eq!(mm.computed_value, sha1_of(content));
            assert_eq!(mm.repository_id, repo_id);
            assert_eq!(mm.format, "pypi");

            // ChecksumVerified must NOT fire on the mismatch path.
            let verified_count = batches
                .iter()
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ChecksumVerified(_)))
                .count();
            assert_eq!(
                verified_count, 0,
                "ChecksumVerified must NOT fire on the mismatch path"
            );

            // No artifact row exists — `list_by_repository` returns an
            // empty page (mint-after-verify).
            let page = artifacts
                .list_by_repository(
                    repo_id,
                    hort_domain::types::PageRequest {
                        offset: 0,
                        limit: 100,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                page.total, 0,
                "no artifact row may be present after mismatch"
            );
        });
    }
    // ---- A dedup hit may claim only the comparisons it ran (ADR 0006) ----
    //
    // The post-put dedup short-circuit in `put_and_check_post_dedup`
    // returns `ingest_inner`'s success tuple BEFORE the
    // upstream-published comparison arms run, and
    // `ingest_with_verification` then ticks
    // `hort_upstream_checksum_total{result=verified}` on that success.
    // On the npm-SRI / Maven-floor arms (`declared_sha256: None`, a
    // SHA-512 / SHA-1 digest handle on the `VerificationContext`) nothing
    // had been compared for THIS request: the bytes in CAS were verified
    // against whatever digest the FIRST ingest declared. ADR 0006 has no
    // "already verified once, by someone else" clause, so the comparison
    // runs on the dedup path too. It is free there — `storage.put` has
    // already drained the hashing wrapper, so `finalize()` reads a digest
    // that is already computed and no blob is re-read.

    /// A second ingest at the same path declaring an upstream SHA-512
    /// that does NOT match the stored bytes must be refused — the dedup
    /// hit cannot inherit the first ingest's verification. The blob is
    /// NOT rolled back: the existing row references it, so
    /// `rollback_unreferenced_cas`'s `find_by_checksum` guard holds and
    /// deleting would corrupt the row that is serving those bytes.
    #[test]
    fn dedup_hit_refuses_mismatched_upstream_sha512() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let bad_sha512_hex = "0".repeat(128);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            // First ingest plants the row and the bytes at this path.
            let first = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .expect("first ingest must succeed")
                .artifact;

            let upstream_checksum =
                UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, bad_sha512_hex.clone())
                    .unwrap();
            let verified_req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let err = uc
                .ingest_verified(verified_req, &[], content_stream(content), &test_handler())
                .await
                .expect_err(
                    "a dedup hit whose declared upstream SHA-512 disagrees with the \
                     stored bytes must be refused, not reported as verified",
                );
            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "expected Conflict, got {err:?}"
            );

            // The refusal is audited on the repository stream, exactly as
            // a fresh-ingest mismatch is.
            let batches = events.appended_batches();
            let mismatch_events: Vec<_> = batches
                .iter()
                .filter(|b| b.stream_id.category == StreamCategory::Repository)
                .flat_map(|b| b.events.iter())
                .filter_map(|e| match &e.event {
                    DomainEvent::ChecksumMismatch(m) => Some(m.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                mismatch_events.len(),
                1,
                "exactly one ChecksumMismatch must land on the repository stream"
            );
            let mm = &mismatch_events[0];
            assert_eq!(mm.algorithm, HashAlgorithm::Sha512);
            assert_eq!(mm.upstream_value, bad_sha512_hex);
            assert_eq!(
                mm.computed_value,
                sha512_of(content),
                "computed_value is the digest of the bytes that actually flowed, \
                 recovered from the hashing wrapper `storage.put` drained"
            );

            // The existing row survives: a dedup-path refusal must never
            // delete the blob the live row is serving.
            assert_eq!(
                storage.delete_call_count(),
                0,
                "the blob is referenced by the existing row — rollback must be skipped"
            );
            let row = artifacts
                .find_by_id(first.id)
                .await
                .expect("the existing artifact row must survive the refusal");
            assert_eq!(row.sha256_checksum, first.sha256_checksum);
        });
    }

    /// A second ingest at the same path declaring an upstream SHA-512
    /// that DOES match the stored bytes still dedups — and does so
    /// without re-reading the blob. `storage.get` is never called: the
    /// digest the comparison needs was computed while `storage.put`
    /// drained the request's own stream, so closing the gap costs one
    /// `finalize()` and no CAS read.
    #[test]
    fn dedup_hit_accepts_matching_upstream_sha512_without_reading_the_blob() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let sha512_hex = sha512_of(content);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let first = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .expect("first ingest must succeed")
                .artifact;
            let gets_after_first = storage.get_call_count();

            let upstream_checksum =
                UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, sha512_hex.clone()).unwrap();
            let verified_req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let second = uc
                .ingest_verified(verified_req, &[], content_stream(content), &test_handler())
                .await
                .expect("a dedup hit whose upstream SHA-512 agrees must succeed")
                .artifact;

            assert_eq!(
                second.id, first.id,
                "the dedup hit must still return the existing row"
            );
            assert_eq!(
                storage.get_call_count(),
                gets_after_first,
                "the comparison must not re-read the blob — the digest was already \
                 computed by the hashing wrapper that `storage.put` drained"
            );
        });
    }

    /// A second ingest declaring NO upstream digest keeps today's
    /// behaviour: the comparison arms are inert, the dedup hit returns
    /// the existing row, and no CAS read is added. This is the
    /// assertion that stops the fix quietly taxing every dedup hit.
    #[test]
    fn dedup_hit_without_an_upstream_digest_stays_free() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let first = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .expect("first ingest must succeed")
                .artifact;
            let gets_after_first = storage.get_call_count();
            let deletes_after_first = storage.delete_call_count();

            let second = uc
                .ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .expect("an unverified dedup hit must keep succeeding")
                .artifact;

            assert_eq!(second.id, first.id);
            assert_eq!(
                storage.get_call_count(),
                gets_after_first,
                "a dedup hit with nothing to compare must add no CAS read"
            );
            assert_eq!(
                storage.delete_call_count(),
                deletes_after_first,
                "a dedup hit with nothing to compare must roll nothing back"
            );
        });
    }
    /// The SHA-1 floor sibling (ADR 0033, Maven `.sha1` sidecar): a
    /// second ingest at the same path declaring an upstream SHA-1 that
    /// does NOT match the stored bytes is refused too. The floor is the
    /// weaker digest, which is exactly why a dedup hit must not be
    /// allowed to skip it — a format that cannot verify cannot proxy, and
    /// "someone else verified these bytes once" is not a verification of
    /// what THIS request declared.
    #[test]
    fn dedup_hit_refuses_mismatched_upstream_sha1() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let bad_sha1_hex = "0".repeat(40);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            uc.ingest_direct(req(repo_id), content_stream(content), &test_handler())
                .await
                .expect("first ingest must succeed");

            let upstream_checksum =
                UpstreamPublishedChecksum::new(HashAlgorithm::Sha1, bad_sha1_hex.clone()).unwrap();
            let verified_req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let err = uc
                .ingest_verified(verified_req, &[], content_stream(content), &test_handler())
                .await
                .expect_err("a dedup hit with a mismatched SHA-1 floor must be refused");
            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "expected Conflict, got {err:?}"
            );

            let batches = events.appended_batches();
            let mismatch: Vec<_> = batches
                .iter()
                .filter(|b| b.stream_id.category == StreamCategory::Repository)
                .flat_map(|b| b.events.iter())
                .filter_map(|e| match &e.event {
                    DomainEvent::ChecksumMismatch(m) => Some(m.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(mismatch.len(), 1);
            assert_eq!(mismatch[0].algorithm, HashAlgorithm::Sha1);
            assert_eq!(mismatch[0].computed_value, sha1_of(content));
            assert_eq!(
                storage.delete_call_count(),
                0,
                "the blob is referenced by the existing row — rollback must be skipped"
            );
        });
    }

    /// The declared-SHA-256 short-circuit stays free: a `ProtocolNative`
    /// dedup hit returns the existing row without a `storage.put` at all.
    /// Closing the upstream-digest gap must not cost this path the
    /// zero-I/O property it exists for — the digest it declared IS the
    /// CAS hash, and the dedup decision compared it against the stored
    /// row's own CAS hash.
    #[test]
    fn protocol_native_dedup_hit_still_short_circuits_before_put() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);
            let existing = insert_existing_artifact(&artifacts, repo_id, &hash_hex);

            let verified_req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(verified_req, &[], content_stream(content), &test_handler())
                .await
                .expect("a declared-hash dedup hit must succeed");

            assert_eq!(outcome.artifact.id, existing.id);
            assert_eq!(
                storage.put_call_count(),
                0,
                "the declared-hash short-circuit must stay free of storage I/O"
            );
            assert_eq!(storage.get_call_count(), 0, "and free of CAS reads");
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "a dedup hit mints nothing"
            );
        });
    }

    /// The pre-`storage.put` short-circuit is declined — not taken and
    /// not compared — while a handle-bearing upstream digest is still
    /// uncompared. No production caller pairs `declared_sha256` with a
    /// SHA-512 / SHA-1 handle today (the three `VerificationContext`
    /// construction sites make them mutually exclusive), so this drives
    /// `find_existing_and_check_declared_dedup` directly: the guard is
    /// what keeps a future caller that pairs them from inheriting a
    /// silent skip.
    ///
    /// Declining is the only sound answer here. Taking the short-circuit
    /// would report a verification nothing performed; running the
    /// comparison would finalise a handle that has seen zero bytes and
    /// refuse a legitimate ingest against the digest of the empty input.
    #[test]
    fn declared_hash_dedup_declines_while_an_upstream_digest_is_uncompared() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let declared: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);
            let existing = insert_existing_artifact(&artifacts, repo_id, &hash_hex);

            // A digest handle in exactly the state a pre-put dedup
            // decision finds it in: constructed, boxed nowhere, fed
            // nothing.
            let wrapper = Sha512HashingRead::new(tokio::io::empty());
            let verification = VerificationContext {
                algorithm: HashAlgorithm::Sha512,
                upstream_value: sha512_of(content),
                sha512_handle: Some(wrapper.digest_handle()),
                sha1_handle: None,
            };

            let flow = uc
                .find_existing_and_check_declared_dedup(
                    repo_id,
                    &sample_coords(),
                    Some(&declared),
                    Some(&verification),
                    "repo-key",
                )
                .await;
            // `InnerIngestError` carries no `Debug`, so match rather
            // than `expect`. An error here is the OTHER failure mode this
            // guard exists to prevent: the comparison ran against a
            // handle that has absorbed no bytes — i.e. against the digest
            // of the EMPTY input — and refused a legitimate ingest.
            let Ok(flow) = flow else {
                panic!(
                    "declining must not be an error: a refusal here means the upstream \
                     comparison ran against the digest of the empty input and rejected \
                     an ingest whose bytes were never read"
                )
            };

            match flow {
                ControlFlow::Continue(carried) => assert_eq!(
                    carried
                        .expect("the existing row is carried into the normal path")
                        .id,
                    existing.id,
                    "the declined hit must hand the existing row forward so the \
                     post-put comparison still sees it"
                ),
                ControlFlow::Break(_) => panic!(
                    "the short-circuit must be declined while an upstream digest is \
                     uncompared — this is the success that would claim a verification \
                     nothing performed"
                ),
            }
            assert_eq!(
                storage.put_call_count(),
                0,
                "declining is a decision, not I/O — the caller does the put"
            );
        });
    }

    /// Control for the test above: with the SAME existing row and the
    /// SAME declared hash, a `VerificationContext` carrying no handle
    /// (the SHA-256 arms, whose digest the dedup decision already
    /// compared) DOES take the short-circuit. Without this the guard
    /// above could be satisfied by declining everything, and the
    /// zero-I/O dedup path would be gone.
    #[test]
    fn declared_hash_dedup_takes_the_short_circuit_when_nothing_is_left_to_compare() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let declared: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
            repos.insert(repo);
            let existing = insert_existing_artifact(&artifacts, repo_id, &hash_hex);

            let verification = VerificationContext {
                algorithm: HashAlgorithm::Sha256,
                upstream_value: hash_hex.clone(),
                sha512_handle: None,
                sha1_handle: None,
            };

            let flow = uc
                .find_existing_and_check_declared_dedup(
                    repo_id,
                    &sample_coords(),
                    Some(&declared),
                    Some(&verification),
                    "repo-key",
                )
                .await;
            let Ok(flow) = flow else {
                panic!("the lookup must succeed")
            };

            match flow {
                ControlFlow::Break((artifact, was_duplicate, repo_key, _)) => {
                    assert_eq!(artifact.id, existing.id);
                    assert!(was_duplicate);
                    assert_eq!(repo_key, "repo-key");
                }
                ControlFlow::Continue(_) => panic!(
                    "a SHA-256-arm dedup hit has nothing left to compare and must keep \
                     its zero-I/O short-circuit"
                ),
            }
        });
    }

    /// UpstreamPublished(Sha512) mismatch: the finalised SHA-512
    /// disagrees with the upstream-published hex — `Conflict` must
    /// surface, no artifact row may be minted (mint-after-verify),
    /// `ChecksumMismatch` must land on the **repository** stream
    /// (`StreamId::repository(repo_id)`), the CAS blob must be rolled
    /// back via `storage.delete`, and `ChecksumVerified` must NOT fire.
    #[test]
    fn ingest_verified_upstream_published_sha512_mismatch_emits_repository_event_and_rolls_back() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"actual content";

        // 128 hex chars of zero — definitely not the SHA-512 of
        // `content`, but a structurally valid value the constructor
        // accepts.
        let bad_sha512_hex = "0".repeat(128);
        let upstream_checksum =
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, bad_sha512_hex.clone()).unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::UpstreamPublished {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_checksum,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let err = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect_err("sha512 mismatch must fail");

            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "expected Conflict, got {err:?}"
            );

            // No artifact row was minted — `commit_transition` was
            // never called (mint-after-verify).
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no commit_transition must run on the sha512 mismatch path"
            );

            // Storage put ran (to compute the SHA-256 CAS hash and
            // feed bytes through the SHA-512 hasher), then was rolled
            // back via delete.
            assert_eq!(storage.put_call_count(), 1, "put ran to compute hashes");
            assert_eq!(
                storage.delete_call_count(),
                1,
                "rollback must delete the CAS blob"
            );

            // `ChecksumMismatch` lands on the REPOSITORY stream — there
            // is no artifact stream because no row was minted.
            let batches = events.appended_batches();
            let mismatch_events: Vec<_> = batches
                .iter()
                .filter(|b| b.stream_id.category == StreamCategory::Repository)
                .flat_map(|b| b.events.iter())
                .filter_map(|e| match &e.event {
                    DomainEvent::ChecksumMismatch(m) => Some(m.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                mismatch_events.len(),
                1,
                "exactly one ChecksumMismatch must land on the repository stream"
            );
            let mm = &mismatch_events[0];
            assert_eq!(mm.algorithm, HashAlgorithm::Sha512);
            assert_eq!(mm.upstream_value, bad_sha512_hex);
            assert_eq!(mm.computed_value, sha512_of(content));
            assert_eq!(mm.repository_id, repo_id);
            assert_eq!(mm.format, "pypi");

            // ChecksumVerified must NOT fire on the mismatch path.
            let verified_count = batches
                .iter()
                .flat_map(|b| b.events.iter())
                .filter(|e| matches!(e.event, DomainEvent::ChecksumVerified(_)))
                .count();
            assert_eq!(
                verified_count, 0,
                "ChecksumVerified must NOT fire on the mismatch path"
            );

            // No artifact row exists — `list_by_repository` returns
            // an empty page (no row was ever minted, mint-after-verify).
            // Stronger than `find_by_id` on a random UUID because it
            // proves the absence universally rather than for one id.
            let page = artifacts
                .list_by_repository(
                    repo_id,
                    hort_domain::types::PageRequest {
                        offset: 0,
                        limit: 100,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                page.total, 0,
                "no artifact row may be present after mismatch"
            );
        });
    }

    /// Regression test: `ChecksumMismatch` audit
    /// emission is gated by the typed `InnerIngestError::VerificationMismatch`
    /// variant, NOT by substring-matching `computed=` against the
    /// inner `Conflict` message. The previous discriminator at the
    /// `ingest_with_verification` outer match was
    /// `if msg.contains("computed=")`, which would have silently
    /// disabled audit emission for an entire arm if a future refactor
    /// reworded the inner Conflict message — the wire response and
    /// the `hort_upstream_checksum_total{result=mismatch}` metric would
    /// still fire, but the audit trail would silently break.
    ///
    /// This test pins the audit invariant on the typed variant by
    /// driving a SHA-256 verification mismatch through the public
    /// `ingest_verified` path with a tampered upstream digest, and
    /// asserting:
    ///
    /// 1. Exactly one `ChecksumMismatch` lands on the repository stream
    ///    (no artifact stream — mint-after-verify).
    /// 2. `algorithm = Sha256` — the typed field, not parsed from any
    ///    string.
    /// 3. `computed_value` equals the actual computed SHA-256 of the
    ///    bytes (the field carries the value directly, no parsing).
    /// 4. `upstream_value` equals the declared digest the caller
    ///    supplied.
    ///
    /// Because the assertions read the typed fields and never the
    /// `Display` of the surfaced `AppError`, the test would still pass
    /// after any reword of the inner Conflict message — that is the
    /// post-refactor invariant the test pins.
    #[test]
    fn verified_ingest_emits_mismatch_event_via_typed_variant_not_message_substring() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"actual content";

        // 64 hex chars of zero — a structurally valid SHA-256 that is
        // definitely not the SHA-256 of `content`. ProtocolNative
        // takes a `ContentHash` (parsed from hex), so any well-formed
        // hex of the right length works.
        let bad_digest: ContentHash =
            "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap();
        let bad_digest_hex = bad_digest.to_string();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, events, lifecycle, storage, repos) = make_use_case();
            repos.insert(repo);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: bad_digest,
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let err = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect_err("sha256 verification mismatch must fail");

            // Surface preserved: the original
            // `AppError::Domain(Conflict(...))` from `ingest_inner`
            // came back unchanged. We DO NOT inspect the `Display`
            // string here — the typed-variant invariant is precisely
            // that the audit emission below cannot depend on it.
            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "expected Conflict, got {err:?}"
            );

            // Mint-after-verify: no artifact row, no commit_transition.
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no commit_transition must run on the sha256 mismatch path"
            );

            // Storage put ran once and was rolled back via delete.
            assert_eq!(storage.put_call_count(), 1);
            assert_eq!(storage.delete_call_count(), 1);

            // Exactly one ChecksumMismatch on the repository stream.
            let batches = events.appended_batches();
            let mismatch_events: Vec<_> = batches
                .iter()
                .filter(|b| b.stream_id.category == StreamCategory::Repository)
                .flat_map(|b| b.events.iter())
                .filter_map(|e| match &e.event {
                    DomainEvent::ChecksumMismatch(m) => Some(m.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                mismatch_events.len(),
                1,
                "exactly one ChecksumMismatch must land on the repository stream"
            );
            let mm = &mismatch_events[0];

            // The typed-variant invariants:
            //
            //   - `algorithm` is the typed `HashAlgorithm` field — not
            //     parsed out of any string.
            //   - `computed_value` equals the actual computed SHA-256
            //     of `content` — carried as a typed field, not
            //     extracted via a `computed=` substring search.
            //   - `upstream_value` equals the caller-declared digest.
            //
            // None of these reads depend on the `Display` of the
            // returned `AppError`. A future reword of the inner
            // `Conflict` message would not affect any of them.
            assert_eq!(mm.algorithm, HashAlgorithm::Sha256);
            assert_eq!(mm.computed_value, sha256_of(content));
            assert_eq!(mm.upstream_value, bad_digest_hex);
            assert_eq!(mm.repository_id, repo_id);
            assert_eq!(mm.format, "pypi");
        });
    }

    /// `hort_upstream_checksum_total{format,result=verified}` ticks once
    /// on the SHA-512 success path. Mirrors the SHA-256 emission test
    /// so the metric invariant covers both algorithms.
    #[test]
    fn ingest_verified_sha512_emits_upstream_checksum_metric_on_verified() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let sha512_hex = sha512_of(content);

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);
                let upstream_checksum =
                    UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, sha512_hex).unwrap();
                let req = VerifiedIngestRequest::UpstreamPublished {
                    repository_id: repo_id,
                    coords: sample_coords(),
                    content_type: "application/octet-stream".into(),
                    actor: api_actor(),
                    payload_metadata: serde_json::Value::Null,
                    upstream_checksum,
                    upstream_published_at: None,

                    trust_upstream_publish_time: false,
                };
                uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                    .await
                    .expect("sha512 success");
            });
        });
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_upstream_checksum_total",
            &[("format", "pypi"), ("result", "verified")],
            1,
        );
    }

    /// `hort_upstream_checksum_total{format,result=mismatch}` ticks once
    /// on the SHA-512 mismatch path.
    #[test]
    fn ingest_verified_sha512_emits_upstream_checksum_metric_on_mismatch() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let bad_sha512_hex = "0".repeat(128);

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);
                let upstream_checksum =
                    UpstreamPublishedChecksum::new(HashAlgorithm::Sha512, bad_sha512_hex).unwrap();
                let req = VerifiedIngestRequest::UpstreamPublished {
                    repository_id: repo_id,
                    coords: sample_coords(),
                    content_type: "application/octet-stream".into(),
                    actor: api_actor(),
                    payload_metadata: serde_json::Value::Null,
                    upstream_checksum,
                    upstream_published_at: None,

                    trust_upstream_publish_time: false,
                };
                let _ = uc
                    .ingest_verified(req, &[], content_stream(b"actual content"), &test_handler())
                    .await;
            });
        });
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_upstream_checksum_total",
            &[("format", "pypi"), ("result", "mismatch")],
            1,
        );
    }

    /// hort_upstream_checksum_total emits exactly once per arm with the
    /// catalog-canonical labels.
    #[test]
    fn ingest_verified_emits_upstream_checksum_metric() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"hello world";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);
                let req = VerifiedIngestRequest::ProtocolNative {
                    repository_id: repo_id,
                    coords: sample_coords(),
                    content_type: "application/octet-stream".into(),
                    actor: api_actor(),
                    payload_metadata: serde_json::Value::Null,
                    upstream_digest,
                    upstream_published_at: None,

                    trust_upstream_publish_time: false,
                };
                uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                    .await
                    .expect("verified");
            });
        });
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_upstream_checksum_total",
            &[("format", "pypi"), ("result", "verified")],
            1,
        );
    }

    #[test]
    fn ingest_verified_mismatch_emits_upstream_checksum_metric() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let bad_digest: ContentHash =
            "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _artifacts, _events, _lifecycle, _storage, repos) = make_use_case();
                repos.insert(repo);
                let req = VerifiedIngestRequest::ProtocolNative {
                    repository_id: repo_id,
                    coords: sample_coords(),
                    content_type: "application/octet-stream".into(),
                    actor: api_actor(),
                    payload_metadata: serde_json::Value::Null,
                    upstream_digest: bad_digest,
                    upstream_published_at: None,

                    trust_upstream_publish_time: false,
                };
                let _ = uc
                    .ingest_verified(req, &[], content_stream(b"actual content"), &test_handler())
                    .await;
            });
        });
        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_upstream_checksum_total",
            &[("format", "pypi"), ("result", "mismatch")],
            1,
        );
    }

    /// Audit invariant (ADR 0006): the `repository:<repo_id>`
    /// stream is a long-lived aggregate that accumulates
    /// `ChecksumMismatch` audit events forever. The workspace-wide
    /// `STREAM_EVENT_CAP` (200) is calibrated for *artifact* streams
    /// (finite lifecycle, ~5–10 events); capping the audit stream would
    /// silently drop mismatch events past the cap — exactly when an
    /// audit trail matters most (sustained tampering = many events).
    ///
    /// Issue #88 revised the mechanism entirely: `append_repository_event`
    /// no longer calls `read_unpaired_append_version` (whose capped forward-scan
    /// is only correct for a *bounded* stream) at all — it appends at
    /// `ExpectedVersion::Any` with bounded conflict-retry. This test
    /// drives `STREAM_EVENT_CAP + 50` consecutive `ChecksumMismatch`
    /// appends and asserts every one succeeds AND that zero `read_stream`
    /// calls ever happen — the strongest possible pin against the
    /// capped-read staleness bug recurring on this stream (a real,
    /// repository stream past the cap would have made later appends fail
    /// `Conflict` under the old mechanism, since
    /// that mechanism's version-number read was a truncated,
    /// increasingly-stale scan-from-start — see the mod.rs doc on
    /// `read_unpaired_append_version` for the full mechanism).
    #[tokio::test]
    async fn repository_audit_stream_accepts_more_than_stream_event_cap_events() {
        use crate::use_cases::STREAM_EVENT_CAP;

        let repo = pypi_repository();
        let repo_id = repo.id;
        let (uc, _artifacts, events, _lifecycle, _storage, repos) = make_use_case();
        repos.insert(repo);

        let total = STREAM_EVENT_CAP + 50;
        for _ in 0..total {
            let evt = ChecksumMismatch {
                repository_id: repo_id,
                coords: sample_coords(),
                format: "pypi".into(),
                algorithm: HashAlgorithm::Sha256,
                upstream_value: "deadbeef".into(),
                computed_value: "cafef00d".into(),
            };
            uc.append_repository_event(
                repo_id,
                DomainEvent::ChecksumMismatch(evt),
                Actor::Api(api_actor()),
            )
            .await
            .expect("audit-stream append must succeed arbitrarily far past STREAM_EVENT_CAP");
        }

        // All `total` appends landed on the Repository stream and all
        // are ChecksumMismatch — the audit invariant.
        let appended = events.appended_batches();
        let mismatches = appended
            .iter()
            .filter(|b| b.stream_id.category == StreamCategory::Repository)
            .flat_map(|b| b.events.iter())
            .filter(|e| matches!(e.event, DomainEvent::ChecksumMismatch(_)))
            .count() as u64;
        assert_eq!(
            mismatches, total,
            "expected all {total} ChecksumMismatch appends to land, unbounded"
        );

        // Issue #88's actual regression pin: no client-side
        // expected-version read ever happens on this path anymore, so
        // there is no capped scan left to go stale.
        assert_eq!(
            events.read_stream_call_count(),
            0,
            "append_repository_event must never call read_stream"
        );
    }

    /// Issue #88: a single conflict on the repository-stream append is
    /// absorbed transparently by the bounded retry.
    #[tokio::test(start_paused = true)]
    async fn append_repository_event_retries_once_on_conflict() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let (uc, _artifacts, events, _lifecycle, _storage, repos) = make_use_case();
        repos.insert(repo);
        events.fail_next_append(DomainError::Conflict(
            "stream repository concurrent append at position 0".into(),
        ));

        let evt = ChecksumMismatch {
            repository_id: repo_id,
            coords: sample_coords(),
            format: "pypi".into(),
            algorithm: HashAlgorithm::Sha256,
            upstream_value: "deadbeef".into(),
            computed_value: "cafef00d".into(),
        };
        uc.append_repository_event(
            repo_id,
            DomainEvent::ChecksumMismatch(evt),
            Actor::Api(api_actor()),
        )
        .await
        .expect("a single conflict must be absorbed by the retry loop");

        assert_eq!(
            events.appended_batches().len(),
            1,
            "the winning append must land exactly once, not twice"
        );
        assert_eq!(events.read_stream_call_count(), 0);
    }

    /// Issue #88: pathological contention exhausts the retry budget; the
    /// final `Conflict` propagates as `AppError::Domain(Conflict)` — no
    /// `Contended` special-case exists on this path (unlike the SA-mint's
    /// #62 federation mapping), matching today's plain error-propagation
    /// shape.
    #[tokio::test(start_paused = true)]
    async fn append_repository_event_exhausted_retry_returns_conflict_error() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let (uc, _artifacts, events, _lifecycle, _storage, repos) = make_use_case();
        repos.insert(repo);
        events.fail_all_appends(DomainError::Conflict(
            "stream repository concurrent append at position 0".into(),
        ));

        let evt = ChecksumMismatch {
            repository_id: repo_id,
            coords: sample_coords(),
            format: "pypi".into(),
            algorithm: HashAlgorithm::Sha256,
            upstream_value: "deadbeef".into(),
            computed_value: "cafef00d".into(),
        };
        let err = uc
            .append_repository_event(
                repo_id,
                DomainEvent::ChecksumMismatch(evt),
                Actor::Api(api_actor()),
            )
            .await
            .expect_err("every attempt conflicting must exhaust the retry budget");
        assert!(
            matches!(err, AppError::Domain(DomainError::Conflict(_))),
            "got {err:?}"
        );
        assert!(events.appended_batches().is_empty());
    }

    // ----- Ingest-time scan auto-enqueue ---------------------------------

    /// Build a minimal active `ScanPolicyProjection` with `PolicyScope::Global`.
    /// Mirrors `scan_orchestration_tests::seed_global_policy` — reproduced
    /// inline because importing across the test-module boundary is
    /// awkward and the body is small.
    fn global_scan_policy() -> ScanPolicyProjection {
        use hort_domain::entities::scan_policy::{
            NegligibleAction, ProvenanceMode, ScanEnforcement, SeverityThreshold,
        };
        use hort_domain::events::PolicyScope;
        ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: format!("scan-gated-ingest-test-{}", Uuid::new_v4()),
            scope: PolicyScope::Global,
            severity_threshold: SeverityThreshold::High,
            quarantine_duration_secs: 24 * 3600,
            require_approval: false,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
            provenance_backends: vec!["cosign".to_string()],
            provenance_identities: Vec::new(),
            max_artifact_age_secs: None,
            license_policy: serde_json::Value::Null,
            archived: false,
            scan_backends: vec!["osv".to_string()],
            rescan_interval_hours: 24,
            negligible_action: NegligibleAction::Ignore,
            enforcement: ScanEnforcement::Reject,
            stream_version: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// Build an `IngestUseCase` wired with an explicit
    /// `MockPolicyProjectionRepository` + `MockJobsRepository` so the
    /// caller can seed an active `ScanPolicy` and assert post-ingest
    /// enqueue calls. Returns the assertion surfaces (`lifecycle` for
    /// committed-events introspection + `policy` + `jobs` for direct
    /// access). Self-contained — does not delegate to the shared
    /// `make_use_case` helpers because none of them expose the policy
    /// + jobs Arcs back to the caller.
    #[allow(clippy::type_complexity)]
    fn make_scan_gated_use_case() -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
    ) {
        let (
            uc,
            artifacts,
            lifecycle,
            storage,
            repos,
            policy_projections,
            jobs,
            _content_references,
            _events,
        ) = make_scan_gated_use_case_with_content_references();
        (
            uc,
            artifacts,
            lifecycle,
            storage,
            repos,
            policy_projections,
            jobs,
        )
    }

    /// Same wiring as [`make_scan_gated_use_case`], but also returns the
    /// `MockContentReferenceIndex` handle so #46 Item 2 tests can
    /// pre-seed a `content_references` row (simulating an
    /// already-ingested parent manifest/index) before calling
    /// `ingest_verified` / `ingest_direct` on the descendant artifact.
    #[allow(clippy::type_complexity)]
    fn make_scan_gated_use_case_with_content_references() -> (
        IngestUseCase,
        Arc<MockArtifactRepository>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
        Arc<MockContentReferenceIndex>,
        Arc<MockEventStore>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            curation_rules,
            group_use_case,
            true,
            HashMap::new(),
            0,
            content_references.clone(),
            policy_projections.clone(),
            jobs.clone(),
            provenance_capable_formats(),
        );
        (
            uc,
            artifacts,
            lifecycle,
            storage,
            repos,
            policy_projections,
            jobs,
            content_references,
            events,
        )
    }

    #[test]
    fn ingest_verified_with_active_scan_policy_emits_scan_requested_and_enqueues_job() {
        // Happy path: a global ScanPolicy is active → ingest_verified
        // appends `ScanRequested` to the same commit batch as
        // `ArtifactIngested` + `ChecksumVerified` AND calls
        // `JobsRepository::enqueue_scan` with `trigger_source="ingest"`.
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"vulnerable payload";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, policy_projections, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            // Seed a global ScanPolicy. The ingest path's policy
            // resolver picks this up via `list_active`.
            policy_projections.insert(global_scan_policy());

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: sample_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            let outcome = uc
                .ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("ingest must succeed with valid upstream digest");

            // Structural invariant (issue #90): ScanRequested AND the
            // policy-driven ArtifactQuarantined (the seeded
            // `global_scan_policy()` carries `quarantine_duration_secs =
            // 24 * 3600`, strict mode) land in the SAME
            // `commit_transition_with_enqueues` append as ArtifactIngested
            // + ChecksumVerified — ONE atomic transition, not two. A scan
            // job enqueued by this commit can therefore never observe an
            // anchor-less snapshot of the artifact it was enqueued for.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "single transition: ingest + scan-request + quarantine all land atomically"
            );
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(
                kinds,
                vec![
                    "ArtifactIngested",
                    "ChecksumVerified",
                    "ScanRequested",
                    "ArtifactQuarantined",
                ],
                "single-transition event order: Ingested, ChecksumVerified, ScanRequested, \
                 Quarantined",
            );

            // The scan job is enqueued ATOMICALLY with the transition (no
            // longer a separate jobs-mock call), carrying the right shape.
            // `repository_id`/`content_hash` are taken from the committed
            // artifact, so they cannot drift from the enqueue.
            let scans = lifecycle.scan_enqueues();
            assert_eq!(scans.len(), 1, "exactly one scan enqueue");
            assert_eq!(scans[0].0, outcome.artifact.id);
            assert_eq!(scans[0].1, "pypi");
            assert_eq!(scans[0].3, "ingest");
        });
    }

    /// quarantineDuration-0 permissive mode.
    ///
    /// When a matched `ScanPolicy` carries `quarantine_duration_secs ==
    /// 0`, the artifact ingests downloadable (stays at
    /// `QuarantineStatus::None`) and the scan job is still enqueued.
    /// Bad findings later transition `None → Rejected` via the relaxed
    /// `Artifact::reject_from_scan`. The vulnerability-scan smoke
    /// configures this mode explicitly (`quarantineDuration: 0s` on the
    /// test ScanPolicy) so the released-transition path doesn't depend
    /// on a real wall-clock wait.
    #[test]
    fn ingest_verified_with_policy_quarantine_duration_zero_skips_quarantine_transition() {
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"vulnerable payload";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, policy_projections, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            // Permissive policy: scanBackends set, but no quarantine hold.
            let mut permissive = global_scan_policy();
            permissive.quarantine_duration_secs = 0;
            policy_projections.insert(permissive);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: sample_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("ingest must succeed under permissive policy");

            // Only one commit — no policy-driven quarantine event.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "permissive mode: ingest commits once; no ArtifactQuarantined event"
            );
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ChecksumVerified", "ScanRequested"],
                "ingest batch shape unchanged — only the quarantine batch is skipped",
            );

            // The scan job is still enqueued — permissive mode opts out
            // of the hold, NOT out of scanning.
            assert_eq!(lifecycle.scan_enqueues().len(), 1);
        });
    }

    #[test]
    fn ingest_verified_without_active_scan_policy_enqueues_default_scan() {
        // With NO operator ScanPolicy the hardcoded `DefaultPolicy`
        // applies on TWO axes (ADR 0007):
        //
        //   1. Scan-backend list: `["trivy"]` → ingest appends
        //      `ScanRequested` (scanner = "default") and enqueues a
        //      `kind='scan'` job.
        //   2. Quarantine duration: `86_400` (24h) → ingest commits a
        //      follow-on `ArtifactQuarantined` event —
        //      out-of-the-box deployments are quarantine-by-default.
        //
        // An earlier shape of this test asserted "DefaultPolicy has no
        // quarantine hold" → exactly 1 commit with no quarantine. A later
        // shape asserted 2 commits (ingest commit + quarantine commit).
        // Issue #90 folds the quarantine transition into the ingest
        // commit — the assertion now mirrors the single-transition shape
        // plus the `scanner="default"` attribution.
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"clean payload";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, _policy_projections, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            // Intentionally NO policy_projections.insert(...) — the
            // Default policy fires on both axes.

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: sample_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("ingest must succeed");

            // Default-policy fire: ONE transition (issue #90) carrying
            // both the scan-request and the policy-driven
            // `ArtifactQuarantined`.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "no operator policy: DefaultPolicy fires within the single ingest transition",
            );
            let (_a, batch, _meta) = &transitions[0];
            let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
            assert_eq!(
                kinds,
                vec![
                    "ArtifactIngested",
                    "ChecksumVerified",
                    "ScanRequested",
                    "ArtifactQuarantined",
                ],
                "ScanRequested + the DefaultPolicy quarantine both land atomically with ingest",
            );
            let scanner = batch
                .events
                .iter()
                .find_map(|e| match &e.event {
                    DomainEvent::ScanRequested(sr) => Some(sr.scanner.clone()),
                    _ => None,
                })
                .expect("ScanRequested present");
            assert_eq!(
                scanner, "default",
                "scanner attribution is \"default\" when DefaultPolicy fired",
            );

            let scans = lifecycle.scan_enqueues();
            assert_eq!(
                scans.len(),
                1,
                "scan enqueue must run under the DefaultPolicy fallback",
            );
            assert_eq!(scans[0].3, "ingest");
        });
    }

    #[test]
    fn ingest_verified_with_empty_scan_backends_policy_skips_scan() {
        // A matched operator policy with `scan_backends: []` is an
        // explicit scanning waiver: no `ScanRequested`, no enqueue.
        // Distinct from "no policy" (which falls back to DefaultPolicy).
        let repo = pypi_repository();
        let repo_id = repo.id;
        let content: &[u8] = b"clean payload";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, _storage, repos, policy_projections, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            // Waiver policy: scanning explicitly disabled, no hold.
            let mut waived = global_scan_policy();
            waived.scan_backends = vec![];
            waived.quarantine_duration_secs = 0;
            policy_projections.insert(waived);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: sample_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };

            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("ingest must succeed");

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            let (_a, batch, _meta) = &transitions[0];
            let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ChecksumVerified"],
                "scan_backends:[] is an explicit waiver — no ScanRequested",
            );
            assert!(
                lifecycle.scan_enqueues().is_empty(),
                "enqueue_scan must NOT run when the policy waives scanning",
            );
        });
    }

    // =====================================================================
    // Cascade enqueue post-hook (see
    // `docs/architecture/explanation/prefetch-pipeline.md`)
    // =====================================================================
    //
    // The post-`commit_transition` hook in `ingest_inner` enqueues a
    // root `prefetch-dependencies` job per ingested artifact when
    // `repo.prefetch_policy.triggers` contains `TransitiveDeps`. The
    // tests below pin both directions of the gate: trigger present →
    // exactly one enqueue with the right shape; trigger absent → no
    // enqueue (the inert default).

    fn repo_with_transitive_deps_trigger() -> Repository {
        let mut repo = pypi_repository();
        repo.prefetch_policy = hort_domain::entities::repository::PrefetchPolicy {
            enabled: true,
            triggers: vec![hort_domain::entities::repository::PrefetchTrigger::TransitiveDeps],
            depth: 3,
            transitive_depth: 5,
            max_age_days: None,
            // Production default (ADR 0016).
            max_descendants: hort_domain::entities::repository::PrefetchPolicy::default()
                .max_descendants,
        };
        repo
    }

    #[test]
    fn item_12b_cascade_hook_enqueues_prefetch_dependencies_on_transitive_deps_trigger() {
        let repo = repo_with_transitive_deps_trigger();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            // Permissive policy so the ingest's quarantine step
            // doesn't trip the test fixture's mock.
            seed_permissive_global_policy(&policy_projections);

            uc.ingest_direct(
                req(repo_id),
                content_stream(b"x"),
                &test_handler_carrying_dependency_specs(),
            )
            .await
            .expect("ingest");

            let enqueue_calls = jobs.enqueue_calls();
            let cascade_calls: Vec<_> = enqueue_calls
                .iter()
                .filter(|(kind, _, _)| kind == "prefetch-dependencies")
                .collect();
            assert_eq!(
                cascade_calls.len(),
                1,
                "exactly one cascade enqueue per ingest \
                 when TransitiveDeps trigger is configured; got {enqueue_calls:?}"
            );
            // Params shape: {artifact_id, current_depth: 0}.
            let (_kind, params, actor_id) = cascade_calls[0];
            assert!(
                params.get("artifact_id").and_then(|v| v.as_str()).is_some(),
                "params must carry artifact_id; got {params:?}"
            );
            assert_eq!(params["current_depth"], 0);
            assert!(actor_id.is_none(), "cascade hook is system-driven");
            // The band, through the table rather than as a number. The
            // cascade root carries `'ingest'` because an ingest caused
            // it, and the table files it with the cascade's own children
            // anyway: nobody waits on a warm-up walk, and one root per
            // artifact is a flood that would otherwise preempt the
            // operator work it drains behind.
            assert_eq!(
                jobs.enqueue_trigger_sources(),
                vec![INGEST_TRIGGER_SOURCE.to_string()],
            );
            assert_eq!(
                jobs.enqueue_priorities(),
                vec![queue_priority(
                    PREFETCH_DEPENDENCIES_KIND,
                    INGEST_TRIGGER_SOURCE
                )],
                "the cascade root must enqueue at the ordinal the table decides for its pair"
            );
            assert!(
                jobs.enqueue_priorities()[0] < scan_queue_priority(INGEST_TRIGGER_SOURCE),
                "it must not outrank the ingest-time gates the same push is waiting on"
            );
        });
    }

    #[test]
    fn item_12b_cascade_hook_silent_when_transitive_deps_trigger_absent() {
        // Default `PrefetchPolicy` has no triggers → no cascade enqueue.
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_permissive_global_policy(&policy_projections);

            uc.ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
                .await
                .expect("ingest");

            let cascade_calls: Vec<_> = jobs
                .enqueue_calls()
                .into_iter()
                .filter(|(kind, _, _)| kind == "prefetch-dependencies")
                .collect();
            assert_eq!(
                cascade_calls.len(),
                0,
                "cascade enqueue MUST be silent when the \
                 TransitiveDeps trigger is absent (the default policy)"
            );
        });
    }

    #[test]
    fn cascade_seed_hook_suppressed_for_cascade_internal_verified_ingest() {
        // A `prefetch` leaf-ingest that is CASCADE-INTERNAL
        // (trigger_source "prefetch") marks `cascade_internal: true` in its
        // payload_metadata. The artifact it ingests is already covered by
        // its parent walk's depth-carrying child `prefetch-dependencies`
        // row, so the per-ingest *seed* hook must NOT fire a second,
        // depth-0 walk — that double-walk (and the depth reset to 0 it
        // causes) is exactly what defeats the transitive_depth /
        // max_descendants caps. Verified path only (the seed hook is
        // suppressed via the `cascade_internal` flag derived in
        // `ingest_with_verification`).
        let repo = repo_with_transitive_deps_trigger();
        let repo_id = repo.id;
        let content: &[u8] = b"x";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_permissive_global_policy(&policy_projections);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                payload_metadata: serde_json::json!({ "cascade_internal": true }),
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };
            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("verified ingest");

            let cascade_calls: Vec<_> = jobs
                .enqueue_calls()
                .into_iter()
                .filter(|(kind, _, _)| kind == "prefetch-dependencies")
                .collect();
            assert!(
                cascade_calls.is_empty(),
                "a cascade-internal leaf-ingest must NOT fire the per-ingest seed hook \
                 (its parent's child row already walks it); got {cascade_calls:?}",
            );
        });
    }

    #[test]
    fn cascade_seed_hook_fires_for_non_cascade_internal_verified_ingest() {
        // Regression guard: a verified ingest WITHOUT `cascade_internal`
        // (a client pull, or a self-service ROOT leaf with trigger_source
        // "self_service") is a SEED — the per-ingest hook fires the
        // depth-0 cascade exactly as before. Suppression must be opt-in,
        // never the default.
        let repo = repo_with_transitive_deps_trigger();
        let repo_id = repo.id;
        let content: &[u8] = b"x";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_permissive_global_policy(&policy_projections);

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/octet-stream".into(),
                actor: api_actor(),
                // No `cascade_internal` key → seed (default).
                payload_metadata: serde_json::Value::Null,
                upstream_digest: upstream_digest.clone(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };
            uc.ingest_verified(
                req,
                &[],
                content_stream(content),
                &test_handler_carrying_dependency_specs(),
            )
            .await
            .expect("verified ingest");

            let cascade_calls: Vec<_> = jobs
                .enqueue_calls()
                .into_iter()
                .filter(|(kind, _, _)| kind == "prefetch-dependencies")
                .collect();
            assert_eq!(
                cascade_calls.len(),
                1,
                "a non-cascade-internal verified ingest seeds the cascade (depth 0)",
            );
            assert_eq!(cascade_calls[0].1["current_depth"], 0);
        });
    }

    /// The second producer of the cascade root: `register_by_hash`'s
    /// own hook (the OCI cross-repository mount and the pull-dedup
    /// followers), which mirrors `ingest_inner`'s.
    ///
    /// Asserted here because the two hooks are separate code paths that
    /// each call the table for themselves, and the thing worth pinning
    /// is that they agree — a root minted over content already in CAS
    /// is the same warm-up walk nobody waits on as a root spawned by a
    /// push, and it stamps the same pair.
    #[test]
    fn cascade_hook_on_register_by_hash_enqueues_the_root_in_the_bulk_band() {
        let repo = repo_with_transitive_deps_trigger();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_permissive_global_policy(&policy_projections);
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            uc.register_by_hash(
                req_legacy(repo_id),
                hash,
                None,
                &test_handler_carrying_dependency_specs(),
            )
            .await
            .expect("register_by_hash must succeed");

            let cascade_calls: Vec<_> = jobs
                .enqueue_calls()
                .into_iter()
                .filter(|(kind, _, _)| kind == PREFETCH_DEPENDENCIES_KIND)
                .collect();
            assert_eq!(
                cascade_calls.len(),
                1,
                "the register_by_hash hook fires one depth-0 root when the TransitiveDeps \
                 trigger is configured"
            );
            assert_eq!(cascade_calls[0].1["current_depth"], 0);
            assert!(
                cascade_calls[0].2.is_none(),
                "the hook is system-driven (no actor_id)"
            );

            // Same pair, and the band through the table — not a number.
            assert_eq!(
                jobs.enqueue_trigger_sources(),
                vec![INGEST_TRIGGER_SOURCE.to_string()],
            );
            assert_eq!(
                jobs.enqueue_priorities(),
                vec![queue_priority(
                    PREFETCH_DEPENDENCIES_KIND,
                    INGEST_TRIGGER_SOURCE
                )],
                "both cascade producers must enqueue at the ordinal the table decides"
            );
            assert!(
                jobs.enqueue_priorities()[0] < scan_queue_priority(REGISTER_BY_HASH_TRIGGER_SOURCE),
                "a mount's warm-up walk must not outrank the gates the mount itself is \
                 waiting on"
            );
        });
    }

    // =====================================================================
    // Cascade-seed gate: the artifact has to BE the dependency document
    // =====================================================================
    //
    // The trigger is the repository's opt-in; it says the operator wants
    // dependency closures warmed. It does not say that THIS artifact
    // declares any. A Maven repository holds far more jars than poms,
    // and a root `prefetch-dependencies` job over a jar can only fail —
    // the extractor reads the POM's own bytes and reports `Err` for
    // anything whose root element is not `<project>`. So the enqueue
    // asks the format first, through
    // `VersionDiscovery::path_carries_dependency_specs`.
    //
    // `hort-app` cannot name `MavenFormatHandler` (the dependency
    // direction forbids `hort-formats` here), so these tests stand a
    // `StubFormatHandler` in its place with the same answer shape —
    // `.pom` admitted, everything else refused. The real handler's own
    // answers are pinned in `hort-formats`
    // (`maven::tests::path_carries_dependency_specs_*` and the
    // cross-format `version_discovery_participation` guard).

    /// A maven-shaped stub: the POM is the dependency document, nothing
    /// else a coordinate's directory holds is.
    fn maven_shaped_handler() -> StubFormatHandler {
        StubFormatHandler::new("maven")
            .with_dependency_document_suffixes(vec![".pom"])
            .with_max_bytes(10 * 1024 * 1024)
    }

    /// A Maven repository carrying the `TransitiveDeps` trigger — the
    /// configuration the defect was reported on. The format is Maven
    /// rather than inherited from `pypi_repository` so the skip
    /// counter's `format` label reads the way an operator would see it.
    fn maven_repo_with_transitive_deps_trigger() -> Repository {
        let mut repo = repo_with_transitive_deps_trigger();
        repo.format = RepositoryFormat::Maven;
        repo
    }

    /// Maven-format coords at `path` — the one input the gate reads,
    /// with the format matching the repository above (ingest refuses a
    /// coords/repository format mismatch before it reaches the hook).
    fn maven_coords_at(path: &str) -> ArtifactCoords {
        ArtifactCoords {
            path: path.into(),
            format: RepositoryFormat::Maven,
            ..sample_coords()
        }
    }

    fn req_at_path(repo_id: Uuid, path: &str) -> DirectIngestRequest {
        DirectIngestRequest {
            coords: maven_coords_at(path),
            ..req(repo_id)
        }
    }

    fn cascade_enqueues(jobs: &MockJobsRepository) -> usize {
        jobs.enqueue_calls()
            .iter()
            .filter(|(kind, _, _)| kind == PREFETCH_DEPENDENCIES_KIND)
            .count()
    }

    /// The reported defect, in one test: a `.jar` ingest on a repository
    /// with the `TransitiveDeps` trigger seeds NO cascade root, and the
    /// skip is counted rather than logged.
    #[test]
    fn cascade_seed_refused_for_an_artifact_that_is_not_the_dependency_document() {
        let repo = maven_repo_with_transitive_deps_trigger();
        let repo_id = repo.id;
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();

        let jobs = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                        make_scan_gated_use_case();
                    repos.insert(repo);
                    seed_permissive_global_policy(&policy_projections);

                    uc.ingest_direct(
                        req_at_path(repo_id, "com/example/lib/1.0.0/lib-1.0.0.jar"),
                        content_stream(b"PK\x03\x04 not a pom"),
                        &maven_shaped_handler(),
                    )
                    .await
                    .expect("the ingest itself must still succeed");
                    jobs
                })
        });

        let enqueue_calls = jobs.enqueue_calls();
        assert_eq!(
            cascade_enqueues(&jobs),
            0,
            "a jar declares no dependencies, so there is nothing for a \
             prefetch-dependencies walk to read and no job may be enqueued; \
             got {enqueue_calls:?}"
        );

        // Counted on the format axis, so an operator who enabled the
        // trigger and sees no cascade can tell "nothing was warmable"
        // from "the hook is broken".
        let snap = snapshotter.snapshot().into_vec();
        let skipped = snap
            .iter()
            .find(|(ck, _, _, _)| {
                ck.kind() == MetricKind::Counter
                    && ck.key().name() == "hort_prefetch_cascade_seed_skipped_total"
                    && ck
                        .key()
                        .labels()
                        .any(|l| l.key() == labels::FORMAT && l.value() == "maven")
            })
            .expect("hort_prefetch_cascade_seed_skipped_total{format=maven} must fire");
        let value = &skipped.3;
        assert!(
            matches!(value, DebugValue::Counter(1)),
            "the refusal is counted exactly once per refused artifact; got {value:?}"
        );
    }

    /// The other direction, same coordinate: the `.pom` IS the document,
    /// so it seeds exactly one root — and the skip counter stays silent,
    /// which is what separates "gated correctly" from "gated always".
    #[test]
    fn cascade_seed_fires_for_the_pom_of_the_same_coordinate() {
        let repo = maven_repo_with_transitive_deps_trigger();
        let repo_id = repo.id;
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();

        let jobs = metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                        make_scan_gated_use_case();
                    repos.insert(repo);
                    seed_permissive_global_policy(&policy_projections);

                    uc.ingest_direct(
                        req_at_path(repo_id, "com/example/lib/1.0.0/lib-1.0.0.pom"),
                        content_stream(b"<project/>"),
                        &maven_shaped_handler(),
                    )
                    .await
                    .expect("ingest");
                    jobs
                })
        });

        assert_eq!(
            cascade_enqueues(&jobs),
            1,
            "the POM of the same coordinate still seeds the cascade",
        );
        assert!(
            snapshotter
                .snapshot()
                .into_vec()
                .iter()
                .all(|(ck, _, _, _)| ck.key().name() != "hort_prefetch_cascade_seed_skipped_total"),
            "nothing was skipped, so the skip counter must not fire",
        );
    }

    /// A format that declares no `VersionDiscovery` group at all (oci,
    /// helm, rpm, debian, generic) seeds nothing, however the policy is
    /// configured: there is no `extract_dependency_specs` for a walk to
    /// call, so the root job it would claim has no reachable outcome.
    ///
    /// Apply-time linting already refuses the `transitive_deps` trigger
    /// on such a format, which makes this the second layer — reached by
    /// a projection written before that rule, or by any route to a
    /// policy that does not transit a gitops apply.
    #[test]
    fn cascade_seed_refused_for_a_format_with_no_version_discovery_group() {
        // An OCI repository carrying the trigger, so the repository and the
        // handler it is written through are the same non-participating
        // format: ingest admits only a repository the handler declares.
        let mut repo = repo_with_transitive_deps_trigger();
        repo.format = RepositoryFormat::Oci;
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_permissive_global_policy(&policy_projections);

            let handler = StubFormatHandler::new("oci")
                .without_version_discovery()
                .with_max_bytes(10 * 1024 * 1024);
            assert!(
                handler.version_discovery().is_none(),
                "the premise: this stub stands for a non-participating format",
            );

            let oci_req = DirectIngestRequest {
                coords: oci_coords(),
                ..req(repo_id)
            };
            uc.ingest_direct(oci_req, content_stream(b"x"), &handler)
                .await
                .expect("ingest");

            let enqueue_calls = jobs.enqueue_calls();
            assert_eq!(
                cascade_enqueues(&jobs),
                0,
                "a format with no VersionDiscovery group has no extractor for the walk to \
                 call, so the trigger alone cannot seed a root; got {enqueue_calls:?}"
            );
        });
    }

    /// The gate reaches the SECOND producer of a cascade root too.
    /// `register_by_hash` (the OCI cross-repository blob mount and the
    /// pull-dedup followers) carried its own copy of this hook; a copy
    /// is how the two stop agreeing, so it now delegates to the same
    /// method and inherits the same refusal.
    #[test]
    fn cascade_seed_gate_also_governs_register_by_hash() {
        let repo = maven_repo_with_transitive_deps_trigger();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_permissive_global_policy(&policy_projections);
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            let req = IngestRequest {
                coords: maven_coords_at("com/example/lib/1.0.0/lib-1.0.0.jar"),
                ..req_legacy(repo_id)
            };
            uc.register_by_hash(req, hash, None, &maven_shaped_handler())
                .await
                .expect("register_by_hash must succeed");

            let enqueue_calls = jobs.enqueue_calls();
            assert_eq!(
                cascade_enqueues(&jobs),
                0,
                "the mount of a jar seeds no cascade either; got {enqueue_calls:?}"
            );
        });
    }

    #[test]
    fn item_12b_cascade_hook_enqueue_failure_does_not_abort_ingest() {
        // The cascade is best-effort — an enqueue error logs `warn!`
        // and the ingest succeeds. Mirrors the same pattern the
        // refcount-insert and group-membership hooks use.
        let repo = repo_with_transitive_deps_trigger();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, _lifecycle, _storage, repos, policy_projections, jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            seed_permissive_global_policy(&policy_projections);
            jobs.fail_next_enqueue(DomainError::Invariant(
                "simulated cascade enqueue failure".into(),
            ));

            // Ingest succeeds even though the cascade enqueue errored.
            let outcome = uc
                .ingest_direct(req(repo_id), content_stream(b"x"), &test_handler())
                .await
                .expect("ingest must succeed even when cascade hook fails");
            assert_ne!(outcome.artifact.id, Uuid::nil());
        });
    }

    // =====================================================================
    // Ingest-time `provenance-verify` enqueue gate (ADR 0027):
    // enqueue iff `provenance_mode != Off` AND a registered verifier
    // applies_to(format). Acceptance: (d) Off → no job; (d2) VerifyIfPresent
    // on a non-OCI format (no applicable port) → no job; (d3)
    // VerifyIfPresent / Required on OCI (cosign applies) → job enqueued.
    // =====================================================================

    /// `make_scan_gated_use_case` variant that hands back `policy_projections`
    /// and `jobs` for enqueue assertions, constructed with the provenance
    /// capability set the build's verifier claims derive (`{"oci"}`).
    #[allow(clippy::type_complexity)]
    fn provenance_make_use_case() -> (
        IngestUseCase,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
        Arc<MockArtifactLifecycle>,
    ) {
        provenance_make_use_case_with(provenance_capable_formats())
    }

    /// [`provenance_make_use_case`] over a caller-chosen capability set —
    /// for a test showing the gate reads the set it was constructed with.
    #[allow(clippy::type_complexity)]
    fn provenance_make_use_case_with(
        capable: Arc<HashSet<String>>,
    ) -> (
        IngestUseCase,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
        Arc<MockArtifactLifecycle>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage,
            lifecycle.clone(),
            artifacts,
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events),
            curation_rules,
            group_use_case,
            true,
            HashMap::new(),
            0,
            content_references,
            policy_projections.clone(),
            jobs.clone(),
            capable,
        );

        (uc, repos, policy_projections, jobs, lifecycle)
    }

    /// [`provenance_make_use_case`] variant that also hands back `storage`
    /// (for the `register_by_hash` `None`-source branch's
    /// `storage.exists`/`size_of`) — needed by the #107 Item 1 gate-matrix
    /// tests that drive `register_by_hash` (rather than `ingest_verified`)
    /// against a provenance-capable format.
    #[allow(clippy::type_complexity)]
    fn provenance_make_use_case_for_register_by_hash() -> (
        IngestUseCase,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts,
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events),
            curation_rules,
            group_use_case,
            true,
            HashMap::new(),
            0,
            content_references,
            policy_projections.clone(),
            jobs.clone(),
            provenance_capable_formats(),
        );

        (uc, repos, policy_projections, jobs, lifecycle, storage)
    }

    /// [`IngestRequest`] with OCI-formatted coords + `quarantine_anchor_override:
    /// None` (non-seed caller shape) — mirrors [`req_legacy`], which is
    /// pinned to `sample_coords()` (Pypi).
    fn oci_req_legacy(repo_id: Uuid) -> IngestRequest {
        IngestRequest {
            repository_id: repo_id,
            coords: oci_coords(),
            content_type: "application/vnd.oci.image.manifest.v1+json".into(),
            quarantine_anchor_override: None,
            actor: api_actor(),
            legacy_sha1: None,
            legacy_md5: None,
            declared_sha256: None,
            payload_metadata: serde_json::Value::Null,
            claimed_edges: Vec::new(),
        }
    }

    // =====================================================================
    // #107 Item 1 — the generalized `register_by_hash_inner` gate matrix
    // for NON-SEED callers (mount + follower). The seed-caller cells
    // (duration>0/=0 x scan on/off x provenance on/off) were already
    // covered before this item by the `seed_import_use_case.rs` suite
    // (unaffected by the hoist — see that module's own tests) plus
    // `seed_cutover_policy_lookup_failure_falls_back_to_default_scan`
    // above. These four pin the NON-SEED half of the same matrix, which
    // had NO coverage before this item because non-seed callers had NO
    // gate at all (issue #107).
    // =====================================================================

    /// non-seed x duration>0: a mount/follower registration under a
    /// quarantining policy now HOLDS instead of minting an immediately-
    /// downloadable `None`-status row — the core issue #107 fix. Anchor is
    /// `now` (not backdated — only the seed caller supplies an override).
    #[test]
    fn register_by_hash_non_seed_quarantines_under_duration_policy() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            policies.insert(global_scan_policy()); // duration=24h, scan_backends=["osv"]
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            let before = Utc::now();
            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("non-seed registration under a quarantining policy must succeed");
            let after = Utc::now();

            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::Quarantined,
                "issue #107: a non-seed register_by_hash caller must now quarantine \
                 under a duration>0 policy, not mint an immediately-downloadable None row"
            );
            let anchor = outcome
                .artifact
                .quarantine_window_start
                .expect("quarantine_window_start set");
            assert!(
                anchor >= before && anchor <= after,
                "non-seed anchor must be `now` (no backdated override supplied)"
            );

            // One commit, carrying the mint and the gate it resolved: the
            // artifact row never reaches the backend at
            // `QuarantineStatus::None`.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ArtifactQuarantined", "ScanRequested"],
                "mint and gate ride one batch: {kinds:?}"
            );
            assert_eq!(
                transitions[0].0.quarantine_status,
                QuarantineStatus::Quarantined,
                "the row this commit persists is already gated"
            );

            let enqueues = lifecycle.ingest_enqueues();
            assert_eq!(enqueues.len(), 1, "{enqueues:?}");
            assert!(
                enqueues[0].1.iter().any(|e| matches!(
                    e,
                    IngestEnqueue::Scan { trigger_source, .. } if trigger_source == "register-by-hash"
                )),
                "non-seed caller's enqueue must carry trigger_source=register-by-hash, \
                 not seed-import: {:?}",
                enqueues[0].1
            );
        });
    }

    /// non-seed x scan off: a `scan_backends: []` policy still quarantines
    /// (duration unchanged) but enqueues NO scan job — the explicit
    /// operator waiver, distinct from "no policy" (DefaultPolicy).
    #[test]
    fn register_by_hash_non_seed_scan_waived_still_quarantines_without_scan_enqueue() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            let mut waived = global_scan_policy();
            waived.scan_backends = vec![]; // explicit waiver; duration stays 24h
            policies.insert(waived);
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("registration under a scan-waived quarantining policy must succeed");

            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::Quarantined,
                "scan_backends:[] waives SCANNING, not the quarantine timer"
            );

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ArtifactQuarantined"],
                "no ScanRequested under an explicit scan_backends:[] waiver: {kinds:?}"
            );
            // `commit_transition_with_enqueues` records a `(id, enqueues)`
            // entry on EVERY call, including one with an empty `enqueues`
            // slice (the call happened; nothing was requested) — assert
            // the SLICE is empty, not that no call was recorded. The one
            // call carries the mint, the quarantine transition and the
            // artifact's `primary_content` edge.
            let enqueues = lifecycle.ingest_enqueues();
            assert_eq!(enqueues.len(), 1, "{enqueues:?}");
            assert!(
                enqueues.iter().all(|(_, e)| e.is_empty()),
                "no Scan job enqueue under an explicit scan_backends:[] waiver: {enqueues:?}"
            );
        });
    }

    /// non-seed x provenance on (OCI, provenance-capable format):
    /// `ProvenanceVerify` enqueues with `trigger_source=register-by-hash` —
    /// mirrors `required_oci_enqueues_provenance_verify_job` /
    /// `verify_if_present_oci_enqueues_provenance_verify_job` (which drive
    /// `ingest_verified`) but through the mount/follower path instead.
    #[test]
    fn register_by_hash_non_seed_provenance_capable_format_enqueues_provenance_verify() {
        let repo = oci_repo();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, _jobs, lifecycle, storage) =
                provenance_make_use_case_for_register_by_hash();
            repos.insert(repo);
            projections.insert(provenance_policy(ProvenanceMode::Required));
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"oci manifest bytes".to_vec());

            uc.register_by_hash(oci_req_legacy(repo_id), hash, None, &oci_test_handler())
                .await
                .expect(
                    "non-seed OCI registration under Required must succeed (held, not rejected)",
                );

            assert_eq!(
                provenance_verify_enqueues(&lifecycle),
                1,
                "Required mode on a provenance-capable format must enqueue ProvenanceVerify \
                 for a non-seed (mount/follower) register_by_hash caller too"
            );
            let enqueues = lifecycle.ingest_enqueues();
            assert!(
                enqueues
                    .iter()
                    .any(|(_, batch)| batch.iter().any(|e| matches!(
                        e,
                        IngestEnqueue::ProvenanceVerify { trigger_source, .. }
                            if trigger_source == "register-by-hash"
                    ))),
                "non-seed caller's provenance enqueue must carry \
                 trigger_source=register-by-hash: {enqueues:?}"
            );
        });
    }

    /// non-seed x fully-waived policy (duration=0 AND scan_backends=[] AND
    /// provenance_mode=off): the gate has NOTHING to append or enqueue, so
    /// the one commit carries the bare mint — a single `ArtifactIngested`,
    /// no enqueue, artifact stays `None`/downloadable. The only cell of the
    /// matrix in which the committed `None` status is the intended end
    /// state rather than a stage; every other register_by_hash test's
    /// policy appends or enqueues something.
    #[test]
    fn register_by_hash_non_seed_fully_waived_policy_commits_the_bare_mint() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            let mut fully_waived = global_scan_policy();
            fully_waived.quarantine_duration_secs = 0;
            fully_waived.scan_backends = vec![];
            fully_waived.provenance_mode = ProvenanceMode::Off;
            policies.insert(fully_waived);
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("registration under a fully-waived policy must succeed");

            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::None,
                "a fully-waived policy (duration=0, scan off, provenance off) leaves the \
                 artifact None/downloadable, matching ingest_inner's identical case"
            );
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1, "{transitions:?}");
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested"],
                "a fully-waived policy appends nothing beyond the mint: {kinds:?}"
            );
            // One recorded call — the mint, which carries the artifact's
            // `primary_content` edge and no enqueue at all.
            assert!(
                lifecycle
                    .ingest_enqueues()
                    .iter()
                    .all(|(_, e)| e.is_empty()),
                "{:?}",
                lifecycle.ingest_enqueues()
            );
        });
    }

    // =====================================================================
    // Mint and gate are ONE commit — the pair the registration path must
    // never split again.
    //
    // The first pins what the merged shape commits; the second pins what
    // is left behind when that commit fails; the third pins that the
    // second's failure seam is selective rather than blanket. None of them
    // is about a cause — a `trigger_source` CHECK, a deadlock, a dropped
    // connection — because the remainder is the same whatever the route:
    // the first commit of a split pair already publishes a SERVABLE
    // artifact (`QuarantineStatus::None` is the most permissive state in
    // the system, `Artifact::is_downloadable` admits it, and the default
    // `ReleasedOnly` index mode serves it), so a failure after it leaves
    // an artifact that is never scanned and no job row to record that a
    // verdict is owed.
    // =====================================================================

    /// What holds the merged shape: under a quarantining, scanning policy
    /// the registration makes exactly ONE lifecycle call, and that one call
    /// carries all of it — the mint event, the gate's events, the artifact
    /// row already at `Quarantined`, its metadata projection, the scan
    /// enqueue and the `primary_content` edge.
    ///
    /// A re-split fails this test in whichever form it takes: a second
    /// `commit_transition_with_enqueues`, a second plain
    /// `commit_transition`, or a best-effort second commit whose error is
    /// swallowed all land a second entry in `committed_transitions()`.
    #[test]
    fn register_by_hash_mint_and_gate_ride_one_commit() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs, content_refs, _events) =
                make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            policies.insert(global_scan_policy()); // duration = 24h, scan_backends = ["osv"]
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash.clone(), None, &test_handler())
                .await
                .expect("registration under a quarantining, scanning policy must succeed");
            let artifact_id = outcome.artifact.id;

            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "the mint and the gate must be ONE commit — a second entry here is the \
                 split that leaves a servable, never-scanned artifact behind: {transitions:?}"
            );
            let (committed, batch, metadata) = &transitions[0];

            let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested", "ArtifactQuarantined", "ScanRequested"],
                "one batch carries the mint event and both gate events: {kinds:?}"
            );
            assert_eq!(
                batch.expected_version,
                ExpectedVersion::NoStream,
                "the batch is the stream's genesis — there is no earlier append of \
                 this registration's to be ordered after"
            );

            // The row this commit persists is the GATED one: the backend
            // never sees the permissive `None` the struct was built with.
            assert_eq!(committed.quarantine_status, QuarantineStatus::Quarantined);
            assert!(
                !committed.is_downloadable(),
                "the only artifact state this path ever persists under a quarantining \
                 policy must not be servable"
            );
            assert!(committed.quarantine_window_start.is_some());
            assert!(
                metadata.is_some(),
                "the metadata projection rides the same commit as the row it describes"
            );

            // The gate's enqueue and the mint's edge ride that SAME call —
            // asserted through the per-call snapshots, which say *which*
            // write carried them, rather than through the index contents,
            // which do not.
            let enqueues = lifecycle.ingest_enqueues();
            assert_eq!(enqueues.len(), 1, "{enqueues:?}");
            assert_eq!(enqueues[0].0, artifact_id);
            assert!(
                enqueues[0].1.iter().any(|e| matches!(
                    e,
                    IngestEnqueue::Scan { trigger_source, .. }
                        if trigger_source == "register-by-hash"
                )),
                "the scan job rides the commit that gated the row: {:?}",
                enqueues[0].1
            );
            assert_eq!(
                lifecycle.ingest_edge_kinds(),
                vec![(
                    artifact_id,
                    "primary_content".to_string(),
                    hash.as_ref().to_owned()
                )],
                "and so does the artifact's claim on its own bytes"
            );
            assert_eq!(content_refs.entry_count(), 1, "the edge reached the index");
        });
    }

    /// The gate-bearing commit fails, and NOTHING servable is left behind.
    ///
    /// The discriminator is the commit's **content**, never its ordinal: a
    /// double armed to fail "the second call" states a property of a split
    /// that, once merged, selects nothing and passes vacuously. Armed on
    /// content — "the commit carrying the quarantine transition, or a
    /// non-empty enqueue list" — the same test selects the gate-bearing
    /// commit in either shape. Against the split it fails the follow-on
    /// and finds the mint's servable `QuarantineStatus::None` row, its
    /// `primary_content` edge and its event still committed; against one
    /// commit it fails the whole registration and finds none of them.
    ///
    /// The injected error is a `DomainError::Invariant`, deliberately not
    /// anything the `jobs.trigger_source` CHECK would produce: that cause
    /// is fixed, and the hazard this pins is the class, not the cause.
    #[test]
    fn register_by_hash_failed_gate_commit_leaves_nothing_servable() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, lifecycle, storage, repos, policies, _jobs, content_refs, _events) =
                make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            policies.insert(global_scan_policy()); // duration = 24h, scan_backends = ["osv"]
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            lifecycle.fail_commits_carrying(
                |c| {
                    c.events
                        .events
                        .iter()
                        .any(|e| matches!(e.event, DomainEvent::ArtifactQuarantined(_)))
                        || !c.enqueues.is_empty()
                },
                DomainError::Invariant(
                    "synthetic gate-commit failure (not the trigger_source CHECK)".into(),
                ),
            );

            let err = uc
                .register_by_hash(req_legacy(repo_id), hash.clone(), None, &test_handler())
                .await
                .expect_err("a failed gate-bearing commit must fail the registration");
            assert!(
                matches!(err, AppError::Domain(DomainError::Invariant(_))),
                "expected the injected Invariant, got {err:?}"
            );

            // The remainder. An artifact row here is the defect itself: it
            // would carry `QuarantineStatus::None`, which `is_downloadable`
            // admits and the default `ReleasedOnly` index mode serves.
            let left_behind = artifacts
                .find_by_repo_and_checksum(repo_id, &hash)
                .await
                .unwrap();
            assert!(
                left_behind.is_none(),
                "a failed gate commit left an artifact behind: status={:?}, \
                 downloadable={:?} — it will never be scanned and no job row says \
                 a verdict is owed",
                left_behind.as_ref().map(|a| a.quarantine_status),
                left_behind.as_ref().map(Artifact::is_downloadable),
            );
            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no transition may commit: {:?}",
                lifecycle.committed_transitions()
            );
            assert_eq!(
                content_refs.entry_count(),
                0,
                "and no edge claiming its bytes may survive either"
            );
            // The other half of the remainder, which held in the split
            // shape too and must keep holding: no `jobs` row exists, so
            // nothing would have made anyone aware a verdict was owed.
            assert!(
                lifecycle.scan_enqueues().is_empty(),
                "{:?}",
                lifecycle.scan_enqueues()
            );
        });
    }

    /// Counter-assertion to the class test above: the seam it stands on is
    /// SELECTIVE. A predicate naming content this path never commits must
    /// leave the registration untouched — without this, a double that
    /// failed every commit would make that test green for the wrong
    /// reason, and the test would say nothing about *which* commit carries
    /// the gate.
    #[test]
    fn register_by_hash_commit_failure_seam_fires_only_on_matching_content() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _artifacts, lifecycle, storage, repos, policies, _jobs) =
                make_scan_gated_use_case();
            repos.insert(repo);
            policies.insert(global_scan_policy());
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());

            // `ArtifactRejected` is never part of a registration's batch.
            lifecycle.fail_commits_carrying(
                |c| {
                    c.events
                        .events
                        .iter()
                        .any(|e| matches!(e.event, DomainEvent::ArtifactRejected(_)))
                },
                DomainError::Invariant("must never fire on a registration batch".into()),
            );

            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("a non-matching predicate must not fail the registration");
            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::Quarantined
            );
            assert_eq!(
                lifecycle.committed_transitions().len(),
                1,
                "{:?}",
                lifecycle.committed_transitions()
            );
        });
    }

    // =====================================================================
    // Referenced-tree-descendant zero-window carve-out on the REGISTRATION
    // path — parity with `ingest_inner`'s carve-out (the
    // `ingest_direct_referenced_target_*` quartet above).
    //
    // The carve-out is topology-based, so the window a descendant receives
    // must not depend on which minting path created its row: a coalesced
    // pull-through follower re-registering here has to reach the same
    // anchor the leader's `ingest_inner` would have. These four pin the
    // registration half of that matrix — descendant → zero window, seed
    // anchor override wins, lookup failure → full window (fail-safe),
    // non-descendant → full window.
    // =====================================================================

    /// A `content_references` target (an already-ingested parent index in
    /// THIS repo references the hash) registered through
    /// `register_by_hash` gets the SAME zero-length window `ingest_inner`
    /// gives it: the anchor is backdated so `anchor + effective_duration`
    /// equals the registration instant. Fails pre-fix, where every
    /// non-seed caller anchored at `now`.
    #[test]
    fn register_by_hash_referenced_target_gets_zero_length_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                artifacts,
                _lifecycle,
                storage,
                repos,
                policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            let policy = global_scan_policy(); // duration = 24h
            let duration = chrono::Duration::seconds(policy.quarantine_duration_secs);
            policies.insert(policy);
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"child manifest bytes".to_vec());

            // Exactly the shape the OCI manifest-PUT path writes for an
            // index's children, and the one the coalesced-follower leg
            // then registers against — with the index already released,
            // which is what the carve-out is conditional on.
            content_refs
                .insert(ContentReference {
                    source_artifact_id: seed_released_parent(&artifacts, repo_id),
                    target_content_hash: hash.clone(),
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let before = Utc::now();
            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("registering a referenced-tree descendant must succeed");
            let after = Utc::now();

            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::Quarantined,
                "the zero window removes the timer wait only — it never releases anything \
                 by itself"
            );
            let anchor = outcome
                .artifact
                .quarantine_window_start
                .expect("quarantine_window_start set for a referenced-tree descendant");
            let deadline = anchor + duration;
            assert!(
                deadline >= before && deadline <= after,
                "deadline (anchor + duration) {deadline:?} must equal the registration \
                 instant (between {before:?} and {after:?}) — the same zero-length window \
                 ingest_inner would have given this artifact"
            );
        });
    }

    /// …and the held-parent half of the decision reaches the same answer
    /// on this path too. The condition is a fact about the repository,
    /// not about the minting path, so a coalesced follower registering a
    /// constituent of a still-held index gets the full window exactly as
    /// the leader's `ingest_inner` would give it.
    #[test]
    fn register_by_hash_held_parent_keeps_the_full_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, artifacts, _lifecycle, storage, repos, policies, _jobs, content_refs, _events) =
                make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            policies.insert(global_scan_policy());
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"child of a held index".to_vec());

            content_refs
                .insert(ContentReference {
                    source_artifact_id: seed_parent(
                        &artifacts,
                        repo_id,
                        QuarantineStatus::Quarantined,
                    ),
                    target_content_hash: hash.clone(),
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let before = Utc::now();
            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("registering a constituent of a held parent must succeed");
            let after = Utc::now();

            let anchor = outcome
                .artifact
                .quarantine_window_start
                .expect("quarantine_window_start set under a duration>0 policy");
            assert!(
                anchor >= before && anchor <= after,
                "a descendant of a HELD parent must keep the full window on the \
                 registration path too: {anchor:?} not in [{before:?}, {after:?}]"
            );
        });
    }

    /// The seed-import cutover's explicit backdated anchor keeps absolute
    /// precedence: a descendant edge must NOT displace it, in either
    /// direction. Pins the `Some(seed_anchor)` arm of the precedence
    /// ladder.
    #[test]
    fn register_by_hash_seed_anchor_override_wins_over_descendant_carve_out() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                artifacts,
                _lifecycle,
                storage,
                repos,
                policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            policies.insert(global_scan_policy());
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"seeded child manifest".to_vec());

            // A released parent, so the carve-out genuinely applies and
            // the override is beating a live rule rather than an inert
            // one.
            content_refs
                .insert(ContentReference {
                    source_artifact_id: seed_released_parent(&artifacts, repo_id),
                    target_content_hash: hash.clone(),
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            // A seed anchor deliberately FARTHER back than the carve-out
            // would produce, so "the override won" is observable rather
            // than coincidentally equal.
            let seed_anchor = Utc::now() - chrono::Duration::days(30);
            let mut req = req_legacy(repo_id);
            req.quarantine_anchor_override = Some(seed_anchor);

            let outcome = uc
                .register_by_hash(req, hash, None, &test_handler())
                .await
                .expect("seed-import registration must succeed");

            assert_eq!(
                outcome.artifact.quarantine_window_start,
                Some(seed_anchor),
                "an explicit seed anchor is preserved verbatim — the descendant carve-out \
                 must never override it"
            );
        });
    }

    /// A `find_by_target` port error on the registration path degrades to
    /// "not a descendant" — full window, fail-safe — exactly as it does in
    /// `ingest_inner`. Never fail-open into a zero window from an infra
    /// hiccup.
    #[test]
    fn register_by_hash_target_lookup_failure_degrades_to_full_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                _artifacts,
                _lifecycle,
                storage,
                repos,
                policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            policies.insert(global_scan_policy());
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"mounted bytes".to_vec());
            content_refs.fail_next_find_by_target(DomainError::Invariant(
                "simulated content_references lookup failure (test fixture)".into(),
            ));

            let before = Utc::now();
            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("a lookup failure must not fail the registration");
            let after = Utc::now();

            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::Quarantined
            );
            let anchor = outcome
                .artifact
                .quarantine_window_start
                .expect("quarantine_window_start set under a duration>0 policy");
            assert!(
                anchor >= before && anchor <= after,
                "a lookup failure must degrade to the full window (fail-safe), not the \
                 zero window: {anchor:?} not in [{before:?}, {after:?}]"
            );
        });
    }

    /// A non-target registration keeps the full window, unchanged. A
    /// reference row exists, but for a DIFFERENT hash — proves the
    /// carve-out discriminates by hash rather than firing whenever the
    /// index is non-empty.
    #[test]
    fn register_by_hash_non_target_keeps_full_window() {
        let repo = pypi_repository();
        let repo_id = repo.id;

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (
                uc,
                _artifacts,
                _lifecycle,
                storage,
                repos,
                policies,
                _jobs,
                content_refs,
                _events,
            ) = make_scan_gated_use_case_with_content_references();
            repos.insert(repo);
            policies.insert(global_scan_policy());
            let hash: ContentHash = ZERO_HASH.parse().unwrap();
            let other_hash: ContentHash = EMPTY_HASH.parse().unwrap();
            storage.insert_content(hash.clone(), b"standalone mounted bytes".to_vec());

            content_refs
                .insert(ContentReference {
                    source_artifact_id: Uuid::new_v4(),
                    target_content_hash: other_hash,
                    kind: "oci_index_member".into(),
                    metadata: serde_json::Value::Null,
                    repository_id: repo_id,
                    recorded_at: Utc::now(),
                })
                .await
                .unwrap();

            let before = Utc::now();
            let outcome = uc
                .register_by_hash(req_legacy(repo_id), hash, None, &test_handler())
                .await
                .expect("non-descendant registration must succeed");
            let after = Utc::now();

            let anchor = outcome
                .artifact
                .quarantine_window_start
                .expect("quarantine_window_start set under a duration>0 policy");
            assert!(
                anchor >= before && anchor <= after,
                "a hash no other artifact references must keep the full window — anchor \
                 must be the registration instant, not backdated: {anchor:?} not in \
                 [{before:?}, {after:?}]"
            );
        });
    }

    /// A provenance policy projection (global scope) at the requested mode.
    fn provenance_policy(mode: ProvenanceMode) -> ScanPolicyProjection {
        use hort_domain::entities::scan_policy::{
            NegligibleAction, ScanEnforcement, SeverityThreshold,
        };
        use hort_domain::events::PolicyScope;
        ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: format!("prov-test-{}", Uuid::new_v4()),
            scope: PolicyScope::Global,
            severity_threshold: SeverityThreshold::Critical,
            quarantine_duration_secs: 0,
            require_approval: false,
            provenance_mode: mode,
            provenance_backends: vec!["cosign".to_string()],
            provenance_identities: vec![
                hort_domain::entities::scan_policy::SignerIdentityPattern::new(
                    "https://token.actions.githubusercontent.com",
                    "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main",
                )
                .expect("valid identity"),
            ],
            max_artifact_age_secs: None,
            license_policy: serde_json::Value::Null,
            archived: false,
            // Empty scan_backends so the artifact's scan gate doesn't add a
            // ScanRequested/enqueue_scan we'd have to filter past — keeps the
            // assertion focused on the provenance-verify enqueue.
            scan_backends: vec![],
            rescan_interval_hours: 24,
            negligible_action: NegligibleAction::Ignore,
            enforcement: ScanEnforcement::Reject,
            stream_version: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// OCI-aligned ingest request + repo (coords.format must equal
    /// repo.format).
    fn oci_repo() -> Repository {
        let mut repo = sample_repository();
        repo.format = RepositoryFormat::Oci;
        repo
    }

    /// The OCI counterpart of [`test_handler`]: `format_key = "oci"` to line
    /// up with [`oci_repo`] and [`oci_coords`], no alias because the OCI
    /// handler declares none, and the same permissive declared max. Ingest
    /// admits a repository only when the handler it is handed declares the
    /// repository's format, so an OCI fixture handed the `pypi` stub is
    /// refused before it reaches what it means to test.
    fn oci_test_handler() -> StubFormatHandler {
        StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024)
    }

    fn oci_coords() -> ArtifactCoords {
        ArtifactCoords {
            name: "library/nginx".into(),
            name_as_published: "library/nginx".into(),
            version: Some("1.27.0".into()),
            path: "library/nginx/manifests/1.27.0".into(),
            format: RepositoryFormat::Oci,
            metadata: serde_json::Value::Null,
        }
    }

    fn oci_verified_req(repo_id: Uuid, content: &[u8]) -> VerifiedIngestRequest {
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();
        VerifiedIngestRequest::ProtocolNative {
            repository_id: repo_id,
            coords: oci_coords(),
            content_type: "application/vnd.oci.image.manifest.v1+json".into(),
            actor: sample_actor(),
            payload_metadata: serde_json::Value::Null,
            upstream_digest,
            upstream_published_at: None,
            trust_upstream_publish_time: false,
        }
    }

    fn provenance_verify_enqueues(lifecycle: &Arc<MockArtifactLifecycle>) -> usize {
        lifecycle.provenance_verify_enqueue_count()
    }

    /// (d) `Off` policy → no `provenance-verify` job enqueued (even on OCI
    /// with a registered verifier).
    #[test]
    fn off_mode_enqueues_no_provenance_verify_job() {
        let content: &[u8] = b"oci manifest bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, _jobs, lifecycle) = provenance_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(provenance_policy(ProvenanceMode::Off));

            uc.ingest_verified(
                oci_verified_req(repo_id, content),
                &[],
                content_stream(content),
                &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
            )
            .await
            .expect("ingest must succeed");

            assert_eq!(
                provenance_verify_enqueues(&lifecycle),
                0,
                "Off mode must enqueue NO provenance-verify job"
            );
        });
    }

    /// (d2) `VerifyIfPresent` on a non-OCI format (no applicable verifier in
    /// the Tier-1 cosign-only set) → no `provenance-verify` job. Gating on
    /// `mode != Off` alone would enqueue a no-op job for every non-OCI ingest.
    #[test]
    fn verify_if_present_non_oci_enqueues_no_provenance_verify_job() {
        let content: &[u8] = b"pypi sdist bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            // The capable set is {"oci"} — pypi is NOT in it.
            let (uc, repos, projections, _jobs, lifecycle) = provenance_make_use_case();
            let repo = pypi_repository();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(provenance_policy(ProvenanceMode::VerifyIfPresent));

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/gzip".into(),
                actor: sample_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: sha256_of(content).parse().unwrap(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };
            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("ingest must succeed");

            assert_eq!(
                provenance_verify_enqueues(&lifecycle),
                0,
                "VerifyIfPresent on a non-OCI format (no applicable verifier) must enqueue NO job",
            );
        });
    }

    /// The gate reads the set the use case was constructed with and
    /// nothing else: under a composition whose verifier claims cover
    /// `pypi` and not `oci`, a `VerifyIfPresent` pypi ingest enqueues the
    /// job and an OCI ingest does not — the opposite of the shipped set.
    #[test]
    fn the_gate_reads_the_capability_set_it_was_constructed_with() {
        let content: &[u8] = b"pypi sdist bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let pypi_only: Arc<HashSet<String>> =
                Arc::new(std::iter::once("pypi".to_owned()).collect());
            let (uc, repos, projections, _jobs, lifecycle) =
                provenance_make_use_case_with(pypi_only);
            let pypi = pypi_repository();
            let pypi_id = pypi.id;
            repos.insert(pypi);
            let oci = oci_repo();
            let oci_id = oci.id;
            repos.insert(oci);
            projections.insert(provenance_policy(ProvenanceMode::VerifyIfPresent));

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: pypi_id,
                coords: sample_coords(),
                content_type: "application/gzip".into(),
                actor: sample_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: sha256_of(content).parse().unwrap(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };
            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("pypi ingest must succeed");
            assert_eq!(provenance_verify_enqueues(&lifecycle), 1, "pypi is covered");

            let manifest: &[u8] = b"oci manifest bytes";
            uc.ingest_verified(
                oci_verified_req(oci_id, manifest),
                &[],
                content_stream(manifest),
                &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
            )
            .await
            .expect("oci ingest must succeed");
            assert_eq!(
                provenance_verify_enqueues(&lifecycle),
                1,
                "oci is not in this composition's set, so it enqueues nothing"
            );
        });
    }

    /// (d3a) `VerifyIfPresent` on OCI (cosign applies) → a
    /// `provenance-verify` job IS enqueued, carrying `params.artifact_id`.
    #[test]
    fn verify_if_present_oci_enqueues_provenance_verify_job() {
        let content: &[u8] = b"oci manifest bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, _jobs, lifecycle) = provenance_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(provenance_policy(ProvenanceMode::VerifyIfPresent));

            let outcome = uc
                .ingest_verified(
                    oci_verified_req(repo_id, content), &[],
                    content_stream(content),
                    &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
                )
                .await
                .expect("ingest must succeed");

            // Exactly one provenance-verify enqueue, committed atomically with
            // the transition and bound to the ingested artifact (the adapter
            // folds this artifact_id into the job's `params.artifact_id`).
            assert_eq!(
                lifecycle.provenance_verify_enqueue_artifact_ids(),
                vec![outcome.artifact.id],
                "VerifyIfPresent on OCI (cosign applies) must enqueue exactly one provenance-verify job for the artifact"
            );
        });
    }

    /// (d3b) `Required` on OCI → a `provenance-verify` job IS enqueued.
    #[test]
    fn required_oci_enqueues_provenance_verify_job() {
        let content: &[u8] = b"oci manifest bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, _jobs, lifecycle) = provenance_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(provenance_policy(ProvenanceMode::Required));

            uc.ingest_verified(
                oci_verified_req(repo_id, content),
                &[],
                content_stream(content),
                &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
            )
            .await
            .expect("ingest must succeed");

            assert_eq!(
                provenance_verify_enqueues(&lifecycle),
                1,
                "Required on OCI must enqueue exactly one provenance-verify job"
            );
        });
    }

    // =====================================================================
    // Late-joiner provenance self-clear (ADR 0039 §11, constituent end).
    //
    // The gate is `Required` x provenance-capable format x this ingest
    // actually quarantined. Inside it, an already-verified subject that
    // binds the arriving digest clears it on the spot; every miss leaves
    // exactly the hold the artifact already had.
    // =====================================================================

    /// [`provenance_make_use_case`] with the port handles the late-joiner
    /// hook reads: the artifact repo + CAS (to seed a verified subject),
    /// the event store (to seed its clearance), and the reference index
    /// (to seed the inbound edge that nominates it).
    #[allow(clippy::type_complexity)]
    fn late_joiner_make_use_case() -> (
        IngestUseCase,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockArtifactLifecycle>,
        Arc<MockArtifactRepository>,
        Arc<MockStoragePort>,
        Arc<MockEventStore>,
        Arc<MockContentReferenceIndex>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events.clone()),
            curation_rules,
            group_use_case,
            true,
            HashMap::new(),
            0,
            content_references.clone(),
            policy_projections.clone(),
            jobs,
            provenance_capable_formats(),
        );

        (
            uc,
            repos,
            policy_projections,
            lifecycle,
            artifacts,
            storage,
            events,
            content_references,
        )
    }

    /// [`provenance_policy`] with a real observation window, so the ingest
    /// actually quarantines (the hook's third gate).
    fn late_joiner_policy(mode: ProvenanceMode) -> ScanPolicyProjection {
        let mut p = provenance_policy(mode);
        p.quarantine_duration_secs = 3600;
        p
    }

    /// Seed a signed, directly-verified image index that binds
    /// `sha256(child_content)`, plus the `oci_index_member` edge that
    /// nominates it. Returns the index's content hash.
    async fn seed_verified_index_binding(
        artifacts: &Arc<MockArtifactRepository>,
        storage: &Arc<MockStoragePort>,
        events: &Arc<MockEventStore>,
        refs: &Arc<MockContentReferenceIndex>,
        repository_id: Uuid,
        child_content: &[u8],
    ) -> ContentHash {
        use hort_domain::events::PersistedEvent;
        use hort_domain::ports::content_reference_index::{
            ContentReference, ContentReferenceIndex,
        };

        let child_hash: ContentHash = sha256_of(child_content).parse().unwrap();
        let index_hash: ContentHash = std::iter::repeat_n('1', 64)
            .collect::<String>()
            .parse()
            .unwrap();
        let index_body = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{child_hash}"),
                "size": 528,
                "platform": { "architecture": "arm64", "os": "linux" },
            }],
        }))
        .unwrap();

        let mut index: Artifact = sample_artifact(QuarantineStatus::Released);
        index.repository_id = repository_id;
        index.sha256_checksum = index_hash.clone();
        let index_id = index.id;
        artifacts.insert(index);
        storage.insert_content(index_hash.clone(), index_body);

        events.set_stream(
            &StreamId::artifact(index_id),
            vec![PersistedEvent {
                event_id: Uuid::new_v4(),
                stream_id: StreamId::artifact(index_id),
                stream_position: 0,
                global_position: 0,
                event: DomainEvent::ProvenanceVerified(hort_domain::events::ProvenanceVerified {
                    artifact_id: index_id,
                    content_hash: index_hash.clone(),
                    backend: "cosign".into(),
                    signer: hort_domain::ports::provenance::SignerIdentity {
                        issuer: "https://token.actions.githubusercontent.com".into(),
                        san: "https://github.com/acme/repo/.github/workflows/release.yml\
                                  @refs/heads/main"
                            .into(),
                    },
                    predicate_type: None,
                    cascaded_from: None,
                }),
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: hort_domain::events::system_actor(),
                event_version: 1,
                stored_at: Utc::now(),
            }],
        );

        refs.insert(ContentReference {
            source_artifact_id: index_id,
            target_content_hash: child_hash,
            kind: "oci_index_member".to_string(),
            metadata: serde_json::Value::Object(serde_json::Map::new()),
            repository_id,
            recorded_at: Utc::now(),
        })
        .await
        .expect("seed inbound edge");

        index_hash
    }

    /// Every cascaded `ProvenanceVerified` the lifecycle committed.
    fn cascaded_clearances(
        lifecycle: &Arc<MockArtifactLifecycle>,
    ) -> Vec<hort_domain::events::ProvenanceVerified> {
        lifecycle
            .committed_transitions()
            .iter()
            .flat_map(|(_, batch, _)| batch.events.iter())
            .filter_map(|e| match &e.event {
                DomainEvent::ProvenanceVerified(v) => Some(v.clone()),
                _ => None,
            })
            .collect()
    }

    /// The acceptance: a foreign-platform child manifest arriving after
    /// its index was verified self-clears at its own quarantine commit,
    /// attributed to the index, and ticks the metric.
    #[test]
    fn required_late_joiner_self_clears_against_its_verified_index() {
        let content: &[u8] = b"foreign-platform child manifest bytes";
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, repos, projections, lifecycle, artifacts, storage, events, refs) =
                    late_joiner_make_use_case();
                let repo = oci_repo();
                let repo_id = repo.id;
                repos.insert(repo);
                projections.insert(late_joiner_policy(ProvenanceMode::Required));
                let index_hash = seed_verified_index_binding(
                    &artifacts, &storage, &events, &refs, repo_id, content,
                )
                .await;

                let outcome = uc
                    .ingest_verified(
                        oci_verified_req(repo_id, content),
                        &[],
                        content_stream(content),
                        &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
                    )
                    .await
                    .expect("ingest must succeed");

                let cascaded = cascaded_clearances(&lifecycle);
                assert_eq!(
                    cascaded.len(),
                    1,
                    "the late joiner must self-clear at its quarantine commit"
                );
                assert_eq!(cascaded[0].artifact_id, outcome.artifact.id);
                assert_eq!(
                    cascaded[0].cascaded_from.as_ref(),
                    Some(&index_hash),
                    "attribution names the signed index"
                );
            });
        });

        let ticked = snap.into_vec().iter().any(|(ck, _, _, value)| {
            ck.key().name() == "hort_provenance_late_joiner_cleared_total"
                && ck
                    .key()
                    .labels()
                    .any(|l| l.key() == "backend" && l.value() == "cosign")
                && matches!(value, DebugValue::Counter(1))
        });
        assert!(
            ticked,
            "a late-joiner clearance must tick \
             hort_provenance_late_joiner_cleared_total{{backend=\"cosign\"}}"
        );
    }

    /// Gate: `VerifyIfPresent` never runs the hook — no constituent
    /// carries a pending provenance gate outside `Required`.
    #[test]
    fn verify_if_present_runs_no_late_joiner_clearance() {
        let content: &[u8] = b"foreign-platform child manifest bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, lifecycle, artifacts, storage, events, refs) =
                late_joiner_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(late_joiner_policy(ProvenanceMode::VerifyIfPresent));
            seed_verified_index_binding(&artifacts, &storage, &events, &refs, repo_id, content)
                .await;

            uc.ingest_verified(
                oci_verified_req(repo_id, content),
                &[],
                content_stream(content),
                &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
            )
            .await
            .expect("ingest must succeed");

            assert!(
                cascaded_clearances(&lifecycle).is_empty(),
                "the late-joiner hook is Required-only"
            );
        });
    }

    /// Gate: a format no verifier acts on can never have a signed subject
    /// to clear against, so the hook does not run even under `Required`.
    /// `pypi` carries no registered `ProvenancePort` verifier, unlike the
    /// Tier-1 `oci` format the seeded index binding is expressed in — the
    /// seeded binding is irrelevant here since the format gate short-
    /// circuits before the cascade is ever consulted.
    #[test]
    fn a_non_capable_format_runs_no_late_joiner_clearance() {
        let content: &[u8] = b"pypi sdist bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, lifecycle, artifacts, storage, events, refs) =
                late_joiner_make_use_case();
            let repo = pypi_repository();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(late_joiner_policy(ProvenanceMode::Required));
            seed_verified_index_binding(&artifacts, &storage, &events, &refs, repo_id, content)
                .await;

            let req = VerifiedIngestRequest::ProtocolNative {
                repository_id: repo_id,
                coords: sample_coords(),
                content_type: "application/gzip".into(),
                actor: sample_actor(),
                payload_metadata: serde_json::Value::Null,
                upstream_digest: sha256_of(content).parse().unwrap(),
                upstream_published_at: None,
                trust_upstream_publish_time: false,
            };
            uc.ingest_verified(req, &[], content_stream(content), &test_handler())
                .await
                .expect("ingest must succeed");

            assert!(
                cascaded_clearances(&lifecycle).is_empty(),
                "no registered verifier for the format ⇒ no late-joiner clearance"
            );
        });
    }

    /// Gate: a permissive policy (`quarantineDuration: 0`) never
    /// quarantines, so there is no hold to clear.
    #[test]
    fn a_permissive_policy_runs_no_late_joiner_clearance() {
        let content: &[u8] = b"foreign-platform child manifest bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, lifecycle, artifacts, storage, events, refs) =
                late_joiner_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            // `provenance_policy` carries quarantine_duration_secs == 0.
            projections.insert(provenance_policy(ProvenanceMode::Required));
            seed_verified_index_binding(&artifacts, &storage, &events, &refs, repo_id, content)
                .await;

            uc.ingest_verified(
                oci_verified_req(repo_id, content),
                &[],
                content_stream(content),
                &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
            )
            .await
            .expect("ingest must succeed");

            assert!(
                cascaded_clearances(&lifecycle).is_empty(),
                "a permissive ingest has no quarantine hold to clear"
            );
        });
    }

    /// The hook is best-effort: a total failure inside it (no CAS bytes
    /// for the subject ⇒ no membership proof) must leave the ingest
    /// successful and the artifact simply held.
    #[test]
    fn a_failing_late_joiner_clearance_never_fails_the_ingest() {
        let content: &[u8] = b"foreign-platform child manifest bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, lifecycle, artifacts, storage, events, refs) =
                late_joiner_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(late_joiner_policy(ProvenanceMode::Required));
            let index_hash =
                seed_verified_index_binding(&artifacts, &storage, &events, &refs, repo_id, content)
                    .await;
            storage.fail_get_persistent(index_hash);

            let outcome = uc
                .ingest_verified(
                    oci_verified_req(repo_id, content),
                    &[],
                    content_stream(content),
                    &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
                )
                .await
                .expect("ingest must succeed even when the clearance attempt fails");

            assert_ne!(outcome.artifact.id, Uuid::nil());
            assert!(
                cascaded_clearances(&lifecycle).is_empty(),
                "no membership proof ⇒ no clearance (the artifact stays held)"
            );
        });
    }

    /// The same hook on the `register_by_hash` quarantine commit (the OCI
    /// cross-repo blob mount / follower path).
    #[test]
    fn register_by_hash_late_joiner_self_clears_against_its_verified_index() {
        let content: &[u8] = b"mounted child manifest bytes";
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, repos, projections, lifecycle, artifacts, storage, events, refs) =
                late_joiner_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            projections.insert(late_joiner_policy(ProvenanceMode::Required));
            let index_hash =
                seed_verified_index_binding(&artifacts, &storage, &events, &refs, repo_id, content)
                    .await;
            let child_hash: ContentHash = sha256_of(content).parse().unwrap();
            storage.insert_content(child_hash.clone(), content.to_vec());

            uc.register_by_hash(
                oci_req_legacy(repo_id),
                child_hash,
                None,
                &StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024),
            )
            .await
            .expect("register_by_hash must succeed");

            let cascaded = cascaded_clearances(&lifecycle);
            assert_eq!(cascaded.len(), 1);
            assert_eq!(cascaded[0].cascaded_from.as_ref(), Some(&index_hash));
        });
    }

    // =====================================================================
    // `ingest_signature_manifest` narrow create (ADR 0027): a pushed
    // cosign signature manifest is NOT quarantined, NOT
    // scanned, NOT provenance-verified. Quarantine is an observation window
    // for time-deferred safety uncertainty; a Sigstore signature's validity
    // is deterministic/immediate, so quarantine is a category error for it.
    // =====================================================================

    /// `ingest_signature_manifest` stores the manifest and commits exactly
    /// one `ArtifactIngested` event with `quarantine_status == None`, and
    /// enqueues NEITHER a scan NOR a provenance-verify job — even when the
    /// active policy is the default (24h quarantine + Trivy scan) and a
    /// provenance verifier applies to the format. This is the whole point of
    /// the narrow path.
    #[test]
    fn ingest_signature_manifest_no_quarantine_no_scan_no_provenance() {
        let content: &[u8] = b"cosign bundle referrer manifest bytes";
        let hash_hex = sha256_of(content);
        let upstream_digest: ContentHash = hash_hex.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            // Provenance-capable {"oci"} + an EMPTY policy set so the
            // DEFAULT policy (24h quarantine, Trivy scan) and the default
            // ProvenanceMode (VerifyIfPresent) would BOTH fire on the
            // generic path — proving the narrow path actively suppresses
            // all three.
            let (uc, lifecycle, _storage, repos, _projections, jobs, _artifacts, _refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);

            let outcome = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    upstream_digest.clone(),
                    None,
                    &[], // no subject in scope — the S3 hook is a no-op here
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect("signature-manifest ingest must succeed");

            // The created artifact is status None (servable immediately).
            assert_eq!(
                outcome.artifact.quarantine_status,
                QuarantineStatus::None,
                "a signature manifest must NOT be quarantined"
            );
            assert_eq!(
                outcome.artifact.sha256_checksum, upstream_digest,
                "the CAS hash must equal the declared manifest digest"
            );

            // Lifecycle: exactly ONE commit (ArtifactIngested) — NO
            // follow-on ArtifactQuarantined batch, and the persisted
            // artifact carries quarantine_status None.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "exactly one commit_transition — no ArtifactQuarantined follow-on"
            );
            assert_eq!(
                transitions[0].0.quarantine_status,
                QuarantineStatus::None,
                "the persisted artifact must be status None"
            );

            // Neither scan nor provenance enqueued (both ride the atomic
            // lifecycle path now), and no generic task either.
            assert!(
                lifecycle.scan_enqueues().is_empty(),
                "a signature manifest must NOT enqueue a scan job"
            );
            assert_eq!(
                provenance_verify_enqueues(&lifecycle),
                0,
                "a signature manifest must NOT enqueue a provenance-verify job"
            );
            assert!(
                jobs.enqueue_calls().is_empty(),
                "a signature manifest must NOT enqueue any generic task"
            );
        });
    }

    /// **The acceptance for the signature path's claims.** One lifecycle
    /// call carries the referrer manifest, its own `primary_content` edge
    /// and the caller's `oci_subject` claim on the subject image.
    ///
    /// Both halves matter. The subject claim is the sharper one — it is a
    /// claim on the SUBJECT's bytes, and nothing re-derives a tree edge, so
    /// a referrer committed without it leaves a live signature over a
    /// collectable subject. The referrer's own `primary_content` edge is the
    /// one this narrow path never recorded at all: it commits status-`None`,
    /// outside the scan/quarantine lifecycle, which also means outside the
    /// GC's protected-evidence rule, so its bytes counted zero against
    /// themselves until the next refcount-reconcile sweep converged them.
    #[test]
    fn ingest_signature_manifest_commits_its_edges_with_the_transition() {
        let content: &[u8] = b"signature manifest with a subject claim";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();
        let subject: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, lifecycle, _storage, repos, _projections, _jobs, _artifacts, refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);

            let outcome = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    upstream_digest.clone(),
                    // `None` so the S3 re-verify hook stays a no-op: this
                    // test is about the edge, not the enqueue.
                    None,
                    &[ContentReferenceClaim {
                        target_content_hash: subject.clone(),
                        kind: "oci_subject".into(),
                        metadata: serde_json::json!({}),
                    }],
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect("signature-manifest ingest must succeed");
            let artifact = outcome.artifact;

            assert_eq!(
                lifecycle.ingest_edges().len(),
                1,
                "one transition carries the whole set"
            );
            assert_eq!(
                lifecycle.ingest_edge_kinds(),
                vec![
                    (
                        artifact.id,
                        "primary_content".to_string(),
                        upstream_digest.as_ref().to_owned()
                    ),
                    (
                        artifact.id,
                        "oci_subject".to_string(),
                        subject.as_ref().to_owned()
                    ),
                ],
                "the referrer's claim on its own bytes and on its subject's"
            );
            assert_eq!(refs.entry_count(), 2, "and both reached the index");
        });
    }

    /// The rollback half: a failed `oci_subject` edge fails the
    /// signature-manifest ingest outright, leaving no artifact and no event
    /// — not a committed referrer whose subject lost a claim.
    #[test]
    fn ingest_signature_manifest_failing_edge_rolls_back_the_transition() {
        let content: &[u8] = b"signature manifest whose subject claim fails";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();
        let subject: ContentHash = ZERO_HASH.parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, lifecycle, _storage, repos, _projections, _jobs, artifacts, refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);

            refs.fail_next_insert_for_kind(
                "oci_subject",
                DomainError::Invariant("synthetic failure: oci_subject insert".into()),
            );

            let err = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    upstream_digest.clone(),
                    None,
                    &[ContentReferenceClaim {
                        target_content_hash: subject,
                        kind: "oci_subject".into(),
                        metadata: serde_json::json!({}),
                    }],
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect_err("a failed subject claim must fail the ingest");
            assert!(
                matches!(err, AppError::Domain(DomainError::Invariant(_))),
                "expected AppError::Domain(Invariant), got {err:?}"
            );

            assert!(
                lifecycle.committed_transitions().is_empty(),
                "no transition may commit"
            );
            assert_eq!(
                refs.entry_count(),
                0,
                "the referrer's own primary_content edge, applied first, rolls back too"
            );
            assert!(
                artifacts
                    .find_by_repo_and_checksum(repo_id, &upstream_digest)
                    .await
                    .unwrap()
                    .is_none(),
                "no artifact row may survive"
            );
        });
    }

    /// Returns the `IngestOutcome.ingested_event_id` of a committed
    /// `ArtifactIngested` so the caller can chain `oci_subject` causation —
    /// matching `ingest_verified`'s `IngestOutcome` return shape.
    #[test]
    fn ingest_signature_manifest_returns_artifact_with_event_id() {
        let content: &[u8] = b"another referrer manifest";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, lifecycle, _storage, repos, _projections, jobs, _artifacts, _refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);

            let outcome = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    upstream_digest,
                    None, &[], // no subject in scope — the S3 hook is a no-op here
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect("ingest must succeed");

            assert_ne!(outcome.ingested_event_id, Uuid::nil());

            // Exactly one lifecycle commit, carrying ArtifactIngested only.
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "signature-manifest ingest commits exactly once (no quarantine batch)"
            );
            let kinds: Vec<&str> = transitions[0]
                .1
                .events
                .iter()
                .map(|e| e.event.event_type())
                .collect();
            assert_eq!(
                kinds,
                vec!["ArtifactIngested"],
                "the narrow path emits ArtifactIngested only — no ScanRequested/ChecksumVerified/Quarantined"
            );
            // The minted event_id matches the IngestOutcome.
            assert_eq!(
                transitions[0].1.events[0].event_id,
                outcome.ingested_event_id
            );
            // No jobs of any kind.
            assert!(lifecycle.scan_enqueues().is_empty());
            assert!(jobs.enqueue_calls().is_empty());
        });
    }

    /// A `put`-returned CAS hash that disagrees with the declared digest is
    /// a Conflict — the same fail-closed posture `ingest_verified` takes on
    /// a declared-digest mismatch. (The narrow path still content-addresses
    /// the manifest; a lie about the digest must not land.)
    #[test]
    fn ingest_signature_manifest_digest_mismatch_is_conflict() {
        let content: &[u8] = b"the real manifest bytes";
        // Declare a DIFFERENT digest than the bytes hash to.
        let wrong_digest: ContentHash = ("a".repeat(64)).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, lifecycle, _storage, repos, _projections, jobs, _artifacts, _refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);

            let err = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    wrong_digest,
                    None,
                    &[], // no subject in scope — the S3 hook is a no-op here
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect_err("a declared-digest mismatch must be rejected");
            assert!(
                matches!(err, AppError::Domain(DomainError::Conflict(_))),
                "digest mismatch must surface as Conflict, got {err:?}"
            );

            // Nothing committed, nothing enqueued.
            assert!(lifecycle.committed_transitions().is_empty());
            assert!(lifecycle.scan_enqueues().is_empty());
            assert!(jobs.enqueue_calls().is_empty());
        });
    }

    // =====================================================================
    // S3 — re-verify the subject on signature arrival (design §2 S3).
    // A subject-based signature referrer, on ingest, enqueues exactly ONE
    // best-effort `provenance-verify` for the SUBJECT artifact (resolved
    // from repo + subject.digest content hash). Best-effort / non-gating:
    // an unresolvable subject or an enqueue failure is a warn, never an
    // ingest error.
    // =====================================================================

    /// S3 happy path: a signature referrer whose `subject.digest`
    /// resolves to a seeded subject artifact enqueues exactly one
    /// `provenance-verify` carrying the SUBJECT's `artifact_id` (not the
    /// signature manifest's own id).
    #[test]
    fn ingest_signature_manifest_enqueues_subject_provenance_verify() {
        let content: &[u8] = b"cosign bundle referrer manifest bytes (s3)";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();
        // The subject image's content hash — a distinct, valid sha256.
        let subject_hash: ContentHash = ("b".repeat(64)).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _lifecycle, _storage, repos, _projections, jobs, artifacts, _refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);

            // Seed the SUBJECT artifact in the same repo with the subject
            // content hash so `find_by_repo_and_checksum` resolves it.
            let mut subject = sample_artifact(QuarantineStatus::Quarantined);
            subject.repository_id = repo_id;
            subject.sha256_checksum = subject_hash.clone();
            let subject_id = subject.id;
            artifacts.insert(subject);

            uc.ingest_signature_manifest(
                repo_id,
                oci_coords(),
                "application/vnd.oci.image.manifest.v1+json".into(),
                sample_actor(),
                serde_json::Value::Null,
                upstream_digest,
                Some(subject_hash),
                &[],
                content_stream(content),
                &sig_handler(),
            )
            .await
            .expect("signature-manifest ingest must succeed");

            // Exactly ONE generic enqueue: a provenance-verify for the
            // SUBJECT artifact id (system-driven, actor_id None).
            let calls = jobs.enqueue_calls();
            assert_eq!(
                calls.len(),
                1,
                "S3 enqueues exactly one provenance-verify for the subject"
            );
            let (kind, params, actor_id) = &calls[0];
            assert_eq!(kind, "provenance-verify");
            assert_eq!(
                params.get("artifact_id").and_then(|v| v.as_str()),
                Some(subject_id.to_string().as_str()),
                "the enqueue must carry the SUBJECT artifact id, not the signature manifest's"
            );
            assert!(
                actor_id.is_none(),
                "the signature-arrival hook is system-driven (no actor_id)"
            );
            // No idempotency key — a re-verify is a harmless idempotent
            // verdict.
            assert_eq!(jobs.enqueue_idem_keys(), vec![None]);
            // Both halves of the row, because this hook used to get
            // one of them wrong: it stamped `'ingest'`, so a
            // signature-arrival verify was indistinguishable from the
            // ingest-time backlog it is supposed to preempt. The
            // ordinal is the one the table decides for this pair, not a
            // re-typed number — and the claim that makes it worth
            // asserting is the relation beneath it: this row outranks
            // the one-per-ingest verify backlog it used to share an
            // ordinal with.
            assert_eq!(
                jobs.enqueue_trigger_sources(),
                vec![TriggerSource::Clearance.as_str().to_string()],
                "the signature-arrival verify must stamp its own trigger source, not borrow \
                 the ingest-time verify's"
            );
            assert_eq!(
                jobs.enqueue_priorities(),
                vec![queue_priority(
                    PROVENANCE_VERIFY_KIND,
                    CLEARANCE_TRIGGER_SOURCE
                )],
                "signature-arrival provenance-verify must enqueue at the ordinal the table \
                 decides for its own trigger source"
            );
            assert!(
                jobs.enqueue_priorities()[0]
                    > queue_priority(PROVENANCE_VERIFY_KIND, INGEST_TRIGGER_SOURCE),
                "it must outrank the ingest-time verify backlog, or a held artifact waits \
                 for the backlog rather than for its own verify"
            );
        });
    }

    /// S3 no-op: a signature referrer whose `subject.digest` resolves to
    /// NO artifact in this repository enqueues nothing (warn, not an
    /// error — the ingest still succeeds).
    #[test]
    fn ingest_signature_manifest_unresolvable_subject_is_noop_not_error() {
        let content: &[u8] = b"cosign bundle referrer manifest bytes (s3 noop)";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();
        // A subject hash that matches no seeded artifact.
        let subject_hash: ContentHash = ("c".repeat(64)).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _lifecycle, _storage, repos, _projections, jobs, _artifacts, _refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);
            // Deliberately seed NO subject artifact.

            let outcome = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    upstream_digest,
                    Some(subject_hash),
                    &[],
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect("an unresolvable subject is a no-op, not an ingest error");

            assert_eq!(outcome.artifact.quarantine_status, QuarantineStatus::None);
            assert!(
                jobs.enqueue_calls().is_empty(),
                "an unresolvable subject enqueues NOTHING (warn-and-continue no-op)"
            );
        });
    }

    /// S3 best-effort: a subject resolves but the enqueue itself fails —
    /// the ingest STILL succeeds (warn-and-continue; the S4 expiry
    /// backstop covers the lost enqueue).
    #[test]
    fn ingest_signature_manifest_subject_enqueue_failure_does_not_fail_ingest() {
        let content: &[u8] = b"cosign bundle referrer manifest bytes (s3 enqueue-fail)";
        let upstream_digest: ContentHash = sha256_of(content).parse().unwrap();
        let subject_hash: ContentHash = ("d".repeat(64)).parse().unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (uc, _lifecycle, _storage, repos, _projections, jobs, artifacts, _refs) =
                sig_make_use_case();
            let repo = oci_repo();
            let repo_id = repo.id;
            repos.insert(repo);

            let mut subject = sample_artifact(QuarantineStatus::Quarantined);
            subject.repository_id = repo_id;
            subject.sha256_checksum = subject_hash.clone();
            artifacts.insert(subject);

            // The subject resolves, but the enqueue port errors.
            jobs.fail_next_enqueue(DomainError::Invariant("boom".into()));

            let outcome = uc
                .ingest_signature_manifest(
                    repo_id,
                    oci_coords(),
                    "application/vnd.oci.image.manifest.v1+json".into(),
                    sample_actor(),
                    serde_json::Value::Null,
                    upstream_digest,
                    Some(subject_hash),
                    &[],
                    content_stream(content),
                    &sig_handler(),
                )
                .await
                .expect("a best-effort enqueue failure must NOT fail the ingest");

            assert_eq!(outcome.artifact.quarantine_status, QuarantineStatus::None);
            // The enqueue was attempted exactly once (and failed).
            assert_eq!(
                jobs.enqueue_calls().len(),
                1,
                "the enqueue is attempted once even though it fails"
            );
        });
    }

    /// `sig_make_use_case` — empty policy + provenance-capable {"oci"}, so
    /// the DEFAULT policy (24h quarantine + Trivy) and default
    /// ProvenanceMode would BOTH fire on the generic path; the narrow path
    /// must suppress them. Hands back the lifecycle + jobs + artifacts
    /// mocks.
    /// The `FormatHandler` the signature-manifest tests hand
    /// `ingest_signature_manifest` — `format_key = "oci"` to match
    /// [`oci_coords`], and a permissive declared max so these tests
    /// exercise the narrow path rather than its metadata cap. The
    /// cap's own boundary tests pin an explicit operator override
    /// instead.
    fn sig_handler() -> StubFormatHandler {
        StubFormatHandler::new("oci").with_max_bytes(10 * 1024 * 1024)
    }

    #[allow(clippy::type_complexity)]
    fn sig_make_use_case() -> (
        IngestUseCase,
        Arc<MockArtifactLifecycle>,
        Arc<MockStoragePort>,
        Arc<MockRepositoryRepository>,
        Arc<MockPolicyProjectionRepository>,
        Arc<MockJobsRepository>,
        Arc<MockArtifactRepository>,
        Arc<MockContentReferenceIndex>,
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_references = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = mock_lifecycle(&artifacts, &events, &content_references);
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_use_case = Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let policy_projections = Arc::new(MockPolicyProjectionRepository::new());
        let jobs = Arc::new(MockJobsRepository::default());

        let uc = IngestUseCase::new(
            storage.clone(),
            lifecycle.clone(),
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events),
            curation_rules,
            group_use_case,
            true,
            HashMap::new(),
            0,
            content_references.clone(),
            policy_projections.clone(),
            jobs.clone(),
            provenance_capable_formats(),
        );

        (
            uc,
            lifecycle,
            storage,
            repos,
            policy_projections,
            jobs,
            artifacts,
            content_references,
        )
    }
}
