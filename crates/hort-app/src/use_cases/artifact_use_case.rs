use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use hort_domain::entities::artifact::{Artifact, ArtifactMetadata, QuarantineStatus};
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::repository::Repository;
use hort_domain::entities::scan_policy::ScanPolicyProjection;
use hort_domain::error::DomainError;
use hort_domain::events::{
    system_actor, Actor, ArtifactDownloaded, DomainEvent, DownloadActor, StreamId,
};
use hort_domain::policy::{effective_quarantine_deadline, DefaultPolicy};
use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::constituent_status::{ConstituentStatusReader, TerminalConstituent};
use hort_domain::ports::event_store::{AppendEvents, EventStore, EventToAppend, ExpectedVersion};
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::policy_projection_repository::PolicyProjectionRepository;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::storage::StoragePort;
use hort_domain::serving::ServedFormats;
use hort_domain::types::{
    ByteRange, ContentHash, LimitedList, Page, PageRequest, LIMIT_LIST_MAX_ITEMS,
};

use crate::error::{AppError, AppResult};
use crate::event_store_publisher::EventStorePublisher;
use crate::metrics::{
    emit_download_audit_dropped, labels, values, DownloadAuditDropResult, DownloadResult,
};
use crate::use_cases::index_filters::HeldVisibility;
use crate::use_cases::policy_resolution::resolve_active_policy_for_repo;
use crate::use_cases::quarantine_hold::resolve_transient_hold;
use crate::use_cases::read_artifact_stream;
use crate::use_cases::repository_access::{AccessLevel, RepositoryAccessUseCase};
use crate::use_cases::scan_history::last_rejection_reason;

/// Opt-in download-audit gate.
///
/// `ArtifactUseCase` holds an `Option<DownloadAuditGate>` so legacy /
/// test deployments that wire no event store keep working with the
/// audit-emit logic short-circuited — the same optional-builder shape
/// as [`AuthenticateUseCase`]'s `AuthEventGate` /
/// `with_audit_events`. There is no throttle handle here (contrast
/// `AuthEventGate`'s ephemeral store): the per-repository
/// `download_audit_enabled` opt-in IS the volume control.
struct DownloadAuditGate {
    events: Arc<EventStorePublisher>,
}

// ---------------------------------------------------------------------------
// Where an artifact's upload-payload metadata lives — the one answer
// ---------------------------------------------------------------------------

/// Resolve the full upload-payload metadata for an artifact row,
/// transparently following a `metadata_blob` reference when present.
///
/// Two shapes:
/// - `row.metadata_blob == None` — the row's `metadata` field IS the
///   full payload (it fit in the `ArtifactIngested` event). Returned
///   verbatim; no CAS round-trip.
/// - `row.metadata_blob == Some(hash)` — the row's `metadata` holds at
///   most the handler-extracted summary and the full payload lives in
///   CAS. Stream the blob, collect, deserialise.
///
/// **This is the only place in production that reads either of those
/// two fields**, enforced by
/// `crates/hort-app/tests/payload_metadata_reads_use_the_accessor.rs`.
/// Ask unconditionally: the `None` arm is a clone with no I/O, so a
/// caller gains nothing by checking first and takes on a case
/// distinction that keeps changing — which rows are blob-backed is not
/// fixed, and a spilled row whose summary did not fit either leaves
/// `metadata` as `Null`, so a hand-rolled `else` arm serves a reader
/// nothing.
///
/// **There is no "summary fields are enough" shortcut.** A reader that
/// wants one field (`requires_python` off PyPI's `pkg_info`, OCI's
/// `oci_media_type`, the SBOM input for a Tier-A scan) still comes
/// through here, because a row's `metadata` is not a summary by
/// construction: for a format whose strategy is
/// `MetadataStrategy::Inline` there is no summary extractor at all, so
/// the spill leaves `Null` and a direct read yields no field rather
/// than a smaller one. Those three readers each used to take the
/// shortcut, and each answered a client with silence — an omitted
/// `data-requires-python`, a default media type, an empty SBOM — in
/// exactly the case where the payload was largest.
///
/// Takes the port rather than a use case so that a caller holding only
/// outbound ports reaches it: `ScanOrchestrationUseCase` has a
/// `StoragePort` and an `ArtifactMetadataRepository` and no
/// `ArtifactUseCase`, and the alternative — letting it resolve the pair
/// itself off its own `storage` — is the second answer this function
/// exists to prevent. [`ArtifactUseCase::load_full_metadata`] is the
/// method wrapper the HTTP format crates call, since `AppContext`'s
/// `storage` is `pub(crate)` and off-limits to them (ADR 0008).
///
/// A malformed blob in CAS surfaces as [`AppError::Storage`] (not
/// Domain) because the CAS write-time SHA-256 guarantee has held but
/// the bytes no longer round-trip as JSON — that's an integrity
/// failure of the blob store, not a business-logic error. The
/// message is intentionally terse; the blob hash is in the row the
/// caller already holds, and surfacing it in the error string would
/// leak the addressable identifier into error-channel logs.
#[tracing::instrument(skip(storage, row), fields(artifact_id = %row.artifact_id))]
pub(crate) async fn load_full_metadata(
    storage: &dyn StoragePort,
    row: &ArtifactMetadata,
) -> AppResult<serde_json::Value> {
    match &row.metadata_blob {
        None => Ok(row.metadata.clone()),
        Some(hash) => {
            let mut stream = storage
                .get(hash)
                .await
                .map_err(|e| AppError::Storage(e.to_string()))?;
            let mut buf = Vec::new();
            stream
                .read_to_end(&mut buf)
                .await
                .map_err(|e| AppError::Storage(format!("metadata blob read failed: {e}")))?;
            serde_json::from_slice(&buf)
                .map_err(|_| AppError::Storage("metadata blob deserialisation failed".into()))
        }
    }
}

/// Application use case for artifact read, download, and delete operations.
pub struct ArtifactUseCase {
    artifacts: Arc<dyn ArtifactRepository>,
    storage: Arc<dyn StoragePort>,
    repositories: Arc<dyn RepositoryRepository>,
    /// Cardinality safety valve mirroring the `METRICS_INCLUDE_REPOSITORY_LABEL`
    /// env var. When false, every metric emission from this use case sets
    /// `repository = "_all"` ([`values::REPOSITORY_ALL`]).
    include_repository_label: bool,
    /// Composed for the `find_visible_*` and
    /// `list_*_visible` extensions. `Option` so existing call sites
    /// (`new(4 args)`) keep compiling — they get `None` and never call
    /// the new methods. The OCI path wires this via
    /// [`Self::with_repository_access`] in the composition root.
    repository_access: Option<Arc<RepositoryAccessUseCase>>,
    /// Composed for [`Self::batch_metadata`].
    /// Optional for the same backward-compat reason as
    /// [`Self::repository_access`]. Wired via
    /// [`Self::with_artifact_metadata`].
    artifact_metadata: Option<Arc<dyn ArtifactMetadataRepository>>,
    /// Opt-in download-audit emit
    /// gate. `None` when unwired (legacy / test deployments) — the
    /// emit logic short-circuits. Wired via [`Self::with_audit_events`]
    /// (production composition root only).
    audit_events: Option<DownloadAuditGate>,
    /// Composed for [`Self::hydrate_quarantine_deadline`] (issue #76
    /// item 2/2). Same optional-builder shape as
    /// [`Self::repository_access`] / [`Self::artifact_metadata`]:
    /// `None` for call sites that never construct a `Quarantined`
    /// artifact (the overwhelming majority of this file's own tests),
    /// which fall back to [`DefaultPolicy::quarantine_duration_secs`]
    /// exactly as the wired-but-no-active-policy case does. A call site
    /// that *does* reach a quarantine-deadline computation with this
    /// unwired gets a `tracing::warn!` out of
    /// [`Self::resolve_quarantine_window`], because the fallback there
    /// is not a resolved policy and a `Retry-After` derived from it
    /// reports the default rather than the configured window. The
    /// production composition root always wires this via
    /// [`Self::with_policy_projections`], so that warning is a
    /// test-harness signal, never a deployed one.
    policy_projections: Option<Arc<dyn PolicyProjectionRepository>>,
    /// Read-only event-store handle for **the artifact's own stream**,
    /// consumed by [`Self::hydrate_quarantine_deadline`] to resolve the
    /// transient read-path fields that are derived from it rather than
    /// stored on the `artifacts` projection. Two consumers today, both
    /// reading the same stream of the same artifact for the same kind of
    /// field:
    ///
    /// - [`Artifact::provenance_hold_indefinite`] — whether an
    ///   already-expired hold is waiting on a signature rather than on
    ///   the clock (ADR 0039 D5); and
    /// - [`Artifact::rejection_reason`] — the axis a `Rejected` artifact
    ///   was rejected on, which no `row -> Artifact` load can carry
    ///   (`hort-adapters-postgres`'s mapper yields `None`
    ///   unconditionally) and which the format crates must not read a
    ///   stream for themselves (ADR 0008).
    ///
    /// One handle rather than one per consumer: the type is a plain
    /// [`EventStore`] and a second field would wire the identical handle
    /// twice and let the two drift.
    ///
    /// Same optional-builder shape as [`Self::policy_projections`]:
    /// `None` leaves both fields at their load-time defaults —
    /// `provenance_hold_indefinite` stays `false` (the pre-amendment
    /// behaviour: every hold advertises a computed `Retry-After`) and
    /// `rejection_reason` stays unset, which
    /// [`Self::hydrate_rejection_reason`] warns about because an unwired
    /// port is not an answer about the stream. The production
    /// composition root always wires it via
    /// [`Self::with_artifact_stream_events`].
    artifact_stream_events: Option<Arc<dyn EventStore>>,
    /// The catalog read behind [`Self::content_verdict`] — "is a
    /// terminal verdict standing against these bytes in this
    /// repository?", which both download gates ask after the asked
    /// row's own status has admitted it.
    ///
    /// `Option` for the same construction-site reason as the fields
    /// above, but **not** with the same unwired semantics: the two
    /// fields above degrade a derived read-path field, where this one
    /// gates whether withheld content is served. So
    /// [`Self::constituents`] errors when it is unwired and the
    /// download refuses, rather than the gate quietly not running —
    /// see [`Self::content_verdict`]. Wired via
    /// [`Self::with_constituent_status`].
    constituent_status: Option<Arc<dyn ConstituentStatusReader>>,
}

impl ArtifactUseCase {
    pub fn new(
        artifacts: Arc<dyn ArtifactRepository>,
        storage: Arc<dyn StoragePort>,
        repositories: Arc<dyn RepositoryRepository>,
        include_repository_label: bool,
    ) -> Self {
        Self {
            artifacts,
            storage,
            repositories,
            include_repository_label,
            repository_access: None,
            artifact_metadata: None,
            audit_events: None,
            policy_projections: None,
            artifact_stream_events: None,
            constituent_status: None,
        }
    }

    /// Wire the [`ConstituentStatusReader`] both download gates ask the
    /// content-level question through ([`Self::content_verdict`]).
    ///
    /// Unlike the other `with_*` builders this one is not optional in
    /// effect: a use case without it refuses every download rather than
    /// serving one past an unasked gate.
    #[must_use]
    pub fn with_constituent_status(mut self, reader: Arc<dyn ConstituentStatusReader>) -> Self {
        self.constituent_status = Some(reader);
        self
    }

    /// The wired [`ConstituentStatusReader`], for a composition that
    /// rebuilds this use case out of an existing one's parts rather than
    /// out of its own (the `hort-http-core` test-support `with_access`
    /// helper does exactly that). Returning it keeps the rebuilt use
    /// case's gate wired; dropping it would leave a rebuilt context
    /// refusing every download.
    #[must_use]
    pub fn constituent_status(&self) -> Option<Arc<dyn ConstituentStatusReader>> {
        self.constituent_status.clone()
    }

    /// Wire the read-only [`EventStore`] handle
    /// [`Self::hydrate_quarantine_deadline`] reads the artifact's own
    /// stream through — the provenance side of an expired hold (ADR 0039
    /// D5) and the rejection axis of a `Rejected` artifact. See
    /// [`Self::artifact_stream_events`] for why both consumers share one
    /// handle, and [`Self::with_repository_access`] for the
    /// optional-field rationale.
    #[must_use]
    pub fn with_artifact_stream_events(mut self, events: Arc<dyn EventStore>) -> Self {
        self.artifact_stream_events = Some(events);
        self
    }

    /// Wire the [`PolicyProjectionRepository`] port consumed by
    /// [`Self::hydrate_quarantine_deadline`] (issue #76 item 2/2). See
    /// [`Self::with_repository_access`] for the optional-field
    /// rationale — the production composition root always calls this;
    /// tests that never construct a `Quarantined` artifact through
    /// `find_visible_by_path` / `find_visible_by_id` can skip it.
    #[must_use]
    pub fn with_policy_projections(
        mut self,
        policy_projections: Arc<dyn PolicyProjectionRepository>,
    ) -> Self {
        self.policy_projections = Some(policy_projections);
        self
    }

    /// Enable opt-in download-audit emits.
    /// Wires the [`EventStorePublisher`] handle used to `append`
    /// one [`ArtifactDownloaded`] event per served download **when the
    /// served artifact's `Repository.download_audit_enabled` is true**.
    /// Fail-open: an append error never blocks the download.
    ///
    /// Same builder shape as [`Self::with_repository_access`] /
    /// `AuthenticateUseCase::with_audit_events` so every existing
    /// `ArtifactUseCase::new(..)` call site stays compiling unchanged;
    /// only the production composition root opts in.
    #[must_use]
    pub fn with_audit_events(mut self, events: Arc<EventStorePublisher>) -> Self {
        self.audit_events = Some(DownloadAuditGate { events });
        self
    }

    /// Wire the composed [`RepositoryAccessUseCase`].
    ///
    /// Methods that need it (`find_visible_by_path`, `find_visible_by_id`,
    /// `list_by_raw_name_visible`, `list_distinct_names_visible`) return
    /// [`AppError::Repository`] when called against a use case whose
    /// access port was not wired — that signals a composition-root bug
    /// (`new` was called instead of `with_repository_access`). Phase 1
    /// composition keeps both call sites alive.
    #[must_use]
    pub fn with_repository_access(mut self, access: Arc<RepositoryAccessUseCase>) -> Self {
        self.repository_access = Some(access);
        self
    }

    /// Wire the [`ArtifactMetadataRepository`] port consumed by
    /// [`Self::batch_metadata`]. See [`Self::with_repository_access`]
    /// for the optional-field rationale.
    #[must_use]
    pub fn with_artifact_metadata(mut self, metadata: Arc<dyn ArtifactMetadataRepository>) -> Self {
        self.artifact_metadata = Some(metadata);
        self
    }

    /// Resolve the `repository` metric label — see
    /// [`values::REPOSITORY_ALL`] / [`values::REPOSITORY_UNKNOWN`].
    fn repo_label(&self, repo_key: Option<&str>) -> String {
        if !self.include_repository_label {
            values::REPOSITORY_ALL.to_string()
        } else {
            repo_key.unwrap_or(values::REPOSITORY_UNKNOWN).to_string()
        }
    }

    /// Resolve the `format` metric label. Falls back to
    /// [`values::FORMAT_UNKNOWN`] when the artifact/repo lookup fails before
    /// the format could be resolved.
    fn format_label(format: Option<&str>) -> String {
        format.unwrap_or(values::FORMAT_UNKNOWN).to_string()
    }

    /// Load an artifact by id with its transient read-path fields
    /// resolved — the quarantine deadline, the ADR 0039 D5
    /// "no self-resolving deadline" flag, and a `Rejected` row's
    /// rejection axis.
    ///
    /// All three of those are resolved by
    /// [`Self::hydrate_quarantine_deadline`], the one hydration point
    /// [`Self::find_visible_by_path`] / [`Self::find_visible_by_id`] /
    /// [`Self::find_in_repo_by_hash`] also take, so a consumer cannot
    /// tell from the row which load path produced it. That is the
    /// load-bearing property, not a tidiness one: `hort-http-oci`'s
    /// bounded-await poll loop (`maybe_bounded_await_release`) refreshes
    /// a visibility-checked row through this method and feeds the result
    /// into the same handler gate, so an unhydrated return here would
    /// make the OCI refusal of a blob rejected *inside* the wait answer
    /// without its axis — and fire the D6 `error!` as a false alarm on a
    /// perfectly healthy rejection.
    ///
    /// **Authorization is the caller's.** This is the one loader that
    /// checks no repository visibility: its production caller re-reads a
    /// row it already resolved through `find_visible_by_path`. A
    /// request-supplied id belongs in [`Self::find_visible_by_id`].
    ///
    /// Costs exactly what the hydration costs: nothing beyond the row
    /// read for a status that is neither `Quarantined` nor `Rejected`;
    /// one policy resolution for a held row, plus one bounded stream read
    /// once that hold's window has elapsed under
    /// `provenance_mode: Required`; one bounded stream read for a
    /// `Rejected` row. A caller polling in a loop pays that per poll.
    #[tracing::instrument(skip(self))]
    pub async fn get_by_id(&self, id: Uuid) -> AppResult<Artifact> {
        let artifact = self.artifacts.find_by_id(id).await?;
        self.hydrate_quarantine_deadline(artifact).await
    }

    /// Find an artifact by SHA-256 checksum.
    #[tracing::instrument(skip(self))]
    pub async fn find_by_checksum(&self, sha256: &ContentHash) -> AppResult<Option<Artifact>> {
        Ok(self.artifacts.find_by_checksum(sha256).await?)
    }

    /// List artifacts in a repository.
    #[tracing::instrument(skip(self))]
    pub async fn list_by_repository(
        &self,
        repository_id: Uuid,
        page: PageRequest,
    ) -> AppResult<Page<Artifact>> {
        Ok(self
            .artifacts
            .list_by_repository(repository_id, page)
            .await?)
    }

    /// List artifacts by **raw** (client-supplied) name, with a drift-
    /// resilience fallback. The two-step logic is:
    ///
    /// 1. Call `handler.normalize_name(raw_name)` to derive the current
    ///    normalised form, then `find_by_name_in_repo(repo, normalised)`.
    /// 2. If step 1 returns a non-empty `Vec`, return it unchanged.
    /// 3. Otherwise fall back to `find_by_name_as_published(repo, raw_name)`
    ///    — the exact client-supplied form is stored on every artifact row.
    ///    If the fallback finds rows, the current normalisation
    ///    function has drifted from whatever was active at ingest. Emit an
    ///    `info!` log naming the repo, raw name, current normalised form,
    ///    and count of recovered rows so operators can detect drift in the
    ///    wild, then return the fallback rows.
    ///
    /// **Every handler's index/packument lookup must call this method** —
    /// calling `find_by_name_in_repo` directly from a handler re-introduces
    /// the silent-unreachability hole this method exists to close.
    ///
    /// Internally iterates the paginated port
    /// methods up to [`LIMIT_LIST_MAX_ITEMS`] and discards the
    /// truncation flag (callers that need it use
    /// [`Self::list_by_raw_name_limited`]). The cap is a defence-in-depth
    /// ceiling, not a normal mode; if a single package legitimately
    /// exceeds 10 000 versions the operator should review the
    /// pull-through retention policy.
    #[tracing::instrument(skip(self, handler))]
    pub async fn list_by_raw_name(
        &self,
        repository_id: Uuid,
        handler: &dyn FormatHandler,
        raw_name: &str,
    ) -> AppResult<Vec<Artifact>> {
        Ok(self
            .list_by_raw_name_limited(repository_id, handler, raw_name)
            .await?
            .items)
    }

    /// Truncation-aware variant of [`Self::list_by_raw_name`]. Returns a
    /// [`LimitedList`] whose `truncated` flag fires when the iterating
    /// loop hit [`LIMIT_LIST_MAX_ITEMS`] without exhausting the
    /// underlying result set. PyPI's simple-index handler emits a
    /// `Warning: 299` HTTP header when this fires, so SIEM tooling can
    /// pick up the defence-in-depth bound's ignition.
    #[tracing::instrument(skip(self, handler))]
    pub async fn list_by_raw_name_limited(
        &self,
        repository_id: Uuid,
        handler: &dyn FormatHandler,
        raw_name: &str,
    ) -> AppResult<LimitedList<Artifact>> {
        let normalised = handler.normalize_name(raw_name);
        let primary = {
            let normalised_ref = normalised.as_str();
            iterate_pages_capped(LIMIT_LIST_MAX_ITEMS as usize, |page| async move {
                Ok(self
                    .artifacts
                    .find_by_name_in_repo(repository_id, normalised_ref, page)
                    .await?)
            })
            .await?
        };
        if !primary.items.is_empty() {
            if primary.truncated {
                tracing::warn!(
                    %repository_id,
                    raw_name,
                    cap = LIMIT_LIST_MAX_ITEMS,
                    "list_by_raw_name primary result set truncated at cap"
                );
            }
            return Ok(primary);
        }

        let fallback = iterate_pages_capped(LIMIT_LIST_MAX_ITEMS as usize, |page| async move {
            Ok(self
                .artifacts
                .find_by_name_as_published(repository_id, raw_name, page)
                .await?)
        })
        .await?;
        if !fallback.items.is_empty() {
            tracing::info!(
                %repository_id,
                raw_name,
                current_normalised = %normalised,
                recovered = fallback.items.len(),
                "normalisation drift detected: primary lookup missed, \
                 fallback via name_as_published recovered rows"
            );
            if fallback.truncated {
                tracing::warn!(
                    %repository_id,
                    raw_name,
                    cap = LIMIT_LIST_MAX_ITEMS,
                    "list_by_raw_name fallback result set truncated at cap"
                );
            }
        }
        Ok(fallback)
    }

    /// Delete an artifact by ID — an event-sourced **soft delete**.
    ///
    /// The `artifacts` row is retained with `deleted_at` set and an
    /// `ArtifactDeleted` event is appended to the artifact's own stream,
    /// atomically, attributed to `actor`.
    ///
    /// The CAS blob is untouched **by this call**: blob lifetime is
    /// refcount-gated GC, because another artifact may reference the same
    /// bytes. The `ArtifactDeleted` event is itself the byte-release work
    /// item — `PurgeUseCase::process_expired` consumes it exactly as it
    /// consumes an `ArtifactExpired`, removing this artifact's
    /// `content_references` source edges and deleting the blob only once
    /// nothing claims the hash under the blob lock — no cross-`kind`
    /// reference row, and no GC-protected artifact holding the hash
    /// without one. Because the event commits
    /// in the same transaction as `deleted_at`, the retirement and the
    /// work item authorising the byte release cannot come apart.
    ///
    /// `actor` is threaded from the authenticated request principal so the
    /// terminal transition is attributable. Deleting an absent or
    /// already-deleted artifact yields `NotFound` and appends nothing.
    #[tracing::instrument(skip(self, actor))]
    pub async fn delete(&self, id: Uuid, actor: Actor) -> AppResult<()> {
        let attribution = actor.to_string();
        self.artifacts.delete(id, actor).await?;
        // Logged only after the transition committed — a state change
        // that never happened must not appear in the audit trail.
        tracing::info!(artifact_id = %id, actor = %attribution, "artifact deleted");
        Ok(())
    }

    // -- the verdict over the bytes ------------------------------------------

    /// The strongest **terminal** verdict standing against an artifact's
    /// own content inside its own repository, or [`None`] when nothing
    /// terminal binds those bytes.
    ///
    /// # Why the download gate asks this at all
    ///
    /// A scan verdict is a statement about **bytes**, not about a
    /// catalog row: one verdict per content, narrowed to the strictest
    /// available. `artifacts` is unique on `(repository_id, path)` and
    /// not on the checksum, so one repository legitimately holds several
    /// live rows over one hash — an OCI blob and a manifest sharing
    /// bytes, or the same layer bound by two image names, each row
    /// carrying its own status because each was last scanned at its own
    /// time. [`Artifact::is_downloadable`] reads one row, so without
    /// this the same bytes were served under one name while a terminal
    /// verdict stood against them under another.
    ///
    /// # Why it is read-side, and in this layer
    ///
    /// Propagating a *rejection* across the rows over one hash is safe;
    /// propagating `Released` is not, because each row carries its own
    /// quarantine-window anchor and one row reaching `Released` says
    /// nothing about a sibling still inside its own window. A write-side
    /// fold would therefore be rejection-only and a read-side
    /// strictest-wins query would still be needed for the hold states.
    /// One read-side fold is both simpler and complete.
    ///
    /// It lives here rather than in [`hort_domain`] because it needs a
    /// port and the domain layer has no I/O (ADR 0001), and it lives
    /// beside the download gates rather than in a format crate because
    /// the invariant is about bytes and says nothing about protocols —
    /// one fold here holds for every format.
    ///
    /// # What it asks, and what it must not
    ///
    /// Exactly the question
    /// [`ConstituentStatusReader::strongest_terminal_constituent`]
    /// already answers, with the artifact's own checksum as a
    /// one-element closure: live rows only (`deleted_at IS NULL`,
    /// matching every live read), scoped to this repository, ranked by
    /// the domain's refusal precedence. No new port and no new
    /// statement — a second selection over the same question is a second
    /// place for "strictest wins" to be decided differently.
    ///
    /// Repository scope is the artifact's own and is deliberately not
    /// widened: a verdict is reached under a repository's policy, and
    /// another repository's policy is another operator's decision.
    ///
    /// # This only ever adds a refusal
    ///
    /// The answer can only be [`QuarantineStatus::Rejected`] or
    /// [`QuarantineStatus::ScanIndeterminate`] — the port matches rows
    /// against [`QuarantineStatus::is_terminal`] — so a [`Some`] here is
    /// always a refusal and a [`None`] never releases anything. Both
    /// gates run the row's own [`Artifact::is_downloadable`] first, so a
    /// row that is itself held stays held under its own status and its
    /// own refusal shape, and this question is only asked about a row
    /// that would otherwise have been served.
    ///
    /// # Unwired fails closed
    ///
    /// An unwired reader is a composition-root bug, and the honest
    /// answer to "is a verdict standing against these bytes?" from a use
    /// case that cannot look is not "no". It errors, exactly as
    /// [`Self::access`] does for its own port, rather than skipping the
    /// gate — the alternative is a deployment serving withheld content
    /// with nothing failing.
    pub async fn content_verdict(
        &self,
        artifact: &Artifact,
    ) -> AppResult<Option<TerminalConstituent>> {
        let reader = self.constituents()?;
        reader
            .strongest_terminal_constituent(
                artifact.repository_id,
                std::slice::from_ref(&artifact.sha256_checksum),
            )
            .await
            .map_err(AppError::Domain)
    }

    /// Borrow the wired [`ConstituentStatusReader`] or surface a
    /// composition-root error — see [`Self::content_verdict`] for why an
    /// unwired port is an error rather than a skipped gate.
    fn constituents(&self) -> AppResult<&Arc<dyn ConstituentStatusReader>> {
        self.constituent_status.as_ref().ok_or_else(|| {
            AppError::Repository(
                "ConstituentStatusReader not wired — call `with_constituent_status` in composition"
                    .into(),
            )
        })
    }

    /// The refusal message a content-level verdict produces, written
    /// once so both download gates say the same thing.
    ///
    /// It names the **verdict that won**, which is the one thing a
    /// reader cannot recover from the row they asked about: that row's
    /// own status is servable, so a message quoting it would describe a
    /// state nothing refused. Distinct wording from the row-own gate's
    /// so an operator can tell the two refusals apart in a log without
    /// correlating ids.
    fn content_verdict_refusal(artifact_id: Uuid, verdict: &TerminalConstituent) -> String {
        format!(
            "artifact {artifact_id} is not downloadable: a {} verdict stands against its \
             content {} in this repository",
            verdict.status, verdict.content_hash
        )
    }

    /// Download an artifact's content as a stream.
    ///
    /// Returns the artifact metadata and a content stream. Blocks download
    /// if the artifact is quarantined or rejected.
    ///
    /// `actor` is the already-resolved request principal threaded from
    /// the inbound format handler — it
    /// is the *subject* attribution for the opt-in `ArtifactDownloaded`
    /// audit event when the served repository has
    /// `download_audit_enabled = true`. `None` ⇒ anonymous pull
    /// (recorded as [`DownloadActor::Anonymous`] — no audit-log gaps).
    /// It does NOT gate the download (reads are anonymous-by-default;
    /// per-resource visibility was already enforced by the handler's
    /// `find_visible_by_*` hop) — it is audit attribution only.
    #[tracing::instrument(skip(self, actor))]
    pub async fn download(
        &self,
        artifact_id: Uuid,
        actor: Option<&CallerPrincipal>,
    ) -> AppResult<(Artifact, Box<dyn AsyncRead + Send + Unpin>)> {
        let started = Instant::now();
        let outcome = self.download_inner(artifact_id, actor).await;

        let elapsed = started.elapsed().as_secs_f64();
        // Apply the cardinality-safety-valve and the FORMAT_UNKNOWN fallback
        // at the emission boundary; the inner pipeline carries `Option<String>`
        // for both so the sentinel policy lives in exactly one place.
        let (result_label, format_label, repository_label): (&'static str, String, String) =
            match &outcome {
                Ok(ctx) => (
                    DownloadResult::Success.as_str(),
                    Self::format_label(Some(&ctx.format)),
                    self.repo_label(Some(&ctx.repo_key)),
                ),
                Err(DownloadFailure {
                    result,
                    format,
                    repo_key,
                    ..
                }) => (
                    result.as_str(),
                    Self::format_label(format.as_deref()),
                    self.repo_label(repo_key.as_deref()),
                ),
            };

        metrics::counter!(
            "hort_download_total",
            labels::FORMAT => format_label.clone(),
            labels::REPOSITORY => repository_label,
            labels::RESULT => result_label,
        )
        .increment(1);
        metrics::histogram!(
            "hort_download_duration_seconds",
            labels::FORMAT => format_label,
        )
        .record(elapsed);

        match outcome {
            Ok(ctx) => Ok((ctx.artifact, ctx.stream)),
            Err(failure) => Err(failure.error),
        }
    }

    async fn download_inner(
        &self,
        artifact_id: Uuid,
        actor: Option<&CallerPrincipal>,
    ) -> Result<DownloadOk, DownloadFailure> {
        let artifact = self.artifacts.find_by_id(artifact_id).await.map_err(|e| {
            let result = match &e {
                DomainError::NotFound { .. } => DownloadResult::NotFound,
                _ => DownloadResult::StorageError,
            };
            DownloadFailure {
                error: AppError::Domain(e),
                result,
                // Format/repository unknown at this stage — the outer
                // `download` applies FORMAT_UNKNOWN / REPOSITORY_UNKNOWN
                // sentinels (or REPOSITORY_ALL when the flag is disabled).
                format: None,
                repo_key: None,
            }
        })?;

        let repository = self
            .repositories
            .find_by_id(artifact.repository_id)
            .await
            .ok();
        let (format, repo_key): (Option<String>, Option<String>) = match &repository {
            Some(r) => (Some(r.format.to_string()), Some(r.key.clone())),
            None => (None, None),
        };

        if !artifact.is_downloadable() {
            let result = match artifact.quarantine_status {
                QuarantineStatus::Quarantined => DownloadResult::Quarantined,
                QuarantineStatus::Rejected => DownloadResult::Rejected,
                // Any other state that is_downloadable() forbids.
                _ => DownloadResult::Rejected,
            };
            return Err(DownloadFailure {
                error: AppError::Domain(DomainError::Forbidden(format!(
                    "artifact {} is not downloadable (status: {})",
                    artifact_id, artifact.quarantine_status
                ))),
                result,
                format,
                repo_key,
            });
        }

        // The same gate asked about the **bytes** rather than about this
        // row. See [`Self::content_verdict`]: a verdict is about content,
        // so a sibling row over the same checksum carrying a terminal one
        // withholds these bytes under every name that binds them.
        match self.content_verdict(&artifact).await {
            Ok(None) => {}
            Ok(Some(verdict)) => {
                return Err(DownloadFailure {
                    error: AppError::Domain(DomainError::Forbidden(Self::content_verdict_refusal(
                        artifact_id,
                        &verdict,
                    ))),
                    result: DownloadResult::Rejected,
                    format,
                    repo_key,
                });
            }
            Err(e) => {
                // Fail closed (ADR 0007): an unanswered question about
                // these bytes is not an answer in their favour. Counted
                // as `storage_error` and not as `rejected` — the two
                // verdict buckets mean "a verdict withheld this", and a
                // read hort could not complete is not one. No new label
                // value, so the catalogued `result` arity is unchanged.
                return Err(DownloadFailure {
                    error: e,
                    result: DownloadResult::StorageError,
                    format,
                    repo_key,
                });
            }
        }

        let stream = self
            .storage
            .get(&artifact.sha256_checksum)
            .await
            .map_err(|e| DownloadFailure {
                error: AppError::Storage(e.to_string()),
                result: DownloadResult::StorageError,
                format: format.clone(),
                repo_key: repo_key.clone(),
            })?;

        tracing::debug!(%artifact_id, hash = %artifact.sha256_checksum, "download");

        // Opt-in download-audit emit.
        // AFTER the is_downloadable() gate AND after the content stream
        // is obtained (a quarantined / storage-failed pull is not a
        // "served download"), BEFORE returning the stream. Fail-open:
        // an append error never blocks the download — the audit trail
        // is "as-good-as-it-can-be", not "must-succeed-before-serve"
        // (mirrors `maybe_append_auth_event`'s best-effort contract).
        // No-op unless the gate is wired AND the served repository
        // opted in (`download_audit_enabled`). The opt-in flag is the
        // volume control; there is no throttle.
        if let (Some(gate), Some(repo)) = (&self.audit_events, repository.as_ref()) {
            if repo.download_audit_enabled {
                let occurred_at = Utc::now();
                let download_actor = match actor {
                    Some(p) => DownloadActor::User {
                        user_id: p.user_id,
                        external_id: p.external_id.clone(),
                    },
                    None => DownloadActor::Anonymous,
                };
                let event = ArtifactDownloaded {
                    artifact_id: artifact.id,
                    repository_id: repo.id,
                    content_hash: artifact.sha256_checksum.clone(),
                    actor: download_actor,
                    occurred_at,
                };
                let batch = AppendEvents {
                    // Per-(repo, UTC-date) stream — NEVER the artifact
                    // aggregate/lifecycle stream (audit streams stay
                    // out of aggregate streams — ADR 0002; asserted in
                    // tests).
                    stream_id: StreamId::download_audit(repo.id, occurred_at.date_naive()),
                    expected_version: ExpectedVersion::Any,
                    events: vec![EventToAppend::new(DomainEvent::ArtifactDownloaded(event))],
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    // The batch recorder is `system_actor()` (the
                    // recorder); the subject rides the payload
                    // `DownloadActor` (decision A — mirrors
                    // `AuthenticationAttempted`).
                    actor: system_actor(),
                };
                if let Err(e) = gate.events.append(batch).await {
                    // Fail-open: serve the stream anyway. NO routine-
                    // success log on the Ok path (high-volume served-
                    // download path); only the drop path is observable.
                    tracing::warn!(
                        audit_write_failed = true,
                        error = %e,
                        repository_id = %repo.id,
                        "download audit append failed; download served"
                    );
                    emit_download_audit_dropped(
                        &Self::format_label(format.as_deref()),
                        &self.repo_label(repo_key.as_deref()),
                        DownloadAuditDropResult::AppendError,
                    );
                }
            }
        }

        // `Ok` path always has both format and repo_key resolved — inner code
        // only reaches here after a successful repository lookup.
        Ok(DownloadOk {
            artifact,
            stream,
            format: format.unwrap_or_default(),
            repo_key: repo_key.unwrap_or_default(),
        })
    }

    /// Resolve the full upload-payload metadata for an artifact row,
    /// transparently following a `metadata_blob` reference when present.
    ///
    /// Thin wrapper over the module-level [`load_full_metadata`], which
    /// is where the resolution actually lives so that a use case holding
    /// only ports — `ScanOrchestrationUseCase` has a `StoragePort` and an
    /// `ArtifactMetadataRepository` but no `ArtifactUseCase` — reaches
    /// the same one answer instead of re-deriving it. See that function
    /// for the contract.
    pub async fn load_full_metadata(&self, row: &ArtifactMetadata) -> AppResult<serde_json::Value> {
        load_full_metadata(self.storage.as_ref(), row).await
    }

    // -- visibility-aware extensions ----------------------------------------

    /// Borrow the wired [`RepositoryAccessUseCase`] or surface a
    /// composition-root error.
    fn access(&self) -> AppResult<&Arc<RepositoryAccessUseCase>> {
        self.repository_access.as_ref().ok_or_else(|| {
            AppError::Repository(
                "RepositoryAccessUseCase not wired — call `with_repository_access` in composition"
                    .into(),
            )
        })
    }

    /// Resolve an artifact by `(repo_key, path)` after confirming the repo
    /// is one a route serving `served` answers for and Read is visible on
    /// it. Returns `NotFound` indistinguishably for missing repo, unserved
    /// repo, invisible repo, or missing path. Carries `Repository`
    /// alongside so callers don't re-look-up for quarantine config /
    /// format checks.
    #[tracing::instrument(skip(self))]
    pub async fn find_visible_by_path(
        &self,
        served: &ServedFormats,
        repo_key: &str,
        path: &str,
        actor: Option<&CallerPrincipal>,
    ) -> AppResult<(Repository, Artifact)> {
        let repo = self
            .access()?
            .resolve(served, repo_key, actor, AccessLevel::Read)
            .await?;
        match self.artifacts.find_by_path(repo.id, path).await? {
            Some(a) => Ok((repo, self.hydrate_quarantine_deadline(a).await?)),
            None => Err(AppError::Domain(DomainError::NotFound {
                entity: "Artifact",
                // Carry both repo + path so logs can reconstruct the
                // request shape; safe because the caller has already
                // demonstrated Read visibility on the repo.
                id: format!("{repo_key}:{path}"),
            })),
        }
    }

    /// Hydrate the transient, non-persisted `quarantine_deadline` and
    /// `provenance_hold_indefinite` onto an artifact about to be
    /// returned to a format-crate read path.
    ///
    /// The adapter-free `hort-http-<format>` crates cannot resolve a
    /// `ScanPolicy`, so they cannot compute the observation-window
    /// deadline themselves; the use-case layer supplies it here for the
    /// proxy-`503` `Retry-After` sites to read.
    ///
    /// The stored column is the immutable window **anchor**
    /// (`quarantine_window_start`); the deadline is
    /// `effective_quarantine_deadline(anchor, duration)`.
    ///
    /// Issue #76 item 2/2: resolves the REAL policy-duration (via the
    /// shared [`resolve_active_policy_for_repo`] helper, item 1/2) ONLY
    /// when `quarantine_status == Quarantined` AND
    /// `quarantine_window_start.is_some()` — every other status returns
    /// `quarantine_deadline = None` and makes ZERO policy-port calls, so
    /// the happy (non-quarantined) read path pays no extra I/O. Before
    /// this, `ArtifactUseCase` held no `ScanPolicy` projection port and
    /// used the bare anchor as an approximation of the deadline
    /// (`anchor + 0`, effectively clamping every `Retry-After` to
    /// whatever floor the consuming handler applied) regardless of
    /// status; that approximation is gone.
    ///
    /// Absent an active policy (or [`Self::policy_projections`] unwired
    /// — a test-only state; the composition root always wires it), the
    /// duration falls back to [`DefaultPolicy::quarantine_duration_secs`]
    /// (ADR 0007 quarantine-by-default posture) — the SAME default
    /// [`QuarantineUseCase::is_window_elapsed`](crate::use_cases::quarantine_use_case::QuarantineUseCase::is_window_elapsed)
    /// uses. This method is READ-PATH ONLY: it never appends an event
    /// and is never consulted by the release predicate
    /// (`QuarantineUseCase::is_window_elapsed`, untouched by this
    /// change) — see that method's own doc for why the two signals are
    /// deliberately distinct.
    ///
    /// ## `provenance_hold_indefinite` (ADR 0039 D5)
    ///
    /// The same resolved policy also carries `provenance_mode`, so the
    /// provenance side of the release gate is answered here rather than
    /// by the handler: a format crate must not reach past its use case
    /// for it (ADR 0008), and `Retry-After` is a read-path concern that
    /// already lives at this one hydration point.
    ///
    /// The stream read behind it is gated on the deadline having
    /// **already elapsed**, which is exactly the state whose
    /// `Retry-After` is a lie. A hold still inside its window keeps its
    /// honest computed header and pays no extra I/O; only the expired
    /// hold — the pathological population this amendment is about —
    /// costs one bounded stream read per pull.
    ///
    /// The verdict itself comes from
    /// [`release_clearance::read_path_provenance_clearance`](crate::use_cases::release_clearance::read_path_provenance_clearance),
    /// the single source the release sweep and the ADR 0041
    /// re-evaluation callers share, so a read-path answer can never
    /// drift from the gate that actually decides release.
    ///
    /// ## Where the arithmetic lives
    ///
    /// Everything after the window resolution is
    /// [`quarantine_hold::resolve_transient_hold`](crate::use_cases::quarantine_hold::resolve_transient_hold),
    /// which the two `IngestUseCase` mint paths also call with the anchor
    /// and duration they already hold. That is what makes the `503` a
    /// quarantining pull-through answers carry the same remaining window
    /// as a later read of the same row. The guard above stays here: it has
    /// to run *before* [`Self::resolve_quarantine_window`] so a
    /// non-quarantined read still costs zero policy-port calls.
    async fn hydrate_quarantine_deadline(&self, mut artifact: Artifact) -> AppResult<Artifact> {
        let (QuarantineStatus::Quarantined, Some(anchor)) =
            (artifact.quarantine_status, artifact.quarantine_window_start)
        else {
            artifact.quarantine_deadline = None;
            artifact.provenance_hold_indefinite = false;
            if artifact.quarantine_status == QuarantineStatus::Rejected {
                self.hydrate_rejection_reason(&mut artifact).await;
            }
            return Ok(artifact);
        };

        let (duration, policy) = self
            .resolve_quarantine_window(artifact.repository_id)
            .await?;
        let hold = resolve_transient_hold(
            artifact.id,
            anchor,
            duration,
            policy.map(|p| p.provenance_mode).unwrap_or_default(),
            self.artifact_stream_events.as_deref(),
        )
        .await?;
        artifact.quarantine_deadline = Some(hold.deadline);
        artifact.provenance_hold_indefinite = hold.hold_indefinite;
        Ok(artifact)
    }

    /// Hydrate the transient [`Artifact::rejection_reason`] — the axis a
    /// `Rejected` artifact was rejected on — from the artifact's own
    /// event stream.
    ///
    /// The axis is not a column: `hort-adapters-postgres`'s one
    /// `row -> Artifact` mapper yields `rejection_reason: None`
    /// unconditionally, so every freshly-loaded row arrives here without
    /// it, and the only record of the axis is the `ArtifactRejected`
    /// event on the stream. A format crate cannot read that stream for
    /// itself (ADR 0008), which is why the answer is resolved here, at
    /// the one read-path hydration point, for every format's load path at
    /// once. The derivation is
    /// [`scan_history::last_rejection_reason`](crate::use_cases::scan_history::last_rejection_reason)
    /// — the single definition every re-deriving caller shares, so a
    /// read-path answer cannot drift from the one the ADR 0041
    /// re-evaluation gate decides on.
    ///
    /// **`Rejected` only, and deliberately.** A `None` / `Released` read
    /// pays nothing: this is not called at all. A `Quarantined` read has
    /// no use for an axis — it has not been rejected — and
    /// `ScanIndeterminate` is not a `RejectionReason` at all. The cost of
    /// the one bounded stream read therefore lands exactly where the
    /// answer is consumed, on a path that is already refusing rather than
    /// serving bytes.
    ///
    /// **A failed look never becomes a refusal's failure.** The caller is
    /// about to refuse a download; replacing that refusal with a `500`
    /// because the reason could not be recovered would answer a blocked
    /// pull with a worse guessing game than the missing axis. So every
    /// outcome below leaves the artifact servable-as-refused and returns
    /// nothing, and the three are told apart **in the log**:
    ///
    /// - the stream carries an `ArtifactRejected` — the axis is set, no
    ///   log line;
    /// - the read succeeded and the stream carries **no**
    ///   `ArtifactRejected` — `error!`, because that is the illegal state
    ///   ADR 0039 D6 names (a `Rejected` projection with no rejection on
    ///   the record cannot be audited or re-derived). This branch is a
    ///   correct detector of it only because the read actually happened:
    ///   an un-hydrated `None` says nothing about the stream, so a
    ///   consumer keying on the field alone would fire on every healthy
    ///   rejection and bury the one real violation;
    /// - the read failed, or the stream breached the event cap
    ///   ([`read_artifact_stream`](crate::use_cases::read_artifact_stream)
    ///   refuses a prefix it cannot prove reached the tail) — `warn!`
    ///   naming the failure. Not `error!`: nothing is known to be wrong
    ///   with the artifact, only that the axis could not be looked up,
    ///   and collapsing the two would make the D6 line meaningless.
    ///
    /// An unwired [`Self::artifact_stream_events`] is a fourth state and
    /// warns for the same reason [`Self::resolve_quarantine_window`]'s
    /// unwired arm does: the production composition root always wires the
    /// port, so the line cannot fire in a deployed binary — it fires in a
    /// test whose harness left the port out, which is exactly the reader
    /// who would otherwise read a missing axis as a statement about the
    /// stream.
    async fn hydrate_rejection_reason(&self, artifact: &mut Artifact) {
        let Some(events) = self.artifact_stream_events.as_deref() else {
            tracing::warn!(
                artifact_id = %artifact.id,
                "ArtifactUseCase has no EventStore wired; a Rejected artifact's \
                 rejection axis cannot be recovered from its stream and the read \
                 path hands it out unset. Call \
                 `ArtifactUseCase::with_artifact_stream_events` when building it"
            );
            return;
        };
        let stream_id = StreamId::artifact(artifact.id);
        match read_artifact_stream(events, &stream_id).await {
            Ok(stream) => match last_rejection_reason(&stream) {
                Some(reason) => artifact.rejection_reason = Some(reason),
                // ADR 0039 D6: the status is a projection, the stream is
                // the record. A Rejected row with no ArtifactRejected
                // behind it is an illegal state, and this is the only
                // place in the system positioned to notice it on a read.
                None => tracing::error!(
                    artifact_id = %artifact.id,
                    "artifact is Rejected but its event stream carries no \
                     ArtifactRejected: the status has no record behind it, so the \
                     rejection cannot be audited or re-derived (ADR 0039 D6)"
                ),
            },
            Err(err) => tracing::warn!(
                artifact_id = %artifact.id,
                error = %err,
                "could not read a Rejected artifact's event stream; the rejection \
                 axis is handed out unset. Nothing is known to be wrong with the \
                 artifact itself — only that the axis could not be looked up"
            ),
        }
    }

    /// Resolve the active scan policy for `repository_id` together with
    /// the quarantine observation-window duration it implies.
    ///
    /// The single definition both quarantine-deadline readers share:
    /// [`Self::hydrate_quarantine_deadline`] (per artifact, behind a
    /// content route's `Retry-After`) and [`Self::package_hold_deadlines`]
    /// (per package, behind a served index's held block). Two surfaces
    /// answering "available after when?" for the same artifact resolve
    /// the same policy and the same duration here, so they cannot drift.
    ///
    /// Absent an active policy — or with [`Self::policy_projections`]
    /// unwired — the duration falls back to
    /// [`DefaultPolicy::quarantine_duration_secs`], the same default
    /// `QuarantineUseCase::is_window_elapsed` uses (ADR 0007
    /// quarantine-by-default posture).
    ///
    /// The two are not the same answer, though they produce the same
    /// number. "Wired, no active policy" is a resolved verdict; "unwired"
    /// is the port missing, and the default that follows is not the
    /// configured window but the absence of any lookup. That difference
    /// is invisible in the returned value, so the unwired arm **warns**:
    /// the only production construction site
    /// (`hort-server::composition`) wires the port, so a warning here
    /// cannot fire in a deployed binary — it fires in a test whose
    /// harness left the port out, which is exactly the reader who is
    /// otherwise told a `Retry-After` reflects a policy it never
    /// consulted.
    ///
    /// The policy itself rides back alongside the duration because
    /// `hydrate_quarantine_deadline` also reads `provenance_mode` off it;
    /// resolving it twice would double the port call this exists to make
    /// once.
    async fn resolve_quarantine_window(
        &self,
        repository_id: Uuid,
    ) -> AppResult<(chrono::Duration, Option<ScanPolicyProjection>)> {
        let policy = match self.policy_projections.as_deref() {
            Some(policy_projections) => {
                resolve_active_policy_for_repo(policy_projections, repository_id).await?
            }
            None => {
                tracing::warn!(
                    repository_id = %repository_id,
                    default_quarantine_duration_secs =
                        DefaultPolicy::quarantine_duration_secs(),
                    "ArtifactUseCase has no PolicyProjectionRepository wired; the \
                     quarantine window falls back to the built-in default instead \
                     of the repository's configured ScanPolicy. Every deadline \
                     computed from here — a content route's `Retry-After`, an \
                     index's held-block `available_after` — reports the default, \
                     not what an operator configured. Call \
                     `ArtifactUseCase::with_policy_projections` when building it"
                );
                None
            }
        };
        let duration_secs = policy
            .as_ref()
            .map(|p| p.quarantine_duration_secs)
            .unwrap_or_else(DefaultPolicy::quarantine_duration_secs);
        Ok((chrono::Duration::seconds(duration_secs), policy))
    }

    /// Per-version quarantine deadlines for one `(repository, package)`
    /// coordinate: every locally-held `Quarantined` version mapped to the
    /// instant its observation window elapses.
    ///
    /// This is the catalog-side counterpart of the per-artifact deadline
    /// [`Self::hydrate_quarantine_deadline`] puts on a row for a content
    /// route's `Retry-After`. Both take the immutable anchor
    /// (`quarantine_window_start`), the duration
    /// [`Self::resolve_quarantine_window`] resolves, and the
    /// [`effective_quarantine_deadline`] formula — so an index that says
    /// "available after T" and a `503` that says "retry in N seconds"
    /// name the same instant for the same artifact by construction.
    ///
    /// Only `Quarantined` rows carrying an anchor produce an entry. A
    /// terminal verdict (`Rejected` / `ScanIndeterminate`) is not waiting
    /// for anything and has no deadline to report; a `Quarantined` row
    /// with no anchor yields no entry rather than a guessed instant, so a
    /// caller rendering this can omit the field instead of inventing one.
    ///
    /// Cost: one `package_version_anchors` read (a heap fetch — this is
    /// NOT the index-only `package_version_status` scan), plus one policy
    /// resolution, and **only** when the package actually holds
    /// something. A package with nothing held pays the one read and skips
    /// the policy hop.
    ///
    /// Authorization is the caller's: `repository_id` is expected to be a
    /// repository the caller has already resolved `Read` on.
    #[tracing::instrument(skip(self))]
    pub async fn package_hold_deadlines(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> AppResult<HashMap<String, DateTime<Utc>>> {
        let held: Vec<(String, DateTime<Utc>)> = self
            .artifacts
            .package_version_anchors(repository_id, package)
            .await?
            .into_iter()
            .filter_map(|(version, status, anchor)| match (status, anchor) {
                (QuarantineStatus::Quarantined, Some(anchor)) => Some((version, anchor)),
                _ => None,
            })
            .collect();
        if held.is_empty() {
            return Ok(HashMap::new());
        }
        let (duration, _policy) = self.resolve_quarantine_window(repository_id).await?;
        Ok(held
            .into_iter()
            .map(|(version, anchor)| (version, effective_quarantine_deadline(anchor, duration)))
            .collect())
    }

    /// Same shape, by artifact id. Loads the artifact, then re-checks
    /// that its repo is served by `served` and Read on it. Carries
    /// `Repository` so the handler can render quarantine / format metadata
    /// without re-fetch.
    ///
    /// Returns `NotFound` for: artifact missing, repo unserved or
    /// invisible to actor.
    #[tracing::instrument(skip(self))]
    pub async fn find_visible_by_id(
        &self,
        served: &ServedFormats,
        artifact_id: Uuid,
        actor: Option<&CallerPrincipal>,
    ) -> AppResult<(Repository, Artifact)> {
        let artifact = match self.artifacts.find_by_id(artifact_id).await {
            Ok(a) => a,
            Err(DomainError::NotFound { .. }) => {
                return Err(AppError::Domain(DomainError::NotFound {
                    entity: "Artifact",
                    id: artifact_id.to_string(),
                }));
            }
            Err(other) => return Err(AppError::Domain(other)),
        };
        let repo = match self
            .access()?
            .resolve_by_id(served, artifact.repository_id, actor, AccessLevel::Read)
            .await
        {
            Ok(r) => r,
            // Anti-enumeration: if the repo is invisible, unserved (or missing —
            // can happen on a stale projection), surface as "artifact
            // not found", NOT "repo not found". The actor probed an
            // artifact id; the wire envelope must talk about the
            // artifact, not leak the existence of the repo.
            Err(AppError::Domain(DomainError::NotFound { .. })) => {
                return Err(AppError::Domain(DomainError::NotFound {
                    entity: "Artifact",
                    id: artifact_id.to_string(),
                }));
            }
            Err(other) => return Err(other),
        };
        Ok((repo, self.hydrate_quarantine_deadline(artifact).await?))
    }

    /// Repo-scoped hash lookup. Caller supplies a pre-authz'd
    /// `repo_id` (typically from `WriteRepoAccess` on a manifest PUT).
    /// Closes the inventory bug at OCI `manifests_write.rs:922`
    /// where today's `find_by_checksum` returns any repo's row matching
    /// the hash, breaking the OCI §2.14 same-repo manifest invariant.
    ///
    /// Hydrated through [`Self::hydrate_quarantine_deadline`], same as
    /// [`Self::find_visible_by_path`] / [`Self::find_visible_by_id`]. This
    /// is the post-coalesce recovery read every format's pull-through tail
    /// takes (OCI blobs + manifests, Cargo, npm, PyPI, Maven): the leg that
    /// fetched from upstream discards its own ingest outcome and re-resolves
    /// the row here, so an unhydrated return means the one `503` where the
    /// deadline is most certainly known — Hort just computed the window in
    /// order to create it — is the one that has to fall back on the
    /// consuming handler's "deadline unknown" constant. A row that is not
    /// `Quarantined` still costs zero policy-port calls; a quarantined one
    /// costs the same single resolution any other read of it would.
    #[tracing::instrument(skip(self))]
    pub async fn find_in_repo_by_hash(
        &self,
        repo_id: Uuid,
        hash: &ContentHash,
    ) -> AppResult<Option<Artifact>> {
        match self
            .artifacts
            .find_by_repo_and_checksum(repo_id, hash)
            .await?
        {
            Some(artifact) => Ok(Some(self.hydrate_quarantine_deadline(artifact).await?)),
            None => Ok(None),
        }
    }

    /// Repo-scoped **path** lookup — the sibling of
    /// [`Self::find_in_repo_by_hash`] for a caller that must resolve the
    /// same row a later read of that path will resolve. The caller
    /// supplies a pre-authz'd `repo_id` (typically from
    /// `WriteRepoAccess` on a manifest PUT), exactly as the hash-keyed
    /// sibling does.
    ///
    /// **Why a second repo-scoped loader rather than a filter on the
    /// first.** `artifacts` is unique on `(repository_id, path)` and not
    /// on the checksum, so one repository can hold several rows for one
    /// hash — a format's own layout is what keeps them apart, and the
    /// OCI adapter relies on exactly that to let a manifest and a blob
    /// share bytes. The hash-keyed lookup behind
    /// [`Self::find_in_repo_by_hash`] is a `LIMIT 1` with no `ORDER BY`,
    /// so it answers "some row for these bytes" and cannot answer "the
    /// row a reader addressing this path would get". A caller that must
    /// agree with a read path — one admitting a document that names
    /// another, where the admission verdict and the later delivery have
    /// to be about the same row — asks here instead, and the row it sees
    /// is the row delivery sees.
    ///
    /// Hydrated through [`Self::hydrate_quarantine_deadline`], like
    /// every other read-path loader, so a consumer cannot tell from the
    /// row which one produced it.
    #[tracing::instrument(skip(self))]
    pub async fn find_in_repo_by_path(
        &self,
        repo_id: Uuid,
        path: &str,
    ) -> AppResult<Option<Artifact>> {
        match self.artifacts.find_by_path(repo_id, path).await? {
            Some(artifact) => Ok(Some(self.hydrate_quarantine_deadline(artifact).await?)),
            None => Ok(None),
        }
    }

    /// Range-aware download. Folds the `storage.get_range` bypass from
    /// OCI `blobs.rs:334`. Callers pre-authz'd via
    /// [`Self::find_visible_by_path`] / [`Self::find_visible_by_id`];
    /// this method is purely the streaming hop. Returns the artifact
    /// alongside so the handler can echo `Content-Length` /
    /// `Content-Range` without re-reading the row.
    ///
    /// Quarantined / rejected artifacts return `Forbidden` mirroring
    /// the existing [`Self::download`] gate. Storage errors propagate
    /// as [`AppError::Storage`].
    #[tracing::instrument(skip(self))]
    pub async fn download_range(
        &self,
        artifact_id: Uuid,
        range: ByteRange,
    ) -> AppResult<(Artifact, Box<dyn AsyncRead + Send + Unpin>)> {
        let artifact = self.artifacts.find_by_id(artifact_id).await?;
        if !artifact.is_downloadable() {
            return Err(AppError::Domain(DomainError::Forbidden(format!(
                "artifact {} is not downloadable (status: {})",
                artifact_id, artifact.quarantine_status
            ))));
        }
        // The content-level half of the same gate — see
        // [`Self::content_verdict`]. A ranged read is a read of the same
        // bytes, so it answers to the same verdict as the whole-object
        // one; a resolution failure fails closed and propagates.
        if let Some(verdict) = self.content_verdict(&artifact).await? {
            return Err(AppError::Domain(DomainError::Forbidden(
                Self::content_verdict_refusal(artifact_id, &verdict),
            )));
        }
        let stream = self
            .storage
            .get_range(&artifact.sha256_checksum, range)
            .await
            .map_err(|e| AppError::Storage(e.to_string()))?;
        Ok((artifact, stream))
    }

    /// Stream a **held** artifact's CAS bytes for an authorized
    /// hold-read (the push-then-sign manifest-GET exemption, ADR 0039 §10,
    /// generalised by ADR 0055).
    ///
    /// [`Self::download`] refuses a non-[`is_downloadable`](Artifact::is_downloadable)
    /// artifact (a held manifest fails that gate), so it cannot
    /// serve the held subject a keyed `cosign sign` resolves by `GET` before
    /// attaching the signature. This method streams the CAS bytes for an
    /// artifact under a hold **pending a verdict**, so a publisher can sign
    /// what it uploaded in either hold — and it asks *which* statuses those
    /// are with [`HeldVisibility::exemption_covers`] rather than naming them
    /// here. Every status that predicate does not cover is `Forbidden`:
    /// `Rejected` is a verdict already reached and its manifest is never
    /// served, and a released artifact goes through the audited
    /// [`Self::download`] path.
    ///
    /// Asking the held-*metadata* predicate on a byte route is right because
    /// on this one the bytes **are** the resolution document: a manifest's
    /// bytes are the manifest (ADR 0055 puts a cargo sparse-index entry in
    /// the same place and the `.crate` download in the layer blob's). Held
    /// content — the layer blob — stays refused on every path. And asking
    /// it, rather than keeping a second copy of the status set, is what keeps
    /// this half from drifting from the caller's gate: the predicate is
    /// derived from a wildcard-free match, so a future [`QuarantineStatus`]
    /// variant is decided once instead of being admitted there and refused
    /// here — which the OCI manifest route reports as `500`, having already
    /// decided the read was allowed.
    ///
    /// The caller (the OCI manifest handler) has already proven the read is
    /// write-authorized and the artifact is a manifest, not a layer blob; this
    /// method is the CAS-read half of that exemption and does not itself
    /// re-authorize. It emits no download-audit event: a hold-read for signing
    /// is a signer's metadata resolve, not a served download.
    #[tracing::instrument(skip(self))]
    pub async fn download_hold_read(
        &self,
        artifact_id: Uuid,
    ) -> AppResult<(Artifact, Box<dyn AsyncRead + Send + Unpin>)> {
        let artifact = self.artifacts.find_by_id(artifact_id).await?;
        if !HeldVisibility::exemption_covers(artifact.quarantine_status) {
            return Err(AppError::Domain(DomainError::Forbidden(format!(
                "artifact {} is not a held manifest hold-read (status: {})",
                artifact_id, artifact.quarantine_status
            ))));
        }
        let stream = self
            .storage
            .get(&artifact.sha256_checksum)
            .await
            .map_err(|e| AppError::Storage(e.to_string()))?;
        // Security-relevant audit signal: a held manifest's bytes
        // left the hold under the write-authorized exemption. `info!`
        // (not an event) — the documented no-`ArtifactDownloaded` choice
        // stands: a hold-read for signing is a signer's metadata resolve,
        // not a served download.
        tracing::info!(
            artifact_id = %artifact.id,
            "held manifest served under write-authorized hold-read",
        );
        Ok((artifact, stream))
    }

    /// Read an artifact's CAS bytes into memory to rebuild a **derived
    /// projection** from them.
    ///
    /// This is NOT a serve path and must never become one. It is
    /// deliberately status-agnostic — a `Quarantined` artifact's own
    /// membership projection has to be derivable while the hold is in
    /// force, and the hold is about who may receive the *bytes*, not
    /// about whether hort may compute its own index over them. The
    /// bytes returned here are consumed by a parser inside the process
    /// and never streamed to a caller; the two paths that DO put bytes
    /// on the wire stay [`Self::download`] (refuses a non-downloadable
    /// artifact, emits the opt-in `ArtifactDownloaded` audit event) and
    /// [`Self::download_hold_read`] (the narrow ADR 0039 §10
    /// write-authorized hold-read exemption). Neither is a substitute
    /// here: `download` refuses every held artifact, and
    /// `download_hold_read` refuses every artifact that is *not* under a
    /// hold pending a verdict —
    /// so a projection rebuild that must work in both states can use
    /// neither, and reusing the latter would also emit its
    /// hold-read-served audit line for a read that served nobody.
    ///
    /// Two callers. The OCI pull-through's coalesced follower: a follower
    /// that registers its own per-repo manifest row from an
    /// already-CAS-resident hash never held the manifest bytes, yet that
    /// row's `content_references` edges must exist exactly as the
    /// ingesting leg's do — so it re-derives them from the authoritative
    /// CAS content. And the OCI manifest-push path's signature-layer shape
    /// check, which reads a layer blob back to decide whether the bytes
    /// behind a layer declared as signature material actually are that
    /// material before the manifest earns its scan/quarantine exemption.
    ///
    /// The second one shows why the status-agnostic rule above is not
    /// incidental: a blob pushed moments earlier is ordinarily
    /// `Quarantined`, which [`Self::download`] refuses outright, and a
    /// shape check that could not read a freshly-pushed layer would
    /// achieve nothing. Neither caller puts the bytes on the wire — one
    /// builds an index over them, the other parses them and answers
    /// yes/no.
    ///
    /// **Keyed on the content hash, not an artifact id**, and that is
    /// load-bearing rather than a convenience. The edges this read feeds
    /// are claims on bytes, and a claim has to travel into the transaction
    /// that mints the claiming row (see
    /// [`ContentReferenceClaim`](hort_domain::ports::content_reference_index::ContentReferenceClaim)) —
    /// so the read necessarily happens **before** that row exists and
    /// there is no id to resolve. The hash is sufficient: these bytes are
    /// CAS-resident and checksum-verified (ADR 0006) by the leg that
    /// fetched them, and CAS is keyed on exactly this hash. An
    /// id-keyed variant could only have been called after the mint, which
    /// is the ordering the claim exists to avoid.
    ///
    /// `max_bytes` is a hard ceiling the caller sets from its own
    /// format's shape: exceeding it is a `Validation` error, never an
    /// unbounded allocation, so a corrupted multi-GB blob mis-typed as
    /// a small document cannot exhaust process memory. Mirrors the
    /// bounded CAS re-read the `prefetch-dependencies` task handler
    /// performs for the same reason.
    #[tracing::instrument(skip(self))]
    pub async fn read_content_for_projection(
        &self,
        content_hash: &ContentHash,
        max_bytes: usize,
    ) -> AppResult<Vec<u8>> {
        crate::use_cases::cas_bounded_read::read_cas_bounded(
            &*self.storage,
            content_hash,
            max_bytes,
        )
        .await
    }

    /// Visible variant of [`Self::list_by_raw_name_limited`]. Resolves
    /// the repo with Read visibility first, then runs the same drift-
    /// resilient raw-name lookup. npm packument is the primary caller
    /// today; future cargo / PyPI variants share the shape.
    ///
    /// Returns a
    /// [`LimitedList`] so the HTTP handler can emit a `Warning: 299`
    /// header when the underlying paginated read hits the
    /// [`LIMIT_LIST_MAX_ITEMS`] cap.
    #[tracing::instrument(skip(self, handler))]
    pub async fn list_by_raw_name_visible(
        &self,
        served: &ServedFormats,
        repo_key: &str,
        handler: &dyn FormatHandler,
        raw_name: &str,
        actor: Option<&CallerPrincipal>,
    ) -> AppResult<(Repository, LimitedList<Artifact>)> {
        let repo = self
            .access()?
            .resolve(served, repo_key, actor, AccessLevel::Read)
            .await?;
        let rows = self
            .list_by_raw_name_limited(repo.id, handler, raw_name)
            .await?;
        Ok((repo, rows))
    }

    /// Visible variant of `list_distinct_names`. Same shape, different
    /// terminal port call. Used by the PyPI root index today; future
    /// cargo `_index` and npm `-/all` consumers reuse.
    ///
    /// Iterates the
    /// paginated port up to [`LIMIT_LIST_MAX_ITEMS`]. Truncation logged
    /// at `warn!` and surfaced via the [`LimitedList::truncated`] flag
    /// so the HTTP handler can attach a `Warning: 299` header.
    #[tracing::instrument(skip(self))]
    pub async fn list_distinct_names_visible(
        &self,
        served: &ServedFormats,
        repo_key: &str,
        actor: Option<&CallerPrincipal>,
    ) -> AppResult<(Repository, LimitedList<String>)> {
        let repo = self
            .access()?
            .resolve(served, repo_key, actor, AccessLevel::Read)
            .await?;
        let repo_id = repo.id;
        let names = iterate_pages_capped(LIMIT_LIST_MAX_ITEMS as usize, |page| async move {
            Ok(self.artifacts.list_distinct_names(repo_id, page).await?)
        })
        .await?;
        if names.truncated {
            tracing::warn!(
                repository_id = %repo_id,
                cap = LIMIT_LIST_MAX_ITEMS,
                "list_distinct_names result set truncated at cap"
            );
        }
        Ok((repo, names))
    }

    /// Batch-fetch metadata for ids the caller already authz'd in THIS
    /// request (typically via a `find_visible_by_*` / `list_*_visible`
    /// hop). Documented as **trusted ids** — no per-id re-check; batch
    /// is the whole point. The single-id variant collapses into
    /// `batch_metadata(&[id])` with a `.get(&id)` at the call site.
    ///
    /// Empty input short-circuits to an empty map without hitting the
    /// port — symmetric with `list_by_artifact_ids` semantics.
    #[tracing::instrument(skip(self))]
    pub async fn batch_metadata(
        &self,
        artifact_ids: &[Uuid],
    ) -> AppResult<HashMap<Uuid, ArtifactMetadata>> {
        if artifact_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let port = self.artifact_metadata.as_ref().ok_or_else(|| {
            AppError::Repository(
                "ArtifactMetadataRepository not wired — call `with_artifact_metadata` in composition"
                    .into(),
            )
        })?;
        Ok(port.list_by_artifact_ids(artifact_ids).await?)
    }

    /// Per-`(repository, package)` version-and-status read for the
    /// quarantine-aware index-serve filter.
    ///
    /// Thin pass-through to
    /// [`ArtifactRepository::package_version_status`]: the format crate
    /// (e.g. `hort-http-npm`'s `serve_rewritten`) calls this to obtain the
    /// raw `(version, quarantine_status)` pairs Hort holds for `package`
    /// in `repository_id`, then feeds them — together with the upstream
    /// version set and the operator-selected `IndexMode` — to
    /// [`crate::use_cases::index_serve_filter::filter_served_versions`].
    ///
    /// Lives on `ArtifactUseCase` (not on a new use case) because the
    /// data port is the existing `ArtifactRepository`, the existing
    /// composed object exposed on `AppContext::artifact_use_case`. A
    /// new use case for one pass-through method would add ceremony for
    /// no win.
    ///
    /// **Hot path.** This is called on every packument / sparse-index /
    /// simple-index serve. The adapter relies on the
    /// covering index `artifacts (repository_id, name) INCLUDE
    /// (version, quarantine_status)`
    /// for an index-only scan; callers must NOT page-fan-out this method.
    ///
    /// **Return shape.** The port carries a third tuple
    /// element (`quarantine_until: Option<DateTime<Utc>>`) consumed only
    /// by [`DiscoveryUseCase`]. This wrapper preserves the original
    /// 2-tuple shape because every index/prefetch consumer
    /// (`PrefetchUseCase::plan`, `fire_hot_path_trigger`, the
    /// `fire_prefetch_trigger_{npm,pypi,cargo}` helpers,
    /// `filter_served_versions`, `NonServableStatusFilter`,
    /// `IndexModeFilter`, the index-build pipeline) consumes
    /// `&[(String, QuarantineStatus)]` and ignores the new field. The
    /// truncation here is the one-tuple-arm-extension boundary; the
    /// extended tuple is exposed on the port to
    /// [`DiscoveryUseCase`], not through this wrapper.
    #[tracing::instrument(skip(self))]
    pub async fn package_version_status(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> AppResult<Vec<(String, QuarantineStatus)>> {
        Ok(self
            .artifacts
            .package_version_status(repository_id, package)
            .await?
            .into_iter()
            .map(|(v, s, _)| (v, s))
            .collect())
    }

    /// Per-`(repository, package)` publish-timestamp read — the cargo
    /// sparse-index `pubtime` field's timestamp source for the proxy
    /// serve path.
    ///
    /// Thin pass-through to
    /// [`ArtifactRepository::package_version_publish_times`]. Row
    /// presence means "hort has locally ingested this version"; a
    /// version with no row is never-ingested and callers must omit
    /// `pubtime` rather than invent one (ADR 0016 one-way-outward: the
    /// served field is derived from data hort already owns, never a
    /// synthesised value).
    #[tracing::instrument(skip(self))]
    pub async fn package_version_publish_times(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> AppResult<Vec<hort_domain::ports::artifact_repository::PackageVersionPublishTimeRow>> {
        Ok(self
            .artifacts
            .package_version_publish_times(repository_id, package)
            .await?)
    }

    /// Per-`(repository, package)` `(path, checksum_sha256)` read — the
    /// per-FILE "what does hort actually hold" fact a proxy index serve
    /// needs in order to advertise the digest of the bytes it will hand
    /// back itself rather than the digest the upstream index claims for
    /// that filename.
    ///
    /// Thin pass-through to
    /// [`ArtifactRepository::package_file_digests`]. Row presence means
    /// "hort holds these bytes under this path"; a file with no row is
    /// not held, and the caller keeps whatever the upstream advertised
    /// (or nothing) — never a digest of its own invention.
    ///
    /// **Errors propagate.** Unlike
    /// [`Self::package_version_publish_times`], whose failure degrades to
    /// an omitted `pubtime`, a failure here has no degraded form: the
    /// caller would fall back to the upstream's claim about bytes hort
    /// stores, which is the defect. Callers `?` this.
    #[tracing::instrument(skip(self))]
    pub async fn package_file_digests(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> AppResult<Vec<hort_domain::ports::artifact_repository::PackageFileDigestRow>> {
        Ok(self
            .artifacts
            .package_file_digests(repository_id, package)
            .await?)
    }
}

/// Iterate a paginated port-call until exhaustion or the `cap`,
/// whichever fires first. Uses `MAX_PAGE_SIZE` (1 000) per request — the
/// existing [`PageRequest::new`] cap — so the per-call I/O is bounded
/// and a 10 000-item walk amortises to ten round-trips.
///
/// The closure receives a [`PageRequest`] and yields `AppResult<Page<T>>`.
///
/// On `truncated`: fires when the number of items already accumulated
/// reaches `cap` AND the underlying source was not exhausted. The cap
/// is enforced by truncating the last fetched page; the loop never
/// over-fills past `cap`.
async fn iterate_pages_capped<T, F, Fut>(cap: usize, mut fetch: F) -> AppResult<LimitedList<T>>
where
    F: FnMut(PageRequest) -> Fut,
    Fut: std::future::Future<Output = AppResult<Page<T>>>,
{
    // Per-page limit drives round-trip count; clamped by `PageRequest::new`
    // to its workspace `MAX_LIMIT` (1 000). Capping at the workspace max
    // amortises a 10 000-item walk to 10 round-trips.
    const PER_PAGE_LIMIT: u64 = 1_000;

    let mut items: Vec<T> = Vec::new();
    let mut offset: u64 = 0;
    loop {
        let want = (cap - items.len()) + 1; // over-fetch one to detect saturation
        let limit = (want as u64).min(PER_PAGE_LIMIT);
        let page = fetch(PageRequest::new(offset, limit)).await?;
        let fetched = page.items.len();
        if fetched == 0 {
            break;
        }
        items.extend(page.items);
        if items.len() > cap {
            // Saturated: trim and report.
            items.truncate(cap);
            return Ok(LimitedList {
                items,
                truncated: true,
            });
        }
        if (fetched as u64) < limit {
            // Last page (under-fetch). Source exhausted.
            break;
        }
        offset += fetched as u64;
    }
    Ok(LimitedList {
        items,
        truncated: false,
    })
}

struct DownloadOk {
    artifact: Artifact,
    stream: Box<dyn AsyncRead + Send + Unpin>,
    format: String,
    repo_key: String,
}

struct DownloadFailure {
    error: AppError,
    result: DownloadResult,
    format: Option<String>,
    repo_key: Option<String>,
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};
    use metrics::SharedString;
    use metrics_util::debugging::DebugValue;
    use metrics_util::{CompositeKey, MetricKind};

    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::error::DomainResult;

    use super::*;
    use crate::metrics::capture_metrics;
    use crate::use_cases::test_support::*;

    // -- Helpers ------------------------------------------------------------

    const OTHER_SHA256: &str = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";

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

    fn assert_counter(
        entries: &[MetricEntry],
        metric_name: &str,
        expected_labels: &[(&str, &str)],
        expected_value: u64,
    ) {
        match find_metric(entries, MetricKind::Counter, metric_name, expected_labels) {
            Some((_, _, _, DebugValue::Counter(got))) => assert_eq!(
                *got, expected_value,
                "counter {metric_name} with {expected_labels:?} had {got}, expected {expected_value}"
            ),
            Some(_) => panic!("metric {metric_name} is not a counter"),
            None => {
                let names: Vec<&str> =
                    entries.iter().map(|(ck, _, _, _)| ck.key().name()).collect();
                panic!(
                    "expected counter {metric_name} with {expected_labels:?} not found; seen: {names:?}"
                );
            }
        }
    }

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

    fn sample_artifact_in_repo(repo_id: Uuid) -> Artifact {
        Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: "my-pkg".into(),
            name_as_published: "my-pkg".into(),
            version: Some("1.0.0".into()),
            path: "my-pkg/1.0.0/my-pkg-1.0.0.tar.gz".into(),
            size_bytes: 2048,
            sha256_checksum: VALID_SHA256.parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/gzip".into(),
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// An API actor stand-in for the delete path's attribution argument.
    fn test_actor() -> Actor {
        Actor::Api(hort_domain::events::ApiActor {
            user_id: Uuid::nil(),
        })
    }

    fn make_use_case_with_artifact() -> (ArtifactUseCase, Artifact, Arc<MockStoragePort>) {
        let mock = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repositories = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();
        let artifact = sample_artifact_in_repo(repo_id);
        mock.insert(artifact.clone());
        (
            ArtifactUseCase::new(mock, storage.clone(), repositories, true),
            artifact,
            storage,
        )
    }

    // -- Tests --------------------------------------------------------------

    #[tokio::test]
    async fn get_by_id_found() {
        let (uc, artifact, _storage) = make_use_case_with_artifact();
        let found = uc.get_by_id(artifact.id).await.unwrap();
        assert_eq!(found.id, artifact.id);
    }

    #[tokio::test]
    async fn get_by_id_not_found() {
        let (uc, _, _storage) = make_use_case_with_artifact();
        let err = uc.get_by_id(Uuid::new_v4()).await.unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[tokio::test]
    async fn find_by_checksum_found() {
        let (uc, _, _storage) = make_use_case_with_artifact();
        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        let found = uc.find_by_checksum(&hash).await.unwrap();
        assert!(found.is_some());
    }

    #[tokio::test]
    async fn find_by_checksum_not_found() {
        let (uc, _, _storage) = make_use_case_with_artifact();
        let hash: ContentHash = OTHER_SHA256.parse().unwrap();
        let found = uc.find_by_checksum(&hash).await.unwrap();
        assert!(found.is_none());
    }

    #[tokio::test]
    async fn list_by_repository() {
        let (uc, artifact, _storage) = make_use_case_with_artifact();
        let page = uc
            .list_by_repository(artifact.repository_id, PageRequest::default())
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.total, 1);
    }

    #[tokio::test]
    async fn list_by_repository_empty() {
        let (uc, _, _storage) = make_use_case_with_artifact();
        let page = uc
            .list_by_repository(Uuid::new_v4(), PageRequest::default())
            .await
            .unwrap();
        assert!(page.is_empty());
    }

    #[tokio::test]
    async fn delete_existing() {
        let (uc, artifact, _storage) = make_use_case_with_artifact();
        uc.delete(artifact.id, test_actor()).await.unwrap();
        let err = uc.get_by_id(artifact.id).await.unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[tokio::test]
    async fn delete_not_found() {
        let (uc, _, _storage) = make_use_case_with_artifact();
        let err = uc.delete(Uuid::new_v4(), test_actor()).await.unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    /// The caller's identity must reach the port — the `ArtifactDeleted`
    /// event's attribution is exactly this argument, so dropping it here
    /// would produce an unattributable terminal transition.
    #[tokio::test]
    async fn delete_threads_the_actor_through_to_the_port() {
        let mock = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repositories = Arc::new(MockRepositoryRepository::new());
        let artifact = sample_artifact_in_repo(Uuid::new_v4());
        mock.insert(artifact.clone());
        let uc = ArtifactUseCase::new(mock.clone(), storage, repositories, true);

        let user_id = Uuid::new_v4();
        uc.delete(
            artifact.id,
            Actor::Api(hort_domain::events::ApiActor { user_id }),
        )
        .await
        .unwrap();

        let deletions = mock.deletions();
        assert_eq!(deletions.len(), 1);
        assert_eq!(deletions[0].0, artifact.id);
        assert!(
            matches!(&deletions[0].1, Actor::Api(a) if a.user_id == user_id),
            "delete must forward the caller's actor verbatim, got {:?}",
            deletions[0].1
        );

        // Re-deleting is a no-op that records nothing: the terminal
        // transition happens at most once per artifact.
        uc.delete(artifact.id, test_actor()).await.unwrap_err();
        assert_eq!(mock.deletions().len(), 1);
    }

    // -- list_by_raw_name: normalisation drift fallback --------------
    //
    // These tests use the shared [`StubFormatHandler`] re-exported from
    // `test_support`; it is also the stub the `IngestUseCase` cap-boundary
    // tests consume.

    fn insert_artifact_for_raw_lookup(
        artifacts: &MockArtifactRepository,
        repo_id: Uuid,
        stored_name: &str,
        name_as_published: &str,
        version: &str,
    ) -> Artifact {
        let mut a = sample_artifact_in_repo(repo_id);
        a.name = stored_name.to_string();
        a.name_as_published = name_as_published.to_string();
        a.version = Some(version.to_string());
        a.path = format!("{stored_name}/{version}/{stored_name}-{version}.tar.gz");
        artifacts.insert(a.clone());
        a
    }

    #[tokio::test]
    async fn list_by_raw_name_primary_hit_skips_fallback() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();
        insert_artifact_for_raw_lookup(&artifacts, repo_id, "foo-bar", "Foo_Bar", "1.0.0");

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        // Current normalise maps "Foo_Bar" → "foo-bar", matching the stored
        // `name`. Primary lookup hits; fallback is not needed.
        let handler = StubFormatHandler::new("test").with_mapping("Foo_Bar", "foo-bar");

        let rows = uc
            .list_by_raw_name(repo_id, &handler, "Foo_Bar")
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "foo-bar");
        assert_eq!(rows[0].name_as_published, "Foo_Bar");
    }

    #[tokio::test]
    async fn list_by_raw_name_fallback_hits_on_primary_miss() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();
        // Stored under the OLD normalised form (`foo-bar`) with the raw
        // published name `Foo_Bar`.
        insert_artifact_for_raw_lookup(&artifacts, repo_id, "foo-bar", "Foo_Bar", "1.0.0");

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        // DRIFT: current normalise now returns "foo_bar" (underscore) for
        // the same raw input. Primary lookup misses; fallback by
        // `name_as_published = "Foo_Bar"` must recover the row.
        let handler = StubFormatHandler::new("test").with_mapping("Foo_Bar", "foo_bar");

        let rows = uc
            .list_by_raw_name(repo_id, &handler, "Foo_Bar")
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        // Returned row still has the OLD stored `name`.
        assert_eq!(rows[0].name, "foo-bar");
        assert_eq!(rows[0].name_as_published, "Foo_Bar");
    }

    /// The returned rows carry the STORED `name` even when the current
    /// handler's `normalize_name` is **non-idempotent** on that stored
    /// value — the whole point of the drift safety net. Downstream
    /// consumers (index URL emission, download path construction) use
    /// `artifact.name` directly; if `list_by_raw_name` ever re-normalised
    /// the rows on the way out, drift resilience would collapse.
    #[tokio::test]
    async fn list_by_raw_name_returns_stored_name_even_when_non_idempotent() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();
        // Stored under the OLD normalised form `legacy-name`.
        insert_artifact_for_raw_lookup(&artifacts, repo_id, "legacy-name", "RAW", "1.0.0");

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        // Stub maps both the raw input AND the stored name to something
        // DIFFERENT — a stricter plugin whose normalise is non-idempotent
        // on old stored values.
        //
        // - normalize("RAW") = "new-form"       → primary lookup misses
        // - normalize("legacy-name") = "legacy_name" (underscore) →
        //   if `list_by_raw_name` ever re-normalised its output, the
        //   returned row would have `name = "legacy_name"` instead of
        //   `"legacy-name"` and every downstream URL would be wrong.
        let handler = StubFormatHandler::new("test")
            .with_mapping("RAW", "new-form")
            .with_mapping("legacy-name", "legacy_name");

        let rows = uc.list_by_raw_name(repo_id, &handler, "RAW").await.unwrap();
        assert_eq!(rows.len(), 1);
        // The stored name is returned UNCHANGED — proving
        // `list_by_raw_name` doesn't re-normalise on the way out.
        assert_eq!(rows[0].name, "legacy-name");
        assert_eq!(rows[0].name_as_published, "RAW");
        // Similarly, the stored path is untouched — no layer in the
        // helper re-derives it from `name` under the current algorithm.
        assert_eq!(rows[0].path, "legacy-name/1.0.0/legacy-name-1.0.0.tar.gz");
    }

    #[tokio::test]
    async fn list_by_raw_name_no_match_returns_empty() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let handler = StubFormatHandler::new("test");
        let rows = uc
            .list_by_raw_name(repo_id, &handler, "unknown")
            .await
            .unwrap();
        assert!(rows.is_empty());
    }

    // -- Download tests -------------------------------------------------------

    struct DownloadHarness {
        uc: ArtifactUseCase,
        artifact: Artifact,
        repo_key: String,
        repo_format: String,
    }

    /// Helper: put content into mock storage and return a fully-wired use case
    /// with the artifact's repository also registered in the repo mock.
    fn make_download_harness(status: QuarantineStatus) -> DownloadHarness {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repositories = Arc::new(MockRepositoryRepository::new());

        // Store content so storage.get() can find it.
        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        storage.insert_content(hash, b"file content".to_vec());

        let repo = sample_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        let repo_format = repo.format.to_string();
        repositories.insert(repo);

        let mut artifact = sample_artifact_in_repo(repo_id);
        artifact.quarantine_status = status;
        if status == QuarantineStatus::Quarantined || status == QuarantineStatus::Rejected {
            artifact.quarantine_window_start = Some(Utc::now());
        }
        artifacts.insert(artifact.clone());

        let constituents = Arc::new(MockConstituentStatusReader::new(artifacts.clone()));
        DownloadHarness {
            uc: ArtifactUseCase::new(artifacts, storage, repositories, true)
                .with_constituent_status(constituents),
            artifact,
            repo_key,
            repo_format,
        }
    }

    /// Helper: assert download() returns an error whose message contains `needle`.
    async fn assert_download_err(uc: &ArtifactUseCase, id: Uuid, needle: &str) {
        match uc.download(id, None).await {
            Err(e) => assert!(
                e.to_string().contains(needle),
                "expected error containing {needle:?}, got: {e}"
            ),
            Ok(_) => panic!("expected error containing {needle:?}, got Ok"),
        }
    }

    #[test]
    fn download_succeeds_for_none_status() {
        let h = make_download_harness(QuarantineStatus::None);
        let artifact_id = h.artifact.id;
        let repo_key = h.repo_key.clone();
        let repo_format = h.repo_format.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (returned, mut stream) = h.uc.download(artifact_id, None).await.unwrap();
                assert_eq!(returned.id, artifact_id);

                let mut buf = Vec::new();
                AsyncReadExt::read_to_end(&mut stream, &mut buf)
                    .await
                    .unwrap();
                assert_eq!(buf, b"file content");
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_download_total",
            &[
                ("format", repo_format.as_str()),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
        assert_histogram_has_sample(
            &entries,
            "hort_download_duration_seconds",
            &[("format", repo_format.as_str())],
        );
    }

    #[test]
    fn download_succeeds_for_released_status() {
        let h = make_download_harness(QuarantineStatus::Released);
        let artifact_id = h.artifact.id;
        let repo_key = h.repo_key.clone();
        let repo_format = h.repo_format.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (returned, _stream) = h.uc.download(artifact_id, None).await.unwrap();
                assert_eq!(returned.id, artifact_id);
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_download_total",
            &[
                ("format", repo_format.as_str()),
                ("repository", repo_key.as_str()),
                ("result", "success"),
            ],
            1,
        );
    }

    #[test]
    fn download_blocked_for_quarantined() {
        let h = make_download_harness(QuarantineStatus::Quarantined);
        let artifact_id = h.artifact.id;
        let repo_key = h.repo_key.clone();
        let repo_format = h.repo_format.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                assert_download_err(&h.uc, artifact_id, "not downloadable").await;
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_download_total",
            &[
                ("format", repo_format.as_str()),
                ("repository", repo_key.as_str()),
                ("result", "quarantined"),
            ],
            1,
        );
        assert_histogram_has_sample(
            &entries,
            "hort_download_duration_seconds",
            &[("format", repo_format.as_str())],
        );
    }

    #[test]
    fn download_blocked_for_rejected() {
        let h = make_download_harness(QuarantineStatus::Rejected);
        let artifact_id = h.artifact.id;
        let repo_key = h.repo_key.clone();
        let repo_format = h.repo_format.clone();

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                assert_download_err(&h.uc, artifact_id, "not downloadable").await;
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_download_total",
            &[
                ("format", repo_format.as_str()),
                ("repository", repo_key.as_str()),
                ("result", "rejected"),
            ],
            1,
        );
    }

    #[test]
    fn download_not_found() {
        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let (uc, _, _storage) = make_use_case_with_artifact();
                assert_download_err(&uc, Uuid::new_v4(), "not found").await;
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_download_total",
            &[
                // format falls back to FORMAT_UNKNOWN when artifact lookup
                // fails (no repo → no format).
                ("format", "unknown"),
                ("repository", "unknown"),
                ("result", "not_found"),
            ],
            1,
        );
    }

    // Storage port that fails on `get` — exercises StorageError path.
    struct FailingGetStoragePort;

    impl StoragePort for FailingGetStoragePort {
        fn put(
            &self,
            _stream: Box<dyn AsyncRead + Send + Unpin>,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<hort_domain::ports::storage::PutResult>>
        {
            Box::pin(async { unreachable!() })
        }

        fn get(
            &self,
            _hash: &ContentHash,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>>
        {
            Box::pin(async {
                Err(DomainError::Invariant(
                    "storage read failed: disk crashed".into(),
                ))
            })
        }

        fn get_range(
            &self,
            _hash: &ContentHash,
            _range: ByteRange,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>>
        {
            Box::pin(async { unreachable!("FailingGetStoragePort.get_range not exercised") })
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

    #[test]
    fn download_storage_error() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage: Arc<dyn StoragePort> = Arc::new(FailingGetStoragePort);
        let repositories = Arc::new(MockRepositoryRepository::new());

        let repo = sample_repository();
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        let repo_format = repo.format.to_string();
        repositories.insert(repo);

        let artifact = sample_artifact_in_repo(repo_id);
        let artifact_id = artifact.id;
        artifacts.insert(artifact);

        let constituents = Arc::new(MockConstituentStatusReader::new(artifacts.clone()));
        let uc = ArtifactUseCase::new(artifacts, storage, repositories, true)
            .with_constituent_status(constituents);

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                match uc.download(artifact_id, None).await {
                    Err(e) => assert!(e.to_string().contains("storage"), "got: {e}"),
                    Ok(_) => panic!("expected storage error"),
                }
            });
        });

        let entries = snap.into_vec();
        assert_counter(
            &entries,
            "hort_download_total",
            &[
                ("format", repo_format.as_str()),
                ("repository", repo_key.as_str()),
                ("result", "storage_error"),
            ],
            1,
        );
    }

    // -- repo_label sentinel + download error-path coverage ------------------

    /// `repo_label` with `include_repository_label = false` must collapse
    /// to the `REPOSITORY_ALL` sentinel regardless of the caller-supplied
    /// key. Direct unit test for the cardinality-safety-valve branch.
    #[test]
    fn repo_label_collapses_to_all_when_flag_disabled() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let disabled =
            ArtifactUseCase::new(artifacts.clone(), storage.clone(), repos.clone(), false);
        assert_eq!(disabled.repo_label(Some("repo-key")), "_all");
        assert_eq!(disabled.repo_label(None), "_all");

        let enabled = ArtifactUseCase::new(artifacts, storage, repos, true);
        assert_eq!(enabled.repo_label(Some("repo-key")), "repo-key");
        assert_eq!(enabled.repo_label(None), "unknown");
    }

    /// `format_label` falls back to `FORMAT_UNKNOWN` when `None`. Pure
    /// sentinel-wiring test — covers the `unwrap_or` branch.
    #[test]
    fn format_label_unknown_when_none() {
        assert_eq!(ArtifactUseCase::format_label(Some("pypi")), "pypi");
        assert_eq!(ArtifactUseCase::format_label(None), "unknown");
    }

    /// Stub artifact repo whose `find_by_id` returns a non-NotFound
    /// domain error. The other trait methods return trivial Ok/None
    /// values — they're not called by the download path but are
    /// trait-required. A companion test
    /// (`failing_find_artifact_repository_trait_stubs_are_exercised`)
    /// exercises them directly so the trait impl is fully covered.
    struct FailingFindArtifactRepository;

    impl ArtifactRepository for FailingFindArtifactRepository {
        fn package_file_digests(
            &self,
            _repository_id: Uuid,
            _package: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            DomainResult<Vec<hort_domain::ports::artifact_repository::PackageFileDigestRow>>,
        > {
            // Required, not defaulted: this double holds no artifacts,
            // so an empty answer is a statement, not a fallback.
            Box::pin(async { Ok(Vec::new()) })
        }
        fn find_by_id(
            &self,
            id: Uuid,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Artifact>> {
            let msg = format!("connection reset while loading artifact {id}");
            Box::pin(async move { Err(DomainError::Invariant(msg)) })
        }
        fn find_by_checksum(
            &self,
            _hash: &ContentHash,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Option<Artifact>>> {
            Box::pin(async { Ok(None) })
        }
        fn find_by_repo_and_checksum(
            &self,
            _repository_id: Uuid,
            _hash: &ContentHash,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Option<Artifact>>> {
            Box::pin(async { Ok(None) })
        }
        fn list_by_repository(
            &self,
            _repository_id: Uuid,
            _page: PageRequest,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Page<Artifact>>> {
            Box::pin(async {
                Ok(Page {
                    items: vec![],
                    total: 0,
                })
            })
        }
        fn delete(
            &self,
            _id: Uuid,
            _actor: Actor,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
        fn find_by_path(
            &self,
            _repository_id: Uuid,
            _path: &str,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Option<Artifact>>> {
            Box::pin(async { Ok(None) })
        }
        fn list_distinct_names(
            &self,
            _repository_id: Uuid,
            _page: PageRequest,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Page<String>>> {
            Box::pin(async {
                Ok(Page {
                    items: vec![],
                    total: 0,
                })
            })
        }
        fn find_by_name_in_repo(
            &self,
            _repository_id: Uuid,
            _normalized_name: &str,
            _page: PageRequest,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Page<Artifact>>> {
            Box::pin(async {
                Ok(Page {
                    items: vec![],
                    total: 0,
                })
            })
        }
        fn find_by_name_as_published(
            &self,
            _repository_id: Uuid,
            _raw_name: &str,
            _page: PageRequest,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Page<Artifact>>> {
            Box::pin(async {
                Ok(Page {
                    items: vec![],
                    total: 0,
                })
            })
        }
        fn list_active_for_repo(
            &self,
            _repository_id: Uuid,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<LimitedList<Artifact>>> {
            Box::pin(async { Ok(LimitedList::empty()) })
        }
        fn list_rejected_for_policy(
            &self,
            _p: Uuid,
            _page: hort_domain::types::IdKeysetRequest,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Vec<Artifact>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_active_for_policy(
            &self,
            _p: Uuid,
            _page: hort_domain::types::IdKeysetRequest,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Vec<Artifact>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn package_version_status(
            &self,
            _repository_id: Uuid,
            _package: &str,
        ) -> hort_domain::ports::BoxFuture<
            '_,
            DomainResult<Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)>>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn find_pypi_wheels_without_kind(
            &self,
            _kind: &str,
            _limit: u32,
            _after: Option<Uuid>,
            _skip_marker_kind: Option<&str>,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Vec<Artifact>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn find_oci_image_manifests_without_kind(
            &self,
            _kind: &str,
            _limit: u32,
            _after: Option<Uuid>,
            _skip_marker_kind: Option<&str>,
        ) -> hort_domain::ports::BoxFuture<'_, DomainResult<Vec<Artifact>>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    /// `download`'s `find_by_id` error classification has two arms:
    /// `NotFound` → `DownloadResult::NotFound` (covered by
    /// `download_not_found`), and any other domain error →
    /// `DownloadResult::StorageError` (uncovered by mock because
    /// `MockArtifactRepository::find_by_id` only returns NotFound).
    /// [`FailingFindArtifactRepository`] exercises the defensive arm.
    #[test]
    fn download_find_by_id_non_notfound_error_classifies_as_storage_error() {
        let uc = ArtifactUseCase::new(
            Arc::new(FailingFindArtifactRepository),
            Arc::new(MockStoragePort::new()),
            Arc::new(MockRepositoryRepository::new()),
            true,
        );

        let snap = capture_metrics(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                match uc.download(Uuid::new_v4(), None).await {
                    Err(e) => assert!(e.to_string().contains("connection reset")),
                    Ok(_) => panic!("expected Err from failing find_by_id stub"),
                }
            });
        });

        let entries = snap.into_vec();
        // Format/repo unknown at the point of failure (find_by_id hasn't
        // yielded the artifact yet) → both collapse to their UNKNOWN
        // sentinels. This confirms the `(None, None)` branch + format
        // fallback arms.
        assert_counter(
            &entries,
            "hort_download_total",
            &[
                ("format", "unknown"),
                ("repository", "unknown"),
                ("result", "storage_error"),
            ],
            1,
        );
    }

    /// Exercise [`FailingFindArtifactRepository`]'s trait-required
    /// methods that the download path doesn't call. Without this test
    /// they'd be dead under coverage — trait impl methods that exist
    /// only to satisfy the port contract.
    #[test]
    fn failing_find_artifact_repository_trait_stubs_are_exercised() {
        let repo: &dyn ArtifactRepository = &FailingFindArtifactRepository;
        let hash: ContentHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            assert!(repo.find_by_checksum(&hash).await.unwrap().is_none());
            assert!(repo
                .find_by_repo_and_checksum(Uuid::nil(), &hash)
                .await
                .unwrap()
                .is_none());
            let page = repo
                .list_by_repository(Uuid::nil(), PageRequest::default())
                .await
                .unwrap();
            assert!(page.is_empty());
            repo.delete(Uuid::nil(), system_actor()).await.unwrap();
            assert!(repo.find_by_path(Uuid::nil(), "x").await.unwrap().is_none());
            assert!(repo
                .list_distinct_names(Uuid::nil(), PageRequest::default())
                .await
                .unwrap()
                .is_empty());
            assert!(repo
                .find_by_name_in_repo(Uuid::nil(), "x", PageRequest::default())
                .await
                .unwrap()
                .is_empty());
            assert!(repo
                .find_by_name_as_published(Uuid::nil(), "x", PageRequest::default())
                .await
                .unwrap()
                .is_empty());
            assert!(repo
                .list_active_for_repo(Uuid::nil())
                .await
                .unwrap()
                .is_empty());
            assert!(repo
                .list_rejected_for_policy(
                    Uuid::nil(),
                    hort_domain::types::IdKeysetRequest::new(None, 10),
                )
                .await
                .unwrap()
                .is_empty());
            // The stub returns an empty pair list, but
            // hitting the method here keeps the trait impl fully covered
            // when a future refactor reshuffles arms.
            assert!(repo
                .package_version_status(Uuid::nil(), "x")
                .await
                .unwrap()
                .is_empty());
            assert!(repo
                .package_file_digests(Uuid::nil(), "x")
                .await
                .unwrap()
                .is_empty());
        });
    }

    /// `download` path where the artifact IS found but the repository
    /// lookup fails — exercises the `None => (None, None)` branch at
    /// `download_inner` (artifact_use_case.rs line ~220) when `.ok()` on
    /// repository `find_by_id` returns `None`. The artifact proceeds to
    /// `is_downloadable` and the stream is served; the `format` /
    /// `repo_key` carried into the Ok branch collapse to empty strings
    /// via `Option::unwrap_or_default()` on the Ok path. (The Err path
    /// properly substitutes UNKNOWN sentinels; the Ok path has a
    /// pre-existing quirk where a successful download with a missing
    /// repo emits empty-string labels. That's unrelated to the normalisation
    /// drift fallback — the point of this test is to cover line 220.)
    #[test]
    fn download_with_missing_repository_still_serves_and_covers_none_branch() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repositories = Arc::new(MockRepositoryRepository::new()); // empty

        // Seed an artifact referencing a repo that DOESN'T exist in the
        // repository mock. Pre-populate storage so the download succeeds.
        let mut artifact = sample_artifact_in_repo(Uuid::new_v4());
        artifact.quarantine_status = QuarantineStatus::None;
        let artifact_id = artifact.id;
        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        storage.insert_content(hash, b"payload".to_vec());
        artifacts.insert(artifact);

        let constituents = Arc::new(MockConstituentStatusReader::new(artifacts.clone()));
        let uc = ArtifactUseCase::new(artifacts, storage, repositories, true)
            .with_constituent_status(constituents);

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            match uc.download(artifact_id, None).await {
                Ok(_) => {}
                Err(e) => panic!("expected Ok from download after `(None, None)` branch: {e}"),
            }
        });
    }

    // ---------------------------------------------------------------------
    // Opt-in download-audit emit
    // ---------------------------------------------------------------------

    mod download_audit {
        use super::*;
        use crate::event_store_publisher::{wrap_for_test, EventStorePublisher};
        use hort_domain::entities::caller::CallerPrincipal;
        use hort_domain::events::{
            DomainEvent, DownloadActor, PersistedEvent, StreamCategory, StreamId as DStreamId,
        };
        use hort_domain::ports::event_store::{
            AppendEvents, AppendResult, EventStore, ExpectedVersion, ReadFrom, SubscribeFrom,
        };
        use hort_domain::ports::BoxFuture;

        fn principal() -> CallerPrincipal {
            CallerPrincipal {
                user_id: Uuid::from_u128(0xB12),
                external_id: "keycloak:realm-users:b12".into(),
                username: "b12-user".into(),
                email: "b12@example.com".into(),
                claims: vec![],
                token_kind: None,
                issued_at: Utc::now(),
                token_cap: None,
            }
        }

        /// Build a download harness whose repo has
        /// `download_audit_enabled = audit_on`, wired to the supplied
        /// event publisher (or unwired when `publisher` is `None`).
        fn harness(
            audit_on: bool,
            publisher: Option<Arc<EventStorePublisher>>,
        ) -> (ArtifactUseCase, Uuid, Uuid, String, String) {
            let artifacts = Arc::new(MockArtifactRepository::new());
            let storage = Arc::new(MockStoragePort::new());
            let repositories = Arc::new(MockRepositoryRepository::new());

            let hash: ContentHash = VALID_SHA256.parse().unwrap();
            storage.insert_content(hash, b"file content".to_vec());

            let mut repo = sample_repository();
            repo.download_audit_enabled = audit_on;
            let repo_id = repo.id;
            let repo_key = repo.key.clone();
            let repo_format = repo.format.to_string();
            repositories.insert(repo);

            let artifact = sample_artifact_in_repo(repo_id);
            let artifact_id = artifact.id;
            artifacts.insert(artifact);

            let constituents = Arc::new(MockConstituentStatusReader::new(artifacts.clone()));
            let mut uc = ArtifactUseCase::new(artifacts, storage, repositories, true)
                .with_constituent_status(constituents);
            if let Some(p) = publisher {
                uc = uc.with_audit_events(p);
            }
            (uc, artifact_id, repo_id, repo_key, repo_format)
        }

        async fn read_stream_to_end(mut s: Box<dyn AsyncRead + Send + Unpin>) -> Vec<u8> {
            let mut buf = Vec::new();
            AsyncReadExt::read_to_end(&mut s, &mut buf).await.unwrap();
            buf
        }

        #[tokio::test]
        async fn emits_artifact_downloaded_when_enabled_user_actor() {
            let events = Arc::new(MockEventStore::new());
            let publisher = wrap_for_test(events.clone());
            let (uc, artifact_id, repo_id, _k, _f) = harness(true, Some(publisher));
            let p = principal();

            let (_a, stream) = uc.download(artifact_id, Some(&p)).await.unwrap();
            assert_eq!(read_stream_to_end(stream).await, b"file content");

            let batches = events.appended_batches();
            assert_eq!(batches.len(), 1, "exactly one audit batch");
            let batch = &batches[0];

            // Audit-stream separation assertions (ADR 0002).
            assert_eq!(batch.expected_version, ExpectedVersion::Any);
            assert_eq!(batch.stream_id.category, StreamCategory::DownloadAudit);
            assert_ne!(
                batch.stream_id,
                DStreamId::artifact(artifact_id),
                "must NOT be the artifact aggregate/lifecycle stream"
            );
            assert_eq!(
                batch.stream_id,
                DStreamId::download_audit(repo_id, Utc::now().date_naive()),
                "per-(repo, UTC-date) stream"
            );
            // Batch recorder is system; subject rides the payload.
            assert!(matches!(
                batch.actor,
                Actor::Internal(hort_domain::events::InternalActor::System)
            ));
            assert_eq!(batch.events.len(), 1);
            match &batch.events[0].event {
                DomainEvent::ArtifactDownloaded(e) => {
                    assert_eq!(e.artifact_id, artifact_id);
                    assert_eq!(e.repository_id, repo_id);
                    match &e.actor {
                        DownloadActor::User {
                            user_id,
                            external_id,
                        } => {
                            assert_eq!(*user_id, p.user_id);
                            assert_eq!(external_id, &p.external_id);
                        }
                        DownloadActor::Anonymous => {
                            panic!("expected User actor for an authenticated pull")
                        }
                    }
                }
                other => panic!("expected ArtifactDownloaded, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn emits_anonymous_actor_when_no_principal() {
            let events = Arc::new(MockEventStore::new());
            let publisher = wrap_for_test(events.clone());
            let (uc, artifact_id, _r, _k, _f) = harness(true, Some(publisher));

            let (_a, stream) = uc.download(artifact_id, None).await.unwrap();
            let _ = read_stream_to_end(stream).await;

            let batches = events.appended_batches();
            assert_eq!(batches.len(), 1);
            match &batches[0].events[0].event {
                DomainEvent::ArtifactDownloaded(e) => {
                    assert!(
                        matches!(e.actor, DownloadActor::Anonymous),
                        "anonymous pull must record DownloadActor::Anonymous (no audit gap)"
                    );
                }
                other => panic!("expected ArtifactDownloaded, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn does_not_emit_when_repo_opt_in_disabled() {
            let events = Arc::new(MockEventStore::new());
            let publisher = wrap_for_test(events.clone());
            let (uc, artifact_id, _r, _k, _f) = harness(false, Some(publisher));

            let (_a, stream) = uc.download(artifact_id, Some(&principal())).await.unwrap();
            let _ = read_stream_to_end(stream).await;

            assert!(
                events.appended_batches().is_empty(),
                "no audit event when download_audit_enabled = false"
            );
        }

        #[tokio::test]
        async fn does_not_emit_when_gate_unwired() {
            // No publisher wired (legacy/test deployment) — even with
            // the repo opted in, the emit logic short-circuits.
            let (uc, artifact_id, _r, _k, _f) = harness(true, None);
            let (_a, stream) = uc.download(artifact_id, Some(&principal())).await.unwrap();
            assert_eq!(read_stream_to_end(stream).await, b"file content");
        }

        /// Append-failing `EventStore` stub. Only `append` is exercised
        /// by the download path; the rest are unreachable here.
        struct FailingAppendEventStore;

        impl EventStore for FailingAppendEventStore {
            fn append(&self, _batch: AppendEvents) -> BoxFuture<'_, DomainResult<AppendResult>> {
                Box::pin(async {
                    Err(DomainError::Invariant(
                        "simulated event-store outage".into(),
                    ))
                })
            }
            fn read_stream(
                &self,
                _s: &DStreamId,
                _f: ReadFrom,
                _m: u64,
            ) -> BoxFuture<'_, DomainResult<Vec<PersistedEvent>>> {
                Box::pin(async { unreachable!("download path never reads streams") })
            }
            fn read_category(
                &self,
                _c: StreamCategory,
                _f: SubscribeFrom,
                _m: u64,
            ) -> BoxFuture<'_, DomainResult<Vec<PersistedEvent>>> {
                Box::pin(async { unreachable!() })
            }
            fn delete_stream(
                &self,
                _s: DStreamId,
                _authority: hort_domain::ports::event_store::SealAuthority,
            ) -> BoxFuture<'_, DomainResult<hort_domain::ports::event_store::SealOutcome>>
            {
                Box::pin(async { unreachable!() })
            }
            fn archive_stream(
                &self,
                _s: DStreamId,
                _t: &str,
                _authority: hort_domain::ports::event_store::SealAuthority,
            ) -> BoxFuture<'_, DomainResult<hort_domain::ports::event_store::SealOutcome>>
            {
                Box::pin(async { unreachable!() })
            }
        }

        #[test]
        fn fail_open_serves_stream_increments_metric_and_warns() {
            let publisher = Arc::new(EventStorePublisher::without_broadcast(Arc::new(
                FailingAppendEventStore,
            )));
            let (uc, artifact_id, _r, repo_key, repo_format) = harness(true, Some(publisher));

            let snap = capture_metrics(|| {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    // Fail-open: the download MUST still succeed.
                    let (_a, stream) = uc.download(artifact_id, Some(&principal())).await.unwrap();
                    let buf = read_stream_to_end(stream).await;
                    assert_eq!(buf, b"file content", "fail-open: stream still served");
                });
            });

            let entries = snap.into_vec();
            // The fail-open drop counter fired with the expected labels.
            assert_counter(
                &entries,
                "hort_download_audit_dropped",
                &[
                    ("format", repo_format.as_str()),
                    ("repository", repo_key.as_str()),
                    ("result", "append_error"),
                ],
                1,
            );
            // `hort_download_total` is UNAFFECTED by the audit failure —
            // it still records the successful download.
            assert_counter(
                &entries,
                "hort_download_total",
                &[
                    ("format", repo_format.as_str()),
                    ("repository", repo_key.as_str()),
                    ("result", "success"),
                ],
                1,
            );
        }

        #[test]
        fn download_audit_drop_result_as_str_is_catalogued() {
            assert_eq!(
                DownloadAuditDropResult::AppendError.as_str(),
                "append_error"
            );
        }
    }

    // -- load_full_metadata --------------------------------------------------
    //
    // Three cases to cover:
    //   1. `metadata_blob = None`   → return `row.metadata` verbatim.
    //   2. `metadata_blob = Some(h)` → CAS fetch, deserialise, return.
    //   3. `metadata_blob = Some(h)` with malformed bytes in CAS →
    //      `AppError::Storage("metadata blob deserialisation failed")`.
    //
    // Built with a fresh [`ArtifactUseCase`] so the tests are independent
    // of the download harness above — this helper does not touch the
    // artifact repo or repository repo, only storage.

    use hort_domain::entities::repository::RepositoryFormat;

    fn sample_metadata(
        metadata_blob: Option<ContentHash>,
        inline: serde_json::Value,
    ) -> ArtifactMetadata {
        ArtifactMetadata {
            artifact_id: Uuid::new_v4(),
            format: RepositoryFormat::Pypi,
            metadata: inline,
            metadata_blob,
            properties: serde_json::Value::Object(Default::default()),
        }
    }

    /// Blob-less row: `load_full_metadata` is a pure clone of
    /// `row.metadata`. Storage must NOT be touched (no `get` call).
    #[tokio::test]
    async fn load_full_metadata_inline_returns_row_metadata() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = ArtifactUseCase::new(artifacts, storage.clone(), repos, true);

        let inline = serde_json::json!({ "name": "pkg", "version": "1.0.0" });
        let row = sample_metadata(None, inline.clone());

        let got = uc.load_full_metadata(&row).await.unwrap();
        assert_eq!(got, inline);
        // Pure inline path — storage must not have been consulted. The
        // mock has no seeded content so a `get` would return NotFound
        // regardless, but the stronger invariant is that inline rows
        // never round-trip through CAS at all.
        assert!(
            storage.stored_hashes().is_empty(),
            "inline path must not touch storage"
        );
    }

    /// HashReference row: full payload lives in CAS under `metadata_blob`;
    /// `row.metadata` is the summary. `load_full_metadata` fetches and
    /// deserialises the blob, returning the full payload (NOT the summary).
    #[tokio::test]
    async fn load_full_metadata_hash_reference_streams_and_deserialises_blob() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());

        // Seed the blob in the mock: the full payload as UTF-8 JSON bytes.
        let full = serde_json::json!({
            "name": "pkg",
            "version": "1.0.0",
            "readme": "Long readme text...",
            "dependencies": { "serde": "^1" },
        });
        let bytes = serde_json::to_vec(&full).unwrap();
        let hash: ContentHash = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&bytes)).parse().unwrap()
        };
        storage.insert_content(hash.clone(), bytes);

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);

        // Summary in the row — what an index listing would see.
        let summary = serde_json::json!({ "name": "pkg", "version": "1.0.0" });
        let row = sample_metadata(Some(hash), summary.clone());

        let got = uc.load_full_metadata(&row).await.unwrap();
        // The FULL payload, not the summary.
        assert_eq!(got, full);
        assert_ne!(
            got, summary,
            "helper must follow the blob, not return the summary"
        );
    }

    /// Blob present but the bytes in CAS are not valid JSON: surface as
    /// `AppError::Storage` with the catalog-stable message. The error
    /// variant choice (Storage vs Domain) is load-bearing — a corrupt
    /// blob is an integrity failure of the storage backend, not a
    /// business-logic or validation error.
    #[tokio::test]
    async fn load_full_metadata_malformed_blob_surfaces_storage_error() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());

        // Seed non-JSON bytes directly at a known hash via the mock's
        // insert_content helper. The mock does NOT re-verify that the
        // bytes match the declared hash — which is exactly what we need
        // to simulate corruption-in-CAS without plumbing through a
        // separate fault-injection port.
        let junk: Vec<u8> = b"\x00\x01\x02 not-json \xff\xfe".to_vec();
        let hash: ContentHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .unwrap();
        storage.insert_content(hash.clone(), junk);

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let row = sample_metadata(Some(hash), serde_json::Value::Null);

        let err = uc.load_full_metadata(&row).await.unwrap_err();
        match err {
            AppError::Storage(msg) => {
                assert!(
                    msg.contains("deserialisation failed"),
                    "expected deserialisation-failure message, got: {msg}"
                );
            }
            other => panic!("expected AppError::Storage, got: {other:?}"),
        }
    }

    /// Blob declared in the row but CAS returns `NotFound` (e.g. the row
    /// references a blob that has been GC'd or never written). The `get`
    /// error propagates as `AppError::Storage` carrying the underlying
    /// message. Storage-port errors are not silently swallowed.
    #[tokio::test]
    async fn load_full_metadata_missing_blob_surfaces_storage_error() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);

        // A valid hash that was never inserted into the mock.
        let hash: ContentHash = "1111111111111111111111111111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let row = sample_metadata(Some(hash), serde_json::Value::Null);

        let err = uc.load_full_metadata(&row).await.unwrap_err();
        assert!(
            matches!(err, AppError::Storage(_)),
            "expected AppError::Storage for missing blob, got: {err:?}"
        );
    }

    // -- read_content_for_projection -----------------------------------------

    /// Wire a use case whose CAS holds `content` under the artifact's
    /// checksum, returning `(use case, artifact id, content hash)`.
    fn projection_harness(
        status: QuarantineStatus,
        content: Vec<u8>,
    ) -> (ArtifactUseCase, Uuid, ContentHash) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repositories = Arc::new(MockRepositoryRepository::new());

        let repo = sample_repository();
        let repo_id = repo.id;
        repositories.insert(repo);

        let mut artifact = sample_artifact_in_repo(repo_id);
        artifact.quarantine_status = status;
        if matches!(status, QuarantineStatus::Quarantined) {
            artifact.quarantine_window_start = Some(Utc::now());
        }
        let artifact_id = artifact.id;
        let hash = artifact.sha256_checksum.clone();
        storage.insert_content(hash.clone(), content);
        artifacts.insert(artifact);

        (
            ArtifactUseCase::new(artifacts, storage, repositories, true),
            artifact_id,
            hash,
        )
    }

    /// The whole point of the method: a HELD artifact's bytes are
    /// readable for an internal projection rebuild. `download` refuses
    /// this artifact outright and `download_hold_read` would emit its
    /// hold-read-served audit line, so neither can stand in here.
    #[tokio::test]
    async fn read_content_for_projection_reads_a_quarantined_artifact() {
        let (uc, _, hash) =
            projection_harness(QuarantineStatus::Quarantined, b"held bytes".to_vec());
        let bytes = uc.read_content_for_projection(&hash, 1024).await.unwrap();
        assert_eq!(bytes, b"held bytes");
    }

    /// …and a released one too — the method is status-agnostic by
    /// design, because the caller must work in both states.
    #[tokio::test]
    async fn read_content_for_projection_reads_a_released_artifact() {
        let (uc, _, hash) = projection_harness(QuarantineStatus::Released, b"free bytes".to_vec());
        let bytes = uc.read_content_for_projection(&hash, 1024).await.unwrap();
        assert_eq!(bytes, b"free bytes");
    }

    /// Multi-chunk read: content larger than one 64 KiB read granule is
    /// accumulated whole, not just its first chunk.
    #[tokio::test]
    async fn read_content_for_projection_accumulates_across_chunks() {
        let content = vec![b'x'; crate::use_cases::cas_bounded_read::READ_CHUNK_BYTES * 2 + 7];
        let (uc, _, hash) = projection_harness(QuarantineStatus::None, content.clone());
        let bytes = uc
            .read_content_for_projection(&hash, content.len())
            .await
            .unwrap();
        assert_eq!(bytes.len(), content.len());
        assert_eq!(bytes, content);
    }

    /// The ceiling is a refusal, never a truncation: a caller that got
    /// `Ok` must be able to trust it holds the WHOLE document, or a
    /// parser downstream would silently derive a projection from a
    /// prefix.
    #[tokio::test]
    async fn read_content_for_projection_refuses_content_over_the_ceiling() {
        let (uc, _, hash) = projection_harness(QuarantineStatus::None, vec![b'y'; 4096]);
        let err = uc
            .read_content_for_projection(&hash, 1024)
            .await
            .expect_err("over-ceiling content must be refused");
        assert!(
            err.to_string().contains("1024-byte projection re-read"),
            "error must name the ceiling it tripped; got: {err}"
        );
    }

    /// A hash CAS does not hold surfaces as an error rather than empty
    /// bytes. The caller derives a projection from what comes back, so
    /// "nothing is there" and "the document is empty" must not look the
    /// same — the follower that reads here would otherwise claim no
    /// membership edges and report nothing wrong.
    ///
    /// The error is the port's own `NotFound`, passed through rather than
    /// flattened into a `Storage` string, and that distinction is
    /// load-bearing for a *different* caller: the manifest-closure walk
    /// has to tell "this child is not local yet" — the ordinary state of
    /// every cold pull-through — apart from "the backend failed", and
    /// those two deserve opposite answers. See
    /// [`cas_bounded_read`](crate::use_cases::cas_bounded_read). Nothing
    /// about this method's own contract changes: an absent blob still
    /// never resolves.
    #[tokio::test]
    async fn read_content_for_projection_propagates_an_absent_cas_blob() {
        let (uc, _, _) = projection_harness(QuarantineStatus::None, b"unused".to_vec());
        let absent: ContentHash = "a".repeat(64).parse().unwrap();
        let err = uc
            .read_content_for_projection(&absent, 1024)
            .await
            .expect_err("a hash CAS does not hold must not resolve");
        assert!(
            matches!(
                err,
                AppError::Domain(DomainError::NotFound {
                    entity: "content",
                    ..
                })
            ),
            "expected the port's content NotFound, got: {err}"
        );
    }

    #[tokio::test]
    async fn read_content_for_projection_propagates_a_cas_open_failure() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repositories = Arc::new(MockRepositoryRepository::new());
        let repo = sample_repository();
        let repo_id = repo.id;
        repositories.insert(repo);
        let artifact = sample_artifact_in_repo(repo_id);
        let hash = artifact.sha256_checksum.clone();
        artifacts.insert(artifact);
        storage.fail_get_persistent(hash.clone());

        let uc = ArtifactUseCase::new(artifacts, storage, repositories, true);
        let err = uc
            .read_content_for_projection(&hash, 1024)
            .await
            .expect_err("a CAS open failure must surface");
        // What this pins is that an open failure does not resolve. The
        // mock's injectable `get` failure is the port's `NotFound`, which
        // is also the shape a genuinely absent object takes, so this test
        // and the one above agree on the vocabulary. The other arm — a
        // failure that is not absence stays an infrastructure error — is
        // asserted where it is implemented
        // (`cas_bounded_read::a_mid_stream_failure_is_an_infrastructure_error_not_an_absence`),
        // on the mid-stream path, because that is the non-`NotFound`
        // failure a port double can reach from here.
        assert!(
            matches!(err, AppError::Domain(DomainError::NotFound { .. })),
            "expected an open failure to surface, got: {err}"
        );
    }

    /// A stream that errors partway must NOT yield the bytes read so
    /// far — same reasoning as the ceiling: a partial document parses
    /// into a wrong projection rather than no projection.
    #[tokio::test]
    async fn read_content_for_projection_propagates_a_mid_stream_failure() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repositories = Arc::new(MockRepositoryRepository::new());
        let repo = sample_repository();
        let repo_id = repo.id;
        repositories.insert(repo);
        let artifact = sample_artifact_in_repo(repo_id);
        let hash = artifact.sha256_checksum.clone();
        artifacts.insert(artifact);
        storage.insert_content(hash.clone(), b"whole document".to_vec());
        // The mock's truncating reader emits the prefix and then errors
        // — the shape a tampered CAS blob produces.
        storage.fail_next_get_truncated(hash.clone(), b"whole".to_vec());

        let uc = ArtifactUseCase::new(artifacts, storage, repositories, true);
        let err = uc
            .read_content_for_projection(&hash, 1024)
            .await
            .expect_err("a mid-stream read failure must surface");
        assert!(
            err.to_string().contains("failed mid-stream"),
            "error must identify the mid-stream failure; got: {err}"
        );
    }

    // -- the verdict over the bytes -----------------------------------------

    /// The content-level half of the download gate: a terminal verdict
    /// against the **bytes** withholds them under every name in the
    /// repository that binds them.
    ///
    /// The harness seeds two live rows at one checksum under two paths —
    /// the shape OCI's name-scoped rows produce routinely, and one
    /// `artifacts` admits anywhere because the table is unique on
    /// `(repository_id, path)` and not on the checksum. Every test here
    /// asks the row that is itself servable, so what is being asserted
    /// is always the *sibling's* verdict reaching the asked read.
    mod content_verdict_fold {
        use super::*;

        /// Two live rows over the same bytes in one repository, plus the
        /// content in storage so a served read actually streams.
        struct TwoNames {
            uc: ArtifactUseCase,
            /// `repo/one`, always servable on its own status.
            one: Artifact,
            /// `repo/two`, whose status each test sets.
            two: Artifact,
            artifacts: Arc<MockArtifactRepository>,
            repo_id: Uuid,
            repo_key: String,
            repo_format: String,
        }

        /// Seed `one` (status `status_one`) and `two` (status
        /// `status_two`) at the same checksum under different paths.
        fn two_names(status_one: QuarantineStatus, status_two: QuarantineStatus) -> TwoNames {
            let artifacts = Arc::new(MockArtifactRepository::new());
            let storage = Arc::new(MockStoragePort::new());
            let repositories = Arc::new(MockRepositoryRepository::new());

            let hash: ContentHash = VALID_SHA256.parse().unwrap();
            storage.insert_content(hash.clone(), b"shared bytes".to_vec());

            let repo = sample_repository();
            let repo_id = repo.id;
            let repo_key = repo.key.clone();
            let repo_format = repo.format.to_string();
            repositories.insert(repo);

            let mut one = sample_artifact_in_repo(repo_id);
            one.path = "names/one/blob".into();
            one.sha256_checksum = hash.clone();
            one.quarantine_status = status_one;
            let mut two = sample_artifact_in_repo(repo_id);
            two.path = "names/two/blob".into();
            two.sha256_checksum = hash;
            two.quarantine_status = status_two;
            if matches!(status_two, QuarantineStatus::Quarantined) {
                two.quarantine_window_start = Some(Utc::now());
            }
            artifacts.insert(one.clone());
            artifacts.insert(two.clone());

            let constituents = Arc::new(MockConstituentStatusReader::new(artifacts.clone()));
            TwoNames {
                uc: ArtifactUseCase::new(artifacts.clone(), storage, repositories, true)
                    .with_constituent_status(constituents),
                one,
                two,
                artifacts,
                repo_id,
                repo_key,
                repo_format,
            }
        }

        /// Assert `download` refused `id` and the message names
        /// `verdict` — the strictest verdict is the one fact the asked
        /// row cannot supply, so a refusal that does not carry it would
        /// be indistinguishable from the row-own gate's.
        async fn assert_refused_naming(uc: &ArtifactUseCase, id: Uuid, verdict: &str) {
            match uc.download(id, None).await {
                Err(AppError::Domain(DomainError::Forbidden(msg))) => {
                    assert!(
                        msg.contains(verdict),
                        "the refusal must name the winning verdict {verdict:?}: {msg}"
                    );
                    assert!(
                        msg.contains(VALID_SHA256),
                        "the refusal must name the content it is about: {msg}"
                    );
                }
                Err(other) => panic!("expected a Forbidden naming {verdict:?}, got: {other:?}"),
                Ok(_) => panic!("expected a Forbidden naming {verdict:?}, got a served stream"),
            }
        }

        /// The case the whole unit exists for, in both directions: one of
        /// two names over the same bytes is `Rejected`, and the download
        /// under the other name is refused.
        ///
        /// Both directions because the fold must not depend on which row
        /// the caller happened to address — an implementation that read
        /// "some row for these bytes" would pass one direction and fail
        /// the other.
        #[tokio::test]
        async fn a_rejected_sibling_withholds_the_bytes_under_the_other_name() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Rejected);
            assert_refused_naming(&h.uc, h.one.id, "rejected").await;

            let h = two_names(QuarantineStatus::Rejected, QuarantineStatus::None);
            assert_refused_naming(&h.uc, h.two.id, "rejected").await;
        }

        /// The other terminal state, which answers in a different
        /// envelope upstream (`503` with no deadline against the
        /// rejection's `403`), so the fold has to report *which* one won
        /// rather than a single "withheld".
        #[tokio::test]
        async fn a_scan_indeterminate_sibling_withholds_the_bytes_under_the_other_name() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::ScanIndeterminate);
            assert_refused_naming(&h.uc, h.one.id, "scan_indeterminate").await;

            let h = two_names(QuarantineStatus::ScanIndeterminate, QuarantineStatus::None);
            assert_refused_naming(&h.uc, h.two.id, "scan_indeterminate").await;
        }

        /// Strictest wins: with both terminal states over one hash the
        /// refusal reports the rejection, which is the stronger statement
        /// and the one carrying an axis.
        #[tokio::test]
        async fn the_rejection_wins_over_an_indeterminate_scan_on_the_same_bytes() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Rejected);
            let mut third = sample_artifact_in_repo(h.repo_id);
            third.path = "names/three/blob".into();
            third.sha256_checksum = h.one.sha256_checksum.clone();
            third.quarantine_status = QuarantineStatus::ScanIndeterminate;
            h.artifacts.insert(third);

            assert_refused_naming(&h.uc, h.one.id, "rejected").await;
        }

        /// The positive control the fold's shape demands: a gate that
        /// refused everything would pass every test above. Two live rows,
        /// neither terminal, and the bytes are served.
        #[tokio::test]
        async fn a_released_sibling_does_not_withhold_anything() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Released);
            let (got, mut stream) =
                h.uc.download(h.one.id, None)
                    .await
                    .expect("nothing terminal binds these bytes");
            assert_eq!(got.id, h.one.id);
            let mut buf = Vec::new();
            AsyncReadExt::read_to_end(&mut stream, &mut buf)
                .await
                .unwrap();
            assert_eq!(buf, b"shared bytes");

            h.uc.download(h.two.id, None)
                .await
                .expect("and the same in the other direction");
        }

        /// A hold is **not** propagated. A sibling waiting on its own
        /// verdict says nothing about these bytes — propagating it would
        /// refuse every fresh push and every pull-through whose siblings
        /// arrive later, which is ADR 0062's own decision on the manifest
        /// side and holds for the same reason here.
        #[tokio::test]
        async fn a_quarantined_sibling_does_not_withhold_the_bytes() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Quarantined);
            h.uc.download(h.one.id, None)
                .await
                .expect("a hold on a sibling is not a verdict about the bytes");
        }

        /// A verdict is reached under one repository's policy, and
        /// another repository's policy is another operator's decision —
        /// so the fold is repository-scoped and a terminal row elsewhere
        /// over the same bytes does not reach this read.
        #[tokio::test]
        async fn a_rejected_row_in_another_repository_does_not_withhold_the_bytes() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Released);
            let mut elsewhere = sample_artifact_in_repo(Uuid::new_v4());
            elsewhere.path = "names/one/blob".into();
            elsewhere.sha256_checksum = h.one.sha256_checksum.clone();
            elsewhere.quarantine_status = QuarantineStatus::Rejected;
            h.artifacts.insert(elsewhere);

            h.uc.download(h.one.id, None)
                .await
                .expect("another repository's verdict is not this repository's");
        }

        /// Absence is not a hold, and a soft-deleted row is absent: every
        /// live read filters `deleted_at IS NULL`, deliverability is the
        /// question those reads answer, so a retired row must not keep
        /// withholding the bytes it used to bind.
        #[tokio::test]
        async fn a_soft_deleted_rejected_sibling_does_not_withhold_the_bytes() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Rejected);
            let mut retired = h.two.clone();
            retired.deleted_at = Some(Utc::now());
            h.artifacts.insert(retired);

            h.uc.download(h.one.id, None)
                .await
                .expect("a retired row is absent, and absence is not a hold");
        }

        /// A row whose **own** status withholds it stays withheld under
        /// that status, with its own refusal shape: the row-own gate runs
        /// first, so the message an operator and a client see is
        /// unchanged by this unit for every population that was already
        /// being refused.
        #[tokio::test]
        async fn the_row_own_refusal_is_unchanged_when_the_bytes_are_also_terminal() {
            let h = two_names(QuarantineStatus::Quarantined, QuarantineStatus::Rejected);
            match h.uc.download(h.one.id, None).await {
                Err(AppError::Domain(DomainError::Forbidden(msg))) => {
                    assert!(
                        msg.contains("not downloadable (status: quarantined)"),
                        "the row's own hold answers in its own shape: {msg}"
                    );
                }
                Err(other) => panic!("expected the row-own Forbidden, got: {other:?}"),
                Ok(_) => panic!("a quarantined row must not serve"),
            }
        }

        /// Fail closed (ADR 0007): a reader that cannot answer is not an
        /// answer in the content's favour.
        #[tokio::test]
        async fn a_failing_content_verdict_read_refuses_the_download() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Released);
            let constituents = Arc::new(MockConstituentStatusReader::new(h.artifacts.clone()));
            constituents.fail_next(DomainError::Invariant("catalog unavailable".into()));
            let uc = h.uc.with_constituent_status(constituents);

            let Err(err) = uc.download(h.one.id, None).await else {
                panic!("an unresolved verdict question must not serve the bytes");
            };
            assert!(
                err.to_string().contains("catalog unavailable"),
                "the resolution failure propagates rather than being reported as a refusal: {err}"
            );
        }

        /// An unwired reader is a composition-root bug, and the download
        /// refuses rather than running past a gate it cannot ask.
        #[tokio::test]
        async fn an_unwired_reader_refuses_the_download() {
            let artifacts = Arc::new(MockArtifactRepository::new());
            let storage = Arc::new(MockStoragePort::new());
            let repositories = Arc::new(MockRepositoryRepository::new());
            let repo = sample_repository();
            let repo_id = repo.id;
            repositories.insert(repo);
            let artifact = sample_artifact_in_repo(repo_id);
            let id = artifact.id;
            storage.insert_content(artifact.sha256_checksum.clone(), b"bytes".to_vec());
            artifacts.insert(artifact);

            let uc = ArtifactUseCase::new(artifacts, storage, repositories, true);
            let Err(err) = uc.download(id, None).await else {
                panic!("an unasked content gate must not serve");
            };
            assert!(
                matches!(err, AppError::Repository(_)),
                "an unwired port is a composition error, not a verdict: {err:?}"
            );
        }

        /// The builder's accessor hands the wired reader back, which is
        /// what lets a composition rebuild this use case out of an
        /// existing one's parts without dropping the gate.
        #[test]
        fn the_wired_reader_is_recoverable_and_an_unwired_one_is_absent() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Released);
            assert!(h.uc.constituent_status().is_some());

            let artifacts = Arc::new(MockArtifactRepository::new());
            let bare = ArtifactUseCase::new(
                artifacts,
                Arc::new(MockStoragePort::new()),
                Arc::new(MockRepositoryRepository::new()),
                true,
            );
            assert!(bare.constituent_status().is_none());
        }

        /// A content-level refusal is counted in the same
        /// `hort_download_total` bucket as a verdict refusal on the row
        /// itself — it is one, about the bytes — and a resolution
        /// failure is not, because hort reached no verdict.
        #[test]
        fn the_two_outcomes_land_in_their_own_download_result_buckets() {
            let refused = two_names(QuarantineStatus::None, QuarantineStatus::Rejected);
            let snap = capture_metrics(|| {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    assert!(refused.uc.download(refused.one.id, None).await.is_err());
                });
            });
            assert_counter(
                &snap.into_vec(),
                "hort_download_total",
                &[
                    ("format", refused.repo_format.as_str()),
                    ("repository", refused.repo_key.as_str()),
                    ("result", "rejected"),
                ],
                1,
            );

            let served = two_names(QuarantineStatus::None, QuarantineStatus::Released);
            let constituents = Arc::new(MockConstituentStatusReader::new(served.artifacts.clone()));
            constituents.fail_next(DomainError::Invariant("catalog unavailable".into()));
            let asked = served.one.id;
            let format = served.repo_format.clone();
            let key = served.repo_key.clone();
            let uc = served.uc.with_constituent_status(constituents);
            let snap = capture_metrics(|| {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    assert!(uc.download(asked, None).await.is_err());
                });
            });
            assert_counter(
                &snap.into_vec(),
                "hort_download_total",
                &[
                    ("format", format.as_str()),
                    ("repository", key.as_str()),
                    ("result", "storage_error"),
                ],
                1,
            );
        }

        // -- download_range, the other gate ---------------------------------

        /// The ranged read is a read of the same bytes and answers to the
        /// same verdict — both directions, for the same reason the
        /// whole-object gate is tested both ways.
        #[tokio::test]
        async fn download_range_is_refused_under_the_other_name_too() {
            for (one, two) in [
                (QuarantineStatus::None, QuarantineStatus::Rejected),
                (QuarantineStatus::Rejected, QuarantineStatus::None),
            ] {
                let h = two_names(one, two);
                let asked = if matches!(one, QuarantineStatus::None) {
                    h.one.id
                } else {
                    h.two.id
                };
                match h
                    .uc
                    .download_range(asked, ByteRange::From { start: 0 })
                    .await
                {
                    Err(AppError::Domain(DomainError::Forbidden(msg))) => assert!(
                        msg.contains("rejected"),
                        "the ranged refusal must name the winning verdict: {msg}"
                    ),
                    Err(other) => panic!("expected Forbidden, got: {other:?}"),
                    Ok(_) => panic!("a rejected sibling must not serve a ranged read"),
                }
            }
        }

        /// The ranged gate's other terminal state.
        #[tokio::test]
        async fn download_range_is_refused_for_an_indeterminate_sibling() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::ScanIndeterminate);
            match h
                .uc
                .download_range(h.one.id, ByteRange::From { start: 0 })
                .await
            {
                Err(AppError::Domain(DomainError::Forbidden(msg))) => assert!(
                    msg.contains("scan_indeterminate"),
                    "the ranged refusal must name the winning verdict: {msg}"
                ),
                Err(other) => panic!("expected Forbidden, got: {other:?}"),
                Ok(_) => panic!("an indeterminate sibling must not serve a ranged read"),
            }
        }

        /// The ranged gate's positive control.
        #[tokio::test]
        async fn download_range_still_serves_when_nothing_terminal_binds_the_bytes() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Released);
            let (_got, mut stream) =
                h.uc.download_range(h.one.id, ByteRange::Inclusive { start: 0, end: 5 })
                    .await
                    .expect("nothing terminal binds these bytes");
            let mut buf = Vec::new();
            AsyncReadExt::read_to_end(&mut stream, &mut buf)
                .await
                .unwrap();
            assert_eq!(buf, b"shared");
        }

        /// And the ranged gate fails closed on an unresolved question.
        #[tokio::test]
        async fn download_range_fails_closed_on_a_failing_content_verdict_read() {
            let h = two_names(QuarantineStatus::None, QuarantineStatus::Released);
            let constituents = Arc::new(MockConstituentStatusReader::new(h.artifacts.clone()));
            constituents.fail_next(DomainError::Invariant("catalog unavailable".into()));
            let uc = h.uc.with_constituent_status(constituents);

            assert!(uc
                .download_range(h.one.id, ByteRange::From { start: 0 })
                .await
                .is_err());
        }
    }
}

// ===========================================================================
// visibility-aware extension tests
// ===========================================================================

#[cfg(test)]
mod visibility_extension_tests {
    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use chrono::{DateTime, Utc};

    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::caller::CallerPrincipal;
    use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
    use hort_domain::entities::repository::Repository;
    use hort_domain::types::ByteRange;
    use uuid::Uuid;

    use super::*;
    use crate::rbac::RbacEvaluator;
    use crate::use_cases::repository_access::{AccessLevel, RbacAccess, RepositoryAccessUseCase};
    use crate::use_cases::test_support::{
        dummy_persisted_event, persisted_artifact_rejected, sample_artifact, sample_repository,
        MockArtifactMetadataRepository, MockArtifactRepository, MockConstituentStatusReader,
        MockEventStore, MockPolicyProjectionRepository, MockRepositoryRepository, MockStoragePort,
        StubFormatHandler, VALID_SHA256,
    };
    use crate::use_cases::STREAM_EVENT_CAP;

    /// The served set admitting this module's `Generic` test repositories.
    fn generic() -> ServedFormats {
        crate::use_cases::test_support::serving(
            hort_domain::entities::repository::RepositoryFormat::Generic,
        )
    }

    // -- helpers -----------------------------------------------------------

    fn principal(roles: &[&str]) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:sub".into(),
            username: "alice".into(),
            email: "alice@example.com".into(),
            claims: roles.iter().map(|s| (*s).to_string()).collect(),
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    fn enabled(rbac: RbacEvaluator) -> RbacAccess {
        RbacAccess::Enabled(Arc::new(ArcSwap::from_pointee(rbac)))
    }

    /// Evaluator where (claim-subject model, ADR 0012):
    /// - the `developer` claim has `Permission::Write` scoped to `repo_id`.
    /// - the `reader` claim has `Permission::Read` globally.
    fn rbac_with_read_and_write(repo_id: Uuid) -> RbacEvaluator {
        RbacEvaluator::new(vec![
            PermissionGrant {
                id: Uuid::new_v4(),
                subject: GrantSubject::Claims(vec!["developer".to_string()]),
                repository_id: Some(repo_id),
                permission: Permission::Write,
                created_at: Utc::now(),
                managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
                managed_by_digest: None,
            },
            PermissionGrant {
                id: Uuid::new_v4(),
                subject: GrantSubject::Claims(vec!["reader".to_string()]),
                repository_id: None,
                permission: Permission::Read,
                created_at: Utc::now(),
                managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
                managed_by_digest: None,
            },
        ])
    }

    fn private_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.is_public = false;
        r
    }

    fn public_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.is_public = true;
        r
    }

    /// Build a wired use case with the new fields populated. The
    /// access port admits everything by default (`Disabled`); tests
    /// that exercise authz pass an explicit `RbacAccess`.
    fn wired_use_case(
        artifacts: Arc<MockArtifactRepository>,
        storage: Arc<MockStoragePort>,
        repos: Arc<MockRepositoryRepository>,
        access: RbacAccess,
        metadata: Arc<MockArtifactMetadataRepository>,
    ) -> ArtifactUseCase {
        let access_uc = Arc::new(RepositoryAccessUseCase::new(repos.clone(), access, true));
        let constituents = Arc::new(MockConstituentStatusReader::new(artifacts.clone()));
        ArtifactUseCase::new(artifacts, storage, repos, true)
            .with_repository_access(access_uc)
            .with_artifact_metadata(metadata)
            .with_constituent_status(constituents)
    }

    fn artifact_in_repo(repo_id: Uuid, path: &str, sha: &str) -> Artifact {
        Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: "pkg".into(),
            name_as_published: "pkg".into(),
            version: Some("1.0.0".into()),
            path: path.into(),
            size_bytes: 12,
            sha256_checksum: sha.parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    // -- find_visible_by_path ---------------------------------------------

    #[tokio::test]
    async fn find_visible_by_path_happy_returns_repo_and_artifact() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        let a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let (got_repo, got_artifact) = uc
            .find_visible_by_path(&generic(), "alpha", "pkg/1.0.0/pkg.tar.gz", None)
            .await
            .unwrap();
        assert_eq!(got_repo.key, "alpha");
        assert_eq!(got_artifact.id, a.id);
    }

    /// The resolution is the one path it was handed and nothing beside it.
    /// A name-free row from before
    /// `migrations/047_oci_artifact_paths_carry_the_name.sql` is reachable at
    /// the path it carries and at no other — the second lookup that used to
    /// answer the name-carrying ask with it is what the rewrite replaced.
    #[tokio::test]
    async fn find_visible_by_path_resolves_only_the_path_it_was_given() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        let name_free_path = format!("manifests/sha256:{VALID_SHA256}");
        let scoped_path = format!("manifests/library/nginx/sha256:{VALID_SHA256}");
        let name_free = artifact_in_repo(repo_id, &name_free_path, VALID_SHA256);
        artifacts.insert(name_free.clone());
        let uc = wired_use_case(
            artifacts.clone(),
            storage,
            repos,
            RbacAccess::Disabled,
            metadata,
        );

        assert!(matches!(
            uc.find_visible_by_path(&generic(), "alpha", &scoped_path, None)
                .await,
            Err(AppError::Domain(DomainError::NotFound {
                entity: "Artifact",
                ..
            }))
        ));
        let (_, got) = uc
            .find_visible_by_path(&generic(), "alpha", &name_free_path, None)
            .await
            .unwrap();
        assert_eq!(got.id, name_free.id);

        // And once the rewrite has moved it, the name-carrying path is the
        // one that answers.
        let scoped = artifact_in_repo(repo_id, &scoped_path, VALID_SHA256);
        artifacts.insert(scoped.clone());
        let (_, got) = uc
            .find_visible_by_path(&generic(), "alpha", &scoped_path, None)
            .await
            .unwrap();
        assert_eq!(got.id, scoped.id);
    }

    // -- hydrate_quarantine_deadline (issue #76 item 2/2) -------------------

    fn repo_scoped_policy(repo_id: Uuid, duration_secs: i64) -> ScanPolicyProjection {
        use hort_domain::entities::scan_policy::{
            NegligibleAction, ProvenanceMode, ScanEnforcement, SeverityThreshold,
        };
        use hort_domain::events::PolicyScope;

        ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: format!("test-policy-{}", Uuid::new_v4()),
            scope: PolicyScope::Repository(repo_id),
            severity_threshold: SeverityThreshold::Critical,
            quarantine_duration_secs: duration_secs,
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

    /// Quarantined + anchored + an active repo-scoped policy: the
    /// hydrated deadline is `anchor + policy.quarantine_duration_secs`,
    /// NOT the bare anchor the pre-#76 approximation used.
    #[tokio::test]
    async fn hydrate_quarantine_deadline_quarantined_with_repo_policy_uses_policy_duration() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_policy(repo_id, 600));

        let anchor = Utc::now() - chrono::Duration::minutes(5);
        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(anchor);
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert_eq!(
            got.quarantine_deadline,
            Some(anchor + chrono::Duration::seconds(600))
        );
        assert_eq!(policies.list_active_call_count(), 1);
    }

    /// Quarantined + anchored, no active policy for the repo: the
    /// duration falls back to `DefaultPolicy::quarantine_duration_secs`
    /// (ADR 0007), still computed from the real anchor.
    #[tokio::test]
    async fn hydrate_quarantine_deadline_quarantined_no_policy_uses_default_duration() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let anchor = Utc::now() - chrono::Duration::minutes(5);
        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(anchor);
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert_eq!(
            got.quarantine_deadline,
            Some(anchor + chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs()))
        );
        assert_eq!(policies.list_active_call_count(), 1);
    }

    /// Non-`Quarantined` status: `quarantine_deadline` is `None` and
    /// the policy port is NEVER called — the happy read path pays zero
    /// extra I/O (issue #76's explicit hard boundary).
    #[tokio::test]
    async fn hydrate_quarantine_deadline_non_quarantined_returns_none_with_zero_policy_calls() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Released;
        // A stale/leftover anchor must not leak into the deadline for a
        // non-Quarantined status — the pre-#76 code unconditionally
        // copied the anchor regardless of status.
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::days(1));
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert_eq!(got.quarantine_deadline, None);
        assert_eq!(
            policies.list_active_call_count(),
            0,
            "non-Quarantined status must never call the policy port"
        );
    }

    /// `Quarantined` but no anchor (a row mid-transition / legacy data):
    /// `quarantine_deadline` is `None` and the policy port is never
    /// called.
    #[tokio::test]
    async fn hydrate_quarantine_deadline_quarantined_without_anchor_returns_none_with_zero_policy_calls(
    ) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = None;
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert_eq!(got.quarantine_deadline, None);
        assert_eq!(policies.list_active_call_count(), 0);
    }

    /// The `policy_projections` port unwired (test-only state; the
    /// composition root always wires it): falls back to
    /// `DefaultPolicy::quarantine_duration_secs` exactly as the
    /// wired-but-no-active-policy case does, without erroring.
    #[tokio::test]
    async fn hydrate_quarantine_deadline_unwired_policy_port_uses_default_duration() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let anchor = Utc::now() - chrono::Duration::minutes(5);
        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(anchor);
        artifacts.insert(a.clone());

        // No .with_policy_projections(..) — deliberately unwired.
        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert_eq!(
            got.quarantine_deadline,
            Some(anchor + chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs()))
        );
    }

    // -- package_hold_deadlines --------------------------------------------

    /// Seed one artifact of `package` at `version` in `repo_id` with the
    /// given status and anchor. Distinct paths so several versions of the
    /// same package coexist.
    fn seed_versioned(
        artifacts: &MockArtifactRepository,
        repo_id: Uuid,
        version: &str,
        status: QuarantineStatus,
        anchor: Option<DateTime<Utc>>,
    ) {
        let mut a = artifact_in_repo(repo_id, &format!("pkg/{version}/pkg.tar.gz"), VALID_SHA256);
        a.version = Some(version.to_string());
        a.quarantine_status = status;
        a.quarantine_window_start = anchor;
        artifacts.insert(a);
    }

    /// The whole point of the method: the instant it reports for a held
    /// version is the one `hydrate_quarantine_deadline` puts on the same
    /// artifact for a content route's `Retry-After`. Both resolve the
    /// same policy through `resolve_quarantine_window`, so they cannot
    /// name different instants.
    #[tokio::test]
    async fn package_hold_deadlines_agrees_with_the_per_artifact_hydration() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_policy(repo_id, 600));

        let anchor = Utc::now() - chrono::Duration::minutes(5);
        let mut held = artifact_in_repo(repo_id, "pkg/1.1.0/pkg.tar.gz", VALID_SHA256);
        held.version = Some("1.1.0".into());
        held.quarantine_status = QuarantineStatus::Quarantined;
        held.quarantine_window_start = Some(anchor);
        artifacts.insert(held.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());

        let catalog = uc.package_hold_deadlines(repo_id, "pkg").await.unwrap();
        let (_, hydrated) = uc
            .find_visible_by_id(&generic(), held.id, None)
            .await
            .unwrap();

        assert_eq!(
            catalog.get("1.1.0").copied(),
            hydrated.quarantine_deadline,
            "the catalog-side deadline and the content-side one are the same instant"
        );
        assert_eq!(
            catalog.get("1.1.0").copied(),
            Some(anchor + chrono::Duration::seconds(600)),
            "and both are anchor + the resolved policy duration"
        );
    }

    /// No active policy: the window falls back to
    /// `DefaultPolicy::quarantine_duration_secs` (ADR 0007), computed
    /// from the real anchor.
    #[tokio::test]
    async fn package_hold_deadlines_falls_back_to_the_default_window() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let anchor = Utc::now() - chrono::Duration::minutes(5);
        seed_versioned(
            &artifacts,
            repo_id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            Some(anchor),
        );

        // Deliberately unwired policy port — the same fallback the
        // wired-but-no-active-policy case takes.
        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let got = uc.package_hold_deadlines(repo_id, "pkg").await.unwrap();
        assert_eq!(
            got.get("1.1.0").copied(),
            Some(anchor + chrono::Duration::seconds(DefaultPolicy::quarantine_duration_secs()))
        );
    }

    /// Only a timed hold has a deadline. A terminal verdict is not
    /// waiting for anything, a servable version is not held at all, and a
    /// held row with no anchor yields nothing rather than a guess.
    #[tokio::test]
    async fn package_hold_deadlines_reports_only_anchored_timed_holds() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let anchor = Utc::now();
        seed_versioned(
            &artifacts,
            repo_id,
            "1.0.0",
            QuarantineStatus::Released,
            Some(anchor),
        );
        seed_versioned(
            &artifacts,
            repo_id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            Some(anchor),
        );
        seed_versioned(
            &artifacts,
            repo_id,
            "1.2.0",
            QuarantineStatus::Quarantined,
            None,
        );
        seed_versioned(
            &artifacts,
            repo_id,
            "1.3.0",
            QuarantineStatus::Rejected,
            Some(anchor),
        );
        seed_versioned(
            &artifacts,
            repo_id,
            "1.4.0",
            QuarantineStatus::ScanIndeterminate,
            Some(anchor),
        );

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let got = uc.package_hold_deadlines(repo_id, "pkg").await.unwrap();
        let mut versions: Vec<&String> = got.keys().collect();
        versions.sort();
        assert_eq!(
            versions,
            vec!["1.1.0"],
            "released, unanchored and terminally-verdicted versions carry no deadline"
        );
    }

    /// Nothing held → no policy resolution at all. The read is on the
    /// index-serve path; a package with nothing quarantined must not pay
    /// for a policy hop it would discard.
    #[tokio::test]
    async fn package_hold_deadlines_skips_the_policy_read_when_nothing_is_held() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_policy(repo_id, 600));
        seed_versioned(
            &artifacts,
            repo_id,
            "1.0.0",
            QuarantineStatus::Released,
            None,
        );

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        assert!(uc
            .package_hold_deadlines(repo_id, "pkg")
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            policies.list_active_call_count(),
            0,
            "a package with nothing held must never call the policy port"
        );
    }

    /// A repository that owns no rows for the package — the shape a
    /// virtual (aggregating) repository always has, since its entries
    /// belong to members (ADR 0031).
    #[tokio::test]
    async fn package_hold_deadlines_is_empty_for_a_repository_owning_no_rows() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        assert!(uc
            .package_hold_deadlines(repo_id, "pkg")
            .await
            .unwrap()
            .is_empty());
    }

    // -- provenance_hold_indefinite (ADR 0039 D5) --------------------------

    /// Same shape as [`repo_scoped_policy`] but under
    /// `provenance_mode: Required` — the only mode whose clearance can
    /// resolve `Pending`.
    fn repo_scoped_required_policy(repo_id: Uuid, duration_secs: i64) -> ScanPolicyProjection {
        ScanPolicyProjection {
            provenance_mode: hort_domain::entities::scan_policy::ProvenanceMode::Required,
            ..repo_scoped_policy(repo_id, duration_secs)
        }
    }

    /// Seed one `Quarantined` artifact whose anchor is `anchor_age_secs`
    /// old under a `window_secs` `Required`-provenance window, and return
    /// it with the use case built around it. `verified` controls whether a
    /// `ProvenanceVerified` sits on its stream.
    ///
    /// Returns the pair rather than a hydrated artifact so a test can pick
    /// the load path: the ADR 0039 D5 flag is resolved by the one
    /// hydration point, so every loader must report it identically and a
    /// fixture that picked the loader for the test could not say so.
    fn required_hold_use_case(
        window_secs: i64,
        anchor_age_secs: i64,
        verified: bool,
    ) -> (ArtifactUseCase, Artifact) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let events = Arc::new(MockEventStore::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_required_policy(repo_id, window_secs));

        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::seconds(anchor_age_secs));
        artifacts.insert(a.clone());

        if verified {
            let stream_id = StreamId::artifact(a.id);
            events.set_stream(
                &stream_id,
                vec![hort_domain::events::PersistedEvent {
                    event_id: Uuid::new_v4(),
                    stream_id: stream_id.clone(),
                    stream_position: 0,
                    global_position: 0,
                    event: DomainEvent::ProvenanceVerified(
                        hort_domain::events::ProvenanceVerified {
                            artifact_id: a.id,
                            content_hash: VALID_SHA256.parse().unwrap(),
                            backend: "cosign".into(),
                            signer: hort_domain::ports::provenance::SignerIdentity {
                                issuer: "iss".into(),
                                san: "san".into(),
                            },
                            predicate_type: None,
                            cascaded_from: None,
                        },
                    ),
                    correlation_id: Uuid::new_v4(),
                    causation_id: None,
                    actor: system_actor(),
                    event_version: 1,
                    stored_at: Utc::now(),
                }],
            );
        }

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies)
            .with_artifact_stream_events(events);
        (uc, a)
    }

    /// [`required_hold_use_case`]'s artifact as the visibility-checked
    /// read path hands it out.
    async fn hydrated_required_hold(
        window_secs: i64,
        anchor_age_secs: i64,
        verified: bool,
    ) -> Artifact {
        let (uc, a) = required_hold_use_case(window_secs, anchor_age_secs, verified);
        uc.find_visible_by_id(&generic(), a.id, None)
            .await
            .unwrap()
            .1
    }

    /// The never-signed `Required` artifact past its window: the hold
    /// waits on a signature, so the read path must mark it as having no
    /// self-resolving deadline.
    #[tokio::test]
    async fn hydrate_marks_an_unsigned_required_hold_past_its_window_as_indefinite() {
        let got = hydrated_required_hold(1, 60, false).await;
        assert!(got.provenance_hold_indefinite);
        // The deadline is still hydrated — it is the elapsed-ness test
        // the flag is derived from, and dropping it would change what
        // every other consumer reads.
        assert!(got.quarantine_deadline.is_some());
    }

    /// The same hold reached through `get_by_id` — the authz-free loader
    /// the OCI bounded-await poll loop refreshes through, and the row that
    /// loop hands back when its bound is exhausted. The D5 answer has to
    /// be the same one the visibility-checked read gives, because the
    /// handler gate it feeds is the same gate: a `false` here would
    /// advertise `Retry-After` on a hold that resolves on a signature
    /// rather than on the clock.
    #[tokio::test]
    async fn get_by_id_marks_an_unsigned_required_hold_past_its_window_as_indefinite() {
        let (uc, a) = required_hold_use_case(1, 60, false);
        let got = uc.get_by_id(a.id).await.unwrap();

        assert!(got.provenance_hold_indefinite);
        // The deadline rides along, exactly as on the other three paths —
        // it is the elapsed-ness the flag is derived from, and a consumer
        // reading one without the other would see a hold with no window.
        assert!(got.quarantine_deadline.is_some());
    }

    /// The four load paths are one contract, asserted over **one**
    /// fixture: the same artifact, read both ways, agrees field for field.
    ///
    /// Two separate fixtures could not say this — the deadline is derived
    /// from the row's own anchor, so comparing across fixtures compares
    /// two different instants and the assertion would hold for a loader
    /// that resolved nothing. Reading the same row twice is what makes
    /// `quarantine_deadline` an equality rather than an `is_some`.
    #[tokio::test]
    async fn get_by_id_resolves_the_same_transient_fields_as_the_visible_loader() {
        let (uc, a) = required_hold_use_case(1, 60, false);

        let authz_free = uc.get_by_id(a.id).await.unwrap();
        let visibility_checked = uc
            .find_visible_by_id(&generic(), a.id, None)
            .await
            .unwrap()
            .1;

        assert_eq!(
            authz_free.quarantine_deadline,
            visibility_checked.quarantine_deadline
        );
        assert_eq!(
            authz_free.provenance_hold_indefinite,
            visibility_checked.provenance_hold_indefinite
        );
        assert_eq!(
            authz_free.rejection_reason,
            visibility_checked.rejection_reason
        );
    }

    /// Still inside its window: the deadline is real and the hold is not
    /// indefinite, whatever the provenance mode says.
    #[tokio::test]
    async fn hydrate_leaves_an_in_window_required_hold_alone() {
        let got = hydrated_required_hold(3600, 0, false).await;
        assert!(!got.provenance_hold_indefinite);
    }

    /// A signature has landed: the clearance resolves `Cleared`, so the
    /// hold is no longer waiting on anything external.
    #[tokio::test]
    async fn hydrate_clears_the_flag_once_a_provenance_verified_exists() {
        let got = hydrated_required_hold(1, 60, true).await;
        assert!(!got.provenance_hold_indefinite);
    }

    /// `VerifyIfPresent` (the default mode) never gates release, so its
    /// clearance is `NotRequired` and an expired hold there is a scan-axis
    /// hold whose window-derived `Retry-After` stays correct.
    #[tokio::test]
    async fn hydrate_leaves_a_non_required_expired_hold_alone() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let events = Arc::new(MockEventStore::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_policy(repo_id, 1));

        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::seconds(60));
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies)
            .with_artifact_stream_events(events.clone());
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert!(!got.provenance_hold_indefinite);
        assert_eq!(
            events.read_stream_call_count(),
            0,
            "a non-Required policy must not pay the clearance stream read"
        );
    }

    /// The event-store handle unwired (test-only state; the composition
    /// root always wires it): the flag stays `false`, i.e. the
    /// pre-amendment behaviour, and nothing errors.
    #[tokio::test]
    async fn hydrate_without_the_events_port_leaves_the_flag_false() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_required_policy(repo_id, 1));

        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::seconds(60));
        artifacts.insert(a.clone());

        // No .with_artifact_stream_events(..) — deliberately unwired.
        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies);
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert!(!got.provenance_hold_indefinite);
    }

    /// A non-`Quarantined` status never reaches the clearance read — the
    /// happy read path pays zero extra I/O on this axis too.
    #[tokio::test]
    async fn hydrate_non_quarantined_makes_zero_clearance_reads() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let events = Arc::new(MockEventStore::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_required_policy(repo_id, 1));

        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Released;
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::days(1));
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies)
            .with_artifact_stream_events(events.clone());
        let (_, got) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

        assert!(!got.provenance_hold_indefinite);
        assert_eq!(events.read_stream_call_count(), 0);
    }

    // -- rejection_reason (the read path's rejection axis) -----------------

    /// The captured lines at `level` that this module emitted.
    ///
    /// The capture layer filters nothing, so selecting by `target` is
    /// what keeps an assertion about *this* hydration's logging from
    /// passing (or failing) on a line some other module wrote — the
    /// unwired `policy_projections` warning in
    /// `resolve_quarantine_window` sits one call away from every case
    /// below.
    fn our_lines(
        captured: &[crate::use_cases::test_support::tracing_capture::CapturedEvent],
        level: tracing::Level,
    ) -> Vec<crate::use_cases::test_support::tracing_capture::CapturedEvent> {
        captured
            .iter()
            .filter(|e| {
                e.level == level
                    && e.target
                        .starts_with("hort_app::use_cases::artifact_use_case")
            })
            .cloned()
            .collect()
    }

    /// Seed one `Rejected` artifact under the public repo `alpha` and
    /// build the use case around it. The artifact's stream starts empty;
    /// each test seeds through the returned handle.
    ///
    /// The seeded entity deliberately carries
    /// `rejection_reason: Some(Scanner)` while every test below seeds a
    /// **`Curator`** rejection on the stream. The two differ so an
    /// assertion on `Curator` can only be satisfied by the stream: the
    /// repository read clears the entity's value (mirroring the
    /// projection load, which has no such column), and a hydration that
    /// read the row instead would answer `Scanner`.
    fn rejected_axis_fixture(
        wire_events: bool,
    ) -> (ArtifactUseCase, Artifact, Arc<MockEventStore>) {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let events = Arc::new(MockEventStore::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Rejected;
        a.rejection_reason = Some(hort_domain::events::RejectionReason::Scanner);
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let uc = if wire_events {
            uc.with_artifact_stream_events(events.clone())
        } else {
            uc
        };
        (uc, a, events)
    }

    /// A `Rejected` artifact's stream, carrying a terminal
    /// `ArtifactRejected` on `reason` behind one unrelated event.
    fn rejected_stream(
        artifact_id: Uuid,
        reason: hort_domain::events::RejectionReason,
    ) -> Vec<hort_domain::events::PersistedEvent> {
        let stream_id = StreamId::artifact(artifact_id);
        vec![
            dummy_persisted_event(&stream_id, artifact_id, 0),
            persisted_artifact_rejected(artifact_id, reason, 1),
        ]
    }

    fn curator_rejection() -> hort_domain::events::RejectionReason {
        hort_domain::events::RejectionReason::Curator {
            curator_id: Uuid::new_v4(),
        }
    }

    /// The unit's point: a `Rejected` artifact comes off the read path
    /// carrying the axis it was rejected on, derived from its own
    /// `ArtifactRejected` event through the one shared definition
    /// (`scan_history::last_rejection_reason`).
    ///
    /// Asserting `Curator` — not the `Scanner` the seeded row carried —
    /// is what pins the *stream* as the source.
    #[tokio::test]
    async fn rejected_read_hydrates_the_axis_from_the_stream() {
        let (uc, a, events) = rejected_axis_fixture(true);
        let reason = curator_rejection();
        events.set_stream(
            &StreamId::artifact(a.id),
            rejected_stream(a.id, reason.clone()),
        );

        let (_, got) = uc
            .find_visible_by_path(&generic(), "alpha", &a.path, None)
            .await
            .unwrap();

        assert_eq!(got.rejection_reason, Some(reason));
        assert_eq!(
            events.read_stream_call_count(),
            1,
            "one bounded stream read per refusal, not two"
        );
    }

    /// All **four** load paths a format crate reaches a stored artifact
    /// through hydrate the axis, because all four go through the one
    /// hydration point. The five formats' download routes bottom out in
    /// these: path lookup, id lookup, the post-coalesce repo-scoped hash
    /// recovery read every pull-through tail takes — and the authz-free
    /// `get_by_id`, which the OCI bounded-await poll loop refreshes a
    /// held blob through and whose row reaches the refusal gate when the
    /// bound is exhausted.
    ///
    /// The fourth is the one an operator is most likely to meet: a layer
    /// blocked mid-`docker pull` on a pull-through repository, rejected
    /// by its own scan inside the wait.
    #[tokio::test]
    async fn every_rejected_load_path_hydrates_the_axis() {
        let (uc, a, events) = rejected_axis_fixture(true);
        let reason = curator_rejection();
        events.set_stream(
            &StreamId::artifact(a.id),
            rejected_stream(a.id, reason.clone()),
        );

        let by_path = uc
            .find_visible_by_path(&generic(), "alpha", &a.path, None)
            .await
            .unwrap()
            .1;
        let by_id = uc
            .find_visible_by_id(&generic(), a.id, None)
            .await
            .unwrap()
            .1;
        let by_hash = uc
            .find_in_repo_by_hash(a.repository_id, &a.sha256_checksum)
            .await
            .unwrap()
            .expect("the seeded row is in this repo");
        let plain_by_id = uc.get_by_id(a.id).await.unwrap();

        for (label, got) in [
            ("find_visible_by_path", by_path),
            ("find_visible_by_id", by_id),
            ("find_in_repo_by_hash", by_hash),
            ("get_by_id", plain_by_id),
        ] {
            assert_eq!(got.rejection_reason, Some(reason.clone()), "{label}");
        }
    }

    /// The unit's own acceptance, stated on its own: a `Rejected`
    /// artifact read through `get_by_id` carries the axis it was rejected
    /// on, and the answer comes from the **stream**.
    ///
    /// `rejected_axis_fixture` seeds the row with `Scanner` and this test
    /// asserts `Curator`, so only the stream can satisfy it: the
    /// repository read clears the entity's field exactly as the Postgres
    /// `row -> Artifact` mapper does (there is no such column), and a
    /// loader that answered from the row would say `Scanner`.
    #[tokio::test]
    async fn get_by_id_rejected_hydrates_the_axis_from_the_stream() {
        let (uc, a, events) = rejected_axis_fixture(true);
        let reason = curator_rejection();
        events.set_stream(
            &StreamId::artifact(a.id),
            rejected_stream(a.id, reason.clone()),
        );

        let got = uc.get_by_id(a.id).await.unwrap();

        assert_eq!(got.rejection_reason, Some(reason));
        assert_eq!(
            events.read_stream_call_count(),
            1,
            "one bounded stream read per refusal, not two"
        );
    }

    /// ADR 0039 D6: a `Rejected` projection whose stream carries no
    /// `ArtifactRejected` is an illegal state, and this hydration is the
    /// first place a read can notice it. The refusal still refuses — the
    /// call returns `Ok` with the axis unset — and the line is `error!`.
    ///
    /// This branch is a correct D6 detector only because the read
    /// happened: before the hydration, every healthy rejection also
    /// carried `None`.
    ///
    /// Driven through the visibility-checked loader **and** through
    /// `get_by_id` in one capture: extending the hydration's reach to the
    /// fourth load path has to extend the detector with it, not silence
    /// it there. Each read fires its own line, so the count is the
    /// assertion — a path that reported the illegal state as a healthy
    /// rejection would leave one behind.
    #[test]
    fn rejected_read_with_no_rejection_on_the_stream_logs_the_d6_illegal_state() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (got, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, a, events) = rejected_axis_fixture(true);
                let stream_id = StreamId::artifact(a.id);
                // A stream with history but no rejection on it.
                events.set_stream(&stream_id, vec![dummy_persisted_event(&stream_id, a.id, 0)]);
                let by_path = uc
                    .find_visible_by_path(&generic(), "alpha", &a.path, None)
                    .await
                    .unwrap()
                    .1;
                let plain_by_id = uc.get_by_id(a.id).await.unwrap();
                (by_path, plain_by_id)
            })
        });

        assert_eq!(got.0.rejection_reason, None);
        assert_eq!(got.1.rejection_reason, None);
        let lines = our_lines(&captured, tracing::Level::ERROR);
        assert_eq!(
            lines.len(),
            2,
            "both load paths must report the illegal state: {captured:#?}"
        );
        for line in &lines {
            assert!(
                line.message().contains("carries no ArtifactRejected"),
                "the error must name what is missing: {line:#?}"
            );
        }
        assert!(
            our_lines(&captured, tracing::Level::WARN).is_empty(),
            "a read that succeeded must not also warn — the two None cases have to \
             stay distinguishable in the log: {captured:#?}"
        );
    }

    /// A healthy rejection logs nothing at all — in particular not the
    /// D6 `error!`, which is what makes that line a usable signal for a
    /// consumer rather than noise on every refusal.
    #[test]
    fn a_hydrated_axis_logs_neither_the_d6_error_nor_a_warning() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (got, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, a, events) = rejected_axis_fixture(true);
                events.set_stream(
                    &StreamId::artifact(a.id),
                    rejected_stream(a.id, curator_rejection()),
                );
                uc.find_visible_by_path(&generic(), "alpha", &a.path, None)
                    .await
                    .unwrap()
                    .1
            })
        });

        assert!(got.rejection_reason.is_some());
        assert!(
            our_lines(&captured, tracing::Level::ERROR).is_empty()
                && our_lines(&captured, tracing::Level::WARN).is_empty(),
            "a recovered axis is the silent case: {captured:#?}"
        );
    }

    /// A failed stream read degrades: the axis stays unset, the caller
    /// still gets its artifact (a refusal must still refuse rather than
    /// turning into a `500`), and the line is `warn!` — NOT the D6
    /// `error!`, because nothing is known about the stream.
    #[test]
    fn rejected_read_with_a_failing_stream_read_warns_and_still_answers() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (got, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, a, events) = rejected_axis_fixture(true);
                events.set_stream(
                    &StreamId::artifact(a.id),
                    rejected_stream(a.id, curator_rejection()),
                );
                events.fail_next_read_stream(DomainError::Invariant("event store down".into()));
                uc.find_visible_by_path(&generic(), "alpha", &a.path, None)
                    .await
                    .expect("a stream-read failure must not fail the read path")
                    .1
            })
        });

        assert_eq!(got.rejection_reason, None);
        let line = our_lines(&captured, tracing::Level::WARN)
            .pop()
            .unwrap_or_else(|| panic!("expected the read-failure warning; got {captured:#?}"));
        assert!(
            line.field("error")
                .is_some_and(|e| e.contains("event store down")),
            "the warning must name the read failure: {line:#?}"
        );
        assert!(
            our_lines(&captured, tracing::Level::ERROR).is_empty(),
            "a read that could not happen is not a D6 violation: {captured:#?}"
        );
    }

    /// An over-cap stream is the same degradation: `read_artifact_stream`
    /// refuses a prefix it cannot prove reached the tail (`InvalidState`),
    /// so the axis stays unset and warns rather than answering from the
    /// oldest events — where the latest rejection is not necessarily in
    /// view.
    #[test]
    fn rejected_read_over_the_event_cap_warns_rather_than_reading_a_prefix() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (got, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, a, events) = rejected_axis_fixture(true);
                let stream_id = StreamId::artifact(a.id);
                let mut stream: Vec<hort_domain::events::PersistedEvent> = (0..=STREAM_EVENT_CAP)
                    .map(|pos| dummy_persisted_event(&stream_id, a.id, pos))
                    .collect();
                // The rejection is on the stream, and past the cap: an
                // answer from the readable prefix would be a guess.
                stream.push(persisted_artifact_rejected(
                    a.id,
                    curator_rejection(),
                    STREAM_EVENT_CAP + 1,
                ));
                events.set_stream(&stream_id, stream);
                uc.find_visible_by_path(&generic(), "alpha", &a.path, None)
                    .await
                    .expect("an over-cap stream must not fail the read path")
                    .1
            })
        });

        assert_eq!(got.rejection_reason, None);
        assert_eq!(
            our_lines(&captured, tracing::Level::WARN).len(),
            1,
            "the over-cap refusal is a could-not-look, so it warns: {captured:#?}"
        );
        assert!(our_lines(&captured, tracing::Level::ERROR).is_empty());
    }

    /// The event-store handle unwired (a test-harness state; the
    /// production composition root always wires it): the axis stays
    /// unset and the line warns, because an unwired port is not an
    /// answer about the stream either.
    #[test]
    fn rejected_read_without_the_events_port_warns_and_leaves_the_axis_unset() {
        use crate::use_cases::test_support::tracing_capture::capture_audit_events;

        let (got, captured) = capture_audit_events(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (uc, a, _events) = rejected_axis_fixture(false);
                uc.find_visible_by_path(&generic(), "alpha", &a.path, None)
                    .await
                    .unwrap()
                    .1
            })
        });

        assert_eq!(got.rejection_reason, None);
        let line = our_lines(&captured, tracing::Level::WARN)
            .into_iter()
            .find(|l| l.message().contains("with_artifact_stream_events"))
            .unwrap_or_else(|| panic!("expected the unwired-port warning; got {captured:#?}"));
        assert!(line.field("artifact_id").is_some());
        assert!(
            our_lines(&captured, tracing::Level::ERROR).is_empty(),
            "an unwired port is not a D6 violation: {captured:#?}"
        );
    }

    /// D3, measured: `Rejected` is the only status that pays the axis
    /// read. The `None` / `Released` hot path and a `Quarantined` read
    /// (which has no use for an axis) make zero stream reads, so the one
    /// bounded read lands exactly where the answer is consumed — on a
    /// path that is already refusing rather than serving bytes.
    #[tokio::test]
    async fn only_a_rejected_read_pays_the_axis_stream_read() {
        for status in [
            QuarantineStatus::None,
            QuarantineStatus::Released,
            QuarantineStatus::Quarantined,
            QuarantineStatus::ScanIndeterminate,
            QuarantineStatus::Rejected,
        ] {
            let artifacts = Arc::new(MockArtifactRepository::new());
            let storage = Arc::new(MockStoragePort::new());
            let repos = Arc::new(MockRepositoryRepository::new());
            let metadata = Arc::new(MockArtifactMetadataRepository::new());
            let events = Arc::new(MockEventStore::new());
            let policies = Arc::new(MockPolicyProjectionRepository::new());

            let repo = public_repo("alpha");
            let repo_id = repo.id;
            repos.insert(repo);

            let mut a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
            a.quarantine_status = status;
            // An anchor on every row, so the `Quarantined` case takes
            // the full hold resolution rather than the no-anchor
            // shortcut — the mode it resolves to is the default
            // `VerifyIfPresent`, which needs no stream either.
            a.quarantine_window_start = Some(Utc::now() - chrono::Duration::days(1));
            artifacts.insert(a.clone());

            let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
                .with_policy_projections(policies.clone())
                .with_artifact_stream_events(events.clone());
            uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();

            let expected = usize::from(status == QuarantineStatus::Rejected);
            assert_eq!(
                events.read_stream_call_count(),
                expected,
                "{status} must make {expected} stream read(s) on the read path"
            );
            // The axis read rides the early-return branch, which still
            // runs *before* the window resolution — so a refusal pays no
            // policy-port call either, and the one status that does is
            // the one that needs a deadline.
            let policy_calls = usize::from(status == QuarantineStatus::Quarantined);
            assert_eq!(
                policies.list_active_call_count(),
                policy_calls,
                "{status} must make {policy_calls} policy-port call(s)"
            );
        }
    }

    #[tokio::test]
    async fn find_visible_by_path_invisible_repo_is_not_found() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        repos.insert(private_repo("vault"));

        let uc = wired_use_case(
            artifacts,
            storage,
            repos,
            enabled(RbacEvaluator::new(Vec::new())),
            metadata,
        );
        let err = uc
            .find_visible_by_path(&generic(), "vault", "pkg/path", None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn find_visible_by_path_visible_repo_missing_path_is_not_found() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        repos.insert(public_repo("alpha"));

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let err = uc
            .find_visible_by_path(&generic(), "alpha", "missing/path", None)
            .await
            .unwrap_err();
        match err {
            AppError::Domain(DomainError::NotFound { entity, id }) => {
                assert_eq!(entity, "Artifact");
                assert!(id.contains("alpha"));
                assert!(id.contains("missing/path"));
            }
            other => panic!("expected NotFound(Artifact), got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn find_visible_by_path_unwired_returns_repository_error() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        // NOTE: not using `wired_use_case` — exercising the unwired path.
        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let err = uc
            .find_visible_by_path(&generic(), "any", "any", None)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Repository(_)));
    }

    // -- find_visible_by_id -----------------------------------------------

    #[tokio::test]
    async fn find_visible_by_id_happy_returns_repo_and_artifact() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        let a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let (got_repo, got_artifact) = uc.find_visible_by_id(&generic(), a.id, None).await.unwrap();
        assert_eq!(got_repo.key, "alpha");
        assert_eq!(got_artifact.id, a.id);
    }

    #[tokio::test]
    async fn find_visible_by_id_invisible_repo_returns_not_found_artifact() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = private_repo("vault");
        let repo_id = repo.id;
        repos.insert(repo);
        let a = artifact_in_repo(repo_id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
        artifacts.insert(a.clone());

        let uc = wired_use_case(
            artifacts,
            storage,
            repos,
            enabled(RbacEvaluator::new(Vec::new())),
            metadata,
        );
        let err = uc
            .find_visible_by_id(&generic(), a.id, None)
            .await
            .unwrap_err();
        // Anti-enum: surface as Artifact NotFound, NOT Repository NotFound.
        match err {
            AppError::Domain(DomainError::NotFound { entity, .. }) => {
                assert_eq!(entity, "Artifact");
            }
            other => panic!("expected NotFound(Artifact), got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn find_visible_by_id_missing_artifact_is_not_found() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let err = uc
            .find_visible_by_id(&generic(), Uuid::new_v4(), None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Artifact",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn find_visible_by_id_unwired_returns_repository_error() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());

        // Seed an artifact so `find_by_id` succeeds — we want the
        // failure to come from `access()`, not a missing artifact.
        let a = artifact_in_repo(Uuid::new_v4(), "p", VALID_SHA256);
        artifacts.insert(a.clone());

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let err = uc
            .find_visible_by_id(&generic(), a.id, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Repository(_)));
    }

    /// `find_visible_by_id` propagates non-NotFound `find_by_id` errors
    /// verbatim — covers the `Err(other) => return Err(AppError::Domain(other))`
    /// arm. Without this test, that branch is dead under coverage.
    #[tokio::test]
    async fn find_visible_by_id_propagates_invariant_errors_from_artifact_lookup() {
        struct FailingFind;
        impl ArtifactRepository for FailingFind {
            fn package_file_digests(
                &self,
                _repository_id: Uuid,
                _package: &str,
            ) -> hort_domain::ports::BoxFuture<
                '_,
                hort_domain::error::DomainResult<
                    Vec<hort_domain::ports::artifact_repository::PackageFileDigestRow>,
                >,
            > {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn find_by_id(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Artifact>>
            {
                Box::pin(async { Err(DomainError::Invariant("artifact lookup failed".into())) })
            }
            fn find_by_checksum(
                &self,
                _hash: &ContentHash,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Option<Artifact>>>
            {
                Box::pin(async { Ok(None) })
            }
            fn find_by_repo_and_checksum(
                &self,
                _repository_id: Uuid,
                _hash: &ContentHash,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Option<Artifact>>>
            {
                Box::pin(async { Ok(None) })
            }
            fn list_by_repository(
                &self,
                _repository_id: Uuid,
                _page: PageRequest,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Page<Artifact>>>
            {
                Box::pin(async {
                    Ok(Page {
                        items: vec![],
                        total: 0,
                    })
                })
            }
            fn delete(
                &self,
                _id: Uuid,
                _actor: Actor,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn find_by_path(
                &self,
                _repository_id: Uuid,
                _path: &str,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Option<Artifact>>>
            {
                Box::pin(async { Ok(None) })
            }
            fn list_distinct_names(
                &self,
                _repository_id: Uuid,
                _page: PageRequest,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Page<String>>>
            {
                Box::pin(async {
                    Ok(Page {
                        items: vec![],
                        total: 0,
                    })
                })
            }
            fn find_by_name_in_repo(
                &self,
                _repository_id: Uuid,
                _normalized_name: &str,
                _page: PageRequest,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Page<Artifact>>>
            {
                Box::pin(async {
                    Ok(Page {
                        items: vec![],
                        total: 0,
                    })
                })
            }
            fn find_by_name_as_published(
                &self,
                _repository_id: Uuid,
                _raw_name: &str,
                _page: PageRequest,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Page<Artifact>>>
            {
                Box::pin(async {
                    Ok(Page {
                        items: vec![],
                        total: 0,
                    })
                })
            }
            fn list_active_for_repo(
                &self,
                _repository_id: Uuid,
            ) -> hort_domain::ports::BoxFuture<
                '_,
                hort_domain::error::DomainResult<LimitedList<Artifact>>,
            > {
                Box::pin(async { Ok(LimitedList::empty()) })
            }
            fn list_rejected_for_policy(
                &self,
                _p: Uuid,
                _page: hort_domain::types::IdKeysetRequest,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Vec<Artifact>>>
            {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn list_active_for_policy(
                &self,
                _p: Uuid,
                _page: hort_domain::types::IdKeysetRequest,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Vec<Artifact>>>
            {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn package_version_status(
                &self,
                _repository_id: Uuid,
                _package: &str,
            ) -> hort_domain::ports::BoxFuture<
                '_,
                hort_domain::error::DomainResult<
                    Vec<(
                        String,
                        hort_domain::entities::artifact::QuarantineStatus,
                        Option<DateTime<Utc>>,
                    )>,
                >,
            > {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn find_pypi_wheels_without_kind(
                &self,
                _kind: &str,
                _limit: u32,
                _after: Option<Uuid>,
                _skip_marker_kind: Option<&str>,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Vec<Artifact>>>
            {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn find_oci_image_manifests_without_kind(
                &self,
                _kind: &str,
                _limit: u32,
                _after: Option<Uuid>,
                _skip_marker_kind: Option<&str>,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Vec<Artifact>>>
            {
                Box::pin(async { Ok(Vec::new()) })
            }
        }

        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let uc = wired_use_case(
            Arc::new(MockArtifactRepository::new()), // unused in failing path
            storage.clone(),
            repos.clone(),
            RbacAccess::Disabled,
            metadata.clone(),
        );
        // Replace artifact port with the failing one — easier than
        // rebuilding the whole wired_use_case, since `wired_use_case`
        // requires `Arc<MockArtifactRepository>`. We construct a fresh
        // bare use case instead.
        let access_uc = Arc::new(RepositoryAccessUseCase::new(
            repos,
            RbacAccess::Disabled,
            true,
        ));
        let _ = uc; // unused
        let uc = ArtifactUseCase::new(
            Arc::new(FailingFind),
            storage,
            Arc::new(MockRepositoryRepository::new()),
            true,
        )
        .with_repository_access(access_uc)
        .with_artifact_metadata(metadata);

        let err = uc
            .find_visible_by_id(&generic(), Uuid::new_v4(), None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("artifact lookup failed"));
    }

    /// `find_visible_by_id` propagates non-NotFound errors from the
    /// `RepositoryAccessUseCase::resolve_by_id` hop. Covers the
    /// `Err(other) => return Err(other)` arm in the access-resolution
    /// match.
    #[tokio::test]
    async fn find_visible_by_id_propagates_non_notfound_from_access_use_case() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        // Seed an artifact + repo, then make the NEXT find_by_key call
        // fail. resolve_by_id calls find_by_id, but
        // RepositoryAccessUseCase uses find_by_id for the by-id lookup
        // — let's instead make that fail. We can't easily do that with
        // the standard mock. Use a dedicated stub that returns
        // Invariant from `find_by_id` only. The same stub from the
        // repository_access test module works.
        struct FailingFindById;
        impl RepositoryRepository for FailingFindById {
            fn find_by_id(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Repository>>
            {
                Box::pin(async { Err(DomainError::Invariant("db down".into())) })
            }
            fn find_by_key(
                &self,
                _k: &str,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Repository>>
            {
                Box::pin(async {
                    Err(DomainError::NotFound {
                        entity: "Repository",
                        id: "x".into(),
                    })
                })
            }
            fn list(
                &self,
                _p: PageRequest,
                _s: Option<&str>,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Page<Repository>>>
            {
                Box::pin(async {
                    Ok(Page {
                        items: vec![],
                        total: 0,
                    })
                })
            }
            fn save(
                &self,
                _r: &Repository,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn delete(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn get_virtual_members(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Vec<Repository>>>
            {
                Box::pin(async { Ok(vec![]) })
            }
            fn add_virtual_member(
                &self,
                _v: Uuid,
                _m: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn remove_virtual_member(
                &self,
                _v: Uuid,
                _m: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn replace_virtual_members(
                &self,
                _v: Uuid,
                _ordered: &[Uuid],
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn get_storage_usage(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<u64>>
            {
                Box::pin(async { Ok(0) })
            }
            fn save_managed(
                &self,
                _r: &Repository,
                _d: &[u8; 32],
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn delete_managed(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
        }

        let a = artifact_in_repo(Uuid::new_v4(), "p", VALID_SHA256);
        artifacts.insert(a.clone());

        let access_uc = Arc::new(RepositoryAccessUseCase::new(
            Arc::new(FailingFindById),
            RbacAccess::Disabled,
            true,
        ));
        let uc = ArtifactUseCase::new(artifacts, storage, repos, true)
            .with_repository_access(access_uc)
            .with_artifact_metadata(metadata);

        let err = uc
            .find_visible_by_id(&generic(), a.id, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("db down"));
    }

    // -- find_in_repo_by_hash ---------------------------------------------

    /// **Acceptance bullet — multi-repo isolation.**
    /// Two artifact rows with identical SHA in different repos. Querying
    /// by repo A's id returns A's row; querying by repo B's id returns
    /// B's row. Closes the OCI §2.14 same-repo invariant violation.
    #[tokio::test]
    async fn find_in_repo_by_hash_isolates_across_repos() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo_a = public_repo("repo-a");
        let repo_b = public_repo("repo-b");
        let id_a = repo_a.id;
        let id_b = repo_b.id;
        repos.insert(repo_a);
        repos.insert(repo_b);

        // Two artifacts with the same SHA, different repos.
        let mut art_a = artifact_in_repo(id_a, "pkg-a/1.0/pkg.tar", VALID_SHA256);
        art_a.name = "pkg-a".into();
        let mut art_b = artifact_in_repo(id_b, "pkg-b/2.0/pkg.tar", VALID_SHA256);
        art_b.name = "pkg-b".into();
        artifacts.insert(art_a.clone());
        artifacts.insert(art_b.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let hash: ContentHash = VALID_SHA256.parse().unwrap();

        let got_a = uc.find_in_repo_by_hash(id_a, &hash).await.unwrap();
        let got_b = uc.find_in_repo_by_hash(id_b, &hash).await.unwrap();

        assert!(got_a.is_some(), "repo A's row missing");
        assert!(got_b.is_some(), "repo B's row missing");
        assert_eq!(got_a.unwrap().id, art_a.id);
        assert_eq!(got_b.unwrap().id, art_b.id);
    }

    /// **Acceptance bullet — the inherited-anchor case.** The
    /// post-coalesce recovery read every format's pull-through tail takes
    /// must hydrate the transient hold pair, and the deadline must be
    /// measured from the stored anchor rather than from `now`.
    ///
    /// The anchor here predates the read by five minutes, so the two wrong
    /// answers are separable: `now + duration` would report the full
    /// 600 s window, and an unhydrated return would leave the consuming
    /// handler to invent a deadline.
    #[tokio::test]
    async fn find_in_repo_by_hash_hydrates_the_deadline_from_the_stored_anchor() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_policy(repo_id, 600));

        let anchor = Utc::now() - chrono::Duration::minutes(5);
        let mut a = artifact_in_repo(repo_id, "blobs/sha256:x", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(anchor);
        artifacts.insert(a);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        let got = uc
            .find_in_repo_by_hash(repo_id, &hash)
            .await
            .unwrap()
            .expect("the seeded row must resolve");

        assert_eq!(
            got.quarantine_deadline,
            Some(anchor + chrono::Duration::seconds(600)),
            "the deadline must be `anchor + duration`, never `now + duration`"
        );
        assert_eq!(policies.list_active_call_count(), 1);
    }

    /// The same read must report exactly what `find_visible_by_path`
    /// reports for the same row — that equality is the whole point, since a
    /// pull-through's first `503` goes through this method and every later
    /// read goes through that one.
    #[tokio::test]
    async fn find_in_repo_by_hash_agrees_with_the_visible_path_read() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        let repo_key = repo.key.clone();
        repos.insert(repo);
        policies.insert(repo_scoped_policy(repo_id, 48 * 3600));

        let anchor = Utc::now() - chrono::Duration::hours(8);
        let mut a = artifact_in_repo(repo_id, "blobs/sha256:x", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(anchor);
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        let by_hash = uc
            .find_in_repo_by_hash(repo_id, &hash)
            .await
            .unwrap()
            .expect("the seeded row must resolve");
        let (_, by_path) = uc
            .find_visible_by_path(&generic(), &repo_key, &a.path, None)
            .await
            .unwrap();

        assert_eq!(by_hash.quarantine_deadline, by_path.quarantine_deadline);
        assert_eq!(
            by_hash.provenance_hold_indefinite,
            by_path.provenance_hold_indefinite
        );
    }

    /// The zero-extra-I/O boundary survives: the manifest-PUT
    /// referenced-blob resolution walks this method once per referenced
    /// blob, so a non-quarantined row must not cost a policy resolution.
    #[tokio::test]
    async fn find_in_repo_by_hash_non_quarantined_makes_no_policy_calls() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let mut a = artifact_in_repo(repo_id, "blobs/sha256:x", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Released;
        a.quarantine_window_start = Some(Utc::now() - chrono::Duration::days(1));
        artifacts.insert(a);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies.clone());
        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        let got = uc
            .find_in_repo_by_hash(repo_id, &hash)
            .await
            .unwrap()
            .expect("the seeded row must resolve");

        assert_eq!(got.quarantine_deadline, None);
        assert_eq!(
            policies.list_active_call_count(),
            0,
            "a non-quarantined row must never reach the policy port"
        );
    }

    #[tokio::test]
    async fn find_in_repo_by_hash_returns_none_when_hash_not_in_repo() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        let got = uc
            .find_in_repo_by_hash(Uuid::new_v4(), &hash)
            .await
            .unwrap();
        assert!(got.is_none());
    }

    // -- find_in_repo_by_path ---------------------------------------------

    /// The whole reason this loader exists beside the hash-keyed one: a
    /// repository may hold two rows for one hash under different paths,
    /// and only the path says which one a reader addressing that path
    /// gets. The hash-keyed lookup is a `LIMIT 1` with no `ORDER BY`, so
    /// it can answer either — which is why a caller that has to agree
    /// with a read path cannot be built on it.
    #[tokio::test]
    async fn find_in_repo_by_path_picks_the_row_at_that_path_among_rows_sharing_a_hash() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let blob_row = artifact_in_repo(repo_id, "blobs/sha256:x", VALID_SHA256);
        let manifest_row = artifact_in_repo(repo_id, "manifests/sha256:x", VALID_SHA256);
        artifacts.insert(blob_row.clone());
        artifacts.insert(manifest_row.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        assert_eq!(
            uc.find_in_repo_by_path(repo_id, "manifests/sha256:x")
                .await
                .unwrap()
                .expect("the manifest row resolves")
                .id,
            manifest_row.id
        );
        assert_eq!(
            uc.find_in_repo_by_path(repo_id, "blobs/sha256:x")
                .await
                .unwrap()
                .expect("the blob row resolves")
                .id,
            blob_row.id
        );
    }

    /// Repo-scoped, like its hash-keyed sibling: the same path in another
    /// repository is not a candidate (ADR 0008 cross-repo isolation).
    #[tokio::test]
    async fn find_in_repo_by_path_isolates_across_repos() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo_a = public_repo("repo-a");
        let repo_b = public_repo("repo-b");
        let (id_a, id_b) = (repo_a.id, repo_b.id);
        repos.insert(repo_a);
        repos.insert(repo_b);
        artifacts.insert(artifact_in_repo(id_a, "manifests/sha256:x", VALID_SHA256));

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        assert!(uc
            .find_in_repo_by_path(id_a, "manifests/sha256:x")
            .await
            .unwrap()
            .is_some());
        assert!(
            uc.find_in_repo_by_path(id_b, "manifests/sha256:x")
                .await
                .unwrap()
                .is_none(),
            "a path in another repository is not a candidate"
        );
    }

    /// Hydrated like every other read-path loader, so a consumer cannot
    /// tell from the row which one produced it — the deadline measured
    /// from the stored anchor, not from `now`.
    #[tokio::test]
    async fn find_in_repo_by_path_hydrates_the_deadline_from_the_stored_anchor() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        policies.insert(repo_scoped_policy(repo_id, 600));

        let anchor = Utc::now() - chrono::Duration::minutes(5);
        let mut a = artifact_in_repo(repo_id, "manifests/sha256:x", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(anchor);
        artifacts.insert(a);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata)
            .with_policy_projections(policies);
        let got = uc
            .find_in_repo_by_path(repo_id, "manifests/sha256:x")
            .await
            .unwrap()
            .expect("the seeded row must resolve");
        assert_eq!(
            got.quarantine_deadline,
            Some(anchor + chrono::Duration::seconds(600))
        );
    }

    /// A port failure propagates rather than reading as "no such row":
    /// an admission check built on this must not take a failed lookup
    /// for an absent child.
    #[tokio::test]
    async fn find_in_repo_by_path_propagates_a_port_failure() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        artifacts.fail_next_find_by_path(DomainError::Invariant("boom".into()));

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        assert!(uc
            .find_in_repo_by_path(Uuid::new_v4(), "manifests/sha256:x")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn find_in_repo_by_path_returns_none_when_the_path_is_not_in_the_repo() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        assert!(uc
            .find_in_repo_by_path(Uuid::new_v4(), "manifests/sha256:absent")
            .await
            .unwrap()
            .is_none());
    }

    // -- download_range ---------------------------------------------------

    #[tokio::test]
    async fn download_range_happy_returns_artifact_and_stream() {
        use tokio::io::AsyncReadExt;

        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let hash: ContentHash = VALID_SHA256.parse().unwrap();
        storage.insert_content(hash.clone(), b"0123456789".to_vec());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);
        let a = artifact_in_repo(repo_id, "p/1.0/p.tar", VALID_SHA256);
        let a_id = a.id;
        artifacts.insert(a);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let (got_a, mut stream) = uc
            .download_range(a_id, ByteRange::Inclusive { start: 2, end: 4 })
            .await
            .unwrap();
        assert_eq!(got_a.id, a_id);
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"234");
    }

    #[tokio::test]
    async fn download_range_quarantined_is_forbidden() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let mut a = artifact_in_repo(Uuid::new_v4(), "p", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(Utc::now());
        let a_id = a.id;
        artifacts.insert(a);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        match uc.download_range(a_id, ByteRange::From { start: 0 }).await {
            Err(AppError::Domain(DomainError::Forbidden(_))) => {}
            Err(other) => panic!("expected Forbidden, got: {other:?}"),
            Ok(_) => panic!("expected Err"),
        }
    }

    #[tokio::test]
    async fn download_range_missing_artifact_is_not_found() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        match uc
            .download_range(Uuid::new_v4(), ByteRange::From { start: 0 })
            .await
        {
            Err(AppError::Domain(DomainError::NotFound {
                entity: "Artifact", ..
            })) => {}
            Err(other) => panic!("expected NotFound(Artifact), got: {other:?}"),
            Ok(_) => panic!("expected Err"),
        }
    }

    /// `download_range` surfaces storage-port errors as
    /// [`AppError::Storage`] — covers the `.map_err(|e| ...)` arm on
    /// the `get_range` call.
    #[tokio::test]
    async fn download_range_storage_error_surfaces_as_storage() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        // No content seeded — `get_range` returns NotFound.
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let a = artifact_in_repo(Uuid::new_v4(), "p", VALID_SHA256);
        let a_id = a.id;
        artifacts.insert(a);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        match uc.download_range(a_id, ByteRange::From { start: 0 }).await {
            Err(AppError::Storage(_)) => {}
            Err(other) => panic!("expected Storage, got: {other:?}"),
            Ok(_) => panic!("expected Err"),
        }
    }

    // -- download_hold_read (push-then-sign manifest-GET exemption) --------

    /// Either hold streams its CAS bytes — this is the whole point of the
    /// exemption: keyed `cosign sign` resolves the held subject manifest by
    /// GET, and `download` refuses it (`is_downloadable()` is false), so
    /// `download_hold_read` is the CAS-read half that serves it.
    ///
    /// `ScanIndeterminate` is in the loop because it is a hold pending a
    /// verdict too — `QuarantineEvent::SupersedeAbsentVerdict` admits it and
    /// reaches `Quarantined` — so a publisher whose upload is held for want
    /// of a verdict can sign it exactly as one held by the timed quarantine
    /// can.
    #[tokio::test]
    async fn download_hold_read_held_statuses_serve_bytes() {
        use tokio::io::AsyncReadExt;

        for status in [
            QuarantineStatus::Quarantined,
            QuarantineStatus::ScanIndeterminate,
        ] {
            let artifacts = Arc::new(MockArtifactRepository::new());
            let storage = Arc::new(MockStoragePort::new());
            let repos = Arc::new(MockRepositoryRepository::new());
            let metadata = Arc::new(MockArtifactMetadataRepository::new());

            let hash: ContentHash = VALID_SHA256.parse().unwrap();
            storage.insert_content(hash, b"held manifest bytes".to_vec());

            let mut a = artifact_in_repo(Uuid::new_v4(), "manifests/sha256:x", VALID_SHA256);
            a.quarantine_status = status;
            a.quarantine_window_start = Some(Utc::now());
            let a_id = a.id;
            artifacts.insert(a);

            let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
            let (got_a, mut stream) = uc.download_hold_read(a_id).await.unwrap();
            assert_eq!(got_a.id, a_id, "{status:?}");
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"held manifest bytes", "{status:?}");
        }
    }

    /// Fail-closed: a status that is not a hold pending a verdict is
    /// `Forbidden` on the hold-read path. `None` / `Released` artifacts go
    /// through the audited `download`; a `Rejected` manifest must NEVER be
    /// served — a verdict has been reached there and no publisher workflow
    /// makes that version deliverable, which is exactly what separates it
    /// from the two holds above.
    #[tokio::test]
    async fn download_hold_read_unheld_statuses_are_forbidden() {
        for status in [
            QuarantineStatus::None,
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
        ] {
            let artifacts = Arc::new(MockArtifactRepository::new());
            let storage = Arc::new(MockStoragePort::new());
            let repos = Arc::new(MockRepositoryRepository::new());
            let metadata = Arc::new(MockArtifactMetadataRepository::new());

            let hash: ContentHash = VALID_SHA256.parse().unwrap();
            storage.insert_content(hash, b"bytes".to_vec());

            let mut a = artifact_in_repo(Uuid::new_v4(), "p", VALID_SHA256);
            a.quarantine_status = status;
            if status == QuarantineStatus::Rejected {
                a.quarantine_window_start = Some(Utc::now());
            }
            let a_id = a.id;
            artifacts.insert(a);

            let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
            match uc.download_hold_read(a_id).await {
                Err(AppError::Domain(DomainError::Forbidden(_))) => {}
                Err(other) => panic!("expected Forbidden for {status:?}, got: {other:?}"),
                Ok(_) => panic!("expected Err for {status:?}, got Ok"),
            }
        }
    }

    #[tokio::test]
    async fn download_hold_read_missing_artifact_is_not_found() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        match uc.download_hold_read(Uuid::new_v4()).await {
            Err(AppError::Domain(DomainError::NotFound {
                entity: "Artifact", ..
            })) => {}
            Err(other) => panic!("expected NotFound(Artifact), got: {other:?}"),
            Ok(_) => panic!("expected Err"),
        }
    }

    /// A quarantined artifact whose CAS bytes are absent surfaces the
    /// storage-port error as [`AppError::Storage`] — covers the `.map_err`
    /// arm on the `get` call.
    #[tokio::test]
    async fn download_hold_read_storage_error_surfaces_as_storage() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        // No content seeded — `get` returns NotFound.
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let mut a = artifact_in_repo(Uuid::new_v4(), "p", VALID_SHA256);
        a.quarantine_status = QuarantineStatus::Quarantined;
        a.quarantine_window_start = Some(Utc::now());
        let a_id = a.id;
        artifacts.insert(a);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        match uc.download_hold_read(a_id).await {
            Err(AppError::Storage(_)) => {}
            Err(other) => panic!("expected Storage, got: {other:?}"),
            Ok(_) => panic!("expected Err"),
        }
    }

    // -- list_by_raw_name_visible / list_distinct_names_visible ------------

    #[tokio::test]
    async fn list_by_raw_name_visible_happy_returns_repo_and_rows() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let mut a = artifact_in_repo(repo_id, "Foo_Bar/1.0/Foo_Bar.tar.gz", VALID_SHA256);
        a.name = "foo-bar".into();
        a.name_as_published = "Foo_Bar".into();
        artifacts.insert(a.clone());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let handler = StubFormatHandler::new("test").with_mapping("Foo_Bar", "foo-bar");
        let (got_repo, rows) = uc
            .list_by_raw_name_visible(&generic(), "alpha", &handler, "Foo_Bar", None)
            .await
            .unwrap();
        assert_eq!(got_repo.key, "alpha");
        assert_eq!(rows.len(), 1);
        assert!(!rows.truncated);
        assert_eq!(rows.items[0].id, a.id);
    }

    #[tokio::test]
    async fn list_by_raw_name_visible_invisible_repo_is_not_found() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        repos.insert(private_repo("vault"));

        let uc = wired_use_case(
            artifacts,
            storage,
            repos,
            enabled(RbacEvaluator::new(Vec::new())),
            metadata,
        );
        let handler = StubFormatHandler::new("test");
        let err = uc
            .list_by_raw_name_visible(&generic(), "vault", &handler, "anything", None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn list_distinct_names_visible_happy_returns_repo_and_names() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = public_repo("alpha");
        let repo_id = repo.id;
        repos.insert(repo);

        let mut a = artifact_in_repo(repo_id, "p1", VALID_SHA256);
        a.name = "name-one".into();
        artifacts.insert(a);
        let mut b = artifact_in_repo(repo_id, "p2", VALID_SHA256);
        b.name = "name-two".into();
        artifacts.insert(b);

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let (got_repo, names) = uc
            .list_distinct_names_visible(&generic(), "alpha", None)
            .await
            .unwrap();
        assert_eq!(got_repo.key, "alpha");
        assert_eq!(names.len(), 2);
        assert!(!names.truncated);
        assert!(names.items.contains(&"name-one".to_string()));
        assert!(names.items.contains(&"name-two".to_string()));
    }

    #[tokio::test]
    async fn list_distinct_names_visible_invisible_repo_is_not_found() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        repos.insert(private_repo("vault"));

        let uc = wired_use_case(
            artifacts,
            storage,
            repos,
            enabled(RbacEvaluator::new(Vec::new())),
            metadata,
        );
        let err = uc
            .list_distinct_names_visible(&generic(), "vault", None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    // -- batch_metadata ---------------------------------------------------

    #[tokio::test]
    async fn batch_metadata_empty_input_returns_empty_map() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let got = uc.batch_metadata(&[]).await.unwrap();
        assert!(got.is_empty());
    }

    #[tokio::test]
    async fn batch_metadata_returns_subset_for_known_ids() {
        use hort_domain::entities::repository::RepositoryFormat;

        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        let id_missing = Uuid::new_v4();

        metadata.insert(ArtifactMetadata {
            artifact_id: id_a,
            format: RepositoryFormat::Pypi,
            metadata: serde_json::json!({"name": "a"}),
            metadata_blob: None,
            properties: serde_json::Value::Object(Default::default()),
        });
        metadata.insert(ArtifactMetadata {
            artifact_id: id_b,
            format: RepositoryFormat::Pypi,
            metadata: serde_json::json!({"name": "b"}),
            metadata_blob: None,
            properties: serde_json::Value::Object(Default::default()),
        });

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let got = uc.batch_metadata(&[id_a, id_b, id_missing]).await.unwrap();
        assert_eq!(got.len(), 2);
        assert!(got.contains_key(&id_a));
        assert!(got.contains_key(&id_b));
        assert!(!got.contains_key(&id_missing));
    }

    #[tokio::test]
    async fn batch_metadata_unwired_returns_repository_error() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let err = uc.batch_metadata(&[Uuid::new_v4()]).await.unwrap_err();
        assert!(matches!(err, AppError::Repository(_)));
    }

    // -- package_version_status wrapper -------------------------------------

    /// The use-case wrapper is a thin pass-through to the port — but it
    /// is the public surface format crates consume (ADR 0008
    /// anti-pattern: format crates don't touch `ctx.artifacts` directly).
    /// One positive test pins the shape; mock-port edge cases (deleted
    /// rows, null versions, repo-scoping) are pinned at the mock /
    /// adapter layer.
    #[tokio::test]
    async fn package_version_status_passes_through_to_port() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();

        // Seed two versions with different statuses.
        let mut a1 = sample_artifact(QuarantineStatus::Released);
        a1.id = Uuid::new_v4();
        a1.repository_id = repo_id;
        a1.name = "leftpad".into();
        a1.version = Some("1.0.0".into());
        artifacts.insert(a1);

        let mut a2 = sample_artifact(QuarantineStatus::Quarantined);
        a2.id = Uuid::new_v4();
        a2.repository_id = repo_id;
        a2.name = "leftpad".into();
        a2.version = Some("1.1.0".into());
        artifacts.insert(a2);

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let pairs = uc
            .package_version_status(repo_id, "leftpad")
            .await
            .expect("ok");
        assert_eq!(
            pairs,
            vec![
                ("1.0.0".to_string(), QuarantineStatus::Released),
                ("1.1.0".to_string(), QuarantineStatus::Quarantined),
            ]
        );
    }

    #[tokio::test]
    async fn package_version_status_unknown_package_returns_empty() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let pairs = uc
            .package_version_status(Uuid::new_v4(), "never-seen")
            .await
            .expect("ok");
        assert!(pairs.is_empty());
    }

    // -- package_version_publish_times wrapper ------------------------------

    /// Cargo sparse-index `pubtime` timestamp source. Two versions: one
    /// with `upstream_published_at` set, one without — the wrapper is a
    /// thin pass-through, so both rows must round-trip verbatim; the
    /// upstream-vs-created_at precedence decision is the caller's
    /// (`hort-http-cargo::index_source::ProxyCargoSource`), not this
    /// wrapper's.
    #[tokio::test]
    async fn package_version_publish_times_passes_through_to_port() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();
        let upstream_ts = Utc::now() - chrono::Duration::days(30);

        let mut a1 = sample_artifact(QuarantineStatus::Released);
        a1.id = Uuid::new_v4();
        a1.repository_id = repo_id;
        a1.name = "leftpad".into();
        a1.version = Some("1.0.0".into());
        a1.upstream_published_at = Some(upstream_ts);
        artifacts.insert(a1.clone());

        let mut a2 = sample_artifact(QuarantineStatus::Released);
        a2.id = Uuid::new_v4();
        a2.repository_id = repo_id;
        a2.name = "leftpad".into();
        a2.version = Some("1.1.0".into());
        a2.upstream_published_at = None;
        artifacts.insert(a2.clone());

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let mut rows = uc
            .package_version_publish_times(repo_id, "leftpad")
            .await
            .expect("ok");
        rows.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(
            rows,
            vec![
                ("1.0.0".to_string(), a1.created_at, Some(upstream_ts)),
                ("1.1.0".to_string(), a2.created_at, None),
            ]
        );
    }

    #[tokio::test]
    async fn package_version_publish_times_unknown_package_returns_empty() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let rows = uc
            .package_version_publish_times(Uuid::new_v4(), "never-seen")
            .await
            .expect("ok");
        assert!(rows.is_empty());
    }

    // -- package_file_digests wrapper ---------------------------------------

    /// Per-FILE pass-through. Two axes the shape has to carry and
    /// `package_version_status` does not: a **null-version** row is
    /// included (it is still a file hort holds), and the row key is the
    /// stored `path`, not the version — two files sharing one version
    /// both come back.
    #[tokio::test]
    async fn package_file_digests_passes_through_to_port() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo_id = Uuid::new_v4();

        // Two files at one version.
        let mut a1 = sample_artifact(QuarantineStatus::Released);
        a1.id = Uuid::new_v4();
        a1.repository_id = repo_id;
        a1.name = "leftpad".into();
        a1.version = Some("1.0.0".into());
        a1.path = "simple/leftpad/leftpad-1.0.0.tar.gz".into();
        a1.sha256_checksum = "1111111111111111111111111111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        artifacts.insert(a1.clone());

        let mut a2 = sample_artifact(QuarantineStatus::Released);
        a2.id = Uuid::new_v4();
        a2.repository_id = repo_id;
        a2.name = "leftpad".into();
        a2.version = Some("1.0.0".into());
        a2.path = "simple/leftpad/leftpad-1.0.0-py3-none-any.whl".into();
        a2.sha256_checksum = "2222222222222222222222222222222222222222222222222222222222222222"
            .parse()
            .unwrap();
        artifacts.insert(a2.clone());

        // Null version — still a file hort holds.
        let mut a3 = sample_artifact(QuarantineStatus::Released);
        a3.id = Uuid::new_v4();
        a3.repository_id = repo_id;
        a3.name = "leftpad".into();
        a3.version = None;
        a3.path = "simple/leftpad/leftpad-unversioned.zip".into();
        a3.sha256_checksum = "3333333333333333333333333333333333333333333333333333333333333333"
            .parse()
            .unwrap();
        artifacts.insert(a3.clone());

        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let mut rows = uc
            .package_file_digests(repo_id, "leftpad")
            .await
            .expect("ok");
        rows.sort_by(|x, y| x.0.cmp(&y.0));
        let mut want = vec![
            (a1.path.clone(), a1.sha256_checksum.clone()),
            (a2.path.clone(), a2.sha256_checksum.clone()),
            (a3.path.clone(), a3.sha256_checksum.clone()),
        ];
        want.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(rows, want);
    }

    /// Absence is "hort holds none of these files" — which the caller
    /// reads as "keep every upstream advertisement verbatim", never as a
    /// licence to substitute one.
    #[tokio::test]
    async fn package_file_digests_unknown_package_returns_empty() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        let rows = uc
            .package_file_digests(Uuid::new_v4(), "never-seen")
            .await
            .expect("ok");
        assert!(rows.is_empty());
    }

    // -- builder methods (must_use coverage) ------------------------------

    #[test]
    fn with_repository_access_returns_self() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let access = Arc::new(RepositoryAccessUseCase::new(
            repos.clone(),
            RbacAccess::Disabled,
            true,
        ));
        let _uc =
            ArtifactUseCase::new(artifacts, storage, repos, true).with_repository_access(access);
    }

    #[test]
    fn with_artifact_metadata_returns_self() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());
        let _uc =
            ArtifactUseCase::new(artifacts, storage, repos, true).with_artifact_metadata(metadata);
    }

    /// `access()` returns `Ok` when the use case is wired. Pure positive
    /// path so the helper's both arms are exercised.
    #[test]
    fn access_helper_returns_ok_when_wired() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let access = Arc::new(RepositoryAccessUseCase::new(
            repos.clone(),
            RbacAccess::Disabled,
            true,
        ));
        let uc =
            ArtifactUseCase::new(artifacts, storage, repos, true).with_repository_access(access);
        let _ = uc.access().expect("wired use case must yield Ok");
    }

    #[test]
    fn access_helper_returns_err_when_unwired() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = ArtifactUseCase::new(artifacts, storage, repos, true);
        match uc.access() {
            Err(AppError::Repository(_)) => {}
            Err(other) => panic!("expected Repository, got: {other:?}"),
            Ok(_) => panic!("expected Err"),
        }
    }

    /// Lifts `AccessLevel::Write` through the use-case to make sure
    /// `find_visible_*` is hard-coded to Read (regression guard against
    /// a future change accidentally letting Write callers through the
    /// read-side API).
    #[tokio::test]
    async fn find_visible_by_path_uses_read_level_not_write() {
        // Construct a scenario where actor has Read but not Write —
        // find_visible_by_path must succeed. If the impl ever switches
        // to AccessLevel::Write, this test fails with a Forbidden.
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo = private_repo("vault");
        let repo_id = repo.id;
        repos.insert(repo);
        let a = artifact_in_repo(repo_id, "p", VALID_SHA256);
        artifacts.insert(a);

        let uc = wired_use_case(
            artifacts,
            storage,
            repos,
            enabled(rbac_with_read_and_write(repo_id)),
            metadata,
        );
        let reader = principal(&["reader"]); // Read only
        let _ = uc
            .find_visible_by_path(&generic(), "vault", "p", Some(&reader))
            .await
            .expect("Read-only actor must pass find_visible_by_path");

        // Sanity: verify the AccessLevel enum still has both variants
        // (compile-time guard).
        let _ = AccessLevel::Read;
        let _ = AccessLevel::Write;
    }

    // -- iterate_pages_capped ------------------------------------------------

    /// Build a `Page<u32>` over `[offset .. offset+limit)` clipped to the
    /// total `n` items, used to drive `iterate_pages_capped` with a
    /// purpose-built fake source. Returns `total = n` so the helper can
    /// short-circuit if a future revision uses it.
    fn make_fake_source(
        n: u64,
    ) -> impl Fn(
        PageRequest,
    )
        -> std::pin::Pin<Box<dyn std::future::Future<Output = AppResult<Page<u32>>> + Send>> {
        move |req: PageRequest| {
            let start = req.offset.min(n);
            let end = (req.offset + req.limit).min(n);
            let items: Vec<u32> = (start..end).map(|i| i as u32).collect();
            Box::pin(async move { Ok(Page { items, total: n }) })
        }
    }

    #[tokio::test]
    async fn iterate_pages_capped_returns_all_items_when_under_cap() {
        // Fake source has 50 items, cap is 100. Loop walks one page
        // (limit clipped to 50 by the over-fetch arithmetic), sees the
        // under-fetch, exits cleanly. No truncation.
        let src = make_fake_source(50);
        let result = iterate_pages_capped(100, &src).await.unwrap();
        assert_eq!(result.items.len(), 50);
        assert!(!result.truncated);
        // Items are 0..50 in order — pagination preserves source order.
        assert_eq!(result.items.first(), Some(&0));
        assert_eq!(result.items.last(), Some(&49));
    }

    #[tokio::test]
    async fn iterate_pages_capped_truncates_at_cap_boundary() {
        // Fake source has cap+1 items, cap=5. Loop reads up to cap+1 and
        // detects saturation, truncating to exactly cap items.
        let src = make_fake_source(6);
        let result = iterate_pages_capped(5, &src).await.unwrap();
        assert_eq!(result.items.len(), 5);
        assert!(result.truncated);
    }

    #[tokio::test]
    async fn iterate_pages_capped_no_truncation_when_exactly_at_cap() {
        // Fake source has exactly cap items. Loop reads all cap items,
        // tries to over-fetch one more (gets empty), exits without
        // setting `truncated`. This is the load-bearing boundary —
        // setting the flag here would cry wolf on every cap-sized
        // legitimate result set.
        let src = make_fake_source(5);
        let result = iterate_pages_capped(5, &src).await.unwrap();
        assert_eq!(result.items.len(), 5);
        assert!(!result.truncated);
    }

    #[tokio::test]
    async fn iterate_pages_capped_handles_empty_source() {
        let src = make_fake_source(0);
        let result = iterate_pages_capped(100, &src).await.unwrap();
        assert!(result.items.is_empty());
        assert!(!result.truncated);
    }

    #[tokio::test]
    async fn iterate_pages_capped_walks_multiple_pages() {
        // Source > PER_PAGE_LIMIT (1000) forces multiple round-trips.
        // Use 2_500 items with a cap of 5_000 — this should fully fetch
        // without truncation across at least three pages.
        let src = make_fake_source(2_500);
        let result = iterate_pages_capped(5_000, &src).await.unwrap();
        assert_eq!(result.items.len(), 2_500);
        assert!(!result.truncated);
        // No duplicates: items should be 0..2500 strictly.
        for (i, item) in result.items.iter().enumerate() {
            assert_eq!(*item, i as u32, "duplicate or skipped item at index {i}");
        }
    }

    #[tokio::test]
    async fn iterate_pages_capped_propagates_fetch_error() {
        let result: AppResult<LimitedList<u32>> =
            iterate_pages_capped(100, |_p| async { Err(AppError::Repository("fake".into())) })
                .await;
        assert!(result.is_err());
    }

    // -- list_by_raw_name_limited / list_distinct_names_visible
    //    truncation behaviour ------------------------------------------------

    /// `list_by_raw_name_limited` propagates the truncation flag from the
    /// underlying iterator. Seed the mock with > `LIMIT_LIST_MAX_ITEMS`
    /// artifacts so the over-fetch detection at the mock fires.
    /// The mock's cap matches production (`LIMIT_LIST_MAX_ITEMS`), so a
    /// seed of cap+1 is the minimum to exercise truncation.
    ///
    /// Skipped by default — seeding 10_001 mock rows is workable but
    /// slow (~1s on a developer machine); the corresponding fast unit
    /// test on `iterate_pages_capped` covers the same logic at cap=5.
    /// Run with `cargo test -p hort-app -- --ignored` to exercise.
    #[tokio::test]
    #[ignore = "slow: seeds 10_001 artifacts; iterate_pages_capped tests cover the cap-detection logic"]
    async fn list_by_raw_name_limited_flags_truncation_at_cap() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let repos = Arc::new(MockRepositoryRepository::new());
        let metadata = Arc::new(MockArtifactMetadataRepository::new());

        let repo_id = Uuid::new_v4();
        for i in 0..(LIMIT_LIST_MAX_ITEMS as usize + 1) {
            let path = format!("many/{i:08}/many-{i:08}.tar.gz");
            let mut a = artifact_in_repo(repo_id, &path, VALID_SHA256);
            a.name = "many".into();
            a.version = Some(format!("{i:08}"));
            artifacts.insert(a);
        }

        let uc = wired_use_case(artifacts, storage, repos, RbacAccess::Disabled, metadata);
        let handler = StubFormatHandler::new("test").with_mapping("many", "many");
        let result = uc
            .list_by_raw_name_limited(repo_id, &handler, "many")
            .await
            .unwrap();
        assert_eq!(result.items.len(), LIMIT_LIST_MAX_ITEMS as usize);
        assert!(result.truncated);
    }

    /// Every visible read answers a repository outside the served set as it
    /// answers a repository that does not exist — under an access model
    /// that admits every caller, so the refusal can only be the served
    /// set's — and the by-id read keeps its `Artifact` envelope.
    #[tokio::test]
    async fn the_visible_reads_answer_an_unserved_repository_as_a_missing_one() {
        let npm = crate::use_cases::test_support::serving(
            hort_domain::entities::repository::RepositoryFormat::Npm,
        );
        let world = |with_repo: bool| {
            let artifacts = Arc::new(MockArtifactRepository::new());
            let repos = Arc::new(MockRepositoryRepository::new());
            let repo = public_repo("alpha");
            let mut a = artifact_in_repo(repo.id, "pkg/1.0.0/pkg.tar.gz", VALID_SHA256);
            a.name = "pkg".into();
            a.name_as_published = "pkg".into();
            if with_repo {
                repos.insert(repo);
                artifacts.insert(a.clone());
            }
            let uc = wired_use_case(
                artifacts,
                Arc::new(MockStoragePort::new()),
                repos,
                RbacAccess::Disabled,
                Arc::new(MockArtifactMetadataRepository::new()),
            );
            (uc, a.id)
        };
        let (uc, id) = world(true);
        let (missing, _) = world(false);
        let handler = StubFormatHandler::new("test");

        let path = "pkg/1.0.0/pkg.tar.gz";
        let by_path = uc
            .find_visible_by_path(&npm, "alpha", path, None)
            .await
            .map(|_| ())
            .unwrap_err();
        let by_path_absent = missing
            .find_visible_by_path(&generic(), "alpha", path, None)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(by_path.to_string(), by_path_absent.to_string());

        let unserved = uc.find_visible_by_id(&npm, id, None).await.unwrap_err();
        let absent = missing
            .find_visible_by_id(&generic(), id, None)
            .await
            .unwrap_err();
        assert_eq!(unserved.to_string(), absent.to_string());
        assert!(
            matches!(
                &unserved,
                AppError::Domain(DomainError::NotFound {
                    entity: "Artifact",
                    ..
                })
            ),
            "{unserved:?}"
        );

        let raw = uc
            .list_by_raw_name_visible(&npm, "alpha", &handler, "pkg", None)
            .await
            .map(|_| ())
            .unwrap_err();
        let raw_absent = missing
            .list_by_raw_name_visible(&generic(), "alpha", &handler, "pkg", None)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(raw.to_string(), raw_absent.to_string());

        let names = uc
            .list_distinct_names_visible(&npm, "alpha", None)
            .await
            .map(|_| ())
            .unwrap_err();
        let names_absent = missing
            .list_distinct_names_visible(&generic(), "alpha", None)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(names.to_string(), names_absent.to_string());

        // The control: served, every read finds what the unserved ones
        // refused.
        assert!(uc.find_visible_by_id(&generic(), id, None).await.is_ok());
        assert!(uc
            .find_visible_by_path(&generic(), "alpha", "pkg/1.0.0/pkg.tar.gz", None)
            .await
            .is_ok());
    }
}
