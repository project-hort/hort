//! Shared mock implementations and test helpers for use case tests.
//!
//! Provides `MockArtifactRepository`, `MockEventStore`, `MockRepositoryRepository`,
//! `MockStoragePort`, and common helper functions (`sample_artifact`,
//! `sample_repository`, `api_actor`, privilege helpers, etc.).
//!
//! Available in downstream crate tests via `features = ["test-support"]`.

#![allow(clippy::new_without_default)]

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use hort_domain::entities::artifact::{Artifact, ArtifactMetadata, QuarantineStatus};
use hort_domain::entities::artifact_group::{ArtifactGroup, ArtifactGroupMember};
use hort_domain::entities::curation_rule::CurationRule;
use hort_domain::entities::mutable_ref::{MutableRef, RefTarget};
use hort_domain::entities::repository::{
    IndexMode, PrefetchPolicy, ReplicationPriority, Repository, RepositoryFormat, RepositoryType,
};
use hort_domain::entities::scan_policy::{
    ExclusionProjection, ScanPolicyProjection, SeverityThreshold,
};
use hort_domain::entities::user::{AuthProvider, User};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::{
    Actor, ApiActor, ArtifactQuarantined, ArtifactRejected, DomainEvent, PersistedEvent,
    RejectionReason, ScanAssessment, ScanCompleted, SeveritySummary, StreamCategory, StreamId,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use futures::stream::{self, BoxStream};
use hort_domain::ports::artifact_group_lifecycle::{
    ArtifactGroupLifecyclePort, GroupCommitOutcome, GroupMemberCommit,
};
use hort_domain::ports::artifact_group_repository::ArtifactGroupRepository;
use hort_domain::ports::artifact_lifecycle::{
    require_paired_artifact_stream, ArtifactLifecyclePort, IngestEnqueue,
};
use hort_domain::ports::artifact_metadata_repository::ArtifactMetadataRepository;
use hort_domain::ports::artifact_repository::{ArtifactRepository, ChecksumMatchRow};
use hort_domain::ports::composite_scan_observation::{
    CompositeScanObservation, CompositeScanObservationRepository,
};
use hort_domain::ports::constituent_status::{
    terminal_statuses_by_refusal_precedence, ConstituentStatusReader, TerminalConstituent,
};
use hort_domain::ports::content_reference_index::{ContentReference, ContentReferenceIndex};
use hort_domain::ports::curation_queue_repository::{
    CurationQueueEntry, CurationQueueFilter, CurationQueueRepository,
};
use hort_domain::ports::curation_rule_repository::CurationRuleRepository;
use hort_domain::ports::event_repository_resolver::{
    EventAggregateRepositories, EventRepositoryResolver,
};
use hort_domain::ports::event_store::{
    AppendEvents, AppendResult, EventStore, ExpectedVersion, ReadFrom, SealAuthority, SealOutcome,
    SubscribeFrom,
};
use hort_domain::ports::format_handler::{
    CompositeFormat, DependencySpec, DownloadMetadataRequest, DownloadResolution, FetchedMetadata,
    FormatHandler, GroupMembership, MetadataStrategy, VersionDiscovery, VersionOrdering,
};
use hort_domain::ports::identity_provider::{IdentityProvider, IdpClaims, OidcValidationError};
use hort_domain::ports::jobs_repository::{
    ClaimReservation, CompensatingDelete, InProcessRunRecord, JobRow, JobsRepository,
    ListJobsFilter, ListJobsPage, ResultWriteOutcome, ScanJob,
};
use hort_domain::ports::kubernetes_secret_writer::{
    KubernetesSecretWriter, ManagedSecret, ManagedSecretSpec,
};
use hort_domain::ports::list_deliverability::{ListDeliverabilityCensus, CLOSURE_EDGE_KINDS};
use hort_domain::ports::oidc_issuer_repository::OidcIssuerRepository;
use hort_domain::ports::policy_projection_repository::PolicyProjectionRepository;
use hort_domain::ports::ref_lifecycle::{RefCommitOutcome, RefLifecyclePort};
use hort_domain::ports::ref_registry::RefRegistryPort;
use hort_domain::ports::replay_guard::{ReplayClaim, ReplayGuardError, ReplayGuardPort, ReplayKey};
use hort_domain::ports::repo_security_score_repository::{
    RepoSecurityScore, RepoSecurityScoreRepository, ScoreDelta,
};
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMapping, RepositoryUpstreamMappingRepository,
};
use hort_domain::ports::scan_findings_repository::{ScanFindingsRepository, ScanFindingsRow};
use hort_domain::ports::service_account_repository::ServiceAccountRepository;
use hort_domain::ports::stateful_upload_staging::{
    StagedUpload, StagingAppend, StagingListing, StagingOwner, StatefulUploadStagingPort,
};
use hort_domain::ports::storage::{CasIntegrityFailure, PutResult, StoragePort, StreamItem};
use hort_domain::ports::upstream_proxy::{
    ArtifactFetch, BlobFetch, BlobStream, ManifestFetch, ManifestFetchOutcome,
    MetadataFetchOutcome, ReferrerDescriptor, UpstreamExistence, UpstreamProxy,
};
use hort_domain::ports::upstream_resolver::UpstreamResolver;
use hort_domain::ports::user_repository::UserRepository;
use hort_domain::ports::BoxFuture;
use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};
use hort_domain::types::sbom::SbomComponent;
use hort_domain::types::{
    ArtifactCoords, ArtifactKind, ByteRange, ContentHash, IdempotencyKey, LimitedList, Page,
    PageRequest,
};

use crate::metrics::UpstreamFetchError;
use crate::use_cases::CallerPrivileges;

// ---------------------------------------------------------------------------
// BoxFut alias
// ---------------------------------------------------------------------------

pub type BoxFut<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// MockArtifactRepository
// ---------------------------------------------------------------------------

pub struct MockArtifactRepository {
    artifacts: Mutex<HashMap<Uuid, Artifact>>,
    /// Per-policy filter set used by `list_rejected_for_policy` to
    /// approximate the SQL shadowing rule (repo-scoped wins over
    /// global). Keyed by `policy_id`, value is the set of
    /// `repository_id`s the policy resolves to. Tests seed via
    /// [`seed_rejected_for_policy`](Self::seed_rejected_for_policy);
    /// when no entry exists for a queried `policy_id`, the mock returns
    /// every rejected artifact.
    rejected_policy_filter: Mutex<HashMap<Uuid, Vec<Uuid>>>,
    /// Per-policy filter set used by `list_active_for_policy` to
    /// approximate the SQL shadowing rule (repo-scoped wins over
    /// global) for the **tighten** direction (ADR 0041). Keyed by
    /// `policy_id`, value is the set of `repository_id`s the policy
    /// resolves to. Tests seed via
    /// [`seed_active_for_policy`](Self::seed_active_for_policy); when no
    /// entry exists for a queried `policy_id`, the mock returns every
    /// active (`Quarantined` / `Released`) artifact.
    active_policy_filter: Mutex<HashMap<Uuid, Vec<Uuid>>>,
    /// Allowlist for
    /// [`find_pypi_wheels_without_kind`](ArtifactRepository::find_pypi_wheels_without_kind).
    /// `None` means "every wheel artifact in the mock is a candidate"
    /// (the simple case); `Some(set)` means "only these artifacts are
    /// candidates" (used to model the NOT-EXISTS exclusion the SQL
    /// adapter enforces against `content_references`).
    pypi_wheels_without_kind_filter: Mutex<Option<std::collections::HashSet<Uuid>>>,
    /// Allowlist for
    /// [`find_oci_image_manifests_without_kind`](ArtifactRepository::find_oci_image_manifests_without_kind).
    /// Mirrors [`Self::pypi_wheels_without_kind_filter`] one-for-one.
    oci_image_manifests_without_kind_filter: Mutex<Option<std::collections::HashSet<Uuid>>>,
    /// FIFO of injected errors for
    /// [`first_seen_for_checksum`](ArtifactRepository::first_seen_for_checksum).
    /// Each call pops the front and returns it verbatim. Used to pin the
    /// fail-safe posture of the quarantine-anchor derivation: a failed
    /// age-evidence read must fall back on the mint instant (a full
    /// window), never on an invented earlier instant.
    first_seen_errors: Mutex<std::collections::VecDeque<DomainError>>,
    /// FIFO of injected errors for
    /// [`find_by_repo_and_checksum`](ArtifactRepository::find_by_repo_and_checksum).
    /// Each call pops the front and returns it verbatim. Used to pin the
    /// posture of callers whose repo-scoped presence check gates an upstream
    /// fetch: a failed lookup must not be read as "not present" and quietly
    /// re-fetch (or re-mint) content the repository may already hold.
    find_by_repo_and_checksum_errors: Mutex<std::collections::VecDeque<DomainError>>,
    /// Every accepted [`ArtifactRepository::delete`] call, in order, with
    /// the actor it was attributed to. Lets a test assert that the
    /// caller's identity actually reaches the port instead of being
    /// dropped on the way — the event attribution depends on it.
    deletions: Mutex<Vec<(Uuid, Actor)>>,
    /// FIFO of injected errors for [`ArtifactRepository::delete`]. Each
    /// call pops the front, returns it verbatim, and leaves the artifact
    /// in the map — the production adapter commits the soft delete and
    /// its `ArtifactDeleted` append together, so a failure means no state
    /// changed. Lets a test drive a caller's delete-failed arm while the
    /// artifact is still live and servable, which is the only way to
    /// observe what that arm leaves behind.
    delete_errors: Mutex<std::collections::VecDeque<DomainError>>,
    /// Every
    /// [`find_pypi_wheels_without_kind`](ArtifactRepository::find_pypi_wheels_without_kind)
    /// call, in order, with its full argument set. Lets a test assert the
    /// in-run keyset cursor advances correctly across the handler's
    /// internal page loop, and that `ignore_skip_markers` reaches the
    /// port call as the documented `skip_marker_kind` toggle.
    pypi_calls: Mutex<Vec<CandidacyCall>>,
    /// Mirrors [`Self::pypi_calls`] for
    /// [`find_oci_image_manifests_without_kind`](ArtifactRepository::find_oci_image_manifests_without_kind).
    oci_calls: Mutex<Vec<CandidacyCall>>,
    /// FIFO of injected errors for
    /// [`package_version_status`](ArtifactRepository::package_version_status).
    /// Each call pops the front and returns it verbatim. Lets a test
    /// drive the per-format index sources' behaviour when the hold-state
    /// read fails: an empty status map is the claim "hort holds nothing
    /// non-servable here", so a source that substituted one would
    /// re-advertise every version hort is holding back.
    package_version_status_errors: Mutex<std::collections::VecDeque<DomainError>>,
    /// FIFO of injected errors for
    /// [`find_by_path`](ArtifactRepository::find_by_path). Each call pops the
    /// front and returns it verbatim. The path-keyed sibling of
    /// [`Self::find_by_repo_and_checksum_errors`], and it exists for the same
    /// posture: a caller whose per-path presence check gates an upstream fetch
    /// must not read a failed lookup as "not present" and re-fetch content the
    /// repository may already hold.
    find_by_path_errors: Mutex<std::collections::VecDeque<DomainError>>,
    find_by_path_error_at: Mutex<Option<(String, DomainError)>>,
    /// FIFO of injected errors for
    /// [`find_by_name_in_repo`](ArtifactRepository::find_by_name_in_repo).
    /// Each call pops the front and returns it verbatim. Lets a test
    /// drive listing failures without substituting an empty page.
    find_by_name_in_repo_errors: Mutex<std::collections::VecDeque<DomainError>>,
    find_live_rows_by_repo_name_and_versions_errors: Mutex<std::collections::VecDeque<DomainError>>,
    /// Per-artifact one-shot row replacement applied **after** the next
    /// [`find_by_id`](ArtifactRepository::find_by_id) of that artifact
    /// has served the current row — the artifact-row mirror of
    /// [`MockEventStore::set_stream_after_next_read`], and it exists for
    /// the same reason: a caller that reads one row twice for two
    /// different decisions can only be tested against a concurrent
    /// change if the change lands *between* its reads.
    ///
    /// `Some(status)` rewrites the stored row's `quarantine_status`;
    /// `None` removes the row, so the second read answers `NotFound`.
    /// Seeded via
    /// [`set_status_after_next_find_by_id`](Self::set_status_after_next_find_by_id)
    /// and [`remove_after_next_find_by_id`](Self::remove_after_next_find_by_id).
    ///
    /// Keyed by artifact id to `(reads still to serve untouched,
    /// replacement)`: the plain setters arm the very next read, and the
    /// `_at` setters skip that many reads of the id first — for a caller
    /// that reads one row once in a pre-flight and again at apply time.
    row_after_next_find_by_id: Mutex<HashMap<Uuid, (usize, Option<QuarantineStatus>)>>,
    /// The same one-shot, hooked to the digest-set read
    /// ([`find_live_rows_by_repo_and_checksums`](ArtifactRepository::find_live_rows_by_repo_and_checksums))
    /// instead.
    ///
    /// A **separate** map rather than one shared with
    /// [`Self::row_after_next_find_by_id`], because the two model
    /// different windows and a caller that reads through both needs to
    /// choose which one a change lands in: a bulk curation decision
    /// resolves through the digest-set read and then applies through
    /// `find_by_id`, so "the row moved after validation" and "the row
    /// moved after the apply step's own load" are two distinct races
    /// and a shared one-shot could only express the first.
    ///
    /// Seeded via
    /// [`set_status_after_next_checksum_read`](Self::set_status_after_next_checksum_read).
    status_after_next_checksum_read: Mutex<HashMap<Uuid, QuarantineStatus>>,
    /// The same one-shot, hooked to
    /// [`find_by_path`](ArtifactRepository::find_by_path) instead.
    ///
    /// Its own map for the reason the one above has its own: a read
    /// handler resolves its artifact **by path** and then hands the id to
    /// a download that re-reads it **by id**, so "the row moved between
    /// the handler's gate and the download's own gate" is only
    /// expressible by arming the path read. Armed on
    /// [`Self::row_after_next_find_by_id`] it would fire one read too
    /// late — after the download had already decided — and the race
    /// under test would not happen at all.
    ///
    /// Seeded via
    /// [`set_status_after_next_find_by_path`](Self::set_status_after_next_find_by_path).
    status_after_next_find_by_path: Mutex<HashMap<Uuid, QuarantineStatus>>,
    /// FIFO of injected errors for
    /// [`find_by_id`](ArtifactRepository::find_by_id). Each call pops the
    /// front and returns it verbatim.
    ///
    /// Distinct from simply not seeding the row, which answers
    /// `NotFound`: a caller that degrades on an unreadable row has to be
    /// drivable against a read that *failed* as well as one that found
    /// nothing, because the two are different facts and a fixture that
    /// can only produce the second cannot show the first is handled.
    find_by_id_errors: Mutex<std::collections::VecDeque<DomainError>>,
    /// Per-direction state of the two ADR 0041 population reads
    /// ([`list_rejected_for_policy`](ArtifactRepository::list_rejected_for_policy),
    /// [`list_active_for_policy`](ArtifactRepository::list_active_for_policy)):
    /// how many pages each has served, the call index each is armed to
    /// fail at, and a hook run after each page is cut. See
    /// [`Self::fail_policy_page_read_at`] and [`Self::on_policy_page_read`].
    policy_page_reads: Mutex<PolicyPageReads>,
}

/// Which ADR 0041 population read a [`MockArtifactRepository`] hook or
/// failure is armed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyPopulation {
    /// `list_rejected_for_policy` — the loosen direction.
    Rejected,
    /// `list_active_for_policy` — the tighten direction.
    Active,
}

/// A hook a test arms to act as **another writer** between two pages of a
/// population walk: it runs after a page has been cut, with the population
/// it was cut from, the 0-based call index, and the stored rows.
pub type PolicyPageHook =
    Box<dyn FnMut(PolicyPopulation, usize, &mut HashMap<Uuid, Artifact>) + Send>;

#[derive(Default)]
struct PolicyPageReads {
    calls: HashMap<PolicyPopulation, usize>,
    fail_at: HashMap<PolicyPopulation, (usize, DomainError)>,
    hook: Option<PolicyPageHook>,
}

/// One recorded call to either backfill-candidacy query. See
/// [`MockArtifactRepository::pypi_calls`] / `oci_calls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidacyCall {
    pub kind: String,
    pub limit: u32,
    pub after: Option<Uuid>,
    pub skip_marker_kind: Option<String>,
}

impl MockArtifactRepository {
    pub fn new() -> Self {
        Self {
            artifacts: Mutex::new(HashMap::new()),
            rejected_policy_filter: Mutex::new(HashMap::new()),
            active_policy_filter: Mutex::new(HashMap::new()),
            pypi_wheels_without_kind_filter: Mutex::new(None),
            oci_image_manifests_without_kind_filter: Mutex::new(None),
            first_seen_errors: Mutex::new(std::collections::VecDeque::new()),
            find_by_repo_and_checksum_errors: Mutex::new(std::collections::VecDeque::new()),
            deletions: Mutex::new(Vec::new()),
            delete_errors: Mutex::new(std::collections::VecDeque::new()),
            pypi_calls: Mutex::new(Vec::new()),
            oci_calls: Mutex::new(Vec::new()),
            package_version_status_errors: Mutex::new(std::collections::VecDeque::new()),
            find_by_path_errors: Mutex::new(std::collections::VecDeque::new()),
            find_by_path_error_at: Mutex::new(None),
            find_by_name_in_repo_errors: Mutex::new(std::collections::VecDeque::new()),
            find_live_rows_by_repo_name_and_versions_errors: Mutex::new(
                std::collections::VecDeque::new(),
            ),
            row_after_next_find_by_id: Mutex::new(HashMap::new()),
            status_after_next_find_by_path: Mutex::new(HashMap::new()),
            status_after_next_checksum_read: Mutex::new(HashMap::new()),
            find_by_id_errors: Mutex::new(std::collections::VecDeque::new()),
            policy_page_reads: Mutex::new(PolicyPageReads::default()),
        }
    }

    /// Arm the `call`-th (0-based) page read of `population` to fail with
    /// `err`. The reads before it answer normally, so a walk can be failed
    /// **mid-walk**, after pages it has already acted on.
    pub fn fail_policy_page_read_at(
        &self,
        population: PolicyPopulation,
        call: usize,
        err: DomainError,
    ) {
        self.policy_page_reads
            .lock()
            .unwrap()
            .fail_at
            .insert(population, (call, err));
    }

    /// Arm a hook run after every population page is cut — see
    /// [`PolicyPageHook`]. Lets a test remove or move a row the walk has
    /// already passed, which is the case a cursor has to survive.
    pub fn on_policy_page_read(&self, hook: PolicyPageHook) {
        self.policy_page_reads.lock().unwrap().hook = Some(hook);
    }

    /// How many page reads `population` has been asked for.
    pub fn policy_page_reads(&self, population: PolicyPopulation) -> usize {
        self.policy_page_reads
            .lock()
            .unwrap()
            .calls
            .get(&population)
            .copied()
            .unwrap_or(0)
    }

    /// One keyset page of `population` for `policy_id`, shared by both
    /// population reads so they cannot page differently: filter by status
    /// and the seeded per-policy repository set (every repository when none
    /// was seeded), order by id, start strictly after `page.after_id`, take
    /// `page.limit`. Then count the call, honour an armed failure, and run
    /// the armed hook.
    fn policy_population_page(
        &self,
        population: PolicyPopulation,
        policy_id: Uuid,
        page: hort_domain::types::IdKeysetRequest,
    ) -> DomainResult<Vec<Artifact>> {
        use hort_domain::entities::artifact::QuarantineStatus;
        let filter = match population {
            PolicyPopulation::Rejected => &self.rejected_policy_filter,
            PolicyPopulation::Active => &self.active_policy_filter,
        }
        .lock()
        .unwrap()
        .get(&policy_id)
        .cloned();
        let mut reads = self.policy_page_reads.lock().unwrap();
        let call = *reads.calls.entry(population).or_insert(0);
        reads.calls.insert(population, call + 1);
        if reads.fail_at.get(&population).map(|(at, _)| *at) == Some(call) {
            let (_, err) = reads.fail_at.remove(&population).expect("armed above");
            return Err(err);
        }
        let mut artifacts = self.artifacts.lock().unwrap();
        let mut items: Vec<Artifact> = artifacts
            .values()
            .filter(|a| {
                let in_status = match population {
                    PolicyPopulation::Rejected => a.quarantine_status == QuarantineStatus::Rejected,
                    PolicyPopulation::Active => matches!(
                        a.quarantine_status,
                        QuarantineStatus::Quarantined | QuarantineStatus::Released
                    ),
                };
                in_status
                    && a.deleted_at.is_none()
                    && page.after_id.is_none_or(|after| a.id > after)
                    && filter
                        .as_ref()
                        .is_none_or(|repo_ids| repo_ids.contains(&a.repository_id))
            })
            .map(Self::projected)
            .collect();
        items.sort_by_key(|a| a.id);
        items.truncate(page.limit as usize);
        if let Some(hook) = reads.hook.as_mut() {
            hook(population, call, &mut artifacts);
        }
        Ok(items)
    }

    /// Arm the next
    /// [`find_by_name_in_repo`](ArtifactRepository::find_by_name_in_repo)
    /// call to fail with `err`. Queued, so a test can arm several
    /// consecutive failures.
    pub fn fail_next_find_by_name_in_repo(&self, err: DomainError) {
        self.find_by_name_in_repo_errors
            .lock()
            .unwrap()
            .push_back(err);
    }

    /// Arm the next exact version-set lookup to fail.
    pub fn fail_next_find_live_rows_by_repo_name_and_versions(&self, err: DomainError) {
        self.find_live_rows_by_repo_name_and_versions_errors
            .lock()
            .unwrap()
            .push_back(err);
    }

    /// Arm the next [`find_by_id`](ArtifactRepository::find_by_id) call
    /// to fail with `err`. Queued, so a test can arm several consecutive
    /// failures — or arm one and let the next read succeed, which is how
    /// "one parent unreadable, the next one released" is expressed.
    pub fn fail_next_find_by_id(&self, err: DomainError) {
        self.find_by_id_errors.lock().unwrap().push_back(err);
    }

    /// After the next `find_by_id(artifact_id)` serves the current row,
    /// rewrite that row's `quarantine_status` to `status`.
    ///
    /// Models a concurrent transition landing inside a caller's
    /// read-decide-append window: the decision is made on the row as it
    /// was, and a re-read after a lost append sees the row as it now is.
    pub fn set_status_after_next_find_by_id(&self, artifact_id: Uuid, status: QuarantineStatus) {
        self.set_status_after_find_by_id_at(artifact_id, 0, status);
    }

    /// [`Self::set_status_after_next_find_by_id`], fired after the
    /// `find_by_id(artifact_id)` at 0-based index `n` among that id's
    /// reads from now on — `0` is the next one.
    pub fn set_status_after_find_by_id_at(
        &self,
        artifact_id: Uuid,
        n: usize,
        status: QuarantineStatus,
    ) {
        self.row_after_next_find_by_id
            .lock()
            .unwrap()
            .insert(artifact_id, (n, Some(status)));
    }

    /// After the next `find_by_id(artifact_id)` serves the current row,
    /// remove it — so a caller's own re-read answers `NotFound` rather
    /// than a state it can classify.
    pub fn remove_after_next_find_by_id(&self, artifact_id: Uuid) {
        self.remove_after_find_by_id_at(artifact_id, 0);
    }

    /// [`Self::remove_after_next_find_by_id`], fired after the
    /// `find_by_id(artifact_id)` at 0-based index `n` among that id's
    /// reads from now on — `0` is the next one.
    pub fn remove_after_find_by_id_at(&self, artifact_id: Uuid, n: usize) {
        self.row_after_next_find_by_id
            .lock()
            .unwrap()
            .insert(artifact_id, (n, None));
    }

    /// After the next `find_by_path` that resolves to `artifact_id`
    /// serves the current row, rewrite that row's `quarantine_status` to
    /// `status`.
    ///
    /// Models a concurrent rescan landing between a read handler's own
    /// status gate (which resolves the artifact by path) and the
    /// download's re-read of the same row: the handler admits the read
    /// on the row as it was, and the download refuses it on the row as
    /// it now is.
    pub fn set_status_after_next_find_by_path(&self, artifact_id: Uuid, status: QuarantineStatus) {
        self.status_after_next_find_by_path
            .lock()
            .unwrap()
            .insert(artifact_id, status);
    }

    /// After the next digest-set read observes `artifact_id`, rewrite
    /// that row's `quarantine_status` to `status`.
    ///
    /// Models a transition landing in the window a bulk curation
    /// decision has between **resolving** its entries and **applying**
    /// them: resolution sees the state it validated against, and the
    /// apply step's own load sees the state the artifact is now in.
    pub fn set_status_after_next_checksum_read(&self, artifact_id: Uuid, status: QuarantineStatus) {
        self.status_after_next_checksum_read
            .lock()
            .unwrap()
            .insert(artifact_id, status);
    }

    /// Accepted deletions in call order, each with its attributed actor.
    pub fn deletions(&self) -> Vec<(Uuid, Actor)> {
        self.deletions.lock().unwrap().clone()
    }

    /// Arm the next [`ArtifactRepository::delete`] call to fail with
    /// `err`, leaving the artifact live. Queued, so a test can arm
    /// several consecutive failures.
    pub fn fail_next_delete(&self, err: DomainError) {
        self.delete_errors.lock().unwrap().push_back(err);
    }

    /// Arm the next
    /// [`first_seen_for_checksum`](ArtifactRepository::first_seen_for_checksum)
    /// call to fail with `err`. Queued, so a test can arm several
    /// consecutive failures.
    pub fn fail_next_first_seen(&self, err: DomainError) {
        self.first_seen_errors.lock().unwrap().push_back(err);
    }

    /// Arm the next
    /// [`find_by_repo_and_checksum`](ArtifactRepository::find_by_repo_and_checksum)
    /// call to fail with `err`. Queued, so a test can arm several consecutive
    /// failures.
    pub fn fail_next_find_by_repo_and_checksum(&self, err: DomainError) {
        self.find_by_repo_and_checksum_errors
            .lock()
            .unwrap()
            .push_back(err);
    }

    /// Arm the next
    /// [`package_version_status`](ArtifactRepository::package_version_status)
    /// call to fail with `err`. Queued, so a test can arm several
    /// consecutive failures.
    pub fn fail_next_package_version_status(&self, err: DomainError) {
        self.package_version_status_errors
            .lock()
            .unwrap()
            .push_back(err);
    }

    /// Arm the next [`find_by_path`](ArtifactRepository::find_by_path) call to
    /// fail with `err`. Queued, so a test can arm several consecutive
    /// failures.
    pub fn fail_next_find_by_path(&self, err: DomainError) {
        self.find_by_path_errors.lock().unwrap().push_back(err);
    }

    pub fn fail_find_by_path_at(&self, path: String, err: DomainError) {
        *self.find_by_path_error_at.lock().unwrap() = Some((path, err));
    }

    /// Pin the allowlist that
    /// [`ArtifactRepository::find_pypi_wheels_without_kind`] returns.
    /// `None` (the default) returns every wheel; `Some(set)` restricts
    /// to ids in the set — used by `WheelMetadataBackfillHandler` tests
    /// to model "these wheels have no `wheel_metadata`
    /// ContentReference" against a separately-seeded
    /// [`MockContentReferenceIndex`].
    pub fn set_pypi_wheels_without_kind_filter(
        &self,
        allowed: Option<std::collections::HashSet<Uuid>>,
    ) {
        *self.pypi_wheels_without_kind_filter.lock().unwrap() = allowed;
    }

    /// Pin the allowlist that
    /// [`ArtifactRepository::find_oci_image_manifests_without_kind`]
    /// returns. `None` (the default) returns every OCI manifest-shaped
    /// artifact; `Some(set)` restricts to ids in the set — used by
    /// `OciMembershipEdgeBackfillHandler` tests to model "these manifests
    /// have no `oci_config` ContentReference" against a separately-seeded
    /// [`MockContentReferenceIndex`]. Mirrors
    /// [`Self::set_pypi_wheels_without_kind_filter`].
    pub fn set_oci_image_manifests_without_kind_filter(
        &self,
        allowed: Option<std::collections::HashSet<Uuid>>,
    ) {
        *self.oci_image_manifests_without_kind_filter.lock().unwrap() = allowed;
    }

    /// Every recorded call to `find_pypi_wheels_without_kind`, in order.
    /// Used to assert the in-run keyset cursor sequence
    /// (`after` advancing page over page within one handler `run()`) and
    /// that `ignore_skip_markers` reaches the port call as the documented
    /// `skip_marker_kind` toggle.
    pub fn pypi_calls(&self) -> Vec<CandidacyCall> {
        self.pypi_calls.lock().unwrap().clone()
    }

    /// Mirrors [`Self::pypi_calls`] for
    /// `find_oci_image_manifests_without_kind`.
    pub fn oci_calls(&self) -> Vec<CandidacyCall> {
        self.oci_calls.lock().unwrap().clone()
    }

    /// Store (or replace) a row, **dropping the transient hold pair** the
    /// way the real projection does.
    ///
    /// `quarantine_deadline` / `provenance_hold_indefinite` are not
    /// columns: the schema keeps only the window anchor and
    /// `hort-adapters-postgres`'s row mapper yields `None` / `false`
    /// unconditionally, so nothing a caller stamped on an in-memory
    /// `Artifact` can survive a write-then-read through Postgres. Keeping
    /// them here would make this mock the ONE place in the system where a
    /// use case appears to hand a hydrated row to a later reader, which is
    /// exactly the difference that lets an un-hydrated read path look
    /// correct in tests and answer with the consuming handler's
    /// deadline-unknown fallback in production.
    ///
    /// Every write reaches the map through here, including
    /// `MockArtifactLifecycle`'s `commit_transition*`, so this is the only
    /// place the clear has to happen.
    ///
    /// The third non-column field, `rejection_reason`, is cleared on the
    /// **read** side instead — see [`Self::projected`] for why the two
    /// sit on opposite sides of the map.
    pub fn insert(&self, artifact: Artifact) {
        let mut row = artifact;
        row.quarantine_deadline = None;
        row.provenance_hold_indefinite = false;
        self.artifacts.lock().unwrap().insert(row.id, row);
    }

    /// Hand `artifact` out of a **read** method the way the real
    /// projection load does, clearing `rejection_reason`.
    ///
    /// The structured rejection axis is not a column on the `artifacts`
    /// projection — it lives on the artifact's `ArtifactRejected` event —
    /// so `hort-adapters-postgres`'s one `row -> Artifact` mapper reads
    /// `rejection_reason: None` as a constant. A mock that handed the
    /// seeded entity back verbatim would therefore serve a state **no
    /// producer in the system can write**, and a test standing on it
    /// would prove a behaviour production cannot show: the axis would
    /// appear on a read path that never derived it, and a consumer that
    /// stopped deriving it from the stream would still look correct here.
    ///
    /// The clear belongs on the read side rather than in [`Self::insert`]
    /// — unlike the transient hold pair, which is cleared on write — so a
    /// fixture can still seed the field and assert on what a write path
    /// stored (`Self::get` / `Self::snapshot_all` are the harness's own
    /// view of the map, not the port). Production draws the same line in
    /// the same place: the column does not exist, so the value is lost at
    /// the load, and a caller that needs the axis re-derives it from the
    /// stream.
    fn projected(artifact: &Artifact) -> Artifact {
        let mut row = artifact.clone();
        row.rejection_reason = None;
        row
    }

    /// The repository a seeded artifact belongs to, by identity — the
    /// read [`MockEventRepositoryResolver`] serves from, so the harness
    /// keeps ONE source of truth for "which repo owns this artifact".
    /// Deliberately ignores `is_deleted`: resolution is identity, and a
    /// retired artifact's events still have to be gated against the
    /// repository that owned it.
    pub fn repository_of(&self, artifact_id: Uuid) -> Option<Uuid> {
        self.artifacts
            .lock()
            .unwrap()
            .get(&artifact_id)
            .map(|a| a.repository_id)
    }

    /// Friendly alias for [`Self::insert`] for the
    /// cascade tests, which read "seed this artifact" more clearly
    /// than "insert this artifact".
    pub fn seed_artifact(&self, artifact: Artifact) {
        self.insert(artifact);
    }

    /// The status of **every** live row for `hash` inside `repo`, as a
    /// **deliverability** read sees them: repository-scoped and
    /// `deleted_at`-filtered, which is what the Postgres constituent
    /// statements do and what every live `ArtifactRepository` read does.
    ///
    /// Plural, and that is the point. `artifacts` is unique on
    /// `(repository_id, path)` and not on the checksum, so one repository
    /// legitimately holds several live rows for one hash — a blob and a
    /// manifest sharing bytes, with independent statuses — and the
    /// Postgres statements join **all** of them before keeping the
    /// strongest. A singular helper would hand
    /// [`MockConstituentStatusReader`] one arbitrarily-chosen row, which
    /// is the identity lookup's answer and not the verdict: the double
    /// would then answer a question production answers differently, and
    /// every test standing on it would be proving the wrong thing.
    ///
    /// Deliberately narrower than this mock's own
    /// `find_by_repo_and_checksum`, which does not filter retirement.
    /// [`MockConstituentStatusReader`] serves from here so a test cannot
    /// prove a manifest withheld by a row no read path can see.
    pub fn live_statuses_in_repo(&self, repo: Uuid, hash: &ContentHash) -> Vec<QuarantineStatus> {
        self.live_rows_in_repo(repo, hash)
            .into_iter()
            .map(|(_id, status)| status)
            .collect()
    }

    /// One live, repository-scoped row for `hash`, carrying its **id**.
    ///
    /// [`MockListDeliverabilityCensus`] needs the id because the
    /// membership projection keys its edges on `source_artifact_id`, so
    /// descending from a content hash means resolving the hash to a row
    /// first — the same two-step the Postgres census does with
    /// `artifacts.checksum_sha256 → artifacts.id`. Returning the pair
    /// keeps the retirement and repository filters in **one** place
    /// rather than letting a second helper drift.
    pub fn live_row_in_repo(
        &self,
        repo: Uuid,
        hash: &ContentHash,
    ) -> Option<(Uuid, QuarantineStatus)> {
        self.live_rows_in_repo(repo, hash).into_iter().next()
    }

    /// Every live, repository-scoped row for `hash`, as `(id, status)` —
    /// the one place the retirement and repository filters are written,
    /// which is what keeps the singular and plural readers above from
    /// drifting apart.
    fn live_rows_in_repo(&self, repo: Uuid, hash: &ContentHash) -> Vec<(Uuid, QuarantineStatus)> {
        self.artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| {
                a.repository_id == repo && a.sha256_checksum == *hash && a.deleted_at.is_none()
            })
            .map(|a| (a.id, a.quarantine_status))
            .collect()
    }

    /// Seed a synthetic `(name, version, status)`
    /// row directly into the projection so
    /// [`Self::package_version_status`] returns it. Used by cascade
    /// tests to mark a dependency as "already held" without
    /// constructing a full [`Artifact`] payload.
    ///
    /// The mock derives the projection from full artifact rows
    /// (matching the SQL shape); this helper synthesises a minimal
    /// stub artifact per `(version, status)` entry under
    /// `repository_id = repo_id`, `name = package`.
    pub fn seed_package_version_status(
        &self,
        repo_id: Uuid,
        package: &str,
        rows: Vec<(String, QuarantineStatus)>,
    ) {
        let now = Utc::now();
        for (idx, (version, status)) in rows.into_iter().enumerate() {
            // Distinct sha per row so the artifacts map keys do not
            // collide (the map is keyed by `id`; the sha is just a
            // payload field). Use a deterministic-but-unique sha
            // derived from name+version so seeded rows are stable
            // across test runs.
            let mut sha_seed = format!("{package}-{version}-{idx}-{}", Uuid::new_v4());
            sha_seed.truncate(64);
            while sha_seed.len() < 64 {
                sha_seed.push('0');
            }
            // Replace any non-hex char with '0'.
            let sha_hex: String = sha_seed
                .chars()
                .map(|c| {
                    if c.is_ascii_hexdigit() {
                        c.to_ascii_lowercase()
                    } else {
                        '0'
                    }
                })
                .collect();
            let sha: ContentHash = sha_hex.parse().expect("synthetic sha");
            let a = Artifact {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                name: package.to_string(),
                name_as_published: package.to_string(),
                version: Some(version),
                path: format!("seeded-{package}-{idx}"),
                size_bytes: 0,
                sha256_checksum: sha,
                sha1_checksum: None,
                md5_checksum: None,
                content_type: "application/octet-stream".to_string(),
                quarantine_status: status,
                rejection_reason: None,
                quarantine_window_start: None,
                quarantine_deadline: None,
                provenance_hold_indefinite: false,
                deleted_at: None,
                upstream_published_at: None,
                uploaded_by: None,
                created_at: now,
                updated_at: now,
            };
            self.insert(a);
        }
    }

    pub fn get(&self, id: Uuid) -> Option<Artifact> {
        self.artifacts.lock().unwrap().get(&id).cloned()
    }

    /// Snapshot every artifact currently in the mock — order
    /// unspecified. Exists so
    /// `SeedImportUseCase` tests can assert on the final state of
    /// the persisted artifact row without first having to extract
    /// the id from the lifecycle commit log.
    pub fn snapshot_all(&self) -> Vec<Artifact> {
        self.artifacts.lock().unwrap().values().cloned().collect()
    }

    /// Seed which `repository_id`s a `policy_id` resolves to. Used by
    /// [`list_rejected_for_policy`](ArtifactRepository::list_rejected_for_policy)
    /// tests to approximate the SQL shadowing rule without wiring a
    /// real `PolicyProjectionRepository` into the mock.
    pub fn seed_rejected_for_policy(&self, policy_id: Uuid, repo_ids: Vec<Uuid>) {
        self.rejected_policy_filter
            .lock()
            .unwrap()
            .insert(policy_id, repo_ids);
    }

    /// Seed which `repository_id`s a `policy_id` resolves to for the
    /// **tighten** direction. Used by
    /// [`list_active_for_policy`](ArtifactRepository::list_active_for_policy)
    /// tests to approximate the SQL shadowing rule without wiring a real
    /// `PolicyProjectionRepository` into the mock. Mirrors
    /// [`Self::seed_rejected_for_policy`].
    pub fn seed_active_for_policy(&self, policy_id: Uuid, repo_ids: Vec<Uuid>) {
        self.active_policy_filter
            .lock()
            .unwrap()
            .insert(policy_id, repo_ids);
    }
}

impl ArtifactRepository for MockArtifactRepository {
    fn find_by_id(&self, id: Uuid) -> BoxFut<'_, DomainResult<Artifact>> {
        if let Some(err) = self.find_by_id_errors.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        let mut artifacts = self.artifacts.lock().unwrap();
        let result = artifacts
            .get(&id)
            .map(Self::projected)
            .ok_or_else(|| DomainError::NotFound {
                entity: "Artifact",
                id: id.to_string(),
            });
        // The current row has been served; apply any armed one-shot
        // replacement so a *second* read of the same id sees the change.
        let fired = {
            let mut armed = self.row_after_next_find_by_id.lock().unwrap();
            match armed.get_mut(&id) {
                Some((0, _)) => armed.remove(&id).map(|(_, replacement)| replacement),
                Some((skips, _)) => {
                    *skips -= 1;
                    None
                }
                None => None,
            }
        };
        if let Some(replacement) = fired {
            match replacement {
                Some(status) => {
                    if let Some(row) = artifacts.get_mut(&id) {
                        row.quarantine_status = status;
                    }
                }
                None => {
                    artifacts.remove(&id);
                }
            }
        }
        drop(artifacts);
        Box::pin(async move { result })
    }

    fn find_by_checksum(&self, sha256: &ContentHash) -> BoxFut<'_, DomainResult<Option<Artifact>>> {
        let sha = sha256.as_ref().to_string();
        let result = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .find(|a| a.sha256_checksum.as_ref() == sha)
            .map(Self::projected);
        Box::pin(async move { Ok(result) })
    }

    fn find_by_repo_and_checksum(
        &self,
        repository_id: Uuid,
        sha256: &ContentHash,
    ) -> BoxFut<'_, DomainResult<Option<Artifact>>> {
        if let Some(err) = self
            .find_by_repo_and_checksum_errors
            .lock()
            .unwrap()
            .pop_front()
        {
            return Box::pin(async move { Err(err) });
        }
        let sha = sha256.as_ref().to_string();
        // The adapter's statement is `LIMIT 1` with no `ORDER BY` over a
        // set a repository may legitimately hold more than one member of
        // (unique on `(repository_id, path)`, not on the checksum), so
        // production may answer with **either** row and a double has to
        // pick one. It picks the **most permissive** — the row whose
        // status would let a caller through — because that is the plan
        // choice a verdict read off this lookup gets wrong, and a double
        // that flipped a coin instead would turn the test that catches it
        // into one that catches it half the time. The id breaks the
        // remaining tie so the answer is the same on every run.
        //
        // This is identity, not a verdict: whoever needs a verdict over
        // these bytes asks `ConstituentStatusReader`, which ranks every
        // row by the domain's refusal precedence.
        let result = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id && a.sha256_checksum.as_ref() == sha)
            .min_by_key(|a| (a.quarantine_status.is_terminal(), a.id))
            .map(Self::projected);
        Box::pin(async move { Ok(result) })
    }

    /// Mirrors the adapter's repo-scoped `checksum_sha256 = ANY($2)`
    /// read: **every** live row, soft-deleted rows excluded, grouped by
    /// the digest it was asked with.
    ///
    /// Deliberately not `find_by_repo_and_checksum`'s `.find(…)`: the
    /// whole point of this method is that a digest can carry several
    /// rows, so a double that returned the first one would let a test
    /// prove a pick the production resolver refuses to make.
    fn find_live_rows_by_repo_and_checksums(
        &self,
        repository_id: Uuid,
        checksums: &[ContentHash],
    ) -> BoxFut<'_, DomainResult<Vec<ChecksumMatchRow>>> {
        let wanted: Vec<ContentHash> = checksums.to_vec();
        let mut artifacts = self.artifacts.lock().unwrap();
        let rows: Vec<ChecksumMatchRow> = artifacts
            .values()
            .filter(|a| {
                a.repository_id == repository_id
                    && a.deleted_at.is_none()
                    && wanted.contains(&a.sha256_checksum)
            })
            .map(|a| (a.sha256_checksum.clone(), a.id, a.quarantine_status))
            .collect();
        // The resolution answer has been served; apply any armed
        // one-shot so the caller's later per-row load sees the change.
        let mut armed = self.status_after_next_checksum_read.lock().unwrap();
        for (_, id, _) in &rows {
            if let Some(status) = armed.remove(id) {
                if let Some(row) = artifacts.get_mut(id) {
                    row.quarantine_status = status;
                }
            }
        }
        drop(armed);
        drop(artifacts);
        Box::pin(async move { Ok(rows) })
    }

    fn find_live_rows_by_repo_name_and_versions(
        &self,
        repository_id: Uuid,
        normalized_name: &str,
        versions: &[String],
    ) -> BoxFut<'_, DomainResult<Vec<hort_domain::ports::artifact_repository::VersionMatchRow>>>
    {
        if let Some(err) = self
            .find_live_rows_by_repo_name_and_versions_errors
            .lock()
            .unwrap()
            .pop_front()
        {
            return Box::pin(async move { Err(err) });
        }
        let rows = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| {
                a.repository_id == repository_id
                    && a.name == normalized_name
                    && a.deleted_at.is_none()
                    && a.version.as_ref().is_some_and(|v| versions.contains(v))
            })
            .map(|a| (a.version.clone().unwrap(), a.id, a.quarantine_status))
            .collect();
        Box::pin(async move { Ok(rows) })
    }

    /// Mirrors the adapter's `MIN(created_at) WHERE checksum_sha256 = $1`
    /// faithfully: unscoped by repository, and **including soft-deleted
    /// rows** — a soft-delete withdraws a row from service without
    /// un-observing the bytes. Tests that need "hort has never seen this
    /// content" simply do not seed a row for the hash.
    fn first_seen_for_checksum(
        &self,
        sha256: &ContentHash,
    ) -> BoxFut<'_, DomainResult<Option<DateTime<Utc>>>> {
        if let Some(err) = self.first_seen_errors.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        let sha = sha256.as_ref().to_string();
        let result = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.sha256_checksum.as_ref() == sha)
            .map(|a| a.created_at)
            .min();
        Box::pin(async move { Ok(result) })
    }

    fn list_by_repository(
        &self,
        repository_id: Uuid,
        page: PageRequest,
    ) -> BoxFut<'_, DomainResult<Page<Artifact>>> {
        let all = self.artifacts.lock().unwrap();
        let mut items: Vec<Artifact> = all
            .values()
            .filter(|a| a.repository_id == repository_id)
            .map(Self::projected)
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        let total = items.len() as u64;
        let items = items
            .into_iter()
            .skip(page.offset as usize)
            .take(page.limit as usize)
            .collect();
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn delete(&self, id: Uuid, actor: Actor) -> BoxFut<'_, DomainResult<()>> {
        // Failure injection fires BEFORE the removal: the adapter commits
        // the `deleted_at` write and the `ArtifactDeleted` append in one
        // transaction, so a failed delete leaves the artifact live.
        if let Some(err) = self.delete_errors.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        // Production soft-deletes and keeps the row; the mock drops it,
        // which is observationally the same for every read here — all of
        // them are live reads, and live reads exclude deleted artifacts.
        // A second delete of the same id therefore also yields NotFound,
        // matching the adapter's idempotency contract.
        let existed = self.artifacts.lock().unwrap().remove(&id).is_some();
        if existed {
            self.deletions.lock().unwrap().push((id, actor));
        }
        Box::pin(async move {
            if existed {
                Ok(())
            } else {
                Err(DomainError::NotFound {
                    entity: "Artifact",
                    id: id.to_string(),
                })
            }
        })
    }

    fn find_by_path(
        &self,
        repository_id: Uuid,
        path: &str,
    ) -> BoxFut<'_, DomainResult<Option<Artifact>>> {
        let mut targeted = self.find_by_path_error_at.lock().unwrap();
        if targeted.as_ref().is_some_and(|(target, _)| target == path) {
            let (_, err) = targeted.take().unwrap();
            return Box::pin(async move { Err(err) });
        }
        drop(targeted);
        if let Some(err) = self.find_by_path_errors.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        let mut artifacts = self.artifacts.lock().unwrap();
        let result = artifacts
            .values()
            .find(|a| a.repository_id == repository_id && a.path == path)
            .map(Self::projected);
        // The current row has been served; apply any armed one-shot so a
        // later read of the same artifact sees the change.
        if let Some(id) = result.as_ref().map(|a| a.id) {
            if let Some(status) = self
                .status_after_next_find_by_path
                .lock()
                .unwrap()
                .remove(&id)
            {
                if let Some(row) = artifacts.get_mut(&id) {
                    row.quarantine_status = status;
                }
            }
        }
        drop(artifacts);
        Box::pin(async move { Ok(result) })
    }

    fn list_distinct_names(
        &self,
        repository_id: Uuid,
        page: PageRequest,
    ) -> BoxFut<'_, DomainResult<Page<String>>> {
        let mut names: Vec<String> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id)
            .map(|a| a.name.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        names.sort();
        let total = names.len() as u64;
        let items: Vec<String> = names
            .into_iter()
            .skip(page.offset as usize)
            .take(page.limit as usize)
            .collect();
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn find_by_name_in_repo(
        &self,
        repository_id: Uuid,
        normalized_name: &str,
        page: PageRequest,
    ) -> BoxFut<'_, DomainResult<Page<Artifact>>> {
        if let Some(err) = self.find_by_name_in_repo_errors.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        let mut items: Vec<Artifact> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id && a.name == normalized_name)
            .map(Self::projected)
            .collect();
        items.sort_by(|a, b| a.version.cmp(&b.version));
        let total = items.len() as u64;
        let items: Vec<Artifact> = items
            .into_iter()
            .skip(page.offset as usize)
            .take(page.limit as usize)
            .collect();
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn find_by_name_as_published(
        &self,
        repository_id: Uuid,
        raw_name: &str,
        page: PageRequest,
    ) -> BoxFut<'_, DomainResult<Page<Artifact>>> {
        let mut items: Vec<Artifact> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id && a.name_as_published == raw_name)
            .map(Self::projected)
            .collect();
        items.sort_by(|a, b| a.version.cmp(&b.version));
        let total = items.len() as u64;
        let items: Vec<Artifact> = items
            .into_iter()
            .skip(page.offset as usize)
            .take(page.limit as usize)
            .collect();
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn find_canonical_name_by_collision_key<'a>(
        &'a self,
        repository_id: Uuid,
        collision_key: &'a str,
    ) -> BoxFut<'a, DomainResult<Option<String>>> {
        // Spec 075 — fold each stored name (lowercase + `_` → `-`) and
        // return the first whose folded form matches. Mirrors the Postgres
        // adapter's `replace(lower(name), '_', '-')` probe so the use-case
        // collision test exercises the same fold as production.
        let found = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id)
            .map(|a| a.name.clone())
            .find(|name| name.to_lowercase().replace('_', "-") == collision_key);
        Box::pin(async move { Ok(found) })
    }

    fn list_active_for_repo(
        &self,
        repository_id: Uuid,
    ) -> BoxFut<'_, DomainResult<LimitedList<Artifact>>> {
        // Drives the retroactive curation
        // pass. Returns artifacts whose `quarantine_status` is one of
        // `Quarantined` or `Released`. Tests seeding via [`Self::insert`]
        // can craft the status field directly to control which artifacts
        // the retroactive pass sees.
        use hort_domain::entities::artifact::QuarantineStatus;
        let items: Vec<Artifact> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| {
                a.repository_id == repository_id
                    && matches!(
                        a.quarantine_status,
                        QuarantineStatus::Quarantined | QuarantineStatus::Released
                    )
            })
            .map(Self::projected)
            .collect();
        // Mock truncates at the same `LIMIT_LIST_MAX_ITEMS` cap as
        // production so use-case tests behave identically. The over-fetch
        // detection is approximated via `from_overfetch` on the materialised
        // `Vec`.
        let cap = hort_domain::types::LIMIT_LIST_MAX_ITEMS as usize;
        Box::pin(async move { Ok(LimitedList::from_overfetch(items, cap)) })
    }

    fn list_rejected_for_policy(
        &self,
        policy_id: Uuid,
        page: hort_domain::types::IdKeysetRequest,
    ) -> BoxFut<'_, DomainResult<Vec<Artifact>>> {
        // The loosen direction's population. The mock has no
        // policy_projections wired in, so the shadowing rule is
        // approximated by the per-policy `repository_id` set seeded via
        // [`Self::seed_rejected_for_policy`]; with none seeded, every
        // rejected artifact matches. A live view: a row a commit moved out
        // of `Rejected` is gone from the next page, as in the adapter.
        let result = self.policy_population_page(PolicyPopulation::Rejected, policy_id, page);
        Box::pin(async move { result })
    }

    fn list_active_for_policy(
        &self,
        policy_id: Uuid,
        page: hort_domain::types::IdKeysetRequest,
    ) -> BoxFut<'_, DomainResult<Vec<Artifact>>> {
        // The tighten direction's population, through the same keyset as
        // the loosen read so the pass's uncapped walk is exercised end to
        // end — the >10k pagination test seeds more than
        // `LIMIT_LIST_MAX_ITEMS` rows and asserts every one is visited.
        // Shadowing approximated by [`Self::seed_active_for_policy`].
        let result = self.policy_population_page(PolicyPopulation::Active, policy_id, page);
        Box::pin(async move { result })
    }

    fn package_version_status(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFut<'_, DomainResult<Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)>>> {
        // Mirror the SQL adapter shape: filter to
        // `(repository_id, name)` matches, skip soft-deleted, drop null
        // versions (the format does not version this file — nothing to
        // advertise), return raw `(version, quarantine_status,
        // quarantine_until)` triples.
        //
        // The third tuple element is
        // `artifact.quarantine_deadline`; the SQL adapter projects the
        // same column. Discovery uses it to discriminate `Quarantined`
        // from `QuarantinedAwaitingRelease`.
        if let Some(err) = self
            .package_version_status_errors
            .lock()
            .unwrap()
            .pop_front()
        {
            return Box::pin(async move { Err(err) });
        }
        let pkg = package.to_owned();
        let mut triples: Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id && a.name == pkg)
            .filter_map(|a| {
                a.version
                    .clone()
                    .map(|v| (v, a.quarantine_status, a.quarantine_deadline))
            })
            .collect();
        // Deterministic order for test assertions; the adapter does not
        // guarantee order — callers must not depend on it — but a stable
        // order keeps mock-backed tests deterministic.
        triples.sort_by(|x, y| x.0.cmp(&y.0));
        Box::pin(async move { Ok(triples) })
    }

    fn package_version_anchors(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFut<'_, DomainResult<Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)>>> {
        // Discovery-only read: per-version status + the immutable
        // quarantine anchor (`quarantine_window_start`). Mirrors the SQL
        // adapter's `package_version_anchors`.
        let pkg = package.to_owned();
        let mut triples: Vec<(String, QuarantineStatus, Option<DateTime<Utc>>)> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id && a.name == pkg)
            .filter_map(|a| {
                a.version
                    .clone()
                    .map(|v| (v, a.quarantine_status, a.quarantine_window_start))
            })
            .collect();
        triples.sort_by(|x, y| x.0.cmp(&y.0));
        Box::pin(async move { Ok(triples) })
    }

    fn package_version_publish_times(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFut<'_, DomainResult<Vec<(String, DateTime<Utc>, Option<DateTime<Utc>>)>>> {
        // Cargo-pubtime-only read. Mirrors the SQL adapter's
        // `package_version_publish_times`: row presence in the map is
        // the "locally ingested" signal — a version with no matching
        // artifact produces no row.
        let pkg = package.to_owned();
        let mut rows: Vec<(String, DateTime<Utc>, Option<DateTime<Utc>>)> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id && a.name == pkg)
            .filter_map(|a| {
                a.version
                    .clone()
                    .map(|v| (v, a.created_at, a.upstream_published_at))
            })
            .collect();
        rows.sort_by(|x, y| x.0.cmp(&y.0));
        Box::pin(async move { Ok(rows) })
    }

    fn package_file_digests(
        &self,
        repository_id: Uuid,
        package: &str,
    ) -> BoxFut<'_, DomainResult<Vec<(String, ContentHash)>>> {
        // Per-FILE read. Mirrors the SQL adapter's
        // `package_file_digests`: every live row for
        // `(repository_id, name)` including null-`version` ones, keyed by
        // the row's own `path` — row presence is the "hort holds these
        // bytes" signal. `Self::projected` is not applied because neither
        // field it masks is read here.
        let pkg = package.to_owned();
        let mut rows: Vec<(String, ContentHash)> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.repository_id == repository_id && a.name == pkg)
            .map(|a| (a.path.clone(), a.sha256_checksum.clone()))
            .collect();
        rows.sort_by(|x, y| x.0.cmp(&y.0));
        Box::pin(async move { Ok(rows) })
    }

    /// Mock for the backfill candidacy query. Mirrors
    /// the SQL contract:
    /// - `path LIKE '%.whl'` (wheel-shaped artifacts only)
    /// - NOT EXISTS a `content_references` row for `(artifact, kind)`
    ///
    /// The mock has no direct handle to the `MockContentReferenceIndex`;
    /// instead, tests inject "candidate" wheels by inserting Artifact
    /// rows whose path ends `.whl` and orchestrate the negative half
    /// (the NOT-EXISTS pruning) by separately seeding the
    /// `wheel_metadata` ContentReference rows on the
    /// `MockContentReferenceIndex` and re-querying. This matches how
    /// the production handler uses the two ports — the SQL adapter
    /// joins; the test stack composes the two mocks across a single
    /// orchestration.
    ///
    /// To support that, the mock returns every wheel artifact under
    /// repos seeded so far; tests that need the NOT-EXISTS exclusion
    /// behaviour can use [`Self::set_pypi_wheels_without_kind_filter`]
    /// to inject a per-test allowlist of artifact ids.
    fn find_pypi_wheels_without_kind(
        &self,
        kind: &str,
        limit: u32,
        after: Option<Uuid>,
        skip_marker_kind: Option<&str>,
    ) -> BoxFut<'_, DomainResult<Vec<Artifact>>> {
        self.pypi_calls.lock().unwrap().push(CandidacyCall {
            kind: kind.to_string(),
            limit,
            after,
            skip_marker_kind: skip_marker_kind.map(str::to_owned),
        });
        let filter = self.pypi_wheels_without_kind_filter.lock().unwrap().clone();
        let mut items: Vec<Artifact> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| {
                a.path.ends_with(".whl")
                    && match &filter {
                        // No filter seeded — every wheel is a candidate.
                        None => true,
                        // Filter seeded — only ids in the set are candidates
                        // (i.e. the test is modelling "these artifacts
                        // have no `wheel_metadata` row" — and, once a
                        // structural-skip marker lands, "no marker row
                        // either").
                        Some(allowed) => allowed.contains(&a.id),
                    }
                    // Keyset cursor — mirrors the adapter's `id > $after`.
                    && after.is_none_or(|cursor| a.id > cursor)
            })
            .map(Self::projected)
            .collect();
        // Stable order for test assertions — sort by id so repeated
        // invocations on the same seeded state return the same prefix.
        items.sort_by_key(|a| a.id);
        items.truncate(limit as usize);
        Box::pin(async move { Ok(items) })
    }

    /// Mock for the OCI membership-edge-backfill candidacy query. Mirrors
    /// [`Self::find_pypi_wheels_without_kind`]'s shape: the SQL adapter's
    /// `path LIKE '%.whl'` becomes a match on the domain manifest role prefix, and
    /// the media-type / index-exclusion join has no mock-side equivalent
    /// (this mock has no `artifact_metadata` table) — tests that need to
    /// model an index-shaped row simply do not insert it as a candidate
    /// via [`Self::set_oci_image_manifests_without_kind_filter`].
    fn find_oci_image_manifests_without_kind(
        &self,
        kind: &str,
        limit: u32,
        after: Option<Uuid>,
        skip_marker_kind: Option<&str>,
    ) -> BoxFut<'_, DomainResult<Vec<Artifact>>> {
        self.oci_calls.lock().unwrap().push(CandidacyCall {
            kind: kind.to_string(),
            limit,
            after,
            skip_marker_kind: skip_marker_kind.map(str::to_owned),
        });
        let filter = self
            .oci_image_manifests_without_kind_filter
            .lock()
            .unwrap()
            .clone();
        let mut items: Vec<Artifact> = self
            .artifacts
            .lock()
            .unwrap()
            .values()
            .filter(|a| {
                a.path.starts_with(hort_domain::oci::OCI_MANIFEST_PATH_PREFIX)
                    && match &filter {
                        None => true,
                        Some(allowed) => allowed.contains(&a.id),
                    }
                    // Keyset cursor — mirrors the adapter's `id > $after`.
                    && after.is_none_or(|cursor| a.id > cursor)
            })
            .map(Self::projected)
            .collect();
        items.sort_by_key(|a| a.id);
        items.truncate(limit as usize);
        Box::pin(async move { Ok(items) })
    }
}

// ---------------------------------------------------------------------------
// MockArtifactMetadataRepository
// ---------------------------------------------------------------------------

/// Map-backed mock for the read-only [`ArtifactMetadataRepository`] port.
///
/// Handler tests in the `hort-http-<format>` crates use this via the
/// `test-support` feature on the `hort-app` dev-dependency. Seed with
/// [`insert`](Self::insert) before
/// exercising a handler that calls `list_by_artifact_ids` (e.g. the PyPI
/// simple project index).
pub struct MockArtifactMetadataRepository {
    entries: Mutex<HashMap<Uuid, ArtifactMetadata>>,
}

impl MockArtifactMetadataRepository {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Seed a metadata row keyed by `artifact_id`.
    pub fn insert(&self, metadata: ArtifactMetadata) {
        self.entries
            .lock()
            .unwrap()
            .insert(metadata.artifact_id, metadata);
    }
}

impl ArtifactMetadataRepository for MockArtifactMetadataRepository {
    fn find_by_artifact_id(
        &self,
        artifact_id: Uuid,
    ) -> BoxFut<'_, DomainResult<Option<ArtifactMetadata>>> {
        let result = self.entries.lock().unwrap().get(&artifact_id).cloned();
        Box::pin(async move { Ok(result) })
    }

    fn list_by_artifact_ids(
        &self,
        ids: &[Uuid],
    ) -> BoxFut<'_, DomainResult<HashMap<Uuid, ArtifactMetadata>>> {
        let entries = self.entries.lock().unwrap();
        let mut result: HashMap<Uuid, ArtifactMetadata> = HashMap::new();
        for id in ids {
            if let Some(m) = entries.get(id) {
                result.insert(*id, m.clone());
            }
        }
        Box::pin(async move { Ok(result) })
    }
}

// ---------------------------------------------------------------------------
// MockPolicyProjectionRepository
// ---------------------------------------------------------------------------

/// Map-backed mock for the [`PolicyProjectionRepository`] port.
///
/// Use case tests for `PolicyUseCase`, `ApplyConfigUseCase`, and the
/// scan-result rewire seed projections + exclusions through this
/// mock. Failure-injection hooks (`fail_next_*`) cover the strict-atomic
/// abort paths exercised by gitops apply tests.
///
/// Lifted to the shared module — previously each test
/// module rolled its own private duplicate. The two pre-existing private
/// copies (`policy_use_case::tests::MockPolicyProjections`,
/// `apply_config_use_case::tests::MockPolicyProjections`) are kept by the
/// caller test modules where the API surface is wider; new callers reuse
/// this shared mock.
pub struct MockPolicyProjectionRepository {
    by_id: Mutex<HashMap<Uuid, ScanPolicyProjection>>,
    by_name: Mutex<HashMap<String, ScanPolicyProjection>>,
    upserts: Mutex<Vec<ScanPolicyProjection>>,
    next_upsert_error: Mutex<Option<DomainError>>,
    exclusions: Mutex<HashMap<Uuid, Vec<ExclusionProjection>>>,
    exclusion_upserts: Mutex<Vec<ExclusionProjection>>,
    exclusion_deletes: Mutex<Vec<Uuid>>,
    next_upsert_exclusion_error: Mutex<Option<DomainError>>,
    next_delete_exclusion_error: Mutex<Option<DomainError>>,
    next_list_exclusions_error: Mutex<Option<DomainError>>,
    /// Failure-injection for `list_active`. Arms once, clears after
    /// the first call — follows the same one-shot pattern as the other
    /// `fail_next_*` hooks in this mock. Used by coverage
    /// tests that must exercise the policy-resolution-error degraded
    /// path inside `scanner_label_for_failed`.
    next_list_active_error: Mutex<Option<DomainError>>,
    /// Total `list_active` invocations, including failed ones. Lets
    /// tests pin a "zero policy-port I/O on this path" claim (issue
    /// #76 item 2/2: `ArtifactUseCase::hydrate_quarantine_deadline`
    /// must never call `list_active` for a non-`Quarantined` or
    /// anchor-less artifact).
    list_active_calls: AtomicUsize,
}

impl MockPolicyProjectionRepository {
    pub fn new() -> Self {
        Self {
            by_id: Mutex::new(HashMap::new()),
            by_name: Mutex::new(HashMap::new()),
            upserts: Mutex::new(Vec::new()),
            next_upsert_error: Mutex::new(None),
            exclusions: Mutex::new(HashMap::new()),
            exclusion_upserts: Mutex::new(Vec::new()),
            exclusion_deletes: Mutex::new(Vec::new()),
            next_upsert_exclusion_error: Mutex::new(None),
            next_delete_exclusion_error: Mutex::new(None),
            next_list_exclusions_error: Mutex::new(None),
            next_list_active_error: Mutex::new(None),
            list_active_calls: AtomicUsize::new(0),
        }
    }

    /// Total `list_active` invocations so far (including failed ones).
    pub fn list_active_call_count(&self) -> usize {
        self.list_active_calls.load(Ordering::SeqCst)
    }

    /// Seed an active projection. Mirrors a successful prior `upsert`.
    pub fn insert(&self, projection: ScanPolicyProjection) {
        self.by_id
            .lock()
            .unwrap()
            .insert(projection.policy_id, projection.clone());
        self.by_name
            .lock()
            .unwrap()
            .insert(projection.name.clone(), projection);
    }

    /// Seed an exclusion against its `policy_id`. Mirrors a successful
    /// prior `upsert_exclusion`.
    pub fn insert_exclusion(&self, exclusion: ExclusionProjection) {
        self.exclusions
            .lock()
            .unwrap()
            .entry(exclusion.policy_id)
            .or_default()
            .push(exclusion);
    }

    pub fn upserts(&self) -> Vec<ScanPolicyProjection> {
        self.upserts.lock().unwrap().clone()
    }

    pub fn exclusion_upserts(&self) -> Vec<ExclusionProjection> {
        self.exclusion_upserts.lock().unwrap().clone()
    }

    pub fn exclusion_deletes(&self) -> Vec<Uuid> {
        self.exclusion_deletes.lock().unwrap().clone()
    }

    pub fn fail_next_upsert(&self, e: DomainError) {
        *self.next_upsert_error.lock().unwrap() = Some(e);
    }

    pub fn fail_next_upsert_exclusion(&self, e: DomainError) {
        *self.next_upsert_exclusion_error.lock().unwrap() = Some(e);
    }

    pub fn fail_next_delete_exclusion(&self, e: DomainError) {
        *self.next_delete_exclusion_error.lock().unwrap() = Some(e);
    }

    pub fn fail_next_list_exclusions(&self, e: DomainError) {
        *self.next_list_exclusions_error.lock().unwrap() = Some(e);
    }

    /// Arms a one-shot error for the next `list_active` call.
    /// Mirrors the pattern of the other `fail_next_*` hooks. Used by
    /// `scanner_label_for_failed` degraded-path coverage tests.
    pub fn fail_next_list_active(&self, e: DomainError) {
        *self.next_list_active_error.lock().unwrap() = Some(e);
    }
}

impl PolicyProjectionRepository for MockPolicyProjectionRepository {
    fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<Option<ScanPolicyProjection>>> {
        let res = self.by_id.lock().unwrap().get(&id).cloned();
        Box::pin(async move { Ok(res) })
    }

    fn find_by_name(
        &self,
        name: &str,
    ) -> BoxFuture<'_, DomainResult<Option<ScanPolicyProjection>>> {
        // Mirror the production adapter contract: `find_by_name` returns
        // active rows only (the partial-active-name index intent on
        // `policy_projections`).
        let res = self
            .by_name
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .filter(|p| !p.archived);
        Box::pin(async move { Ok(res) })
    }

    fn find_by_name_including_archived(
        &self,
        name: &str,
    ) -> BoxFuture<'_, DomainResult<Option<ScanPolicyProjection>>> {
        let res = self.by_name.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(res) })
    }

    fn list_active(&self) -> BoxFuture<'_, DomainResult<Vec<ScanPolicyProjection>>> {
        self.list_active_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = self.next_list_active_error.lock().unwrap().take() {
            return Box::pin(async move { Err(e) });
        }
        // Honour the port's ordering contract (ascending `(created_at,
        // policy_id)`) rather than the backing `HashMap`'s unspecified
        // iteration order — callers that rely on the contract (e.g. the
        // defense-in-depth "earliest wins" fallback in
        // `resolve_active_policy_for_repo`) get the same behaviour
        // against this mock as against the real adapter.
        let mut res: Vec<_> = self
            .by_id
            .lock()
            .unwrap()
            .values()
            .filter(|p| !p.archived)
            .cloned()
            .collect();
        res.sort_by_key(|p| (p.created_at, p.policy_id));
        Box::pin(async move { Ok(res) })
    }

    fn list_exclusions_for_policy(
        &self,
        policy_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Vec<ExclusionProjection>>> {
        if let Some(e) = self.next_list_exclusions_error.lock().unwrap().take() {
            return Box::pin(async move { Err(e) });
        }
        let res = self
            .exclusions
            .lock()
            .unwrap()
            .get(&policy_id)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(res) })
    }

    fn upsert(&self, projection: &ScanPolicyProjection) -> BoxFuture<'_, DomainResult<()>> {
        if let Some(e) = self.next_upsert_error.lock().unwrap().take() {
            return Box::pin(async move { Err(e) });
        }
        self.by_id
            .lock()
            .unwrap()
            .insert(projection.policy_id, projection.clone());
        self.by_name
            .lock()
            .unwrap()
            .insert(projection.name.clone(), projection.clone());
        self.upserts.lock().unwrap().push(projection.clone());
        Box::pin(async move { Ok(()) })
    }

    fn upsert_exclusion(&self, exclusion: &ExclusionProjection) -> BoxFuture<'_, DomainResult<()>> {
        if let Some(e) = self.next_upsert_exclusion_error.lock().unwrap().take() {
            return Box::pin(async move { Err(e) });
        }
        self.exclusions
            .lock()
            .unwrap()
            .entry(exclusion.policy_id)
            .or_default()
            .push(exclusion.clone());
        self.exclusion_upserts
            .lock()
            .unwrap()
            .push(exclusion.clone());
        Box::pin(async move { Ok(()) })
    }

    fn delete_exclusion(&self, exclusion_id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        if let Some(e) = self.next_delete_exclusion_error.lock().unwrap().take() {
            return Box::pin(async move { Err(e) });
        }
        for bucket in self.exclusions.lock().unwrap().values_mut() {
            bucket.retain(|e| e.exclusion_id != exclusion_id);
        }
        self.exclusion_deletes.lock().unwrap().push(exclusion_id);
        Box::pin(async move { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// MockCurationQueueRepository
// ---------------------------------------------------------------------------

/// Recording [`CurationQueueRepository`] for application-layer tests.
///
/// Returns whatever [`Self::set_entries`] seeded (empty by default) and
/// records every [`CurationQueueFilter`] it was asked for, so a test can
/// assert the caller narrowed the listing the way it claims to. The
/// hort-http-core harness has its own mock of the same port; the two
/// serve different layers and are deliberately not shared.
pub struct MockCurationQueueRepository {
    entries: Mutex<Vec<CurationQueueEntry>>,
    recorded: Mutex<Vec<CurationQueueFilter>>,
    next_error: Mutex<Option<DomainError>>,
}

impl MockCurationQueueRepository {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            recorded: Mutex::new(Vec::new()),
            next_error: Mutex::new(None),
        }
    }

    /// Replace what `list_queue` returns. The mock applies **no**
    /// filtering — the seeded rows are returned verbatim so a test can
    /// feed the caller rows its own filter would never have produced and
    /// prove the decision is not leaning on the listing.
    pub fn set_entries(&self, entries: Vec<CurationQueueEntry>) {
        *self.entries.lock().unwrap() = entries;
    }

    /// One-shot failure injection on `list_queue`. Consumed on fire.
    pub fn fail_next_list(&self, e: DomainError) {
        *self.next_error.lock().unwrap() = Some(e);
    }

    pub fn recorded_filters(&self) -> Vec<CurationQueueFilter> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Default for MockCurationQueueRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl CurationQueueRepository for MockCurationQueueRepository {
    fn list_queue<'a>(
        &'a self,
        filter: CurationQueueFilter,
    ) -> BoxFuture<'a, DomainResult<Vec<CurationQueueEntry>>> {
        self.recorded.lock().unwrap().push(filter);
        if let Some(e) = self.next_error.lock().unwrap().take() {
            return Box::pin(async move { Err(e) });
        }
        let entries = self.entries.lock().unwrap().clone();
        Box::pin(async move { Ok(entries) })
    }
}

/// Build a [`CurationQueueEntry`] for `artifact` — only the fields the
/// repair surface reads (identity + the operator-recognisable name) are
/// meaningful; the scan-findings and deadline columns are the listing's
/// concern, not this caller's.
///
/// `checksum_sha256` comes off the artifact rather than being invented,
/// because it is the one column the adapter cannot produce a row without;
/// `tags` is empty, which is the listing's answer for bytes nothing points
/// at and is never read by a decision anyway.
pub fn queue_entry_for(artifact: &Artifact, repository_key: &str) -> CurationQueueEntry {
    CurationQueueEntry {
        artifact_id: artifact.id,
        repository_id: artifact.repository_id,
        repository_key: repository_key.to_string(),
        format: RepositoryFormat::Oci,
        package_name: artifact.name.clone(),
        version: artifact.version.clone(),
        path: artifact.path.clone(),
        checksum_sha256: artifact.sha256_checksum.as_ref().to_string(),
        tags: Vec::new(),
        quarantine_status: artifact.quarantine_status,
        quarantine_window_start: artifact.quarantine_window_start,
        quarantine_deadline: None,
        finding_count: None,
        max_severity: None,
        rejection_reason_kind: None,
    }
}

// ---------------------------------------------------------------------------
// MockCurationRuleRepository
// ---------------------------------------------------------------------------

/// In-memory [`CurationRuleRepository`] for ingest-gate tests.
///
/// Defaults to empty: `list_for_repo` returns `Vec::new()` so the
/// curation gate falls through to `Allow` without any seeding. Tests that
/// exercise `Block` / `Warn` paths seed via [`Self::set_rules_for_repo`].
/// Mutations are stored against `repository_id`, mirroring the
/// `repository_curation_rules` junction's per-repo set semantics.
///
/// The mock implements every port method but only the read path
/// (`list_for_repo`, `find_by_id`, `find_by_name`) has non-trivial
/// behaviour — the apply-pipeline writers (`save_managed`,
/// `delete_managed`, `set_curation_rules_for_repository`) are no-ops
/// because the curation gate doesn't exercise them. The dedicated
/// `apply_config_use_case::tests::MockCurationRuleRepo` private mock
/// covers those paths.
pub struct MockCurationRuleRepository {
    by_repo: Mutex<HashMap<Uuid, Vec<CurationRule>>>,
    by_id: Mutex<HashMap<Uuid, CurationRule>>,
    /// Reverse-index for `list_repos_for_rule`.
    /// Mirrors the `repository_curation_rules` junction's reverse view —
    /// when a test calls [`Self::set_rules_for_repo`] the entries are
    /// added automatically; an explicit [`Self::link_rule_to_repo`]
    /// helper exists for tests that want the reverse-index without also
    /// populating `by_repo`.
    by_rule: Mutex<HashMap<Uuid, Vec<Uuid>>>,
    next_list_for_repo_error: Mutex<Option<DomainError>>,
}

impl MockCurationRuleRepository {
    pub fn new() -> Self {
        Self {
            by_repo: Mutex::new(HashMap::new()),
            by_id: Mutex::new(HashMap::new()),
            by_rule: Mutex::new(HashMap::new()),
            next_list_for_repo_error: Mutex::new(None),
        }
    }

    /// Replace the rule set linked to `repository_id`. Order is preserved
    /// — tests asserting first-match-wins must seed in declaration order.
    /// The reverse-index `by_rule` is updated atomically so a subsequent
    /// `list_repos_for_rule(rule_id)` call returns this `repository_id`.
    pub fn set_rules_for_repo(&self, repository_id: Uuid, rules: Vec<CurationRule>) {
        // Update the rule-by-id store and reverse-index for the new set.
        for rule in &rules {
            self.by_id.lock().unwrap().insert(rule.id, rule.clone());
            let mut by_rule = self.by_rule.lock().unwrap();
            let entry = by_rule.entry(rule.id).or_default();
            if !entry.contains(&repository_id) {
                entry.push(repository_id);
            }
        }
        // Purge reverse-index entries that pointed to this repo from
        // rules NOT in the new set — `set_rules_for_repo` is a replace.
        let new_rule_ids: std::collections::HashSet<Uuid> = rules.iter().map(|r| r.id).collect();
        {
            let mut by_rule = self.by_rule.lock().unwrap();
            for (rid, repos) in by_rule.iter_mut() {
                if !new_rule_ids.contains(rid) {
                    repos.retain(|r| *r != repository_id);
                }
            }
        }

        self.by_repo.lock().unwrap().insert(repository_id, rules);
    }

    /// Reverse-index seed helper. Adds a `(rule_id → repository_id)`
    /// edge without modifying `by_repo`. Useful for tests that drive
    /// `list_repos_for_rule` directly without the full
    /// `set_rules_for_repo` plumbing — typically the apply-pipeline
    /// retroactive-evaluation tests where the rule is freshly created
    /// inside the apply.
    pub fn link_rule_to_repo(&self, rule_id: Uuid, repository_id: Uuid) {
        let mut by_rule = self.by_rule.lock().unwrap();
        let entry = by_rule.entry(rule_id).or_default();
        if !entry.contains(&repository_id) {
            entry.push(repository_id);
        }
    }

    /// One-shot failure injection on `list_for_repo`. Consumed on the
    /// next call. Used to assert the ingest gate propagates lookup
    /// failures rather than silently allowing.
    pub fn fail_next_list_for_repo(&self, e: DomainError) {
        *self.next_list_for_repo_error.lock().unwrap() = Some(e);
    }
}

impl CurationRuleRepository for MockCurationRuleRepository {
    fn find_by_name(&self, name: &str) -> BoxFuture<'_, DomainResult<Option<CurationRule>>> {
        let n = name.to_string();
        let r = self
            .by_id
            .lock()
            .unwrap()
            .values()
            .find(|r| r.name == n)
            .cloned();
        Box::pin(async move { Ok(r) })
    }

    fn find_by_id(&self, id: Uuid) -> BoxFuture<'_, DomainResult<Option<CurationRule>>> {
        let r = self.by_id.lock().unwrap().get(&id).cloned();
        Box::pin(async move { Ok(r) })
    }

    fn list_for_repo(&self, repository_id: Uuid) -> BoxFuture<'_, DomainResult<Vec<CurationRule>>> {
        if let Some(err) = self.next_list_for_repo_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let rules = self
            .by_repo
            .lock()
            .unwrap()
            .get(&repository_id)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(rules) })
    }

    fn list_managed_by_gitops(&self) -> BoxFuture<'_, DomainResult<Vec<CurationRule>>> {
        let v = self.by_id.lock().unwrap().values().cloned().collect();
        Box::pin(async move { Ok(v) })
    }

    fn save_managed(&self, _rule: &CurationRule) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn delete_managed(&self, _name: &str) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn set_curation_rules_for_repository(
        &self,
        _repository_id: Uuid,
        _rule_ids: &[Uuid],
    ) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn list_repos_for_rule(&self, rule_id: Uuid) -> BoxFuture<'_, DomainResult<Vec<Uuid>>> {
        let v = self
            .by_rule
            .lock()
            .unwrap()
            .get(&rule_id)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(v) })
    }
}

// ---------------------------------------------------------------------------
// MockRepositoryRepository
// ---------------------------------------------------------------------------

pub struct MockRepositoryRepository {
    repositories: Mutex<HashMap<Uuid, Repository>>,
    /// One-shot failure injection for `find_by_key`. Consumed on the
    /// next call. Used by OCI handler tests to simulate pool
    /// exhaustion / transient SQL failures so we can verify the
    /// handler emits 500 INTERNAL instead of collapsing to 404.
    next_find_by_key_error: Mutex<Option<DomainError>>,
    /// Virtual-member edges per virtual repo.
    /// Stored as a flat `HashMap<virtual_id, Vec<member_id>>` because
    /// the apply use case only needs whole-membership-set semantics
    /// (compute the diff between declared and current).
    virtual_members: Mutex<HashMap<Uuid, Vec<Uuid>>>,
    /// Call ordering is also asserted by tests — the in-mock counters let
    /// tests confirm "save_managed was called before
    /// add_virtual_member" without needing a separate spy crate.
    /// `Mutex<Vec<...>>` records every event in order.
    pub call_log: Mutex<Vec<MockCall>>,
    /// One-shot failure injection for `save_managed`. Used to
    /// verify strict-atomic abort: if the second managed write
    /// fails, the first one is NOT rolled back (no rollback in v1)
    /// but the use case still returns Err.
    next_save_managed_error: Mutex<Option<DomainError>>,
    /// One-shot failure injection for `find_by_id` (infra-error paths).
    next_find_by_id_error: Mutex<Option<DomainError>>,
    /// One-shot failure injection for `get_virtual_members`.
    next_get_virtual_members_error: Mutex<Option<DomainError>>,
    /// Artifact rows per repository, live and soft-deleted alike — what
    /// `count_artifact_rows` answers, and what `delete` / `delete_managed`
    /// refuse on with `RepositoryNotEmpty`, as the adapter does. A double
    /// that deleted a populated repository would accept a write production
    /// refuses.
    artifact_rows: Mutex<HashMap<Uuid, u64>>,
}

/// One entry in `MockRepositoryRepository::call_log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockCall {
    Save(Uuid),
    Delete(Uuid),
    SaveManaged(Uuid, [u8; 32]),
    DeleteManaged(Uuid),
    AddMember(Uuid, Uuid),
    RemoveMember(Uuid, Uuid),
    ReplaceMembers(Uuid, Vec<Uuid>),
}

impl MockRepositoryRepository {
    pub fn new() -> Self {
        Self {
            repositories: Mutex::new(HashMap::new()),
            next_find_by_key_error: Mutex::new(None),
            virtual_members: Mutex::new(HashMap::new()),
            call_log: Mutex::new(Vec::new()),
            next_save_managed_error: Mutex::new(None),
            next_find_by_id_error: Mutex::new(None),
            next_get_virtual_members_error: Mutex::new(None),
            artifact_rows: Mutex::new(HashMap::new()),
        }
    }

    /// Record that `repo_id` holds `rows` artifact rows (live or
    /// soft-deleted — the port does not distinguish).
    pub fn seed_artifact_rows(&self, repo_id: Uuid, rows: u64) {
        self.artifact_rows.lock().unwrap().insert(repo_id, rows);
    }

    fn artifact_rows_of(&self, repo_id: Uuid) -> u64 {
        self.artifact_rows
            .lock()
            .unwrap()
            .get(&repo_id)
            .copied()
            .unwrap_or(0)
    }

    /// `Err(RepositoryNotEmpty)` when `id` still holds artifact rows —
    /// the refusal both delete methods share with the adapter.
    fn refuse_populated(&self, id: Uuid) -> DomainResult<()> {
        let artifact_rows = self.artifact_rows_of(id);
        if artifact_rows == 0 {
            return Ok(());
        }
        let name = self
            .repositories
            .lock()
            .unwrap()
            .get(&id)
            .map(|r| r.key.clone())
            .unwrap_or_default();
        Err(DomainError::RepositoryNotEmpty {
            name,
            artifact_rows,
        })
    }

    pub fn insert(&self, repo: Repository) {
        self.repositories.lock().unwrap().insert(repo.id, repo);
    }

    /// Seed a single failure — the next `find_by_key` call returns
    /// `Err(err)`. Cleared after the call. `err` should be a
    /// non-`NotFound` variant (e.g. `Invariant`, `Conflict`) to
    /// simulate infrastructure errors; `NotFound` is what a plain
    /// missing key produces anyway.
    pub fn fail_next_find_by_key(&self, err: DomainError) {
        *self.next_find_by_key_error.lock().unwrap() = Some(err);
    }

    /// Seed a single failure for the next `find_by_id` call (consumed once).
    pub fn fail_next_find_by_id(&self, err: DomainError) {
        *self.next_find_by_id_error.lock().unwrap() = Some(err);
    }

    /// Seed a single failure for the next `get_virtual_members` call.
    pub fn fail_next_get_virtual_members(&self, err: DomainError) {
        *self.next_get_virtual_members_error.lock().unwrap() = Some(err);
    }

    /// Seed a managed virtual-member edge. Used by tests that
    /// start from a non-empty membership set.
    pub fn seed_virtual_member(&self, virtual_id: Uuid, member_id: Uuid) {
        self.virtual_members
            .lock()
            .unwrap()
            .entry(virtual_id)
            .or_default()
            .push(member_id);
    }

    /// Snapshot the call log in order. Tests use this to assert call
    /// order ("save_managed before add_virtual_member") and to count
    /// specific operations.
    pub fn calls(&self) -> Vec<MockCall> {
        self.call_log.lock().unwrap().clone()
    }

    /// Inject a one-shot failure on the next `save_managed` call.
    /// Cleared on consumption.
    pub fn fail_next_save_managed(&self, err: DomainError) {
        *self.next_save_managed_error.lock().unwrap() = Some(err);
    }
}

impl RepositoryRepository for MockRepositoryRepository {
    fn find_by_id(&self, id: Uuid) -> BoxFut<'_, DomainResult<Repository>> {
        if let Some(err) = self.next_find_by_id_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let result = self
            .repositories
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                entity: "Repository",
                id: id.to_string(),
            });
        Box::pin(async move { result })
    }

    fn find_by_key(&self, key: &str) -> BoxFut<'_, DomainResult<Repository>> {
        if let Some(err) = self.next_find_by_key_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let result = self
            .repositories
            .lock()
            .unwrap()
            .values()
            .find(|r| r.key == key)
            .cloned()
            .ok_or_else(|| DomainError::NotFound {
                entity: "Repository",
                id: key.to_string(),
            });
        Box::pin(async move { result })
    }

    fn list(
        &self,
        page: PageRequest,
        search: Option<&str>,
    ) -> BoxFut<'_, DomainResult<Page<Repository>>> {
        // The OCI global-catalog handler enumerates all repositories via
        // this method and filters by visibility downstream. Returning an
        // empty page silently hid every repo from the catalog output, which
        // was fine while no test depended on `list`. Implement the same
        // shape as the Postgres adapter: substring match on `key`,
        // alphabetical by `key`, `offset`/`limit` paginated.
        let search = search.unwrap_or("").to_string();
        let all = self.repositories.lock().unwrap();
        let mut filtered: Vec<Repository> = all
            .values()
            .filter(|r| search.is_empty() || r.key.contains(&search))
            .cloned()
            .collect();
        filtered.sort_by(|a, b| a.key.cmp(&b.key));
        let total = filtered.len() as u64;
        let start = (page.offset as usize).min(filtered.len());
        let end = (start + page.limit as usize).min(filtered.len());
        let items = filtered[start..end].to_vec();
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn save(&self, repository: &Repository) -> BoxFut<'_, DomainResult<()>> {
        // Tests assert the public CRUD path is NOT touched by the apply
        // pipeline. Recording the call lets a test confirm "save was never
        // called during apply" rather than relying on state-equality, which
        // can pass for the wrong reason.
        self.call_log
            .lock()
            .unwrap()
            .push(MockCall::Save(repository.id));
        self.repositories
            .lock()
            .unwrap()
            .insert(repository.id, repository.clone());
        Box::pin(async { Ok(()) })
    }

    fn delete(&self, id: Uuid) -> BoxFut<'_, DomainResult<()>> {
        self.call_log.lock().unwrap().push(MockCall::Delete(id));
        if let Err(err) = self.refuse_populated(id) {
            return Box::pin(async move { Err(err) });
        }
        self.repositories.lock().unwrap().remove(&id);
        Box::pin(async { Ok(()) })
    }

    fn get_virtual_members(
        &self,
        virtual_repo_id: Uuid,
    ) -> BoxFut<'_, DomainResult<Vec<Repository>>> {
        if let Some(err) = self.next_get_virtual_members_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let edges = self
            .virtual_members
            .lock()
            .unwrap()
            .get(&virtual_repo_id)
            .cloned()
            .unwrap_or_default();
        let repos = self.repositories.lock().unwrap();
        let members: Vec<Repository> = edges
            .into_iter()
            .filter_map(|id| repos.get(&id).cloned())
            .collect();
        Box::pin(async move { Ok(members) })
    }

    fn add_virtual_member(
        &self,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
    ) -> BoxFut<'_, DomainResult<()>> {
        self.call_log
            .lock()
            .unwrap()
            .push(MockCall::AddMember(virtual_repo_id, member_repo_id));
        self.virtual_members
            .lock()
            .unwrap()
            .entry(virtual_repo_id)
            .or_default()
            .push(member_repo_id);
        Box::pin(async { Ok(()) })
    }

    fn remove_virtual_member(
        &self,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
    ) -> BoxFut<'_, DomainResult<()>> {
        self.call_log
            .lock()
            .unwrap()
            .push(MockCall::RemoveMember(virtual_repo_id, member_repo_id));
        if let Some(members) = self
            .virtual_members
            .lock()
            .unwrap()
            .get_mut(&virtual_repo_id)
        {
            members.retain(|id| *id != member_repo_id);
        }
        Box::pin(async { Ok(()) })
    }

    fn replace_virtual_members(
        &self,
        virtual_repo_id: Uuid,
        ordered_member_ids: &[Uuid],
    ) -> BoxFut<'_, DomainResult<()>> {
        // Atomic from a reader's perspective: the whole set is swapped in one
        // locked section (mirrors the adapter's single transaction).
        let ids = ordered_member_ids.to_vec();
        self.call_log
            .lock()
            .unwrap()
            .push(MockCall::ReplaceMembers(virtual_repo_id, ids.clone()));
        self.virtual_members
            .lock()
            .unwrap()
            .insert(virtual_repo_id, ids);
        Box::pin(async { Ok(()) })
    }

    fn get_storage_usage(&self, _repo_id: Uuid) -> BoxFut<'_, DomainResult<u64>> {
        Box::pin(async { Ok(0) })
    }

    fn count_artifact_rows(&self, repo_id: Uuid) -> BoxFut<'_, DomainResult<u64>> {
        let rows = self.artifact_rows_of(repo_id);
        Box::pin(async move { Ok(rows) })
    }

    fn save_managed(
        &self,
        repository: &Repository,
        digest: &[u8; 32],
    ) -> BoxFut<'_, DomainResult<()>> {
        if let Some(err) = self.next_save_managed_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        self.call_log
            .lock()
            .unwrap()
            .push(MockCall::SaveManaged(repository.id, *digest));
        let mut stored = repository.clone();
        stored.managed_by = hort_domain::entities::managed_by::ManagedBy::GitOps;
        stored.managed_by_digest = Some(*digest);
        self.repositories.lock().unwrap().insert(stored.id, stored);
        Box::pin(async { Ok(()) })
    }

    fn delete_managed(&self, id: Uuid) -> BoxFut<'_, DomainResult<()>> {
        self.call_log
            .lock()
            .unwrap()
            .push(MockCall::DeleteManaged(id));
        if let Err(err) = self.refuse_populated(id) {
            return Box::pin(async move { Err(err) });
        }
        // Defence-in-depth check on the mock too: only delete a row
        // whose managed_by is GitOps. Otherwise NotFound (matches the
        // Postgres adapter's WHERE-clause behaviour).
        let mut repos = self.repositories.lock().unwrap();
        let removed = repos
            .get(&id)
            .map(|r| r.managed_by == hort_domain::entities::managed_by::ManagedBy::GitOps)
            .unwrap_or(false);
        if removed {
            repos.remove(&id);
            Box::pin(async { Ok(()) })
        } else {
            Box::pin(async move {
                Err(DomainError::NotFound {
                    entity: "Repository",
                    id: id.to_string(),
                })
            })
        }
    }
}

// ---------------------------------------------------------------------------
// MockUserRepository
// ---------------------------------------------------------------------------

pub struct MockUserRepository {
    users: Mutex<HashMap<Uuid, User>>,
}

impl MockUserRepository {
    pub fn new() -> Self {
        Self {
            users: Mutex::new(HashMap::new()),
        }
    }

    pub fn insert(&self, user: User) {
        self.users.lock().unwrap().insert(user.id, user);
    }
}

impl UserRepository for MockUserRepository {
    fn find_by_id(&self, id: Uuid) -> BoxFut<'_, DomainResult<User>> {
        let result =
            self.users
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .ok_or_else(|| DomainError::NotFound {
                    entity: "User",
                    id: id.to_string(),
                });
        Box::pin(async move { result })
    }

    fn find_by_username(&self, username: &str) -> BoxFut<'_, DomainResult<Option<User>>> {
        let result = self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| u.username == username)
            .cloned();
        Box::pin(async move { Ok(result) })
    }

    fn find_by_email(&self, email: &str) -> BoxFut<'_, DomainResult<Option<User>>> {
        let result = self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| u.email == email)
            .cloned();
        Box::pin(async move { Ok(result) })
    }

    fn list(&self, page: PageRequest) -> BoxFut<'_, DomainResult<Page<User>>> {
        let all = self.users.lock().unwrap();
        let mut items: Vec<User> = all.values().cloned().collect();
        items.sort_by(|a, b| a.username.cmp(&b.username));
        let total = items.len() as u64;
        let items = items
            .into_iter()
            .skip(page.offset as usize)
            .take(page.limit as usize)
            .collect();
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn save(&self, user: &User) -> BoxFut<'_, DomainResult<()>> {
        self.users.lock().unwrap().insert(user.id, user.clone());
        Box::pin(async { Ok(()) })
    }

    fn delete(&self, id: Uuid) -> BoxFut<'_, DomainResult<()>> {
        let existed = self.users.lock().unwrap().remove(&id).is_some();
        Box::pin(async move {
            if existed {
                Ok(())
            } else {
                Err(DomainError::NotFound {
                    entity: "User",
                    id: id.to_string(),
                })
            }
        })
    }

    fn find_by_external_id(
        &self,
        auth_provider: AuthProvider,
        external_id: &str,
    ) -> BoxFut<'_, DomainResult<Option<User>>> {
        let result = self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| {
                u.auth_provider == auth_provider && u.external_id.as_deref() == Some(external_id)
            })
            .cloned();
        Box::pin(async move { Ok(result) })
    }

    fn upsert_on_login(&self, user: &User) -> BoxFut<'_, DomainResult<User>> {
        let mut users = self.users.lock().unwrap();
        // Match on (auth_provider, external_id); losing racers see the
        // committed row.
        let existing_id = users
            .values()
            .find(|u| u.auth_provider == user.auth_provider && u.external_id == user.external_id)
            .map(|u| u.id);
        let resolved = match existing_id {
            Some(existing_id) => {
                // Refresh mutable fields; preserve the existing row id.
                let refreshed = User {
                    id: existing_id,
                    username: user.username.clone(),
                    email: user.email.clone(),
                    display_name: user.display_name.clone(),
                    is_admin: user.is_admin,
                    last_login_at: user.last_login_at,
                    updated_at: user.updated_at,
                    ..users.get(&existing_id).cloned().expect("id lookup")
                };
                users.insert(existing_id, refreshed.clone());
                refreshed
            }
            None => {
                users.insert(user.id, user.clone());
                user.clone()
            }
        };
        Box::pin(async move { Ok(resolved) })
    }
}

// ---------------------------------------------------------------------------
// MockPermissionGrantRepository
// ---------------------------------------------------------------------------

/// In-memory [`PermissionGrantRepository`] for use-case and inbound-HTTP
/// handler tests. `list_all` returns the seeded set;
/// `list_managed_by_gitops` is a no-op because the
/// effective-permissions read path never touches it. The port carries
/// no write method — the gitops reconcile is
/// `AuthorityLifecyclePort::commit_permission_grants`.
pub struct MockPermissionGrantRepository {
    grants: Mutex<Vec<hort_domain::entities::rbac::PermissionGrant>>,
}

impl Default for MockPermissionGrantRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl MockPermissionGrantRepository {
    pub fn new() -> Self {
        Self {
            grants: Mutex::new(Vec::new()),
        }
    }

    /// Replace the full grant set returned by `list_all`.
    pub fn seed(&self, grants: Vec<hort_domain::entities::rbac::PermissionGrant>) {
        *self.grants.lock().unwrap() = grants;
    }
}

impl hort_domain::ports::permission_grant_repository::PermissionGrantRepository
    for MockPermissionGrantRepository
{
    fn list_all(
        &self,
    ) -> BoxFut<'_, DomainResult<Vec<hort_domain::entities::rbac::PermissionGrant>>> {
        let rows = self.grants.lock().unwrap().clone();
        Box::pin(async move { Ok(rows) })
    }

    fn list_managed_by_gitops(
        &self,
    ) -> BoxFut<'_, DomainResult<Vec<hort_domain::entities::rbac::PermissionGrant>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

// ---------------------------------------------------------------------------
// MockClaimMappingRepository
// ---------------------------------------------------------------------------

/// In-memory [`ClaimMappingRepository`](hort_domain::ports::claim_mapping_repository::ClaimMappingRepository)
/// for use-case and inbound-HTTP handler tests. `list_all` returns the
/// seeded set; `list_managed_by_gitops` is a no-op because the what-if
/// resolver read path (`RbacResolveUseCase`) only calls `list_all`. The
/// port carries no write method — the gitops reconcile is
/// `AuthorityLifecyclePort::commit_claim_mappings`.
pub struct MockClaimMappingRepository {
    mappings: Mutex<Vec<hort_domain::entities::rbac::ClaimMapping>>,
}

impl Default for MockClaimMappingRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl MockClaimMappingRepository {
    pub fn new() -> Self {
        Self {
            mappings: Mutex::new(Vec::new()),
        }
    }

    /// Replace the full mapping set returned by `list_all`.
    pub fn seed(&self, mappings: Vec<hort_domain::entities::rbac::ClaimMapping>) {
        *self.mappings.lock().unwrap() = mappings;
    }
}

impl hort_domain::ports::claim_mapping_repository::ClaimMappingRepository
    for MockClaimMappingRepository
{
    fn list_all(&self) -> BoxFut<'_, DomainResult<Vec<hort_domain::entities::rbac::ClaimMapping>>> {
        let rows = self.mappings.lock().unwrap().clone();
        Box::pin(async move { Ok(rows) })
    }

    fn list_managed_by_gitops(
        &self,
    ) -> BoxFut<'_, DomainResult<Vec<hort_domain::entities::rbac::ClaimMapping>>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

// ---------------------------------------------------------------------------
// MockApiTokenRepository
// ---------------------------------------------------------------------------

/// Test fixture for [`ApiTokenRepository`].
///
/// Records every `insert`, `revoke`, and `list_for_user` call so
/// downstream test sites can assert insertion counts, revoked token
/// ids, and pagination shape. The repository is in-memory only —
/// `find_by_prefix` always returns `None` (the validator path's hot
/// lookup belongs in `pat_validation_use_case`'s tests, not here).
pub struct MockApiTokenRepository {
    inserts: Mutex<Vec<hort_domain::entities::api_token::ApiToken>>,
    revokes: Mutex<Vec<Uuid>>,
    by_id: Mutex<HashMap<Uuid, hort_domain::entities::api_token::ApiToken>>,
    list_calls: Mutex<Vec<(Uuid, PageRequest)>>,
    canned_list: Mutex<Vec<hort_domain::entities::api_token::ApiToken>>,
    /// One-shot fail-injection slot for
    /// `insert`. When `Some(_)`, the next call to `insert` returns
    /// `Err(<the stored error>)` and clears the slot, BEFORE any
    /// in-memory append. Mirrors `MockRefRegistry::fail_next_insert`
    /// and ten other `fail_next_*` precedents in this file.
    fail_next_insert: Mutex<Option<DomainError>>,
    /// Recorded calls to `delete_expired_or_revoked_older_than`. Each
    /// call appends the horizon argument the sweep ran with.
    retention_calls: Mutex<Vec<std::time::Duration>>,
    /// When `Some`, the retention sweep returns this row count instead
    /// of the default 0.
    retention_deleted_count: Mutex<Option<u64>>,
}

impl Default for MockApiTokenRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl MockApiTokenRepository {
    pub fn new() -> Self {
        Self {
            inserts: Mutex::new(Vec::new()),
            revokes: Mutex::new(Vec::new()),
            by_id: Mutex::new(HashMap::new()),
            list_calls: Mutex::new(Vec::new()),
            canned_list: Mutex::new(Vec::new()),
            fail_next_insert: Mutex::new(None),
            retention_calls: Mutex::new(Vec::new()),
            retention_deleted_count: Mutex::new(None),
        }
    }

    /// Pre-seed a token row reachable via `find_by_id`.
    pub fn seed_token(&self, token: hort_domain::entities::api_token::ApiToken) {
        self.by_id.lock().unwrap().insert(token.id, token);
    }

    /// Arm a one-shot insert failure. The next
    /// call to [`ApiTokenRepository::insert`] returns `Err(err)` and
    /// clears the slot. Subsequent inserts succeed normally. Used by
    /// `crates/hort-http-core` exchange-handler tests to drive the genuine
    /// `infrastructure_error` path on `/api/v1/auth/exchange` without
    /// needing a `force_next_error` hook on `ApiTokenUseCase` itself
    /// (which would require trait-wrapping the concrete use case —
    /// explicitly declined per the architecture rule "outbound ports
    /// are traits, use cases are concrete").
    pub fn fail_next_insert(&self, err: DomainError) {
        *self.fail_next_insert.lock().unwrap() = Some(err);
    }

    /// Pre-seed the list returned from `list_for_user`.
    pub fn seed_list(&self, items: Vec<hort_domain::entities::api_token::ApiToken>) {
        *self.canned_list.lock().unwrap() = items;
    }

    pub fn inserted(&self) -> Vec<hort_domain::entities::api_token::ApiToken> {
        self.inserts.lock().unwrap().clone()
    }

    pub fn revoked(&self) -> Vec<Uuid> {
        self.revokes.lock().unwrap().clone()
    }

    pub fn list_calls(&self) -> Vec<(Uuid, PageRequest)> {
        self.list_calls.lock().unwrap().clone()
    }

    /// Recorded calls to `delete_expired_or_revoked_older_than`. Each
    /// call appends the horizon argument the sweep ran with.
    ///
    /// The *empty* vector is as load-bearing as a recorded one here: a
    /// refused horizon (malformed `params`, or a value above the
    /// handler's cap) must not reach a `DELETE` against the credential
    /// store at all, and this is what lets the sweep's tests assert that
    /// rather than assume it.
    pub fn retention_calls(&self) -> Vec<std::time::Duration> {
        self.retention_calls.lock().unwrap().clone()
    }

    /// Make `delete_expired_or_revoked_older_than` return the configured
    /// row count on the next call. Default is 0.
    pub fn set_retention_deleted_count(&self, count: u64) {
        *self.retention_deleted_count.lock().unwrap() = Some(count);
    }
}

impl hort_domain::ports::api_token_repository::ApiTokenRepository for MockApiTokenRepository {
    fn insert(
        &self,
        token: &hort_domain::entities::api_token::ApiToken,
    ) -> BoxFut<'_, DomainResult<()>> {
        // Head-of-method fail-injection check.
        // Returns Err BEFORE any in-memory append so failure-injection
        // tests can also assert the row was NOT persisted.
        if let Some(e) = self.fail_next_insert.lock().unwrap().take() {
            return Box::pin(async move { Err(e) });
        }
        self.inserts.lock().unwrap().push(token.clone());
        self.by_id.lock().unwrap().insert(token.id, token.clone());
        Box::pin(async { Ok(()) })
    }

    fn find_by_prefix(
        &self,
        _prefix: &str,
    ) -> BoxFut<'_, DomainResult<Option<hort_domain::entities::api_token::ApiToken>>> {
        Box::pin(async { Ok(None) })
    }

    fn find_by_id(
        &self,
        id: Uuid,
    ) -> BoxFut<'_, DomainResult<hort_domain::entities::api_token::ApiToken>> {
        let result =
            self.by_id
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .ok_or_else(|| DomainError::NotFound {
                    entity: "ApiToken",
                    id: id.to_string(),
                });
        Box::pin(async move { result })
    }

    fn list_for_user(
        &self,
        user_id: Uuid,
        page: PageRequest,
    ) -> BoxFut<'_, DomainResult<Page<hort_domain::entities::api_token::ApiToken>>> {
        self.list_calls
            .lock()
            .unwrap()
            .push((user_id, page.clone()));
        let items = self.canned_list.lock().unwrap().clone();
        let total = items.len() as u64;
        Box::pin(async move { Ok(Page { items, total }) })
    }

    fn revoke(&self, token_id: Uuid) -> BoxFut<'_, DomainResult<()>> {
        self.revokes.lock().unwrap().push(token_id);
        Box::pin(async { Ok(()) })
    }

    /// Records the horizon and answers the seeded row count.
    ///
    /// Deliberately **not** a round-trip over the seeded `by_id` map: the
    /// predicate this stands in for is SQL (`expires_at` / `revoked_at`
    /// against `now() - $horizon`, each behind its own `IS NOT NULL`), and
    /// a Rust re-implementation of it here would be a second copy of the
    /// rule whose agreement with the real statement nothing checks — the
    /// mock would answer about the copy. What the handler owes a test is
    /// *which horizon it asked for* and *what it reports back*, and those
    /// are what this records. The predicate itself is proven against a
    /// real Postgres in
    /// `crates/hort-adapters-postgres/tests/api_token_repo.rs`, one test
    /// per NULL case.
    fn delete_expired_or_revoked_older_than(
        &self,
        horizon: std::time::Duration,
    ) -> BoxFut<'_, DomainResult<u64>> {
        self.retention_calls.lock().unwrap().push(horizon);
        let count = self.retention_deleted_count.lock().unwrap().unwrap_or(0);
        Box::pin(async move { Ok(count) })
    }
}

// ---------------------------------------------------------------------------
// MockEventStore
// ---------------------------------------------------------------------------

/// Refuse a batch exactly as the production event store refuses one.
///
/// Every double that lets a batch be read back afterwards calls this
/// first, and all of it is one call into
/// [`DomainEvent::validate_for_storage`] on purpose: the production
/// adapter's `validate_and_serialize` applies the per-field
/// `validate()` **and** the `MAX_EVENT_JSON_BYTES` cap on the serialised
/// envelope, and while the cap was a private `const` in that adapter a
/// double here could only implement the half it could reach — `hort-app`
/// must not depend on an adapter (ADR 0008). The cap now lives beside
/// `validate()` in `hort-domain`, so an event this accepts is an event
/// the adapter accepts, by consuming one rule rather than by agreeing
/// with a copy of it.
///
/// `pub` because the rule belongs to every round-tripping double in the
/// workspace, not only the two in this file: a crate adding one has a
/// call to make rather than a list of checks to re-derive.
pub fn validate_batch_for_append(batch: &AppendEvents) -> DomainResult<()> {
    for to_append in &batch.events {
        to_append.event.validate_for_storage()?;
    }
    Ok(())
}

pub struct MockEventStore {
    appended: Mutex<Vec<AppendEvents>>,
    streams: Mutex<HashMap<String, Vec<PersistedEvent>>>,
    /// Category-keyed event lists seeded by
    /// `GroupReconcileUseCase` tests so `read_category` returns a
    /// deterministic cross-stream feed. Tests that do not use
    /// `read_category` ignore this map — it defaults to empty.
    category_events: Mutex<HashMap<StreamCategory, Vec<PersistedEvent>>>,
    /// Global positions at which the NEXT `read_category` call should
    /// fail. Pops the smallest-position failure off the queue on each
    /// call — the sweep's page-boundary-driven read loop then observes
    /// a failure at that page and increments `event_read_error` but
    /// continues. Seeded by `inject_category_error_at_global_position`.
    category_error_positions: Mutex<Vec<u64>>,
    /// When `Some`, the NEXT `append` call returns this error instead
    /// of recording the batch (consumed on fire — resets to `None`).
    /// Mirrors the `fail_next_*` injection hooks on the other mocks;
    /// used to exercise an issuance/audit-append infrastructure-failure
    /// path (e.g. the CliSession JWT mint, which appends
    /// `ApiTokenIssued` but persists no row).
    fail_next_append: Mutex<Option<DomainError>>,
    /// When `Some`, EVERY subsequent `append` call returns this error
    /// (never consumed) — unlike [`Self::fail_next_append`], which
    /// fires once. Models pathological write contention where every
    /// attempt in a bounded CAS-retry loop loses the race (issue #62:
    /// `ApiTokenUseCase`'s SA-stream append retry). Seeded via
    /// [`fail_all_appends`](Self::fail_all_appends).
    fail_all_appends: Mutex<Option<DomainError>>,
    /// Per-stream one-shot replacement installed AFTER the next
    /// `read_stream` of that stream serves the current content —
    /// models a concurrent append landing between two reads (the
    /// provenance cascade's conflict-retry re-read observing a
    /// `ProvenanceVerified` that appeared mid-flight). Seeded via
    /// [`set_stream_after_next_read`](Self::set_stream_after_next_read).
    stream_after_next_read: Mutex<HashMap<String, Vec<PersistedEvent>>>,
    /// When `Some`, the NEXT `read_stream` call returns this error
    /// instead of the seeded content (consumed on fire). Models a
    /// genuine outage on the read side of a CAS-retry loop (e.g.
    /// `ApiTokenUseCase`'s SA-stream expected-version read, issue
    /// #62) — distinct from a `Conflict` on `append`, which the
    /// retry loop absorbs; a `read_stream` failure is a real infra
    /// error that must propagate immediately.
    fail_next_read_stream: Mutex<Option<DomainError>>,
    /// Call-indexed one-shot `read_stream` failure — see
    /// [`MockEventStore::fail_read_stream_at`]. Armed as
    /// `(0-based call index, error)`; consumed when that call fires.
    fail_read_stream_at: Mutex<Option<(usize, DomainError)>>,
    /// Call-indexed one-shot stream replacement — see
    /// [`MockEventStore::set_stream_after_read_at`]. Armed as
    /// `(0-based call index, stream key, replacement)`; installed after
    /// that call serves, and consumed then.
    stream_after_read_at: Mutex<Option<(usize, String, Vec<PersistedEvent>)>>,
    /// Total `read_stream` invocations, including failed ones. Lets
    /// tests pin a "no read round-trip on this path anymore" claim
    /// (issue #87: `ExpectedVersion::Any` appends need no
    /// client-side expected-version read at all).
    read_stream_calls: AtomicUsize,
    /// `(stream_id, authority.final_stream_position)` per
    /// `delete_stream` call, in call order. The position is recorded
    /// and not just the id so a test can pin *which* proof authorized
    /// the seal.
    deleted_streams: Mutex<Vec<(String, u64)>>,
    /// `(stream_id, target, authority.final_stream_position)` per
    /// `archive_stream` call, in call order.
    archived_streams: Mutex<Vec<(String, String, u64)>>,
}

impl MockEventStore {
    pub fn new() -> Self {
        Self {
            appended: Mutex::new(Vec::new()),
            streams: Mutex::new(HashMap::new()),
            category_events: Mutex::new(HashMap::new()),
            category_error_positions: Mutex::new(Vec::new()),
            fail_next_append: Mutex::new(None),
            fail_all_appends: Mutex::new(None),
            stream_after_next_read: Mutex::new(HashMap::new()),
            fail_next_read_stream: Mutex::new(None),
            fail_read_stream_at: Mutex::new(None),
            stream_after_read_at: Mutex::new(None),
            read_stream_calls: AtomicUsize::new(0),
            deleted_streams: Mutex::new(Vec::new()),
            archived_streams: Mutex::new(Vec::new()),
        }
    }

    /// Total `read_stream` invocations so far (including failed ones).
    pub fn read_stream_call_count(&self) -> usize {
        self.read_stream_calls.load(Ordering::SeqCst)
    }

    /// Arm the NEXT `append` to fail once with `err`. Consumed on fire.
    pub fn fail_next_append(&self, err: DomainError) {
        *self.fail_next_append.lock().unwrap() = Some(err);
    }

    /// Arm EVERY subsequent `append` to fail with `err` (not consumed —
    /// stays armed). Models a bounded CAS-retry loop losing every race
    /// under pathological contention. Takes priority over
    /// [`Self::fail_next_append`] if both are armed.
    pub fn fail_all_appends(&self, err: DomainError) {
        *self.fail_all_appends.lock().unwrap() = Some(err);
    }

    /// Arm the NEXT `read_stream` to fail once with `err`. Consumed on
    /// fire.
    pub fn fail_next_read_stream(&self, err: DomainError) {
        *self.fail_next_read_stream.lock().unwrap() = Some(err);
    }

    /// Arm the `read_stream` call at 0-based index `n` — the same counter
    /// [`Self::read_stream_call_count`] reports — to fail once with
    /// `err`. Consumed when it fires.
    ///
    /// [`Self::fail_next_read_stream`] can only ever reach the FIRST
    /// read. A caller that reads one stream twice for two different
    /// decisions needs the LATER read to fail, in order to pin that an
    /// infrastructure failure there is surfaced rather than silently read
    /// as "the evidence is not there" — a fail-open shape that would drop
    /// a candidate from a report without saying so.
    pub fn fail_read_stream_at(&self, n: usize, err: DomainError) {
        *self.fail_read_stream_at.lock().unwrap() = Some((n, err));
    }

    pub fn appended_batches(&self) -> Vec<AppendEvents> {
        self.appended.lock().unwrap().clone()
    }

    pub fn set_stream(&self, stream_id: &StreamId, events: Vec<PersistedEvent>) {
        self.streams
            .lock()
            .unwrap()
            .insert(stream_id.to_string(), events);
    }

    /// The events currently on `stream_id`, read off the state map
    /// rather than through [`EventStore::read_stream`] — the same
    /// rationale as [`PairedEventStore::current_expected_version`]: the
    /// probe consumes no one-shot injection and does not move the read
    /// counter, so a test asserting "this path observed the stream
    /// exactly once" stays meaningful while the harness looks at the
    /// stream behind its back.
    ///
    /// Both [`Self::set_stream`] and a commit through the paired
    /// [`MockArtifactLifecycle`] land here; a direct
    /// [`EventStore::append`] does not — it records the batch in
    /// [`Self::appended_batches`] without folding it in, so a test
    /// sequencing "the use case appended, then the sweep read the
    /// stream" still settles that explicitly.
    pub fn stream_snapshot(&self, stream_id: &StreamId) -> Vec<PersistedEvent> {
        self.streams
            .lock()
            .unwrap()
            .get(&stream_id.to_string())
            .cloned()
            .unwrap_or_default()
    }

    /// Fold `batch`'s events onto the end of the stream
    /// [`EventStore::read_stream`] serves, assigning the stream and
    /// global positions the store would. This is what the paired
    /// [`MockArtifactLifecycle`] publishes a committed transition
    /// through ([`PairedEventStore::publish_committed`]), mirroring the
    /// Postgres adapter — whose `commit_*` appends to the event store
    /// inside the same transaction as the artifact row, so a reader
    /// that comes along afterwards sees both.
    ///
    /// Infallible, and takes a batch its caller has already refused
    /// anything production would refuse from
    /// ([`validate_batch_for_append`]). That is not a shortcut: a
    /// fallible publish in the middle of a commit means whichever
    /// effect ran first survives a refusal, which is how a refused
    /// commit used to leave this transition's `content_references`
    /// edges behind — state the adapter's rollback never leaves.
    fn fold_validated_batch(&self, batch: &AppendEvents) {
        let mut streams = self.streams.lock().unwrap();
        let stream = streams.entry(batch.stream_id.to_string()).or_default();
        let first_position = stream.last().map_or(0, |last| last.stream_position + 1);
        for (offset, to_append) in batch.events.iter().enumerate() {
            let position = first_position + offset as u64;
            stream.push(PersistedEvent {
                event_id: to_append.event_id,
                stream_id: batch.stream_id.clone(),
                stream_position: position,
                // The mock has no cross-stream sequence; the per-stream
                // position is the only ordering anything reading an
                // artifact stream through this double consults.
                global_position: position,
                event: to_append.event.clone(),
                correlation_id: batch.correlation_id,
                causation_id: batch.causation_id,
                actor: batch.actor.clone(),
                event_version: 1,
                stored_at: Utc::now(),
            });
        }
    }

    /// Arm a one-shot stream replacement: the NEXT `read_stream` of
    /// `stream_id` serves the CURRENT content, then `events` replaces it
    /// so every subsequent read sees the new state. Models a concurrent
    /// append landing between two reads (the provenance cascade's
    /// conflict-retry path re-reading and finding a `ProvenanceVerified`
    /// that appeared mid-flight).
    pub fn set_stream_after_next_read(&self, stream_id: &StreamId, events: Vec<PersistedEvent>) {
        self.stream_after_next_read
            .lock()
            .unwrap()
            .insert(stream_id.to_string(), events);
    }

    /// Arm a one-shot stream replacement that fires after the
    /// `read_stream` call at 0-based index `n` — the same counter
    /// [`Self::read_stream_call_count`] reports.
    ///
    /// [`Self::set_stream_after_next_read`] can only ever reach the FIRST
    /// read, exactly as [`Self::fail_next_read_stream`] can only reach
    /// the first failure, and for the same reason this exists beside it: a
    /// caller that reads one stream twice for two different questions —
    /// a batch verb establishing a cap precondition ahead of its loop and
    /// then pairing the artifact inside it — needs the concurrent append
    /// to land between those two reads. That is the interleaving a lost
    /// append actually has; arming the earlier read instead gives the
    /// apply step a version that matches, and the append it was supposed
    /// to lose succeeds.
    pub fn set_stream_after_read_at(
        &self,
        n: usize,
        stream_id: &StreamId,
        events: Vec<PersistedEvent>,
    ) {
        *self.stream_after_read_at.lock().unwrap() = Some((n, stream_id.to_string(), events));
    }

    /// Seed the category feed that [`read_category`] serves. Events
    /// are returned in `global_position` order regardless of insertion
    /// order; tests SHOULD still supply them sorted for readability.
    pub fn set_category(&self, category: StreamCategory, events: Vec<PersistedEvent>) {
        self.category_events
            .lock()
            .unwrap()
            .insert(category, events);
    }

    /// Schedule a read error to be returned when the `read_category`
    /// page boundary ALIGNS with a seeded event at
    /// `trigger_after_global_position` — i.e. the sweep's `from`
    /// pointer matches the target after the page that yielded that
    /// event. The mock returns one event (the trigger), the sweep
    /// processes it, advances `from`, then the next page fails once
    /// and is consumed from the queue. This shape lets tests
    /// seed 3 events where the middle event's post-read fails; events
    /// 1 and 3 still flow through.
    pub fn inject_category_error_after_global_position(&self, trigger_after_global_position: u64) {
        self.category_error_positions
            .lock()
            .unwrap()
            .push(trigger_after_global_position);
    }

    /// `(stream_id, seal authority position)` per `delete_stream` call,
    /// in call order.
    ///
    /// Reading this from inside a collaborator — e.g. a
    /// `CheckpointEmissionHook` double — is how a test pins
    /// *ordering* rather than just counts: a hook that observes one
    /// recorded delete was called after the seal committed, not before.
    pub fn deleted_streams(&self) -> Vec<(String, u64)> {
        self.deleted_streams.lock().unwrap().clone()
    }

    /// `(stream_id, target, seal authority position)` per
    /// `archive_stream` call, in call order.
    pub fn archived_streams(&self) -> Vec<(String, String, u64)> {
        self.archived_streams.lock().unwrap().clone()
    }
}

/// The event-store mock a [`MockArtifactLifecycle`] is paired with: the
/// one its commits publish into and the one the test's production path
/// reads through.
///
/// A trait rather than the concrete [`MockEventStore`] because this
/// crate has more than one event-store mock, and the use cases whose
/// interleaving behaviour needs pinning are reached through harnesses
/// built on a file-local one. Pairing the lifecycle double with a store
/// the test does not read would be worse than not pairing it: the
/// commits would be visible somewhere nothing looks.
///
/// Both methods answer off the mock's own state rather than through
/// [`EventStore::read_stream`], and that is the point for the tail: the
/// probe consumes no one-shot injection and does not move the read
/// counter, so a test asserting "this path observed the stream exactly
/// once" stays meaningful while the harness checks versions behind its
/// back.
pub trait PairedEventStore: EventStore {
    /// The `ExpectedVersion` an append against `stream_id` must carry to
    /// be ordered immediately after the stream's current content.
    fn current_expected_version(&self, stream_id: &StreamId) -> ExpectedVersion;

    /// Make `batch` readable through this store's
    /// [`EventStore::read_stream`], as the Postgres artifact-lifecycle
    /// adapter does by appending inside the same transaction as the
    /// artifact row.
    ///
    /// Infallible by contract: the caller
    /// ([`MockArtifactLifecycle`]'s commit methods) has already refused
    /// anything production would refuse, via
    /// [`validate_batch_for_append`]. An implementation must therefore
    /// not need to validate — and must not silently drop the batch
    /// either, which is the whole reason this method exists rather than
    /// being an opt-in handle: a commit whose events no reader can see
    /// lets a test assert an absence production never shows.
    fn publish_committed(&self, batch: &AppendEvents);
}

impl PairedEventStore for MockEventStore {
    fn current_expected_version(&self, stream_id: &StreamId) -> ExpectedVersion {
        match self
            .streams
            .lock()
            .unwrap()
            .get(&stream_id.to_string())
            .and_then(|events| events.last())
        {
            Some(last) => ExpectedVersion::Exact(last.stream_position),
            None => ExpectedVersion::NoStream,
        }
    }

    fn publish_committed(&self, batch: &AppendEvents) {
        self.fold_validated_batch(batch);
    }
}

impl EventStore for MockEventStore {
    fn append(&self, batch: AppendEvents) -> BoxFut<'_, DomainResult<AppendResult>> {
        if let Some(err) = self.fail_all_appends.lock().unwrap().clone() {
            return Box::pin(async move { Err(err) });
        }
        if let Some(err) = self.fail_next_append.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        // This double round-trips: what a test seeds here — directly,
        // or through the paired `MockArtifactLifecycle`'s commits — is
        // what production code reads back and decides on. It
        // therefore has to refuse exactly what the production adapter
        // refuses, which is why the refusal is one call into the domain
        // rather than a list of checks copied from the adapter — see
        // [`validate_batch_for_append`].
        //
        // That is not hypothetical: the authority-derivation corpus held
        // `ScanCompleted` events whose `finding_count` disagreed with
        // their severity summary, which `validate()` rejects, and the
        // two release paths appeared to agree because the fixture made
        // them agree.
        if let Err(e) = validate_batch_for_append(&batch) {
            return Box::pin(async move { Err(e) });
        }
        let count = batch.events.len() as u64;
        self.appended.lock().unwrap().push(batch);
        Box::pin(async move {
            Ok(AppendResult {
                stream_position: count.saturating_sub(1),
                global_positions: (0..count).collect(),
            })
        })
    }

    fn read_stream(
        &self,
        stream_id: &StreamId,
        _from: ReadFrom,
        max_count: u64,
    ) -> BoxFut<'_, DomainResult<Vec<PersistedEvent>>> {
        let call_index = self.read_stream_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(err) = self.fail_next_read_stream.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        {
            let mut armed = self.fail_read_stream_at.lock().unwrap();
            if armed.as_ref().is_some_and(|(n, _)| *n == call_index) {
                let (_, err) = armed.take().expect("just checked it is armed");
                return Box::pin(async move { Err(err) });
            }
        }
        let key = stream_id.to_string();
        let events = self
            .streams
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .unwrap_or_default();
        // One-shot post-read swap (see `set_stream_after_next_read`):
        // this read serves the current content; subsequent reads see
        // the armed replacement — a concurrent append between reads.
        if let Some(next) = self.stream_after_next_read.lock().unwrap().remove(&key) {
            self.streams.lock().unwrap().insert(key.clone(), next);
        }
        // The call-indexed form of the same one-shot, for a caller whose
        // second read of this stream is the one the swap has to precede.
        {
            let mut armed = self.stream_after_read_at.lock().unwrap();
            if armed
                .as_ref()
                .is_some_and(|(n, armed_key, _)| *n == call_index && *armed_key == key)
            {
                let (_, armed_key, next) = armed.take().expect("just checked it is armed");
                self.streams.lock().unwrap().insert(armed_key, next);
            }
        }
        let truncated: Vec<PersistedEvent> = events.into_iter().take(max_count as usize).collect();
        Box::pin(async move { Ok(truncated) })
    }

    fn read_category(
        &self,
        category: StreamCategory,
        from: SubscribeFrom,
        max_count: u64,
    ) -> BoxFut<'_, DomainResult<Vec<PersistedEvent>>> {
        // Resolve the starting position: `SubscribeFrom::Start` →
        // position 0 (return all); `AfterGlobal(n)` → return only
        // events with `global_position > n`.
        let start_exclusive = match from {
            SubscribeFrom::Start => None,
            SubscribeFrom::AfterGlobal(n) => Some(n),
        };

        // Pull the seeded events for this category, sort by
        // `global_position`, filter to the window, and truncate.
        let category_events = self.category_events.lock().unwrap();
        let mut filtered: Vec<PersistedEvent> = category_events
            .get(&category)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| match start_exclusive {
                Some(n) => e.global_position > n,
                None => true,
            })
            .collect();
        filtered.sort_by_key(|e| e.global_position);

        // Error injection: if the next page start-exclusive matches
        // any queued trigger, pop the trigger and return an error for
        // THIS page. The sweep treats this as an event_read_error and
        // advances past it (the use case's responsibility, not the
        // mock's).
        if let Some(trigger) = start_exclusive {
            let mut queue = self.category_error_positions.lock().unwrap();
            if let Some(pos) = queue.iter().position(|n| *n == trigger) {
                queue.remove(pos);
                return Box::pin(async move {
                    Err(DomainError::Invariant(
                        "mock event store: injected read_category failure".into(),
                    ))
                });
            }
        }

        let truncated: Vec<PersistedEvent> =
            filtered.into_iter().take(max_count as usize).collect();
        Box::pin(async move { Ok(truncated) })
    }

    // Retention chokepoints: record the call and answer `Sealed`. The
    // `eventstore-archive` handler tests reach these — a sweep has to
    // actually seal a stream for the post-sweep checkpoint emission to
    // have anything to anchor — and read them back through
    // [`Self::deleted_streams`] / [`Self::archived_streams`].
    //
    // Deliberately no failure or `NotAtProvenVersion` injection here:
    // the tests that pin *which* chokepoint fired with which target,
    // and the fail-safe and stream-moved answers, drive the use case
    // directly through the file-local mock in
    // `eventstore_retention_use_case_tests.rs`, which already carries
    // that injection surface. Adding a second copy here would let the
    // two drift.
    fn delete_stream(
        &self,
        stream_id: StreamId,
        authority: SealAuthority,
    ) -> BoxFut<'_, DomainResult<SealOutcome>> {
        self.deleted_streams
            .lock()
            .unwrap()
            .push((stream_id.to_string(), authority.final_stream_position));
        Box::pin(async { Ok(SealOutcome::Sealed) })
    }

    fn archive_stream(
        &self,
        stream_id: StreamId,
        target: &str,
        authority: SealAuthority,
    ) -> BoxFut<'_, DomainResult<SealOutcome>> {
        self.archived_streams.lock().unwrap().push((
            stream_id.to_string(),
            target.to_owned(),
            authority.final_stream_position,
        ));
        Box::pin(async { Ok(SealOutcome::Sealed) })
    }
}

// ---------------------------------------------------------------------------
// MockArtifactLifecycle
// ---------------------------------------------------------------------------

/// Records each `commit_transition` call and applies the artifact save
/// to a shared `MockArtifactRepository` so assertions can inspect final state.
///
/// The recorded tuple carries the optional `ArtifactMetadata` too.
/// Existing tests destructure with `(artifact, events, _)` or read
/// the first two tuple fields directly.
///
/// This double **round-trips the pair**: the artifact it accepts is
/// readable back from the paired artifact repository, and the events it
/// accepts are readable back from the paired [`MockEventStore`]. So it
/// refuses what the adapter refuses — every method calls
/// [`require_paired_artifact_stream`] first and
/// [`validate_batch_for_append`] next, before it applies anything. A
/// double that accepted a pair naming two different artifacts would let
/// a test assert over a projection/stream disagreement no producer in
/// the system can write.
///
/// **Both halves of the pair, always.** The event store is a
/// constructor argument, not a builder opt-in, and every commit method
/// folds its batch into it: the adapter writes the artifact row and the
/// events in **one** transaction and has no opt-out, so a reader that
/// comes along after a commit sees both or the commit did not happen.
/// The visibility used to be an opt-in (`with_commit_visible_events`),
/// which meant a test could assert "after the commit, X reads nothing"
/// or "X appends again" and pass because the double had dropped the
/// events — the mirror image of accepting an event production cannot
/// write, and just as invisible in the test that stands on it. Two
/// separate units hit it within a day of each other; an opt-in only
/// ever reaches the tests that already know about it.
pub struct MockArtifactLifecycle {
    transitions: Mutex<Vec<(Artifact, AppendEvents, Option<ArtifactMetadata>)>>,
    artifacts: Arc<MockArtifactRepository>,
    /// Optional handle to the [`MockArtifactMetadataRepository`] so the
    /// mock lifecycle can persist `ArtifactMetadata` through to the
    /// metadata repo when `commit_transition` is called with
    /// `metadata: Some(_)`. The real Postgres adapter writes both the
    /// artifact and its metadata in the same transaction; without this
    /// handle the mock would drop the metadata on the floor and any
    /// test that subsequently reads it back (e.g. OCI manifest serve
    /// resolving the stored `oci_media_type` after a pull-through
    /// ingest) would silently fall through to the
    /// no-metadata-row default. A mirror-smoke
    /// regression once surfaced this gap as a 200-with-wrong-content-
    /// type for multi-arch index pulls.
    ///
    /// Optional rather than required so existing callers that don't
    /// care about metadata read-back keep working unchanged; they pass
    /// `None` (the constructor default) and tests that need fidelity
    /// opt in via [`with_metadata_repo`](Self::with_metadata_repo).
    artifact_metadata: Mutex<Option<Arc<MockArtifactMetadataRepository>>>,
    /// The paired [`MockEventStore`]: every commit method folds its
    /// batch in, so the events it accepted are readable through
    /// `read_stream` afterwards — the Postgres adapter's own semantics,
    /// since its `commit_*` appends to the event store inside the same
    /// transaction as the artifact row.
    ///
    /// A constructor argument rather than a builder opt-in, and not an
    /// `Option`, because there is no faithful commit without it: a test
    /// that hands this double a batch and a store that cannot serve it
    /// back has no way to say so, and the compiler is the only thing
    /// that reaches every construction site.
    ///
    /// `commit_scan_result_with_score` additionally `append`s through
    /// it, so the batch lands in `appended_batches()` too — that path's
    /// `(events + scan_findings + last_scan_at + artifacts)` write is
    /// the one whose event half tests assert on as a batch.
    events: Arc<dyn PairedEventStore>,
    /// Optional handle to the paired
    /// [`MockScanFindingsRepository`] so `commit_scan_result` records
    /// per-finding rows in the same call.
    scan_findings: Mutex<Option<Arc<MockScanFindingsRepository>>>,
    /// `Vec<(artifact_id, last_scan_at)>` — every
    /// `commit_scan_result` call records the timestamp here so
    /// tests can assert the `last_scan_at` write
    /// landed.
    last_scan_at_writes: Mutex<Vec<(Uuid, DateTime<Utc>)>>,
    /// `Vec<(last_scan_at, scan_findings_rows)>` — the same calls as
    /// `last_scan_at_writes`, with the per-finding rows beside the
    /// timestamp instead of in a separate snapshot.
    ///
    /// The two are one fact rather than two: the Postgres adapter writes
    /// `artifacts.last_scan_at` and inserts these rows inside a single
    /// transaction, and three SQL readers select an artifact's last scan
    /// by comparing `scan_findings.detected_at` against that column. A
    /// test that has to see the two together reads this.
    scan_result_commits: Mutex<Vec<(DateTime<Utc>, Vec<ScanFindingsRow>)>>,
    /// Every `(artifact_id, sbom_components)` pair
    /// passed through `commit_scan_result_with_score`'s new SBOM arg.
    /// `None` (no SBOM extracted) records as `(artifact_id, None)`;
    /// `Some(slice)` records as `(artifact_id, Some(slice.to_vec()))`.
    /// Tests assert the projection-replace surface received the
    /// expected components in the expected branch.
    sbom_replace_calls: Mutex<Vec<(Uuid, Option<Vec<SbomComponent>>)>>,
    /// Every score-delta passed to
    /// `commit_transition_with_score` /
    /// `commit_scan_result_with_score` lands here. Tests assert that
    /// the projector wired the right delta into the lifecycle call;
    /// the lifecycle adapter (in production) applies the delta inside
    /// the same Postgres tx as the event append.
    score_deltas: Mutex<Vec<(Uuid, ScoreDelta)>>,
    /// Every `(artifact_id, enqueues)` passed to
    /// `commit_transition_with_enqueues`, in call order. Tests asserting the
    /// ingest path requested the right atomic enqueues (scan / provenance)
    /// use this snapshot — the enqueues no longer flow through the `jobs`
    /// mock, they ride the lifecycle call so they commit atomically.
    ingest_enqueues: Mutex<Vec<(Uuid, Vec<IngestEnqueue>)>>,
    /// Every `(artifact_id, edges)` passed to
    /// `commit_transition_with_enqueues`, in call order. Tests asserting the
    /// ingest path committed the right refcount edges use this snapshot —
    /// the use case no longer calls `ContentReferenceIndex::insert` for them
    /// itself; they ride the lifecycle call so they commit atomically with
    /// the artifact.
    ingest_edges: Mutex<Vec<(Uuid, Vec<ContentReference>)>>,
    /// Optional handle to the paired [`MockContentReferenceIndex`] so the
    /// `commit_transition_with_enqueues` override actually applies the edges
    /// it was handed — mirroring the Postgres adapter, which writes them in
    /// the same transaction as the artifact. Wired, it also means an armed
    /// insert failure on that mock fails the commit, which is how the
    /// app-layer pins assert the whole transition rolls back.
    content_references: Mutex<Option<Arc<MockContentReferenceIndex>>>,
    /// When set, every commit method checks its `AppendEvents`'
    /// `expected_version` against the paired event store's CURRENT stream
    /// state and returns `DomainError::Conflict` on a mismatch — the
    /// optimistic-concurrency check the Postgres adapter gets for free
    /// from the event-store append inside its transaction.
    ///
    /// Opt-in via [`with_optimistic_concurrency`](Self::with_optimistic_concurrency):
    /// the default mock accepts any version, which is what every test
    /// that is not about interleaving wants (most seed a stream and
    /// append with a version they never computed from it).
    ///
    /// A flag and not a second store handle: the version is checked
    /// against [`Self::events`], the store this double commits into, so
    /// a test cannot arm the check against a stream other than the one
    /// its appends land on.
    optimistic_concurrency: Mutex<bool>,
    /// FIFO of injected errors: each `commit_transition` call pops the
    /// front and returns it verbatim without recording the transition.
    /// Used by tests exercising error-path metric emission (e.g.
    /// `register_by_hash` must tick `hort_ingest_total{result="internal"}`
    /// when the lifecycle port fails to commit the artifact + event
    /// atomically). A queue rather than a single slot so tests can arm
    /// N consecutive failures (the provenance cascade's
    /// conflict-retry-conflict path needs two).
    next_error: Mutex<std::collections::VecDeque<DomainError>>,
    /// When `Some`, every creation-transition commit whose content
    /// satisfies the predicate fails with the paired error. Armed via
    /// [`MockArtifactLifecycle::fail_commits_carrying`]; see that method
    /// for why a commit-structure test has to discriminate on content
    /// rather than on call order.
    content_error: Mutex<Option<ArmedContentFailure>>,
}

/// One [`MockArtifactLifecycle::fail_commits_carrying`] arming: the
/// content predicate and the error a match returns.
type ArmedContentFailure = (
    Box<dyn Fn(&CommitContent<'_>) -> bool + Send + Sync>,
    DomainError,
);

/// One creation-transition commit's content, as a
/// [`MockArtifactLifecycle::fail_commits_carrying`] predicate sees it:
/// every argument the commit would apply, before any of it is applied.
pub struct CommitContent<'a> {
    /// The artifact state this commit would persist.
    pub artifact: &'a Artifact,
    /// The event batch it would append.
    pub events: &'a AppendEvents,
    /// The job rows it would enqueue (empty on
    /// [`ArtifactLifecyclePort::commit_transition`], which has no
    /// enqueue argument).
    pub enqueues: &'a [IngestEnqueue],
    /// The `content_references` edges it would write (likewise empty on
    /// [`ArtifactLifecyclePort::commit_transition`]).
    pub edges: &'a [ContentReference],
}

impl MockArtifactLifecycle {
    /// `events` is the store this double commits the event half of
    /// every transition into — pass the one the test's production path
    /// reads through, which is what makes "the commit happened" and
    /// "the stream shows it" the same fact here as in the adapter.
    pub fn new(artifacts: Arc<MockArtifactRepository>, events: Arc<dyn PairedEventStore>) -> Self {
        Self {
            transitions: Mutex::new(Vec::new()),
            artifacts,
            artifact_metadata: Mutex::new(None),
            events,
            scan_findings: Mutex::new(None),
            last_scan_at_writes: Mutex::new(Vec::new()),
            scan_result_commits: Mutex::new(Vec::new()),
            score_deltas: Mutex::new(Vec::new()),
            sbom_replace_calls: Mutex::new(Vec::new()),
            ingest_enqueues: Mutex::new(Vec::new()),
            ingest_edges: Mutex::new(Vec::new()),
            content_references: Mutex::new(None),
            optimistic_concurrency: Mutex::new(false),
            next_error: Mutex::new(std::collections::VecDeque::new()),
            content_error: Mutex::new(None),
        }
    }

    /// Make the batch a commit accepted readable through the paired
    /// store — the Postgres adapter's own semantics, since its
    /// `commit_*` appends to the event store inside the same
    /// transaction as the artifact row, with no opt-out.
    ///
    /// Infallible, and called only after the commit's two
    /// argument-level refusals — [`require_paired_artifact_stream`] and
    /// [`validate_batch_for_append`] — have run. That ordering is the
    /// whole all-or-nothing story the adapter gets from its
    /// transaction: every fallible check happens before the first
    /// effect, so a refused commit leaves no stream events, no
    /// `content_references` edges, no enqueues, no artifact row and no
    /// recorded transition.
    fn publish_commit(&self, batch: &AppendEvents) {
        self.events.publish_committed(batch);
    }

    /// Make every commit method honour its batch's `ExpectedVersion`
    /// against the paired store's current stream state, returning
    /// `DomainError::Conflict` on a mismatch.
    ///
    /// This is what lets a test construct the interleaving the
    /// `ArtifactAtVersion` contract is about: pair a decision with a
    /// version, let a concurrent verdict land on the stream (e.g. via
    /// [`MockEventStore::set_stream_after_next_read`]), and watch the
    /// stale decision's append lose. Without it the mock accepts any
    /// version and every such test would pass vacuously.
    ///
    /// Takes no store: the one passed to [`Self::new`] is the one the
    /// commits land on, so it is also the only one a version check can
    /// honestly be made against.
    pub fn with_optimistic_concurrency(self) -> Self {
        *self.optimistic_concurrency.lock().unwrap() = true;
        self
    }

    /// `Err(Conflict)` when optimistic concurrency is armed and `batch`'s
    /// `expected_version` does not match the paired store's current tail.
    /// `ExpectedVersion::Any` is no check by definition and always passes.
    fn check_expected_version(&self, batch: &AppendEvents) -> DomainResult<()> {
        if !*self.optimistic_concurrency.lock().unwrap() {
            return Ok(());
        }
        if batch.expected_version == ExpectedVersion::Any {
            return Ok(());
        }
        let current = self.events.current_expected_version(&batch.stream_id);
        if current == batch.expected_version {
            return Ok(());
        }
        Err(DomainError::Conflict(format!(
            "stream {} is at {:?}, append expected {:?}",
            batch.stream_id, current, batch.expected_version
        )))
    }

    /// Wire the mock lifecycle to a [`MockArtifactMetadataRepository`]
    /// so `commit_transition`'s `metadata: Some(_)` argument lands in
    /// the repo (matching the real Postgres adapter's
    /// artifact + metadata atomic write). Builder-style so call sites
    /// stay one expression.
    pub fn with_metadata_repo(self, repo: Arc<MockArtifactMetadataRepository>) -> Self {
        *self.artifact_metadata.lock().unwrap() = Some(repo);
        self
    }

    /// Wire the mock lifecycle to a [`MockContentReferenceIndex`] so
    /// `commit_transition_with_enqueues`' `edges` argument lands in the
    /// index — matching the real Postgres adapter, which upserts those rows
    /// in the same transaction as the artifact and rolls the whole
    /// transition back when one of them fails. Builder-style.
    pub fn with_content_references(self, refs: Arc<MockContentReferenceIndex>) -> Self {
        *self.content_references.lock().unwrap() = Some(refs);
        self
    }

    /// Wire the lifecycle mock to a [`MockScanFindingsRepository`] so
    /// `commit_scan_result` records per-finding rows in the same call —
    /// the findings half of the real adapter's atomic
    /// `(events + scan_findings + last_scan_at + artifacts)`
    /// transaction. Builder-style.
    ///
    /// The events half needs no wiring: the store is a constructor
    /// argument (see [`Self::new`]) and every commit method commits
    /// into it. This method used to take it as a second handle, which
    /// let a test pair the scan-result path with a store other than the
    /// one its reads go through — a disagreement the double could not
    /// report.
    pub fn with_scan_findings_repo(self, scan_findings: Arc<MockScanFindingsRepository>) -> Self {
        *self.scan_findings.lock().unwrap() = Some(scan_findings);
        self
    }

    /// Return all recorded `(artifact, events, metadata)` triples.
    pub fn committed_transitions(&self) -> Vec<(Artifact, AppendEvents, Option<ArtifactMetadata>)> {
        self.transitions.lock().unwrap().clone()
    }

    /// Every `commit_scan_result` call's
    /// `(artifact_id, last_scan_at)` pair, in call order. Tests
    /// asserting the denorm write happened use this snapshot.
    pub fn last_scan_at_writes(&self) -> Vec<(Uuid, DateTime<Utc>)> {
        self.last_scan_at_writes.lock().unwrap().clone()
    }

    /// Every `commit_scan_result_with_score` call's `(last_scan_at,
    /// scan_findings_rows)` pair, in call order — the timestamp and the
    /// rows it was committed beside, which the real adapter writes in one
    /// transaction. Tests asserting that the two agree (the equality the
    /// SQL last-scan anchor compares) read this rather than correlating
    /// two snapshots.
    pub fn scan_result_commits(&self) -> Vec<(DateTime<Utc>, Vec<ScanFindingsRow>)> {
        self.scan_result_commits.lock().unwrap().clone()
    }

    /// Every `(repository_id, ScoreDelta)` passed to
    /// the `_with_score` lifecycle methods, in call order. Tests
    /// asserting the projector wired the right delta into the
    /// lifecycle call use this snapshot. Empty when callers used the
    /// legacy `commit_transition` / `commit_scan_result` paths
    /// (which forward to the `_with_score` variants with `None`).
    pub fn score_deltas(&self) -> Vec<(Uuid, ScoreDelta)> {
        self.score_deltas.lock().unwrap().clone()
    }

    /// Every `(artifact_id, components_or_none)`
    /// passed to `commit_scan_result_with_score`'s new SBOM-components
    /// argument, in call order. Tests asserting the projection-replace
    /// surface received the right slice (or correctly skipped it for
    /// `None`) use this snapshot.
    pub fn sbom_replace_calls(&self) -> Vec<(Uuid, Option<Vec<SbomComponent>>)> {
        self.sbom_replace_calls.lock().unwrap().clone()
    }

    /// Every `(artifact_id, enqueues)` passed to
    /// `commit_transition_with_enqueues`, in call order. Tests assert the
    /// ingest path requested the right atomic scan / provenance enqueues
    /// (these no longer flow through the `jobs` mock).
    pub fn ingest_enqueues(&self) -> Vec<(Uuid, Vec<IngestEnqueue>)> {
        self.ingest_enqueues.lock().unwrap().clone()
    }

    /// Every `(artifact_id, edges)` passed to
    /// `commit_transition_with_enqueues`, in call order. Tests assert the
    /// ingest path committed the right refcount edges atomically with the
    /// artifact — rather than asserting on the index's contents, which say
    /// nothing about *which* write put them there.
    pub fn ingest_edges(&self) -> Vec<(Uuid, Vec<ContentReference>)> {
        self.ingest_edges.lock().unwrap().clone()
    }

    /// Flattened `(artifact_id, kind, target_content_hash)` for every
    /// recorded edge — the shape most assertions want, since the per-edge
    /// `metadata` is an empty object on every ingest edge and
    /// `recorded_at` is a wall-clock value no test pins.
    pub fn ingest_edge_kinds(&self) -> Vec<(Uuid, String, String)> {
        self.ingest_edges
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(aid, edges)| {
                edges.iter().map(move |e| {
                    (
                        *aid,
                        e.kind.clone(),
                        e.target_content_hash.as_ref().to_owned(),
                    )
                })
            })
            .collect()
    }

    /// Flattened `(artifact_id, format, priority, trigger_source)` for every
    /// recorded [`IngestEnqueue::Scan`] — the lifecycle-side replacement for
    /// the old `MockJobsRepository::enqueue_scan_calls()` assertions now that
    /// the scan enqueue commits atomically with the transition.
    pub fn scan_enqueues(&self) -> Vec<(Uuid, String, i16, String)> {
        self.ingest_enqueues
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(aid, enqs)| {
                enqs.iter().filter_map(move |e| match e {
                    IngestEnqueue::Scan {
                        format,
                        priority,
                        trigger_source,
                    } => Some((*aid, format.clone(), *priority, trigger_source.clone())),
                    IngestEnqueue::ProvenanceVerify { .. } => None,
                })
            })
            .collect()
    }

    /// Count of recorded [`IngestEnqueue::ProvenanceVerify`] — the
    /// lifecycle-side replacement for the old provenance-verify
    /// `enqueue_task` count.
    pub fn provenance_verify_enqueue_count(&self) -> usize {
        self.provenance_verify_enqueue_artifact_ids().len()
    }

    /// The `artifact_id` each recorded [`IngestEnqueue::ProvenanceVerify`] was
    /// committed against — the binding the adapter folds into the job's
    /// `params.artifact_id`. Tests assert the provenance-verify enqueue
    /// targets the right artifact.
    pub fn provenance_verify_enqueue_artifact_ids(&self) -> Vec<Uuid> {
        self.ingest_enqueues
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(aid, enqs)| {
                enqs.iter().filter_map(move |e| match e {
                    IngestEnqueue::ProvenanceVerify { .. } => Some(*aid),
                    IngestEnqueue::Scan { .. } => None,
                })
            })
            .collect()
    }

    /// Queue a failure — the next `commit_transition` call pops it,
    /// returns `Err(err)`, and records no transition. FIFO: call N
    /// times to arm N consecutive failures (the provenance cascade's
    /// conflict-retry-conflict path arms two); each is consumed once.
    pub fn fail_next_commit(&self, err: DomainError) {
        self.next_error.lock().unwrap().push_back(err);
    }

    /// Fail every creation-transition commit whose **content** satisfies
    /// `predicate`, as often as one arrives — the content-addressed
    /// counterpart of [`Self::fail_next_commit`].
    ///
    /// The discriminator is the content and deliberately not the ordinal,
    /// because an ordinal cannot state the property a test about commit
    /// structure is asserting. "Fail the second call" is a claim about a
    /// split that, once the split is gone, selects nothing and passes
    /// vacuously; "fail the commit carrying the quarantine transition, or
    /// a non-empty enqueue list" selects the gate-bearing commit in either
    /// shape, so the same test is red against a mint-then-gate split and
    /// green against one merged commit.
    ///
    /// Armed once and not consumed: a predicate that matches twice fails
    /// twice. Checked by [`Self::commit_transition`] and
    /// [`Self::commit_transition_with_enqueues`] — the two creation
    /// primitives — before anything is recorded, so a hit leaves no
    /// transition, no enqueue, no edge and no artifact behind.
    pub fn fail_commits_carrying(
        &self,
        predicate: impl Fn(&CommitContent<'_>) -> bool + Send + Sync + 'static,
        err: DomainError,
    ) {
        *self.content_error.lock().unwrap() = Some((Box::new(predicate), err));
    }

    /// `Err` with the armed error when a [`Self::fail_commits_carrying`]
    /// predicate matches this commit's content; `Ok(())` otherwise.
    fn check_content_failure(
        &self,
        artifact: &Artifact,
        events: &AppendEvents,
        enqueues: &[IngestEnqueue],
        edges: &[ContentReference],
    ) -> DomainResult<()> {
        let armed = self.content_error.lock().unwrap();
        let Some((predicate, err)) = armed.as_ref() else {
            return Ok(());
        };
        if predicate(&CommitContent {
            artifact,
            events,
            enqueues,
            edges,
        }) {
            return Err(err.clone());
        }
        Ok(())
    }

    /// Apply a verdict's status write to the queryable mock projection
    /// with the SAME semantics as the Postgres adapter's
    /// `save_verdict_status_in_tx`, so app-layer pins built on this
    /// double are real rather than vacuous.
    ///
    /// Three behaviours, mirroring the adapter exactly:
    ///
    /// - **Column-scoped (issue #90).** Only `quarantine_status` +
    ///   `updated_at` are merged onto whatever the mock repo currently
    ///   holds; every other column of the caller's (possibly stale)
    ///   snapshot is discarded, so a concurrently-recorded transition's
    ///   `quarantine_window_start` survives. The one exception is
    ///   `anchor_fill`, the adapter's `save_verdict_in_tx`: on any
    ///   status-changing write it fills an **absent** anchor and never
    ///   replaces a present one, whatever status the write leaves —
    ///   `Released` included, when the fast path releases in the same
    ///   batch.
    /// - **Skip-unchanged (issue #108 H2b).** When the transition left
    ///   the status equal to `prior_status`, NOTHING is written —
    ///   `Ok(None)`. The `ProvenanceVerified` case takes this arm.
    /// - **Conditional (issue #108 H2b).** Otherwise the write requires
    ///   the persisted row to still hold `prior_status`; a row whose
    ///   status moved under us yields `Err(Conflict)` — the stale verdict
    ///   must not overwrite the newer status.
    ///
    /// An UNSEEDED id falls back to the caller's snapshot and writes
    /// (mirroring the pre-existing mock behaviour rather than the
    /// adapter's `NotFound`): the mock repo is seeded lazily by most
    /// tests, so treating "absent" as an error here would fail dozens of
    /// unrelated pins that never populate `self.artifacts`. The
    /// absent-id → `NotFound` split is pinned against the real adapter in
    /// `hort-adapters-postgres` instead.
    ///
    /// `self.transitions` still records the caller's verbatim snapshot,
    /// so existing assertions on "what the use case decided to commit"
    /// are unaffected — only the queryable `self.artifacts` projection
    /// gets these semantics.
    fn merge_verdict_status(
        &self,
        verdict: &Artifact,
        prior_status: QuarantineStatus,
        anchor_fill: Option<DateTime<Utc>>,
    ) -> DomainResult<Option<Artifact>> {
        if verdict.quarantine_status == prior_status {
            return Ok(None);
        }
        let Some(mut current) = self.artifacts.get(verdict.id) else {
            return Ok(Some(verdict.clone()));
        };
        if current.quarantine_status != prior_status {
            return Err(DomainError::Conflict(format!(
                "artifact {} quarantine_status changed concurrently (expected {prior_status}); \
                 verdict not applied",
                verdict.id
            )));
        }
        current.quarantine_status = verdict.quarantine_status;
        current.updated_at = verdict.updated_at;
        current.quarantine_window_start = current.quarantine_window_start.or(anchor_fill);
        Ok(Some(current))
    }
}

impl ArtifactLifecyclePort for MockArtifactLifecycle {
    fn commit_transition(
        &self,
        artifact: &Artifact,
        events: AppendEvents,
        metadata: Option<ArtifactMetadata>,
    ) -> BoxFut<'_, DomainResult<AppendResult>> {
        // First, as in the adapter: the pair's identity is a
        // precondition on the arguments, not an outcome of the write.
        if let Err(e) = require_paired_artifact_stream(artifact, &events) {
            return Box::pin(async move { Err(e) });
        }
        // Second, and for the same reason: a batch the production event
        // store would refuse is refused here, before any effect. The
        // commit publishes these events for a later read to decide on,
        // so one the adapter could not have written must not reach a
        // reader through this double either.
        if let Err(e) = validate_batch_for_append(&events) {
            return Box::pin(async move { Err(e) });
        }
        if let Err(e) = self.check_content_failure(artifact, &events, &[], &[]) {
            return Box::pin(async move { Err(e) });
        }
        if let Some(err) = self.next_error.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        if let Err(e) = self.check_expected_version(&events) {
            return Box::pin(async move { Err(e) });
        }
        self.publish_commit(&events);
        let count = events.events.len() as u64;
        // Propagate the metadata into the paired metadata repo (when
        // wired). Done before recording the transition so the
        // post-commit observable state is consistent: a reader that
        // calls `find_visible_by_id` then `batch_metadata` sees both
        // rows or neither — same as the real adapter's transaction.
        if let (Some(meta), Some(repo)) = (
            metadata.as_ref(),
            self.artifact_metadata.lock().unwrap().as_ref(),
        ) {
            repo.insert(meta.clone());
        }
        self.transitions
            .lock()
            .unwrap()
            .push((artifact.clone(), events, metadata));
        self.artifacts.insert(artifact.clone());
        Box::pin(async move {
            Ok(AppendResult {
                stream_position: count.saturating_sub(1),
                global_positions: (0..count).collect(),
            })
        })
    }

    /// Override the lossy default so the mock applies the SAME
    /// column-scoped-write semantics as the real Postgres adapter's
    /// `commit_provenance_verdict` (issue #90): only `quarantine_status` +
    /// `updated_at` land on the queryable mock repo, so a racing verdict
    /// commit built from a stale `Artifact` snapshot cannot clobber
    /// `quarantine_window_start` (or any other column) a concurrently
    /// recorded transition wrote. `self.transitions` still records the
    /// caller's verbatim snapshot — existing assertions on "what the use
    /// case decided to commit" are unaffected; only the queryable
    /// `self.artifacts` projection gets the merge.
    fn commit_provenance_verdict<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        prior_status: QuarantineStatus,
    ) -> BoxFut<'a, DomainResult<AppendResult>> {
        if let Err(e) = require_paired_artifact_stream(artifact, &events) {
            return Box::pin(async move { Err(e) });
        }
        if let Err(e) = validate_batch_for_append(&events) {
            return Box::pin(async move { Err(e) });
        }
        if let Some(err) = self.next_error.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        if let Err(e) = self.check_expected_version(&events) {
            return Box::pin(async move { Err(e) });
        }
        // The conditional status write is resolved BEFORE the transition
        // is recorded, so a `Conflict` leaves no stray entry behind —
        // same ordering as the failure-injection guard above, and same
        // all-or-nothing shape as the adapter's single transaction.
        let merged = match self.merge_verdict_status(artifact, prior_status, None) {
            Ok(m) => m,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        self.publish_commit(&events);
        let count = events.events.len() as u64;
        self.transitions
            .lock()
            .unwrap()
            .push((artifact.clone(), events, None));
        if let Some(m) = merged {
            self.artifacts.insert(m);
        }
        Box::pin(async move {
            Ok(AppendResult {
                stream_position: count.saturating_sub(1),
                global_positions: (0..count).collect(),
            })
        })
    }

    /// Override the lossy default so the mock records the atomic enqueues
    /// and edges (and still performs the transition work) — mirrors the real
    /// Postgres adapter committing the `jobs` rows and the
    /// `content_references` rows in the same transaction.
    ///
    /// The edges go through the paired [`MockContentReferenceIndex`] when one
    /// is wired, **before** anything is recorded and all-or-nothing: that
    /// mock's armed insert failures therefore fail the whole call and leave
    /// no transition, no enqueue, no artifact and no earlier edge behind —
    /// which is the property the adapter gets from the transaction and the
    /// app-layer pins assert here.
    fn commit_transition_with_enqueues<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        metadata: Option<ArtifactMetadata>,
        enqueues: &'a [IngestEnqueue],
        edges: &'a [ContentReference],
    ) -> BoxFut<'a, DomainResult<AppendResult>> {
        let recorded = enqueues.to_vec();
        let recorded_edges = edges.to_vec();
        Box::pin(async move {
            require_paired_artifact_stream(artifact, &events)?;
            // Before the edges, not after: this refusal is about the
            // arguments, and an effect applied ahead of it is an effect a
            // refused commit leaves behind. Publishing the events used to
            // sit below the edge insert, so a batch the double refused had
            // already written this transition's `content_references` rows —
            // state the adapter's rollback never leaves.
            validate_batch_for_append(&events)?;
            // Failure-injection up front (mirrors `commit_transition`), before
            // recording anything, so a forced error leaves no stray enqueue.
            self.check_content_failure(artifact, &events, &recorded, &recorded_edges)?;
            if let Some(err) = self.next_error.lock().unwrap().pop_front() {
                return Err(err);
            }
            self.check_expected_version(&events)?;
            // The edges first, so a failing one aborts before any of the
            // transition's other effects are visible. The real adapter
            // applies them last (the FK needs the artifact row) and gets the
            // same all-or-nothing from the rollback; the mock has no
            // rollback, so it orders the fallible part first instead.
            let paired_refs = self.content_references.lock().unwrap().clone();
            if let Some(refs) = paired_refs {
                refs.insert_all_or_nothing(&recorded_edges).await?;
            }
            self.publish_commit(&events);
            self.ingest_enqueues
                .lock()
                .unwrap()
                .push((artifact.id, recorded));
            self.ingest_edges
                .lock()
                .unwrap()
                .push((artifact.id, recorded_edges));
            let count = events.events.len() as u64;
            if let (Some(meta), Some(repo)) = (
                metadata.as_ref(),
                self.artifact_metadata.lock().unwrap().as_ref(),
            ) {
                repo.insert(meta.clone());
            }
            self.transitions
                .lock()
                .unwrap()
                .push((artifact.clone(), events, metadata));
            self.artifacts.insert(artifact.clone());
            Ok(AppendResult {
                stream_position: count.saturating_sub(1),
                global_positions: (0..count).collect(),
            })
        })
    }

    fn commit_transition_with_score<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        metadata: Option<ArtifactMetadata>,
        score_delta: Option<(Uuid, ScoreDelta)>,
    ) -> BoxFut<'a, DomainResult<AppendResult>> {
        // Record the score delta first, then
        // forward to the legacy `commit_transition` so the rest of
        // the mock state machine (transitions, artifact insert,
        // metadata) keeps working. Failure-injection (`fail_next_commit`)
        // applies BEFORE the score delta is recorded so a forced
        // error doesn't leave a stray delta in the snapshot.
        Box::pin(async move {
            require_paired_artifact_stream(artifact, &events)?;
            validate_batch_for_append(&events)?;
            // Replicate the failure checks up front (mirrors the
            // legacy `commit_transition` path), the content-keyed one
            // included, so a fixture can fail one artifact's commit
            // whichever of the two methods the code under test calls.
            self.check_content_failure(artifact, &events, &[], &[])?;
            if let Some(err) = self.next_error.lock().unwrap().pop_front() {
                return Err(err);
            }
            self.check_expected_version(&events)?;
            if let Some((repo_id, delta)) = score_delta {
                self.score_deltas.lock().unwrap().push((repo_id, delta));
            }
            // Now do the same work as `commit_transition` (event
            // publication and recording, artifact save, metadata)
            // without re-running the failure check.
            self.publish_commit(&events);
            let count = events.events.len() as u64;
            if let (Some(meta), Some(repo)) = (
                metadata.as_ref(),
                self.artifact_metadata.lock().unwrap().as_ref(),
            ) {
                repo.insert(meta.clone());
            }
            self.transitions
                .lock()
                .unwrap()
                .push((artifact.clone(), events, metadata));
            self.artifacts.insert(artifact.clone());
            Ok(AppendResult {
                stream_position: count.saturating_sub(1),
                global_positions: (0..count).collect(),
            })
        })
    }

    fn commit_scan_result_with_score<'a>(
        &'a self,
        artifact: &'a Artifact,
        events: AppendEvents,
        scan_findings_rows: &'a [ScanFindingsRow],
        last_scan_at: DateTime<Utc>,
        score_delta: Option<(Uuid, ScoreDelta)>,
        sbom_components: Option<&'a [SbomComponent]>,
        prior_status: QuarantineStatus,
    ) -> BoxFut<'a, DomainResult<AppendResult>> {
        // Same shape as the with_score variant of
        // commit_transition, but for the scan-result dual-write path.
        let artifact_clone = artifact.clone();
        let events_clone = events.clone();
        let rows = scan_findings_rows.to_vec();
        let count = events_clone.events.len() as u64;
        let sbom_owned: Option<Vec<SbomComponent>> = sbom_components.map(<[_]>::to_vec);

        if let Err(e) = require_paired_artifact_stream(artifact, &events_clone) {
            return Box::pin(async move { Err(e) });
        }
        if let Err(e) = validate_batch_for_append(&events_clone) {
            return Box::pin(async move { Err(e) });
        }
        // Failure injection guard. Mirrors the `commit_transition`
        // path: the failure fires BEFORE any state is recorded, so a
        // forced error doesn't leave a stray entry in the snapshot.
        if let Some(err) = self.next_error.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        if let Err(e) = self.check_expected_version(&events_clone) {
            return Box::pin(async move { Err(e) });
        }

        // Conditional status write resolved before ANY state is recorded
        // (same rationale as the injection guard directly above).
        let merged = match self.merge_verdict_status(
            &artifact_clone,
            prior_status,
            artifact_clone.quarantine_window_start,
        ) {
            Ok(m) => m,
            Err(e) => return Box::pin(async move { Err(e) }),
        };

        // The events become readable here, where every other commit
        // method publishes them: after the last refusal and before the
        // first record. The `append` below is the same batch reaching
        // the store's `appended_batches()` snapshot — the store folds
        // nothing on `append`, so the two are one visibility each and
        // not a double write.
        self.publish_commit(&events_clone);

        if let Some((repo_id, delta)) = score_delta {
            self.score_deltas.lock().unwrap().push((repo_id, delta));
        }
        self.last_scan_at_writes
            .lock()
            .unwrap()
            .push((artifact.id, last_scan_at));
        self.scan_result_commits
            .lock()
            .unwrap()
            .push((last_scan_at, rows.clone()));
        // Record the SBOM-replace surface BEFORE
        // state mutation so tests asserting "no SBOM ⇒ no projection
        // write recorded" see the absence even when the rest of the
        // dual-write path succeeds.
        self.sbom_replace_calls
            .lock()
            .unwrap()
            .push((artifact.id, sbom_owned));
        self.transitions
            .lock()
            .unwrap()
            .push((artifact_clone.clone(), events_clone.clone(), None));
        // Column-scoped / skip-unchanged / conditional merge (issues #90
        // and #108) — see `merge_verdict_status`. `None` means the
        // transition left the status where it was, so nothing is written.
        if let Some(m) = merged {
            self.artifacts.insert(m);
        }

        let event_store = Arc::clone(&self.events);
        let scan_findings = self.scan_findings.lock().unwrap().clone();

        Box::pin(async move {
            event_store.append(events_clone).await?;
            if let Some(sf) = scan_findings.as_ref() {
                if !rows.is_empty() {
                    sf.insert_batch(&rows).await?;
                }
            }
            Ok(AppendResult {
                stream_position: count.saturating_sub(1),
                global_positions: (0..count).collect(),
            })
        })
    }
}

#[cfg(test)]
mod committed_events_are_visible_tests {
    //! What a commit through [`MockArtifactLifecycle`] is: the artifact
    //! **and** the events, both readable afterwards, or neither.
    //!
    //! Visibility was an opt-in (`with_commit_visible_events`) and the
    //! default was to accept the batch and drop it, so "after the
    //! commit, the reader sees nothing" was a property of the double
    //! rather than of the code under test. These tests wire nothing: a
    //! plain [`MockArtifactLifecycle::new`] serves both halves, refuses
    //! a batch production could not write, and — the half that an
    //! opt-in visibility hid — leaves no other effect behind when it
    //! refuses.

    use super::*;
    use hort_domain::entities::scan_policy::SeverityThreshold;
    use hort_domain::events::{PolicyEvaluated, PolicyResult, PolicyViolation};
    use hort_domain::ports::content_reference_index::ContentReference;
    use hort_domain::ports::event_store::{EventToAppend, ReadFrom};

    fn artifact_for_stream() -> Artifact {
        sample_artifact(QuarantineStatus::None)
    }

    fn batch(artifact: &Artifact, event: DomainEvent) -> AppendEvents {
        AppendEvents {
            stream_id: StreamId::artifact(artifact.id),
            expected_version: ExpectedVersion::Any,
            events: vec![EventToAppend::new(event)],
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: Actor::Api(api_actor()),
        }
    }

    fn quarantined(artifact: &Artifact) -> DomainEvent {
        DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
            artifact_id: artifact.id,
            quarantine_window_start: Utc::now(),
        })
    }

    /// An event whose per-field validation passes and whose serialised
    /// envelope is over `MAX_EVENT_JSON_BYTES`: 20 `PolicyViolation`s
    /// each under their own caps aggregate to ~85 KB of JSON. The
    /// production adapter refuses this in `validate_and_serialize`;
    /// while the cap was a private `const` there, the double could not
    /// see the rule and accepted it.
    fn over_cap_event(artifact: &Artifact) -> DomainEvent {
        let violations: Vec<PolicyViolation> = (0..20)
            .map(|i| PolicyViolation {
                rule: format!("rule-{i:03}-{}", "r".repeat(247)),
                severity: SeverityThreshold::Critical,
                message: "d".repeat(4000),
                details: serde_json::Value::Null,
            })
            .collect();
        DomainEvent::PolicyEvaluated(PolicyEvaluated {
            artifact_id: artifact.id,
            policy_id: Uuid::new_v4(),
            result: PolicyResult::Fail,
            violations,
        })
    }

    fn edge(artifact: &Artifact) -> ContentReference {
        ContentReference {
            source_artifact_id: artifact.id,
            target_content_hash: artifact.sha256_checksum.clone(),
            kind: "oci_subject".into(),
            metadata: serde_json::json!({}),
            repository_id: artifact.repository_id,
            recorded_at: Utc::now(),
        }
    }

    /// The default, with nothing wired: the committed batch is on the
    /// stream a reader reads. Read through `read_stream` rather than
    /// `stream_snapshot` because that is the call production makes.
    #[tokio::test]
    async fn a_committed_batch_is_readable_without_asking_for_it() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let lifecycle = MockArtifactLifecycle::new(artifacts, events.clone());
        let artifact = artifact_for_stream();

        lifecycle
            .commit_transition(&artifact, batch(&artifact, quarantined(&artifact)), None)
            .await
            .expect("the commit must succeed");

        let stream = events
            .read_stream(&StreamId::artifact(artifact.id), ReadFrom::Start, 100)
            .await
            .expect("the read must succeed");
        assert_eq!(stream.len(), 1, "{stream:?}");
        assert_eq!(stream[0].stream_position, 0);
        assert!(matches!(
            stream[0].event,
            DomainEvent::ArtifactQuarantined(_)
        ));
    }

    /// Every commit method, not just the two that carried the opt-in:
    /// each one is a single transaction in the adapter, so each one's
    /// events are readable after it.
    #[tokio::test]
    async fn every_commit_method_publishes_its_batch() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let lifecycle = MockArtifactLifecycle::new(artifacts, events.clone());
        let artifact = artifact_for_stream();
        let stream_id = StreamId::artifact(artifact.id);

        lifecycle
            .commit_transition(&artifact, batch(&artifact, quarantined(&artifact)), None)
            .await
            .expect("commit_transition");
        lifecycle
            .commit_transition_with_enqueues(
                &artifact,
                batch(&artifact, quarantined(&artifact)),
                None,
                &[],
                &[],
            )
            .await
            .expect("commit_transition_with_enqueues");
        lifecycle
            .commit_transition_with_score(
                &artifact,
                batch(&artifact, quarantined(&artifact)),
                None,
                None,
            )
            .await
            .expect("commit_transition_with_score");
        lifecycle
            .commit_provenance_verdict(
                &artifact,
                batch(&artifact, quarantined(&artifact)),
                QuarantineStatus::None,
            )
            .await
            .expect("commit_provenance_verdict");
        lifecycle
            .commit_scan_result_with_score(
                &artifact,
                batch(&artifact, quarantined(&artifact)),
                &[],
                Utc::now(),
                None,
                None,
                QuarantineStatus::None,
            )
            .await
            .expect("commit_scan_result_with_score");

        assert_eq!(
            events.stream_snapshot(&stream_id).len(),
            5,
            "one event per commit method, in commit order"
        );
    }

    /// An event the production adapter's `validate_and_serialize` would
    /// reject fails the commit here too. A double that folded it in would
    /// let a later read decide on an event no producer in the system can
    /// write — the `finding_count` / `severity_summary` disagreement that
    /// hid a real divergence behind an impossible corpus.
    #[tokio::test]
    async fn a_batch_production_would_reject_fails_the_commit() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let lifecycle = MockArtifactLifecycle::new(artifacts, events.clone());
        let artifact = artifact_for_stream();

        let err = lifecycle
            .commit_transition(
                &artifact,
                batch(
                    &artifact,
                    DomainEvent::ScanCompleted(ScanCompleted {
                        artifact_id: artifact.id,
                        scanner: "trivy".into(),
                        finding_count: 3,
                        severity_summary: SeveritySummary {
                            critical: 0,
                            high: 0,
                            medium: 0,
                            low: 0,
                            negligible: 0,
                        },
                        findings_blob: None,
                        findings_blob_retained: None,
                        assessment: ScanAssessment::Analysed,
                    }),
                ),
                None,
            )
            .await
            .expect_err("an event validate() rejects must fail the commit");

        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
        assert!(
            events
                .stream_snapshot(&StreamId::artifact(artifact.id))
                .is_empty(),
            "and nothing is folded in"
        );
        assert!(
            lifecycle.committed_transitions().is_empty(),
            "nor recorded as a transition"
        );
    }

    /// The second half of what production refuses, and the half no
    /// double in `hort-app` could reach while the cap was a private
    /// `const` in `hort-adapters-postgres`: every field legal, the
    /// serialised event over the 64 KB cap. Same error variant and same
    /// message as the adapter's, because both consume
    /// `DomainEvent::validate_for_storage`.
    #[tokio::test]
    async fn an_over_cap_batch_fails_the_commit_with_the_adapters_message() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let lifecycle = MockArtifactLifecycle::new(artifacts, events.clone());
        let artifact = artifact_for_stream();
        let event = over_cap_event(&artifact);
        let size = hort_domain::events::stored_payload_envelope(&event)
            .to_string()
            .len();

        let err = lifecycle
            .commit_transition(&artifact, batch(&artifact, event), None)
            .await
            .expect_err("an over-cap event is not storable");

        let DomainError::Validation(msg) = &err else {
            panic!("expected a validation error, got: {err:?}")
        };
        assert_eq!(
            msg,
            &format!("serialized event PolicyEvaluated exceeds 64 KB limit ({size} bytes)"),
        );
        assert!(
            events
                .stream_snapshot(&StreamId::artifact(artifact.id))
                .is_empty(),
            "and nothing is folded in"
        );
    }

    /// The same refusal reaching `MockEventStore::append` directly —
    /// the other round-tripping door into the same streams.
    #[tokio::test]
    async fn append_refuses_an_over_cap_event_too() {
        let events = MockEventStore::new();
        let artifact = artifact_for_stream();
        let err = events
            .append(batch(&artifact, over_cap_event(&artifact)))
            .await
            .expect_err("an over-cap event is not appendable");
        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
        assert!(err.to_string().contains("64 KB"), "{err}");
    }

    /// A refused commit leaves **nothing**: not the events, and not the
    /// `content_references` edges the same call would have written. The
    /// batch check runs before the edge insert for exactly this reason
    /// — a row there is a claim that keeps CAS bytes alive, so an edge
    /// surviving a refused commit is state the adapter's rollback never
    /// leaves.
    #[tokio::test]
    async fn a_refused_commit_leaves_no_content_reference_edges() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let refs = Arc::new(MockContentReferenceIndex::new());
        let lifecycle = MockArtifactLifecycle::new(artifacts, events.clone())
            .with_content_references(Arc::clone(&refs));
        let artifact = artifact_for_stream();

        let err = lifecycle
            .commit_transition_with_enqueues(
                &artifact,
                batch(&artifact, over_cap_event(&artifact)),
                None,
                &[],
                &[edge(&artifact)],
            )
            .await
            .expect_err("an over-cap event is not storable");

        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
        assert_eq!(refs.entry_count(), 0, "the edge must not have been written");
        assert!(lifecycle.ingest_edges().is_empty());
        assert!(events
            .stream_snapshot(&StreamId::artifact(artifact.id))
            .is_empty());
    }
}

#[cfg(test)]
mod verdict_write_anchor_tests {
    //! The anchor half of [`MockArtifactLifecycle`]'s verdict write.
    //!
    //! The adapter's `save_verdict_in_tx` assigns the anchor as
    //! `COALESCE(stored, argument)`: it fills a row that holds none and
    //! leaves a stored one alone, whatever the caller's snapshot says.
    //! The fill direction is pinned at the use-case layer
    //! (`record_scan_result_superseding_verdict_leaves_its_anchor_on_the_row`);
    //! this module pins the other direction on the double directly,
    //! because an app-layer verdict that leaves the status unmoved takes
    //! the skip-unchanged arm and never reaches the anchor at all.

    use super::*;
    use hort_domain::ports::event_store::EventToAppend;

    /// A status-changing scan commit whose snapshot carries a different
    /// anchor from the stored row leaves the stored anchor in place. A
    /// double that let the snapshot win would hand every test built on it
    /// a re-anchored window the adapter never writes.
    #[tokio::test]
    async fn a_status_changing_scan_commit_keeps_the_stored_anchor_over_the_snapshot() {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let lifecycle = MockArtifactLifecycle::new(Arc::clone(&artifacts), events);

        let stored_anchor = Utc::now() - chrono::Duration::days(2);
        let snapshot_anchor = Utc::now() - chrono::Duration::hours(1);
        assert_ne!(stored_anchor, snapshot_anchor, "premise: two anchors");

        let mut row = sample_artifact(QuarantineStatus::ScanIndeterminate);
        row.quarantine_window_start = Some(stored_anchor);
        artifacts.insert(row.clone());

        let mut verdict = row.clone();
        verdict.quarantine_status = QuarantineStatus::Quarantined;
        verdict.quarantine_window_start = Some(snapshot_anchor);
        let batch = AppendEvents {
            stream_id: StreamId::artifact(verdict.id),
            expected_version: ExpectedVersion::Any,
            events: vec![EventToAppend::new(DomainEvent::ArtifactQuarantined(
                ArtifactQuarantined {
                    artifact_id: verdict.id,
                    quarantine_window_start: snapshot_anchor,
                },
            ))],
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: Actor::Api(api_actor()),
        };

        lifecycle
            .commit_scan_result_with_score(
                &verdict,
                batch,
                &[],
                Utc::now(),
                None,
                None,
                QuarantineStatus::ScanIndeterminate,
            )
            .await
            .expect("the commit must succeed");

        let after = artifacts.get(row.id).expect("the row is still seeded");
        assert_eq!(
            after.quarantine_status,
            QuarantineStatus::Quarantined,
            "premise: the status moved, so the write was not skipped"
        );
        assert_eq!(
            after.quarantine_window_start,
            Some(stored_anchor),
            "a stored anchor survives a verdict write whose snapshot holds another"
        );
    }
}

// ---------------------------------------------------------------------------
// MockRepoSecurityScoreRepository
// ---------------------------------------------------------------------------

/// Test mock for the [`RepoSecurityScoreRepository`] outbound port.
///
/// Records every `upsert` call and serves rows from `find` by
/// repository_id. Used by the projector's direct-path tests
/// (`apply` reads-modifies-writes through this mock); the lifecycle
/// dual-write path goes through [`MockArtifactLifecycle::score_deltas`]
/// instead.
pub struct MockRepoSecurityScoreRepository {
    rows: Mutex<HashMap<Uuid, RepoSecurityScore>>,
    upsert_calls: Mutex<Vec<RepoSecurityScore>>,
    next_find_error: Mutex<Option<DomainError>>,
    next_upsert_error: Mutex<Option<DomainError>>,
}

impl MockRepoSecurityScoreRepository {
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            upsert_calls: Mutex::new(Vec::new()),
            next_find_error: Mutex::new(None),
            next_upsert_error: Mutex::new(None),
        }
    }

    /// Pre-seed a row so a subsequent `find` returns it.
    pub fn seed(&self, row: RepoSecurityScore) {
        self.rows.lock().unwrap().insert(row.repository_id, row);
    }

    /// Snapshot of every row passed to `upsert`, in call order.
    pub fn upsert_calls(&self) -> Vec<RepoSecurityScore> {
        self.upsert_calls.lock().unwrap().clone()
    }

    /// Arm the next `find` call to return `Err(err)` instead of a row.
    pub fn fail_next_find(&self, err: DomainError) {
        *self.next_find_error.lock().unwrap() = Some(err);
    }

    /// Arm the next `upsert` call to return `Err(err)` instead of OK.
    pub fn fail_next_upsert(&self, err: DomainError) {
        *self.next_upsert_error.lock().unwrap() = Some(err);
    }
}

impl Default for MockRepoSecurityScoreRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl RepoSecurityScoreRepository for MockRepoSecurityScoreRepository {
    fn upsert<'a>(&'a self, score: &'a RepoSecurityScore) -> BoxFut<'a, DomainResult<()>> {
        if let Some(err) = self.next_upsert_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let cloned = score.clone();
        self.rows
            .lock()
            .unwrap()
            .insert(cloned.repository_id, cloned.clone());
        self.upsert_calls.lock().unwrap().push(cloned);
        Box::pin(async { Ok(()) })
    }

    fn find(&self, repo_id: Uuid) -> BoxFut<'_, DomainResult<Option<RepoSecurityScore>>> {
        if let Some(err) = self.next_find_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let v = self.rows.lock().unwrap().get(&repo_id).cloned();
        Box::pin(async move { Ok(v) })
    }
}

// ---------------------------------------------------------------------------
// MockStoragePort
// ---------------------------------------------------------------------------

/// `AsyncRead` that delivers a fixed prefix of bytes and then fails at
/// EOF instead of signalling end-of-stream.
///
/// This is a faithful, dependency-free reproduction of the failure shape
/// `hort_adapters_storage::VerifyingReader` produces: bytes flow through
/// normally, and the final (would-be-EOF) `poll_read` errors. It
/// intentionally does NOT depend on `hort-adapters-storage` so the
/// per-format adapter-free dep graph is preserved — which makes keeping
/// the two in step a review obligation, not a compile-time one.
///
/// `verdict` decides which of the two failure *classes* is reproduced,
/// and the distinction is the whole point of the double: with `Some`, the
/// error carries a [`CasIntegrityFailure`] payload exactly as a verifying
/// adapter's does, and a consumer can recover the observed digest; with
/// `None`, it is a backend read failure that happens to share the
/// `InvalidData` kind and carries no verdict. A double that only ever
/// produced the first would let a consumer pass its tests by matching on
/// the kind — and a consumer that matched on the kind would read every
/// backend complaint as corruption.
struct TruncatingReader {
    prefix: std::io::Cursor<Vec<u8>>,
    errored: bool,
    verdict: Option<CasIntegrityFailure>,
}

impl TruncatingReader {
    /// Reader whose EOF failure is an integrity verdict: the delivered
    /// bytes are `prefix`, the CAS key claims `expected`, and the
    /// computed digest the verdict carries is the real SHA-256 of what
    /// was delivered — the same value a production verifier would have
    /// accumulated.
    fn verifying(prefix: Vec<u8>, expected: ContentHash) -> Self {
        let computed: ContentHash = hex::encode(Sha256::digest(&prefix))
            .parse()
            .expect("SHA-256 digest is always valid ContentHash hex");
        Self {
            prefix: std::io::Cursor::new(prefix),
            errored: false,
            verdict: Some(CasIntegrityFailure { expected, computed }),
        }
    }

    /// Reader whose EOF failure is a plain backend I/O failure — same
    /// `InvalidData` kind, no verdict attached.
    fn without_verdict(prefix: Vec<u8>) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            errored: false,
            verdict: None,
        }
    }

    fn failure(&self) -> std::io::Error {
        match &self.verdict {
            Some(v) => v.clone().into_io_error(),
            None => std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "simulated backend read failure (no integrity verdict)",
            ),
        }
    }
}

impl AsyncRead for TruncatingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.errored {
            // Defensive: a well-behaved consumer stops after the error,
            // but if polled again keep returning the same error rather
            // than spuriously signalling clean EOF.
            return std::task::Poll::Ready(Err(self.failure()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.prefix).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                if buf.filled().len() == before {
                    // Prefix exhausted — this would be EOF for a normal
                    // reader; instead error, exactly as `VerifyingReader`
                    // does on an EOF hash mismatch.
                    self.errored = true;
                    std::task::Poll::Ready(Err(self.failure()))
                } else {
                    std::task::Poll::Ready(Ok(()))
                }
            }
            other => other,
        }
    }
}

/// In-memory storage mock for use case tests.
///
/// Collects streams into `Vec<u8>` (acceptable in tests — test artifacts are
/// small), computes SHA-256, and stores bytes in a `HashMap`.
#[allow(dead_code)]
pub struct MockStoragePort {
    data: Mutex<HashMap<ContentHash, Vec<u8>>>,
    /// Keys that should appear in `list_all` as `ReadError` — injected by
    /// scrub-use-case tests to exercise the per-item error path without
    /// needing a real filesystem failure.
    list_errors: Mutex<Vec<String>>,
    /// Keys that should appear in `list_all` as a regular `Hash` entry
    /// but have NO corresponding `get()` content — tests exercise the
    /// `missing` path by combining this with a plain hash that no
    /// `data` entry serves.
    missing_keys: Mutex<Vec<ContentHash>>,
    /// Hashes whose stored content has been "tampered" — the map key
    /// is the hash the CAS says the content should be, the value is
    /// the actual (wrong) bytes. Allows the scrub tests to exercise
    /// the `hash_mismatch` path without needing a real collision.
    ///
    /// `get` serves these through a *verifying* reader, like both
    /// production adapters: the wrong bytes flow and the read then fails
    /// at EOF with the integrity verdict. See
    /// [`MockStoragePort::inject_tampered`].
    tampered: Mutex<HashMap<ContentHash, Vec<u8>>>,
    /// Hashes served as raw wrong bytes with **no** verification —
    /// a `StoragePort` implementation that does not honour the ADR 0003
    /// read contract. Distinct from `tampered` because the two drive
    /// different halves of the scrub's classification; see
    /// [`MockStoragePort::inject_tampered_unverified`].
    tampered_unverified: Mutex<HashMap<ContentHash, Vec<u8>>>,
    /// Hashes whose `get` stream fails with a plain backend I/O error —
    /// no integrity verdict attached. See
    /// [`MockStoragePort::inject_read_failure`].
    read_failures: Mutex<HashMap<ContentHash, Vec<u8>>>,
    /// Keys that should appear in `list_all` as `ShardTruncated` —
    /// injected by scrub-use-case tests to
    /// exercise the `shards_truncated` rollup without needing a real
    /// EINTR/`WouldBlock` race.
    shard_truncations: Mutex<Vec<String>>,
    /// Counter incremented on every `put` call — regardless of success or
    /// dedup. Tests that assert "this code path never reaches storage" use
    /// [`put_call_count`] to verify the guard short-circuited.
    put_calls: AtomicUsize,
    /// When set, the next `put` call
    /// returns this error verbatim **after** incrementing
    /// [`put_calls`] and consuming the input stream. Tests asserting
    /// the use case surfaces a CAS-write failure (e.g.
    /// `record_scan_result` aborting before any event-store
    /// append) seed this slot via [`fail_next_put`].
    inject_put_error: Mutex<Option<DomainError>>,
    /// A **persistent** `put` failure: every call returns it, never
    /// drained. Mirrors `inject_get_error`'s posture and exists for the
    /// same reason — a caller that retries (the composite path's
    /// per-constituent attempt bound) must fail on every attempt rather
    /// than recovering on the second, which is what distinguishes "the
    /// store is down" from "one write was unlucky". See
    /// [`MockStoragePort::fail_put_persistent`].
    inject_put_error_always: Mutex<Option<DomainError>>,
    /// When set, the put call whose 1-based ordinal
    /// equals or exceeds the threshold returns the seeded error,
    /// after that call drains and stops being matched. Tests that
    /// need to target a SECOND or later put (e.g. the wheel-metadata
    /// CAS write, which fires after the wheel's primary content put)
    /// use this hook rather than [`fail_next_put`] which would fire
    /// on the first call. Set via [`fail_put_after_calls`].
    inject_put_error_after: Mutex<Option<(usize, DomainError)>>,
    /// CAS serve-path coverage — when set for a given
    /// `ContentHash`, the next `get` for that hash returns a reader
    /// that yields the registered prefix bytes and then an
    /// `io::ErrorKind::InvalidData` error at EOF, instead of the
    /// stored content. This reproduces exactly what
    /// `hort_adapters_storage`'s `VerifyingReader` does when a stored
    /// blob has been tampered (valid bytes flow, then the EOF
    /// hash-mismatch poll yields `InvalidData`). Mirrors the
    /// one-shot, consumed-on-use posture of [`fail_next_put`] /
    /// `inject_put_error`. Used by the format-handler integration
    /// tests asserting a storage integrity error fails the HTTP
    /// transfer rather than serving a clean 200.
    inject_get_truncated: Mutex<HashMap<ContentHash, Vec<u8>>>,
    /// When a hash is registered here, EVERY
    /// `get` for that hash returns `Err(NotFound)` (persistent, NOT
    /// consumed on use). Mirrors the `inject_get_truncated` HashMap shape
    /// but is permanent so a retrying reader (e.g. the provenance
    /// orchestrator's `fetch_bundles` 3-attempt loop) fails on every
    /// attempt rather than recovering on the second. Used to drive the
    /// post-proxy bundle re-read failure arm.
    inject_get_error: Mutex<std::collections::HashSet<ContentHash>>,
    /// Hashes that serve their stored content for a number of further
    /// `get`s and are then gone: every later `get` resolves
    /// `Err(NotFound)`. A blob that one reader read whole and a later
    /// reader of the same record cannot — the CAS losing it in between —
    /// so a test can make two readings of one record diverge. See
    /// [`MockStoragePort::lose_after_reads`].
    lose_after_reads: Mutex<HashMap<ContentHash, usize>>,
    /// Counter incremented on every `get` call — regardless of hit or
    /// miss. Tests that assert "this code path never reads CAS" (e.g.
    /// the provenance cascade re-drive gate: a cascaded constituent's
    /// skip-verify must not re-walk bytes) use [`get_call_count`].
    get_calls: AtomicUsize,
    /// Counter incremented on every `size_of` call — hit, miss or
    /// injected failure. Tests that assert "this bound refused before any
    /// storage round-trip" use [`size_of_call_count`]: a presence probe is
    /// the cheapest I/O on the composite path, so a bound that is supposed
    /// to be decided from a document's own bytes is only shown to be by
    /// the probe count being zero.
    size_of_calls: AtomicUsize,
    /// Counter incremented on every `delete` call — used by the
    /// declared-hash rollback tests to assert the
    /// rollback happened when no other row references the hash, and
    /// was skipped when a row does.
    delete_calls: AtomicUsize,
    /// Hashes observed as `delete` arguments, in call order. Tests that
    /// need to assert WHICH hash was rolled back use this; a bare count
    /// suffices for most cases.
    deleted_hashes: Mutex<Vec<ContentHash>>,
    /// Hashes whose `size_of` returns a backend failure (persistent, NOT
    /// consumed on use) instead of a size or a `NotFound`. Distinct from
    /// `inject_get_error`, which is a `NotFound` — the point of this hook
    /// is the OTHER arm: a store that could not be asked, which a caller
    /// must not read as an absence. See
    /// [`MockStoragePort::fail_size_of`].
    inject_size_of_error: Mutex<std::collections::HashSet<ContentHash>>,
    /// Backend label returned by [`StoragePort::backend_label`]. Defaults
    /// to `"memory"` so scrub-use-case tests can assert the metric's
    /// `backend` label without ambiguity. Tests that explicitly want the
    /// `"filesystem"` or `"object_store"` label override via
    /// [`set_backend_label`].
    backend_label: Mutex<&'static str>,
}

#[allow(dead_code)]
impl MockStoragePort {
    pub fn new() -> Self {
        Self {
            data: Mutex::new(HashMap::new()),
            list_errors: Mutex::new(Vec::new()),
            missing_keys: Mutex::new(Vec::new()),
            tampered: Mutex::new(HashMap::new()),
            tampered_unverified: Mutex::new(HashMap::new()),
            read_failures: Mutex::new(HashMap::new()),
            shard_truncations: Mutex::new(Vec::new()),
            put_calls: AtomicUsize::new(0),
            get_calls: AtomicUsize::new(0),
            size_of_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            deleted_hashes: Mutex::new(Vec::new()),
            backend_label: Mutex::new("memory"),
            inject_put_error: Mutex::new(None),
            inject_put_error_always: Mutex::new(None),
            inject_put_error_after: Mutex::new(None),
            inject_get_truncated: Mutex::new(HashMap::new()),
            inject_get_error: Mutex::new(std::collections::HashSet::new()),
            lose_after_reads: Mutex::new(HashMap::new()),
            inject_size_of_error: Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// Seed a one-shot `put` failure. The
    /// next `put` call increments [`put_calls`], drains the input
    /// stream, then returns `Err(err)`. Cleared after the call so the
    /// next `put` succeeds. Useful for testing that
    /// `record_scan_result` aborts cleanly when the CAS write fails
    /// (no event-store append, no per-finding rows persisted).
    pub fn fail_next_put(&self, err: DomainError) {
        *self.inject_put_error.lock().unwrap() = Some(err);
    }

    /// Arm a **persistent** `put` failure — every call returns `err`.
    pub fn fail_put_persistent(&self, err: DomainError) {
        *self.inject_put_error_always.lock().unwrap() = Some(err);
    }

    /// Make `size_of` for `hash` fail with a backend error — persistent,
    /// not consumed. The point is the arm an absence is NOT: a caller
    /// surveying presence must not read "the store could not be asked" as
    /// "the object is not here".
    pub fn fail_size_of(&self, hash: ContentHash) {
        self.inject_size_of_error.lock().unwrap().insert(hash);
    }

    /// Arm a one-shot `put` failure that fires only
    /// on the `(skip + 1)`-th and later put call.
    ///
    /// The first `skip` puts succeed normally; the next put returns
    /// `Err(err)` and the toggle is consumed (subsequent puts
    /// succeed). Used to target the SECOND put in a sequence (e.g.
    /// the wheel-metadata CAS write that fires after the wheel's
    /// primary content put — see
    /// [`crate::use_cases::ingest_use_case`] wheel-metadata hook).
    /// [`fail_next_put`] does not fit because it would consume on
    /// the first call and fail the wheel's own content put.
    pub fn fail_put_after_calls(&self, skip: usize, err: DomainError) {
        *self.inject_put_error_after.lock().unwrap() = Some((skip, err));
    }

    /// CAS serve-path coverage — arm the next `get` for
    /// `hash` to return a reader that delivers `valid_prefix` and
    /// then yields `io::ErrorKind::InvalidData` at EOF, reproducing
    /// the exact shape `hort_adapters_storage::VerifyingReader`
    /// produces when a stored blob is tampered (the accumulated
    /// SHA-256 does not match the expected `ContentHash`). Consumed
    /// on the next `get` for that hash and then cleared, so a
    /// subsequent `get` falls through to normal stored content.
    /// Mirrors the one-shot posture of [`fail_next_put`]. Used by
    /// the format-handler integration tests asserting a storage
    /// integrity error fails the HTTP transfer (the body stream
    /// errors / truncates before `Content-Length` bytes) rather
    /// than serving a clean, fully-delivered 200.
    pub fn fail_next_get_truncated(&self, hash: ContentHash, valid_prefix: Vec<u8>) {
        self.inject_get_truncated
            .lock()
            .unwrap()
            .insert(hash, valid_prefix);
    }

    /// Register `hash` so EVERY subsequent
    /// `get` for it returns `Err(NotFound)`, permanently (NOT consumed
    /// on use). Unlike [`fail_next_get_truncated`] (one-shot), this fails
    /// a retrying reader on every attempt — required to drive the
    /// provenance orchestrator's post-proxy bundle re-read failure arm,
    /// where `fetch_bundles` retries `FETCH_ATTEMPTS` (3) times and a
    /// one-shot failure would simply recover on the second attempt.
    pub fn fail_get_persistent(&self, hash: ContentHash) {
        self.inject_get_error.lock().unwrap().insert(hash);
    }

    /// Serve `hash` for the next `reads` `get`s, then lose it: every
    /// later `get` for it is `Err(NotFound)`, permanently. The stored
    /// content is untouched until then, so the reads it does serve are
    /// ordinary ones.
    pub fn lose_after_reads(&self, hash: ContentHash, reads: usize) {
        self.lose_after_reads.lock().unwrap().insert(hash, reads);
    }

    /// Return a snapshot of all stored content hashes.
    pub fn stored_hashes(&self) -> Vec<ContentHash> {
        self.data.lock().unwrap().keys().cloned().collect()
    }

    /// Pre-populate storage with content at a known hash (for download tests).
    pub fn insert_content(&self, hash: ContentHash, content: Vec<u8>) {
        self.data.lock().unwrap().insert(hash, content);
    }

    /// Register a synthetic `StreamItem::ReadError` for `list_all` to
    /// yield. Used by scrub-use-case tests to exercise the
    /// `result="read_error"` emission path.
    pub fn inject_list_error(&self, key: impl Into<String>) {
        self.list_errors.lock().unwrap().push(key.into());
    }

    /// Register a hash that `list_all` will report as present but that
    /// `get()` has no bytes for. Used by scrub-use-case tests to
    /// exercise the `result="missing"` emission path.
    pub fn inject_missing(&self, hash: ContentHash) {
        self.missing_keys.lock().unwrap().push(hash);
    }

    /// Register a hash that `list_all` will report as present, and whose
    /// `get()` serves `content` — bytes that hash to something other than
    /// `hash`, simulating a tampered blob. Used by scrub-use-case tests
    /// to exercise the `result="hash_mismatch"` emission path.
    ///
    /// **The reader honours the production read contract** (ADR 0003): the
    /// wrong bytes flow through and the read then fails at EOF with the
    /// integrity verdict, exactly as `FilesystemStorage::get` and
    /// `ObjectStoreStorage::get` do. Handing back a bare `Cursor` over the
    /// wrong bytes instead would exercise a reader shape that no shipped
    /// adapter produces — and a consumer that only works against that
    /// shape passes its tests while being unable to classify a real
    /// corrupted blob at all. Use
    /// [`inject_tampered_unverified`](Self::inject_tampered_unverified)
    /// when the non-verifying shape is deliberately what is under test.
    pub fn inject_tampered(&self, hash: ContentHash, content: Vec<u8>) {
        self.tampered.lock().unwrap().insert(hash, content);
    }

    /// Register a tampered hash served as **raw wrong bytes with no
    /// verification** — a `StoragePort` implementation that does not
    /// honour the ADR 0003 read contract.
    ///
    /// Not the shape of any shipped adapter, and deliberately so: it is
    /// the case the `CasScrubUseCase`'s own re-hash exists to catch, since
    /// a verifier cannot detect its own absence. Scrub tests use this to
    /// prove corruption is still classified when nothing beneath the scrub
    /// checks it.
    pub fn inject_tampered_unverified(&self, hash: ContentHash, content: Vec<u8>) {
        self.tampered_unverified
            .lock()
            .unwrap()
            .insert(hash, content);
    }

    /// Register a hash whose `get()` stream delivers `prefix` and then
    /// fails with a **plain backend I/O error carrying no integrity
    /// verdict** — at the same `io::ErrorKind::InvalidData` a verifying
    /// reader uses.
    ///
    /// The kind collision is the point: a consumer that classified by
    /// `ErrorKind` would call this corruption. It is a read failure, and
    /// the scrub must keep reporting it as one.
    pub fn inject_read_failure(&self, hash: ContentHash, prefix: Vec<u8>) {
        self.read_failures.lock().unwrap().insert(hash, prefix);
    }

    /// Register a synthetic `StreamItem::ShardTruncated` for `list_all`
    /// to yield. Used by scrub-use-case tests
    /// to exercise the `ScrubReport::shards_truncated` rollup without
    /// having to drive a real EINTR/`WouldBlock` race in the
    /// filesystem adapter.
    pub fn inject_shard_truncation(&self, key: impl Into<String>) {
        self.shard_truncations.lock().unwrap().push(key.into());
    }

    /// Override the `backend_label` returned by this mock. Defaults to
    /// `"memory"`; scrub tests that need a catalog-valid label set this
    /// to `"filesystem"` or `"object_store"`.
    pub fn set_backend_label(&self, label: &'static str) {
        *self.backend_label.lock().unwrap() = label;
    }

    /// Number of times `put` has been invoked. Used by tests asserting that
    /// a pre-put validation short-circuit prevented the storage backend
    /// from being touched — the mere fact that `put` returned an `Err`
    /// would not prove this, because other error paths also return `Err`.
    pub fn put_call_count(&self) -> usize {
        self.put_calls.load(Ordering::Relaxed)
    }

    /// Number of times `get` has been invoked (hit or miss). Used by
    /// tests asserting a code path performed NO CAS read — e.g. the
    /// provenance cascade re-drive gate, where a cascaded constituent's
    /// skip-verify must not re-walk its bytes.
    pub fn get_call_count(&self) -> usize {
        self.get_calls.load(Ordering::Relaxed)
    }

    /// Number of times `size_of` has been invoked (hit, miss or injected
    /// failure). Used by tests asserting a bound refused before any
    /// storage round-trip — the constituent-count bound on the composite
    /// path is decided from the manifest's own bytes, and the probe count
    /// is what shows it.
    pub fn size_of_call_count(&self) -> usize {
        self.size_of_calls.load(Ordering::Relaxed)
    }

    /// Number of times `delete` has been invoked. Used by declared-hash
    /// rollback tests to assert both positive
    /// (rollback happened) and negative (blob shared — rollback
    /// skipped) branches.
    pub fn delete_call_count(&self) -> usize {
        self.delete_calls.load(Ordering::Relaxed)
    }

    /// Snapshot of the hashes passed to `delete`, in call order. Cheap
    /// to clone — tests usually inspect the count, this is the
    /// escape hatch for the rare case that needs to verify WHICH hash
    /// was rolled back.
    pub fn deleted_hashes(&self) -> Vec<ContentHash> {
        self.deleted_hashes.lock().unwrap().clone()
    }
}

impl StoragePort for MockStoragePort {
    fn put(
        &self,
        mut stream: Box<dyn AsyncRead + Send + Unpin>,
    ) -> BoxFut<'_, DomainResult<PutResult>> {
        // 1-based call ordinal (this call is the `call_idx`-th put).
        let call_idx = self.put_calls.fetch_add(1, Ordering::Relaxed) + 1;
        // Capture the seeded failure
        // *before* the async block so the slot is consumed eagerly
        // (matches `fail_next_commit`'s posture on
        // `MockArtifactLifecycle`). The seeded error fires only after
        // the input stream has been drained, mirroring the production
        // adapters' streaming-then-fail order.
        let injected = self
            .inject_put_error
            .lock()
            .unwrap()
            .take()
            .or_else(|| self.inject_put_error_always.lock().unwrap().clone());
        // Staggered toggle for targeting the second
        // (or later) put. Consume only when `call_idx > skip`;
        // otherwise leave the toggle armed for a later call.
        let injected_after = {
            let mut guard = self.inject_put_error_after.lock().unwrap();
            if let Some((skip, _)) = guard.as_ref() {
                if call_idx > *skip {
                    guard.take().map(|(_, e)| e)
                } else {
                    None
                }
            } else {
                None
            }
        };
        Box::pin(async move {
            let mut buf = Vec::new();
            stream
                .read_to_end(&mut buf)
                .await
                .map_err(|e| DomainError::Invariant(format!("mock storage read failed: {e}")))?;

            if let Some(err) = injected {
                return Err(err);
            }
            if let Some(err) = injected_after {
                return Err(err);
            }

            let size_bytes = buf.len() as u64;
            let hash_hex = hex::encode(Sha256::digest(&buf));
            let hash: ContentHash = hash_hex
                .parse()
                .map_err(|e| DomainError::Invariant(format!("invalid hash: {e}")))?;

            let mut data = self.data.lock().unwrap();
            let created = !data.contains_key(&hash);
            data.insert(hash.clone(), buf);
            Ok(PutResult {
                hash,
                size_bytes,
                created,
            })
        })
    }

    fn get(
        &self,
        hash: &ContentHash,
    ) -> BoxFut<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
        self.get_calls.fetch_add(1, Ordering::Relaxed);
        // A persistent get failure: when `hash`
        // is registered via `fail_get_persistent`, EVERY `get` for it
        // resolves `Err(NotFound)` (never consumed). This fails a
        // retrying reader on every attempt (the provenance
        // orchestrator's `fetch_bundles` loop), driving the post-proxy
        // bundle re-read failure arm. Checked first so it dominates the
        // truncation / tampered / stored-content paths.
        let lost = match self.lose_after_reads.lock().unwrap().get_mut(hash) {
            Some(0) => true,
            Some(left) => {
                *left -= 1;
                false
            }
            None => false,
        };
        if lost || self.inject_get_error.lock().unwrap().contains(hash) {
            let hash_display = hash.to_string();
            return Box::pin(async move {
                Err(DomainError::NotFound {
                    entity: "content",
                    id: hash_display,
                })
            });
        }
        // CAS serve-path coverage takes highest precedence and
        // is consumed on use: when armed via `fail_next_get_truncated`,
        // return a reader that emits the registered prefix then errors
        // with `io::ErrorKind::InvalidData` at EOF — the exact shape
        // `hort_adapters_storage::VerifyingReader` produces on a tampered
        // blob. `get` itself still resolves `Ok` (the production
        // `download()` use case does not read the stream — the error
        // surfaces only when the HTTP handler streams the body), which
        // is precisely the wiring under test.
        if let Some(prefix) = self.inject_get_truncated.lock().unwrap().remove(hash) {
            let reader = TruncatingReader::verifying(prefix, hash.clone());
            return Box::pin(
                async move { Ok(Box::new(reader) as Box<dyn AsyncRead + Send + Unpin>) },
            );
        }
        // A backend read failure with no integrity verdict, at the same
        // `InvalidData` kind a verifying reader uses — persistent (not
        // consumed) so a retrying consumer fails on every attempt.
        if let Some(prefix) = self.read_failures.lock().unwrap().get(hash).cloned() {
            let reader = TruncatingReader::without_verdict(prefix);
            return Box::pin(
                async move { Ok(Box::new(reader) as Box<dyn AsyncRead + Send + Unpin>) },
            );
        }
        // Tampered entries take precedence over stored content: the mock
        // serves the (wrong) bytes the test pre-registered through a
        // verifying reader, so the consumer sees what a production
        // adapter would hand it — the wrong bytes, then an EOF failure
        // carrying the digest they actually hashed to.
        if let Some(content) = self.tampered.lock().unwrap().get(hash).cloned() {
            let reader = TruncatingReader::verifying(content, hash.clone());
            return Box::pin(
                async move { Ok(Box::new(reader) as Box<dyn AsyncRead + Send + Unpin>) },
            );
        }
        // Wrong bytes with no verification at all — a port implementation
        // that ignores the ADR 0003 read contract.
        let unverified = self.tampered_unverified.lock().unwrap().get(hash).cloned();
        let result = unverified.or_else(|| self.data.lock().unwrap().get(hash).cloned());
        let hash_display = hash.to_string();
        Box::pin(async move {
            match result {
                Some(bytes) => {
                    Ok(Box::new(std::io::Cursor::new(bytes)) as Box<dyn AsyncRead + Send + Unpin>)
                }
                None => Err(DomainError::NotFound {
                    entity: "content",
                    id: hash_display,
                }),
            }
        })
    }

    /// Range-honouring read. The mock slices its in-memory `Vec<u8>`
    /// per the resolved offsets, mirroring the production adapters
    /// without filesystem I/O. Same RFC 7233 §2.1 suffix-clamp rule.
    fn get_range(
        &self,
        hash: &ContentHash,
        range: ByteRange,
    ) -> BoxFut<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
        let bytes = self.data.lock().unwrap().get(hash).cloned();
        let hash_display = hash.to_string();
        Box::pin(async move {
            let Some(bytes) = bytes else {
                return Err(DomainError::NotFound {
                    entity: "content",
                    id: hash_display,
                });
            };
            let size = bytes.len() as u64;
            let (offset, len) = match range {
                ByteRange::Inclusive { start, end } => (start, end - start + 1),
                ByteRange::From { start } => (start, size - start),
                ByteRange::Suffix { last } => {
                    if last >= size {
                        (0, size)
                    } else {
                        (size - last, last)
                    }
                }
            };
            let off = offset as usize;
            let l = len as usize;
            let slice = bytes[off..(off + l)].to_vec();
            Ok(Box::new(std::io::Cursor::new(slice)) as Box<dyn AsyncRead + Send + Unpin>)
        })
    }

    fn exists(&self, hash: &ContentHash) -> BoxFut<'_, DomainResult<bool>> {
        let exists = self.data.lock().unwrap().contains_key(hash);
        Box::pin(async move { Ok(exists) })
    }

    fn delete(&self, hash: &ContentHash) -> BoxFut<'_, DomainResult<()>> {
        self.delete_calls.fetch_add(1, Ordering::Relaxed);
        self.deleted_hashes.lock().unwrap().push(hash.clone());
        let removed = self.data.lock().unwrap().remove(hash).is_some();
        let hash_display = hash.to_string();
        Box::pin(async move {
            if removed {
                Ok(())
            } else {
                Err(DomainError::NotFound {
                    entity: "content",
                    id: hash_display,
                })
            }
        })
    }

    fn size_of(&self, hash: &ContentHash) -> BoxFut<'_, DomainResult<u64>> {
        self.size_of_calls.fetch_add(1, Ordering::Relaxed);
        if self.inject_size_of_error.lock().unwrap().contains(hash) {
            let id = hash.to_string();
            return Box::pin(async move {
                Err(DomainError::Invariant(format!(
                    "storage size_of failed: injected backend failure for {id}"
                )))
            });
        }
        let result = match self.data.lock().unwrap().get(hash) {
            Some(bytes) => Ok(bytes.len() as u64),
            None => Err(DomainError::NotFound {
                entity: "content",
                id: hash.to_string(),
            }),
        };
        Box::pin(async move { result })
    }

    fn list_all(&self) -> BoxFuture<'_, DomainResult<BoxStream<'_, StreamItem>>> {
        // Union of:
        //   - hashes in `data` (normal CAS entries)
        //   - tampered hashes, verifying and unverified (they "exist" per
        //     `list_all` but `get` serves wrong bytes)
        //   - injected read-failure hashes (they "exist" but `get`'s
        //     stream fails with no integrity verdict)
        //   - injected missing hashes (they "exist" per `list_all` but
        //     `get` returns NotFound)
        //   - injected list errors (yield as ReadError before hashes).
        //
        // Duplicates are acceptable — the scrubber is idempotent per
        // hash and the metric count reflects what the stream yields.
        let mut items: Vec<StreamItem> = Vec::new();
        for key in self.list_errors.lock().unwrap().iter() {
            items.push(StreamItem::ReadError {
                key: key.clone(),
                err: DomainError::Invariant("injected list error".into()),
            });
        }
        for key in self.shard_truncations.lock().unwrap().iter() {
            items.push(StreamItem::ShardTruncated {
                key: key.clone(),
                err: DomainError::Invariant("injected shard truncation".into()),
            });
        }
        for h in self.data.lock().unwrap().keys() {
            items.push(StreamItem::Hash(h.clone()));
        }
        for h in self.tampered.lock().unwrap().keys() {
            items.push(StreamItem::Hash(h.clone()));
        }
        for h in self.tampered_unverified.lock().unwrap().keys() {
            items.push(StreamItem::Hash(h.clone()));
        }
        for h in self.read_failures.lock().unwrap().keys() {
            items.push(StreamItem::Hash(h.clone()));
        }
        for h in self.missing_keys.lock().unwrap().iter() {
            items.push(StreamItem::Hash(h.clone()));
        }
        Box::pin(async move {
            let s: BoxStream<'_, StreamItem> = Box::pin(stream::iter(items));
            Ok(s)
        })
    }

    fn backend_label(&self) -> &'static str {
        *self.backend_label.lock().unwrap()
    }
}

// ---------------------------------------------------------------------------
// OCI composition documents
// ---------------------------------------------------------------------------

/// The layer `mediaType` the composition fixtures declare — a gzip tar, the
/// ordinary one and one [`hort_domain::oci::strict_manifest_nomination`]
/// accepts as openable.
pub const OCI_GZIP_LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

/// A single-image OCI manifest **document**, serialised the way it is stored,
/// naming `config` and `layers` in order.
///
/// Shared rather than per-test-module because the composite path's two levels
/// — resolving a composition and acquiring its constituents — have to agree
/// about the document they are reading: the resolution reads these bytes out
/// of CAS and the acquisition fetches exactly the digests they name, so a
/// second copy of this builder is a place for the two to drift apart.
pub fn oci_image_manifest_bytes(config: &ContentHash, layers: &[&ContentHash]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config}"),
            "size": 7,
        },
        "layers": layers.iter().map(|h| serde_json::json!({
            "mediaType": OCI_GZIP_LAYER_MEDIA_TYPE,
            "digest": format!("sha256:{h}"),
            "size": 100,
        })).collect::<Vec<_>>(),
    }))
    .expect("manifest serialises")
}

/// An image **config** document whose `rootfs` declares `diff_ids` entries —
/// one per manifest layer, which is the arity the strict parse checks.
///
/// The values deliberately match no layer digest: a `diff_id` is the digest
/// of the uncompressed tar and a layer digest the digest of the compressed
/// blob, so only the arity is checkable.
pub fn oci_image_config_bytes(diff_ids: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "rootfs": {
            "type": "layers",
            "diff_ids": (0..diff_ids)
                .map(|i| format!("sha256:{:064x}", i + 0xd1ff_0000))
                .collect::<Vec<_>>(),
        },
    }))
    .expect("config serialises")
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub const VALID_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub fn sample_artifact(status: QuarantineStatus) -> Artifact {
    // The stored column is the observation-window
    // anchor — populated for quarantined/rejected fixtures.
    let quarantine_window_start = match status {
        QuarantineStatus::Quarantined | QuarantineStatus::Rejected => Some(Utc::now()),
        _ => None,
    };
    // A `Rejected` sample artifact defaults to the scan-clearable reason
    // so re-evaluation fixtures (ADR 0041 eligibility guard) admit it;
    // every other status carries no rejection reason.
    let rejection_reason = match status {
        QuarantineStatus::Rejected => Some(RejectionReason::Scanner),
        _ => None,
    };
    Artifact {
        id: Uuid::new_v4(),
        repository_id: Uuid::new_v4(),
        name: "my-pkg".into(),
        name_as_published: "my-pkg".into(),
        version: Some("1.0.0".into()),
        path: "my-pkg/1.0.0/my-pkg-1.0.0.tar.gz".into(),
        size_bytes: 2048,
        sha256_checksum: VALID_SHA256.parse().unwrap(),
        sha1_checksum: None,
        md5_checksum: None,
        content_type: "application/gzip".into(),
        quarantine_status: status,
        rejection_reason,
        quarantine_window_start,
        // Transient computed deadline — hydrated by the use-case layer
        // on read paths; fixtures that exercise `Retry-After` set it
        // explicitly.
        quarantine_deadline: None,
        provenance_hold_indefinite: false,
        deleted_at: None,
        upstream_published_at: None,
        uploaded_by: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// The finding-free severity summary — every tier zero. The only shape
/// whose finding count is 0, and the one a clean `ScanCompleted`
/// carries.
pub fn no_findings() -> SeveritySummary {
    SeveritySummary {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        negligible: 0,
    }
}

/// `count` findings, all of them in `tier`.
///
/// Shared by every fixture that builds a `ScanCompleted`, because the
/// tier is the fact those fixtures have to be able to state: against a
/// `Critical` threshold, `High`/`Medium` findings are **present and
/// permitted** while `Critical` ones **block**, and the two cases
/// differ in nothing else. A fixture that takes only a count cannot
/// express the production case where the scanner found things and the
/// verdict let them through — which is exactly the case the release
/// gate's two paths once disagreed about.
pub fn findings_in_tier(count: u32, tier: SeverityThreshold) -> SeveritySummary {
    let mut summary = no_findings();
    match tier {
        SeverityThreshold::Critical => summary.critical = count,
        SeverityThreshold::High => summary.high = count,
        SeverityThreshold::Medium => summary.medium = count,
        SeverityThreshold::Low => summary.low = count,
    }
    summary
}

/// The served set of a route whose protocol speaks exactly `format`.
///
/// What a resolution test passes when the served-format check is not what
/// it exercises: the repository it seeds is of `format`, so the check
/// admits it and the test runs the path it ran before the check existed.
/// A test *of* the check builds the set it needs itself.
pub fn serving(format: RepositoryFormat) -> hort_domain::serving::ServedFormats {
    hort_domain::serving::ServedFormats::declared(format.clone(), [format])
}

pub fn sample_repository() -> Repository {
    Repository {
        id: Uuid::new_v4(),
        key: format!("repo-{}", Uuid::new_v4()),
        name: "Test Repo".into(),
        description: None,
        format: RepositoryFormat::Generic,
        repo_type: RepositoryType::Hosted,
        storage_backend: "filesystem".into(),
        storage_path: "/data/repos/test".into(),
        upstream_url: None,
        index_upstream_url: None,
        is_public: true,
        download_audit_enabled: false,
        replication_priority: ReplicationPriority::OnDemand,
        promotion: None,
        curation_rule_names: Vec::new(),
        index_mode: IndexMode::ReleasedOnly,
        prefetch_policy: PrefetchPolicy::default(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
        managed_by_digest: None,
    }
}

/// The provenance capability set the shipped build derives
/// ([`SHIPPED_PROVENANCE_CAPABLE_FORMATS`]), for the tests of its
/// consumers, which link neither the leaf claim crates nor the format
/// registry. `hort-server`'s `tests/shipped_protocols_agree.rs` holds it
/// equal to the derivation, which `hort-worker`'s composition tests hold to
/// the real verifiers.
pub fn provenance_capable_formats() -> Arc<std::collections::HashSet<String>> {
    Arc::new(
        SHIPPED_PROVENANCE_CAPABLE_FORMATS
            .iter()
            .map(|key| (*key).to_owned())
            .collect(),
    )
}

pub fn api_actor() -> ApiActor {
    ApiActor {
        user_id: Uuid::new_v4(),
    }
}

pub fn dummy_persisted_event(
    stream_id: &StreamId,
    artifact_id: Uuid,
    position: u64,
) -> PersistedEvent {
    PersistedEvent {
        event_id: Uuid::new_v4(),
        stream_id: stream_id.clone(),
        stream_position: position,
        global_position: position + 1,
        event: DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
            artifact_id,
            quarantine_window_start: Utc::now(),
        }),
        correlation_id: Uuid::new_v4(),
        causation_id: None,
        actor: Actor::Api(api_actor()),
        event_version: 1,
        stored_at: Utc::now(),
    }
}

/// Build a `ScanCompleted` `PersistedEvent` carrying `critical` critical
/// findings (and nothing else). Follows the `finding_count == 0 ⇔
/// findings_blob.is_none()` invariant: a non-zero count gets a
/// (placeholder) blob hash, a zero count gets `None`. Shared by every
/// `Rejected`-artifact re-evaluation test — the policy-mutation pass and
/// the curator-invoked `CurationUseCase::reevaluate` both read this
/// event shape via `scan_history::last_scan_completed`.
pub fn persisted_scan_completed(
    artifact_id: Uuid,
    critical: u32,
    stream_position: u64,
) -> PersistedEvent {
    let findings_blob = if critical > 0 {
        Some(VALID_SHA256.parse::<ContentHash>().unwrap())
    } else {
        None
    };
    persisted_on_artifact_stream(
        artifact_id,
        stream_position,
        DomainEvent::ScanCompleted(ScanCompleted {
            artifact_id,
            scanner: "trivy".into(),
            finding_count: critical,
            severity_summary: SeveritySummary {
                critical,
                high: 0,
                medium: 0,
                low: 0,
                negligible: 0,
            },
            findings_blob,
            findings_blob_retained: None,
            assessment: ScanAssessment::Analysed,
        }),
    )
}

/// Build an `ArtifactRejected` `PersistedEvent` carrying `rejected_by`.
/// Every decision on the rejection axis — the curator's waive, the bulk
/// waive's pre-flight, a re-evaluation's eligibility, the timer release —
/// folds the rejections in force from this event shape via
/// `scan_history::condemnations_in_force` / `StreamEvidence` (ADR 0041
/// invariant #6(a), ADR 0007's axis boundary).
pub fn persisted_artifact_rejected(
    artifact_id: Uuid,
    rejected_by: RejectionReason,
    stream_position: u64,
) -> PersistedEvent {
    persisted_on_artifact_stream(
        artifact_id,
        stream_position,
        DomainEvent::ArtifactRejected(ArtifactRejected {
            artifact_id,
            rejected_by,
            reason: "seeded rejection".into(),
        }),
    )
}

/// Build an `ArtifactReleased` `PersistedEvent` with origin `released_by`,
/// attributed the way that origin's validator requires (`Curator` and
/// `Admin` carry a user and a justification; the system origins carry
/// neither) — so a seeded stream holds only a release a producer could
/// have written.
pub fn persisted_artifact_released(
    artifact_id: Uuid,
    released_by: hort_domain::events::ReleaseReason,
    stream_position: u64,
) -> PersistedEvent {
    use hort_domain::events::{ArtifactReleased, ReleaseReason};
    let attributed = matches!(released_by, ReleaseReason::Curator | ReleaseReason::Admin);
    persisted_on_artifact_stream(
        artifact_id,
        stream_position,
        DomainEvent::ArtifactReleased(ArtifactReleased {
            artifact_id,
            released_by,
            released_by_user_id: attributed.then(|| api_actor().user_id),
            justification: attributed.then(|| "seeded release".to_string()),
        }),
    )
}

/// Build the `ArtifactReEvaluated` + `ArtifactQuarantined` pair a policy
/// loosen appends when it re-judges a scan-axis rejection and returns the
/// artifact to the hold while its window is still open — the accepted
/// re-judgement that lifts every condemnation in force, at positions
/// `position` and `position + 1`.
pub fn persisted_in_window_re_judgement(artifact_id: Uuid, position: u64) -> [PersistedEvent; 2] {
    use hort_domain::events::{ArtifactReEvaluated, ReEvaluationTrigger};
    [
        persisted_on_artifact_stream(
            artifact_id,
            position,
            DomainEvent::ArtifactReEvaluated(ArtifactReEvaluated {
                artifact_id,
                policy_id: Uuid::nil(),
                trigger: ReEvaluationTrigger::PolicyUpdated {
                    policy_id: Uuid::nil(),
                },
                previous_status: QuarantineStatus::Rejected,
                new_status: QuarantineStatus::Quarantined,
            }),
        ),
        persisted_on_artifact_stream(
            artifact_id,
            position + 1,
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: Utc::now(),
            }),
        ),
    ]
}

/// The rejections in force on a stream that recorded `reasons` as
/// `ArtifactRejected` events, in order, with nothing lifting them — the
/// evidence a decision folds from such a stream, built through the same
/// domain fold rather than re-stated.
pub fn condemnations_recording(
    reasons: &[RejectionReason],
) -> hort_domain::entities::condemnations::CondemnationsInForce {
    let artifact_id = Uuid::nil();
    let stream: Vec<PersistedEvent> = reasons
        .iter()
        .enumerate()
        .map(|(position, reason)| {
            persisted_artifact_rejected(artifact_id, reason.clone(), position as u64)
        })
        .collect();
    hort_domain::entities::condemnations::CondemnationsInForce::from_events(
        stream.iter().map(|e| &e.event),
    )
}

/// Build a `PolicyEvaluated` `PersistedEvent` carrying `result` — the
/// verdict the scan path appends beside every `ScanCompleted`, and the
/// fact the release gate reads as that scan's verdict.
pub fn persisted_policy_evaluated(
    artifact_id: Uuid,
    result: hort_domain::events::PolicyResult,
    stream_position: u64,
) -> PersistedEvent {
    persisted_on_artifact_stream(
        artifact_id,
        stream_position,
        DomainEvent::PolicyEvaluated(hort_domain::events::PolicyEvaluated {
            artifact_id,
            policy_id: Uuid::new_v4(),
            result,
            violations: Vec::new(),
        }),
    )
}

/// Build an `ArtifactReEvaluated` `PersistedEvent` that moved the
/// artifact from `previous_status` to `new_status` under `trigger`.
///
/// Both directions append one, and a fixture says which it is building
/// by writing what its producer writes: an in-window loosen (or the
/// provenance-misrejection repair) returns the artifact
/// `Rejected → Quarantined`, the first half of a pair whose second half
/// is [`persisted_artifact_requarantined`]; a retroactive tighten re-holds
/// it `previous_status → Rejected`, ahead of the `ArtifactRejected`
/// companion.
pub fn persisted_artifact_re_evaluated(
    artifact_id: Uuid,
    trigger: hort_domain::events::ReEvaluationTrigger,
    previous_status: QuarantineStatus,
    new_status: QuarantineStatus,
    stream_position: u64,
) -> PersistedEvent {
    persisted_on_artifact_stream(
        artifact_id,
        stream_position,
        DomainEvent::ArtifactReEvaluated(hort_domain::events::ArtifactReEvaluated {
            artifact_id,
            policy_id: Uuid::new_v4(),
            trigger,
            previous_status,
            new_status,
        }),
    )
}

/// Build the `ArtifactQuarantined` `PersistedEvent` a return to the hold
/// appends beside its `ArtifactReEvaluated`. The anchor is three days
/// old: a window already running, which is what a return to the hold
/// preserves rather than restarts.
pub fn persisted_artifact_requarantined(artifact_id: Uuid, stream_position: u64) -> PersistedEvent {
    persisted_on_artifact_stream(
        artifact_id,
        stream_position,
        DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
            artifact_id,
            quarantine_window_start: Utc::now() - chrono::Duration::days(3),
        }),
    )
}

/// `produced` as the artifact stream it would be once appended, from
/// position 0, each event refused exactly as the production adapter
/// refuses it ([`DomainEvent::validate_for_storage`]) — so a stream a test
/// seeds with [`MockEventStore::set_stream`] from it holds only events a
/// producer could have written.
///
/// **Each event is its own append** here, with its own correlation id.
/// That is the right shape for a list of independent writes and the
/// wrong one for a producer's multi-event batch: a reader that recognises
/// two events as one write by their shared id and adjacent positions —
/// the provenance-misrejection repair's disproof/companion pairing — reads
/// a producer's pair seeded through this function as **unpaired**. Seed a
/// batch a producer returned through [`persisted_artifact_batches`].
pub fn persisted_artifact_stream(
    artifact_id: Uuid,
    produced: Vec<DomainEvent>,
) -> Vec<PersistedEvent> {
    persisted_artifact_batches(
        artifact_id,
        produced.into_iter().map(|event| vec![event]).collect(),
    )
}

/// `batches` as the artifact stream it would be once each batch was
/// appended in order, from position 0 — each batch **one append**, laid
/// down the way the production adapter writes an `AppendEvents`: its
/// events at consecutive stream positions, every one of them carrying the
/// batch's single correlation id, and each refused exactly as the adapter
/// refuses it ([`DomainEvent::validate_for_storage`]).
///
/// This is the one way this file expresses "these events are one write",
/// and it can express only what the adapter accepts: a batch is a list of
/// individually valid events, which is all the adapter checks, and each
/// batch mints its own id, as every production writer does per append.
/// Hand it the `Vec<DomainEvent>` a producer returned (an entity
/// transition's batch) and the seeded stream holds that write as the store
/// would.
pub fn persisted_artifact_batches(
    artifact_id: Uuid,
    batches: Vec<Vec<DomainEvent>>,
) -> Vec<PersistedEvent> {
    let mut stream = Vec::new();
    for batch in batches {
        let correlation_id = Uuid::new_v4();
        for event in batch {
            event
                .validate_for_storage()
                .unwrap_or_else(|e| panic!("a fixture seeded an event no producer writes: {e}"));
            let mut persisted =
                persisted_on_artifact_stream(artifact_id, stream.len() as u64, event);
            persisted.correlation_id = correlation_id;
            stream.push(persisted);
        }
    }
    stream
}

/// The stream of an artifact a re-evaluation moved back into the hold
/// **without lifting** what was in force: ingested, rejected on
/// `beneath`, rejected again by the scanner on top, then re-judged back
/// to `Quarantined` by a pass that read only the latest reason — the shape
/// a re-evaluation guarded on the latest reason alone left behind. Ends at
/// position 4, the `ArtifactQuarantined` the re-judgement appended.
///
/// The row such a stream belongs to is `Quarantined`, and for any
/// `beneath` that is not scan-clearable the re-judgement is **not** an
/// accepted one: a set holding such a reason is not re-judgeable, so both
/// rejections stay in force.
pub fn persisted_moved_into_hold_over(
    artifact_id: Uuid,
    beneath: RejectionReason,
) -> Vec<PersistedEvent> {
    let [re_evaluated, quarantined] = persisted_in_window_re_judgement(artifact_id, 3);
    vec![
        persisted_on_artifact_stream(
            artifact_id,
            0,
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: Utc::now(),
            }),
        ),
        persisted_artifact_rejected(artifact_id, beneath, 1),
        persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 2),
        re_evaluated,
        quarantined,
    ]
}

/// The envelope every `persisted_*` artifact-stream builder above shares.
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

/// Build a `ProvenanceVerified` `PersistedEvent`. The provenance leg of
/// the release gate (ADR 0027) is `Cleared` iff one of these is anywhere
/// on the artifact's stream, so every test that needs the gate to clear
/// seeds this shape.
pub fn persisted_provenance_verified(artifact_id: Uuid, stream_position: u64) -> PersistedEvent {
    use hort_domain::events::ProvenanceVerified;
    use hort_domain::ports::provenance::SignerIdentity;
    PersistedEvent {
        event_id: Uuid::new_v4(),
        stream_id: StreamId::artifact(artifact_id),
        stream_position,
        global_position: stream_position,
        event: DomainEvent::ProvenanceVerified(ProvenanceVerified {
            artifact_id,
            content_hash: VALID_SHA256.parse().unwrap(),
            backend: "cosign".into(),
            signer: SignerIdentity {
                issuer: "iss".into(),
                san: "san".into(),
            },
            predicate_type: None,
            cascaded_from: None,
        }),
        correlation_id: Uuid::new_v4(),
        causation_id: None,
        actor: hort_domain::events::system_actor(),
        event_version: 1,
        stored_at: Utc::now(),
    }
}

pub fn admin_privileges() -> CallerPrivileges {
    CallerPrivileges {
        is_admin: true,
        is_reviewer: false,
        is_curator: false,
        writable_repository_ids: vec![],
    }
}

pub fn reviewer_privileges() -> CallerPrivileges {
    CallerPrivileges {
        is_admin: false,
        is_reviewer: true,
        is_curator: false,
        writable_repository_ids: vec![],
    }
}

pub fn unprivileged() -> CallerPrivileges {
    CallerPrivileges {
        is_admin: false,
        is_reviewer: false,
        is_curator: false,
        writable_repository_ids: vec![],
    }
}

pub fn write_privileges(repo_ids: Vec<Uuid>) -> CallerPrivileges {
    CallerPrivileges {
        is_admin: false,
        is_reviewer: false,
        is_curator: false,
        writable_repository_ids: repo_ids,
    }
}

// ---------------------------------------------------------------------------
// LayeredComposite
// ---------------------------------------------------------------------------

/// A composite capability shaped like a layered image: a manifest-shaped
/// row is the composition and a blob-shaped row is one of its
/// constituents.
///
/// This is a test double's own answer, handed to a handler double that is
/// meant to compose. It is not a copy of a shipped format's answer — that
/// one is pinned by the format crate's own tests. A test that needs a row
/// to be a constituent says so by wiring a handler that carries this
/// capability. A handler double without it answers *neither* for every
/// shape, exactly as a shipped format without the capability does, so a
/// test cannot reach a constituent by naming a shape alone.
pub struct LayeredComposite;

impl CompositeFormat for LayeredComposite {
    fn composition_kind(&self) -> ArtifactKind {
        ArtifactKind::OciManifest
    }

    fn is_constituent_kind(&self, kind: ArtifactKind) -> bool {
        kind == ArtifactKind::OciBlob
    }
}

// ---------------------------------------------------------------------------
// DottedNumericOrdering
// ---------------------------------------------------------------------------

/// Test-only [`VersionOrdering`]: dot-separated numeric components compared
/// numerically, left to right, a missing component reading as `0`; a
/// component that is not a number compares bytewise after every number, and
/// a whole-string bytewise comparison breaks any remaining tie so the order
/// is total.
///
/// `hort-app` cannot reach a format's real comparator — the comparators sit
/// beside their handlers in `hort-formats`, which depends on this crate — so
/// an application-layer test that needs *an* ordering uses this one. It is
/// deliberately not any format's ordering: what it guarantees is exactly
/// what the use cases depend on (`1.10.0` sorts after `1.9.0`, which a
/// lexicographic comparison gets wrong) and nothing a format adds on top.
/// A test pinning a format's own ordering belongs beside that comparator.
///
/// The format-handler doubles in this crate answer
/// [`VersionDiscovery::version_ordering`] with `&DottedNumericOrdering`.
pub struct DottedNumericOrdering;

impl VersionOrdering for DottedNumericOrdering {
    fn compare(&self, a: &str, b: &str) -> std::cmp::Ordering {
        let mut left = a.split('.');
        let mut right = b.split('.');
        loop {
            let ordering = match (left.next(), right.next()) {
                (None, None) => return a.cmp(b),
                (l, r) => dotted_component_cmp(l.unwrap_or("0"), r.unwrap_or("0")),
            };
            if ordering.is_ne() {
                return ordering;
            }
        }
    }
}

/// One component of [`DottedNumericOrdering`]: numbers before non-numbers,
/// numbers numerically, non-numbers bytewise.
fn dotted_component_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(x), Ok(y)) => x.cmp(&y),
        (Ok(_), Err(_)) => std::cmp::Ordering::Less,
        (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

/// A handler registry of participating [`StubFormatHandler`]s, one under
/// each format the upstream dispatch lists versions for (`npm`, `pypi`,
/// `cargo`, `maven`), each answering [`DottedNumericOrdering`].
///
/// For a test that must hand a use case the registry the composition root
/// passes as `hort_formats::compiled_in_format_handlers()`, from a crate
/// that cannot reach `hort-formats`. A format outside the four resolves no
/// handler, and so no ordering.
pub fn participating_stub_registry() -> HashMap<String, Arc<dyn FormatHandler>> {
    ["npm", "pypi", "cargo", "maven"]
        .into_iter()
        .map(|key| {
            (
                key.to_string(),
                Arc::new(StubFormatHandler::new(key)) as Arc<dyn FormatHandler>,
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The shipped handlers, as the doubles standing in for them declare them
// ---------------------------------------------------------------------------

/// One handler the shipped registry holds, as a double standing in for it
/// declares it: the key it is registered under as its own (`format_key()`)
/// and the formats its `alias_formats()` lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShippedProtocol {
    /// The handler's own `format_key()`.
    pub key: &'static str,
    /// What the handler's `alias_formats()` answers.
    pub aliases: &'static [RepositoryFormat],
}

/// Every handler `hort_formats::compiled_in_format_handlers()` registers,
/// with the aliases each declares — the one statement of those
/// declarations a `hort-app` test reads.
///
/// `hort-app` cannot depend on `hort-formats` (ADR 0008), so a double
/// standing in for a shipped handler cannot ask it what it declares, and a
/// stated copy is the only way to declare it. A copy is a second authority
/// unless something holds it to the first: `hort-server`'s
/// `tests/shipped_protocols_agree.rs` asserts this table equals the
/// registry in both directions — every entry's aliases are exactly its
/// handler's, and every registered handler has an entry.
///
/// What depends on the copy being exact: ingest admits a write only
/// through a handler that declares the repository's format, as its own key
/// or an alias. A double declaring **less** than its handler refuses a
/// write production accepts, and the test standing on it fails. A double
/// declaring **more** admits a write production refuses, and the test
/// standing on it passes over a capability the system does not have —
/// which is why the copy lives here once, and a test names the protocol
/// ([`StubFormatHandler::shipped`], [`shipped_aliases`]) and never its
/// aliases.
pub const SHIPPED_PROTOCOLS: &[ShippedProtocol] = &[
    ShippedProtocol {
        key: "cargo",
        aliases: &[],
    },
    ShippedProtocol {
        key: "maven",
        aliases: &[RepositoryFormat::Gradle],
    },
    ShippedProtocol {
        key: "npm",
        aliases: &[RepositoryFormat::Yarn, RepositoryFormat::Pnpm],
    },
    ShippedProtocol {
        key: "oci",
        aliases: &[],
    },
    ShippedProtocol {
        key: "pypi",
        aliases: &[RepositoryFormat::Poetry],
    },
];

/// The aliases the shipped handler whose own key is `key` declares, as
/// [`SHIPPED_PROTOCOLS`] states them.
///
/// # Panics
///
/// When no shipped handler's own key is `key` — a double standing in for a
/// handler that does not ship has no declaration to copy.
pub fn shipped_aliases(key: &str) -> &'static [RepositoryFormat] {
    let Some(protocol) = SHIPPED_PROTOCOLS.iter().find(|p| p.key == key) else {
        panic!("no shipped handler is registered under `{key}` as its own key");
    };
    protocol.aliases
}

/// Every key the shipped registry files the handler whose own key is
/// `protocol` under: that key and each alias it declares — the registry's
/// `registry_keys_speaking` over [`SHIPPED_PROTOCOLS`].
///
/// # Panics
///
/// As [`shipped_aliases`].
pub fn shipped_keys_speaking(protocol: &str) -> std::collections::HashSet<String> {
    std::iter::once(protocol.to_owned())
        .chain(shipped_aliases(protocol).iter().map(ToString::to_string))
        .collect()
}

/// The protocols whose serving crate states it serves a `type: virtual`
/// repository (`ServingProtocol::SERVES_VIRTUAL`), by their handler's key.
///
/// The second section of the same statement, and a different fact: which
/// protocols serve virtuals is each serving crate's, and which formats
/// that reaches is the handler's ([`shipped_keys_speaking`]) — the two
/// inputs `hort-server`'s `virtual_serve_capable_formats` joins.
/// [`shipped_virtual_serve_formats`] joins them the same way, and
/// `tests/shipped_protocols_agree.rs` holds the join equal to the
/// server's, so an alias a handler gains reaches row 19's test oracle
/// through [`SHIPPED_PROTOCOLS`] alone.
pub const SHIPPED_VIRTUAL_SERVING_PROTOCOLS: &[&str] = &["cargo", "maven", "npm", "pypi"];

/// The protocol whose fetches read `proxy.indexUpstreamUrl`, as the cargo
/// serving crate states it — row 20's input, expanded by
/// [`shipped_index_upstream_url_formats`] as `hort-server`'s
/// `index_upstream_url_formats` expands it.
pub const SHIPPED_INDEX_UPSTREAM_URL_PROTOCOL: &str = "cargo";

/// The protocol whose upstream requests carry `upstreamNamePrefix`, as the
/// upstream proxy adapter states it — row 21's input, expanded by
/// [`shipped_upstream_name_prefix_formats`] as `hort-server`'s
/// `upstream_name_prefix_formats` expands it.
pub const SHIPPED_UPSTREAM_NAME_PREFIX_PROTOCOL: &str = "oci";

/// The registry keys some shipped provenance verifier verifies — keyless
/// and keyed cosign both claim `oci`, nothing else. A verifier's claim is
/// asked about each registry key itself rather than about a protocol, so
/// this is a set of keys, not a protocol to expand.
pub const SHIPPED_PROVENANCE_CAPABLE_FORMATS: &[&str] = &["oci"];

/// The formats a `type: virtual` repository can be served for in the
/// shipped build: every key of each protocol in
/// [`SHIPPED_VIRTUAL_SERVING_PROTOCOLS`].
pub fn shipped_virtual_serve_formats() -> std::collections::HashSet<String> {
    SHIPPED_VIRTUAL_SERVING_PROTOCOLS
        .iter()
        .flat_map(|protocol| shipped_keys_speaking(protocol))
        .collect()
}

/// The formats whose `proxy.indexUpstreamUrl` the shipped build reads.
pub fn shipped_index_upstream_url_formats() -> std::collections::HashSet<String> {
    shipped_keys_speaking(SHIPPED_INDEX_UPSTREAM_URL_PROTOCOL)
}

/// The formats whose `upstreamNamePrefix` the shipped build carries.
pub fn shipped_upstream_name_prefix_formats() -> std::collections::HashSet<String> {
    shipped_keys_speaking(SHIPPED_UPSTREAM_NAME_PREFIX_PROTOCOL)
}

// ---------------------------------------------------------------------------
// StubFormatHandler
// ---------------------------------------------------------------------------

/// Test double for the [`FormatHandler`] port.
///
/// `normalize_name` maps each `(raw, out)` tuple in `map` literally; other
/// inputs pass through unchanged. `format_key` returns the caller-supplied
/// `key`, and `metadata_expected_max_bytes` returns `max_bytes` (defaulting
/// to the trait default of 64 KB via [`StubFormatHandler::new`]).
///
/// Used by both `ArtifactUseCase::list_by_raw_name` drift tests and
/// `IngestUseCase` cap-boundary tests — keep it here rather than duplicating
/// across test modules.
pub struct StubFormatHandler {
    pub key: &'static str,
    pub map: Vec<(&'static str, &'static str)>,
    pub max_bytes: usize,
    /// Metadata strategy the stub declares. Defaults to
    /// [`MetadataStrategy::Inline`] (mirroring the trait default).
    /// Ingest-dispatch tests override to
    /// `HashReference { inline_threshold_bytes }`.
    pub strategy: MetadataStrategy,
    /// Summary the stub returns from `extract_metadata_summary`. When
    /// `None`, the trait default (identity) is used. Tests that need to
    /// distinguish the split-payload write from a verbatim pass-through
    /// set a recognisable sentinel value here.
    pub summary: Option<serde_json::Value>,
    /// Canned return value for `classify_group_member`. When `None` the
    /// trait default (also `None`) is preserved; ingest-hook
    /// tests override to `Some(GroupMembership { ... })` to drive the
    /// ingest post-commit hook through the group-add path.
    pub group_membership: Option<GroupMembership>,
    /// Canned return value for `extract_wheel_metadata_bytes`. When
    /// `None` the trait default (`Ok(None)` — "this format/path doesn't
    /// produce wheel METADATA") is preserved; ingest-
    /// hook tests override via [`WheelMetadataStubBehaviour`] to drive
    /// every branch of the post-`ArtifactIngested` extraction hook.
    pub wheel_metadata: Option<WheelMetadataStubBehaviour>,
    /// Canned return value for `extract_oci_manifest_blob_refs`. When
    /// `None` the trait default (`Ok(Vec::new())`) is preserved;
    /// `OciMembershipEdgeBackfillHandler` tests override via
    /// [`OciMembershipEdgesStubBehaviour`] to drive every branch of the
    /// per-manifest repair sequence.
    pub oci_membership_edges: Option<OciMembershipEdgesStubBehaviour>,
    /// Spec 075 — when `true`, `collision_key` returns the cargo-style fold
    /// (`Some(lower + _→-)`) so the `ingest_direct` registration-collision
    /// gate engages; when `false` (default) it inherits the trait default
    /// (`None`) and the gate is skipped (npm/pypi behaviour).
    pub collision_fold: bool,
    /// Canned answer for `is_provenance_constituent`, returned for every
    /// artifact. `false` (default) mirrors the trait default — "every row
    /// is its own provenance subject", the behaviour of every format
    /// except OCI. Provenance-orchestration tests flip it to `true` to
    /// stand in for an OCI blob row without pulling `hort-formats` into
    /// `hort-app` (the dependency direction forbids it).
    pub provenance_constituent: bool,
    /// Which artifact paths the stub's `VersionDiscovery` group admits
    /// as dependency documents — the gate on the transitive-prefetch
    /// cascade seed.
    ///
    /// `Some(suffixes)`: the stub declares the group
    /// (`version_discovery()` is `Some`) and
    /// `path_carries_dependency_specs` is `true` iff the path ends in
    /// one of them.
    ///
    /// **The default is empty, and that is deliberate.** A stub that
    /// admitted every path would be a format no handler in
    /// `hort-formats` matches — every real one names the single stored
    /// shape that carries its declarations — and it would make a test
    /// asserting a cascade enqueue pass over a path production refuses.
    /// Empty fails closed instead: a test that needs the cascade to
    /// fire names the suffix its own artifact path carries, via
    /// [`with_dependency_document_suffixes`](StubFormatHandler::with_dependency_document_suffixes),
    /// which is also where a fixture's per-format literal belongs
    /// rather than in this always-compiled module (ADR 0008).
    ///
    /// `None`: the stub declares NO `VersionDiscovery` group at all
    /// (`version_discovery()` returns `None`) — the oci / helm / rpm /
    /// debian / generic shape, which has no `extract_dependency_specs`
    /// for a walk to call and must therefore seed no cascade. Set via
    /// [`StubFormatHandler::without_version_discovery`].
    pub dependency_document_suffixes: Option<Vec<&'static str>>,
    /// The [`PayloadAccess`](hort_domain::types::PayloadAccess) variant
    /// each `extract_wheel_metadata_bytes` call was handed, in call
    /// order — read back through
    /// [`StubFormatHandler::wheel_payload_shapes`].
    ///
    /// Which variant arrives is the whole of whether the caller holds
    /// the artifact in memory: `Bytes` can only be built from a slice
    /// somebody already materialised, so observing it *is* observing a
    /// whole-artifact buffer, and observing `ReadSeek` is observing its
    /// absence. A byte count could not tell the two apart.
    wheel_payload_shapes: Arc<Mutex<Vec<WheelPayloadShape>>>,
    /// When `Some(prefix)` the stub keeps an upstream-index cache and
    /// answers `upstream_index_projection_key` with
    /// `{prefix}:{mapping_id}:{package_raw_name}` — the raw name verbatim,
    /// so a test can tell whether the caller handed the member the name
    /// as the protocol carries it. `None` (default) is the trait default:
    /// no cache, no key.
    projection_key_prefix: Option<&'static str>,
    /// When `Some(root)` the stub names the request its own protocol
    /// answers with a package's versions, as
    /// `GET {root}/{repository_key}/{package}` — the request a refusal
    /// points at. `None` (default) is the trait default: it names none.
    native_version_listing_root: Option<&'static str>,
    /// What `alias_formats` answers. Empty (default) is the trait
    /// default. A stub standing in for a shipped handler declares what
    /// that handler declares — ingest admits a repository only if the
    /// handler it is handed declares the repository's format, so a stub
    /// that omits an alias refuses a write production accepts, and one
    /// that adds an alias accepts a write production refuses.
    alias_formats: Vec<RepositoryFormat>,
}

/// Which [`PayloadAccess`](hort_domain::types::PayloadAccess) variant a
/// caller handed [`FormatHandler::extract_wheel_metadata_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WheelPayloadShape {
    /// `PayloadAccess::Bytes` — the caller materialised the whole
    /// artifact before calling.
    Bytes,
    /// `PayloadAccess::ReadStream` — forward-only; the handler has to
    /// buffer it to reach a ZIP's tail-indexed member table.
    ReadStream,
    /// `PayloadAccess::ReadSeek` — seekable and not resident, so the
    /// handler reads the central directory plus one member.
    ReadSeek,
}

/// Canned response shapes for the
/// [`StubFormatHandler`]'s `extract_wheel_metadata_bytes` override.
///
/// Mirrors the production [`PyPiFormatHandler::extract_wheel_metadata_bytes`]'s
/// observed return shape:
///
/// - `EmitBytes(b)` → `Ok(Some(b))` — happy path, the handler returned
///   raw METADATA bytes ready for CAS + `ContentReference`.
/// - `None` → `Ok(None)` — sdist, corrupt-wheel (no `<dist-info>/METADATA`
///   member), or any other "this artifact does not produce PEP 658
///   metadata" non-fatal outcome. The ingest hook treats it as a silent
///   no-op.
/// - `Validation(reason)` → `Err(DomainError::Validation(reason))` —
///   the wheel's METADATA exceeds the 1 MiB cap (the only production
///   path that surfaces `Err(Validation)` today). The ingest hook
///   logs `warn!` and ticks
///   `hort_ingest_total{result="wheel_metadata_extract_failed"}`; the
///   wheel ingest itself remains successful.
#[derive(Debug, Clone)]
pub enum WheelMetadataStubBehaviour {
    /// Return `Ok(Some(bytes))` — happy path.
    EmitBytes(Vec<u8>),
    /// Return `Ok(None)` — non-PEP-658 input (sdist, corrupt wheel).
    None,
    /// Return `Err(DomainError::Validation(reason))` — oversized
    /// METADATA or other validation reject. Non-fatal at the hook.
    Validation(&'static str),
}

/// Canned response shapes for the
/// [`StubFormatHandler`]'s `extract_oci_manifest_blob_refs` override.
/// Mirrors [`WheelMetadataStubBehaviour`]'s shape for the
/// `oci-membership-edge-backfill` handler tests.
#[derive(Debug, Clone)]
pub enum OciMembershipEdgesStubBehaviour {
    /// Return `Ok(refs)` — happy path (possibly empty, e.g. a
    /// config-only manifest with zero layers).
    Edges(Vec<hort_domain::oci::ManifestBlobRef>),
    /// Return `Err(DomainError::Validation(reason))` — the manifest bytes
    /// did not parse (corrupt CAS content, or an index that slipped past
    /// the candidacy filter).
    Validation(&'static str),
}

impl StubFormatHandler {
    /// Build a stub with default `max_bytes = 64 KB` (matches the trait
    /// default). Callers that need a specific cap set the field directly.
    pub fn new(key: &'static str) -> Self {
        Self {
            key,
            map: Vec::new(),
            max_bytes: 64 * 1024,
            strategy: MetadataStrategy::Inline,
            summary: None,
            group_membership: None,
            wheel_metadata: None,
            oci_membership_edges: None,
            collision_fold: false,
            provenance_constituent: false,
            dependency_document_suffixes: Some(Vec::new()),
            wheel_payload_shapes: Arc::new(Mutex::new(Vec::new())),
            projection_key_prefix: None,
            native_version_listing_root: None,
            alias_formats: Vec::new(),
        }
    }

    /// A stub standing in for the shipped handler whose own key is `key`:
    /// that key, and the aliases [`SHIPPED_PROTOCOLS`] states the handler
    /// declares. The other knobs start as [`Self::new`] leaves them.
    ///
    /// # Panics
    ///
    /// When no shipped handler's own key is `key` ([`shipped_aliases`]).
    pub fn shipped(key: &'static str) -> Self {
        Self::new(key).with_alias_formats(shipped_aliases(key).to_vec())
    }

    /// Make this stub declare `aliases` as its `alias_formats` — the
    /// repository formats, besides its own key, it serves. A stub
    /// standing in for a shipped handler is built by [`Self::shipped`]
    /// instead, for the reason on the `alias_formats` field; this is for a
    /// handler no build ships.
    pub fn with_alias_formats(mut self, aliases: Vec<RepositoryFormat>) -> Self {
        self.alias_formats = aliases;
        self
    }

    /// Make this stub name the request its own protocol answers with a
    /// package's versions, `GET {root}/{repository_key}/{package}`.
    pub fn with_native_version_listing(mut self, root: &'static str) -> Self {
        self.native_version_listing_root = Some(root);
        self
    }

    /// Make this stub a format with an upstream-index cache, keyed
    /// `{prefix}:{mapping_id}:{package_raw_name}`.
    pub fn with_projection_key_prefix(mut self, prefix: &'static str) -> Self {
        self.projection_key_prefix = Some(prefix);
        self
    }

    /// Handle onto the recorded payload shapes, cloneable before the
    /// stub is moved into an `Arc<dyn FormatHandler>`.
    pub fn wheel_payload_shapes(&self) -> Arc<Mutex<Vec<WheelPayloadShape>>> {
        Arc::clone(&self.wheel_payload_shapes)
    }

    /// Make this stub declare no `VersionDiscovery` capability group
    /// (ADR 0005) — the oci / helm / rpm / debian / generic shape. Such
    /// a format has no `extract_dependency_specs` at all, so the
    /// transitive-prefetch cascade has nothing to seed over its
    /// artifacts however the repository's policy is configured.
    pub fn without_version_discovery(mut self) -> Self {
        self.dependency_document_suffixes = None;
        self
    }

    /// Replace the artifact-path suffixes this stub admits as dependency
    /// documents (see
    /// [`dependency_document_suffixes`](Self::dependency_document_suffixes)).
    pub fn with_dependency_document_suffixes(mut self, suffixes: Vec<&'static str>) -> Self {
        self.dependency_document_suffixes = Some(suffixes);
        self
    }

    /// Make this stub classify every artifact as a provenance
    /// constituent — the OCI blob-row shape, which can never carry an
    /// attestation of its own.
    pub fn as_provenance_constituent(mut self) -> Self {
        self.provenance_constituent = true;
        self
    }

    /// Spec 075 — make this stub behave like cargo for the
    /// registration-collision gate: `collision_key` returns
    /// `Some(lower + _→-)`.
    pub fn with_collision_fold(mut self) -> Self {
        self.collision_fold = true;
        self
    }

    /// Override the declared expected max; mirrors per-format overrides
    /// like PyPI's 128 KB or cargo's 16 KB.
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Add a `raw -> out` mapping used by `normalize_name`.
    pub fn with_mapping(mut self, raw: &'static str, out: &'static str) -> Self {
        self.map.push((raw, out));
        self
    }

    /// Flip the declared metadata strategy. Split-dispatch tests
    /// set this to `HashReference { inline_threshold_bytes }` to
    /// exercise the split dispatch.
    pub fn with_strategy(mut self, strategy: MetadataStrategy) -> Self {
        self.strategy = strategy;
        self
    }

    /// Pin the summary value returned from `extract_metadata_summary`.
    /// Used by HashReference tests to verify the event + projection
    /// row carry the summary (not the full payload) after the split.
    pub fn with_summary(mut self, summary: serde_json::Value) -> Self {
        self.summary = Some(summary);
        self
    }

    /// Pin the value returned from `classify_group_member` so
    /// ingest-hook tests can drive the group-add
    /// path without a real multi-file format handler.
    pub fn with_group_membership(mut self, membership: GroupMembership) -> Self {
        self.group_membership = Some(membership);
        self
    }

    /// Pin the canned response shape for
    /// [`FormatHandler::extract_wheel_metadata_bytes`]. The hook in
    /// [`IngestUseCase::ingest_inner`] only invokes the trait method on
    /// `.whl`-suffixed paths, so tests that need to exercise a non-`whl`
    /// path don't bother setting this. See [`WheelMetadataStubBehaviour`]
    /// for the per-variant semantics.
    pub fn with_wheel_metadata(mut self, behaviour: WheelMetadataStubBehaviour) -> Self {
        self.wheel_metadata = Some(behaviour);
        self
    }

    /// Pin the canned response shape for
    /// [`FormatHandler::extract_oci_manifest_blob_refs`]. See
    /// [`OciMembershipEdgesStubBehaviour`] for the per-variant semantics.
    pub fn with_oci_membership_edges(mut self, behaviour: OciMembershipEdgesStubBehaviour) -> Self {
        self.oci_membership_edges = Some(behaviour);
        self
    }
}

impl FormatHandler for StubFormatHandler {
    fn format_key(&self) -> &str {
        self.key
    }
    fn alias_formats(&self) -> &[RepositoryFormat] {
        &self.alias_formats
    }
    fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
        unimplemented!("StubFormatHandler does not support parse_download_path")
    }
    fn normalize_name(&self, name: &str) -> String {
        for (raw, out) in &self.map {
            if *raw == name {
                return (*out).to_string();
            }
        }
        name.to_string()
    }
    fn upstream_index_projection_key(
        &self,
        mapping_id: Uuid,
        package_raw_name: &str,
    ) -> Option<String> {
        self.projection_key_prefix
            .map(|prefix| format!("{prefix}:{mapping_id}:{package_raw_name}"))
    }
    fn native_version_listing(&self, repository_key: &str, package: &str) -> Option<String> {
        self.native_version_listing_root
            .map(|root| format!("GET {root}/{repository_key}/{package}"))
    }
    fn collision_key(&self, name: &str) -> Option<String> {
        // Spec 075 — opt into the cargo-style fold only when flagged.
        self.collision_fold
            .then(|| name.to_lowercase().replace('_', "-"))
    }
    fn metadata_expected_max_bytes(&self) -> usize {
        self.max_bytes
    }
    fn metadata_strategy(&self) -> MetadataStrategy {
        self.strategy
    }
    fn extract_metadata_summary(&self, full: &serde_json::Value) -> serde_json::Value {
        self.summary.clone().unwrap_or_else(|| full.clone())
    }
    fn classify_group_member(
        &self,
        _coords: &ArtifactCoords,
        _path: &str,
    ) -> Option<GroupMembership> {
        self.group_membership.clone()
    }
    fn extract_wheel_metadata_bytes(
        &self,
        _coords: &ArtifactCoords,
        payload: hort_domain::types::PayloadAccess<'_>,
    ) -> DomainResult<Option<bytes::Bytes>> {
        self.wheel_payload_shapes
            .lock()
            .unwrap()
            .push(match payload {
                hort_domain::types::PayloadAccess::Bytes(_) => WheelPayloadShape::Bytes,
                hort_domain::types::PayloadAccess::ReadStream(_) => WheelPayloadShape::ReadStream,
                hort_domain::types::PayloadAccess::ReadSeek(_) => WheelPayloadShape::ReadSeek,
            });
        // No override → trait default (Ok(None)). Mirrors every
        // non-PyPI production handler.
        match &self.wheel_metadata {
            None => Ok(None),
            Some(WheelMetadataStubBehaviour::EmitBytes(b)) => {
                Ok(Some(bytes::Bytes::from(b.clone())))
            }
            Some(WheelMetadataStubBehaviour::None) => Ok(None),
            Some(WheelMetadataStubBehaviour::Validation(reason)) => {
                Err(DomainError::Validation((*reason).to_string()))
            }
        }
    }
    fn is_provenance_constituent(&self, _artifact: &Artifact) -> bool {
        self.provenance_constituent
    }
    fn extract_oci_manifest_blob_refs(
        &self,
        _coords: &ArtifactCoords,
        _content: &mut dyn std::io::Read,
    ) -> DomainResult<Vec<hort_domain::oci::ManifestBlobRef>> {
        match &self.oci_membership_edges {
            None => Ok(Vec::new()),
            Some(OciMembershipEdgesStubBehaviour::Edges(refs)) => Ok(refs.clone()),
            Some(OciMembershipEdgesStubBehaviour::Validation(reason)) => {
                Err(DomainError::Validation((*reason).to_string()))
            }
        }
    }
    /// `Some(self)` unless the stub was built with
    /// [`without_version_discovery`](StubFormatHandler::without_version_discovery).
    /// Participation is what a caller reads before asking the group
    /// anything, so a stub standing in for a non-participating format
    /// has to be able to say `None` here rather than answer `false` to
    /// every member.
    fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
        self.dependency_document_suffixes
            .as_ref()
            .map(|_| self as &dyn VersionDiscovery)
    }
}

/// The stub's `VersionDiscovery` group.
///
/// Only
/// [`path_carries_dependency_specs`](VersionDiscovery::path_carries_dependency_specs)
/// carries behaviour — it is the member the ingest and registration
/// paths consult, and the one the cascade-seed gate is written against.
/// The other seven are inert in the sense the trait's own doc
/// prescribes for a participant with nothing to contribute (`None` /
/// `Vec::new()` / `Ok(vec![])`), NOT `unimplemented!`: the walk, the
/// tick and the leaf-ingest each have their own purpose-built doubles
/// in `crates/hort-app/src/task_handlers/`, so a test that reached one
/// of these through the ingest stub would be asking the wrong double —
/// and an inert answer leaves it with an empty result rather than a
/// panic whose stack says nothing about which double it wanted.
impl VersionDiscovery for StubFormatHandler {
    fn extract_upstream_versions(
        &self,
        _body: &mut dyn std::io::Read,
    ) -> DomainResult<Vec<String>> {
        Ok(Vec::new())
    }
    fn upstream_metadata_path(&self, _package: &str) -> Option<String> {
        None
    }
    fn upstream_metadata_accept(&self) -> Vec<String> {
        Vec::new()
    }
    /// `true` iff `path` ends in one of
    /// [`dependency_document_suffixes`](StubFormatHandler::dependency_document_suffixes).
    fn path_carries_dependency_specs(&self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        self.dependency_document_suffixes
            .as_ref()
            .is_some_and(|suffixes| suffixes.iter().any(|s| lower.ends_with(s)))
    }
    fn extract_dependency_specs(
        &self,
        _content: &mut dyn std::io::Read,
    ) -> DomainResult<Vec<DependencySpec>> {
        Ok(Vec::new())
    }
    fn resolve_range_max(&self, _range: &str, _available: &[&str]) -> DomainResult<Option<String>> {
        Ok(None)
    }
    fn download_metadata_requests(&self, _coords: &ArtifactCoords) -> Vec<DownloadMetadataRequest> {
        Vec::new()
    }
    fn download_legs(
        &self,
        _coords: &ArtifactCoords,
        _documents: &dyn FetchedMetadata,
    ) -> DomainResult<DownloadResolution> {
        Err(DomainError::Validation(
            "StubFormatHandler resolves no download leg".into(),
        ))
    }
    fn parse_probed_checksum(
        &self,
        _algorithm: HashAlgorithm,
        _body: &mut dyn std::io::Read,
    ) -> DomainResult<UpstreamPublishedChecksum> {
        Err(DomainError::Validation(
            "StubFormatHandler resolves no download leg".into(),
        ))
    }
    fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
        &DottedNumericOrdering
    }
}

// ---------------------------------------------------------------------------
// MockIdentityProvider
// ---------------------------------------------------------------------------

/// Deterministic [`IdentityProvider`] double for `AuthenticateUseCase` tests.
///
/// Maps known tokens to pre-registered [`IdpClaims`] via
/// [`register_token`](Self::register_token). Tokens not in the map resolve to
/// [`OidcValidationError::SignatureInvalid`] — the same generic "not
/// cryptographically trustworthy" bucket the production OIDC adapter raises
/// on signature failures, so higher layers can test the error path without
/// running real JWT validation. Tests that need a different failure variant
/// (`Expired`, `ClaimMissing(...)`, etc.) use
/// [`register_error`](Self::register_error).
pub struct MockIdentityProvider {
    claims_by_token: Mutex<HashMap<String, IdpClaims>>,
    errors_by_token: Mutex<HashMap<String, OidcValidationError>>,
    /// How many times [`IdentityProvider::validate_token`] was invoked.
    ///
    /// A **count**, not a log of the tokens: a caller that needs to know
    /// *which* token reached the IdP registers an outcome for it and
    /// asserts on that, and a mock is not a place to accumulate
    /// credential-shaped strings. What this answers is the absence
    /// question — a gate that claims to fire "before any IdP call" is
    /// only proved by a zero here, because the status code alone cannot
    /// tell a refusal before the call apart from one after it.
    validate_calls: AtomicUsize,
}

impl MockIdentityProvider {
    pub fn new() -> Self {
        Self {
            claims_by_token: Mutex::new(HashMap::new()),
            errors_by_token: Mutex::new(HashMap::new()),
            validate_calls: AtomicUsize::new(0),
        }
    }

    /// How many times `validate_token` has been called. See
    /// [`Self::validate_calls`].
    pub fn validate_call_count(&self) -> usize {
        self.validate_calls.load(Ordering::SeqCst)
    }

    /// Register `claims` as the result of validating `token`. The mock stores
    /// by value — subsequent `validate_token` calls with the same string
    /// return a clone.
    pub fn register_token(&self, token: &str, claims: IdpClaims) {
        self.claims_by_token
            .lock()
            .unwrap()
            .insert(token.to_string(), claims);
    }

    /// Register a specific [`OidcValidationError`] variant as the result of
    /// validating `token`. Lets middleware classifier tests exercise every
    /// path without spinning up the real OIDC adapter + mock IdP server.
    pub fn register_error(&self, token: &str, err: OidcValidationError) {
        self.errors_by_token
            .lock()
            .unwrap()
            .insert(token.to_string(), err);
    }
}

impl IdentityProvider for MockIdentityProvider {
    fn validate_token(&self, token: &str) -> BoxFuture<'_, Result<IdpClaims, OidcValidationError>> {
        self.validate_calls.fetch_add(1, Ordering::SeqCst);
        // Registered error takes precedence over claims — lets a test
        // "poison" a token that was previously registered with claims.
        if let Some(err) = self.errors_by_token.lock().unwrap().get(token).cloned() {
            return Box::pin(async move { Err(err) });
        }
        let result = self
            .claims_by_token
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .ok_or(OidcValidationError::SignatureInvalid);
        Box::pin(async move { result })
    }
}

// ---------------------------------------------------------------------------
// MockRefRegistryPort — in-memory read-side mock for MutableRef lookups.
// ---------------------------------------------------------------------------

/// Map-backed mock for the read-only [`RefRegistryPort`].
///
/// Keyed by `(repository_id, namespace, ref_name)` — the same triple that
/// `mutable_refs`' unique index enforces. `RefUseCase` tests seed rows via
/// [`insert`](Self::insert) and assert lookups. `find_by_target` is covered
/// for completeness though the use case under test only exercises `find`.
pub struct MockRefRegistryPort {
    refs: Mutex<HashMap<(Uuid, String, String), MutableRef>>,
}

impl MockRefRegistryPort {
    pub fn new() -> Self {
        Self {
            refs: Mutex::new(HashMap::new()),
        }
    }

    /// Seed a [`MutableRef`] into the mock. Overwrites any prior entry
    /// with the same `(repository_id, namespace, ref_name)` key.
    pub fn insert(&self, r: MutableRef) {
        self.refs.lock().unwrap().insert(
            (r.repository_id, r.namespace.clone(), r.ref_name.clone()),
            r,
        );
    }
}

impl RefRegistryPort for MockRefRegistryPort {
    fn find(
        &self,
        repo: Uuid,
        namespace: &str,
        ref_name: &str,
    ) -> BoxFut<'_, DomainResult<MutableRef>> {
        let key = (repo, namespace.to_string(), ref_name.to_string());
        let result =
            self.refs
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or_else(|| DomainError::NotFound {
                    entity: "MutableRef",
                    id: format!("{repo}/{namespace}/{ref_name}"),
                });
        Box::pin(async move { result })
    }

    fn list(&self, repo: Uuid, namespace: &str) -> BoxFut<'_, DomainResult<Vec<MutableRef>>> {
        let ns = namespace.to_string();
        let mut items: Vec<MutableRef> = self
            .refs
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.repository_id == repo && r.namespace == ns)
            .cloned()
            .collect();
        items.sort_by(|a, b| a.ref_name.cmp(&b.ref_name));
        Box::pin(async move { Ok(items) })
    }

    fn find_by_target(
        &self,
        repo: Uuid,
        target: &RefTarget,
    ) -> BoxFut<'_, DomainResult<Vec<MutableRef>>> {
        let target = target.clone();
        let mut items: Vec<MutableRef> = self
            .refs
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.repository_id == repo && r.target == target)
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            a.namespace
                .cmp(&b.namespace)
                .then_with(|| a.ref_name.cmp(&b.ref_name))
        });
        Box::pin(async move { Ok(items) })
    }
}

// ---------------------------------------------------------------------------
// MockRefLifecyclePort — records move/retire calls + applies projection.
// ---------------------------------------------------------------------------

/// One-shot injection queue entry for `move_ref`. Each successive call
/// to the port consumes the front of the queue (if any); when the queue
/// is empty the port proceeds with the default `Committed` path.
///
/// Mirrors [`GroupCommitInjection`] — `RefAlreadyExists` exercises the
/// concurrent-create retry, `Conflict` exercises the ADR 0060
/// append-conflict retry adopted by `RefUseCase::set_existing_with_retry`.
#[derive(Debug, Clone)]
pub enum RefCommitInjection {
    /// Short-circuit the next `move_ref` call with the given outcome
    /// (`Committed` or `RefAlreadyExists`). No projection or event
    /// application happens.
    Outcome(RefCommitOutcome),
    /// Short-circuit the next `move_ref` call with
    /// `Err(DomainError::Conflict(reason))`. When `concurrent_write` is
    /// `Some`, it is written into the shared [`MockRefRegistryPort`]
    /// BEFORE the error is returned — simulating the concurrent
    /// writer whose commit is the reason for this conflict, so a
    /// caller's subsequent re-read observes it deterministically
    /// (no real concurrency / sleep-based timing needed in tests).
    Conflict {
        reason: String,
        concurrent_write: Option<MutableRef>,
    },
    /// Short-circuit the next `move_ref` call with an arbitrary
    /// non-`Conflict` [`DomainError`] — exercises the passthrough
    /// (non-retried) error path.
    Error(DomainError),
}

/// Records each `move_ref` / `retire_ref` call and applies the projection
/// write against a shared [`MockRefRegistryPort`] so assertions can inspect
/// the post-state.
///
/// Mirrors [`MockArtifactLifecycle`]'s shape: two `Mutex<Vec<_>>` of
/// `(entity_post_state, batch)` tuples the tests drain via getter methods,
/// plus atomic call counters so the use case's "no-op short-circuit" test
/// can assert `move_call_count() == 0` after a same-target `set`.
///
/// **Behaviour matches the port contract.** `retire_ref` returns
/// `DomainError::NotFound` when no row exists for the triple — the
/// use case's `retire` test depends on this to assert the `NotFound`
/// propagation without `retire_ref` being called a second time.
pub struct MockRefLifecyclePort {
    refs: Arc<MockRefRegistryPort>,
    moves: Mutex<Vec<(MutableRef, AppendEvents)>>,
    retires: Mutex<Vec<(Uuid, String, String, AppendEvents)>>,
    move_calls: AtomicUsize,
    retire_calls: AtomicUsize,
    /// FIFO queue of injections to apply to `move_ref`. See
    /// [`RefCommitInjection`].
    move_injections: Mutex<Vec<RefCommitInjection>>,
}

impl MockRefLifecyclePort {
    pub fn new(refs: Arc<MockRefRegistryPort>) -> Self {
        Self {
            refs,
            moves: Mutex::new(Vec::new()),
            retires: Mutex::new(Vec::new()),
            move_calls: AtomicUsize::new(0),
            retire_calls: AtomicUsize::new(0),
            move_injections: Mutex::new(Vec::new()),
        }
    }

    /// Enqueue the outcome for the next `move_ref` call. Fires FIFO.
    pub fn inject_move_outcome(&self, outcome: RefCommitOutcome) {
        self.move_injections
            .lock()
            .unwrap()
            .push(RefCommitInjection::Outcome(outcome));
    }

    /// Enqueue a `DomainError::Conflict` for the next `move_ref` call.
    /// Fires FIFO alongside [`Self::inject_move_outcome`]'s queue.
    pub fn inject_move_conflict(&self, reason: impl Into<String>) {
        self.move_injections
            .lock()
            .unwrap()
            .push(RefCommitInjection::Conflict {
                reason: reason.into(),
                concurrent_write: None,
            });
    }

    /// Enqueue an arbitrary non-`Conflict` [`DomainError`] for the next
    /// `move_ref` call.
    pub fn inject_move_error(&self, err: DomainError) {
        self.move_injections
            .lock()
            .unwrap()
            .push(RefCommitInjection::Error(err));
    }

    /// Enqueue a `DomainError::Conflict` for the next `move_ref` call
    /// that ALSO writes `concurrent_write` into the shared registry
    /// before returning — deterministically simulating "a concurrent
    /// writer's commit is why this call lost."
    pub fn inject_move_conflict_with_concurrent_write(
        &self,
        reason: impl Into<String>,
        concurrent_write: MutableRef,
    ) {
        self.move_injections
            .lock()
            .unwrap()
            .push(RefCommitInjection::Conflict {
                reason: reason.into(),
                concurrent_write: Some(concurrent_write),
            });
    }

    /// Snapshot of every `(ref_post_state, batch)` produced by `move_ref`.
    pub fn recorded_moves(&self) -> Vec<(MutableRef, AppendEvents)> {
        self.moves.lock().unwrap().clone()
    }

    /// Snapshot of every `(repo, namespace, ref_name, batch)` retirement.
    pub fn recorded_retires(&self) -> Vec<(Uuid, String, String, AppendEvents)> {
        self.retires.lock().unwrap().clone()
    }

    /// Total invocations of `move_ref`, including the ones that pass the
    /// adapter's idempotence short-circuit. For the mock the in-trait
    /// path always records, so the counter reflects calls delivered by
    /// the use case.
    pub fn move_call_count(&self) -> usize {
        self.move_calls.load(Ordering::Relaxed)
    }

    /// Total invocations of `retire_ref` regardless of outcome.
    pub fn retire_call_count(&self) -> usize {
        self.retire_calls.load(Ordering::Relaxed)
    }
}

impl RefLifecyclePort for MockRefLifecyclePort {
    fn move_ref(
        &self,
        r: MutableRef,
        batch: AppendEvents,
    ) -> BoxFut<'_, DomainResult<RefCommitOutcome>> {
        self.move_calls.fetch_add(1, Ordering::Relaxed);
        // Pop injection FIRST — a race-lost outcome must NOT record a
        // move, NOR mutate the projection.
        let injection = {
            let mut q = self.move_injections.lock().unwrap();
            if q.is_empty() {
                None
            } else {
                Some(q.remove(0))
            }
        };
        if let Some(injection) = injection {
            match injection {
                RefCommitInjection::Outcome(RefCommitOutcome::Committed) => {
                    // Inject a no-op Committed (unused today, but cheap
                    // to support): still records + applies the projection.
                    self.moves.lock().unwrap().push((r.clone(), batch));
                    self.refs.insert(r);
                    return Box::pin(async move { Ok(RefCommitOutcome::Committed) });
                }
                RefCommitInjection::Outcome(RefCommitOutcome::RefAlreadyExists { existing_id }) => {
                    return Box::pin(async move {
                        Ok(RefCommitOutcome::RefAlreadyExists { existing_id })
                    });
                }
                RefCommitInjection::Conflict {
                    reason,
                    concurrent_write,
                } => {
                    if let Some(winner) = concurrent_write {
                        self.refs.insert(winner);
                    }
                    return Box::pin(async move { Err(DomainError::Conflict(reason)) });
                }
                RefCommitInjection::Error(err) => {
                    return Box::pin(async move { Err(err) });
                }
            }
        }
        self.moves.lock().unwrap().push((r.clone(), batch));
        self.refs.insert(r);
        Box::pin(async move { Ok(RefCommitOutcome::Committed) })
    }

    fn retire_ref(
        &self,
        repo: Uuid,
        namespace: &str,
        ref_name: &str,
        batch: AppendEvents,
    ) -> BoxFut<'_, DomainResult<()>> {
        self.retire_calls.fetch_add(1, Ordering::Relaxed);
        let key = (repo, namespace.to_string(), ref_name.to_string());
        let existed = self.refs.refs.lock().unwrap().remove(&key).is_some();
        self.retires.lock().unwrap().push((
            repo,
            namespace.to_string(),
            ref_name.to_string(),
            batch,
        ));
        let id = format!("{repo}/{namespace}/{ref_name}");
        Box::pin(async move {
            if existed {
                Ok(())
            } else {
                Err(DomainError::NotFound {
                    entity: "MutableRef",
                    id,
                })
            }
        })
    }
}

// ---------------------------------------------------------------------------
// MockArtifactGroupRepository — read-side mock keyed by
// (repository_id, canonicalised coords) and (artifact_id).
// ---------------------------------------------------------------------------

/// Canonicalise an [`ArtifactCoords`] to the identity-forming JSON
/// shape the real adapter uses for its unique key. Mirrors
/// `coords_to_canonical_json` in `hort-adapters-postgres::artifact_group_repo`
/// but lives here because `hort-app` cannot depend on the adapter crate.
fn canonicalise_coords_for_mock(c: &ArtifactCoords) -> serde_json::Value {
    // `RepositoryFormat` derives Serialize — match the adapter's
    // `serde_json::to_value` path so tests remain byte-stable with
    // the production key.
    let format = serde_json::to_value(&c.format).expect("RepositoryFormat serialises cleanly");
    serde_json::json!({
        "name": c.name,
        "name_as_published": c.name_as_published,
        "version": c.version,
        "format": format,
    })
}

/// Map-backed mock for the read-only [`ArtifactGroupRepository`] port.
///
/// Keyed by `(repository_id, canonical_coords_json)` — the same key the
/// real adapter's unique index enforces. `ArtifactGroupUseCase` tests
/// seed rows via [`insert`](Self::insert) and assert lookups.
pub struct MockArtifactGroupRepository {
    // group rows keyed by (repository_id, canonical_coords_json).
    by_coords: Mutex<HashMap<(Uuid, String), ArtifactGroup>>,
    // group rows keyed by group id for find_by_member lookup.
    by_id: Mutex<HashMap<Uuid, ArtifactGroup>>,
    // member -> group_id mapping.
    member_index: Mutex<HashMap<Uuid, Uuid>>,
}

impl MockArtifactGroupRepository {
    pub fn new() -> Self {
        Self {
            by_coords: Mutex::new(HashMap::new()),
            by_id: Mutex::new(HashMap::new()),
            member_index: Mutex::new(HashMap::new()),
        }
    }

    /// Seed a group. Overwrites any prior entry with the same
    /// `(repository_id, canonical_coords)` key. Indexes every member
    /// for reverse lookup.
    pub fn insert(&self, g: ArtifactGroup) {
        let key = (
            g.repository_id,
            canonicalise_coords_for_mock(&g.coords).to_string(),
        );
        for m in &g.members {
            self.member_index
                .lock()
                .unwrap()
                .insert(m.artifact_id, g.id);
        }
        self.by_id.lock().unwrap().insert(g.id, g.clone());
        self.by_coords.lock().unwrap().insert(key, g);
    }

    /// Append `member` to the group keyed by `group_id`. Updates both
    /// the coords index and the id index so subsequent `find_by_coords`
    /// / `find_by_member` lookups see the new member.
    pub fn push_member(&self, group_id: Uuid, member: &ArtifactGroupMember) {
        let updated = {
            let mut by_id = self.by_id.lock().unwrap();
            let g = by_id.get_mut(&group_id).expect("group exists");
            g.members.push(member.clone());
            g.clone()
        };
        let key = (
            updated.repository_id,
            canonicalise_coords_for_mock(&updated.coords).to_string(),
        );
        self.member_index
            .lock()
            .unwrap()
            .insert(member.artifact_id, group_id);
        self.by_coords.lock().unwrap().insert(key, updated);
    }

    /// Overwrite a group's `primary_role` in both indexes. Used by
    /// the lifecycle mock after a `primary_role_assigned` UPDATE.
    pub fn set_primary_role(&self, group_id: Uuid, role: &str) {
        let updated = {
            let mut by_id = self.by_id.lock().unwrap();
            let g = by_id.get_mut(&group_id).expect("group exists");
            g.primary_role = role.to_string();
            g.clone()
        };
        let key = (
            updated.repository_id,
            canonicalise_coords_for_mock(&updated.coords).to_string(),
        );
        self.by_coords.lock().unwrap().insert(key, updated);
    }

    /// The repository a seeded group belongs to, by group id. The read
    /// [`MockEventRepositoryResolver`] serves from — see
    /// [`MockArtifactRepository::repository_of`] for why the harness
    /// resolves out of the seeded rows rather than a second map.
    pub fn repository_of(&self, group_id: Uuid) -> Option<Uuid> {
        self.by_id
            .lock()
            .unwrap()
            .get(&group_id)
            .map(|g| g.repository_id)
    }
}

/// [`EventRepositoryResolver`] over the harness's own seeded rows.
///
/// Deliberately **not** a third seedable map: it reads
/// [`MockArtifactRepository`] / [`MockArtifactGroupRepository`], so a
/// test that seeds an artifact has already told the resolver which
/// repository owns it, and the harness cannot drift into a state where
/// the artifact store and the visibility gate disagree. An id with no
/// seeded row is absent from the answer — which is what makes the
/// consumers' fail-closed path testable without a second knob.
pub struct MockEventRepositoryResolver {
    artifacts: Arc<MockArtifactRepository>,
    groups: Arc<MockArtifactGroupRepository>,
    /// FIFO of injected errors. Each call pops the front and returns it
    /// verbatim, so a test can drive a consumer's
    /// resolution-failed arm.
    errors: Mutex<std::collections::VecDeque<DomainError>>,
}

impl MockEventRepositoryResolver {
    #[must_use]
    pub fn new(
        artifacts: Arc<MockArtifactRepository>,
        groups: Arc<MockArtifactGroupRepository>,
    ) -> Self {
        Self {
            artifacts,
            groups,
            errors: Mutex::new(std::collections::VecDeque::new()),
        }
    }

    /// Arm the next resolution call to fail with `err`. Queued, so a
    /// test can arm several consecutive failures.
    pub fn fail_next(&self, err: DomainError) {
        self.errors.lock().unwrap().push_back(err);
    }
}

impl EventRepositoryResolver for MockEventRepositoryResolver {
    fn resolve_event_aggregates<'a>(
        &'a self,
        artifact_ids: &'a [Uuid],
        artifact_group_ids: &'a [Uuid],
    ) -> BoxFuture<'a, DomainResult<EventAggregateRepositories>> {
        if let Some(err) = self.errors.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        let artifacts = artifact_ids
            .iter()
            .filter_map(|id| self.artifacts.repository_of(*id).map(|repo| (*id, repo)))
            .collect();
        let groups = artifact_group_ids
            .iter()
            .filter_map(|id| self.groups.repository_of(*id).map(|repo| (*id, repo)))
            .collect();
        Box::pin(async move {
            Ok(EventAggregateRepositories {
                artifacts,
                artifact_groups: groups,
            })
        })
    }
}

/// [`ConstituentStatusReader`] over the harness's own seeded artifact
/// rows.
///
/// Deliberately **not** a second seedable map, for the same reason
/// [`MockEventRepositoryResolver`] is not: a test that seeds a
/// constituent has already told the deliverability resolution what state
/// that constituent is in, so the harness cannot drift into a state
/// where the artifact store and the gate disagree. A hash with no seeded
/// row is absent from the answer — which is what makes the
/// "absence is not a hold" arm testable without a knob.
///
/// The three decisions it mirrors from the Postgres statement, because a
/// double that answered them differently would let a handler test stand
/// on behaviour production does not have:
///
/// - **repository scope** and **retirement** — served through
///   [`MockArtifactRepository::live_statuses_in_repo`];
/// - **which statuses are terminal** — filtered through
///   `QuarantineStatus::is_terminal`, never a written-out list;
/// - **which verdict wins, and which constituent is named** — the
///   domain's refusal precedence first, then the caller's own closure
///   ordering, so `HEAD` and `GET` name the same constituent.
pub struct MockConstituentStatusReader {
    artifacts: Arc<MockArtifactRepository>,
    /// FIFO of injected errors. Each call pops the front and returns it
    /// verbatim, so a test can drive a consumer's fail-closed arm.
    errors: Mutex<std::collections::VecDeque<DomainError>>,
    calls: AtomicUsize,
}

impl MockConstituentStatusReader {
    #[must_use]
    pub fn new(artifacts: Arc<MockArtifactRepository>) -> Self {
        Self {
            artifacts,
            errors: Mutex::new(std::collections::VecDeque::new()),
            calls: AtomicUsize::new(0),
        }
    }

    /// Arm the next resolution call to fail with `err`. Queued, so a
    /// test can arm several consecutive failures.
    pub fn fail_next(&self, err: DomainError) {
        self.errors.lock().unwrap().push_back(err);
    }

    /// How many times the reader was asked — the handle for the
    /// "one lookup, not one per constituent" assertion. Both port
    /// methods count, because the property is about round trips and not
    /// about which of the two a caller needed.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    /// The ranked answer both port methods are a slice of: one entry per
    /// hash carrying a terminal status, strongest first, ties by the
    /// caller's own position.
    ///
    /// One ranking for both answers, so the double cannot disagree with
    /// itself where production cannot: the `LIMIT 1` statement and the
    /// per-hash one share their CTEs, their binding and their
    /// `(precedence, position)` key, and the adapter has a DB-backed test
    /// pinning that the first per-hash entry is the single answer.
    ///
    /// **Every** live row for a hash is considered, not one of them. A
    /// repository may hold a blob row and a manifest row for the same
    /// bytes with independent statuses; the statements join all of them
    /// and keep the strongest, and a double that read one arbitrary row
    /// would be answering the identity lookup's question instead — the
    /// very confusion the admission path had.
    fn ranked(
        &self,
        repository_id: Uuid,
        constituents: &[ContentHash],
    ) -> Vec<TerminalConstituent> {
        let precedence = terminal_statuses_by_refusal_precedence();
        let mut ranked: Vec<(usize, usize, ContentHash, QuarantineStatus)> = Vec::new();
        for (position, hash) in constituents.iter().enumerate() {
            // One entry per hash: the statement's ranking partitions by
            // the hash and keeps `rank = 1`, so an array that repeats a
            // hash keeps its earliest position — and a manifest may
            // legitimately name the same layer twice.
            if ranked.iter().any(|(_, _, held, _)| held == hash) {
                continue;
            }
            let statuses = self.artifacts.live_statuses_in_repo(repository_id, hash);
            let has_verdict = statuses
                .iter()
                .any(|status| status.carries_content_verdict());
            let strongest = statuses
                .into_iter()
                .filter(|status| !has_verdict || status.carries_content_verdict())
                .filter_map(|status| {
                    // `position` in the derived set is the rank; a status
                    // the predicate does not call terminal is not in it,
                    // which is the filter and never a written-out list.
                    Some((precedence.iter().position(|s| *s == status)?, status))
                })
                .min_by_key(|(rank, _)| *rank);
            if let Some((rank, status)) = strongest {
                ranked.push((rank, position, hash.clone(), status));
            }
        }
        ranked.sort_by_key(|(rank, position, _, _)| (*rank, *position));
        ranked
            .into_iter()
            .map(|(_, _, content_hash, status)| TerminalConstituent {
                content_hash,
                status,
            })
            .collect()
    }

    /// The injected-failure arm, shared by both methods: one FIFO, so a
    /// test arming a failure drives whichever call its consumer makes.
    fn armed_error(&self) -> Option<DomainError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.errors.lock().unwrap().pop_front()
    }
}

impl ConstituentStatusReader for MockConstituentStatusReader {
    fn strongest_terminal_constituent<'a>(
        &'a self,
        repository_id: Uuid,
        constituents: &'a [ContentHash],
    ) -> BoxFut<'a, DomainResult<Option<TerminalConstituent>>> {
        if let Some(err) = self.armed_error() {
            return Box::pin(async move { Err(err) });
        }
        let answer = self.ranked(repository_id, constituents).into_iter().next();
        Box::pin(async move { Ok(answer) })
    }

    fn terminal_constituents<'a>(
        &'a self,
        repository_id: Uuid,
        constituents: &'a [ContentHash],
    ) -> BoxFut<'a, DomainResult<Vec<TerminalConstituent>>> {
        if let Some(err) = self.armed_error() {
            return Box::pin(async move { Err(err) });
        }
        let answer = self.ranked(repository_id, constituents);
        Box::pin(async move { Ok(answer) })
    }
}

/// [`ListDeliverabilityCensus`] over the harness's own seeded artifact
/// rows and membership edges.
///
/// Deliberately **not** a seedable answer map, for the same reason
/// [`MockConstituentStatusReader`] is not: a test that seeds an entry's
/// closure has already told the census what it needs, so the harness
/// cannot drift into a state where the artifact store, the edge
/// projection and the gate disagree. A candidate with no seeded row is
/// absent from the answer — which is what makes the "absence is not a
/// verdict" arm testable without a knob.
///
/// The four decisions it mirrors from the Postgres statement, because a
/// double that answered them differently would let a handler test stand
/// on behaviour production does not have:
///
/// - **where the closure comes from** — the `content_references` edges
///   the harness holds, restricted to
///   [`CLOSURE_EDGE_KINDS`], descended transitively;
/// - **repository scope** and **retirement** — served through
///   [`MockArtifactRepository::live_row_in_repo`], on the descent and on
///   the verdict alike;
/// - **which statuses are terminal** — filtered through
///   `QuarantineStatus::is_terminal`, never a written-out list;
/// - **termination** — a `seen` set, the in-memory equal of the
///   statement's `UNION` distinctness, so a cyclic edge set answers
///   instead of spinning.
pub struct MockListDeliverabilityCensus {
    artifacts: Arc<MockArtifactRepository>,
    content_references: Arc<MockContentReferenceIndex>,
    /// FIFO of injected errors. Each call pops the front and returns it
    /// verbatim, so a test can drive a consumer's fail-closed arm.
    errors: Mutex<std::collections::VecDeque<DomainError>>,
    calls: AtomicUsize,
    last_candidates: Mutex<Vec<ContentHash>>,
}

impl MockListDeliverabilityCensus {
    #[must_use]
    pub fn new(
        artifacts: Arc<MockArtifactRepository>,
        content_references: Arc<MockContentReferenceIndex>,
    ) -> Self {
        Self {
            artifacts,
            content_references,
            errors: Mutex::new(std::collections::VecDeque::new()),
            calls: AtomicUsize::new(0),
            last_candidates: Mutex::new(Vec::new()),
        }
    }

    /// Arm the next census call to fail with `err`. Queued, so a test
    /// can arm several consecutive failures.
    pub fn fail_next(&self, err: DomainError) {
        self.errors.lock().unwrap().push_back(err);
    }

    /// How many times the census was asked — the handle for the
    /// "one call for the batch, not one per entry" assertion.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    /// The candidate set the most recent call carried, in the caller's
    /// own order. The handle for asserting **which** entries a surface
    /// asked about — e.g. that a `tags/list` page left its
    /// version-targeted refs out of the ask entirely.
    pub fn last_candidates(&self) -> Vec<ContentHash> {
        self.last_candidates.lock().unwrap().clone()
    }
}

impl ListDeliverabilityCensus for MockListDeliverabilityCensus {
    fn non_deliverable_in<'a>(
        &'a self,
        repository_id: Uuid,
        candidates: &'a [ContentHash],
    ) -> BoxFut<'a, DomainResult<std::collections::HashSet<ContentHash>>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        *self.last_candidates.lock().unwrap() = candidates.to_vec();
        if let Some(err) = self.errors.lock().unwrap().pop_front() {
            return Box::pin(async move { Err(err) });
        }
        let mut withheld: std::collections::HashSet<ContentHash> = std::collections::HashSet::new();
        for candidate in candidates {
            // Breadth-first over the candidate's own hash plus its
            // membership closure, stopping at hashes already visited —
            // the statement's `UNION` distinctness.
            let mut seen: std::collections::HashSet<ContentHash> =
                std::collections::HashSet::from([candidate.clone()]);
            let mut frontier: Vec<ContentHash> = vec![candidate.clone()];
            while let Some(member) = frontier.pop() {
                let Some((source_id, status)) =
                    self.artifacts.live_row_in_repo(repository_id, &member)
                else {
                    // Absent — not local yet, or retired. Neither a
                    // verdict nor a node with edges to descend.
                    continue;
                };
                if status.is_terminal() {
                    withheld.insert(candidate.clone());
                    break;
                }
                for target in self.content_references.closure_targets_of(
                    repository_id,
                    source_id,
                    &CLOSURE_EDGE_KINDS,
                ) {
                    if seen.insert(target.clone()) {
                        frontier.push(target);
                    }
                }
            }
        }
        Box::pin(async move { Ok(withheld) })
    }
}

impl ArtifactGroupRepository for MockArtifactGroupRepository {
    fn find_by_coords(
        &self,
        repo: Uuid,
        coords: &ArtifactCoords,
    ) -> BoxFuture<'_, DomainResult<Option<ArtifactGroup>>> {
        let key = (repo, canonicalise_coords_for_mock(coords).to_string());
        let result = self.by_coords.lock().unwrap().get(&key).cloned();
        Box::pin(async move { Ok(result) })
    }

    fn find_by_member(
        &self,
        artifact_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Option<ArtifactGroup>>> {
        let gid = self.member_index.lock().unwrap().get(&artifact_id).copied();
        let result = gid.and_then(|id| self.by_id.lock().unwrap().get(&id).cloned());
        Box::pin(async move { Ok(result) })
    }

    fn list_distinct_names(
        &self,
        repo: Uuid,
        primary_role: &str,
        after: Option<&str>,
        limit: u32,
    ) -> BoxFuture<'_, DomainResult<Vec<String>>> {
        let after = after.unwrap_or("").to_string();
        let primary_role = primary_role.to_string();
        let mut names: Vec<String> = self
            .by_id
            .lock()
            .unwrap()
            .values()
            .filter(|g| g.repository_id == repo && g.primary_role == primary_role)
            .map(|g| g.coords.name.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .filter(|n| n.as_str() > after.as_str())
            .collect();
        names.sort();
        let items: Vec<String> = names.into_iter().take(limit as usize).collect();
        Box::pin(async move { Ok(items) })
    }
}

// ---------------------------------------------------------------------------
// MockArtifactGroupLifecyclePort — records commit calls, applies the
// projection write against a shared `MockArtifactGroupRepository`, and
// supports injection of `GroupAlreadyExists` outcomes so the retry loop
// in `ArtifactGroupUseCase::add_member` is testable without a live DB.
// ---------------------------------------------------------------------------

/// One-shot injection queue entry for `commit_member_added`. Each
/// successive call to the port consumes the front of the queue (if
/// any); when the queue is empty the port proceeds with the default
/// Committed path.
#[derive(Debug, Clone)]
pub enum GroupCommitInjection {
    /// Short-circuit the next `commit_member_added` call with
    /// `Ok(GroupAlreadyExists { existing_id })`. No projection or event
    /// application happens.
    AlreadyExists { existing_id: Uuid },
    /// Short-circuit the next `commit_member_added` call with
    /// `Err(DomainError::Conflict(reason))` — used to exercise the
    /// primary-role-assign race path without needing a live DB.
    Conflict { reason: String },
}

pub struct MockArtifactGroupLifecyclePort {
    groups: Arc<MockArtifactGroupRepository>,
    /// Recorded `(change_summary, batch)` for every accepted call.
    /// `change_summary` projects `GroupMemberCommit` to a small
    /// serialisable-in-tests struct; the use case's retry loop is
    /// exercised by asserting on this log.
    commits: Mutex<Vec<RecordedCommit>>,
    removes: Mutex<Vec<(Uuid, Uuid, AppendEvents)>>,
    commit_calls: AtomicUsize,
    remove_calls: AtomicUsize,
    injections: Mutex<Vec<GroupCommitInjection>>,
}

/// Snapshot of one `commit_member_added` call. Only the parts tests
/// inspect — assertions against the entire `GroupMemberCommit` would
/// over-specify and block harmless refactors.
#[derive(Debug, Clone)]
pub struct RecordedCommit {
    pub new_group_id: Option<Uuid>,
    pub member_role: String,
    pub member_artifact_id: Uuid,
    pub primary_role_assigned: Option<String>,
    pub batch: AppendEvents,
}

impl MockArtifactGroupLifecyclePort {
    pub fn new(groups: Arc<MockArtifactGroupRepository>) -> Self {
        Self {
            groups,
            commits: Mutex::new(Vec::new()),
            removes: Mutex::new(Vec::new()),
            commit_calls: AtomicUsize::new(0),
            remove_calls: AtomicUsize::new(0),
            injections: Mutex::new(Vec::new()),
        }
    }

    /// Enqueue an injection that the next `commit_member_added` call
    /// will consume. Injections fire in FIFO order.
    pub fn inject(&self, injection: GroupCommitInjection) {
        self.injections.lock().unwrap().push(injection);
    }

    pub fn recorded_commits(&self) -> Vec<RecordedCommit> {
        self.commits.lock().unwrap().clone()
    }

    pub fn recorded_removes(&self) -> Vec<(Uuid, Uuid, AppendEvents)> {
        self.removes.lock().unwrap().clone()
    }

    pub fn commit_call_count(&self) -> usize {
        self.commit_calls.load(Ordering::Relaxed)
    }

    pub fn remove_call_count(&self) -> usize {
        self.remove_calls.load(Ordering::Relaxed)
    }
}

impl ArtifactGroupLifecyclePort for MockArtifactGroupLifecyclePort {
    fn commit_member_added(
        &self,
        change: GroupMemberCommit,
        batch: AppendEvents,
    ) -> BoxFuture<'_, DomainResult<GroupCommitOutcome>> {
        self.commit_calls.fetch_add(1, Ordering::Relaxed);
        // Pop injection FIRST — a `GroupAlreadyExists` or `Conflict`
        // return must NOT record a commit, NOR mutate the projection.
        let injection = {
            let mut q = self.injections.lock().unwrap();
            if q.is_empty() {
                None
            } else {
                Some(q.remove(0))
            }
        };
        if let Some(inj) = injection {
            return match inj {
                GroupCommitInjection::AlreadyExists { existing_id } => {
                    Box::pin(
                        async move { Ok(GroupCommitOutcome::GroupAlreadyExists { existing_id }) },
                    )
                }
                GroupCommitInjection::Conflict { reason } => {
                    Box::pin(async move { Err(DomainError::Conflict(reason)) })
                }
            };
        }

        // Default happy path: apply the projection write so subsequent
        // `find_by_coords` / `find_by_member` calls see the change.
        if let Some(g) = &change.new_group {
            self.groups.insert(g.clone());
        }
        if let Some(role) = &change.primary_role_assigned {
            // Need the target group id — recover from `new_group`
            // when first-placement, else from the member's already-
            // resolved group (use case carries it via new_group=None
            // + the lifecycle call path — retrievable from the batch's
            // stream id).
            let gid = change
                .new_group
                .as_ref()
                .map(|g| g.id)
                .unwrap_or(batch.stream_id.entity_id);
            self.groups.set_primary_role(gid, role);
        }
        // Append the member to whichever group this call targets.
        let target_group_id = change
            .new_group
            .as_ref()
            .map(|g| g.id)
            .unwrap_or(batch.stream_id.entity_id);
        self.groups.push_member(target_group_id, &change.member);

        self.commits.lock().unwrap().push(RecordedCommit {
            new_group_id: change.new_group.as_ref().map(|g| g.id),
            member_role: change.member.role.clone(),
            member_artifact_id: change.member.artifact_id,
            primary_role_assigned: change.primary_role_assigned.clone(),
            batch,
        });
        Box::pin(async move { Ok(GroupCommitOutcome::Committed) })
    }

    fn commit_member_removed(
        &self,
        group_id: Uuid,
        artifact_id: Uuid,
        batch: AppendEvents,
    ) -> BoxFuture<'_, DomainResult<()>> {
        self.remove_calls.fetch_add(1, Ordering::Relaxed);
        self.removes
            .lock()
            .unwrap()
            .push((group_id, artifact_id, batch));
        Box::pin(async move { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// MockStatefulUploadStagingPort — in-memory HashMap mock for the
// three-phase / chunked stateful upload scratch-space. The real adapter
// writes to disk; the mock keeps the bytes in a `HashMap<Uuid, Vec<u8>>`
// — same address shape, same idempotent-delete contract, zero filesystem
// cost for unit tests.
// ---------------------------------------------------------------------------

/// In-memory mock for [`StatefulUploadStagingPort`]. Writes land at the
/// caller's asserted offset in a `Vec<u8>` per `(owner, session id)`;
/// `stream_read` returns an `AsyncRead` wrapping a cursor over the bytes;
/// `delete` is idempotent; `list` reports each entry's owner and the
/// time of its last write. Matches the real
/// `FilesystemStatefulUploadStaging`'s semantics — including the gap
/// refusal, the unaccounted-tail truncation, the `truncated` over-budget
/// signal and owner separation — without touching disk.
pub struct MockStatefulUploadStagingPort {
    chunks: Mutex<HashMap<(StagingOwner, Uuid), StagedBytes>>,
}

/// One mock staging entry: its bytes and when they were last written.
struct StagedBytes {
    bytes: Vec<u8>,
    last_written_at: DateTime<Utc>,
}

impl MockStatefulUploadStagingPort {
    pub fn new() -> Self {
        Self {
            chunks: Mutex::new(HashMap::new()),
        }
    }

    /// Number of sessions with at least one chunk staged. Used by
    /// tests asserting delete / GC behaviour.
    pub fn session_count(&self) -> usize {
        self.chunks.lock().unwrap().len()
    }

    /// Total staged bytes for `session_id` under any owner, or `None` if
    /// no chunk was ever appended under that id. Used by tests that need
    /// to assert the finalize path drained the correct payload.
    pub fn bytes_for(&self, session_id: Uuid) -> Option<Vec<u8>> {
        self.chunks
            .lock()
            .unwrap()
            .iter()
            .find(|((_, id), _)| *id == session_id)
            .map(|(_, staged)| staged.bytes.clone())
    }

    /// The owners holding an entry for `session_id`. Used by tests that
    /// assert a writer records the owner its liveness answer speaks for.
    pub fn owners_of(&self, session_id: Uuid) -> Vec<StagingOwner> {
        let mut owners: Vec<StagingOwner> = self
            .chunks
            .lock()
            .unwrap()
            .keys()
            .filter(|(_, id)| *id == session_id)
            .map(|(owner, _)| *owner)
            .collect();
        owners.sort_by_key(|owner| owner.as_str());
        owners
    }

    /// Move every entry's last write `by` into the past: what a listing
    /// reads once that much time has gone by since the writes.
    pub fn backdate_all(&self, by: chrono::Duration) {
        for entry in self.chunks.lock().unwrap().values_mut() {
            entry.last_written_at -= by;
        }
    }
}

impl StatefulUploadStagingPort for MockStatefulUploadStagingPort {
    fn append_at(
        &self,
        owner: StagingOwner,
        session_id: Uuid,
        offset: u64,
        limit: u64,
        mut stream: Box<dyn AsyncRead + Send + Unpin>,
    ) -> BoxFuture<'_, DomainResult<StagingAppend>> {
        Box::pin(async move {
            // Read one byte past the budget so the mock can report
            // `truncated` the way the filesystem adapter does — and, like
            // it, keep that surplus byte out of the staged bytes.
            let mut buf = Vec::new();
            (&mut stream)
                .take(limit.saturating_add(1))
                .read_to_end(&mut buf)
                .await
                .map_err(|e| {
                    DomainError::Invariant(format!("mock stateful upload staging read failed: {e}"))
                })?;
            let truncated = buf.len() as u64 > limit;
            if truncated {
                buf.truncate(limit as usize);
            }

            let mut chunks = self.chunks.lock().unwrap();
            let entry = chunks
                .entry((owner, session_id))
                .or_insert_with(|| StagedBytes {
                    bytes: Vec::new(),
                    last_written_at: Utc::now(),
                });
            let current = entry.bytes.len() as u64;
            // Position-checked write, same three cases as the filesystem
            // adapter: refuse a gap, drop an unaccounted tail, then write.
            if current < offset {
                return Err(DomainError::Invariant(format!(
                    "stateful upload staging write at offset {offset} would leave a gap: \
                     staging holds {current} bytes"
                )));
            }
            entry.bytes.truncate(offset as usize);
            entry.bytes.extend_from_slice(&buf);
            entry.last_written_at = Utc::now();
            Ok(StagingAppend {
                total: entry.bytes.len() as u64,
                truncated,
            })
        })
    }

    fn stream_read(
        &self,
        owner: StagingOwner,
        session_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
        let result = self
            .chunks
            .lock()
            .unwrap()
            .get(&(owner, session_id))
            .map(|staged| staged.bytes.clone())
            .ok_or_else(|| DomainError::NotFound {
                entity: "stateful_upload_staging",
                id: session_id.to_string(),
            });
        Box::pin(async move {
            let bytes = result?;
            Ok(Box::new(std::io::Cursor::new(bytes)) as Box<dyn AsyncRead + Send + Unpin>)
        })
    }

    fn delete(&self, owner: StagingOwner, session_id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        // Idempotent — missing files are `Ok(())` per the port contract.
        self.chunks.lock().unwrap().remove(&(owner, session_id));
        Box::pin(async move { Ok(()) })
    }

    fn list(&self, max: usize) -> BoxFuture<'_, DomainResult<StagingListing>> {
        // Bounded enumeration — match the filesystem adapter's contract:
        // cap at `max`; every entry this mock holds records its owner.
        let entries: Vec<StagedUpload> = self
            .chunks
            .lock()
            .unwrap()
            .iter()
            .take(max)
            .map(|((owner, id), staged)| StagedUpload {
                owner: Some(owner.as_str().to_owned()),
                session_id: *id,
                last_written_at: Some(staged.last_written_at),
            })
            .collect();
        Box::pin(async move { Ok(StagingListing::Present(entries)) })
    }
}

// ---------------------------------------------------------------------------
// MockContentReferenceIndex — in-memory HashMap mock for the
// generalized content-reference projection (widened to a
// refcount projection).
//
// Keyed by (repository_id, source_artifact_id, target_content_hash,
// kind) to match the Postgres adapter's widened PK shape exactly —
// upsert semantics fall out of `HashMap::insert`, which overwrites
// within a single key. The same source under a different `kind` is a
// sibling row (a single `ArtifactIngested` writes a `primary_content`
// row; an OCI manifest with `subject.digest` adds an `oci_subject`
// sibling row; an ingest with a HashReference-strategy metadata blob
// adds a `metadata_blob` sibling), AND — because `target_content_hash`
// is part of the key — the same `(source, kind)` under a *different*
// target is ALSO a sibling row (an OCI image index carries N
// `oci_index_member` rows, one per child manifest hash). A narrower key
// would collapse those N members to one and quietly diverge from the
// adapter. A `Vec<ContentReference>` would force the mock to
// re-implement PK uniqueness in application code.
// ---------------------------------------------------------------------------

/// In-memory mock for [`ContentReferenceIndex`]. Entries live in a
/// `HashMap<(Uuid, Uuid, String, String), ContentReference>` keyed by
/// `(repository_id, source_artifact_id, target_content_hash, kind)`,
/// matching the shape of the Postgres table's widened PRIMARY KEY.
/// `insert` is upsert on the full key (so the same source can hold
/// multiple sibling rows under different kinds — and N members under one
/// `(source, kind)` distinguished by target — simultaneously);
/// `find_by_target` optionally filters by `kind`; `delete_by_source`
/// sweeps every entry whose source matches, regardless of kind or
/// target.
///
/// Failure-injection hooks (`fail_next_insert`, `fail_next_insert_for_kind`,
/// `fail_next_delete`) drive two different postures, and which one a test is
/// pinning matters:
///
/// - **Every mint path aborts.** `ingest_inner` and `register_by_hash_inner`
///   hand their whole edge set — each artifact's own `primary_content`, the
///   `metadata_blob` / `wheel_metadata` edges, and the caller-supplied
///   `claimed_edges` (`oci_subject`, `oci_config`, `oci_layer`,
///   `oci_index_member`) — to the lifecycle transition, so an armed insert
///   failure there fails the whole mint and leaves no artifact, no event and
///   no earlier edge behind. Reached through
///   [`Self::insert_all_or_nothing`], which is what gives the mock the
///   rollback the Postgres adapter gets from its transaction. A
///   `content_references` row is a claim on bytes — the storage GC deletes a
///   blob exactly when no row targets its hash — so a committed artifact
///   without its edge is collectable, not merely un-projected.
/// - **The warn-on-fail arms that remain are DELETES, not inserts**: the
///   reject-side `delete_by_source` sweeps in `QuarantineUseCase` and
///   `ApplyConfigUseCase`. Those log a `tracing::warn!` and return `Ok(())`
///   from the outer use case. No production mint path warns-and-continues on
///   an insert any more; the only post-commit *inserters* left are the two
///   backfill handlers, whose job is repairing referrers that committed
///   edgeless in an earlier release.
///
/// The toggles let tests branch-cover the `if let Err(e) = …` arms
/// without abandoning the happy-path semantics every other test
/// relies on. The hooks are one-shot: they fire on the next matching
/// call, then clear themselves. `fail_next_insert_for_kind` is the
/// version that targets a specific `kind` value — the only way to
/// reliably exercise the second edge of `ingest_inner`'s set (the
/// `metadata_blob` arm) without also failing the preceding
/// `primary_content` one.
pub struct MockContentReferenceIndex {
    entries: Mutex<HashMap<(Uuid, Uuid, String, String), ContentReference>>,
    next_insert_error: Mutex<Option<DomainError>>,
    next_insert_error_for_kind: Mutex<Option<(String, DomainError)>>,
    next_delete_error: Mutex<Option<DomainError>>,
    next_find_by_target_error: Mutex<Option<DomainError>>,
    /// Counts calls to `find_by_sources_and_kind` so
    /// tests can assert the simple-index serve issues exactly ONE
    /// batched lookup (rather than fanning out to N
    /// `find_by_source_and_kind` round-trips per artifact).
    batch_call_count: AtomicUsize,
}

impl MockContentReferenceIndex {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            next_insert_error: Mutex::new(None),
            next_insert_error_for_kind: Mutex::new(None),
            next_delete_error: Mutex::new(None),
            next_find_by_target_error: Mutex::new(None),
            batch_call_count: AtomicUsize::new(0),
        }
    }

    /// Number of times `find_by_sources_and_kind` was
    /// invoked since construction. Used to assert the simple-index
    /// serve fans out exactly ONE batched lookup.
    pub fn batch_call_count(&self) -> usize {
        self.batch_call_count.load(Ordering::SeqCst)
    }

    /// Number of entries currently live in the mock. Used by tests to
    /// assert delete / upsert semantics without driving a full
    /// `find_by_target` round-trip.
    pub fn entry_count(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    /// Every target `source` points at under one of `kinds`, inside
    /// `repo` — the harness's own view of one descent step in the
    /// membership projection.
    ///
    /// Not a port method, and deliberately so: no production caller
    /// reads "all targets of a source across several kinds" through the
    /// `ContentReferenceIndex` trait, because the one consumer that
    /// needs that walk does it inside a single SQL statement
    /// (`hort_adapters_postgres::list_deliverability`). Adding a trait
    /// method for it would put a port on the interface that nothing
    /// implements for a reason. [`MockListDeliverabilityCensus`] uses
    /// this to mirror that statement's descent in memory.
    ///
    /// Ordering is `recorded_at` then target hash, so a test that seeds
    /// several edges gets a stable walk.
    pub fn closure_targets_of(&self, repo: Uuid, source: Uuid, kinds: &[&str]) -> Vec<ContentHash> {
        let mut rows: Vec<ContentReference> = self
            .entries
            .lock()
            .unwrap()
            .values()
            .filter(|e| {
                e.repository_id == repo
                    && e.source_artifact_id == source
                    && kinds.contains(&e.kind.as_str())
            })
            .cloned()
            .collect();
        rows.sort_by(|a, b| {
            a.recorded_at.cmp(&b.recorded_at).then_with(|| {
                a.target_content_hash
                    .as_ref()
                    .cmp(b.target_content_hash.as_ref())
            })
        });
        rows.into_iter().map(|e| e.target_content_hash).collect()
    }

    /// Upsert `edges` as **one all-or-nothing** write: on the first failure
    /// the map is restored to exactly what it held before the call.
    ///
    /// The counterpart of the Postgres adapter committing an artifact's
    /// `content_references` edges inside the artifact's own transaction —
    /// the rollback is what makes a half-applied edge set unreachable there,
    /// and a mock that left the earlier edges behind would let an app-layer
    /// pin assert a state production cannot produce. Used by
    /// [`MockArtifactLifecycle`]'s `commit_transition_with_enqueues`
    /// override; the per-edge [`ContentReferenceIndex::insert`] stays as it
    /// was for the paths that genuinely write one edge at a time.
    pub async fn insert_all_or_nothing(&self, edges: &[ContentReference]) -> DomainResult<()> {
        // Cloned, not held: `insert` below takes the same lock.
        let before = self.entries.lock().unwrap().clone();
        for edge in edges {
            if let Err(e) = self.insert(edge.clone()).await {
                *self.entries.lock().unwrap() = before;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Arm a one-shot failure on the **next** [`ContentReferenceIndex::insert`]
    /// call regardless of `kind`. The error is consumed by the next call;
    /// subsequent calls succeed unless re-armed. Used by branch-coverage
    /// tests when the path under test commits or writes a single edge (the
    /// inline-strategy `ingest_direct` path, which carries only
    /// `primary_content`, or `register_by_hash`). For the
    /// `HashReference`-strategy split path, whose transition carries
    /// `(primary_content, metadata_blob)` in that order, prefer
    /// [`Self::fail_next_insert_for_kind`] to target one edge in
    /// isolation.
    pub fn fail_next_insert(&self, err: DomainError) {
        *self.next_insert_error.lock().unwrap() = Some(err);
    }

    /// Arm a one-shot failure on the **next**
    /// [`ContentReferenceIndex::insert`] call **whose `kind` matches**.
    /// Inserts with a different `kind` are unaffected (they pass through
    /// to the happy path). The error is consumed by the next matching
    /// call. Used by the metadata-blob and wheel-metadata rollback pins to
    /// fail the second or third edge of `ingest_inner`'s set while letting
    /// the preceding `primary_content` one through — which is what makes
    /// those pins about the rollback of an *earlier* edge rather than about
    /// a single-edge failure.
    pub fn fail_next_insert_for_kind(&self, kind: &str, err: DomainError) {
        *self.next_insert_error_for_kind.lock().unwrap() = Some((kind.to_string(), err));
    }

    /// Arm a one-shot failure on the **next**
    /// [`ContentReferenceIndex::delete_by_source`] call. Used by
    /// branch-coverage tests for the warn-on-fail arms in
    /// the reject paths (`QuarantineUseCase::record_scan_result` and
    /// `ApplyConfigUseCase`'s retroactive-curation rejection). The
    /// rejection itself has already landed by the time this is hit —
    /// the test asserts the outer operation still returns `Ok`, and
    /// asserts the seeded refcount rows are still there (delete
    /// failed → rows remain), so a future change that aborts on
    /// delete-failure would fail this test.
    pub fn fail_next_delete(&self, err: DomainError) {
        *self.next_delete_error.lock().unwrap() = Some(err);
    }

    /// Arm a one-shot failure on the **next** [`ContentReferenceIndex::find_by_target`]
    /// call, regardless of the queried target/kind. Used by branch-coverage
    /// tests for the `IngestUseCase` referenced-tree-descendant target-check
    /// (#46 Item 2) fail-safe arm — a lookup error must degrade to "not a
    /// descendant" (the artifact keeps its normal window) rather than
    /// aborting the ingest.
    pub fn fail_next_find_by_target(&self, err: DomainError) {
        *self.next_find_by_target_error.lock().unwrap() = Some(err);
    }
}

impl ContentReferenceIndex for MockContentReferenceIndex {
    fn insert_missing(&self, references: &[ContentReference]) -> BoxFuture<'_, DomainResult<u64>> {
        let mut entries = self.entries.lock().unwrap();
        let before = entries.clone();
        let mut written = 0;
        for reference in references {
            let key = (
                reference.repository_id,
                reference.source_artifact_id,
                reference.target_content_hash.as_ref().to_owned(),
                reference.kind.clone(),
            );
            if entries.contains_key(&key) {
                continue;
            }
            let error = self.next_insert_error.lock().unwrap().take().or_else(|| {
                let mut targeted = self.next_insert_error_for_kind.lock().unwrap();
                if targeted
                    .as_ref()
                    .is_some_and(|(kind, _)| kind == &reference.kind)
                {
                    targeted.take().map(|(_, err)| err)
                } else {
                    None
                }
            });
            if let Some(err) = error {
                *entries = before;
                return Box::pin(async move { Err(err) });
            }
            entries.insert(key, reference.clone());
            written += 1;
        }
        Box::pin(async move { Ok(written) })
    }

    fn insert(&self, reference: ContentReference) -> BoxFuture<'_, DomainResult<()>> {
        // Upsert via `HashMap::insert` — the existing entry (if any) for
        // the SAME `(repo, source, target, kind)` key is replaced,
        // matching the adapter's `ON CONFLICT DO UPDATE` shape. A
        // different `kind` OR a different `target_content_hash` is a
        // different key — a sibling row, not a replacement.
        if let Some(err) = self.next_insert_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        // Kind-targeted toggle — fires only when the inbound kind
        // matches; otherwise leaves the toggle armed for a later call.
        {
            let mut guard = self.next_insert_error_for_kind.lock().unwrap();
            if let Some((target_kind, _)) = guard.as_ref() {
                if target_kind == &reference.kind {
                    let (_, err) = guard.take().expect("just-inspected Some");
                    return Box::pin(async move { Err(err) });
                }
            }
        }
        let key = (
            reference.repository_id,
            reference.source_artifact_id,
            reference.target_content_hash.as_ref().to_owned(),
            reference.kind.clone(),
        );
        self.entries.lock().unwrap().insert(key, reference);
        Box::pin(async move { Ok(()) })
    }

    fn find_by_target(
        &self,
        repo: Uuid,
        target: &ContentHash,
        kind_filter: Option<&str>,
    ) -> BoxFuture<'_, DomainResult<Vec<ContentReference>>> {
        if let Some(err) = self.next_find_by_target_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let target = target.clone();
        let kind_filter = kind_filter.map(str::to_owned);
        let mut out: Vec<ContentReference> = self
            .entries
            .lock()
            .unwrap()
            .values()
            .filter(|e| e.repository_id == repo && e.target_content_hash == target)
            .filter(|e| match kind_filter.as_deref() {
                None => true,
                Some(k) => e.kind == k,
            })
            .cloned()
            .collect();
        // Stable ordering — recorded_at ASC, source_artifact_id ASC.
        // Matches the adapter's ORDER BY so tests that assert on
        // ordering behave identically against either impl.
        out.sort_by(|a, b| {
            a.recorded_at
                .cmp(&b.recorded_at)
                .then_with(|| a.source_artifact_id.cmp(&b.source_artifact_id))
        });
        Box::pin(async move { Ok(out) })
    }

    fn delete_by_source(&self, source: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        // Idempotent — missing entries are `Ok(())` per the port
        // contract (the FK cascade may have already run). Sweeps EVERY
        // kind for the source — matches the adapter's
        // `WHERE source_artifact_id = $1` semantics.
        if let Some(err) = self.next_delete_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        self.entries
            .lock()
            .unwrap()
            .retain(|(_repo, src, _target, _kind), _| *src != source);
        Box::pin(async move { Ok(()) })
    }

    fn find_by_source_and_kind(
        &self,
        repo: Uuid,
        source: Uuid,
        kind: &str,
    ) -> BoxFuture<'_, DomainResult<Option<ContentReference>>> {
        // Single-target-kind lookup — every caller of this method passes
        // a single-target kind (`wheel_metadata`, `metadata_blob`,
        // `oci_subject`), so at most one entry matches `(repo, source,
        // kind)` regardless of the widened key including
        // `target_content_hash` (mirrors the adapter's
        // `fetch_optional` contract for single-target kinds). Scan the
        // values rather than a direct `get`, since the mock's key now
        // carries the target hash the caller does not supply.
        let entry = self
            .entries
            .lock()
            .unwrap()
            .values()
            .find(|e| e.repository_id == repo && e.source_artifact_id == source && e.kind == kind)
            .cloned();
        Box::pin(async move { Ok(entry) })
    }

    fn find_by_sources_and_kind(
        &self,
        repo: Uuid,
        sources: &[Uuid],
        kind: &str,
    ) -> BoxFuture<'_, DomainResult<HashMap<Uuid, ContentReference>>> {
        // Batched PK lookup. Records the call so a
        // test can assert "exactly ONE call, not N round-trips".
        self.batch_call_count.fetch_add(1, Ordering::SeqCst);
        let sources_set: std::collections::HashSet<Uuid> = sources.iter().copied().collect();
        let kind = kind.to_string();
        let mut out: HashMap<Uuid, ContentReference> = HashMap::new();
        for ((entry_repo, entry_source, _entry_target, entry_kind), reference) in
            self.entries.lock().unwrap().iter()
        {
            if *entry_repo == repo && entry_kind == &kind && sources_set.contains(entry_source) {
                out.insert(*entry_source, reference.clone());
            }
        }
        Box::pin(async move { Ok(out) })
    }
}

// ---------------------------------------------------------------------------
// MockRepositoryUpstreamMappingRepository — in-memory CRUD mock for
// ---------------------------------------------------------------------------

/// In-memory mock for [`RepositoryUpstreamMappingRepository`]. Entries
/// live in a `HashMap<(Uuid, String), RepositoryUpstreamMapping>` keyed
/// by `(repository_id, path_prefix)`, matching the Postgres adapter's
/// unique constraint exactly. Upsert semantics fall out of
/// `HashMap::insert`; delete is a `remove` call; both forms of `list`
/// scan the values.
///
/// The gitops-partition writes are the inherent
/// [`Self::write_managed_row`] / [`Self::delete_managed_row`], not
/// trait methods — see those docstrings.
pub struct MockRepositoryUpstreamMappingRepository {
    entries: Mutex<HashMap<(Uuid, String), RepositoryUpstreamMapping>>,
    /// Failure-injection for `list_for_repository`. Arms once, clears
    /// after the first call — the same one-shot pattern the other
    /// `fail_next_*` hooks in this file use. Used to pin the fail-safe
    /// posture of the quarantine-anchor derivation: an unreadable
    /// mapping set must leave the upstream publish claim out of the
    /// minimum (a full window), never admit it unchecked.
    next_list_for_repository_error: Mutex<Option<DomainError>>,
}

impl MockRepositoryUpstreamMappingRepository {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            next_list_for_repository_error: Mutex::new(None),
        }
    }

    /// Arm the next `list_for_repository` call to fail with `err`.
    pub fn fail_next_list_for_repository(&self, err: DomainError) {
        *self.next_list_for_repository_error.lock().unwrap() = Some(err);
    }

    pub fn entry_count(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    /// The gitops-partition row write, as an **inherent** method.
    ///
    /// [`RepositoryUpstreamMappingRepository`] carries no managed-write
    /// method any more — the write is
    /// `AuthorityLifecyclePort::commit_upstream_mappings`, which
    /// commits the rows with their audit events in one transaction. The
    /// mock authority port in
    /// `apply_config_use_case::tests::MockAuthorityLifecycle` writes
    /// through here, exactly as the Postgres adapter writes through
    /// `repository_upstream_mapping_repo::save_managed_in_tx`: the body
    /// stays, the trait wrapper is what went away.
    ///
    /// Mirrors the adapter's invariant guard and its stable-id
    /// contract (`ON CONFLICT (repository_id, path_prefix) DO UPDATE`
    /// keeps the existing row's id and `created_at`).
    pub fn write_managed_row(&self, mapping: &RepositoryUpstreamMapping) -> DomainResult<()> {
        use hort_domain::entities::managed_by::ManagedBy;
        let mb = mapping.managed_by;
        if mb != ManagedBy::GitOps {
            return Err(DomainError::Invariant(format!(
                "a managed upstream mapping must carry managed_by=GitOps, got {mb}"
            )));
        }
        if mapping.managed_by_digest.is_none() {
            return Err(DomainError::Invariant(
                "a managed upstream mapping must carry managed_by_digest".into(),
            ));
        }

        let mut to_store = mapping.clone();
        let key = (to_store.repository_id, to_store.path_prefix.clone());
        let mut guard = self.entries.lock().unwrap();
        if let Some(existing) = guard.get(&key) {
            to_store.id = existing.id;
            to_store.created_at = existing.created_at;
        }
        to_store.updated_at = Utc::now();
        guard.insert(key, to_store);
        Ok(())
    }

    /// The gitops-partition row delete, as an inherent method — see
    /// [`Self::write_managed_row`]. Defensive like the adapter's
    /// statement: a non-gitops row at that id is left alone.
    pub fn delete_managed_row(&self, id: Uuid) {
        use hort_domain::entities::managed_by::ManagedBy;
        let mut guard = self.entries.lock().unwrap();
        let key_to_remove = guard
            .iter()
            .find(|(_, m)| m.id == id && m.managed_by == ManagedBy::GitOps)
            .map(|(k, _)| k.clone());
        if let Some(key) = key_to_remove {
            guard.remove(&key);
        }
    }
}

impl Default for MockRepositoryUpstreamMappingRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl RepositoryUpstreamMappingRepository for MockRepositoryUpstreamMappingRepository {
    fn list_for_repository(
        &self,
        repository_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Vec<RepositoryUpstreamMapping>>> {
        if let Some(err) = self.next_list_for_repository_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        let mut out: Vec<RepositoryUpstreamMapping> = self
            .entries
            .lock()
            .unwrap()
            .values()
            .filter(|m| m.repository_id == repository_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Box::pin(async move { Ok(out) })
    }

    fn list_all(&self) -> BoxFuture<'_, DomainResult<Vec<RepositoryUpstreamMapping>>> {
        let mut out: Vec<RepositoryUpstreamMapping> =
            self.entries.lock().unwrap().values().cloned().collect();
        out.sort_by(|a, b| {
            a.repository_id
                .cmp(&b.repository_id)
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        Box::pin(async move { Ok(out) })
    }

    fn upsert(&self, mut mapping: RepositoryUpstreamMapping) -> BoxFuture<'_, DomainResult<()>> {
        // Mirror the adapter's "id stays stable across upsert" rule —
        // when a row already exists at the (repo, prefix) key, keep
        // its id and bump only the mutable fields. The cache-
        // invalidation contract relies on this.
        let key = (mapping.repository_id, mapping.path_prefix.clone());
        let mut guard = self.entries.lock().unwrap();
        if let Some(existing) = guard.get(&key) {
            mapping.id = existing.id;
            mapping.created_at = existing.created_at;
        }
        mapping.updated_at = Utc::now();
        guard.insert(key, mapping);
        Box::pin(async move { Ok(()) })
    }

    fn delete(&self, repository_id: Uuid, path_prefix: &str) -> BoxFuture<'_, DomainResult<()>> {
        let key = (repository_id, path_prefix.to_string());
        self.entries.lock().unwrap().remove(&key);
        Box::pin(async move { Ok(()) })
    }

    // ---- managed-write surface ----

    fn list_managed_by_gitops(
        &self,
    ) -> BoxFuture<'_, DomainResult<Vec<RepositoryUpstreamMapping>>> {
        use hort_domain::entities::managed_by::ManagedBy;
        let mut out: Vec<RepositoryUpstreamMapping> = self
            .entries
            .lock()
            .unwrap()
            .values()
            .filter(|m| m.managed_by == ManagedBy::GitOps)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.repository_id
                .cmp(&b.repository_id)
                .then_with(|| a.path_prefix.cmp(&b.path_prefix))
                .then_with(|| a.id.cmp(&b.id))
        });
        Box::pin(async move { Ok(out) })
    }
}

// ---------------------------------------------------------------------------
// MockUpstreamResolver — synchronous static-table mock.
// ---------------------------------------------------------------------------

/// In-memory mock for [`UpstreamResolver`]. Holds a list of mappings
/// directly (not the grouped HashMap the production
/// `CachingResolver` uses); the resolve algorithm is the same
/// longest-prefix-match logic. Tests that need to exercise the
/// production `ArcSwap` cache wire `CachingResolver` directly; this
/// mock is for `AppContext`-shaped tests that don't care about
/// cache mechanics.
pub struct MockUpstreamResolver {
    mappings: Mutex<Vec<RepositoryUpstreamMapping>>,
}

impl MockUpstreamResolver {
    pub fn new() -> Self {
        Self {
            mappings: Mutex::new(Vec::new()),
        }
    }

    pub fn with_mappings(mappings: Vec<RepositoryUpstreamMapping>) -> Self {
        Self {
            mappings: Mutex::new(mappings),
        }
    }

    pub fn insert(&self, mapping: RepositoryUpstreamMapping) {
        self.mappings.lock().unwrap().push(mapping);
    }

    pub fn entry_count(&self) -> usize {
        self.mappings.lock().unwrap().len()
    }
}

impl Default for MockUpstreamResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamResolver for MockUpstreamResolver {
    fn resolve(
        &self,
        repo_id: Uuid,
        requested_name: &str,
    ) -> Option<(RepositoryUpstreamMapping, String)> {
        use hort_domain::ports::repository_upstream_mapping_repository::UpstreamAuth;
        let guard = self.mappings.lock().unwrap();
        let mut candidates: Vec<&RepositoryUpstreamMapping> = guard
            .iter()
            .filter(|m| m.repository_id == repo_id)
            .collect();
        candidates.sort_by_key(|m| std::cmp::Reverse(m.path_prefix.len()));
        for m in candidates {
            if requested_name.starts_with(&m.path_prefix) {
                let stripped = &requested_name[m.path_prefix.len()..];
                let normalised = if matches!(m.upstream_auth, UpstreamAuth::BearerChallenge)
                    && !stripped.is_empty()
                    && !stripped.contains('/')
                {
                    format!("library/{stripped}")
                } else {
                    stripped.to_string()
                };
                return Some((m.clone(), normalised));
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// MockUpstreamProxy — in-memory blob/manifest store keyed by
// (path_prefix, upstream_name, ref).
// ---------------------------------------------------------------------------

/// In-memory mock for [`UpstreamProxy`]. Tests preload responses
/// keyed by `(path_prefix, upstream_name, key)` (where `key` is the
/// digest for blobs or the reference for manifests). `fetch_*`
/// returns the configured payload or
/// `DomainError::Invariant("upstream:not_found:...")` when no entry
/// matches — same sentinel taxonomy the production
/// `HttpUpstreamProxy` uses.
/// Cached blob entry: raw payload + the upstream-declared digest
/// header round-trip + the upstream-declared `Last-Modified` header
/// (the OCI config + layer blob publish-time
/// hint). `last_modified` defaults to `None` for fixtures that don't
/// exercise the hint; the dedicated publish-time-hint tests seed `Some(_)`.
type MockBlobEntry = (Vec<u8>, Option<String>, Option<DateTime<Utc>>);

/// Cached artifact entry: raw payload + the upstream-declared
/// `Last-Modified` header (the cargo `.crate`
/// tarball publish-time hint). `last_modified` defaults to `None`
/// for fixtures that don't exercise the hint.
type MockArtifactEntry = (Vec<u8>, Option<DateTime<Utc>>);

pub struct MockUpstreamProxy {
    blobs: Mutex<HashMap<(String, String, String), MockBlobEntry>>,
    /// One-shot failure for the next `fetch_blob` call. Drained on
    /// consumption. Mirrors `next_manifest_error` — tests that need to
    /// drive the `UpstreamUnavailable` path (5xx / network) inject a
    /// non-`not_found` error here; the caller's string classifier then
    /// routes it to `UpstreamUnavailable` instead of `UpstreamNotFound`.
    /// An unseeded fixture (no `insert_blob` call for the key) already
    /// returns an `upstream:not_found:…` error by default (#53), so
    /// this hook exists specifically to simulate the *other* branch.
    next_blob_error: Mutex<Option<DomainError>>,
    /// **Persistent** per-digest failures for `fetch_blob`, keyed on the
    /// `sha256:<hex>` digest string. Unlike `next_blob_error` these are
    /// not drained, so a caller that retries one constituent sees the same
    /// answer every attempt — which is what makes a per-constituent
    /// attempt bound observable.
    blob_errors: Mutex<HashMap<String, DomainError>>,
    /// Every `fetch_blob` digest, in call order. Lets a test assert WHICH
    /// constituents went to the upstream and how many times — the only
    /// observation that distinguishes "only the absent ones were fetched"
    /// from "they all were".
    blob_fetch_log: Mutex<Vec<String>>,
    manifests: Mutex<HashMap<(String, String, String), ManifestFetch>>,
    /// Every `fetch_manifest` reference, in call order. Lets a test
    /// distinguish a manifest served from its row from one fetched again.
    manifest_fetch_log: Mutex<Vec<String>>,
    /// One-shot failure for the next `fetch_manifest` call. Drained on
    /// consumption. Used to drive the `UpstreamUnavailable` path
    /// without bringing up an actual upstream — the helper classifies
    /// errors into `UpstreamNotFound` / `UpstreamUnavailable` by
    /// string-matching the rendered domain error, so the injected
    /// error string controls the branch.
    next_manifest_error: Mutex<Option<DomainError>>,
    /// Metadata-fetch fixtures keyed by (path_prefix, path).
    /// Used by pull-through verification tests; ignored if not seeded.
    metadata: Mutex<HashMap<(String, String), Vec<u8>>>,
    /// One-shot failure for the next `fetch_metadata` call.
    next_metadata_error: Mutex<Option<DomainError>>,
    /// Total `fetch_metadata` calls, counted whether or not a fixture
    /// matched. Lets a test assert that a consumer actually went to the
    /// upstream rather than answering from one of its own caches — the
    /// only observation that distinguishes "the cache entry is gone"
    /// from "something else served the same bytes".
    metadata_calls: AtomicUsize,
    /// Every `fetch_metadata` call as `(mapping.upstream_url, path)`, in
    /// call order. The fixtures are keyed by the mapping's `path_prefix`,
    /// which a consumer that swaps the host leaves alone, so this is the
    /// only observation of *which* host a metadata document was asked of.
    metadata_fetch_log: Mutex<Vec<(String, String)>>,
    /// Artifact-fetch fixtures keyed by (path_prefix, path). The
    /// stored body is wrapped in a single-chunk BlobStream on read.
    artifacts: Mutex<HashMap<(String, String), MockArtifactEntry>>,
    /// One-shot failure for the next `fetch_artifact` call.
    next_artifact_error: Mutex<Option<DomainError>>,
    /// Total `fetch_artifact` calls, fixture-match or not. The sibling of
    /// `metadata_calls`: together with `probe_calls` they are what lets a
    /// test assert the *cost* of a pull in upstream round trips, not only
    /// its answer — and a cost regression is invisible to a test that
    /// asserts the status alone.
    artifact_calls: AtomicUsize,
    /// Existence verdicts for `probe_artifact`, keyed by
    /// `(path_prefix, path)` — the same key shape as `artifacts`.
    ///
    /// An **unseeded** key answers `UpstreamExistence::Unknown`, which is
    /// deliberately not derived from whether `artifacts` holds the key.
    /// Two reasons, and the second is the load-bearing one:
    ///
    /// - `Unknown` is what a real upstream says when it refuses HEAD, so
    ///   it is a reachable production state rather than a shape no
    ///   upstream can produce;
    /// - it means a test that never heard of this method keeps the exact
    ///   flow it had before the method existed. Deriving `Absent` from an
    ///   unseeded `artifacts` entry would instead rewrite the premise of
    ///   every fixture that deliberately omits a body — a follower
    ///   adopting a dedup leader's already-verified content never fetches
    ///   one, and that absence is the proof, not a miss.
    ///
    /// Seeding `Absent` or `Present` is therefore always explicit.
    existence: Mutex<HashMap<(String, String), UpstreamExistence>>,
    /// Total `probe_artifact` calls, seeded key or not.
    probe_calls: AtomicUsize,
    /// Referrer fixtures keyed by
    /// `(path_prefix, upstream_name, digest)` (same key shape as
    /// `blobs`). Unseeded keys return the empty "no referrers" default,
    /// matching the production adapter's both-404 outcome.
    referrers: Mutex<HashMap<(String, String, String), Vec<ReferrerDescriptor>>>,
    /// One-shot failure for the next
    /// `fetch_referrers` call. Drained on consumption. Mirrors the
    /// `next_manifest_error` / `next_metadata_error` / `next_artifact_error`
    /// slots; the production arm's referrer-discovery error path
    /// (`warn!` + mode-dependent `apply_fetch_failure`) is only reachable
    /// when `fetch_referrers` itself errors.
    next_referrers_error: Mutex<Option<DomainError>>,
    /// One-shot flag: when set, the next
    /// `fetch_manifest` call returns a `ManifestFetchOutcome` with
    /// `cache_handle: None` (and an otherwise empty envelope) instead of
    /// the seeded fixture. Drives the `land_one_referrer` skip arm that
    /// fires when the upstream manifest fetch yields no cached body.
    next_manifest_no_cache_handle: Mutex<bool>,
    /// One-shot flag: when set, the next `fetch_manifest` call returns a
    /// `ManifestFetchOutcome` whose `cache_handle` points at a path that does
    /// **not** exist, instead of writing the seeded fixture to a tempfile.
    /// Drives the "the cached body could not be read" arm in consumers that
    /// open `cache_handle.path` themselves — distinct from
    /// [`Self::next_manifest_yields_no_cache_handle`], which drives the
    /// "there is no handle at all" arm.
    next_manifest_unreadable_cache_handle: Mutex<bool>,
    /// The `fetch_metadata` counterparts of the two manifest flags above:
    /// one-shot, the next metadata fetch answers with no cache handle, or
    /// with a handle whose path nothing is at.
    next_metadata_no_cache_handle: Mutex<bool>,
    next_metadata_unreadable_cache_handle: Mutex<bool>,
}

impl MockUpstreamProxy {
    pub fn new() -> Self {
        Self {
            blobs: Mutex::new(HashMap::new()),
            next_blob_error: Mutex::new(None),
            blob_errors: Mutex::new(HashMap::new()),
            blob_fetch_log: Mutex::new(Vec::new()),
            manifests: Mutex::new(HashMap::new()),
            manifest_fetch_log: Mutex::new(Vec::new()),
            next_manifest_error: Mutex::new(None),
            metadata: Mutex::new(HashMap::new()),
            next_metadata_error: Mutex::new(None),
            metadata_calls: AtomicUsize::new(0),
            metadata_fetch_log: Mutex::new(Vec::new()),
            artifacts: Mutex::new(HashMap::new()),
            next_artifact_error: Mutex::new(None),
            artifact_calls: AtomicUsize::new(0),
            existence: Mutex::new(HashMap::new()),
            probe_calls: AtomicUsize::new(0),
            referrers: Mutex::new(HashMap::new()),
            next_referrers_error: Mutex::new(None),
            next_manifest_no_cache_handle: Mutex::new(false),
            next_manifest_unreadable_cache_handle: Mutex::new(false),
            next_metadata_no_cache_handle: Mutex::new(false),
            next_metadata_unreadable_cache_handle: Mutex::new(false),
        }
    }

    /// Seed a metadata fixture keyed by `(path_prefix, path)`. Used by
    /// pull-through verification tests. The fixture body is returned
    /// verbatim from `fetch_metadata` regardless of the `accept` list
    /// (production tests don't currently assert on negotiation; the
    /// real adapter's wiremock tests do).
    pub fn insert_metadata(&self, path_prefix: &str, path: &str, body: Vec<u8>) {
        self.metadata
            .lock()
            .unwrap()
            .insert((path_prefix.to_string(), path.to_string()), body);
    }

    /// Seed a one-shot failure on the next `fetch_metadata` call.
    pub fn fail_next_metadata_with(&self, err: DomainError) {
        *self.next_metadata_error.lock().unwrap() = Some(err);
    }

    /// Total `fetch_metadata` calls so far, fixture-match or not. Use it
    /// to assert a consumer actually reached the upstream rather than
    /// answering from one of its own caches.
    pub fn metadata_calls(&self) -> usize {
        self.metadata_calls.load(Ordering::SeqCst)
    }

    /// Every `fetch_metadata` call so far as `(mapping.upstream_url,
    /// path)`, in call order — which host each document was asked of.
    pub fn metadata_fetch_log(&self) -> Vec<(String, String)> {
        self.metadata_fetch_log.lock().unwrap().clone()
    }

    /// Seed an artifact-stream fixture keyed by `(path_prefix, path)`.
    /// The body is delivered as a single-chunk BlobStream. The
    /// upstream-declared `Last-Modified` header defaults to `None` —
    /// use [`Self::insert_artifact_with_last_modified`] to seed a
    /// fixture exercising the upstream publish-time hint.
    pub fn insert_artifact(&self, path_prefix: &str, path: &str, body: Vec<u8>) {
        self.artifacts
            .lock()
            .unwrap()
            .insert((path_prefix.to_string(), path.to_string()), (body, None));
    }

    /// Seed an artifact-stream fixture with
    /// an upstream-declared `Last-Modified` header. The cargo
    /// publish-time-hint unit test exercises this; default-shaped
    /// fixtures keep using [`Self::insert_artifact`].
    pub fn insert_artifact_with_last_modified(
        &self,
        path_prefix: &str,
        path: &str,
        body: Vec<u8>,
        last_modified: Option<DateTime<Utc>>,
    ) {
        self.artifacts.lock().unwrap().insert(
            (path_prefix.to_string(), path.to_string()),
            (body, last_modified),
        );
    }

    /// Seed a one-shot failure on the next `fetch_artifact` call.
    pub fn fail_next_artifact_with(&self, err: DomainError) {
        *self.next_artifact_error.lock().unwrap() = Some(err);
    }

    /// Total `fetch_artifact` calls so far, fixture-match or not.
    pub fn artifact_calls(&self) -> usize {
        self.artifact_calls.load(Ordering::SeqCst)
    }

    /// Seed the `probe_artifact` existence verdict for
    /// `(path_prefix, path)`. An unseeded key answers
    /// [`UpstreamExistence::Unknown`] — see the field's own comment for
    /// why that default is not derived from the artifact fixtures.
    pub fn insert_existence(&self, path_prefix: &str, path: &str, existence: UpstreamExistence) {
        self.existence
            .lock()
            .unwrap()
            .insert((path_prefix.to_string(), path.to_string()), existence);
    }

    /// Total `probe_artifact` calls so far, seeded key or not.
    pub fn probe_calls(&self) -> usize {
        self.probe_calls.load(Ordering::SeqCst)
    }

    /// Seed a one-shot failure on the next `fetch_manifest` call.
    /// Cleared on consumption. Tests that need to
    /// drive the `UpstreamUnavailable` path (5xx / network) inject a
    /// non-`not_found` error here; the helper's string classifier
    /// then routes it to `UpstreamUnavailable` instead of
    /// `UpstreamNotFound`.
    pub fn fail_next_manifest_with(&self, err: DomainError) {
        *self.next_manifest_error.lock().unwrap() = Some(err);
    }

    /// Seed a one-shot failure on the next `fetch_blob` call. Cleared
    /// on consumption. Use this to simulate an upstream 5xx / transport
    /// error distinctly from the default "unseeded fixture" 404 (#53) —
    /// pass a `DomainError` whose rendered message does NOT contain
    /// `"404"` / `"not_found"` (e.g.
    /// `DomainError::Invariant("upstream:upstream_5xx:mock 503".into())`).
    pub fn fail_next_blob_with(&self, err: DomainError) {
        *self.next_blob_error.lock().unwrap() = Some(err);
    }

    pub fn insert_blob(
        &self,
        path_prefix: &str,
        upstream_name: &str,
        digest: &str,
        body: Vec<u8>,
        declared_digest: Option<String>,
    ) {
        self.blobs.lock().unwrap().insert(
            (
                path_prefix.to_string(),
                upstream_name.to_string(),
                digest.to_string(),
            ),
            (body, declared_digest, None),
        );
    }

    /// Seed a blob fixture with an
    /// upstream-declared `Last-Modified` header. The OCI
    /// publish-time-hint unit tests exercise this; default-shaped
    /// fixtures keep using [`Self::insert_blob`].
    pub fn insert_blob_with_last_modified(
        &self,
        path_prefix: &str,
        upstream_name: &str,
        digest: &str,
        body: Vec<u8>,
        declared_digest: Option<String>,
        last_modified: Option<DateTime<Utc>>,
    ) {
        self.blobs.lock().unwrap().insert(
            (
                path_prefix.to_string(),
                upstream_name.to_string(),
                digest.to_string(),
            ),
            (body, declared_digest, last_modified),
        );
    }

    pub fn insert_manifest(
        &self,
        path_prefix: &str,
        upstream_name: &str,
        reference: &str,
        manifest: ManifestFetch,
    ) {
        self.manifests.lock().unwrap().insert(
            (
                path_prefix.to_string(),
                upstream_name.to_string(),
                reference.to_string(),
            ),
            manifest,
        );
    }

    /// Seed the referrer descriptors returned by
    /// [`UpstreamProxy::fetch_referrers`] for `(path_prefix,
    /// upstream_name, digest)`. Proxy-provenance tests seed a
    /// Sigstore-bundle referrer here; an unseeded key inherits the
    /// empty default (no upstream signature).
    pub fn insert_referrers(
        &self,
        path_prefix: &str,
        upstream_name: &str,
        digest: &str,
        descriptors: Vec<ReferrerDescriptor>,
    ) {
        self.referrers.lock().unwrap().insert(
            (
                path_prefix.to_string(),
                upstream_name.to_string(),
                digest.to_string(),
            ),
            descriptors,
        );
    }

    /// Seed a **persistent** failure for one blob digest (the
    /// `sha256:<hex>` form `fetch_blob` is called with). Every attempt for
    /// that digest fails with `err`; other digests are unaffected.
    pub fn fail_blob_with(&self, digest: &str, err: DomainError) {
        self.blob_errors
            .lock()
            .unwrap()
            .insert(digest.to_string(), err);
    }

    /// Drop a persistent per-digest blob failure, so a later attempt is
    /// served the seeded fixture. The upstream recovering is the point of
    /// the retry budget, and a test that cannot express it cannot assert
    /// what survives across attempts.
    pub fn clear_blob_error(&self, digest: &str) {
        self.blob_errors.lock().unwrap().remove(digest);
    }

    /// Every `fetch_blob` digest, in call order.
    pub fn blob_fetches(&self) -> Vec<String> {
        self.blob_fetch_log.lock().unwrap().clone()
    }

    pub fn manifest_fetches(&self) -> Vec<String> {
        self.manifest_fetch_log.lock().unwrap().clone()
    }

    /// Seed a one-shot failure on the next
    /// `fetch_referrers` call. Cleared on consumption. Mirrors
    /// [`Self::fail_next_manifest_with`] / [`Self::fail_next_metadata_with`].
    /// The provenance orchestrator's referrer-discovery error arm
    /// (`warn!` + mode-dependent degrade / fail-closed) is only reachable
    /// when this errors.
    pub fn fail_next_referrers_with(&self, err: DomainError) {
        *self.next_referrers_error.lock().unwrap() = Some(err);
    }

    /// Arm the next `fetch_manifest` call to
    /// return a `ManifestFetchOutcome` whose `cache_handle` is `None`
    /// (no cached body), instead of the seeded fixture. One-shot, cleared
    /// on consumption. Drives `land_one_referrer`'s
    /// `let Some(handle) = outcome.cache_handle else { return Ok(false) }`
    /// skip arm.
    pub fn next_manifest_yields_no_cache_handle(&self) {
        *self.next_manifest_no_cache_handle.lock().unwrap() = true;
    }

    /// Arm the next `fetch_manifest` call to return a `ManifestFetchOutcome`
    /// carrying a `cache_handle` whose `path` does not exist, so a consumer
    /// that opens the path itself hits its own "cached body unreadable" arm.
    /// One-shot, cleared on consumption. The response-header surface
    /// (`media_type` / `declared_digest` / `last_modified`) still comes from
    /// the seeded fixture, so a test can drive the read failure without also
    /// losing the headers it verified against.
    pub fn next_manifest_yields_unreadable_cache_handle(&self) {
        *self.next_manifest_unreadable_cache_handle.lock().unwrap() = true;
    }

    /// Arm the next `fetch_metadata` call to answer with no cache handle —
    /// a fetch that succeeded and left nothing to read. One-shot.
    pub fn next_metadata_yields_no_cache_handle(&self) {
        *self.next_metadata_no_cache_handle.lock().unwrap() = true;
    }

    /// Arm the next `fetch_metadata` call to answer with a cache handle
    /// whose path does not exist, so a consumer opening the path itself
    /// hits its "cached body unreadable" arm. The seeded fixture must still
    /// exist: only the read fails. One-shot.
    pub fn next_metadata_yields_unreadable_cache_handle(&self) {
        *self.next_metadata_unreadable_cache_handle.lock().unwrap() = true;
    }
}

impl Default for MockUpstreamProxy {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamProxy for MockUpstreamProxy {
    fn fetch_blob(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        digest: String,
    ) -> BoxFuture<'_, DomainResult<BlobFetch>> {
        let injected = self
            .next_blob_error
            .lock()
            .unwrap()
            .take()
            .or_else(|| self.blob_errors.lock().unwrap().get(&digest).cloned());
        self.blob_fetch_log.lock().unwrap().push(digest.clone());
        let key = (mapping.path_prefix, upstream_name, digest);
        let entry = self.blobs.lock().unwrap().get(&key).cloned();
        Box::pin(async move {
            if let Some(err) = injected {
                return Err(err);
            }
            match entry {
                Some((body, declared, last_modified)) => {
                    use bytes::Bytes;
                    use futures::stream;
                    // A complete body served under its own declared
                    // length, which is what a healthy upstream does — so
                    // a consumer comparing bytes-read against
                    // `content_length` sees them agree here, and a
                    // fixture that truncates is the thing that makes them
                    // disagree.
                    let content_length = Some(body.len() as u64);
                    let stream =
                        stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(body)) });
                    let boxed: BlobStream = Box::pin(stream);
                    Ok(BlobFetch {
                        stream: boxed,
                        declared_digest: declared,
                        last_modified,
                        status: 200,
                        content_length,
                    })
                }
                None => Err(DomainError::Invariant(format!(
                    "upstream:not_found:mock blob {key:?}"
                ))),
            }
        })
    }

    fn fetch_manifest(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        reference: String,
        _accept: Vec<String>,
    ) -> BoxFuture<'_, DomainResult<ManifestFetchOutcome>> {
        self.manifest_fetch_log
            .lock()
            .unwrap()
            .push(reference.clone());
        // The mock keys on (path_prefix, upstream_name, reference)
        // and ignores Accept — production tests don't currently
        // assert on Accept negotiation. Mocks accept the parameter
        // for signature conformance with the real adapter.
        //
        // Fixtures are still seeded as `ManifestFetch`
        // for back-compat with every test in the workspace; the mock
        // shape-converts to the new `ManifestFetchOutcome` here,
        // writing the body to a tempfile so consumers can stream it
        // (the OCI manifest pull-through opens `cache_handle.path`
        // directly; `manifest_body_bytes` was retired in favour of streaming).
        let injected = self.next_manifest_error.lock().unwrap().take();
        // One-shot "no cached body" outcome.
        // Consumed before the fixture lookup so it dominates.
        let no_cache_handle = {
            let mut guard = self.next_manifest_no_cache_handle.lock().unwrap();
            std::mem::replace(&mut *guard, false)
        };
        // One-shot "the handle points at a path that is not there" outcome.
        let unreadable_cache_handle = {
            let mut guard = self.next_manifest_unreadable_cache_handle.lock().unwrap();
            std::mem::replace(&mut *guard, false)
        };
        let key = (mapping.path_prefix, upstream_name, reference);
        let entry = self.manifests.lock().unwrap().get(&key).cloned();
        Box::pin(async move {
            if let Some(err) = injected {
                return Err(err);
            }
            if no_cache_handle {
                return Ok(ManifestFetchOutcome {
                    cache_handle: None,
                    bytes_read: 0,
                    media_type: None,
                    declared_digest: None,
                    last_modified: None,
                });
            }
            let fixture = entry.ok_or_else(|| {
                DomainError::Invariant(format!("upstream:not_found:mock manifest {key:?}"))
            })?;
            let bytes_read = fixture.bytes.len() as u64;
            let cache_handle = if unreadable_cache_handle {
                // Write the tempfile the normal way, then delete it: the
                // handle keeps a real, well-formed path that nothing is at.
                let handle = crate::project::cache_handle_from_bytes(
                    &fixture.bytes,
                    format!("mock-manifest-unreadable:{key:?}"),
                )?;
                crate::project::remove_cached_body(&handle).await;
                handle
            } else {
                crate::project::cache_handle_from_bytes(
                    &fixture.bytes,
                    format!("mock-manifest:{key:?}"),
                )?
            };
            Ok(ManifestFetchOutcome {
                cache_handle: Some(cache_handle),
                bytes_read,
                media_type: Some(fixture.media_type),
                declared_digest: fixture.declared_digest,
                last_modified: fixture.last_modified,
            })
        })
    }

    fn fetch_metadata(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
        _accept: Vec<String>,
    ) -> BoxFuture<'_, DomainResult<MetadataFetchOutcome>> {
        // Fixtures are seeded as `Vec<u8>`; the mock
        // writes the body to a tempfile and returns the new
        // `MetadataFetchOutcome` shape. Tests calling
        // `metadata_body_bytes` against the outcome get the same bytes
        // back and the tempfile is cleaned up after.
        self.metadata_calls.fetch_add(1, Ordering::SeqCst);
        self.metadata_fetch_log
            .lock()
            .unwrap()
            .push((mapping.upstream_url.clone(), path.clone()));
        let injected = self.next_metadata_error.lock().unwrap().take();
        let no_cache_handle =
            std::mem::take(&mut *self.next_metadata_no_cache_handle.lock().unwrap());
        let unreadable_cache_handle =
            std::mem::take(&mut *self.next_metadata_unreadable_cache_handle.lock().unwrap());
        let key = (mapping.path_prefix, path);
        let entry = self.metadata.lock().unwrap().get(&key).cloned();
        Box::pin(async move {
            if let Some(err) = injected {
                return Err(err);
            }
            if no_cache_handle {
                return Ok(MetadataFetchOutcome {
                    cache_handle: None,
                    bytes_read: 0,
                    last_modified: None,
                });
            }
            let body = entry.ok_or_else(|| {
                DomainError::Invariant(format!("upstream:not_found:mock metadata {key:?}"))
            })?;
            let bytes_read = body.len() as u64;
            let cache_handle =
                crate::project::cache_handle_from_bytes(&body, format!("mock-metadata:{key:?}"))?;
            if unreadable_cache_handle {
                // A real, well-formed path that nothing is at.
                crate::project::remove_cached_body(&cache_handle).await;
            }
            Ok(MetadataFetchOutcome {
                cache_handle: Some(cache_handle),
                bytes_read,
                last_modified: None,
            })
        })
    }

    fn fetch_artifact(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
    ) -> BoxFuture<'_, DomainResult<ArtifactFetch>> {
        self.artifact_calls.fetch_add(1, Ordering::SeqCst);
        let injected = self.next_artifact_error.lock().unwrap().take();
        let key = (mapping.path_prefix, path);
        let entry = self.artifacts.lock().unwrap().get(&key).cloned();
        Box::pin(async move {
            if let Some(err) = injected {
                return Err(err);
            }
            let (body, last_modified) = entry.ok_or_else(|| {
                DomainError::Invariant(format!("upstream:not_found:mock artifact {key:?}"))
            })?;
            use bytes::Bytes;
            use futures::stream;
            let stream = stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(body)) });
            Ok(ArtifactFetch {
                stream: Box::pin(stream) as BlobStream,
                last_modified,
            })
        })
    }

    fn fetch_referrers(
        &self,
        mapping: RepositoryUpstreamMapping,
        upstream_name: String,
        digest: String,
    ) -> BoxFuture<'_, DomainResult<Vec<ReferrerDescriptor>>> {
        // One-shot injected failure (drained on
        // consumption), mirroring the manifest/metadata/artifact slots.
        // When armed, `fetch_referrers` errors so the orchestrator's
        // referrer-discovery error arm is exercised.
        let injected = self.next_referrers_error.lock().unwrap().take();
        // Same key shape as `blobs` — (path_prefix, upstream_name,
        // digest). An unseeded key returns the empty "no referrers"
        // default, mirroring the production adapter's both-404 outcome
        // (rather than erroring like the manifest/blob lookups, since
        // "no upstream signature" is a normal, non-error result).
        let key = (mapping.path_prefix, upstream_name, digest);
        let entry = self
            .referrers
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move {
            if let Some(err) = injected {
                return Err(err);
            }
            Ok(entry)
        })
    }

    fn probe_artifact(
        &self,
        mapping: RepositoryUpstreamMapping,
        path: String,
    ) -> BoxFuture<'_, UpstreamExistence> {
        self.probe_calls.fetch_add(1, Ordering::SeqCst);
        // An unseeded key is `Unknown`, never `Absent`: the mock may only
        // say "absent" where a test said so, because inventing a miss is
        // the one failure this method's three states exist to prevent, and
        // a double that can invent it in a fixture can teach a consumer to
        // rely on it.
        let seeded = self
            .existence
            .lock()
            .unwrap()
            .get(&(mapping.path_prefix, path))
            .copied()
            .unwrap_or(UpstreamExistence::Unknown);
        Box::pin(async move { seeded })
    }
}

// ---------------------------------------------------------------------------
// MockUpstreamMetadataPort — in-memory mock for the
// application-layer `UpstreamMetadataPort`. Keyed on `(format, package)`.
// The default policy for an unseeded `format` is
// `UpstreamFetchError::UnsupportedFormat` — that mirrors the production
// impl's OCI / unknown-format short-circuit and lets
// downstream tests assert that short-circuit without seeding anything.
// ---------------------------------------------------------------------------

/// In-memory mock for
/// [`crate::ports::upstream_metadata::UpstreamMetadataPort`].
/// Tests seed `(format, package)` → response entries
/// via [`Self::insert_versions`]; `list_versions` returns the seeded
/// `Vec<String>` on a hit or the seeded [`UpstreamFetchError`] on a
/// configured error. Any call with an unseeded key collapses to
/// [`UpstreamFetchError::UnsupportedFormat`] — what the production adapter
/// answers for a format whose handler declares no version discovery.
///
/// Mirrors the shape of every other test-support mock in this module:
/// state is held in `Mutex<HashMap<_, _>>`, the `new()`/`Default` impls
/// take no arguments, `insert_*` seed helpers are inherent methods on
/// the mock, and the trait `impl` returns `BoxFuture<'_, Result<_, _>>`
/// (the workspace convention — no `async_trait`). The mock can be
/// configured to return any [`UpstreamFetchError`] variant so the
/// discovery + self-service-prefetch use-case tests
/// can exercise the full taxonomy.
/// Seeded response on a `(format, package)` key inside
/// [`MockUpstreamMetadataPort`]. `Ok(_)` yields the version list verbatim;
/// `Err(_)` yields the [`UpstreamFetchError`] verbatim.
type MockUpstreamMetadataResponse = Result<Vec<String>, UpstreamFetchError>;

pub struct MockUpstreamMetadataPort {
    /// Keyed on `(format, package)`. Seeded `Ok(...)` returns the version
    /// list verbatim; seeded `Err(_)` returns the error verbatim.
    entries: Mutex<HashMap<(String, String), MockUpstreamMetadataResponse>>,
    /// Optional call-log for tests that want to assert dispatch
    /// happened with the expected arguments. Records `(format, package)`
    /// in call order.
    calls: Mutex<Vec<(String, String)>>,
}

impl MockUpstreamMetadataPort {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Seed a `(format, package)` response. `Ok(_)` yields the version
    /// list; `Err(_)` yields the error. Re-seeding the same key
    /// overwrites the previous entry.
    pub fn insert_versions(
        &self,
        format: &str,
        package: &str,
        response: MockUpstreamMetadataResponse,
    ) {
        self.entries
            .lock()
            .unwrap()
            .insert((format.to_string(), package.to_string()), response);
    }

    /// Snapshot of every `(format, package)` pair passed to
    /// `list_versions`, in call order. Used by use-case tests that
    /// want to assert the use case dispatched with the expected
    /// arguments.
    pub fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

impl Default for MockUpstreamMetadataPort {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::ports::upstream_metadata::UpstreamMetadataPort for MockUpstreamMetadataPort {
    fn list_versions<'a>(
        &'a self,
        format: &'a str,
        _mapping: &'a RepositoryUpstreamMapping,
        package: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>, UpstreamFetchError>> {
        // Capture the call BEFORE the async block so the lookup keys
        // stay tied to the synchronous borrow.
        self.calls
            .lock()
            .unwrap()
            .push((format.to_string(), package.to_string()));
        let response = self
            .entries
            .lock()
            .unwrap()
            .get(&(format.to_string(), package.to_string()))
            .cloned();
        Box::pin(async move {
            // Unseeded `format` → production OCI / unknown-format
            // short-circuit. The default policy is critical for
            // tests that want to assert the OCI rejection without
            // having to seed the "negative" case.
            response.unwrap_or(Err(UpstreamFetchError::UnsupportedFormat))
        })
    }
}

#[cfg(test)]
mod upstream_metadata_mock_tests {
    //! Per-variant behavioural coverage for `MockUpstreamMetadataPort`.
    //!
    //! Every [`UpstreamFetchError`] variant must be configurable so
    //! The discovery / self-service-prefetch use-case tests can
    //! exercise the full taxonomy.

    use super::*;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };
    use uuid::Uuid;

    use crate::metrics::UpstreamFetchError;
    use crate::ports::upstream_metadata::UpstreamMetadataPort;

    fn mapping() -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path_prefix: String::new(),
            upstream_url: "https://upstream.example/".into(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url: false,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn happy_path_returns_seeded_versions() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("npm", "left-pad", Ok(vec!["1.0.0".into(), "1.1.0".into()]));
        let got = mock
            .list_versions("npm", &mapping(), "left-pad")
            .await
            .expect("seeded Ok response");
        assert_eq!(got, vec!["1.0.0".to_string(), "1.1.0".to_string()]);
    }

    #[tokio::test]
    async fn default_policy_returns_unsupported_format_for_unseeded_key() {
        let mock = MockUpstreamMetadataPort::new();
        let got = mock
            .list_versions("oci", &mapping(), "library/alpine")
            .await;
        assert_eq!(got, Err(UpstreamFetchError::UnsupportedFormat));
    }

    #[tokio::test]
    async fn seeded_not_found_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("npm", "missing", Err(UpstreamFetchError::NotFound));
        let got = mock.list_versions("npm", &mapping(), "missing").await;
        assert_eq!(got, Err(UpstreamFetchError::NotFound));
    }

    #[tokio::test]
    async fn seeded_unauthorized_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("npm", "p", Err(UpstreamFetchError::Unauthorized));
        let got = mock.list_versions("npm", &mapping(), "p").await;
        assert_eq!(got, Err(UpstreamFetchError::Unauthorized));
    }

    #[tokio::test]
    async fn seeded_rate_limited_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("pypi", "p", Err(UpstreamFetchError::RateLimited));
        let got = mock.list_versions("pypi", &mapping(), "p").await;
        assert_eq!(got, Err(UpstreamFetchError::RateLimited));
    }

    #[tokio::test]
    async fn seeded_upstream_4xx_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions(
            "cargo",
            "serde",
            Err(UpstreamFetchError::Upstream4xx { status: 418 }),
        );
        let got = mock.list_versions("cargo", &mapping(), "serde").await;
        assert_eq!(got, Err(UpstreamFetchError::Upstream4xx { status: 418 }));
    }

    #[tokio::test]
    async fn seeded_upstream_5xx_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions(
            "npm",
            "p",
            Err(UpstreamFetchError::Upstream5xx { status: 503 }),
        );
        let got = mock.list_versions("npm", &mapping(), "p").await;
        assert_eq!(got, Err(UpstreamFetchError::Upstream5xx { status: 503 }));
    }

    #[tokio::test]
    async fn seeded_network_error_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions(
            "npm",
            "p",
            Err(UpstreamFetchError::NetworkError("dns".into())),
        );
        let got = mock.list_versions("npm", &mapping(), "p").await;
        assert_eq!(got, Err(UpstreamFetchError::NetworkError("dns".into())));
    }

    #[tokio::test]
    async fn seeded_timeout_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("npm", "p", Err(UpstreamFetchError::Timeout));
        let got = mock.list_versions("npm", &mapping(), "p").await;
        assert_eq!(got, Err(UpstreamFetchError::Timeout));
    }

    #[tokio::test]
    async fn seeded_parse_error_propagates() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions(
            "npm",
            "p",
            Err(UpstreamFetchError::ParseError("packument".into())),
        );
        let got = mock.list_versions("npm", &mapping(), "p").await;
        assert_eq!(got, Err(UpstreamFetchError::ParseError("packument".into())),);
    }

    #[tokio::test]
    async fn seeded_unsupported_format_propagates() {
        // Explicit seed (vs. default-policy fallthrough) — also a
        // valid Err response. Exercising the explicit path locks the
        // mock's seed path against future refactors that might forget
        // to honour an explicit `Err(UnsupportedFormat)` seed.
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("npm", "p", Err(UpstreamFetchError::UnsupportedFormat));
        let got = mock.list_versions("npm", &mapping(), "p").await;
        assert_eq!(got, Err(UpstreamFetchError::UnsupportedFormat));
    }

    #[tokio::test]
    async fn calls_records_dispatch_order() {
        let mock = MockUpstreamMetadataPort::new();
        mock.insert_versions("npm", "a", Ok(vec!["1".into()]));
        mock.insert_versions("pypi", "b", Ok(vec!["2".into()]));
        let _ = mock.list_versions("npm", &mapping(), "a").await;
        let _ = mock.list_versions("pypi", &mapping(), "b").await;
        let _ = mock.list_versions("oci", &mapping(), "c").await; // unsupported
        assert_eq!(
            mock.calls(),
            vec![
                ("npm".to_string(), "a".to_string()),
                ("pypi".to_string(), "b".to_string()),
                ("oci".to_string(), "c".to_string()),
            ],
        );
    }

    #[test]
    fn default_constructs_empty_mock() {
        let mock = MockUpstreamMetadataPort::default();
        assert!(mock.calls().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Tests for the content-reference / upstream-mapping mock ports. The
// proxy / pull-through use-case tests lean on these behaviours — a bug
// here will manifest as a confusing failure elsewhere, so pin the
// contracts here.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// MockScanFindingsRepository
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// MockCompositeScanObservationRepository
// ---------------------------------------------------------------------------

/// Test mock for the [`CompositeScanObservationRepository`] outbound
/// port — the shadow composite-scan observation projection.
///
/// **Round-trips**: `find_by_artifact` serves what `record` accepted,
/// replacing per artifact exactly as the Postgres adapter's upsert does,
/// so a test can assert that a second assessment replaced the first
/// rather than adding a row. For the same reason it also calls
/// [`CompositeScanObservation::validate`] on the way in and returns the
/// error — the production adapter validates before it binds, so an
/// observation this mock accepted and the adapter would reject is a row
/// no producer in the system can write.
///
/// [`Self::writes`] is the full write log in call order (including
/// replacements), so "replaced, not appended" is assertable as two
/// writes and one row.
pub struct MockCompositeScanObservationRepository {
    rows: Mutex<Vec<CompositeScanObservation>>,
    writes: Mutex<Vec<CompositeScanObservation>>,
    next_error: Mutex<Option<DomainError>>,
}

#[allow(dead_code)]
impl MockCompositeScanObservationRepository {
    pub fn new() -> Self {
        Self {
            rows: Mutex::new(Vec::new()),
            writes: Mutex::new(Vec::new()),
            next_error: Mutex::new(None),
        }
    }

    /// Every stored row — one per artifact, as in the table.
    pub fn rows(&self) -> Vec<CompositeScanObservation> {
        self.rows.lock().unwrap().clone()
    }

    /// The stored row for `artifact_id`, if any.
    pub fn row_for(&self, artifact_id: Uuid) -> Option<CompositeScanObservation> {
        self.rows
            .lock()
            .unwrap()
            .iter()
            .find(|o| o.artifact_id == artifact_id)
            .cloned()
    }

    /// Every accepted write, in call order.
    pub fn writes(&self) -> Vec<CompositeScanObservation> {
        self.writes.lock().unwrap().clone()
    }

    /// Arm the next `record` to fail. Cleared after that call.
    pub fn fail_next_record(&self, err: DomainError) {
        *self.next_error.lock().unwrap() = Some(err);
    }
}

impl Default for MockCompositeScanObservationRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl CompositeScanObservationRepository for MockCompositeScanObservationRepository {
    fn record<'a>(
        &'a self,
        observation: &'a CompositeScanObservation,
    ) -> BoxFut<'a, DomainResult<()>> {
        Box::pin(async move {
            if let Some(err) = self.next_error.lock().unwrap().take() {
                return Err(err);
            }
            observation.validate()?;
            let mut rows = self.rows.lock().unwrap();
            match rows
                .iter_mut()
                .find(|o| o.artifact_id == observation.artifact_id)
            {
                Some(existing) => *existing = observation.clone(),
                None => rows.push(observation.clone()),
            }
            self.writes.lock().unwrap().push(observation.clone());
            Ok(())
        })
    }

    fn find_by_artifact(
        &self,
        artifact_id: Uuid,
    ) -> BoxFut<'_, DomainResult<Option<CompositeScanObservation>>> {
        let found = self.row_for(artifact_id);
        Box::pin(async move { Ok(found) })
    }
}

/// Test mock for the [`ScanFindingsRepository`] outbound port.
///
/// Records every `insert_batch` call so tests can assert which rows
/// were persisted alongside a `ScanCompleted` event append. A mock
/// failure can be armed via [`fail_next_insert`].
#[allow(dead_code)]
pub struct MockScanFindingsRepository {
    inserted: Mutex<Vec<Vec<ScanFindingsRow>>>,
    next_error: Mutex<Option<DomainError>>,
}

#[allow(dead_code)]
impl MockScanFindingsRepository {
    pub fn new() -> Self {
        Self {
            inserted: Mutex::new(Vec::new()),
            next_error: Mutex::new(None),
        }
    }

    /// Snapshot of every batch passed to `insert_batch`, in call
    /// order. Each batch is the rows vec for one
    /// `record_scan_result` invocation.
    pub fn inserted_batches(&self) -> Vec<Vec<ScanFindingsRow>> {
        self.inserted.lock().unwrap().clone()
    }

    /// Total row count across every batch.
    pub fn total_inserted(&self) -> usize {
        self.inserted.lock().unwrap().iter().map(Vec::len).sum()
    }

    /// Arm the next `insert_batch` to return `Err(err)` instead of
    /// recording the rows. Cleared after the next call.
    pub fn fail_next_insert(&self, err: DomainError) {
        *self.next_error.lock().unwrap() = Some(err);
    }
}

impl Default for MockScanFindingsRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanFindingsRepository for MockScanFindingsRepository {
    fn insert_batch<'a>(&'a self, rows: &'a [ScanFindingsRow]) -> BoxFut<'a, DomainResult<()>> {
        if let Some(err) = self.next_error.lock().unwrap().take() {
            return Box::pin(async move { Err(err) });
        }
        self.inserted.lock().unwrap().push(rows.to_vec());
        Box::pin(async { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// MockJobsRepository
// ---------------------------------------------------------------------------

/// Mock [`JobsRepository`] used by `hort-http-admin-tasks` handler tests
/// via `build_mock_ctx` in `hort-http-core::test_support`.
///
/// Records calls to `enqueue_task` and `delete_job`. Supports seeding:
/// - `enqueue_task` returns a configurable `Uuid` (default `Uuid::new_v4()`
///   per call, each time recording the call).
/// - `list_jobs` returns a seeded `Vec<JobRow>`.
/// - `get_job` returns a seeded `HashMap<Uuid, JobRow>`.
/// - `delete_job` records the id and always reports
///   [`CompensatingDelete::RolledBack`]. It is deliberately not seedable:
///   the claimed-row outcome changes what the *use case* logs, not what a
///   handler returns, and it is pinned there over the use case's own
///   doubles (`use_cases::task_use_case`). A handler test that needs the
///   distinction should assert it at that layer instead.
///
/// All other `JobsRepository` methods delegate to the trait defaults
/// (which return `Err(Invariant)`) to keep the mock minimal.
pub struct MockJobsRepository {
    enqueue_calls: Mutex<Vec<(String, serde_json::Value, Option<Uuid>)>>,
    /// Recorded `idempotency_key` arguments
    /// from `enqueue_task` calls (cloned per call; one entry per call
    /// in `enqueue_calls`, in lock-step). Handler tests assert that the
    /// destructive-kind path passes `Some(server-derived-key)` while
    /// the non-destructive path passes `None`.
    enqueue_idem_keys: Mutex<Vec<Option<IdempotencyKey>>>,
    /// Recorded `priority` arguments from `enqueue_task` calls, in lock-step
    /// with `enqueue_calls`. Lets tests assert the enqueue tier — e.g. that
    /// the clearance-gating `provenance-verify` carries the ordinal its
    /// producer named before the trigger source existed.
    enqueue_priorities: Mutex<Vec<i16>>,
    /// Recorded `trigger_source` arguments from `enqueue_task` calls, in
    /// lock-step with `enqueue_calls`.
    ///
    /// Recorded rather than dropped because `(kind, trigger_source)` is
    /// what decides both the tier and the ordinal of the row
    /// (`hort_domain::types::task_tier`), so a producer that stamps the
    /// wrong one files its work under the wrong class — and a mock that
    /// discarded the argument could not tell. The two clearance-gating
    /// verifies borrowed the ingest-time literal for exactly as long as
    /// nothing asserted on it.
    enqueue_trigger_sources: Mutex<Vec<String>>,
    /// When `Some`, the NEXT `enqueue_task`
    /// call returns `EnqueueOutcome::Duplicate { existing_job_id }`
    /// instead of `Enqueued`. One-shot, mirrors the `fail_next_enqueue`
    /// API shape.
    next_duplicate: Mutex<Option<Uuid>>,
    /// Rows already claimed by an idempotency key, when
    /// `enforce_idempotency_keys` has been switched on: `key -> job_id`.
    /// Empty and unread by default.
    idempotency_rows: Mutex<Option<HashMap<String, Uuid>>>,
    delete_calls: Mutex<Vec<Uuid>>,
    list_rows: Mutex<Vec<JobRow>>,
    get_rows: Mutex<HashMap<Uuid, JobRow>>,
    /// When `Some`, `enqueue_task` returns this error instead of Ok.
    enqueue_error: Mutex<Option<DomainError>>,
    /// Rows returned by `claim_pending_by_kinds`. Each call pops the
    /// front batch (worker dispatcher tests).
    claim_batches: Mutex<Vec<Vec<JobRow>>>,
    /// Recorded calls to `mark_completed`.
    mark_completed_calls: Mutex<Vec<Uuid>>,
    /// Recorded calls to `reschedule`.
    reschedule_calls: Mutex<Vec<(Uuid, String)>>,
    /// Recorded calls to `mark_failed`.
    mark_failed_calls: Mutex<Vec<(Uuid, String)>>,
    /// The fence every result write arrived with, and what they
    /// answer. Public because a test asserts on it directly, the same
    /// way the two mocks in `hort-app`'s own test modules do. See
    /// [`ResultWriteLog`].
    pub write_log: ResultWriteLog,
    /// Seed map returned by
    /// `find_active_scan_for_artifact`. `(artifact_id) -> existing job_id`.
    /// Empty by default (the manual-rescan use case sees "no in-flight
    /// scan" and proceeds to enqueue).
    active_scans: Mutex<HashMap<Uuid, Uuid>>,
    /// Seed map returned by
    /// `find_active_provenance_for_artifact`. `(artifact_id) -> existing
    /// job_id`. Empty by default (the expiry backstop sees "no in-flight
    /// provenance-verify" and proceeds to enqueue).
    active_provenance: Mutex<HashMap<Uuid, Uuid>>,
    /// Recorded calls to `enqueue_scan`.
    enqueue_scan_calls: Mutex<Vec<EnqueueScanCall>>,
    /// When `Some`, `enqueue_scan` returns this error instead of Ok.
    enqueue_scan_error: Mutex<Option<DomainError>>,
    /// Recorded rows passed to
    /// `enqueue_prefetch_batch`. Each call appends the whole batch
    /// (so the test can read how many cohorts the cascade ran).
    prefetch_batch_calls: Mutex<Vec<Vec<hort_domain::ports::jobs_repository::PrefetchEnqueueRow>>>,
    /// Set of `target_key`s already in-flight (the
    /// L3 partial unique index simulation). A row whose `target_key`
    /// is already in this set is dropped from the returned Uuid
    /// vector (mirrors `ON CONFLICT DO NOTHING`).
    prefetch_seen_keys: Mutex<std::collections::HashSet<String>>,
    /// When `Some`, `enqueue_prefetch_batch`
    /// returns this error on the next call (one-shot).
    prefetch_batch_error: Mutex<Option<DomainError>>,
    /// Recorded rows passed to `enqueue_idempotent_batch`. Each call
    /// appends the whole batch, so `len()` is the number of statements
    /// the caller issued — which is what pins "one statement per cohort,
    /// not one per row".
    idempotent_batch_calls:
        Mutex<Vec<Vec<hort_domain::ports::jobs_repository::IdempotentEnqueueRow>>>,
    /// Keys already inserted, simulating `jobs_idempotency_key_uq`. A row
    /// whose key is already here is dropped from the returned id vector
    /// (mirrors `ON CONFLICT DO NOTHING`). Unlike the `target_key`
    /// simulation this set is NOT namespaced by kind: the production
    /// index is unscoped over every non-NULL key.
    idempotent_seen_keys: Mutex<std::collections::HashSet<String>>,
    /// When `Some`, `enqueue_idempotent_batch` returns this error on the
    /// next call (one-shot).
    idempotent_batch_error: Mutex<Option<DomainError>>,
    /// Recorded calls to
    /// `delete_terminal_prefetch_rows_older_than`. Each call appends
    /// the `Duration` argument.
    prefetch_retention_calls: Mutex<Vec<std::time::Duration>>,
    /// When `Some`, the retention sweep returns
    /// this row count instead of the seeded list.
    prefetch_retention_deleted_count: Mutex<Option<u64>>,
    /// Recorded calls to `delete_terminal_scan_rows_older_than`. Each
    /// call appends the `Duration` argument.
    scan_retention_calls: Mutex<Vec<std::time::Duration>>,
    /// When `Some`, the scan-row retention sweep returns this row
    /// count instead of the default 0.
    scan_retention_deleted_count: Mutex<Option<u64>>,
    /// Recorded calls to
    /// `delete_terminal_other_kind_rows_older_than`. Each call appends
    /// the `Duration` argument.
    other_kind_retention_calls: Mutex<Vec<std::time::Duration>>,
    /// When `Some`, the other-kind row retention sweep returns this row
    /// count instead of the default 0.
    other_kind_retention_deleted_count: Mutex<Option<u64>>,
    /// Seed map for `last_result_summary_by_kind`, keyed by `kind`. A
    /// cross-tick rotation test drives the handler repeatedly and calls
    /// [`Self::set_last_result_summary_by_kind`] between simulated
    /// ticks with the previous tick's `TaskOutcome::Completed.result_summary`
    /// — mirroring what the real dispatcher persists via
    /// `mark_completed` and the next tick's fresh job row reads back.
    last_result_summary_by_kind: Mutex<HashMap<String, serde_json::Value>>,
    /// Seed for `queue_sample_by_band`, one entry per band in the order
    /// the caller passes them (`class_bands()` order for every
    /// production caller). Empty by default, which is what makes a
    /// per-class service audit over this mock inert rather than
    /// mislabelling a class — a caller checks the length against its own
    /// band list before pairing them.
    band_samples: Mutex<Vec<hort_domain::ports::jobs_repository::BandQueueSample>>,
    /// When `Some`, `queue_sample_by_band` returns this error instead of
    /// the seeded samples.
    band_samples_error: Mutex<Option<DomainError>>,
    /// The band bounds every `queue_sample_by_band` call arrived with,
    /// in order — so a test can assert the observation asks about every
    /// class rather than only the reserved ones.
    band_sample_calls: Mutex<Vec<Vec<hort_domain::ports::jobs_repository::PriorityBand>>>,
    /// Terminal rows written by `record_in_process_run`, in order.
    in_process_runs: Mutex<Vec<InProcessRunRecord>>,
    /// When `Some`, the next `record_in_process_run` returns this error
    /// after recording the row it was asked to write (one-shot).
    in_process_run_error: Mutex<Option<DomainError>>,
}

/// Recorded call to `enqueue_scan` — used by the manual-rescan use case
/// tests to assert the priority + trigger_source
/// the use case bound were the contracted values (priority=20,
/// trigger_source="manual").
#[derive(Debug, Clone)]
pub struct EnqueueScanCall {
    pub artifact_id: Uuid,
    pub repository_id: Uuid,
    pub content_hash: ContentHash,
    pub format: String,
    pub priority: i16,
    pub trigger_source: String,
}

impl Default for MockJobsRepository {
    fn default() -> Self {
        Self {
            enqueue_calls: Mutex::new(Vec::new()),
            enqueue_idem_keys: Mutex::new(Vec::new()),
            enqueue_priorities: Mutex::new(Vec::new()),
            enqueue_trigger_sources: Mutex::new(Vec::new()),
            next_duplicate: Mutex::new(None),
            idempotency_rows: Mutex::new(None),
            delete_calls: Mutex::new(Vec::new()),
            list_rows: Mutex::new(Vec::new()),
            get_rows: Mutex::new(HashMap::new()),
            enqueue_error: Mutex::new(None),
            claim_batches: Mutex::new(Vec::new()),
            mark_completed_calls: Mutex::new(Vec::new()),
            write_log: ResultWriteLog::default(),
            reschedule_calls: Mutex::new(Vec::new()),
            mark_failed_calls: Mutex::new(Vec::new()),
            active_scans: Mutex::new(HashMap::new()),
            active_provenance: Mutex::new(HashMap::new()),
            enqueue_scan_calls: Mutex::new(Vec::new()),
            enqueue_scan_error: Mutex::new(None),
            prefetch_batch_calls: Mutex::new(Vec::new()),
            prefetch_seen_keys: Mutex::new(std::collections::HashSet::new()),
            prefetch_batch_error: Mutex::new(None),
            idempotent_batch_calls: Mutex::new(Vec::new()),
            idempotent_seen_keys: Mutex::new(std::collections::HashSet::new()),
            idempotent_batch_error: Mutex::new(None),
            prefetch_retention_calls: Mutex::new(Vec::new()),
            prefetch_retention_deleted_count: Mutex::new(None),
            scan_retention_calls: Mutex::new(Vec::new()),
            scan_retention_deleted_count: Mutex::new(None),
            other_kind_retention_calls: Mutex::new(Vec::new()),
            other_kind_retention_deleted_count: Mutex::new(None),
            last_result_summary_by_kind: Mutex::new(HashMap::new()),
            band_samples: Mutex::new(Vec::new()),
            band_samples_error: Mutex::new(None),
            band_sample_calls: Mutex::new(Vec::new()),
            in_process_runs: Mutex::new(Vec::new()),
            in_process_run_error: Mutex::new(None),
        }
    }
}

impl MockJobsRepository {
    pub fn new() -> Self {
        Self::default()
    }

    /// The terminal rows `record_in_process_run` was asked to write.
    pub fn in_process_runs(&self) -> Vec<InProcessRunRecord> {
        self.in_process_runs.lock().unwrap().clone()
    }

    /// Configure `record_in_process_run` to return an error on the next
    /// call (one-shot).
    pub fn fail_next_in_process_run(&self, err: DomainError) {
        *self.in_process_run_error.lock().unwrap() = Some(err);
    }

    /// Seed rows returned by `list_jobs`.
    pub fn seed_list(&self, rows: Vec<JobRow>) {
        *self.list_rows.lock().unwrap() = rows;
    }

    /// Seed a single row returned by `get_job` for a specific id.
    pub fn seed_get(&self, row: JobRow) {
        self.get_rows.lock().unwrap().insert(row.id, row);
    }

    /// Configure `enqueue_task` to return an error on the next call (one-shot).
    pub fn fail_next_enqueue(&self, err: DomainError) {
        *self.enqueue_error.lock().unwrap() = Some(err);
    }

    /// Configure `enqueue_task` to return
    /// `EnqueueOutcome::Duplicate { existing_job_id }` on the next call
    /// (one-shot). Used by handler tests that exercise the DB-layer
    /// dedup-hit shape without spinning up a real Postgres.
    pub fn seed_next_enqueue_duplicate(&self, existing_job_id: Uuid) {
        *self.next_duplicate.lock().unwrap() = Some(existing_job_id);
    }

    /// Make `enqueue_task` honour `idempotency_key` the way the
    /// `jobs_idempotency_key_uq` partial unique index does, so a test can
    /// observe the *operator-visible* outcome (a fresh job versus the
    /// earlier one) rather than only the argument the handler passed:
    ///
    /// - the first call carrying a given key inserts and returns
    ///   `EnqueueOutcome::Enqueued`;
    /// - every later call carrying that same key returns
    ///   `EnqueueOutcome::Duplicate { existing_job_id }` with the first
    ///   call's id;
    /// - a `None` key is never deduplicated — the index's partial
    ///   predicate (`WHERE idempotency_key IS NOT NULL`) excludes those
    ///   rows, so an unkeyed enqueue always inserts.
    ///
    /// Off by default: the enqueue path stays a plain recorder unless a
    /// test opts in. `fail_next_enqueue` and `seed_next_enqueue_duplicate`
    /// still take precedence, since they are one-shot overrides — and a
    /// call they intercept claims no key, because it inserted no row.
    pub fn enforce_idempotency_keys(&self) {
        *self.idempotency_rows.lock().unwrap() = Some(HashMap::new());
    }

    /// Recorded `(kind, params, actor_id)` tuples from `enqueue_task` calls.
    pub fn enqueue_calls(&self) -> Vec<(String, serde_json::Value, Option<Uuid>)> {
        self.enqueue_calls.lock().unwrap().clone()
    }

    /// Recorded `idempotency_key` arguments
    /// from `enqueue_task` calls, in lock-step with [`enqueue_calls`].
    /// Each entry is `Some(_)` when the caller passed a key (the
    /// destructive-kind path) or `None` for the non-destructive path.
    pub fn enqueue_idem_keys(&self) -> Vec<Option<IdempotencyKey>> {
        self.enqueue_idem_keys.lock().unwrap().clone()
    }

    /// Recorded `priority` arguments from `enqueue_task` calls, in lock-step
    /// with [`enqueue_calls`].
    pub fn enqueue_priorities(&self) -> Vec<i16> {
        self.enqueue_priorities.lock().unwrap().clone()
    }

    /// Recorded `trigger_source` arguments from `enqueue_task` calls, in
    /// lock-step with [`enqueue_calls`]. `(kind, trigger_source)` is what
    /// the tier and the ordinal are both derived from, so this is the half
    /// of the row that says *why* the work exists.
    pub fn enqueue_trigger_sources(&self) -> Vec<String> {
        self.enqueue_trigger_sources.lock().unwrap().clone()
    }

    /// Recorded job ids passed to `delete_job`.
    pub fn delete_calls(&self) -> Vec<Uuid> {
        self.delete_calls.lock().unwrap().clone()
    }

    /// Seed a batch that will be returned on the next `claim_pending_by_kinds` call.
    /// Multiple batches can be seeded; each call pops the front.
    pub fn seed_claim_batch(&self, rows: Vec<JobRow>) {
        self.claim_batches.lock().unwrap().push(rows);
    }

    /// Recorded job ids passed to `mark_completed`.
    pub fn mark_completed_calls(&self) -> Vec<Uuid> {
        self.mark_completed_calls.lock().unwrap().clone()
    }

    /// Recorded `(job_id, last_error)` pairs passed to `reschedule`.
    pub fn reschedule_calls(&self) -> Vec<(Uuid, String)> {
        self.reschedule_calls.lock().unwrap().clone()
    }

    /// Recorded `(job_id, last_error)` pairs passed to `mark_failed`.
    pub fn mark_failed_calls(&self) -> Vec<(Uuid, String)> {
        self.mark_failed_calls.lock().unwrap().clone()
    }

    /// Seed an in-flight scan job for an
    /// artifact so `find_active_scan_for_artifact(artifact_id)` returns
    /// `Ok(Some(existing_job_id))`. Used by `ManualRescanUseCase`
    /// conflict-detection tests.
    pub fn seed_active_scan(&self, artifact_id: Uuid, job_id: Uuid) {
        self.active_scans
            .lock()
            .unwrap()
            .insert(artifact_id, job_id);
    }

    /// Seed an in-flight `provenance-verify` job for
    /// an artifact so `find_active_provenance_for_artifact(artifact_id)`
    /// returns `Ok(Some(existing_job_id))`. Used by the expiry-backstop
    /// idempotency test to prove a second tick does not re-enqueue while
    /// a verify is already in-flight.
    pub fn seed_active_provenance(&self, artifact_id: Uuid, job_id: Uuid) {
        self.active_provenance
            .lock()
            .unwrap()
            .insert(artifact_id, job_id);
    }

    /// Recorded `enqueue_scan` calls. Used to
    /// assert the manual-rescan use case bound the documented
    /// `priority=20` / `trigger_source="manual"` contract.
    pub fn enqueue_scan_calls(&self) -> Vec<EnqueueScanCall> {
        self.enqueue_scan_calls.lock().unwrap().clone()
    }

    /// Configure `enqueue_scan` to return an
    /// error on the next call (one-shot). Used to test the use case's
    /// error-propagation path when the underlying port surfaces a
    /// `Conflict` from the partial-unique-index race.
    pub fn fail_next_enqueue_scan(&self, err: DomainError) {
        *self.enqueue_scan_error.lock().unwrap() = Some(err);
    }

    /// Recorded `enqueue_prefetch_batch` calls.
    /// Each call appends the whole batch; the test reads
    /// `len() == 1` for a single-cohort cascade and inspects the
    /// `target_key`s of the first entry.
    pub fn prefetch_batch_calls(
        &self,
    ) -> Vec<Vec<hort_domain::ports::jobs_repository::PrefetchEnqueueRow>> {
        self.prefetch_batch_calls.lock().unwrap().clone()
    }

    /// Seed an already-in-flight target_key under
    /// `kind` so the L3-dedup partial unique index simulator drops
    /// it from the returned id vector (mirrors `ON CONFLICT DO
    /// NOTHING`). The mock keys the seen set as
    /// `"{kind}::{target_key}"` to match the per-kind disjoint
    /// partial unique indexes in production.
    pub fn seed_prefetch_inflight_target_key(
        &self,
        kind: impl Into<String>,
        key: impl Into<String>,
    ) {
        self.prefetch_seen_keys
            .lock()
            .unwrap()
            .insert(format!("{}::{}", kind.into(), key.into()));
    }

    /// Configure `enqueue_prefetch_batch` to return
    /// an error on the next call (one-shot).
    pub fn fail_next_prefetch_batch(&self, err: DomainError) {
        *self.prefetch_batch_error.lock().unwrap() = Some(err);
    }

    /// Recorded `enqueue_idempotent_batch` calls. Each entry is one whole
    /// cohort, so `len()` is the statement count: a test asserting
    /// `len() == 1` for an N-child index pins the batching against a
    /// later refactor back to a per-row loop.
    pub fn idempotent_batch_calls(
        &self,
    ) -> Vec<Vec<hort_domain::ports::jobs_repository::IdempotentEnqueueRow>> {
        self.idempotent_batch_calls.lock().unwrap().clone()
    }

    /// Seed an already-inserted `idempotency_key` so the unique-index
    /// simulator drops it from the returned id vector (mirrors
    /// `ON CONFLICT DO NOTHING`).
    pub fn seed_idempotent_key_present(&self, key: impl Into<String>) {
        self.idempotent_seen_keys.lock().unwrap().insert(key.into());
    }

    /// Configure `enqueue_idempotent_batch` to return an error on the
    /// next call (one-shot).
    pub fn fail_next_idempotent_batch(&self, err: DomainError) {
        *self.idempotent_batch_error.lock().unwrap() = Some(err);
    }

    /// Recorded calls to
    /// `delete_terminal_prefetch_rows_older_than`. Each call appends
    /// the horizon argument the sweep ran with.
    pub fn prefetch_retention_calls(&self) -> Vec<std::time::Duration> {
        self.prefetch_retention_calls.lock().unwrap().clone()
    }

    /// Make `delete_terminal_prefetch_rows_older_than`
    /// return the configured row count on the next call. Default is 0.
    pub fn set_prefetch_retention_deleted_count(&self, count: u64) {
        *self.prefetch_retention_deleted_count.lock().unwrap() = Some(count);
    }

    /// Recorded calls to `delete_terminal_scan_rows_older_than`. Each
    /// call appends the horizon argument the sweep ran with.
    pub fn scan_retention_calls(&self) -> Vec<std::time::Duration> {
        self.scan_retention_calls.lock().unwrap().clone()
    }

    /// Make `delete_terminal_scan_rows_older_than`
    /// return the configured row count on the next call. Default is 0.
    pub fn set_scan_retention_deleted_count(&self, count: u64) {
        *self.scan_retention_deleted_count.lock().unwrap() = Some(count);
    }

    /// Recorded calls to `delete_terminal_other_kind_rows_older_than`.
    /// Each call appends the horizon argument the sweep ran with.
    pub fn other_kind_retention_calls(&self) -> Vec<std::time::Duration> {
        self.other_kind_retention_calls.lock().unwrap().clone()
    }

    /// Make `delete_terminal_other_kind_rows_older_than`
    /// return the configured row count on the next call. Default is 0.
    pub fn set_other_kind_retention_deleted_count(&self, count: u64) {
        *self.other_kind_retention_deleted_count.lock().unwrap() = Some(count);
    }

    /// Seed the value `last_result_summary_by_kind(kind)` returns.
    /// A cross-tick rotation test calls this between simulated ticks
    /// with the previous tick's `result_summary`, standing in for the
    /// dispatcher's `mark_completed` write the real worker performs.
    pub fn set_last_result_summary_by_kind(
        &self,
        kind: impl Into<String>,
        value: serde_json::Value,
    ) {
        self.last_result_summary_by_kind
            .lock()
            .unwrap()
            .insert(kind.into(), value);
    }

    /// Seed what `queue_sample_by_band` answers — one sample per band,
    /// in the order the caller passes its bands.
    pub fn seed_band_samples(
        &self,
        samples: Vec<hort_domain::ports::jobs_repository::BandQueueSample>,
    ) {
        *self.band_samples.lock().unwrap() = samples;
    }

    /// Make `queue_sample_by_band` fail — the "the diagnostic read did
    /// not answer" path, which must leave every consumer accusing
    /// nobody.
    pub fn fail_band_samples(&self, error: DomainError) {
        *self.band_samples_error.lock().unwrap() = Some(error);
    }

    /// The band bounds every `queue_sample_by_band` call arrived with.
    pub fn band_sample_calls(&self) -> Vec<Vec<hort_domain::ports::jobs_repository::PriorityBand>> {
        self.band_sample_calls.lock().unwrap().clone()
    }
}

/// What a mock's three result writes recorded, and what they answer.
///
/// Shared by every `JobsRepository` mock that needs the fence to be
/// observable: the attempt each write arrived with, and an answer the
/// test can turn into a refusal. A mock that always answered
/// [`ResultWriteOutcome::Applied`] would make the refusal path
/// untestable at the application layer, and one that recorded only the
/// job id would let a write carrying an attempt no execution owns pass
/// unnoticed.
pub struct ResultWriteLog {
    attempts: Mutex<Vec<u32>>,
    outcome: Mutex<ResultWriteOutcome>,
}

impl Default for ResultWriteLog {
    /// A row nothing has superseded — what a mock's single execution
    /// is, unless a test says otherwise.
    fn default() -> Self {
        Self {
            attempts: Mutex::new(Vec::new()),
            outcome: Mutex::new(ResultWriteOutcome::Applied),
        }
    }
}

impl ResultWriteLog {
    /// Record the fence a write arrived with, and answer it.
    pub fn record(&self, attempt: u32) -> ResultWriteOutcome {
        self.attempts.lock().unwrap().push(attempt);
        *self.outcome.lock().unwrap()
    }

    /// Every attempt a result write arrived with, in call order across
    /// all three writes.
    pub fn attempts(&self) -> Vec<u32> {
        self.attempts.lock().unwrap().clone()
    }

    /// Make every result write answer `outcome` — what a row a sibling
    /// has re-claimed (or a row that no longer exists) does.
    pub fn refuse(&self, outcome: ResultWriteOutcome) {
        *self.outcome.lock().unwrap() = outcome;
    }
}

impl JobsRepository for MockJobsRepository {
    fn queue_sample_by_band<'a>(
        &'a self,
        bands: &'a [hort_domain::ports::jobs_repository::PriorityBand],
    ) -> BoxFuture<'a, DomainResult<Vec<hort_domain::ports::jobs_repository::BandQueueSample>>>
    {
        self.band_sample_calls.lock().unwrap().push(bands.to_vec());
        let error = self.band_samples_error.lock().unwrap().clone();
        let samples = self.band_samples.lock().unwrap().clone();
        Box::pin(async move {
            match error {
                Some(e) => Err(e),
                None => Ok(samples),
            }
        })
    }

    fn claim_scan_jobs<'a>(
        &'a self,
        _worker_id: &'a str,
        _batch_size: u32,
        _lock_duration: std::time::Duration,
    ) -> BoxFuture<'a, DomainResult<Vec<ScanJob>>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn mark_completed<'a>(
        &'a self,
        job_id: Uuid,
        attempt: u32,
        _result_summary: serde_json::Value,
    ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
        self.mark_completed_calls.lock().unwrap().push(job_id);
        let outcome = self.write_log.record(attempt);
        Box::pin(async move { Ok(outcome) })
    }

    fn reschedule<'a>(
        &'a self,
        job_id: Uuid,
        attempt: u32,
        _backoff: std::time::Duration,
        last_error: &'a str,
    ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
        self.reschedule_calls
            .lock()
            .unwrap()
            .push((job_id, last_error.to_string()));
        let outcome = self.write_log.record(attempt);
        Box::pin(async move { Ok(outcome) })
    }

    fn mark_failed<'a>(
        &'a self,
        job_id: Uuid,
        attempt: u32,
        last_error: &'a str,
    ) -> BoxFuture<'a, DomainResult<ResultWriteOutcome>> {
        self.mark_failed_calls
            .lock()
            .unwrap()
            .push((job_id, last_error.to_string()));
        let outcome = self.write_log.record(attempt);
        Box::pin(async move { Ok(outcome) })
    }

    fn last_result_summary_by_kind<'a>(
        &'a self,
        kind: &'a str,
    ) -> BoxFuture<'a, DomainResult<Option<serde_json::Value>>> {
        let value = self
            .last_result_summary_by_kind
            .lock()
            .unwrap()
            .get(kind)
            .cloned();
        Box::pin(async move { Ok(value) })
    }

    fn enqueue_scan<'a>(
        &'a self,
        artifact_id: Uuid,
        repository_id: Uuid,
        content_hash: &'a ContentHash,
        format: &'a str,
        priority: i16,
        trigger_source: &'a str,
    ) -> BoxFuture<'a, DomainResult<Uuid>> {
        self.enqueue_scan_calls
            .lock()
            .unwrap()
            .push(EnqueueScanCall {
                artifact_id,
                repository_id,
                content_hash: content_hash.clone(),
                format: format.to_string(),
                priority,
                trigger_source: trigger_source.to_string(),
            });
        let maybe_err = self.enqueue_scan_error.lock().unwrap().take();
        if let Some(err) = maybe_err {
            Box::pin(async move { Err(err) })
        } else {
            let id = Uuid::new_v4();
            Box::pin(async move { Ok(id) })
        }
    }

    fn find_active_scan_for_artifact<'a>(
        &'a self,
        artifact_id: Uuid,
    ) -> BoxFuture<'a, DomainResult<Option<Uuid>>> {
        let res = self.active_scans.lock().unwrap().get(&artifact_id).copied();
        Box::pin(async move { Ok(res) })
    }

    fn find_active_provenance_for_artifact<'a>(
        &'a self,
        artifact_id: Uuid,
    ) -> BoxFuture<'a, DomainResult<Option<Uuid>>> {
        let res = self
            .active_provenance
            .lock()
            .unwrap()
            .get(&artifact_id)
            .copied();
        Box::pin(async move { Ok(res) })
    }

    fn enqueue_task<'a>(
        &'a self,
        kind: &'a str,
        params: &'a serde_json::Value,
        actor_id: Option<Uuid>,
        priority: i16,
        trigger_source: &'a str,
        idempotency_key: Option<&'a IdempotencyKey>,
    ) -> BoxFuture<'a, DomainResult<hort_domain::ports::jobs_repository::EnqueueOutcome>> {
        self.enqueue_calls
            .lock()
            .unwrap()
            .push((kind.to_string(), params.clone(), actor_id));
        self.enqueue_priorities.lock().unwrap().push(priority);
        self.enqueue_trigger_sources
            .lock()
            .unwrap()
            .push(trigger_source.to_string());
        // Record the idempotency_key
        // verbatim (cloned, since the borrow does not outlive the call).
        self.enqueue_idem_keys
            .lock()
            .unwrap()
            .push(idempotency_key.cloned());
        let maybe_err = self.enqueue_error.lock().unwrap().take();
        let maybe_dup = self.next_duplicate.lock().unwrap().take();
        // Partial-unique-index emulation, when a test opted in. A `None`
        // key falls through to the plain insert: the index predicate
        // excludes unkeyed rows, so they never collide with anything.
        //
        // Claimed only after the one-shot overrides have been ruled out,
        // because claiming a key is a write. A run that returns an error
        // or a seeded duplicate inserted no row, so the key must stay
        // free for the retry — the database leaves it free for exactly
        // the same reason, and a test that combines a failed enqueue with
        // this emulation would otherwise see the retry deduplicated
        // against a row that never existed.
        let claim_key = |idempotency_key: Option<&IdempotencyKey>| {
            idempotency_key.map(IdempotencyKey::as_str).and_then(|key| {
                let mut rows = self.idempotency_rows.lock().unwrap();
                rows.as_mut().map(|rows| match rows.get(key) {
                    Some(existing) => {
                        hort_domain::ports::jobs_repository::EnqueueOutcome::Duplicate {
                            existing_job_id: *existing,
                        }
                    }
                    None => {
                        let job_id = Uuid::new_v4();
                        rows.insert(key.to_owned(), job_id);
                        hort_domain::ports::jobs_repository::EnqueueOutcome::Enqueued { job_id }
                    }
                })
            })
        };
        if let Some(err) = maybe_err {
            Box::pin(async move { Err(err) })
        } else if let Some(existing) = maybe_dup {
            Box::pin(async move {
                Ok(
                    hort_domain::ports::jobs_repository::EnqueueOutcome::Duplicate {
                        existing_job_id: existing,
                    },
                )
            })
        } else if let Some(outcome) = claim_key(idempotency_key) {
            Box::pin(async move { Ok(outcome) })
        } else {
            let id = Uuid::new_v4();
            Box::pin(async move {
                Ok(hort_domain::ports::jobs_repository::EnqueueOutcome::Enqueued { job_id: id })
            })
        }
    }

    fn delete_job<'a>(&'a self, job_id: Uuid) -> BoxFuture<'a, DomainResult<CompensatingDelete>> {
        self.delete_calls.lock().unwrap().push(job_id);
        Box::pin(async { Ok(CompensatingDelete::RolledBack) })
    }

    fn list_jobs<'a>(
        &'a self,
        filter: ListJobsFilter,
        limit: u32,
        cursor: Option<Uuid>,
    ) -> BoxFuture<'a, DomainResult<ListJobsPage>> {
        let rows: Vec<JobRow> = {
            let all = self.list_rows.lock().unwrap();
            let display_limit = if limit == 0 { 50 } else { limit as usize };
            all.iter()
                .filter(|r| {
                    if let Some(ref k) = filter.kind {
                        if r.kind != *k {
                            return false;
                        }
                    }
                    if let Some(s) = filter.status {
                        if r.status != s {
                            return false;
                        }
                    }
                    if let Some(c) = cursor {
                        if r.id >= c {
                            return false;
                        }
                    }
                    true
                })
                .take(display_limit + 1)
                .cloned()
                .collect()
        };
        let display_limit = if limit == 0 { 50 } else { limit as usize };
        let has_more = rows.len() > display_limit;
        let items: Vec<JobRow> = rows.into_iter().take(display_limit).collect();
        let next_cursor = if has_more {
            items.last().map(|r| r.id)
        } else {
            None
        };
        Box::pin(async move { Ok(ListJobsPage { items, next_cursor }) })
    }

    fn get_job<'a>(&'a self, job_id: Uuid) -> BoxFuture<'a, DomainResult<Option<JobRow>>> {
        let row = self.get_rows.lock().unwrap().get(&job_id).cloned();
        Box::pin(async move { Ok(row) })
    }

    fn record_in_process_run<'a>(
        &'a self,
        record: &'a InProcessRunRecord,
    ) -> BoxFuture<'a, DomainResult<()>> {
        self.in_process_runs.lock().unwrap().push(record.clone());
        let result = match self.in_process_run_error.lock().unwrap().take() {
            Some(err) => Err(err),
            None => Ok(()),
        };
        Box::pin(async move { result })
    }

    fn claim_pending_by_kinds<'a>(
        &'a self,
        _kinds: &'a [&'a str],
        _batch_size: u16,
        _worker_id: &'a str,
        _lock_duration: std::time::Duration,
        _reservation: &'a ClaimReservation,
    ) -> BoxFuture<'a, DomainResult<Vec<JobRow>>> {
        // Pop the front batch if any are seeded; return empty vec otherwise.
        let batch = self
            .claim_batches
            .lock()
            .unwrap()
            .first()
            .cloned()
            .unwrap_or_default();
        if !batch.is_empty() {
            self.claim_batches.lock().unwrap().remove(0);
        }
        Box::pin(async move { Ok(batch) })
    }

    fn enqueue_prefetch_batch<'a>(
        &'a self,
        rows: &'a [hort_domain::ports::jobs_repository::PrefetchEnqueueRow],
    ) -> BoxFuture<'a, DomainResult<Vec<Uuid>>> {
        // Record the batch verbatim.
        self.prefetch_batch_calls
            .lock()
            .unwrap()
            .push(rows.to_vec());
        // One-shot error injection.
        let maybe_err = self.prefetch_batch_error.lock().unwrap().take();
        if let Some(err) = maybe_err {
            return Box::pin(async move { Err(err) });
        }
        // L3-dedup simulation: the production schema's two partial
        // unique indexes (`jobs_prefetch_unique` for `kind =
        // 'prefetch'` and `jobs_prefetch_dependencies_unique` for
        // `kind = 'prefetch-dependencies'`) are disjoint — the same
        // `target_key` can be in-flight under both kinds at once.
        // The mock simulates that by namespacing the seen-set key
        // as `"{kind}::{target_key}"` so a `prefetch` row and a
        // `prefetch-dependencies` row with the same coordinate
        // both insert (mirrors production), while a re-walk of the
        // same `(kind, target_key)` is dedup'd.
        let mut ids: Vec<Uuid> = Vec::with_capacity(rows.len());
        {
            let mut seen = self.prefetch_seen_keys.lock().unwrap();
            for r in rows {
                let key = format!("{}::{}", r.kind, r.target_key);
                if seen.insert(key) {
                    ids.push(Uuid::new_v4());
                }
            }
        }
        Box::pin(async move { Ok(ids) })
    }

    fn enqueue_idempotent_batch<'a>(
        &'a self,
        rows: &'a [hort_domain::ports::jobs_repository::IdempotentEnqueueRow],
    ) -> BoxFuture<'a, DomainResult<Vec<Uuid>>> {
        // Record the cohort verbatim, before any error injection: a test
        // asserting "the failing call still issued ONE statement" needs
        // the record either way.
        self.idempotent_batch_calls
            .lock()
            .unwrap()
            .push(rows.to_vec());
        let maybe_err = self.idempotent_batch_error.lock().unwrap().take();
        if let Some(err) = maybe_err {
            return Box::pin(async move { Err(err) });
        }
        // `jobs_idempotency_key_uq` simulation: one unscoped set over
        // every key, so a repeat within the cohort and a repeat across
        // calls are both absorbed and neither yields an id.
        let mut ids: Vec<Uuid> = Vec::with_capacity(rows.len());
        {
            let mut seen = self.idempotent_seen_keys.lock().unwrap();
            for r in rows {
                if seen.insert(r.idempotency_key.as_str().to_string()) {
                    ids.push(Uuid::new_v4());
                }
            }
        }
        Box::pin(async move { Ok(ids) })
    }

    fn delete_terminal_prefetch_rows_older_than<'a>(
        &'a self,
        horizon: std::time::Duration,
    ) -> BoxFuture<'a, DomainResult<u64>> {
        self.prefetch_retention_calls.lock().unwrap().push(horizon);
        let count = self
            .prefetch_retention_deleted_count
            .lock()
            .unwrap()
            .unwrap_or(0);
        Box::pin(async move { Ok(count) })
    }

    fn delete_terminal_scan_rows_older_than<'a>(
        &'a self,
        horizon: std::time::Duration,
    ) -> BoxFuture<'a, DomainResult<u64>> {
        self.scan_retention_calls.lock().unwrap().push(horizon);
        let count = self
            .scan_retention_deleted_count
            .lock()
            .unwrap()
            .unwrap_or(0);
        Box::pin(async move { Ok(count) })
    }

    fn delete_terminal_other_kind_rows_older_than<'a>(
        &'a self,
        horizon: std::time::Duration,
    ) -> BoxFuture<'a, DomainResult<u64>> {
        self.other_kind_retention_calls
            .lock()
            .unwrap()
            .push(horizon);
        let count = self
            .other_kind_retention_deleted_count
            .lock()
            .unwrap()
            .unwrap_or(0);
        Box::pin(async move { Ok(count) })
    }
}

// `JobStatus` needs `PartialEq` to compare inside `list_jobs` filter — it
// already derives it per the domain port definition, so no extra impl needed.

// ---------------------------------------------------------------------------
// test_job_row helper — shared across handler tests and dispatcher tests
// ---------------------------------------------------------------------------

/// Build a minimal [`JobRow`] fixture for tests.
///
/// `status` is `Running` (post-claim shape the dispatcher hands to handlers).
/// `attempts` is 1. All optional fields are `None`.
pub fn test_job_row(kind: &str) -> JobRow {
    use hort_domain::ports::jobs_repository::{JobStatus, KindFields};
    let now = Utc::now();
    JobRow {
        id: Uuid::new_v4(),
        kind: kind.to_string(),
        status: JobStatus::Running,
        params: Some(serde_json::Value::Null),
        actor_id: None,
        priority: 0,
        trigger_source: "test".to_string(),
        attempts: 1,
        created_at: now,
        updated_at: now,
        completed_at: None,
        last_error: None,
        result_summary: None,
        kind_fields: KindFields::Other,
    }
}

// ===========================================================================
// Mock implementations for OidcIssuerRepository +
// ServiceAccountRepository (used by ApplyConfigUseCase tests).
// ===========================================================================

/// In-memory mock for [`OidcIssuerRepository`]. Stores issuers by id;
/// reads are linear scans (test fixture sizes never exceed a handful).
pub struct MockOidcIssuerRepository {
    issuers: Mutex<HashMap<Uuid, hort_domain::entities::oidc_issuer::OidcIssuer>>,
}

impl Default for MockOidcIssuerRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl MockOidcIssuerRepository {
    pub fn new() -> Self {
        Self {
            issuers: Mutex::new(HashMap::new()),
        }
    }

    /// Synchronous test seeding (no async runtime needed). Inserts by
    /// the issuer's own id; callers control uniqueness. Used by handler
    /// tests that are already inside a tokio runtime and cannot
    /// `block_on` the async `upsert`.
    pub fn seed(&self, issuer: hort_domain::entities::oidc_issuer::OidcIssuer) {
        self.issuers.lock().unwrap().insert(issuer.id, issuer);
    }

    /// Test-only accessor: snapshot the current set, sorted by name.
    pub fn snapshot(&self) -> Vec<hort_domain::entities::oidc_issuer::OidcIssuer> {
        let mut items: Vec<_> = self.issuers.lock().unwrap().values().cloned().collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    /// The issuer row upsert, as an **inherent** method.
    ///
    /// [`OidcIssuerRepository`] carries no write method any more — the
    /// write is `AuthorityLifecyclePort::commit_oidc_issuers`, which
    /// commits the row with its audit event in one transaction. The
    /// mock authority port in
    /// `apply_config_use_case::tests::MockAuthorityLifecycle` writes
    /// through here, exactly as the Postgres adapter writes through
    /// `oidc_issuer_repo::upsert_in_tx`.
    ///
    /// Upsert on name: the apply pipeline's create path may have minted
    /// a fresh UUID for a row whose name already exists, so the
    /// existing id is reused to match the adapter's
    /// `ON CONFLICT (name) DO UPDATE` semantics. Unlike [`Self::seed`],
    /// which inserts by the issuer's own id.
    pub fn upsert_row(&self, issuer: &hort_domain::entities::oidc_issuer::OidcIssuer) {
        let mut issuers = self.issuers.lock().unwrap();
        let existing_id = issuers
            .values()
            .find(|i| i.name == issuer.name)
            .map(|i| i.id);
        let id = existing_id.unwrap_or(issuer.id);
        let mut stored = issuer.clone();
        stored.id = id;
        issuers.insert(id, stored);
    }

    /// The issuer row delete, as an inherent method — see
    /// [`Self::upsert_row`]. Deleting a name that is not present is a
    /// no-op, like the adapter's statement.
    pub fn delete_row(&self, name: &str) {
        let mut issuers = self.issuers.lock().unwrap();
        if let Some(id) = issuers.values().find(|i| i.name == name).map(|i| i.id) {
            issuers.remove(&id);
        }
    }
}

impl OidcIssuerRepository for MockOidcIssuerRepository {
    fn list(
        &self,
    ) -> BoxFuture<'_, DomainResult<Vec<hort_domain::entities::oidc_issuer::OidcIssuer>>> {
        let items = self.snapshot();
        Box::pin(async move { Ok(items) })
    }

    fn get_by_name(
        &self,
        name: &str,
    ) -> BoxFuture<'_, DomainResult<Option<hort_domain::entities::oidc_issuer::OidcIssuer>>> {
        let name = name.to_string();
        let issuers = self.issuers.lock().unwrap();
        let result = issuers.values().find(|i| i.name == name).cloned();
        Box::pin(async move { Ok(result) })
    }

    fn get_by_issuer_url(
        &self,
        url: &str,
    ) -> BoxFuture<'_, DomainResult<Option<hort_domain::entities::oidc_issuer::OidcIssuer>>> {
        let url = url.to_string();
        let issuers = self.issuers.lock().unwrap();
        let result = issuers.values().find(|i| i.issuer_url == url).cloned();
        Box::pin(async move { Ok(result) })
    }
}

/// Mock [`ReplayGuardPort`] with a
/// canned outcome. Default reply is `FirstSeen` (the success path —
/// every existing federation handler test mints exactly once, so the
/// default keeps those green). `replayed()` / `unavailable()`
/// constructors drive the deny paths.
pub struct MockReplayGuardPort {
    outcome: Mutex<Result<ReplayClaim, ReplayGuardError>>,
    /// Every observed `claim` TTL horizon, in call order. One field
    /// rather than a counter beside a log so the count and the recorded
    /// horizons cannot drift apart; `call_count` reads its length.
    claims: Mutex<Vec<DateTime<Utc>>>,
}

impl Default for MockReplayGuardPort {
    fn default() -> Self {
        Self::first_seen()
    }
}

impl MockReplayGuardPort {
    /// Guard accepts (no prior sighting) — the success path.
    pub fn first_seen() -> Self {
        Self {
            outcome: Mutex::new(Ok(ReplayClaim::FirstSeen)),
            claims: Mutex::new(Vec::new()),
        }
    }
    /// Guard reports a replay.
    pub fn replayed() -> Self {
        Self {
            outcome: Mutex::new(Ok(ReplayClaim::Replayed)),
            claims: Mutex::new(Vec::new()),
        }
    }
    /// Guard is unreachable — drives the fail-CLOSED path.
    pub fn unavailable() -> Self {
        Self {
            outcome: Mutex::new(Err(ReplayGuardError::Unavailable("mock outage".into()))),
            claims: Mutex::new(Vec::new()),
        }
    }
    /// Number of `claim` calls observed.
    pub fn call_count(&self) -> usize {
        self.claims.lock().unwrap().len()
    }
    /// The TTL horizon each `claim` was called with, in call order —
    /// the seen-set row's own expiry, which a test asserts against the
    /// source JWT's `exp` (never the minted bearer's lifetime).
    pub fn claimed_expiries(&self) -> Vec<DateTime<Utc>> {
        self.claims.lock().unwrap().clone()
    }
}

impl ReplayGuardPort for MockReplayGuardPort {
    fn claim<'a>(
        &'a self,
        _key: &'a ReplayKey,
        expires_at: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<ReplayClaim, ReplayGuardError>> {
        self.claims.lock().unwrap().push(expires_at);
        let out = self.outcome.lock().unwrap().clone();
        Box::pin(async move { out })
    }
}

/// In-memory mock for [`ServiceAccountRepository`]. Stores the full
/// aggregate; the test-side write ([`Self::upsert_row`], an inherent
/// method — see its docstring) follows the same name-as-identity
/// semantics as the Postgres adapter.
pub struct MockServiceAccountRepository {
    sas: Mutex<HashMap<Uuid, hort_domain::entities::service_account::ServiceAccount>>,
}

impl Default for MockServiceAccountRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl MockServiceAccountRepository {
    pub fn new() -> Self {
        Self {
            sas: Mutex::new(HashMap::new()),
        }
    }

    pub fn snapshot(&self) -> Vec<hort_domain::entities::service_account::ServiceAccount> {
        let mut items: Vec<_> = self.sas.lock().unwrap().values().cloned().collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    /// Synchronous test helper — pre-populate the mock by the SA's own
    /// id. Used by the rotation handler tests to seed a set of SAs
    /// before invoking the handler.
    pub fn insert(&self, sa: hort_domain::entities::service_account::ServiceAccount) {
        self.sas.lock().unwrap().insert(sa.id, sa);
    }

    /// The SA aggregate upsert, as an **inherent** method.
    ///
    /// [`ServiceAccountRepository`] carries no write method any more —
    /// the write is
    /// `AuthorityLifecyclePort::commit_service_accounts`, which commits
    /// the aggregate with its audit event in one transaction. The mock
    /// authority port in
    /// `apply_config_use_case::tests::MockAuthorityLifecycle` writes
    /// through here, exactly as the Postgres adapter writes through
    /// `service_account_repo::upsert_in_tx`.
    ///
    /// Name-as-identity, like the adapter's
    /// `ON CONFLICT (name) DO UPDATE`: an existing row's id is
    /// preserved. Unlike [`Self::insert`], which keys on the id.
    pub fn upsert_row(&self, sa: &hort_domain::entities::service_account::ServiceAccount) {
        let mut sas = self.sas.lock().unwrap();
        let existing_id = sas.values().find(|s| s.name == sa.name).map(|s| s.id);
        let id = existing_id.unwrap_or(sa.id);
        let mut stored = sa.clone();
        stored.id = id;
        sas.insert(id, stored);
    }

    /// The SA aggregate delete, as an inherent method — see
    /// [`Self::upsert_row`]. Deleting a name that is not present is a
    /// no-op, like the adapter's statement.
    pub fn delete_row(&self, name: &str) {
        let mut sas = self.sas.lock().unwrap();
        if let Some(id) = sas.values().find(|s| s.name == name).map(|s| s.id) {
            sas.remove(&id);
        }
    }
}

impl ServiceAccountRepository for MockServiceAccountRepository {
    fn list(
        &self,
    ) -> BoxFuture<'_, DomainResult<Vec<hort_domain::entities::service_account::ServiceAccount>>>
    {
        let items = self.snapshot();
        Box::pin(async move { Ok(items) })
    }

    fn get_by_name(
        &self,
        name: &str,
    ) -> BoxFuture<'_, DomainResult<Option<hort_domain::entities::service_account::ServiceAccount>>>
    {
        let name = name.to_string();
        let sas = self.sas.lock().unwrap();
        let result = sas.values().find(|s| s.name == name).cloned();
        Box::pin(async move { Ok(result) })
    }
}

// ===========================================================================
// Mock implementation for KubernetesSecretWriter.
//
// Drives the `ServiceAccountRotationHandler` tests. Records every
// `upsert_managed` call so tests can assert ordering + format + labels.
// The plaintext PAT bytes from the spec are intentionally NOT stored on the
// mock — the spec is consumed by value and the buffer is zeroed when this
// function returns, matching the production wire shape. Tests assert on the
// non-secret metadata (format / token_id / last_rotated / sa name /
// registry host) instead.
// ===========================================================================

/// Recorded state from a past `upsert_managed` call. The plaintext PAT
/// is **not** stored — this struct is what the reconciler's audit-side
/// "what did we write" view should see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockSecretState {
    pub namespace: String,
    pub name: String,
    pub format: hort_domain::entities::service_account::SecretFormat,
    pub token_id: Uuid,
    pub service_account_name: String,
    pub last_rotated: DateTime<Utc>,
    pub registry_host: String,
}

/// In-memory mock for [`KubernetesSecretWriter`].
///
/// Stores upsert outcomes keyed by `(namespace, name)` and exposes
/// `read_managed` to project a [`ManagedSecret`] from the recorded
/// state — so a tick-then-tick test produces identical projected
/// `managed_by` / `last_rotated` to what a real k8s read would return.
///
/// `seed_existing` lets tests pre-populate state (covers the collision
/// and stale paths). Call counters expose idempotency assertions for
/// the "second tick is a no-op when fresh" test (the reconciler reads
/// first, decides freshness, and skips the upsert call entirely).
pub struct MockKubernetesSecretWriter {
    state: Arc<Mutex<HashMap<(String, String), MockSecretState>>>,
    read_call_count: Arc<AtomicUsize>,
    upsert_call_count: Arc<AtomicUsize>,
}

impl Default for MockKubernetesSecretWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl MockKubernetesSecretWriter {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(HashMap::new())),
            read_call_count: Arc::new(AtomicUsize::new(0)),
            upsert_call_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Snapshot the recorded state, sorted by `(namespace, name)` so
    /// test assertions are order-stable.
    pub fn snapshot(&self) -> Vec<MockSecretState> {
        let mut items: Vec<_> = self.state.lock().unwrap().values().cloned().collect();
        items.sort_by(|a, b| {
            a.namespace
                .cmp(&b.namespace)
                .then_with(|| a.name.cmp(&b.name))
        });
        items
    }

    /// Pre-seed an existing recorded Secret. Used by tests covering
    /// the freshness + collision branches of the reconciler.
    pub fn seed_existing(&self, namespace: &str, name: &str, state: MockSecretState) {
        self.state
            .lock()
            .unwrap()
            .insert((namespace.to_string(), name.to_string()), state);
    }

    pub fn read_call_count(&self) -> usize {
        self.read_call_count.load(Ordering::SeqCst)
    }

    pub fn upsert_call_count(&self) -> usize {
        self.upsert_call_count.load(Ordering::SeqCst)
    }
}

impl KubernetesSecretWriter for MockKubernetesSecretWriter {
    fn read_managed<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
    ) -> BoxFuture<'a, DomainResult<Option<ManagedSecret>>> {
        self.read_call_count.fetch_add(1, Ordering::SeqCst);
        let key = (namespace.to_string(), name.to_string());
        let state = self.state.lock().unwrap();
        let projected = state.get(&key).map(|s| ManagedSecret {
            managed_by: Some("hort-worker".into()),
            service_account: Some(s.service_account_name.clone()),
            last_rotated: Some(s.last_rotated),
            token_id: Some(s.token_id),
        });
        Box::pin(async move { Ok(projected) })
    }

    fn upsert_managed<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
        spec: ManagedSecretSpec,
    ) -> BoxFuture<'a, DomainResult<()>> {
        self.upsert_call_count.fetch_add(1, Ordering::SeqCst);
        let snapshot = MockSecretState {
            namespace: namespace.to_string(),
            name: name.to_string(),
            format: spec.format,
            token_id: spec.token_id,
            service_account_name: spec.service_account_name.clone(),
            last_rotated: spec.last_rotated,
            registry_host: spec.registry_host.clone(),
        };
        // Drop the spec → zero the plaintext. The mock retains only
        // the non-secret metadata in `snapshot`.
        drop(spec);
        self.state
            .lock()
            .unwrap()
            .insert((namespace.to_string(), name.to_string()), snapshot);
        Box::pin(async { Ok(()) })
    }
}

// ===========================================================================
// Mock implementation for FederatedJwtValidator.
//
// Drives the federation handler tests in
// `hort-http-core::handlers::exchange`. Stores a closed map keyed by the
// raw `subject_token` string (compact-serialisation JWT) and replays
// either a pre-registered `ValidatedClaims` (success path) or a
// pre-registered `FederationDenyReason` (deny path). The mock owns no
// crypto — every test calling `register_token` or `register_error`
// pins the validator's outcome explicitly.
// ===========================================================================

/// In-memory mock for
/// [`FederatedJwtValidator`](hort_domain::ports::federated_jwt_validator::FederatedJwtValidator).
///
/// Each token registered via [`Self::register_token`] / [`Self::register_error`]
/// produces a deterministic outcome on `validate()`. Unregistered tokens
/// surface as
/// [`FederationDenyReason::InvalidFormat`](hort_domain::ports::federated_jwt_validator::FederationDenyReason::InvalidFormat)
/// — the "no test setup, treat as garbage" default mirrors the
/// `MockIdentityProvider` precedent.
pub struct MockFederatedJwtValidator {
    outcomes: Mutex<
        HashMap<
            String,
            Result<
                hort_domain::ports::federated_jwt_validator::ValidatedClaims,
                hort_domain::ports::federated_jwt_validator::FederationDenyReason,
            >,
        >,
    >,
    /// Per-issuer-name
    /// pinned outcome for [`refresh_issuer`]. Default `Ok(())` (silent
    /// success) keeps pre-existing tests compiling unchanged; tests
    /// exercising the warm-up-failed path seed via
    /// [`Self::register_refresh_outcome`].
    refresh_outcomes: Mutex<
        HashMap<
            String,
            Result<(), hort_domain::ports::federated_jwt_validator::FederationDenyReason>,
        >,
    >,
    /// Invocation log for `refresh_issuer`. Apply-use-case
    /// tests assert that the warm-up was invoked with the expected
    /// issuer name regardless of outcome.
    refresh_calls: Mutex<Vec<String>>,
    /// How many times [`FederatedJwtValidator::validate`] was invoked.
    ///
    /// A count rather than a log of the JWTs, for the same reason
    /// [`MockIdentityProvider::validate_calls`] is one. It answers the
    /// absence question a status code cannot: a gate that claims to fire
    /// before any federated validation is only proved by a zero here.
    ///
    /// [`FederatedJwtValidator::validate`]: hort_domain::ports::federated_jwt_validator::FederatedJwtValidator::validate
    validate_calls: AtomicUsize,
}

impl Default for MockFederatedJwtValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl MockFederatedJwtValidator {
    pub fn new() -> Self {
        Self {
            outcomes: Mutex::new(HashMap::new()),
            refresh_outcomes: Mutex::new(HashMap::new()),
            refresh_calls: Mutex::new(Vec::new()),
            validate_calls: AtomicUsize::new(0),
        }
    }

    /// How many times `validate` has been called. See
    /// [`Self::validate_calls`].
    pub fn validate_call_count(&self) -> usize {
        self.validate_calls.load(Ordering::SeqCst)
    }

    /// Pin the validator to return [`Ok(claims)`] for the given raw
    /// `subject_token`. Replaces any prior registration for the same key.
    pub fn register_token(
        &self,
        token: impl Into<String>,
        claims: hort_domain::ports::federated_jwt_validator::ValidatedClaims,
    ) {
        self.outcomes
            .lock()
            .unwrap()
            .insert(token.into(), Ok(claims));
    }

    /// Pin the validator to return [`Err(reason)`] for the given raw
    /// `subject_token`.
    pub fn register_error(
        &self,
        token: impl Into<String>,
        reason: hort_domain::ports::federated_jwt_validator::FederationDenyReason,
    ) {
        self.outcomes
            .lock()
            .unwrap()
            .insert(token.into(), Err(reason));
    }

    /// Pin the outcome of `refresh_issuer` for an
    /// issuer matched by [`OidcIssuer.name`]. Unregistered names
    /// default to `Ok(())` (silent success) so existing tests
    /// continue unaffected.
    pub fn register_refresh_outcome(
        &self,
        issuer_name: impl Into<String>,
        outcome: Result<(), hort_domain::ports::federated_jwt_validator::FederationDenyReason>,
    ) {
        self.refresh_outcomes
            .lock()
            .unwrap()
            .insert(issuer_name.into(), outcome);
    }

    /// List every `OidcIssuer.name` `refresh_issuer`
    /// was invoked with, in call order. Apply-use-case tests use this
    /// to confirm the warm-up fired exactly once per create/update.
    pub fn refresh_calls(&self) -> Vec<String> {
        self.refresh_calls.lock().unwrap().clone()
    }
}

impl hort_domain::ports::federated_jwt_validator::FederatedJwtValidator
    for MockFederatedJwtValidator
{
    fn validate<'a>(
        &'a self,
        jwt: &'a str,
    ) -> BoxFuture<
        'a,
        Result<
            hort_domain::ports::federated_jwt_validator::ValidatedClaims,
            hort_domain::ports::federated_jwt_validator::FederationDenyReason,
        >,
    > {
        self.validate_calls.fetch_add(1, Ordering::SeqCst);
        let key = jwt.to_string();
        let outcome = self
            .outcomes
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .unwrap_or(Err(
                hort_domain::ports::federated_jwt_validator::FederationDenyReason::InvalidFormat,
            ));
        Box::pin(async move { outcome })
    }

    fn refresh_issuer<'a>(
        &'a self,
        issuer: &'a hort_domain::entities::oidc_issuer::OidcIssuer,
    ) -> BoxFuture<'a, Result<(), hort_domain::ports::federated_jwt_validator::FederationDenyReason>>
    {
        let name = issuer.name.clone();
        self.refresh_calls.lock().unwrap().push(name.clone());
        let outcome = self
            .refresh_outcomes
            .lock()
            .unwrap()
            .get(&name)
            .cloned()
            .unwrap_or(Ok(()));
        Box::pin(async move { outcome })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::AsyncReadExt;

    /// A double for a handler that does not ship has no declaration to
    /// copy, so asking for one is refused rather than answered with none —
    /// "no aliases" is a declaration, and the wrong one to invent.
    #[test]
    #[should_panic(expected = "no shipped handler is registered under `yarn` as its own key")]
    fn an_alias_key_is_not_a_shipped_protocol() {
        let _ = StubFormatHandler::shipped("yarn");
    }

    /// The stub built for a protocol declares what the table states for
    /// it, and the expansion is that protocol's own key plus each alias.
    #[test]
    fn a_shipped_stub_declares_its_protocols_aliases() {
        for protocol in SHIPPED_PROTOCOLS {
            let stub = StubFormatHandler::shipped(protocol.key);
            assert_eq!(stub.format_key(), protocol.key);
            assert_eq!(stub.alias_formats(), protocol.aliases);
            assert_eq!(
                shipped_keys_speaking(protocol.key).len(),
                1 + protocol.aliases.len(),
                "{}",
                protocol.key
            );
        }
    }

    /// The rejection-axis fixtures seed streams directly, which no
    /// validation reaches — so every event they build is checked here
    /// against the adapter's own refusal, `validate_for_storage`. A
    /// fixture building an event no producer can write would let a
    /// decision over it prove a behaviour production cannot show.
    #[test]
    fn the_rejection_axis_fixtures_seed_only_events_a_producer_can_write() {
        use hort_domain::events::ReleaseReason;
        let id = Uuid::new_v4();
        let mut seeded: Vec<PersistedEvent> = Vec::new();
        for reason in RejectionReason::ALL_KIND_SAMPLES.iter().cloned() {
            seeded.push(persisted_artifact_rejected(id, reason.clone(), 0));
            seeded.extend(persisted_moved_into_hold_over(id, reason));
        }
        for released_by in [
            ReleaseReason::Curator,
            ReleaseReason::Admin,
            ReleaseReason::Timer,
            ReleaseReason::PolicyReEvaluation,
        ] {
            seeded.push(persisted_artifact_released(id, released_by, 0));
        }
        seeded.extend(persisted_in_window_re_judgement(id, 0));
        for persisted in &seeded {
            persisted
                .event
                .validate_for_storage()
                .unwrap_or_else(|e| panic!("{:?} is not writable: {e}", persisted.event));
        }
    }

    const VALID_SHA256_A: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const VALID_SHA256_B: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    const VALID_SHA256_C: &str = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";

    /// The ingest stub's `VersionDiscovery` group, in both
    /// participation states.
    ///
    /// The default participates and admits nothing, so a cascade test
    /// has to name the suffix its own artifact path carries — a double
    /// admitting every path would make the refusal under test
    /// unobservable, and the enqueue it then reported would be a
    /// property of the double. `without_version_discovery` withdraws
    /// the group entirely, the way a format with no
    /// dependency-extraction concept does.
    #[test]
    fn stub_format_handler_answers_the_dependency_document_predicate_per_suffix() {
        // The default participates and admits nothing: a cascade test
        // that forgot to name its suffix sees a refusal, never a
        // false enqueue.
        let stub = StubFormatHandler::new("pypi");
        let vd = stub
            .version_discovery()
            .expect("the stub participates by default");
        assert!(!vd.path_carries_dependency_specs("my-package/1.0.0/my-package-1.0.0.tar.gz"));

        let sdist_shaped =
            StubFormatHandler::new("pypi").with_dependency_document_suffixes(vec![".tar.gz"]);
        let vd = sdist_shaped.version_discovery().expect("participates");
        assert!(vd.path_carries_dependency_specs("my-package/1.0.0/my-package-1.0.0.tar.gz"));
        assert!(vd.path_carries_dependency_specs("MY-PACKAGE-1.0.0.TAR.GZ"));
        assert!(!vd.path_carries_dependency_specs("com/example/lib/1.0.0/lib-1.0.0.jar"));

        let maven_shaped =
            StubFormatHandler::new("maven").with_dependency_document_suffixes(vec![".pom"]);
        let vd = maven_shaped.version_discovery().expect("participates");
        assert!(vd.path_carries_dependency_specs("com/example/lib/1.0.0/lib-1.0.0.pom"));
        assert!(!vd.path_carries_dependency_specs("com/example/lib/1.0.0/lib-1.0.0.jar"));

        assert!(
            StubFormatHandler::new("oci")
                .without_version_discovery()
                .version_discovery()
                .is_none(),
            "withdrawing the group is how a non-participating format is stood in for — \
             answering `false` to every member would instead stand in for a participant \
             that warms nothing",
        );
    }

    /// The other members are inert rather than `unimplemented!`, so a
    /// test that reaches one through the ingest stub gets an empty answer
    /// instead of a panic — except the ordering, which has no empty
    /// answer and is [`DottedNumericOrdering`]. Exercised here because
    /// nothing else does: the walk, the tick and the leaf-ingest each
    /// have their own purpose-built doubles.
    #[test]
    fn stub_format_handler_version_discovery_group_is_otherwise_inert() {
        let stub = StubFormatHandler::new("pypi");
        let vd = stub.version_discovery().expect("participates");

        assert!(vd
            .extract_upstream_versions(&mut std::io::Cursor::new(b"ignored".to_vec()))
            .expect("inert, not failing")
            .is_empty());
        assert!(vd.upstream_metadata_path("pkg").is_none());
        assert!(vd.upstream_metadata_accept().is_empty());
        assert!(vd
            .extract_dependency_specs(&mut std::io::Cursor::new(b"ignored".to_vec()))
            .expect("inert, not failing")
            .is_empty());
        assert!(vd
            .resolve_range_max(">=1", &["1.0.0"])
            .expect("inert, not failing")
            .is_none());
        let coords = ArtifactCoords {
            name: "pkg".into(),
            name_as_published: "pkg".into(),
            version: Some("1.0.0".into()),
            path: String::new(),
            format: RepositoryFormat::Pypi,
            metadata: serde_json::Value::Null,
        };
        assert!(vd.download_metadata_requests(&coords).is_empty());
        // The stub asks for nothing, so it is handed nothing: every document
        // read is refused, and the refusal it answers is its own.
        struct NothingFetched;
        impl FetchedMetadata for NothingFetched {
            fn with_document(
                &self,
                index: usize,
                _op: &mut dyn FnMut(&mut dyn std::io::Read) -> DomainResult<()>,
            ) -> DomainResult<()> {
                Err(DomainError::Validation(format!(
                    "document {index} was not fetched"
                )))
            }
        }
        assert!(NothingFetched.with_document(0, &mut |_| Ok(())).is_err());
        let refusal = vd
            .download_legs(&coords, &NothingFetched)
            .expect_err("resolves no download leg");
        assert!(
            refusal.to_string().contains("StubFormatHandler"),
            "{refusal}"
        );
        assert!(vd
            .parse_probed_checksum(
                HashAlgorithm::Sha256,
                &mut std::io::Cursor::new(b"ignored".to_vec()),
            )
            .is_err());
        assert_eq!(
            vd.version_ordering().compare("1.10.0", "1.9.0"),
            std::cmp::Ordering::Greater,
        );
    }

    /// The application-layer ordering double is total and numeric where
    /// it matters: every branch of the component comparison, the
    /// missing-component padding, and the bytewise tie-break.
    #[test]
    fn dotted_numeric_ordering_is_numeric_per_component_and_total() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        let o = DottedNumericOrdering;
        // Numeric, not lexicographic.
        assert_eq!(o.compare("1.10.0", "1.9.0"), Greater);
        assert_eq!(o.compare("1.9.0", "1.10.0"), Less);
        assert_eq!(o.compare("2.0.0", "2.0.0"), Equal);
        // A missing component reads as `0`; the bytewise tie-break keeps
        // the order total, so two distinct strings never compare equal.
        assert_eq!(o.compare("1.0", "1.0.1"), Less);
        assert_eq!(o.compare("1.0", "1.0.0"), Less);
        assert_eq!(o.compare("1.0.0", "1.0"), Greater);
        // Numbers sort before non-numbers; non-numbers bytewise.
        assert_eq!(o.compare("1.0.0", "1.0.rc1"), Less);
        assert_eq!(o.compare("1.0.rc1", "1.0.0"), Greater);
        assert_eq!(o.compare("1.0.alpha", "1.0.beta"), Less);
        // No version is a prerelease to it — the trait default.
        assert!(!o.is_prerelease("1.0.0-rc.1"));
    }

    /// The lifecycle mock refuses a pair whose batch is not the
    /// handed-in artifact's stream, exactly as the adapter does — and
    /// that mirroring is load-bearing for the same reason as the one
    /// below: this double round-trips the pair (the artifact is
    /// readable back from the paired repository, the events from the
    /// paired event store), so a double that accepted the mismatch
    /// would let an app-layer test assert over a projection/stream
    /// disagreement no production path can write.
    ///
    /// Nothing is recorded either: the refusal precedes the record, so a
    /// test cannot find the rejected transition in the snapshot.
    #[tokio::test]
    async fn mock_lifecycle_refuses_a_pair_naming_two_artifacts() {
        use hort_domain::ports::artifact_lifecycle::ArtifactLifecyclePort as _;

        let artifacts = Arc::new(MockArtifactRepository::new());
        let store = Arc::new(MockEventStore::new());
        let lc = MockArtifactLifecycle::new(artifacts.clone(), store.clone());
        let a = sample_artifact(QuarantineStatus::Quarantined);
        let other = Uuid::new_v4();

        // Only the batch's stream id matters to the rule, so the batch
        // carries nothing else.
        let events = AppendEvents {
            stream_id: StreamId::artifact(other),
            expected_version: ExpectedVersion::Any,
            events: Vec::new(),
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: hort_domain::events::system_actor(),
        };
        assert_ne!(events.stream_id, StreamId::artifact(a.id));

        let err = lc
            .commit_transition(&a, events, None)
            .await
            .expect_err("the double must refuse what the adapter refuses");
        assert!(matches!(err, DomainError::Invariant(_)), "{err:?}");
        assert!(
            lc.committed_transitions().is_empty(),
            "a refused pair must leave no recorded transition",
        );
        assert!(
            matches!(
                artifacts.find_by_id(a.id).await,
                Err(DomainError::NotFound { .. })
            ),
            "a refused pair must leave no artifact row",
        );
    }

    /// The upstream-mapping mock's gitops-write guard mirrors the
    /// adapter's, and that mirroring is load-bearing: the app-layer
    /// apply tests assert through this mock, so if it silently accepted
    /// a `managed_by = Local` row or a digest-less one, a branch that
    /// regressed into writing either would pass them.
    #[test]
    fn mock_upstream_mapping_write_refuses_a_non_gitops_row() {
        use hort_domain::entities::managed_by::ManagedBy;
        let mock = MockRepositoryUpstreamMappingRepository::new();
        let now = Utc::now();
        let base = RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: Uuid::new_v4(),
            path_prefix: "dockerhub/".into(),
            upstream_url: "https://registry-1.docker.io".into(),
            upstream_name_prefix: None,
            upstream_auth:
                hort_domain::ports::repository_upstream_mapping_repository::UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            insecure_upstream_url: false,
            trust_upstream_publish_time: false,
            mtls_cert_ref: None,
            mtls_key_ref: None,
            ca_bundle_ref: None,
            pinned_cert_sha256: None,
            allowed_realm_hosts: Vec::new(),
            not_found_cache_seconds: None,
            created_at: now,
            updated_at: now,
        };

        let err = mock
            .write_managed_row(&base)
            .expect_err("a Local row must be refused");
        assert!(
            err.to_string().contains("managed_by"),
            "the error must name the offending column, got: {err}"
        );

        // GitOps without a digest is the other half of the pairing.
        let digestless = RepositoryUpstreamMapping {
            managed_by: ManagedBy::GitOps,
            ..base.clone()
        };
        let err = mock
            .write_managed_row(&digestless)
            .expect_err("a digest-less managed row must be refused");
        assert!(
            err.to_string().contains("managed_by_digest"),
            "the error must name the missing column, got: {err}"
        );
        assert_eq!(mock.entry_count(), 0, "neither refusal may have written");

        // And the accepted shape still writes.
        let good = RepositoryUpstreamMapping {
            managed_by: ManagedBy::GitOps,
            managed_by_digest: Some([0x11; 32]),
            ..base
        };
        mock.write_managed_row(&good)
            .expect("a managed row with a digest is accepted");
        assert_eq!(mock.entry_count(), 1);
    }

    const MOCK_OWNER: StagingOwner = StagingOwner::new("oci");

    #[tokio::test]
    async fn mock_staging_stream_read_returns_appended_bytes() {
        let staging = MockStatefulUploadStagingPort::new();
        let session_id = Uuid::new_v4();

        // Two writes at successive offsets: the second must concatenate
        // onto the first.
        let first: Box<dyn AsyncRead + Send + Unpin> =
            Box::new(std::io::Cursor::new(b"hello ".to_vec()));
        staging
            .append_at(MOCK_OWNER, session_id, 0, 6, first)
            .await
            .unwrap();
        let second: Box<dyn AsyncRead + Send + Unpin> =
            Box::new(std::io::Cursor::new(b"world".to_vec()));
        staging
            .append_at(MOCK_OWNER, session_id, 6, 5, second)
            .await
            .unwrap();

        let mut reader = staging.stream_read(MOCK_OWNER, session_id).await.unwrap();
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello world");

        // A never-staged id must surface as `DomainError::NotFound` so
        // the use-case layer can distinguish "no session" from "empty
        // session". `Box<dyn AsyncRead>` doesn't implement `Debug`, so we
        // discard the success half of the `Result` to keep the panic
        // message formatter happy.
        let missing = staging
            .stream_read(MOCK_OWNER, Uuid::new_v4())
            .await
            .err()
            .expect("stream_read on unknown id must fail");
        match missing {
            DomainError::NotFound { entity, .. } => {
                assert_eq!(entity, "stateful_upload_staging");
            }
            other => panic!("expected DomainError::NotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn mock_staging_delete_is_idempotent() {
        let staging = MockStatefulUploadStagingPort::new();
        // Deleting a never-created id is OK — the port contract says
        // finalize and GC may race against each other.
        staging.delete(MOCK_OWNER, Uuid::new_v4()).await.unwrap();

        let session_id = Uuid::new_v4();
        let payload: Box<dyn AsyncRead + Send + Unpin> =
            Box::new(std::io::Cursor::new(b"payload".to_vec()));
        staging
            .append_at(MOCK_OWNER, session_id, 0, 7, payload)
            .await
            .unwrap();
        staging.delete(MOCK_OWNER, session_id).await.unwrap();
        // Second delete of the same id must also be OK.
        staging.delete(MOCK_OWNER, session_id).await.unwrap();
    }

    #[tokio::test]
    async fn mock_staging_separates_owners_and_lists_them() {
        const OTHER: StagingOwner = StagingOwner::new("lfs");
        let staging = MockStatefulUploadStagingPort::new();
        let session_id = Uuid::new_v4();
        let a: Box<dyn AsyncRead + Send + Unpin> = Box::new(std::io::Cursor::new(b"a".to_vec()));
        staging
            .append_at(MOCK_OWNER, session_id, 0, 1, a)
            .await
            .unwrap();
        let b: Box<dyn AsyncRead + Send + Unpin> = Box::new(std::io::Cursor::new(b"b".to_vec()));
        staging.append_at(OTHER, session_id, 0, 1, b).await.unwrap();

        assert_eq!(staging.owners_of(session_id), vec![OTHER, MOCK_OWNER]);
        assert_eq!(staging.session_count(), 2);

        let StagingListing::Present(entries) = staging.list(10).await.unwrap() else {
            panic!("the mock's staging area is always present");
        };
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .all(|e| e.session_id == session_id && e.last_written_at.is_some()));

        staging.delete(OTHER, session_id).await.unwrap();
        assert_eq!(staging.owners_of(session_id), vec![MOCK_OWNER]);
        assert_eq!(staging.bytes_for(session_id), Some(b"a".to_vec()));
    }

    // ------------------------------------------------------------------
    // MockArtifactRepository — `package_version_status`
    // ------------------------------------------------------------------

    /// The mock mirrors the Pg adapter: matches `(repository_id, name)`,
    /// drops null-version rows, and returns raw `(version,
    /// quarantine_status)` pairs. This unit test pins each axis so the
    /// mock cannot silently drift from the adapter contract (the mock is
    /// the authority for `hort-app` use-case tests downstream of this
    /// port).
    #[tokio::test]
    async fn mock_package_version_status_filters_repo_name_and_null_version() {
        let mock = MockArtifactRepository::new();
        let repo_a = Uuid::new_v4();
        let repo_b = Uuid::new_v4();

        // helper: clone-and-edit the shared fixture so each insert lands
        // a unique row.
        let make = |repo: Uuid, name: &str, version: Option<&str>, status: QuarantineStatus| {
            let mut a = sample_artifact(status);
            a.id = Uuid::new_v4();
            a.repository_id = repo;
            a.name = name.into();
            a.name_as_published = name.into();
            a.version = version.map(str::to_owned);
            a
        };

        // In-scope rows under (repo_a, "leftpad"):
        mock.insert(make(
            repo_a,
            "leftpad",
            Some("1.0.0"),
            QuarantineStatus::None,
        ));
        mock.insert(make(
            repo_a,
            "leftpad",
            Some("1.1.0"),
            QuarantineStatus::Quarantined,
        ));
        mock.insert(make(
            repo_a,
            "leftpad",
            Some("1.2.0"),
            QuarantineStatus::Released,
        ));
        // Excluded: null version.
        mock.insert(make(repo_a, "leftpad", None, QuarantineStatus::Released));
        // Excluded: different name in same repo.
        mock.insert(make(
            repo_a,
            "other-pkg",
            Some("1.0.0"),
            QuarantineStatus::Released,
        ));
        // Excluded: same name in different repo.
        mock.insert(make(
            repo_b,
            "leftpad",
            Some("2.0.0"),
            QuarantineStatus::Released,
        ));

        let triples = mock
            .package_version_status(repo_a, "leftpad")
            .await
            .expect("mock returns Ok");
        // Third tuple element is `quarantine_until`
        // (sourced from `artifact.quarantine_deadline`). The fixture
        // helper above leaves `quarantine_deadline` at its
        // `sample_artifact`-default `None`, so the third element is
        // uniformly `None` here. Per-deadline coverage lives in the
        // DiscoveryUseCase test module.
        let pairs: Vec<(String, QuarantineStatus)> =
            triples.into_iter().map(|(v, s, _)| (v, s)).collect();
        assert_eq!(
            pairs,
            vec![
                ("1.0.0".to_string(), QuarantineStatus::None),
                ("1.1.0".to_string(), QuarantineStatus::Quarantined),
                ("1.2.0".to_string(), QuarantineStatus::Released),
            ]
        );
    }

    /// Unknown package → empty Vec, never an error.
    #[tokio::test]
    async fn mock_package_version_status_unknown_package_returns_empty() {
        let mock = MockArtifactRepository::new();
        let triples = mock
            .package_version_status(Uuid::new_v4(), "never-seen")
            .await
            .expect("mock returns Ok");
        assert!(triples.is_empty());
    }

    // ------------------------------------------------------------------
    // MockContentReferenceIndex contract tests. Mirrors the behaviours
    // asserted by the DB-gated integration tests in
    // `hort-adapters-postgres/src/pg_content_reference_repo.rs` so the
    // mock cannot silently drift from the adapter.
    // ------------------------------------------------------------------

    fn sample_reference(
        repo: Uuid,
        source: Uuid,
        target_hex: &str,
        kind: &str,
        metadata: serde_json::Value,
    ) -> ContentReference {
        ContentReference {
            source_artifact_id: source,
            target_content_hash: target_hex
                .parse()
                .expect("valid SHA-256 hex in test fixture"),
            kind: kind.into(),
            metadata,
            repository_id: repo,
            recorded_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn mock_references_insert_then_find_roundtrip() {
        let idx = MockContentReferenceIndex::new();
        let repo = Uuid::new_v4();
        let source = Uuid::new_v4();
        let target: ContentHash = VALID_SHA256_A.parse().unwrap();

        idx.insert(sample_reference(
            repo,
            source,
            VALID_SHA256_A,
            "oci_subject",
            serde_json::json!({"artifact_type": "application/vnd.x"}),
        ))
        .await
        .unwrap();

        let found = idx.find_by_target(repo, &target, None).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source_artifact_id, source);
        assert_eq!(
            found[0].metadata,
            serde_json::json!({"artifact_type": "application/vnd.x"})
        );

        // Unknown target → empty, not error.
        let unknown: ContentHash = VALID_SHA256_B.parse().unwrap();
        let empty = idx.find_by_target(repo, &unknown, None).await.unwrap();
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn mock_references_kind_filter_narrows() {
        let idx = MockContentReferenceIndex::new();
        let repo = Uuid::new_v4();
        let target: ContentHash = VALID_SHA256_B.parse().unwrap();
        let s_oci = Uuid::new_v4();
        let s_sbom = Uuid::new_v4();

        idx.insert(sample_reference(
            repo,
            s_oci,
            VALID_SHA256_B,
            "oci_subject",
            serde_json::Value::Null,
        ))
        .await
        .unwrap();
        idx.insert(sample_reference(
            repo,
            s_sbom,
            VALID_SHA256_B,
            "sbom_attachment",
            serde_json::Value::Null,
        ))
        .await
        .unwrap();

        let oci_only = idx
            .find_by_target(repo, &target, Some("oci_subject"))
            .await
            .unwrap();
        assert_eq!(oci_only.len(), 1);
        assert_eq!(oci_only[0].source_artifact_id, s_oci);

        // None filter → both rows.
        let all = idx.find_by_target(repo, &target, None).await.unwrap();
        assert_eq!(all.len(), 2);
    }

    /// Mirrors the adapter's
    /// `insert_same_source_kind_distinct_targets_coexist` /
    /// `index_writes_n_member_rows_under_one_source_kind` DB-gated tests:
    /// with the widened key `(repo, source, target, kind)`, N
    /// `oci_index_member` rows under ONE `(source, kind)` — distinct only
    /// by target — coexist rather than collapsing to one. Guards the mock
    /// against silently diverging from the adapter's widened PK.
    #[tokio::test]
    async fn mock_references_same_source_kind_distinct_targets_coexist() {
        let idx = MockContentReferenceIndex::new();
        let repo = Uuid::new_v4();
        let index_source = Uuid::new_v4();

        // Three children under one (source = index, kind =
        // "oci_index_member"), distinct only by target hash.
        for child_hex in [VALID_SHA256_A, VALID_SHA256_B, VALID_SHA256_C] {
            idx.insert(sample_reference(
                repo,
                index_source,
                child_hex,
                "oci_index_member",
                serde_json::json!({"child_digest": format!("sha256:{child_hex}")}),
            ))
            .await
            .unwrap();
        }

        // All three coexist — a narrow (repo, source, kind) key would
        // have collapsed them to the last child.
        assert_eq!(idx.entry_count(), 3);

        // Each child target is independently resolvable under the one
        // (source, kind).
        for child_hex in [VALID_SHA256_A, VALID_SHA256_B, VALID_SHA256_C] {
            let target: ContentHash = child_hex.parse().unwrap();
            let rows = idx
                .find_by_target(repo, &target, Some("oci_index_member"))
                .await
                .unwrap();
            assert_eq!(rows.len(), 1, "each member target survives");
            assert_eq!(rows[0].source_artifact_id, index_source);
        }

        // Sweeping the index source frees every member.
        idx.delete_by_source(index_source).await.unwrap();
        assert_eq!(idx.entry_count(), 0);
    }

    #[tokio::test]
    async fn mock_references_delete_by_source_removes_entry() {
        let idx = MockContentReferenceIndex::new();
        let repo = Uuid::new_v4();
        let source = Uuid::new_v4();
        let target: ContentHash = VALID_SHA256_C.parse().unwrap();

        idx.insert(sample_reference(
            repo,
            source,
            VALID_SHA256_C,
            "oci_subject",
            serde_json::Value::Null,
        ))
        .await
        .unwrap();
        assert_eq!(idx.entry_count(), 1);

        idx.delete_by_source(source).await.unwrap();
        let after = idx.find_by_target(repo, &target, None).await.unwrap();
        assert!(after.is_empty());
        assert_eq!(idx.entry_count(), 0);

        // Idempotent — second delete of the same id, and delete of a
        // never-existing id, both succeed.
        idx.delete_by_source(source).await.unwrap();
        idx.delete_by_source(Uuid::new_v4()).await.unwrap();
    }

    #[tokio::test]
    async fn mock_references_find_on_empty_returns_empty_vec() {
        // `find_by_target` on an index with zero entries must be
        // `Ok(vec![])`, not `Err(NotFound)` — matches the adapter
        // contract documented on the port.
        let idx = MockContentReferenceIndex::new();
        let target: ContentHash = VALID_SHA256_A.parse().unwrap();
        let out = idx
            .find_by_target(Uuid::new_v4(), &target, None)
            .await
            .expect("find_by_target on empty index must be Ok");
        assert!(out.is_empty());

        let out_filtered = idx
            .find_by_target(Uuid::new_v4(), &target, Some("oci_subject"))
            .await
            .expect("filtered find_by_target on empty index must be Ok");
        assert!(out_filtered.is_empty());
    }

    // ------------------------------------------------------------------
    // MockApiTokenRepository::fail_next_insert
    // ------------------------------------------------------------------

    /// Sole direct-unit-test of the [`MockApiTokenRepository::fail_next_insert`]
    /// hook. The hook is a one-shot fail-injection slot mirroring ten
    /// existing `fail_next_*` precedents in this file (closest in shape:
    /// `MockRefRegistry::fail_next_insert`). The hook exists so the
    /// `crates/hort-http-core` exchange-handler tests can drive the
    /// genuine `infrastructure_error` exit on `/api/v1/auth/exchange`
    /// without trait-wrapping `ApiTokenUseCase` (declined per the
    /// architecture rule "outbound ports are traits, use cases are
    /// concrete"). This test pins the contract:
    /// 1. Unarmed, `insert` succeeds and appends to `inserted()`.
    /// 2. After `fail_next_insert(err)`, the next `insert` returns
    ///    `Err(_)` AND does NOT append (so failure-injection tests can
    ///    assert the row was NOT persisted).
    /// 3. The slot is one-shot: a follow-up `insert` succeeds again
    ///    and appends normally.
    #[tokio::test]
    async fn mock_api_token_repository_fail_next_insert_arms_once_then_resets() {
        use hort_domain::entities::api_token::{ApiToken, IssuedVia, TokenKind};
        use hort_domain::ports::api_token_repository::ApiTokenRepository;

        let mock = MockApiTokenRepository::new();

        let make_token = || ApiToken {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            name: "test".to_string(),
            description: None,
            kind: TokenKind::Pat,
            token_hash: "hash".to_string(),
            token_prefix: "prefix".to_string(),
            declared_permissions: Vec::new(),
            repository_ids: None,
            expires_at: None,
            revoked_at: None,
            created_by_user_id: Uuid::new_v4(),
            created_at: Utc::now(),
            issued_via: IssuedVia::HttpMint,
        };

        // (1) Unarmed → Ok, row persisted.
        let token_a = make_token();
        mock.insert(&token_a)
            .await
            .expect("unarmed insert must succeed");
        assert_eq!(
            mock.inserted().len(),
            1,
            "unarmed insert must append to inserted()"
        );

        // (2) Armed → Err, row NOT persisted.
        mock.fail_next_insert(DomainError::Invariant("test".into()));
        let token_b = make_token();
        let err = mock
            .insert(&token_b)
            .await
            .expect_err("armed insert must return Err");
        match err {
            DomainError::Invariant(msg) => assert_eq!(msg, "test"),
            other => panic!("expected DomainError::Invariant, got {other:?}"),
        }
        assert_eq!(
            mock.inserted().len(),
            1,
            "armed insert must NOT append — inserted() unchanged"
        );

        // (3) One-shot reset → next insert succeeds and appends.
        let token_c = make_token();
        mock.insert(&token_c)
            .await
            .expect("post-fire insert must succeed (slot is one-shot)");
        assert_eq!(
            mock.inserted().len(),
            2,
            "post-fire insert must append again"
        );
    }

    // -- MockStoragePort::fail_next_get_truncated (CAS serve-path) -----------

    /// Direct-unit test of the [`MockStoragePort::fail_next_get_truncated`]
    /// hook + the [`TruncatingReader`] it installs. Mirrors the one-shot,
    /// consumed-on-use posture asserted for the other `fail_next_*`
    /// precedents (closest in shape:
    /// `mock_api_token_repository_fail_next_insert_arms_once_then_resets`).
    ///
    /// Contract under test:
    /// 1. Unarmed `get` returns the stored content cleanly.
    /// 2. After `fail_next_get_truncated(hash, prefix)`, the next `get`
    ///    for that hash returns a reader that delivers exactly `prefix`
    ///    and then yields `io::ErrorKind::InvalidData` at EOF — the
    ///    `VerifyingReader` tampered-blob shape.
    /// 3. The slot is one-shot: a subsequent `get` for the same hash
    ///    falls through to the normal stored content.
    /// 4. Re-polling the errored reader keeps yielding `InvalidData`
    ///    (never a spurious clean EOF) — the defensive branch.
    #[tokio::test]
    async fn mock_storage_fail_next_get_truncated_arms_once_then_resets() {
        let mock = MockStoragePort::new();
        let hash: ContentHash = VALID_SHA256_A.parse().unwrap();
        mock.insert_content(hash.clone(), b"the full clean content".to_vec());

        // (1) Unarmed → stored content, clean read-to-end.
        let mut r = mock.get(&hash).await.expect("unarmed get must succeed");
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)
            .await
            .expect("unarmed read must be clean");
        assert_eq!(&buf, b"the full clean content");

        // (2) Armed → prefix then InvalidData at EOF.
        mock.fail_next_get_truncated(hash.clone(), b"PARTIAL!".to_vec());
        let mut r = mock.get(&hash).await.expect("get itself still resolves Ok");
        // Read the prefix in full first — those bytes flow normally.
        let mut prefix = [0u8; 8];
        r.read_exact(&mut prefix)
            .await
            .expect("the valid prefix must read cleanly");
        assert_eq!(&prefix, b"PARTIAL!");
        // The next read hits the simulated EOF integrity failure.
        let mut sink = Vec::new();
        let err = r
            .read_to_end(&mut sink)
            .await
            .expect_err("EOF must yield an integrity io::Error, not clean EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // (4) Defensive: re-polling the errored reader stays errored.
        let err2 = r
            .read_to_end(&mut sink)
            .await
            .expect_err("re-poll after error must stay errored");
        assert_eq!(err2.kind(), std::io::ErrorKind::InvalidData);

        // (3) One-shot reset → next get returns normal stored content.
        let mut r = mock
            .get(&hash)
            .await
            .expect("post-fire get must resolve Ok");
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)
            .await
            .expect("post-fire read must be clean (slot is one-shot)");
        assert_eq!(&buf, b"the full clean content");
    }

    /// Empty-prefix variant: an armed reader with a zero-length prefix
    /// errors on the very first poll (no bytes ever flow). Guards the
    /// `buf.filled().len() == before` EOF branch when the prefix cursor
    /// is empty from the start.
    #[tokio::test]
    async fn mock_storage_fail_next_get_truncated_empty_prefix_errors_immediately() {
        let mock = MockStoragePort::new();
        let hash: ContentHash = VALID_SHA256_B.parse().unwrap();
        mock.fail_next_get_truncated(hash.clone(), Vec::new());
        let mut r = mock.get(&hash).await.expect("get resolves Ok");
        let mut sink = Vec::new();
        let err = r
            .read_to_end(&mut sink)
            .await
            .expect_err("empty-prefix armed reader must error immediately");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(sink.is_empty(), "no bytes must flow for an empty prefix");
        // The failure is an integrity verdict, and it names the digest the
        // delivered (empty) prefix hashes to — what a real verifying
        // adapter would have accumulated.
        let verdict =
            CasIntegrityFailure::from_io_error(&err).expect("verdict must be recoverable");
        assert_eq!(verdict.expected, hash);
        assert_eq!(verdict.computed, sha256_of(&[]));
    }

    // -- MockStoragePort tamper doubles: parity with the real readers --------

    fn sha256_of(bytes: &[u8]) -> ContentHash {
        hex::encode(Sha256::digest(bytes))
            .parse()
            .expect("SHA-256 digest is always valid ContentHash hex")
    }

    /// [`MockStoragePort::inject_tampered`] must honour the same read
    /// contract as `FilesystemStorage::get` / `ObjectStoreStorage::get`:
    /// the wrong bytes flow, and the read then fails at EOF carrying a
    /// recoverable [`CasIntegrityFailure`] naming the digest they hash to.
    ///
    /// This is the double's load-bearing property. Served as a bare cursor
    /// over the wrong bytes instead, it would let a consumer that cannot
    /// classify a real corrupted blob pass its tests — which is precisely
    /// how the scrub shipped recording corruption as a read error.
    #[tokio::test]
    async fn mock_storage_inject_tampered_matches_the_real_verifying_readers() {
        let mock = MockStoragePort::new();
        let cas_key: ContentHash = VALID_SHA256_A.parse().unwrap();
        mock.inject_tampered(cas_key.clone(), b"wrong bytes".to_vec());

        let mut r = mock.get(&cas_key).await.expect("get itself resolves Ok");
        let mut delivered = Vec::new();
        let err = r
            .read_to_end(&mut delivered)
            .await
            .expect_err("EOF must fail, not signal clean end-of-stream");
        assert_eq!(
            &delivered, b"wrong bytes",
            "the wrong bytes flow through before the failure"
        );
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let verdict =
            CasIntegrityFailure::from_io_error(&err).expect("verdict must be recoverable");
        assert_eq!(verdict.expected, cas_key);
        assert_eq!(verdict.computed, sha256_of(b"wrong bytes"));
    }

    /// [`MockStoragePort::inject_tampered_unverified`] is the deliberate
    /// opposite: raw wrong bytes, clean EOF, no verdict — a port
    /// implementation that does not verify on read.
    #[tokio::test]
    async fn mock_storage_inject_tampered_unverified_delivers_raw_bytes_cleanly() {
        let mock = MockStoragePort::new();
        let cas_key: ContentHash = VALID_SHA256_A.parse().unwrap();
        mock.inject_tampered_unverified(cas_key.clone(), b"wrong bytes".to_vec());

        let mut r = mock.get(&cas_key).await.unwrap();
        let mut delivered = Vec::new();
        r.read_to_end(&mut delivered)
            .await
            .expect("an unverifying reader reaches a clean EOF");
        assert_eq!(&delivered, b"wrong bytes");
    }

    /// [`MockStoragePort::inject_read_failure`] fails at the same
    /// `InvalidData` kind a verifying reader uses but carries **no**
    /// verdict, and is persistent rather than one-shot. A consumer that
    /// classified by `ErrorKind` would call this corruption.
    #[tokio::test]
    async fn mock_storage_inject_read_failure_carries_no_verdict_and_persists() {
        let mock = MockStoragePort::new();
        let cas_key: ContentHash = VALID_SHA256_A.parse().unwrap();
        mock.inject_read_failure(cas_key.clone(), b"part".to_vec());

        for attempt in 0..2 {
            let mut r = mock.get(&cas_key).await.unwrap();
            let mut delivered = Vec::new();
            let err = match r.read_to_end(&mut delivered).await {
                Err(e) => e,
                Ok(n) => panic!("attempt {attempt} must fail, read {n} bytes cleanly"),
            };
            assert_eq!(&delivered, b"part");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            assert!(
                CasIntegrityFailure::from_io_error(&err).is_none(),
                "a backend read failure must not look like an integrity verdict"
            );
        }
    }

    // -- MockKubernetesSecretWriter -------------------------

    fn make_spec(
        format: hort_domain::entities::service_account::SecretFormat,
    ) -> ManagedSecretSpec {
        ManagedSecretSpec {
            format,
            token_value: zeroize::Zeroizing::new("hort_svc_secret".into()),
            token_id: Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap(),
            service_account_name: "ci-pypi-pusher".into(),
            last_rotated: DateTime::parse_from_rfc3339("2026-05-13T12:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            registry_host: "registry.example".into(),
        }
    }

    #[tokio::test]
    async fn mock_k8s_writer_read_missing_returns_none() {
        let writer = MockKubernetesSecretWriter::new();
        assert_eq!(writer.read_call_count(), 0);
        let got = writer.read_managed("ci", "hort-token").await.unwrap();
        assert!(got.is_none());
        assert_eq!(writer.read_call_count(), 1);
    }

    #[tokio::test]
    async fn mock_k8s_writer_upsert_then_read_round_trip() {
        let writer = MockKubernetesSecretWriter::new();
        let spec =
            make_spec(hort_domain::entities::service_account::SecretFormat::Dockerconfigjson);
        let token_id = spec.token_id;
        let last_rotated = spec.last_rotated;
        writer
            .upsert_managed("ci", "hort-token", spec)
            .await
            .unwrap();
        let got = writer
            .read_managed("ci", "hort-token")
            .await
            .unwrap()
            .expect("Some after upsert");
        assert_eq!(got.managed_by.as_deref(), Some("hort-worker"));
        assert_eq!(got.service_account.as_deref(), Some("ci-pypi-pusher"));
        assert_eq!(got.token_id, Some(token_id));
        assert_eq!(got.last_rotated, Some(last_rotated));
    }

    #[tokio::test]
    async fn mock_k8s_writer_snapshot_is_sorted_by_ns_then_name() {
        let writer = MockKubernetesSecretWriter::new();
        let mk = |sa: &str| {
            let mut spec = make_spec(hort_domain::entities::service_account::SecretFormat::Opaque);
            spec.service_account_name = sa.into();
            spec
        };
        writer.upsert_managed("ns-z", "z", mk("z")).await.unwrap();
        writer.upsert_managed("ns-a", "b", mk("ab")).await.unwrap();
        writer.upsert_managed("ns-a", "a", mk("aa")).await.unwrap();
        let snap = writer.snapshot();
        let keys: Vec<(String, String)> = snap
            .iter()
            .map(|s| (s.namespace.clone(), s.name.clone()))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("ns-a".into(), "a".into()),
                ("ns-a".into(), "b".into()),
                ("ns-z".into(), "z".into()),
            ]
        );
        assert_eq!(writer.upsert_call_count(), 3);
    }

    #[tokio::test]
    async fn mock_k8s_writer_seed_existing_drives_read_path() {
        // Tests that exercise the freshness check will
        // pre-seed via this surface rather than chaining upserts.
        let writer = MockKubernetesSecretWriter::new();
        let state = MockSecretState {
            namespace: "ci".into(),
            name: "hort-token".into(),
            format: hort_domain::entities::service_account::SecretFormat::Dockerconfigjson,
            token_id: Uuid::nil(),
            service_account_name: "ci-pypi-pusher".into(),
            last_rotated: DateTime::parse_from_rfc3339("2026-05-13T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            registry_host: "registry.example".into(),
        };
        writer.seed_existing("ci", "hort-token", state.clone());
        let got = writer
            .read_managed("ci", "hort-token")
            .await
            .unwrap()
            .expect("Some after seed");
        assert_eq!(got.service_account.as_deref(), Some("ci-pypi-pusher"));
        assert_eq!(got.token_id, Some(state.token_id));
        // Seeding does NOT count as an upsert call.
        assert_eq!(writer.upsert_call_count(), 0);
    }

    /// `MockUpstreamProxy::fetch_referrers`
    /// returns the seeded descriptors through `Arc<dyn UpstreamProxy>`
    /// (the shape the provenance orchestration use case consumes), and
    /// an unseeded key inherits the empty "no referrers" default.
    #[tokio::test]
    async fn mock_upstream_proxy_fetch_referrers_returns_seeded_descriptors() {
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::ports::repository_upstream_mapping_repository::UpstreamAuth;

        let referrers_mapping = |path_prefix: &str| {
            let now = Utc::now();
            RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: Uuid::new_v4(),
                path_prefix: path_prefix.into(),
                upstream_url: "https://registry.example/".into(),
                upstream_name_prefix: None,
                upstream_auth: UpstreamAuth::Anonymous,
                secret_ref: None,
                managed_by: ManagedBy::Local,
                managed_by_digest: None,
                insecure_upstream_url: false,
                trust_upstream_publish_time: false,
                mtls_cert_ref: None,
                mtls_key_ref: None,
                ca_bundle_ref: None,
                pinned_cert_sha256: None,
                allowed_realm_hosts: Vec::new(),
                not_found_cache_seconds: None,
                created_at: now,
                updated_at: now,
            }
        };

        let proxy = MockUpstreamProxy::new();
        let seeded = vec![ReferrerDescriptor {
            digest: "sha256:sig".into(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some("application/vnd.dev.sigstore.bundle.v0.3+json".into()),
        }];
        proxy.insert_referrers("docker", "library/nginx", "sha256:abc", seeded.clone());

        let dyn_proxy: Arc<dyn UpstreamProxy> = Arc::new(proxy);
        let out = dyn_proxy
            .fetch_referrers(
                referrers_mapping("docker"),
                "library/nginx".into(),
                "sha256:abc".into(),
            )
            .await
            .expect("seeded fetch_referrers");
        assert_eq!(out, seeded);

        // Unseeded key → empty (inherits the "no referrers" default).
        let empty = dyn_proxy
            .fetch_referrers(
                referrers_mapping("docker"),
                "library/other".into(),
                "sha256:def".into(),
            )
            .await
            .expect("unseeded fetch_referrers");
        assert!(empty.is_empty());
    }

    /// The opt-in partial-unique-index emulation must behave the way the
    /// `jobs_idempotency_key_uq` index does — otherwise a handler test
    /// that reads "two distinct jobs" off this mock is reading the mock,
    /// not the handler.
    #[tokio::test]
    async fn mock_jobs_enforce_idempotency_keys_mirrors_the_partial_unique_index() {
        use hort_domain::ports::jobs_repository::EnqueueOutcome;

        let jobs = MockJobsRepository::new();
        jobs.enforce_idempotency_keys();

        let params = serde_json::json!({});
        let key_a = IdempotencyKey::try_from("cron:retention-evaluate:execute:2026-09-25")
            .expect("valid key");
        let key_b = IdempotencyKey::try_from("cron:retention-purge:2026-09-25").expect("valid key");

        let first = jobs
            .enqueue_task(
                "retention-evaluate",
                &params,
                None,
                0,
                "manual",
                Some(&key_a),
            )
            .await
            .expect("first keyed enqueue");
        let EnqueueOutcome::Enqueued { job_id } = first else {
            panic!("the first call carrying a key must insert: {first:?}");
        };

        let second = jobs
            .enqueue_task(
                "retention-evaluate",
                &params,
                None,
                0,
                "manual",
                Some(&key_a),
            )
            .await
            .expect("second keyed enqueue");
        assert_eq!(
            second,
            EnqueueOutcome::Duplicate {
                existing_job_id: job_id
            },
            "a repeat of the same key resolves to the row the first call inserted",
        );

        let other_key = jobs
            .enqueue_task("retention-purge", &params, None, 0, "manual", Some(&key_b))
            .await
            .expect("distinct key enqueue");
        assert!(
            matches!(other_key, EnqueueOutcome::Enqueued { job_id: id } if id != job_id),
            "a distinct key claims its own row: {other_key:?}",
        );

        // The index predicate excludes unkeyed rows, so they never collide
        // — not with each other and not with a keyed row.
        let mut unkeyed = Vec::new();
        for _ in 0..2 {
            let outcome = jobs
                .enqueue_task("noop", &params, None, 0, "manual", None)
                .await
                .expect("unkeyed enqueue");
            match outcome {
                EnqueueOutcome::Enqueued { job_id } => unkeyed.push(job_id),
                EnqueueOutcome::Duplicate { .. } => {
                    panic!("an unkeyed enqueue must never deduplicate: {outcome:?}")
                }
            }
        }
        assert_ne!(unkeyed[0], unkeyed[1]);
    }

    /// The **other half** of the pair the test below mirrors, read off
    /// the adapter's source: `hort-adapters-postgres`'s one
    /// `row -> Artifact` conversion still reads the axis as the constant
    /// `None`.
    ///
    /// The double mirrors a constant, and a constant can be changed. If
    /// the axis is ever denormalised onto the `artifacts` projection, the
    /// mapper starts carrying a real value and the clear below becomes
    /// the divergence instead of the mirror — so the pair is pinned from
    /// both ends rather than one. A source scan because this crate
    /// cannot depend on an adapter (ADR 0008): the dependency runs the
    /// other way, and that is the layering, not an inconvenience.
    #[test]
    fn the_projection_load_the_double_mirrors_still_reads_the_axis_as_none() {
        let mapper = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("CARGO_MANIFEST_DIR resolves under crates/hort-app")
            .join("hort-adapters-postgres/src/mappers.rs");
        let src = std::fs::read_to_string(&mapper)
            .unwrap_or_else(|e| panic!("the row mapper must be readable at {mapper:?}: {e}"));
        assert!(
            src.contains("impl TryFrom<ArtifactRow> for Artifact"),
            "the scanned conversion was renamed or moved; re-point this assertion \
             before trusting it"
        );
        assert!(
            src.contains("rejection_reason: None,"),
            "the row mapper no longer loads the rejection axis as `None` — \
             `MockArtifactRepository::projected` mirrors that constant and now \
             diverges from it"
        );
    }

    /// `MockArtifactRepository`'s reads mirror the projection load:
    /// every artifact-returning port method hands the entity back with
    /// `rejection_reason` cleared, whatever the fixture seeded.
    ///
    /// The mirrored contract is
    /// `crates/hort-adapters-postgres/src/mappers.rs`'s one
    /// `row -> Artifact` conversion, which reads `rejection_reason: None`
    /// as a **constant** because the structured axis is not a column on
    /// the `artifacts` projection — it lives on the artifact's
    /// `ArtifactRejected` event. So the only `Rejected` artifact any
    /// producer in the system can hand a reader is one with the axis
    /// unset, and a double that served the seeded value would let a test
    /// stand on a state production cannot reach: the axis would appear on
    /// a read path that never derived it, and a consumer that stopped
    /// deriving it from the stream would still look correct.
    ///
    /// Every read method is asserted rather than one, because the clear
    /// is per-method — the divergence comes back one method at a time.
    #[tokio::test]
    async fn mock_artifact_repository_reads_clear_the_rejection_axis() {
        use hort_domain::events::RejectionReason;

        let repo_id = Uuid::new_v4();
        let policy_id = Uuid::new_v4();
        let mut seeded = sample_artifact(QuarantineStatus::Rejected);
        seeded.repository_id = repo_id;
        seeded.path = "manifests/sha256:abc".into();
        assert!(
            seeded.rejection_reason.is_some(),
            "the fixture must seed an axis, or this test proves nothing: \
             `sample_artifact` deliberately populates it (the ADR 0041 \
             re-evaluation fixtures need a seeded reason) and the clear \
             belongs at the repository boundary, where Postgres does it"
        );
        let id = seeded.id;
        let sha = seeded.sha256_checksum.clone();
        let repo = MockArtifactRepository::new();
        repo.insert(seeded.clone());
        repo.seed_rejected_for_policy(policy_id, vec![repo_id]);

        let mut reads: Vec<(&str, Vec<Artifact>)> = Vec::new();
        reads.push(("find_by_id", vec![repo.find_by_id(id).await.unwrap()]));
        reads.push((
            "find_by_checksum",
            repo.find_by_checksum(&sha)
                .await
                .unwrap()
                .into_iter()
                .collect(),
        ));
        reads.push((
            "find_by_repo_and_checksum",
            repo.find_by_repo_and_checksum(repo_id, &sha)
                .await
                .unwrap()
                .into_iter()
                .collect(),
        ));
        reads.push((
            "find_by_path",
            repo.find_by_path(repo_id, &seeded.path)
                .await
                .unwrap()
                .into_iter()
                .collect(),
        ));
        let page = || PageRequest {
            offset: 0,
            limit: 10,
        };
        reads.push((
            "list_by_repository",
            repo.list_by_repository(repo_id, page())
                .await
                .unwrap()
                .items,
        ));
        reads.push((
            "find_by_name_in_repo",
            repo.find_by_name_in_repo(repo_id, &seeded.name, page())
                .await
                .unwrap()
                .items,
        ));
        reads.push((
            "find_by_name_as_published",
            repo.find_by_name_as_published(repo_id, &seeded.name_as_published, page())
                .await
                .unwrap()
                .items,
        ));
        reads.push((
            "list_rejected_for_policy",
            repo.list_rejected_for_policy(
                policy_id,
                hort_domain::types::IdKeysetRequest::new(None, 10),
            )
            .await
            .unwrap(),
        ));
        reads.push((
            "find_oci_image_manifests_without_kind",
            repo.find_oci_image_manifests_without_kind("oci_config", 10, None, None)
                .await
                .unwrap(),
        ));

        for (method, rows) in &reads {
            assert!(
                !rows.is_empty(),
                "{method} returned nothing — the assertion below would be vacuous"
            );
            for row in rows {
                assert_eq!(
                    row.rejection_reason, None,
                    "{method} must hand the axis back cleared, like \
                     `hort-adapters-postgres`'s row mapper does"
                );
            }
        }

        // The seeded value is still in the map: the clear is a property
        // of the port's reads, not of the write, so a fixture can still
        // assert what a write path stored.
        assert_eq!(
            repo.get(id).unwrap().rejection_reason,
            Some(RejectionReason::Scanner)
        );

        // The two `Quarantined`/`Released`-scoped reads need a row in
        // one of those statuses; the same clear applies there.
        let mut active = sample_artifact(QuarantineStatus::Rejected);
        active.repository_id = repo_id;
        active.quarantine_status = QuarantineStatus::Quarantined;
        active.path = "pkg/2.0.0/pkg.tar.gz".into();
        repo.insert(active);
        repo.seed_active_for_policy(policy_id, vec![repo_id]);
        for row in repo.list_active_for_repo(repo_id).await.unwrap().items {
            assert_eq!(row.rejection_reason, None, "list_active_for_repo");
        }
        for row in repo
            .list_active_for_policy(
                policy_id,
                hort_domain::types::IdKeysetRequest::new(None, 10),
            )
            .await
            .unwrap()
        {
            assert_eq!(row.rejection_reason, None, "list_active_for_policy");
        }

        let mut wheel = sample_artifact(QuarantineStatus::Rejected);
        wheel.repository_id = repo_id;
        wheel.path = "pkg-1.0.0-py3-none-any.whl".into();
        repo.insert(wheel);
        let wheels = repo
            .find_pypi_wheels_without_kind("wheel_metadata", 10, None, None)
            .await
            .unwrap();
        assert!(!wheels.is_empty(), "find_pypi_wheels_without_kind");
        for row in wheels {
            assert_eq!(row.rejection_reason, None, "find_pypi_wheels_without_kind");
        }
    }
}

// ===========================================================================
// Tracing capture harness for the named audit-log invariants.
// ===========================================================================

/// Capture harness for asserting that **a named audit invariant's field is
/// actually emitted**.
///
/// Several use cases carry an invariant of the form "the success line of this
/// security-relevant operation names the acting identity" (`AUDIT-info-1`:
/// `CurationUseCase::waive`'s success line carries `actor_id`) or "…carries
/// the correlation id" (`AUDIT-info-2`). Such an invariant lives entirely in
/// a `tracing::info!` field list, which nothing else in the suite reads — so
/// without a capture subscriber, an edit that drops the field is green. This
/// module is the one place that machinery lives, so the next use case needing
/// the assertion does not grow another private copy of it.
///
/// # What it captures
///
/// Each event's `target`, `level` and rendered fields — including `message`,
/// which `tracing` records as an ordinary field. Fields are kept as a **map,
/// not a flattened string**, so an assertion can say *this field equals this
/// value* instead of *this text appears somewhere on the line*. The
/// difference is load-bearing for an audit assertion: a sibling field often
/// renders the same uuid (`waive` logs `artifact_id` beside `actor_id`), and
/// a longer field name contains the asserted one as a substring
/// (`filter_actor_id` contains `actor_id`), so a flattened-string check stays
/// green exactly when the field under assertion is gone.
///
/// # Limits — what is NOT in scope
///
/// - **Only what this test's own subscriber sees.** The capture is a
///   thread-local default subscriber installed for the duration of
///   [`tracing_capture::capture_audit_events`]'s closure. An event emitted on
///   another thread — a spawned task, a multi-thread runtime's worker — never
///   reaches the buffer, which is why the closure drives async code on a
///   current-thread runtime's `block_on`.
/// - **Events only, never span fields.** `#[tracing::instrument]` puts a
///   function's arguments on a *span*; this layer implements `on_event`
///   alone. A field that exists only because of the `instrument` attribute
///   will not appear here. That is the honest scope — a consumer reading one
///   log line sees that event's own fields — but it means an invariant meant
///   to ride the span needs a different harness, not this one.
/// - **No filtering at all.** Every event from every crate in the process
///   lands in the buffer, so select the line under assertion by `target` and
///   message rather than indexing into it.
#[cfg(test)]
pub mod tracing_capture {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, OnceLock, PoisonError};

    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Registry;

    /// One captured `tracing` event.
    #[derive(Debug, Clone)]
    pub struct CapturedEvent {
        /// The event's target — `module_path!()` of the emitting callsite
        /// unless the macro overrode it. Asserting on it pins that the
        /// captured line is the production module's and not a test helper's.
        pub target: String,
        pub level: tracing::Level,
        /// Rendered fields keyed by field name. `%x` and `?x` values render
        /// through `Display` / `Debug` exactly as a `fmt` subscriber would
        /// print them, and the format string arrives under the name
        /// `message`.
        pub fields: BTreeMap<String, String>,
    }

    impl CapturedEvent {
        /// The rendered value of `name`, or `None` when the line carries no
        /// such field. An audit assertion wants exactly this distinction: a
        /// missing field and an empty one are different failures.
        pub fn field(&self, name: &str) -> Option<&str> {
            self.fields.get(name).map(String::as_str)
        }

        /// The event's message, or `""` for a field-only event.
        pub fn message(&self) -> &str {
            self.field("message").unwrap_or_default()
        }
    }

    /// `Layer` recording every event it is offered into a shared buffer.
    #[derive(Clone, Default)]
    pub struct AuditCapturingLayer {
        pub events: Arc<Mutex<Vec<CapturedEvent>>>,
    }

    impl<S> tracing_subscriber::Layer<S> for AuditCapturingLayer
    where
        S: tracing::Subscriber,
    {
        /// Force per-event re-evaluation instead of letting the global
        /// callsite cache decide once and for all that nobody listens.
        /// `tracing` caches the first `Interest` observed per callsite, and
        /// under libtest's parallelism that first observation can come from
        /// a sibling test firing the same callsite while this test's
        /// thread-local subscriber is not yet installed.
        /// `Interest::sometimes()` opts into per-event `enabled()`, so the
        /// cache cannot lock the capture out.
        fn register_callsite(
            &self,
            _meta: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }

        fn enabled(
            &self,
            _meta: &tracing::Metadata<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) -> bool {
            true
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut visitor = FieldVisitor::default();
            event.record(&mut visitor);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(CapturedEvent {
                    target: event.metadata().target().to_string(),
                    level: *event.metadata().level(),
                    fields: visitor.fields,
                });
        }
    }

    /// Renders each field into the map. `record_debug` is `Visit`'s only
    /// required method and every other value type defaults to it, so the two
    /// impls below cover the whole field taxonomy; the `record_str` override
    /// exists only to keep a string value free of `Debug`'s quotes.
    #[derive(Default)]
    struct FieldVisitor {
        fields: BTreeMap<String, String>,
    }

    impl tracing::field::Visit for FieldVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.fields
                .insert(field.name().to_string(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.fields
                .insert(field.name().to_string(), value.to_string());
        }
    }

    /// The one lock serialising captures.
    ///
    /// `tracing` caches per-callsite `Interest` **globally**, so installing a
    /// subscriber on one thread while another fires the same callsite races.
    /// It is deliberately private and reachable only through
    /// [`capture_audit_events`]: two independent serialisations do not
    /// compose into one order, so a second lock beside this one would let a
    /// test holding only that lock run against a test holding only this one.
    static AUDIT_TRACING_TEST_MUTEX: Mutex<()> = Mutex::new(());

    /// Install, once per process, a global subscriber that returns
    /// `Interest::sometimes()` for every callsite.
    ///
    /// This poisons the global callsite-interest cache with `sometimes`,
    /// which forces `tracing` to consult the **current** thread-local
    /// subscriber on every event instead of trusting a once-cached `Never`
    /// from whichever thread reached the callsite first. Without it, a
    /// capture races against parallel siblings firing the same callsite
    /// under the no-op default subscriber, and loses.
    pub fn install_audit_passthrough_subscriber() {
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let global_subscriber = Registry::default().with(AuditCapturingLayer::default());
            // A sibling crate may already hold the global slot; the
            // thread-local `with_default` re-ask below still gets us the
            // `sometimes()` cache entry.
            let _ = tracing::subscriber::set_global_default(global_subscriber);
        });
    }

    /// Run `body` with a capturing subscriber installed and return its value
    /// alongside every event the subscriber saw.
    ///
    /// `body` is synchronous on purpose: the serialising guard is a
    /// `std::sync::Mutex` guard and must not cross an `.await` (clippy's
    /// `await_holding_lock` would block the build), so a test drives async
    /// code with a current-thread runtime's `block_on` *inside* the closure.
    pub fn capture_audit_events<R>(body: impl FnOnce() -> R) -> (R, Vec<CapturedEvent>) {
        install_audit_passthrough_subscriber();
        let _serial = AUDIT_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let layer = AuditCapturingLayer::default();
        let captured = Arc::clone(&layer.events);
        let subscriber = Registry::default().with(layer);
        let outcome = tracing::subscriber::with_default(subscriber, || {
            // After the thread-local default is in place, force every
            // callsite's interest to be re-evaluated so the layer's
            // `register_callsite` runs before the event under assertion
            // fires.
            tracing::callsite::rebuild_interest_cache();
            body()
        });

        let events = std::mem::take(&mut *captured.lock().unwrap_or_else(PoisonError::into_inner));
        (outcome, events)
    }
}

// ---------------------------------------------------------------------------
// Quarantine-anchor assembly
// ---------------------------------------------------------------------------

/// A [`QuarantineAnchorResolver`] over four **empty** ports — for tests
/// whose subject is not the quarantine anchor.
///
/// With no artifact rows, no `content_references` rows, no active
/// `ScanPolicy` and no upstream mapping, the derivation has no source
/// that can beat its unconditional mint-instant candidate, so every
/// re-entry resolves to the artifact's own `created_at`. Composed with
/// whatever window the artifact already carries, that is the
/// conservative answer and exactly the one the retired
/// `unwrap_or(self.created_at)` fallback produced — so a fixture that
/// uses this resolver asserts the same anchor behaviour it asserted
/// before the evidence became derivable.
///
/// A test whose subject **is** the anchor must not use this: build
/// [`QuarantineAnchorResolver::new`] over the mocks it seeds, so the
/// evidence it writes is the evidence the derivation reads.
///
/// [`QuarantineAnchorResolver`]: crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver
/// [`QuarantineAnchorResolver::new`]: crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver::new
pub fn anchor_resolver_without_evidence(
) -> Arc<crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver> {
    Arc::new(
        crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver::new(
            Arc::new(MockArtifactRepository::new()),
            Arc::new(MockContentReferenceIndex::new()),
            Arc::new(MockPolicyProjectionRepository::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        ),
    )
}
