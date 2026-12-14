//! Authorization-model audit events (NIS2 Art. 21(2)(h); claim-based
//! RBAC — ADR 0012).
//!
//! These events are appended whenever the gitops apply pipeline
//! mutates an authorization-model row. The state itself stays in
//! CRUD (`claim_mappings`, `permission_grants`,
//! `repository_upstream_mappings`); this module's events exist
//! purely as an audit-attribution trail. They do not drive a
//! projection — re-reading them is the audit consumer's job.
//!
//! **Claim-based-RBAC vocabulary (ADR 0012).** The earlier
//! role-and-group-mapping audit surface (`RoleDefined` / `RoleUpdated`
//! / `RoleArchived` / `GroupMappingAdded` / `GroupMappingRemoved` /
//! `GroupMappingUpdated`) is **retired** along with the `roles` /
//! `group_mappings` tables. The additive-claims model replaces it with:
//! - [`ClaimMappingApplied`] / [`ClaimMappingRevoked`] — the
//!   IdP-group → registry-claim mapping audit surface (replaces the
//!   six retired `Role*` / `GroupMapping*` events).
//! - [`PermissionGrantApplied`] / [`PermissionGrantRevoked`] — the
//!   per-grant audit surface, now carrying a sum-typed
//!   [`GrantSubjectRecord`] (`claims` XOR `user`) instead of the
//!   dropped `role_id`. (`PermissionGrantApplied` is the rename of the
//!   earlier `PermissionGrantAdded`.)
//!
//! **Pre-v1.0 — no event-upcasting / compat shim.** The cutover is
//! hard: dev DBs drop the affected tables and re-migrate.
//! There is deliberately no backward-compat
//! deserialiser for the retired payload shapes — a stored
//! `RoleDefined` / `role_id`-shaped `PermissionGrantAdded` JSONB
//! envelope simply fails to deserialise (the variant no longer exists),
//! which is the intended pre-v1.0 behaviour.
//!
//! **Routing — global vs repo-scoped.**
//! - `ClaimMappingApplied` / `ClaimMappingRevoked` are *global*
//!   authorization mutations and land on the single
//!   [`StreamCategory::Authorization`](super::StreamCategory::Authorization)
//!   stream constructed via [`StreamId::authorization`](super::StreamId::authorization).
//! - `PermissionGrantApplied` / `PermissionGrantRevoked` route on the
//!   grant's `repository_id`: `Some(r)` lands on
//!   `StreamCategory::Repository(r)`, `None` lands on the global
//!   `StreamCategory::Authorization` stream.
//! - `RepositoryUpstreamMappingChanged` is always repo-scoped and
//!   lands on `StreamCategory::Repository(repository_id)`.
//!
//! **No actor in payload.** Per the architect-skill anti-patterns
//! checklist, event payloads carry no actor / principal data; the
//! actor is on `EventToAppend.actor` (a [`super::Actor::GitOps`]
//! variant for these events). The `validate()` methods here trivially
//! return `Ok(())` for empty bodies — the diffing layer in
//! `hort-app::ApplyConfigUseCase` enforces the diff invariants.
//!
//! **Secret-ref handling for `RepositoryUpstreamMappingChanged`.** The
//! `previous_secret_ref` / `new_secret_ref` fields carry the
//! [`super::super::ports::secret_port::SecretRef`] **identifier** —
//! `"<source>:<location>"` (e.g. `"env_var:DOCKERHUB_TOKEN"`,
//! `"file:/run/secrets/ghcr-token"`) — never the resolved secret
//! value. This is a load-bearing security invariant:
//! a rotated `secret_ref` is a privilege-changing operation
//! that must land in the audit trail without leaking the credential
//! material. The literal identifier is recorded as-is (operator-
//! disclosed, not hashed) to preserve forensic correlation against
//! the secret-store audit log.

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::entities::rbac::{GrantSubject, Permission};
use crate::error::{DomainError, DomainResult};
use crate::retention::RetentionEvaluationMode;

// ---------------------------------------------------------------------------
// GrantSubjectRecord — serializable audit mirror of GrantSubject
// ---------------------------------------------------------------------------

/// Serializable audit-trail mirror of
/// [`GrantSubject`](crate::entities::rbac::GrantSubject).
///
/// `GrantSubject` itself is deliberately **not** `Serialize` /
/// `Deserialize` (it is server-constructed from validated gitops config
/// or the postgres adapter, never deserialised from request input — see
/// its rustdoc + the architect-skill anti-pattern on domain-type
/// deserialisation in the API layer). The authorization audit events,
/// however, *are* serialised to and from the event store JSONB column,
/// so they carry this thin serialisable mirror instead of the domain
/// type. The wire shape matches the effective-permissions response
/// (`{ "kind": "claims", "required": [..] }` /
/// `{ "kind": "user", "user_id": "…" }`) so the audit log and the admin
/// endpoint speak one subject vocabulary.
///
/// `required_claims` is recorded verbatim (sorted by the apply layer
/// before emission so re-applies are stable) — the claim strings are
/// operator-authored and audit-relevant (an auditor reading the log
/// needs to know which claim set was granted what).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GrantSubjectRecord {
    /// Subset-match subject — the grant required every claim in
    /// `required`. Non-empty by construction (DB CHECK + apply-time
    /// linter enforce `len() >= 1`).
    Claims { required: Vec<String> },
    /// Identity-match subject — the grant bound directly to a user id
    /// (service accounts and one-off escalations).
    User { user_id: Uuid },
}

impl GrantSubjectRecord {
    /// Project a domain [`GrantSubject`] into its serialisable audit
    /// mirror. The only direction the event layer needs — events are
    /// written from server-constructed grants, never reconstructed back
    /// into a domain `GrantSubject` (the audit trail is read-only).
    pub fn from_subject(subject: &GrantSubject) -> Self {
        match subject {
            GrantSubject::Claims(required) => Self::Claims {
                required: required.clone(),
            },
            GrantSubject::User(user_id) => Self::User { user_id: *user_id },
        }
    }
}

// ---------------------------------------------------------------------------
// ClaimMappingApplied (replaces GroupMapping*/Role*)
// ---------------------------------------------------------------------------

/// An IdP-group → registry-claim mapping was created or updated by
/// gitops apply.
///
/// Replaces the retired `GroupMappingAdded` / `GroupMappingUpdated`
/// (and, transitively, the `Role*` events — there is no `roles` table
/// in the additive-claims model). `idp_group` is the external IdP group
/// claim value; `claim` is the registry claim name it now resolves to.
/// Both are bare strings because an operator reading the audit log needs
/// to know precisely which group now grants which claim. A create and
/// an in-place retarget both emit `ClaimMappingApplied` — the audit
/// consumer correlates by `(idp_group, claim)`, not by a surrogate id,
/// so a single applied/revoked pair is sufficient (no separate
/// `*Updated`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMappingApplied {
    pub mapping_id: Uuid,
    pub idp_group: String,
    pub claim: String,
}

impl ClaimMappingApplied {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ClaimMappingRevoked
// ---------------------------------------------------------------------------

/// A gitops-managed IdP-group → registry-claim mapping was removed
/// because the desired state no longer declares it.
/// Replaces the retired `GroupMappingRemoved`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMappingRevoked {
    pub mapping_id: Uuid,
    pub idp_group: String,
    pub claim: String,
}

impl ClaimMappingRevoked {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PermissionGrantApplied (renamed from PermissionGrantAdded;
// payload role_id → subject)
// ---------------------------------------------------------------------------

/// A permission-grant row was created or updated by gitops apply
/// (the rename of the earlier `PermissionGrantAdded`).
///
/// The dropped `role_id` is replaced by a sum-typed [`subject`]
/// ([`GrantSubjectRecord::Claims`] for a claim-set grant,
/// [`GrantSubjectRecord::User`] for a direct-user / service-account
/// grant).
///
/// `repository_id == Some(r)` indicates a repo-scoped grant; the event
/// routes to `StreamCategory::Repository(r)`. `repository_id == None`
/// indicates a global grant; the event routes to the single
/// `StreamCategory::Authorization` stream. Both forms appear in the
/// audit trail under the same payload type so a forensic query that
/// wants every grant change does one `read_category(Authorization)`
/// plus a per-repo `read_stream(Repository(r))` per affected repo.
///
/// [`subject`]: PermissionGrantApplied::subject
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionGrantApplied {
    pub grant_id: Uuid,
    pub subject: GrantSubjectRecord,
    pub permission: Permission,
    /// `None` for a global grant; `Some(_)` for a repo-scoped grant.
    pub repository_id: Option<Uuid>,
}

impl PermissionGrantApplied {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PermissionGrantRevoked (payload role_id → subject)
// ---------------------------------------------------------------------------

/// An existing permission-grant row was removed by gitops apply (the
/// desired state no longer declares the grant). The payload carries the
/// same sum-typed [`GrantSubjectRecord`] as
/// [`PermissionGrantApplied`] (`role_id` dropped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionGrantRevoked {
    pub grant_id: Uuid,
    pub subject: GrantSubjectRecord,
    pub permission: Permission,
    /// `None` for a global grant; `Some(_)` for a repo-scoped grant.
    pub repository_id: Option<Uuid>,
}

impl PermissionGrantRevoked {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// RepositoryUpstreamMappingChanged
// ---------------------------------------------------------------------------

/// Discriminator for a [`RepositoryUpstreamMappingChanged`] event.
///
/// Created / Updated / Removed maps directly to the gitops apply
/// plan's create / update / delete buckets. A change with
/// `change == Updated` and identical `previous_*` / `new_*` pairs is
/// possible (the spec digest changed but no observable field did);
/// the audit trail still records the touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpstreamMappingChange {
    Created,
    Updated,
    Removed,
}

/// A `repository_upstream_mappings` row was created, updated, or
/// removed by gitops apply.
///
/// **Why this event matters.** A rotated `secret_ref` is a
/// privilege-changing operation: the upstream pull is now authorised
/// against a different credential. Without this event the rotation
/// lands silently — only the
/// gitops counter ticks; no audit trail records "credential X was
/// swapped for credential Y on date Z".
///
/// **Secret handling — identifier only, never the value.** Both
/// `previous_secret_ref` and `new_secret_ref` carry the
/// [`super::super::ports::secret_port::SecretRef`] **identifier**
/// shaped as `"<source>:<location>"`. The resolved bytes never appear
/// in the payload — that boundary is enforced by a regression test
/// in this module that constructs a ref whose identifier is a known
/// string and asserts the JSONB roundtrip never contains the resolved
/// secret value. `None` indicates the mapping was previously / is now
/// anonymous (no `secret_ref` set).
///
/// **URL fields.** `previous_url` / `new_url` carry the literal
/// `upstream_url` strings. Auditors prefer the full URL over a hash
/// for forensic correlation (cross-checking against an upstream-side
/// access log). `None` is reserved for the Created arm's `previous_url`
/// and the Removed arm's `new_url`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepositoryUpstreamMappingChanged {
    pub mapping_id: Uuid,
    pub repository_id: Uuid,
    pub change: UpstreamMappingChange,
    /// SecretRef identifier (`"<source>:<location>"`) before the
    /// change. `None` when previously anonymous, when the change is
    /// `Created` (no prior state), or when the previous row has no
    /// `secret_ref` set.
    pub previous_secret_ref: Option<String>,
    /// SecretRef identifier (`"<source>:<location>"`) after the
    /// change. `None` when now anonymous or when the change is
    /// `Removed` (no post-state).
    pub new_secret_ref: Option<String>,
    pub previous_url: Option<String>,
    pub new_url: Option<String>,
}

impl RepositoryUpstreamMappingChanged {
    pub fn validate(&self) -> DomainResult<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Task kind allowlist
// ---------------------------------------------------------------------------

/// The admin-task-invoke allowlist — the kinds an operator (or an
/// operator-driven CronJob) may enqueue via the generic admin
/// task-invoke path (`TaskUseCase::enqueue` → `enqueue_task`).
///
/// **Consumers:** `TaskUseCase::enqueue` gates the incoming `kind` string
/// against this set before any I/O; `TaskInvoked::validate` and
/// `TaskFailed::validate` reject any `kind` not in this set. The emitter
/// inventory backing that choice:
///
/// - `TaskInvoked` is emitted only from the admin-invoke path, so it can
///   only ever carry a kind already drawn from this list.
/// - `TaskFailed` is emitted by `TaskDispatcher::record_outcome_for_row`
///   on both of its failure transitions — and the dispatcher **does**
///   run kinds outside this set, so that emit site tests this list and
///   skips the append rather than issuing one `validate` would reject.
///   The two it skips are `scan` (rows minted only by
///   `JobsRepository::enqueue_scan`; failures recorded by the scan's own
///   vocabulary — `ScanCompleted` on a verdict, `ScanIndeterminate` when
///   the attempt budget is spent) and `oci-index-child-ingest` (eager
///   ingest of work the lazy pull path re-derives on the next client
///   request). `verify-event-chain`, the third kind outside this set,
///   has no `TaskHandler` at all — its rows are a liveness breadcrumb
///   written by the `hort-server verify-event-chain` subcommand, so no
///   dispatcher ever closes one out.
///
/// Narrowing on the emit side rather than widening this list is the
/// deliberate direction: `TaskFailed` is the counterpart of
/// `TaskInvoked`, which can only carry an allowlisted kind, so the pair
/// is symmetric by construction. See [`EVENT_TASK_KINDS`] for the
/// superset this repo's SQL CHECK actually accepts.
///
/// This is **not** every `jobs.kind` the SQL CHECK constraint accepts —
/// see [`EVENT_TASK_KINDS`] for that full mirror, and for which migration
/// defines the accepted set.
pub const ADMIN_INVOKABLE_TASK_KINDS: &[&str] = &[
    // NOTE — `"scan"` is deliberately ABSENT, exactly like
    // `verify-event-chain`: it is a valid `jobs.kind` (it stays in the
    // migration's CHECK list) but not an admin-invokable one. A scan row
    // is only well-formed when it carries the four scan-typed columns
    // (`artifact_id`, `repository_id`, `content_hash`, `format`), which
    // ONLY `JobsRepository::enqueue_scan` writes. The generic admin
    // enqueue path (`TaskUseCase::enqueue` → `enqueue_task`) writes none
    // of them, so a bare `"scan"` invoke could only ever produce a row
    // the claim's `decide_kind_fields` must reject — the row should
    // never exist rather than be terminally resolved after the fact.
    // Operator-driven rescans go through
    // `POST /api/v1/artifacts/:id/rescan` (`ManualRescanUseCase`), which
    // uses `enqueue_scan`.
    "cron-rescan-tick",
    "advisory-watch-tick",
    "retention-evaluate",
    "retention-purge",
    "eventstore-archive",
    "staging-sweep",
    "noop",
    // Consumed by `ServiceAccountRotationHandler` in the worker.
    "service-account-rotation",
    // Audit-checkpoint emission — consumed by
    // `EventstoreCheckpointHandler` in the worker (assembles +
    // Ed25519-signs + S3-Object-Lock-anchors the signed
    // checkpoint — the external tamper-evidence anchor for the
    // event log).
    "eventstore-checkpoint",
    // Replay-guard seen-set TTL cleanup — consumed
    // by `ReplaySeenPruneHandler` in the worker (`DELETE FROM
    // jwt_replay_seen WHERE expires_at < now()` — the periodic
    // delete-expired sweep, shipped **default-ENABLED**).
    "replay-seen-prune",
    // Quarantine-by-default release sweep — consumed
    // by `QuarantineReleaseSweepHandler` in the worker. Hands a
    // batch-limited candidate list (artifacts whose computed
    // `quarantine_window_start + effective_duration <= now()`)
    // to `QuarantineUseCase::release_expired`,
    // which enforces the fail-closed release predicate (ADR 0007)
    // per artifact. Non-destructive — the kind carries no
    // authority of its own.
    "quarantine-release-sweep",
    // Seed-import cutover path — consumed by
    // `SeedImportHandler` in the worker. The `hort-server seed-import`
    // subcommand parses an operator-supplied TSV input and enqueues
    // one row of this kind carrying the dependency set in
    // `params.items`. The handler delegates to `SeedImportUseCase` to
    // bulk-register each item with a backdated
    // `quarantine_window_start` anchor (the *time* gate
    // is already elapsed at import; the scan gate still applies). The
    // run summary lands in `result_summary` as
    // `{ total, registered, already_imported, errors }`.
    "seed-import",
    // Prefetch scheduled trigger (see
    // `docs/architecture/explanation/prefetch-pipeline.md`) — consumed by
    // `PrefetchTickHandler` in the worker. The Helm CronJob (default
    // disabled, since prefetch is opt-in per-repo) runs `hort-server
    // enqueue-prefetch-tick` to insert one row of this kind via the
    // runtime DSN; the worker picks it up and dispatches to the
    // handler. The handler walks every repository whose
    // `prefetch_policy.enabled = true` AND
    // `prefetch_policy.triggers.contains(Scheduled)`, and for each
    // *tracked package* (any package with at least one row in the
    // `artifacts` projection for that repo) invokes the
    // `PrefetchUseCase::plan` planner with `trigger = Scheduled`. The
    // kind is **non-destructive** — the planner emits at most an
    // intent (per-version metric ticks); the actual pull-through is
    // the format crate's job and rides the same authorities as a
    // client-driven pull. The run summary lands in `result_summary`
    // as `{ repos_walked, packages_walked, prefetches_planned,
    // skipped_disabled, skipped_no_trigger }`.
    "prefetch-tick",
    // Transitive prefetch cascade — per-version
    // ingest unit — consumed by `PrefetchIngestHandler` in the
    // worker. Enqueued by `PrefetchDependenciesHandler` for each
    // not-already-held `(repo, package, version)` discovered in the
    // walk. The kind exists as a dedicated reservation so the L3
    // dedup partial unique index on `jobs.target_key` (migration 009
    // — `jobs_prefetch_unique`) can scope itself to "an in-flight
    // ingest for THIS coordinate" without conflating with the
    // cascade-driver `prefetch-dependencies` rows. Non-destructive
    // — drives the same pull-through path as a client-driven pull
    // (same PullDedup gate, same scan policy, same
    // quarantine window). Carries low `priority` (= 0 default)
    // so manual/cron tasks drain first.
    "prefetch",
    // Transitive prefetch cascade — driver —
    // consumed by `PrefetchDependenciesHandler` in the worker. Per
    // ingested artifact, reads the manifest via
    // `FormatHandler::extract_dependency_specs`, resolves
    // each declared runtime-dep range via
    // `FormatHandler::resolve_range_max`, and for each
    // not-already-held dependency enqueues a `prefetch` ingest row +
    // a child `prefetch-dependencies` row (bounded by
    // `prefetch_policy.transitive_depth`). The cascade is stateless
    // — a failed walk leaves a terminal row; the next pull of any
    // dependent re-derives the missing subtree from the `artifacts`
    // projection. Dedup is the L3 partial unique on `target_key`
    // (`jobs_prefetch_dependencies_unique`) — concurrent re-walks
    // collapse via `ON CONFLICT (target_key) DO NOTHING`. Low
    // priority for the same reason as `prefetch`.
    "prefetch-dependencies",
    // Terminal `prefetch%` row retention sweep.
    // Consumed by `PrefetchRowRetentionSweepHandler` in
    // the worker. Periodically deletes `kind LIKE 'prefetch%'` rows
    // whose `status IN ('completed', 'failed')` and whose
    // `updated_at < now() - $horizon` (default 7 days). The sweep
    // bounds `jobs`-table growth under cascade load (a closure-warm
    // enqueues thousands of rows; without the sweep the table grows
    // unbounded). Non-destructive at the artifact level — only
    // garbage-collects historical job rows; no artifact / event /
    // scan data is touched. Pairs with the per-table autovacuum
    // tuning on `public.jobs` (migration 009) — the sweep deletes
    // the rows, autovacuum reclaims the page space.
    "prefetch-row-retention-sweep",
    // Terminal `kind='scan'` row retention sweep. Consumed by
    // `ScanRowRetentionSweepHandler` in the worker. Periodically
    // deletes `kind = 'scan'` rows whose `status IN ('completed',
    // 'failed')` and whose `updated_at < now() - $horizon` (default
    // 7 days). Every successful scan — including every periodic
    // rescan — and every stranded-requeue exhaustion failure leaves a
    // terminal row forever without this sweep; it bounds `jobs`-table
    // growth the same way `prefetch-row-retention-sweep` bounds the
    // cascade's growth. **`kind = 'scan'` exactly** — every other
    // `jobs.kind` keeps its newest terminal row as durable state (the
    // `verify-event-chain` liveness checkpoint being the canonical
    // example), so this sweep's scope is deliberately narrower than
    // `kind LIKE 'prefetch%'`. Non-destructive at the artifact level —
    // only garbage-collects historical job rows; the row's absence
    // does not change `select_eligible` (reads `artifacts.last_scan_at`
    // + pending/running job existence, never terminal rows) or
    // `select_stranded` (a deleted terminal `failed` row makes
    // `last_job.status` resolve to `NULL`, which the widened stranded
    // predicate already treats identically to `'failed'`) candidacy.
    "scan-row-retention-sweep",
    // General terminal-`jobs`-row retention sweep. Consumed by
    // `JobsRowRetentionSweepHandler` in the worker. The horizon for every
    // `jobs.kind` the two sweeps above do not reach: deletes rows whose
    // `status IN ('completed', 'failed')` and whose `updated_at < now() -
    // $horizon` (default 7 days) for `kind NOT LIKE 'prefetch%' AND kind
    // NOT IN ('scan', 'oci-index-child-ingest')`. Those exclusions are the
    // textual complement of the two sibling predicates, so exactly one
    // horizon is ever in force per kind — a second sweep over the same
    // rows would silently win whenever its horizon were the shorter.
    // Retains, per kind, the newest `completed` row AND the newest
    // terminal row: both `last_completed_at_by_kind` (the
    // `hort_staging_sweep_overdue` / `hort_event_chain_verify_overdue`
    // gauges) and `last_result_summary_by_kind` (the `prefetch-tick`
    // rotation cursor) filter `status = 'completed'`, so retaining only
    // the newest terminal row would let a `failed` newest row shadow the
    // `completed` row underneath it and report "never ran" for a task
    // that demonstrably ran. Non-destructive at the artifact level —
    // historical job rows only; no artifact / event / scan data is
    // touched, and non-terminal rows (including a row abandoned in
    // `running` by a crashed worker) are never deleted.
    "jobs-row-retention-sweep",
    // The horizon on `public.api_tokens` — the first sweep in this
    // family whose DELETE lands outside `public.jobs`. Consumed by
    // `ApiTokenRetentionSweepHandler` in the worker. Deletes a row whose
    // own `expires_at` is more than `$horizon` (default 90 days) in the
    // past, or whose own `revoked_at` is — per `kind`, for every kind the
    // column admits. Both columns are nullable and a row with **neither**
    // set is a durable identity that never expires: it matches neither
    // disjunct and survives, which is the sweep's whole safety property,
    // because the table it reclaims from is the one that decides who may
    // do what. `api_tokens` had no horizon at all before this kind —
    // nothing in the tree deleted one — while a row accrues per issued
    // credential and the federation branch of `/auth/token-exchange`
    // writes one per workload exchange. It releases no authority and
    // forecloses no decision: the row it deletes could not authenticate
    // anybody for 90 days before it went, and `PatCache` re-checks both
    // marks on every cache hit so no cached entry can outlive its row's
    // eligibility.
    "api-token-retention-sweep",
    // PEP 658 wheel-metadata backfill — consumed by
    // `WheelMetadataBackfillHandler` in the worker. The ingest
    // hook extracts wheel METADATA into CAS + a
    // `kind = "wheel_metadata"` ContentReference row for newly-ingested
    // wheels; wheels ingested before the hook existed have no such
    // row, so the simple-index
    // emits no PEP 658 advertisement for them and pip falls
    // back to whole-wheel download. This task is the operator-opt-in
    // retrofit: it walks PyPI wheel artifacts whose `content_references`
    // row of kind `wheel_metadata` is absent (the inverse of the ingest
    // hook's output), streams each wheel from CAS, invokes
    // `FormatHandler::extract_wheel_metadata_bytes`, and on `Some(bytes)`
    // persists the bytes to CAS + inserts the ContentReference row. Non-
    // destructive — no artifact / event mutation; only derived-projection
    // rows are added. Operators run it once per deployment after upgrade;
    // the Helm CronJob ships default-disabled (no urgency to retrofit —
    // pip's fallback is correct, just slower). A single invocation walks
    // its full candidate set via an in-run keyset cursor (paged at
    // `batch_size`) rather than one page per invocation, so a run of
    // permanently-unprocessable wheels ahead of a valid one cannot strand
    // it; a structural skip (corrupt ZIP, no METADATA member, oversized
    // METADATA) additionally writes a durable `wheel_metadata_skipped`
    // marker so it leaves candidacy for good, while a transient skip
    // (CAS/DB error) writes no marker and is retried on the next
    // invocation. Params: `{"batch_size": <int>}` (default 100, capped at
    // 1000 per page — bounds page size, not total run work) and
    // `{"ignore_skip_markers": <bool>}` (default false; `true`
    // re-surfaces previously-marked wheels). Run summary in
    // `result_summary`: `{ artifacts_walked, metadata_extracted,
    // skipped_structural, skipped_transient }`.
    "wheel-metadata-backfill",
    // Sigstore/cosign provenance verification (ADR 0027) — consumed
    // by `ProvenanceVerifyHandler` in the worker. Enqueued by the ingest
    // path (`IngestUseCase`) carrying `params.artifact_id`, **only when**
    // the resolved `ScanPolicy.provenance_mode != Off` AND some registered
    // `ProvenancePort` `applies_to(format)` (non-OCI ingests
    // under the Tier-1 cosign-only set are zero-overhead; no row for a
    // format no verifier can act on). The handler delegates to
    // `ProvenanceOrchestrationUseCase`, which fetches the attestation
    // bundles off the OCI Referrers surface, streams the CAS preimage,
    // dispatches the cosign verifier, and threads the folded verdict
    // through `Artifact::complete_provenance`. **Non-destructive** — it
    // records a `ProvenanceVerified` / `ProvenanceRejected` verdict or a
    // `ProvenanceHeld` reason transition
    // (each subject to the fail-closed release gate — ADR 0007); it never
    // deletes or releases
    // an artifact on its own. Run summary in `result_summary`:
    // `{ "result": "verified" | "rejected:<reason>" |
    // "no_attestation" | "skipped:off" | "skipped:no_verifier" }`.
    "provenance-verify",
    // Scanner-worker registry housekeeping — consumed by
    // `ScannerRegistryPruneHandler` in the worker. Periodically deletes
    // `scanner_registry` rows whose `last_heartbeat < now() - $horizon`
    // (default 7 days): pod churn (rollouts, HPA scaling) leaves a row per
    // retired `worker_id` that never heartbeats again, so without this the
    // worker-coordination table grows without bound. **Non-destructive** —
    // a live worker heartbeats every 60 s so it is never deleted; only
    // long-dead rows are GC'd, and a worker that comes back simply
    // re-registers. Mirrors `prefetch-row-retention-sweep` (the other
    // table-growth sweep). Run summary: `{ "deleted_rows": <n> }`.
    "scanner-registry-prune",
    // Async scan-policy re-evaluation pass (ADR 0041 Item 3) — consumed
    // by `PolicyReEvaluationHandler` in the worker. Enqueued by
    // `PolicyUseCase` whenever a gate-affecting scan-policy mutation
    // occurs (`update_policy` gate fields, `add_exclusion`,
    // `remove_exclusion`, `reactivate_policy`); a multi-field
    // `update_policy` coalesces to ONE enqueue, not one per
    // `PolicyUpdated` event. Also invoked by an operator through
    // `POST /api/v1/admin/tasks/policy-reevaluation`, which enqueues a pass
    // with no policy change behind it — the instrument for recovering a
    // pass that was lost, since re-applying an unchanged policy enqueues
    // nothing. Params carry the `policy_id` + the driving
    // `ReEvaluationTrigger`; the route stamps `OperatorRequestedPass`
    // server-side, and the pass appends under the invoking operator
    // (`Actor::Api` from the row's `actor_id`) rather than the system
    // actor a mutation-driven pass uses. The handler delegates to
    // `PolicyUseCase::run_policy_re_evaluation_pass`, which re-derives
    // every in-scope artifact's verdict from its **stored findings**
    // under the bumped policy and transitions in both directions
    // (loosen → release / re-quarantine; tighten → re-hold). **Non-
    // destructive** — it re-runs the same fail-closed release gate over
    // the artifact's own stored evidence (ADR 0007 preserved); it
    // carries no release authority of its own, mints no new authority,
    // and is NOT in `DESTRUCTIVE_TASK_KINDS` (ADR 0028). It carries no
    // per-UTC-day idempotency key, because the pass is verdict-idempotent:
    // run again after a pass has finished, over the same stored evidence
    // and policy at the same `now`, it reaches the same verdicts and
    // appends nothing (a later `now` can still move what exclusion expiry
    // or the observation window moved). It is not single-flighted either,
    // and the version check is no substitute for that. Each commit
    // carries the event version its own pairing read, so an append that
    // reached the stream after the pairing fails it; the pass then
    // re-reads the row once and judges it a second time unless the row
    // has left the population. That check does not reach a transition
    // committed between the page read and the pairing — it is inside the
    // version the pairing reads — so it does not show two passes racing
    // over one population to be safe. Run summary
    // (`WalkedPass::result_summary`, the same names as the log line
    // that ends the pass): `{ policy_id, trigger, policy_absent,
    // population, released, re_held, unchanged, not_judged, skipped,
    // superseded, undecidable, loosen_population, reset_released,
    // reset_quarantined, still_rejected, held_cross_axis,
    // tighten_population, tighten_unchanged, summary_fallback_re_held,
    // summary_fallback_unreadable, summary_fallback_truncated,
    // summary_fallback_artifacts, summary_fallback_reasons }` —
    // `population` counts judged row outcomes and equals
    // `released + re_held + unchanged + not_judged`, and `not_judged` is
    // `skipped + superseded + undecidable`. The tighten walk passes over
    // an artifact the same pass's loosen walk released or re-quarantined,
    // so such an artifact is counted once. `summary_fallback_re_held` is
    // the subset of `re_held` decided on the scan's recorded severity
    // counts because its findings could not be used
    // (`summary_fallback_unreadable + summary_fallback_truncated`), with
    // the first affected ids and their cause in
    // `summary_fallback_artifacts` and a reason per cause in
    // `summary_fallback_reasons`. A pass that could not reach its
    // whole population (a failed pre-flight or page read) or still owes a
    // verdict to a `skipped` artifact writes no summary: it fails
    // retryably, with the counts and the first skipped artifact ids in the
    // job's `last_error`.
    "policy-reevaluation",
    // OCI membership-edge backfill — consumed by
    // `OciMembershipEdgeBackfillHandler` in the worker. One-shot retrofit
    // for OCI single-image manifest rows minted before the write path
    // registered `content_references` membership edges on every manifest
    // PUT/pull-through; a row with no `oci_config`/`oci_layer` edges gives
    // its config/layer blobs no GC keepalive. Walks
    // `artifacts.path LIKE 'manifests/%'` rows (image-typed only —
    // an index is excluded via its stored media type) with no
    // `content_references` row of kind `oci_config`; per row: stream the
    // manifest from CAS, re-derive its blob set via
    // `FormatHandler::extract_oci_manifest_blob_refs`, insert the missing
    // edges (layers first, config last — see the handler's module doc for
    // why the ordering matters for resumability). Non-destructive — only
    // derived-projection rows are added. **No CronJob**: unlike
    // `wheel-metadata-backfill`, this repairs a defect the ingest path can
    // no longer produce, so a recurring schedule would be permanent
    // scaffolding; operators invoke it once via the admin-tasks route.
    // Mirrors `wheel-metadata-backfill`'s in-run keyset advance (a run
    // walks its full candidate set across pages of `batch_size`, cursor
    // advancing regardless of outcome) and durable structural-skip marker
    // (`oci_membership_skipped`, excluded from candidacy unless the
    // operator sets `ignore_skip_markers: true`) — see that task's doc
    // comment above for the shared rationale. Params:
    // `{"batch_size": <int>}` (default 100, capped at 1000 per page) and
    // `{"ignore_skip_markers": <bool>}` (default false). Run summary in
    // `result_summary`: `{ rows_scanned, rows_repaired, edges_written,
    // skipped_structural, skipped_transient }`.
    "oci-membership-edge-backfill",
];

/// The [`ADMIN_INVOKABLE_TASK_KINDS`] members an invocation **executes on
/// the receiving server replica**, inside the request, instead of
/// queueing a `jobs` row for a worker to claim.
///
/// A kind belongs here when the state it acts on is local to the server
/// process that serves the protocol, so a worker process — a different
/// pod with a different filesystem — cannot see it at all:
///
/// - `staging-sweep` reclaims stateful-upload staging bytes. Those live
///   on the writing replica's own staging directory (a per-pod volume),
///   so a sweep anywhere else lists a directory nobody writes and
///   reports, punctually, that there is nothing to do.
///
/// Both directions are enforced from this one set: the admin invoke
/// handler runs a member in-process (`TaskUseCase::run_in_process`) and
/// `TaskUseCase::enqueue` refuses one, because a queued row of such a
/// kind is a row no worker will ever claim.
pub const IN_PROCESS_TASK_KINDS: &[&str] = &["staging-sweep"];

/// Whether an invocation of task `kind` executes in the receiving server
/// process rather than as a queued worker job. See
/// [`IN_PROCESS_TASK_KINDS`]. Pure, zero-I/O, total.
#[must_use]
pub fn task_kind_runs_in_process(kind: &str) -> bool {
    IN_PROCESS_TASK_KINDS.contains(&kind)
}

/// The full `jobs.kind` vocabulary — an exact mirror, in the same order,
/// of the `kind IN (…)` SQL CHECK list **in force**: the one defined by
/// the newest migration that defines it (a database applies the whole
/// chain, so a later redefinition, not `009_scan_jobs_and_findings.sql`'s
/// inline list, is what it ends up enforcing). Widening the set means
/// appending a new numbered migration that redefines `jobs_kind_check`
/// over the full list — an applied migration can never be edited in place
/// (`sqlx::migrate!` rejects the changed checksum).
///
/// **Two consumers, both structural guards over the whole vocabulary:**
///
/// - the DB-free lock-step guard
///   (`crates/hort-adapters-postgres/tests/task_kind_check_lockstep_guard.rs`)
///   that token-scans that migration's `kind IN (…)` list and asserts it
///   equals this constant exactly;
/// - the abandoned-lease requeue-policy exhaustiveness guard in
///   `hort_domain::ports::jobs_repository`, which asserts every kind here
///   is classified by exactly one of `REQUEUE_ON_LEASE_EXPIRY_KINDS` /
///   `NO_REQUEUE_ON_LEASE_EXPIRY_KINDS`, so a new kind cannot silently
///   inherit either behaviour.
///
/// No *runtime* path reads this constant —
/// `TaskInvoked::validate` / `TaskFailed::validate` deliberately stay on
/// the narrower [`ADMIN_INVOKABLE_TASK_KINDS`]. The `TaskFailed` emit
/// site (`TaskDispatcher::record_outcome_for_row`) can reach a kind in
/// this wider set and narrows itself instead, skipping the append for
/// the three kinds below rather than having the event admit them — see
/// that constant's doc for the per-kind reasons.
///
/// This set is exactly [`ADMIN_INVOKABLE_TASK_KINDS`] plus the three
/// DB-CHECK-only kinds that are valid `jobs.kind` values but never
/// admin-invokable:
/// - `"scan"` — only `JobsRepository::enqueue_scan` writes this kind,
///   supplying the scan-typed columns the admin generic-enqueue path
///   never does.
/// - `"verify-event-chain"` — a liveness breadcrumb written directly by
///   the `hort-server verify-event-chain` CLI subcommand, not by a
///   worker-dispatched `TaskHandler`.
/// - `"oci-index-child-ingest"` — eager ingest of ONE child manifest an OCI
///   image index declares, consumed by `OciIndexChildIngestHandler` in the
///   worker. One row per `manifests[].digest`: resolve the repository + its
///   catch-all upstream mapping, short-circuit when the target repository
///   already holds the content hash, fetch the child by digest, verify the
///   upstream-declared digest against the requested one, ingest through
///   `IngestUseCase::ingest_verified`, re-derive the child's own
///   `oci_config`/`oci_layer` membership edges, and — when the child is itself
///   an index — register its `oci_index_member` rows and enqueue one row of
///   this same kind per grandchild (recursion falls out of the handler
///   enqueueing its own kind; no depth knob, and the domain's per-index child
///   cap bounds each level). Handler-enqueued only — the index ingest path
///   mints the first generation and the handler mints each nested one, so
///   there is no operator-invoke surface to gate. Dedup is the
///   `jobs_idempotency_key_uq` partial unique index over the composed
///   `oci-index-child-ingest:{repository_id}:{child_digest}` key. **Shortens
///   no quarantine window** — ADR 0054 derives the anchor from
///   `ArtifactRepository::first_seen_for_checksum`, so an eagerly-ingested
///   child receives exactly the anchor a later lazy pull would have given it;
///   ADR 0043 D4 and the ADR 0007 release predicate are untouched (every child
///   still needs its own window AND its own scan verdict). Non-destructive: it
///   only mints artifacts the lazy pull path would have minted anyway. Params:
///   `{"repository_id": <uuid>, "upstream_name": <string>, "child_digest":
///   "sha256:…"}` — the child's media type is deliberately NOT a param, so a
///   stale row cannot disagree with what upstream serves. Run summary:
///   `{ repository_id, upstream_name, child_digest, outcome, is_index,
///   membership_edges_written, grandchildren_enqueued, grandchildren_deduped,
///   grandchildren_failed }`, `outcome` ∈ `ingested` / `already_present` /
///   `repository_missing` / `upstream_mapping_missing` / `upstream_not_found`
///   / `hard_failure`.
pub const EVENT_TASK_KINDS: &[&str] = &[
    "scan",
    "cron-rescan-tick",
    "advisory-watch-tick",
    "retention-evaluate",
    "retention-purge",
    "eventstore-archive",
    "staging-sweep",
    "noop",
    "service-account-rotation",
    "eventstore-checkpoint",
    "replay-seen-prune",
    "quarantine-release-sweep",
    "seed-import",
    "prefetch-tick",
    "prefetch",
    "prefetch-dependencies",
    "prefetch-row-retention-sweep",
    "scan-row-retention-sweep",
    "jobs-row-retention-sweep",
    "api-token-retention-sweep",
    "wheel-metadata-backfill",
    "provenance-verify",
    "scanner-registry-prune",
    "verify-event-chain",
    "policy-reevaluation",
    "oci-membership-edge-backfill",
    "oci-index-child-ingest",
];

// ---------------------------------------------------------------------------
// Destructive task-kind tier (ADR 0028)
// ---------------------------------------------------------------------------

/// The task kinds whose invocation is **irreversible** and therefore
/// requires strictly more authority than an ordinary kind.
///
/// **Rationale-reversal breadcrumb (recorded, not silent).** The
/// admin-task framework's original rationale — "task kinds are not
/// security-tier-distinct; one coarse `Permission::AdminTaskInvoke`
/// gates every kind" — was written before `retention-purge` (permanent
/// artifact deletion), `eventstore-archive` (audit-stream
/// truncation/archive), and `retention-evaluate` (drives the two above)
/// existed. A subsequent security audit reversed that rationale: the
/// destructive trio is security-tier-distinct from `noop`/`scan`/etc.
/// The reversal is recorded here (the place the next deferred-items
/// sweep finds it) as a decision, not silence. The set is **closed at
/// exactly these three**; adding a fourth is a scope-creep regression
/// and must be treated as re-opening the audit finding.
///
/// **The three do not share one authority**, so the set is declared as
/// the two authority groups below and this const is their union — the
/// shape every existing consumer of "is this kind in the destructive
/// tier?" already reads. `destructive_kinds_are_exactly_the_two_authority_groups`
/// pins the union against them, so a kind cannot join the tier without
/// being given an authority.
///
/// Membership is per **kind** and is the coarse tier: it says a kind can
/// destroy, not that a given call will. Whether a particular invocation
/// needs a destructive authority at all and takes the durable
/// per-UTC-day idempotency layer (ADR 0028) is
/// [`task_invocation_destructive_authority`], which refines this set by the
/// call's own params — `retention-evaluate` in `dry_run` mode is a
/// member here and does neither.
pub const DESTRUCTIVE_TASK_KINDS: &[&str] = &[
    "retention-evaluate",
    "retention-purge",
    "eventstore-archive",
];

/// The [`DESTRUCTIVE_TASK_KINDS`] members that destroy **artifact
/// content** — the bytes and the registry's record of the version.
///
/// Their removal leaves a record behind by design: `ArtifactPurged`
/// stays on the stream. `retention-evaluate` is here because its execute
/// mode appends the `ArtifactExpired` the purge then acts on.
/// Authority: [`Permission::DestroyContent`].
pub const DESTROY_CONTENT_TASK_KINDS: &[&str] = &["retention-evaluate", "retention-purge"];

/// The [`DESTRUCTIVE_TASK_KINDS`] members that destroy **the record of
/// what happened** — authentication audit, download audit, token use.
///
/// Nothing reconstructs a sealed and archived audit stream, which is why
/// this is a separate authority: an identity trusted to reclaim storage
/// is not thereby trusted to cut audit history.
/// Authority: [`Permission::DestroyRecord`].
pub const DESTROY_RECORD_TASK_KINDS: &[&str] = &["eventstore-archive"];

/// The destructive authority a task `kind` needs — the object it
/// destroys, not the purpose it serves — or `None` when the kind
/// destroys nothing.
///
/// This is the single definition of both halves of the coarse tier:
/// [`task_kind_is_destructive`] is "this returned `Some`", so a kind
/// cannot be in the tier without naming an authority and cannot name one
/// without being in the tier. Pure, zero-I/O, total over every `&str`.
#[must_use]
pub fn destructive_task_kind_authority(kind: &str) -> Option<Permission> {
    if DESTROY_CONTENT_TASK_KINDS.contains(&kind) {
        Some(Permission::DestroyContent)
    } else if DESTROY_RECORD_TASK_KINDS.contains(&kind) {
        Some(Permission::DestroyRecord)
    } else {
        None
    }
}

/// Classify a task `kind` string as destructive (irreversible —
/// requires one of the two destructive `Permission`s in addition to
/// `Permission::AdminTaskInvoke`) versus ordinary (the existing
/// `AdminTaskInvoke`-only gate, zero behaviour change).
///
/// Pure, zero-I/O, total: an unknown / empty `kind` is **not**
/// destructive (it is rejected upstream by the `ADMIN_INVOKABLE_TASK_KINDS`
/// allowlist; the classifier must never over-claim authority for an
/// input it does not recognise — fail-safe-by-construction).
#[must_use]
pub fn task_kind_is_destructive(kind: &str) -> bool {
    destructive_task_kind_authority(kind).is_some()
}

/// The one [`DESTRUCTIVE_TASK_KINDS`] kind whose params carry an
/// invocation mode, so that two invocations of it can differ in whether
/// they destroy anything.
pub const RETENTION_EVALUATE_TASK_KIND: &str = "retention-evaluate";

/// Read the [`RetentionEvaluationMode`] out of a
/// [`RETENTION_EVALUATE_TASK_KIND`] invocation's params.
///
/// The sole owner of the wire convention: the mode lives at `"mode"`, and
/// an absent (or non-string) `mode` is [`RetentionEvaluationMode::Execute`]
/// — the shipped CronJob posts `{}` and must keep executing. Spelling that
/// default a second time somewhere else is how two readers of the same
/// params come to disagree about what an invocation does.
///
/// Pure, zero-I/O. Errors with [`DomainError::Validation`] for a `mode`
/// string outside the closed [`RetentionEvaluationMode`] vocabulary; the
/// evaluator has no defined behaviour for one, and guessing would either
/// under- or over-claim authority.
pub fn retention_evaluate_mode(
    params: &serde_json::Value,
) -> DomainResult<RetentionEvaluationMode> {
    let raw = params
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(RetentionEvaluationMode::Execute.as_str());
    RetentionEvaluationMode::from_str(raw)
        .map_err(|message| DomainError::Validation(message.to_owned()))
}

/// Classify a single **invocation** — a `kind` together with the params
/// it was invoked with — as destructive, and name the authority it needs.
///
/// `Ok(None)` is "this call destroys nothing"; `Ok(Some(permission))` is
/// "this call destroys, and that is the authority it needs in addition
/// to `Permission::AdminTaskInvoke`" —
/// [`Permission::DestroyContent`] for the artifact-content kinds
/// (`retention-purge`, `retention-evaluate` in execute mode) and
/// [`Permission::DestroyRecord`] for `eventstore-archive`, which removes
/// the record of what happened rather than the thing itself (see
/// [`DESTRUCTIVE_TASK_KINDS`]).
///
/// This is the finer of the two destructive classifiers, and the two are
/// not interchangeable:
///
/// - [`task_kind_is_destructive`] answers "is this kind *ever*
///   destructive?". That is the right question for audit routing — a dry
///   run's `TaskInvoked` still belongs on the never-deleted
///   destructive-kind audit stream — and the wrong question for anything
///   that must act on what *this* call will actually do.
/// - This function answers "will this call destroy anything, and under
///   whose authority?". [`RETENTION_EVALUATE_TASK_KIND`] is where the two
///   diverge: its `dry_run` mode runs the same selection and predicates
///   and appends nothing.
///
/// **Whether and which are one answer, deliberately.** Three consumers
/// read it, and they must never disagree, because together they decide
/// the authority an invocation needs and the single-flight claim it
/// takes:
///
/// 1. The destructive-authority gate in the admin-task authorization
///    path — a destructive invocation needs strictly more authority than
///    an ordinary one, and *which* more depends on what it destroys.
/// 2. The execution-time re-authorization of a queued row, which
///    re-checks that same authority against the live grant set before a
///    handler runs.
/// 3. The durable per-UTC-day idempotency key (ADR 0028) the invoke
///    handler derives — a *destructive* sweep must not re-fire after a
///    controller restart. An observation has no such hazard, and denying
///    a repeat of one would make "look again" impossible, which is the
///    one thing a preview has to support.
///
/// A consumer that asks the per-kind question instead grants a dry run a
/// single-flight claim it has no reason to hold, so the second dry run of
/// a UTC day is deduplicated back to the first and silently reports a
/// stale observation as a fresh one. A *second function* answering "which
/// authority" beside this one answering "whether" re-opens the same gap
/// one level up, which is why both answers are this return value.
///
/// Pure, zero-I/O, total for every `kind`: an unrecognised kind is not
/// destructive (fail-safe, matching [`task_kind_is_destructive`] — the
/// `ADMIN_INVOKABLE_TASK_KINDS` allowlist rejects it upstream). A kind
/// that *is* in [`DESTRUCTIVE_TASK_KINDS`] with no authority arm below is
/// an [`DomainError::Invariant`] rather than `Ok(None)`: both call sites
/// treat the error as a refusal, so a fourth kind added to the set
/// without deciding what it destroys cannot run unauthorized.
pub fn task_invocation_destructive_authority(
    kind: &str,
    params: &serde_json::Value,
) -> DomainResult<Option<Permission>> {
    // Which authority — the object destroyed, read from the one place
    // that pairs a kind with it. A kind outside both groups destroys
    // nothing, which is the same fail-safe answer
    // `task_kind_is_destructive` gives for an unrecognised input.
    let Some(authority) = destructive_task_kind_authority(kind) else {
        return Ok(None);
    };
    if kind != RETENTION_EVALUATE_TASK_KIND {
        return Ok(Some(authority));
    }
    Ok(retention_evaluate_mode(params)?
        .is_destructive()
        .then_some(authority))
}

/// The key a [`RETENTION_EVALUATE_TASK_KIND`] invocation spells its
/// repository scope at — the whole wire convention for the scope, in one
/// place.
pub const RETENTION_EVALUATE_REPOSITORY_SCOPE_KEY: &str = "repository_id";

/// The repository an invocation is confined to, or `None` for an
/// instance-wide one — the **single resolution** both the authorization
/// of an invocation and the confinement of the run it becomes read.
///
/// # Why this is one function and not three readings
///
/// The scope decides two things in two different processes: which
/// repository the destructive-authority gate asks about
/// (`TaskUseCase::authorize_kind` at the `POST`, and
/// `DestructiveTaskReauthorizer::authorize_execution` again before the
/// queued row runs), and which artifact rows the handler evaluates. A
/// run that authorizes against one repository and then evaluates another
/// is the one hole scoping could open, so there is exactly one reader of
/// the convention and all four consumers call it with the `kind` and the
/// params they have in hand. The scope travels **in the params** for the
/// same reason: the params are the only thing the `POST` and the worker
/// both see, so both checks see one scope by construction.
///
/// # Why an id rather than a key
///
/// A grant's scope is `PermissionGrant.repository_id`, and the evaluator
/// takes an `Option<Uuid>`, so an id is what the gate compares — nothing
/// stands between the operator's declaration and the question asked
/// about it. Two consequences follow, and the second is the decisive
/// one:
///
/// - Both gates are synchronous and zero-I/O. Resolving a
///   `repositories.key` would put a database read inside the
///   authorization decision, in two layers, one of which
///   (`hort-domain`) may not have one at all.
/// - `repositories.key` is a *mutable, re-usable* operator handle: drop
///   a repository and declare another under the same key and the
///   key → id mapping has changed. The two authority checks happen
///   minutes or hours apart, so a key could legitimately resolve to two
///   different ids across them — a job authorized for one repository
///   re-authorized against another, which is the failure this design
///   has to make impossible rather than test for. An id resolves to
///   itself.
///
/// The operator-facing key is recoverable at the edges, where a lookup
/// is free: `hort-cli admin repository list` prints both, and a dry
/// run's `preview.groups` already name `repository_id` beside
/// `repository_key`.
///
/// # Scoping is per kind, and that is load-bearing
///
/// Only [`RETENTION_EVALUATE_TASK_KIND`] can confine a run, so every
/// other `kind` answers `Ok(None)` whatever its params say.
/// `retention-purge` and `eventstore-archive` take permissive
/// pass-through params and sweep the whole instance by construction; if
/// this function read the key for them, a `repository_id` in such a body
/// would narrow the *question the gate asks* while the run stayed
/// instance-wide — a repository-scoped grant authorizing an
/// instance-wide purge. The dispatch below is what makes that
/// unreachable rather than merely unintended.
///
/// # Reading the value
///
/// Absent, or JSON `null`, is `None`: an invocation that names no
/// repository is instance-wide and behaves exactly as it did before the
/// scope existed, which is what the shipped CronJob's `{}` body relies
/// on. A string that parses as a UUID is that repository. **Anything
/// else is an error** — a non-string, or a string that is not a UUID.
/// Falling back to `None` there would widen an operator's narrow request
/// into the broadest possible one, which is the opposite of the
/// direction a destructive gate may guess in.
///
/// An id that parses but names no repository is deliberately *not* an
/// error here, because answering that needs I/O the gate does not have —
/// and it does not need to be one: the gate then asks about that id, so
/// only an unscoped grant (or a grant on that exact id) authorizes it,
/// and the run evaluates no rows. Unresolvable-as-written widens; naming
/// an absent repository narrows.
///
/// Pure, zero-I/O, total over every `kind`.
pub fn task_invocation_repository_scope(
    kind: &str,
    params: &serde_json::Value,
) -> DomainResult<Option<Uuid>> {
    if kind != RETENTION_EVALUATE_TASK_KIND {
        return Ok(None);
    }
    let raw = match params.get(RETENTION_EVALUATE_REPOSITORY_SCOPE_KEY) {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(value) => value,
    };
    let Some(text) = raw.as_str() else {
        return Err(DomainError::Validation(format!(
            "{RETENTION_EVALUATE_REPOSITORY_SCOPE_KEY} must be a repository UUID string, got \
             {raw}"
        )));
    };
    Uuid::parse_str(text).map(Some).map_err(|err| {
        DomainError::Validation(format!(
            "{RETENTION_EVALUATE_REPOSITORY_SCOPE_KEY} {text:?} is not a repository UUID: {err}"
        ))
    })
}

/// How a [`task_invocation_repository_scope`] answer reads in a refusal
/// or a log line.
///
/// The destructive authority is checked twice — once with a caller to
/// answer with a `403`, once with only the row and the log — and an
/// operator correlating the two has to see the same scope phrased the
/// same way. Two sites spelling it for themselves is how "this needed a
/// global grant" and "this needed a grant on repository X" come to read
/// as unrelated failures.
#[must_use]
pub fn describe_repository_scope(repository_id: Option<Uuid>) -> String {
    match repository_id {
        Some(repository_id) => format!("scoped to repository {repository_id}"),
        None => "instance-wide (a repository-less grant)".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// TaskInvoked (admin-endpoint audit)
// ---------------------------------------------------------------------------

/// An admin-task enqueue was accepted by `TaskUseCase::enqueue`.
///
/// Emitted on [`StreamCategory::Authorization`](super::super::events::StreamCategory::Authorization)
/// as part of the admin-endpoint audit-coverage rule —
/// every admin action that mutates system state must produce an immutable
/// audit-trail event.
///
/// **`params_digest`** is the lowercase-hex BLAKE3-256 hash of the
/// canonical JSON serialisation of the task's `params` object. The full
/// params are NOT stored in the event (they may contain operator-sensitive
/// values); the digest is sufficient for forensic correlation against the
/// `jobs` row. The 64-hex-char invariant mirrors BLAKE3-256's 32-byte
/// output.
///
/// **No actor in payload.** The actor is carried on `EventToAppend.actor`
/// per the existing authz-events convention.
///
/// **`duplicate_of`** (ADR 0028):
/// `Some(existing_job_id)` when this `TaskInvoked` was emitted on the
/// `EnqueueOutcome::Duplicate` branch (the DB partial-unique-index dedup
/// hit fired). `None` on the common `Enqueued` branch. The wire form
/// carries `#[serde(default)]` so the event-store JSONB deserialise path
/// reads `None` for events appended **before** the field existed —
/// dropping the default would break replay/read of every older
/// `TaskInvoked` row. `task_job_id` continues to identify the row that
/// was *logically* enqueued (the existing one on the Duplicate branch);
/// `duplicate_of` is the flag reviewers grep for when reconstructing
/// dedup decisions from the audit stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskInvoked {
    /// `jobs.id` of the newly-inserted row.
    pub task_job_id: Uuid,
    /// One of a v1 kind literal (see `ADMIN_INVOKABLE_TASK_KINDS`).
    pub kind: String,
    /// Lowercase-hex BLAKE3-256 hash of `serde_json::to_vec(&params)`.
    /// 64 hex chars (32 bytes).
    pub params_digest: String,
    /// `Some(existing_job_id)` if this enqueue was deduped against an
    /// existing row by the `jobs_idempotency_key_uq` partial-unique
    /// index (the DB-layer dedup hit — ADR 0028).
    /// `None` for a fresh enqueue.
    ///
    /// Carries `#[serde(default)]` so older audit rows that
    /// lack the field deserialise cleanly
    /// (load-bearing for event-store JSONB replay).
    #[serde(default)]
    pub duplicate_of: Option<Uuid>,
}

impl TaskInvoked {
    /// Compute the BLAKE3-256 digest of `params` in the canonical form
    /// expected by the `params_digest` field. Callers use this helper
    /// to populate the field rather than re-implementing the hash.
    pub fn compute_params_digest(params: &serde_json::Value) -> String {
        let bytes = serde_json::to_vec(params).unwrap_or_default();
        let hash = blake3::hash(&bytes);
        hash.to_hex().to_string()
    }

    /// Validate the payload.
    ///
    /// - `kind` must be one of a v1 literal.
    /// - `params_digest` must be a 64-character lowercase hex string.
    pub fn validate(&self) -> DomainResult<()> {
        if !ADMIN_INVOKABLE_TASK_KINDS.contains(&self.kind.as_str()) {
            return Err(DomainError::Validation(format!(
                "TaskInvoked: unknown task kind {:?}; expected one of {:?}",
                self.kind, ADMIN_INVOKABLE_TASK_KINDS
            )));
        }
        validate_params_digest(&self.params_digest)
    }
}

// ---------------------------------------------------------------------------
// TaskFailed (admin-endpoint audit)
// ---------------------------------------------------------------------------

/// An admin-task failed.
///
/// **Stream** — the same kind-routed audit stream the task's
/// `TaskInvoked` landed on, resolved by
/// `TaskUseCase::task_audit_stream`: a destructive kind goes to
/// `StreamId::eventstore_retention()` (the never-deleted
/// [`StreamCategory::Admin`](super::super::events::StreamCategory::Admin)
/// audit-meta stream), every other kind to
/// [`StreamCategory::Authorization`](super::super::events::StreamCategory::Authorization).
/// The two records of one run have to be readable as one trail, and an
/// `eventstore-archive` must not be able to truncate the record of its
/// own failure.
///
/// **Emission sources:**
///
/// 1. *Compensating-delete path in `TaskUseCase::enqueue`* — if the
///    `jobs` INSERT succeeds but the `TaskInvoked` event-store append
///    fails, and the compensating `delete_job` does not roll the row back,
///    the system is in a temporarily inconsistent state. No
///    `TaskFailed` is actually emitted on this path (the event store is
///    unavailable); `tracing::error!` is written instead and the caller
///    returns an error. An orphaned row is a row with no corresponding
///    `TaskInvoked` event on the authorization stream, and it can be in
///    **either** of two states — both have to be searched:
///    - `status='pending'` — the compensating delete itself failed
///      (infrastructure error). The row is unclaimed; it idles until a
///      worker picks it up, and purging it undoes the enqueue.
///    - `status='running'` (or already terminal) — a worker claimed the
///      row before the compensating delete reached it, so the delete
///      matched nothing and reported
///      [`CompensatingDelete`](super::super::ports::jobs_repository::CompensatingDelete)
///      `::NoLongerPending`. The task is executing, or has executed,
///      with no audit event:
///      purging the row does not undo what it did, and the execution has
///      to be reconciled from the task's own side effects.
///
/// 2. *Worker failure paths* — `TaskDispatcher::record_outcome_for_row`
///    appends this event for each of the two row transitions a failure
///    can produce, and `final_attempt` is which one it was: `false`
///    from the `reschedule` path (the row goes back to `pending` with
///    attempt budget left), `true` from `mark_failed` (terminal, either
///    by the handler's own `retry: false` verdict or because the budget
///    is spent). Two conditions narrow it, both deliberate:
///    - *the row write must have landed.* The fenced write is
///      `AND attempts = $2`; a refusal means a later execution owns the
///      row, and an audit record about a row this execution no longer
///      owns is a false record.
///    - *the kind must be in [`ADMIN_INVOKABLE_TASK_KINDS`]*, which
///      `validate` below requires. The dispatcher also runs kinds no
///      operator can invoke (`scan`, `oci-index-child-ingest`) and
///      skips the append for those rather than issuing a write the
///      event store would reject — see that constant's doc.
///
///    The append happens after the row write and never changes it: the
///    `jobs` row is the operational record, this is the audit record,
///    and an event-store failure is logged and nothing else.
///
/// Only infrastructure failures after the RBAC check produce this event —
/// RBAC denial is logged at `info!` and returns `AppError::Forbidden`
/// without appending any event (the denial itself IS the audit fact, visible
/// in the RBAC evaluator metrics).
///
/// **`reason`** is capped at 4,096 bytes to match
/// [`REASON_MAX_BYTES`](super::super::ports::task_handler::REASON_MAX_BYTES),
/// the cap the dispatcher applies before writing the same text to
/// `jobs.last_error`. That column is uncapped `text`, so the two caps
/// are the whole bound on either payload; they are one number so the
/// event and the row cannot disagree about what was truncated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskFailed {
    /// `jobs.id` of the failed row.
    pub task_job_id: Uuid,
    /// One of a v1 kind literal (see `ADMIN_INVOKABLE_TASK_KINDS`).
    pub kind: String,
    /// Human-readable failure description. ≤ 4,096 bytes.
    pub reason: String,
    /// `true` when the worker will not attempt this job again (terminal
    /// failure); `false` when the job will be retried on the next claim
    /// cycle. Always `false` for failures emitted before the worker
    /// terminal-failure path shipped.
    pub final_attempt: bool,
}

impl TaskFailed {
    /// Validate the payload.
    ///
    /// - `kind` must be one of a v1 literal.
    /// - `reason` must be ≤ 4,096 bytes.
    /// - `final_attempt` is a boolean — no range validation required.
    pub fn validate(&self) -> DomainResult<()> {
        if !ADMIN_INVOKABLE_TASK_KINDS.contains(&self.kind.as_str()) {
            return Err(DomainError::Validation(format!(
                "TaskFailed: unknown task kind {:?}; expected one of {:?}",
                self.kind, ADMIN_INVOKABLE_TASK_KINDS
            )));
        }
        const MAX_REASON_BYTES: usize = 4096;
        if self.reason.len() > MAX_REASON_BYTES {
            return Err(DomainError::Validation(format!(
                "TaskFailed: reason exceeds {MAX_REASON_BYTES}-byte cap ({} bytes)",
                self.reason.len()
            )));
        }
        Ok(())
    }
}

/// Validate that `s` is a 64-character lowercase hex string (BLAKE3-256 output).
fn validate_params_digest(s: &str) -> DomainResult<()> {
    if s.len() != 64 {
        return Err(DomainError::Validation(format!(
            "params_digest must be 64 hex chars (BLAKE3-256), got {} chars",
            s.len()
        )));
    }
    if !s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        return Err(DomainError::Validation(
            "params_digest must be lowercase hex (0-9, a-f only)".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Uuid {
        Uuid::new_v4()
    }

    // GrantSubjectRecord -----------------------------------------------------

    #[test]
    fn grant_subject_record_from_claims_subject() {
        let s = GrantSubject::Claims(vec!["developer".into(), "team-alpha".into()]);
        let r = GrantSubjectRecord::from_subject(&s);
        assert_eq!(
            r,
            GrantSubjectRecord::Claims {
                required: vec!["developer".into(), "team-alpha".into()],
            }
        );
    }

    #[test]
    fn grant_subject_record_from_user_subject() {
        let uid = id();
        let s = GrantSubject::User(uid);
        let r = GrantSubjectRecord::from_subject(&s);
        assert_eq!(r, GrantSubjectRecord::User { user_id: uid });
    }

    #[test]
    fn grant_subject_record_claims_wire_shape_is_tagged() {
        // Wire contract: `{ "kind": "claims", "required": [..] }`.
        // The audit log + the effective-permissions endpoint speak one
        // subject vocabulary; a tag rename here breaks both consumers.
        let r = GrantSubjectRecord::Claims {
            required: vec!["admin".into()],
        };
        let json = serde_json::to_string(&r).expect("serialise");
        assert!(json.contains("\"kind\":\"claims\""), "got: {json}");
        assert!(json.contains("\"required\":[\"admin\"]"), "got: {json}");
        let back: GrantSubjectRecord = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, r);
    }

    #[test]
    fn grant_subject_record_user_wire_shape_is_tagged() {
        let uid = Uuid::nil();
        let r = GrantSubjectRecord::User { user_id: uid };
        let json = serde_json::to_string(&r).expect("serialise");
        assert!(json.contains("\"kind\":\"user\""), "got: {json}");
        assert!(json.contains("\"user_id\""), "got: {json}");
        let back: GrantSubjectRecord = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, r);
    }

    // ClaimMappingApplied ----------------------------------------------------

    #[test]
    fn claim_mapping_applied_validate_ok() {
        let e = ClaimMappingApplied {
            mapping_id: id(),
            idp_group: "ops-team".into(),
            claim: "admin".into(),
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn claim_mapping_applied_round_trip() {
        let e = ClaimMappingApplied {
            mapping_id: id(),
            idp_group: "engineering".into(),
            claim: "developer".into(),
        };
        let json = serde_json::to_string(&e).expect("serialise");
        let back: ClaimMappingApplied = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, e);
    }

    // ClaimMappingRevoked ----------------------------------------------------

    #[test]
    fn claim_mapping_revoked_validate_ok() {
        let e = ClaimMappingRevoked {
            mapping_id: id(),
            idp_group: "ops-team".into(),
            claim: "admin".into(),
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn claim_mapping_revoked_round_trip() {
        let e = ClaimMappingRevoked {
            mapping_id: id(),
            idp_group: "engineering".into(),
            claim: "developer".into(),
        };
        let json = serde_json::to_string(&e).expect("serialise");
        let back: ClaimMappingRevoked = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, e);
    }

    // PermissionGrantApplied -------------------------------------------------

    #[test]
    fn permission_grant_applied_validate_ok_claims_global() {
        let e = PermissionGrantApplied {
            grant_id: id(),
            subject: GrantSubjectRecord::Claims {
                required: vec!["admin".into()],
            },
            permission: Permission::Read,
            repository_id: None,
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn permission_grant_applied_validate_ok_user_repo_scoped() {
        let e = PermissionGrantApplied {
            grant_id: id(),
            subject: GrantSubjectRecord::User { user_id: id() },
            permission: Permission::Write,
            repository_id: Some(id()),
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn permission_grant_applied_round_trip_carries_subject() {
        // JSONB roundtrip pinning — same path the Postgres event-store
        // adapter uses (`serde_json::to_value` / `from_value`). A serde
        // drift on the new `subject` field surfaces here before the
        // adapter mapper round-trip test.
        let e = PermissionGrantApplied {
            grant_id: id(),
            subject: GrantSubjectRecord::Claims {
                required: vec!["developer".into(), "team-alpha".into()],
            },
            permission: Permission::Write,
            repository_id: Some(id()),
        };
        let json = serde_json::to_string(&e).expect("serialise");
        assert!(!json.contains("role_id"), "role_id retired: {json}");
        let back: PermissionGrantApplied = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, e);
    }

    // PermissionGrantRevoked -------------------------------------------------

    #[test]
    fn permission_grant_revoked_validate_ok_claims_global() {
        let e = PermissionGrantRevoked {
            grant_id: id(),
            subject: GrantSubjectRecord::Claims {
                required: vec!["admin".into()],
            },
            permission: Permission::Admin,
            repository_id: None,
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn permission_grant_revoked_round_trip_user_subject() {
        let e = PermissionGrantRevoked {
            grant_id: id(),
            subject: GrantSubjectRecord::User { user_id: id() },
            permission: Permission::Read,
            repository_id: Some(id()),
        };
        let json = serde_json::to_string(&e).expect("serialise");
        let back: PermissionGrantRevoked = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, e);
    }

    // UpstreamMappingChange --------------------------------------------------

    #[test]
    fn upstream_mapping_change_round_trips_each_variant() {
        // Pin the wire form of each variant — the audit consumer
        // pattern-matches on these strings; a future rename here is a
        // breaking change to the audit contract.
        for (variant, expected) in [
            (UpstreamMappingChange::Created, "\"Created\""),
            (UpstreamMappingChange::Updated, "\"Updated\""),
            (UpstreamMappingChange::Removed, "\"Removed\""),
        ] {
            let s = serde_json::to_string(&variant).unwrap();
            assert_eq!(s, expected, "wire form drift for {variant:?}");
            let back: UpstreamMappingChange = serde_json::from_str(&s).unwrap();
            assert_eq!(back, variant);
        }
    }

    // RepositoryUpstreamMappingChanged ---------------------------------------

    #[test]
    fn upstream_mapping_changed_validate_ok_created() {
        let e = RepositoryUpstreamMappingChanged {
            mapping_id: id(),
            repository_id: id(),
            change: UpstreamMappingChange::Created,
            previous_secret_ref: None,
            new_secret_ref: Some("env_var:DOCKERHUB_TOKEN".into()),
            previous_url: None,
            new_url: Some("https://registry-1.docker.io".into()),
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn upstream_mapping_changed_validate_ok_updated_rotation() {
        let e = RepositoryUpstreamMappingChanged {
            mapping_id: id(),
            repository_id: id(),
            change: UpstreamMappingChange::Updated,
            previous_secret_ref: Some("env_var:DOCKERHUB_TOKEN_V1".into()),
            new_secret_ref: Some("env_var:DOCKERHUB_TOKEN_V2".into()),
            previous_url: Some("https://registry-1.docker.io".into()),
            new_url: Some("https://registry-1.docker.io".into()),
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn upstream_mapping_changed_validate_ok_removed() {
        let e = RepositoryUpstreamMappingChanged {
            mapping_id: id(),
            repository_id: id(),
            change: UpstreamMappingChange::Removed,
            previous_secret_ref: Some("file:/run/secrets/ghcr".into()),
            new_secret_ref: None,
            previous_url: Some("https://ghcr.io".into()),
            new_url: None,
        };
        assert!(e.validate().is_ok());
    }

    // -- LOAD-BEARING SECURITY GATE -------------------------------------------
    //
    // `RepositoryUpstreamMappingChanged` payloads MUST carry the secret-ref
    // *identifier*, never the resolved secret value. A regression that lets
    // the resolved bytes leak into the JSONB payload would silently put
    // credentials into the audit log. This test pins that invariant by
    // serialising a payload whose identifier is a known sentinel
    // (`"redacted-name"`) and asserting:
    //
    //   - the identifier IS present in the wire form (positive case — the
    //     audit trail must surface "which credential ref was rotated to
    //     which"),
    //   - the resolved value sentinel `"S3CRET-DO-NOT-LEAK"` is NOT
    //     present in the wire form (negative case — the resolved bytes
    //     must never appear in the event).
    //
    // The author of any future change to this struct or its serialisation
    // path is on notice: deliberately leaking the value (e.g. by switching
    // the field type from `Option<String>` to a struct that carries the
    // resolved bytes) trips this test before review can.

    /// Red-phase demonstration test — the security gate's assertion
    /// shape MUST catch a deliberate leak. This test simulates the
    /// regression by serialising a payload whose `new_secret_ref`
    /// field carries the resolved value rather than the identifier.
    /// The negation expectation is that this test FAILS — proving the
    /// real `upstream_mapping_changed_payload_records_identifier_not_value`
    /// test would also fail under the same leak. We invert via
    /// `should_panic` so the test passes when the leak is present.
    ///
    /// Run-time behaviour: the inner `assert!` MUST panic. If the
    /// gate ever stops detecting leaks, this test stops panicking and
    /// fails — surfacing the regression that the regression test went
    /// silent. (Pairs with the live security gate below.)
    #[test]
    #[should_panic(expected = "SECURITY REGRESSION")]
    fn red_phase_demo_regression_test_catches_a_deliberate_leak() {
        const RESOLVED_VALUE: &str = "S3CRET-DO-NOT-LEAK";
        // Deliberate leak: stuff the resolved value into the
        // identifier slot. Real code never does this — the apply
        // pipeline writes `<source>:<location>`. The gate's assertion
        // shape is what we exercise here.
        let event = RepositoryUpstreamMappingChanged {
            mapping_id: id(),
            repository_id: id(),
            change: UpstreamMappingChange::Updated,
            previous_secret_ref: Some(RESOLVED_VALUE.into()),
            new_secret_ref: Some(RESOLVED_VALUE.into()),
            previous_url: Some("https://example.com".into()),
            new_url: Some("https://example.com".into()),
        };
        let json = serde_json::to_string(&event).expect("serialise");
        // Mirror the assertion in the live gate verbatim — the panic
        // message starts with "SECURITY REGRESSION:" which is what
        // `should_panic(expected = ...)` matches against.
        assert!(
            !json.contains(RESOLVED_VALUE),
            "SECURITY REGRESSION: payload contains resolved secret value \
             `{RESOLVED_VALUE}`; identifier-only invariant violated. \
             Full payload: {json}",
        );
    }

    #[test]
    fn upstream_mapping_changed_payload_records_identifier_not_value() {
        // Identifier — the operator-visible reference name. The literal
        // colon-separated `<source>:<location>` form is what the apply
        // pipeline writes into the payload.
        const IDENTIFIER: &str = "redacted-name";
        // Resolved value — what `SecretPort::resolve` would return. The
        // payload MUST NOT contain this byte sequence.
        const RESOLVED_VALUE: &str = "S3CRET-DO-NOT-LEAK";
        // Sanity: the seeded value is non-trivially distinct from the
        // identifier, so a substring check is meaningful.
        assert_ne!(IDENTIFIER, RESOLVED_VALUE);

        let event = RepositoryUpstreamMappingChanged {
            mapping_id: id(),
            repository_id: id(),
            change: UpstreamMappingChange::Updated,
            previous_secret_ref: Some(IDENTIFIER.into()),
            new_secret_ref: Some(IDENTIFIER.into()),
            previous_url: Some("https://example.com".into()),
            new_url: Some("https://example.com".into()),
        };
        // JSONB roundtrip via serde_json — same path the Postgres event
        // store adapter uses (`serde_json::to_value(&event)?` →
        // `sqlx::types::Json(payload)`). Asserting on the string form
        // directly catches both `to_value` and `to_string` drift.
        let json = serde_json::to_string(&event).expect("serialise");
        assert!(
            json.contains(IDENTIFIER),
            "expected payload to carry the SecretRef identifier `{IDENTIFIER}`; \
             got: {json}",
        );
        assert!(
            !json.contains(RESOLVED_VALUE),
            "SECURITY REGRESSION: payload contains resolved secret value \
             `{RESOLVED_VALUE}`; identifier-only invariant violated. \
             Full payload: {json}",
        );

        // Defence-in-depth: round-trip through a serde_json::Value too,
        // since the Postgres adapter uses `to_value` rather than
        // `to_string`. A leak in the value form would be missed by the
        // string check above on a hypothetical custom Serialize impl.
        let value = serde_json::to_value(&event).expect("to_value");
        let value_str = value.to_string();
        assert!(value_str.contains(IDENTIFIER));
        assert!(
            !value_str.contains(RESOLVED_VALUE),
            "SECURITY REGRESSION (Value path): {value_str}",
        );
    }

    #[test]
    fn upstream_mapping_changed_anonymous_round_trip() {
        // `None` on every secret_ref / url field round-trips correctly —
        // covers the boundary where a mapping had no credential and one
        // is now added (or vice versa).
        let event = RepositoryUpstreamMappingChanged {
            mapping_id: id(),
            repository_id: id(),
            change: UpstreamMappingChange::Created,
            previous_secret_ref: None,
            new_secret_ref: None,
            previous_url: None,
            new_url: Some("https://example.com".into()),
        };
        let json = serde_json::to_string(&event).expect("serialise");
        let back: RepositoryUpstreamMappingChanged =
            serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, event);
    }

    // -- TaskInvoked ---------------------------------------------------------

    fn sample_digest() -> String {
        // A valid 64-char lowercase hex string (all zeros).
        "0".repeat(64)
    }

    #[test]
    fn task_invoked_validate_ok_each_valid_kind() {
        for kind in ADMIN_INVOKABLE_TASK_KINDS {
            let e = TaskInvoked {
                task_job_id: id(),
                kind: kind.to_string(),
                params_digest: sample_digest(),
                duplicate_of: None,
            };
            assert!(
                e.validate().is_ok(),
                "validate failed for valid kind {kind:?}"
            );
        }
    }

    #[test]
    fn task_invoked_validate_rejects_unknown_kind() {
        let e = TaskInvoked {
            task_job_id: id(),
            kind: "bogus-kind".into(),
            params_digest: sample_digest(),
            duplicate_of: None,
        };
        match e.validate() {
            Err(DomainError::Validation(msg)) => {
                assert!(
                    msg.contains("bogus-kind"),
                    "expected kind in message: {msg}"
                );
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn task_invoked_validate_rejects_wrong_length_digest() {
        let e = TaskInvoked {
            task_job_id: id(),
            kind: "noop".into(),
            params_digest: "abc123".into(), // too short
            duplicate_of: None,
        };
        match e.validate() {
            Err(DomainError::Validation(msg)) => {
                assert!(msg.contains("64"), "expected 64 in message: {msg}");
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn task_invoked_validate_rejects_uppercase_digest() {
        // 64-char but contains uppercase — not valid lowercase hex.
        let e = TaskInvoked {
            task_job_id: id(),
            kind: "noop".into(),
            params_digest: "A".repeat(64),
            duplicate_of: None,
        };
        match e.validate() {
            Err(DomainError::Validation(msg)) => {
                assert!(
                    msg.contains("lowercase"),
                    "expected lowercase in message: {msg}"
                );
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn task_invoked_compute_params_digest_returns_64_lowercase_hex() {
        let params = serde_json::json!({"key": "value"});
        let digest = TaskInvoked::compute_params_digest(&params);
        assert_eq!(digest.len(), 64, "digest should be 64 chars");
        assert!(
            digest.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
            "digest should be lowercase hex: {digest}"
        );
        // Validate passes with the computed digest.
        let e = TaskInvoked {
            task_job_id: id(),
            kind: "noop".into(),
            params_digest: digest,
            duplicate_of: None,
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn task_invoked_round_trip() {
        let e = TaskInvoked {
            task_job_id: id(),
            kind: "scan".into(),
            params_digest: sample_digest(),
            duplicate_of: None,
        };
        let json = serde_json::to_string(&e).expect("serialise");
        let back: TaskInvoked = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, e);
    }

    /// Load-bearing (ADR 0028): events appended before the
    /// `duplicate_of` field existed lack it in the event-store JSONB
    /// column. Without `#[serde(default)]` on that field,
    /// every read/replay of those rows would error. This test pins the
    /// default — a dropped `#[serde(default)]` reintroduces the
    /// replay break.
    #[test]
    fn task_invoked_deserialises_pre_amendment_payload_without_duplicate_of() {
        // The exact wire shape a pre-amendment TaskInvoked appended into
        // the audit stream — no `duplicate_of` key.
        let pre_amendment = serde_json::json!({
            "task_job_id": Uuid::nil(),
            "kind": "noop",
            "params_digest": "0".repeat(64),
        });
        let parsed: TaskInvoked =
            serde_json::from_value(pre_amendment).expect("pre-amendment payload must replay");
        assert_eq!(
            parsed.duplicate_of, None,
            "absent duplicate_of must deserialise as None",
        );
        assert_eq!(parsed.kind, "noop");
    }

    /// Round-trip with `duplicate_of = Some(_)`
    /// preserves the field value through the JSONB hop.
    #[test]
    fn task_invoked_round_trip_with_duplicate_of_some() {
        let existing = Uuid::new_v4();
        let e = TaskInvoked {
            task_job_id: existing,
            kind: "retention-purge".into(),
            params_digest: sample_digest(),
            duplicate_of: Some(existing),
        };
        let json = serde_json::to_string(&e).expect("serialise");
        let back: TaskInvoked = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, e);
        assert_eq!(back.duplicate_of, Some(existing));
    }

    // -- TaskFailed ----------------------------------------------------------

    #[test]
    fn task_failed_validate_ok_each_valid_kind() {
        for kind in ADMIN_INVOKABLE_TASK_KINDS {
            let e = TaskFailed {
                task_job_id: id(),
                kind: kind.to_string(),
                reason: "db connection lost".into(),
                final_attempt: false,
            };
            assert!(e.validate().is_ok(), "validate failed for kind {kind:?}");
        }
    }

    #[test]
    fn task_failed_validate_rejects_unknown_kind() {
        let e = TaskFailed {
            task_job_id: id(),
            kind: "unknown-kind".into(),
            reason: "some reason".into(),
            final_attempt: true,
        };
        match e.validate() {
            Err(DomainError::Validation(msg)) => {
                assert!(
                    msg.contains("unknown-kind"),
                    "expected kind in message: {msg}"
                );
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn task_failed_validate_rejects_oversized_reason() {
        let e = TaskFailed {
            task_job_id: id(),
            kind: "noop".into(),
            reason: "x".repeat(4097), // 4097 bytes > 4096 cap
            final_attempt: true,
        };
        match e.validate() {
            Err(DomainError::Validation(msg)) => {
                assert!(msg.contains("4096"), "expected cap in message: {msg}");
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn task_failed_validate_accepts_boundary_4096_bytes() {
        let e = TaskFailed {
            task_job_id: id(),
            kind: "noop".into(),
            reason: "x".repeat(4096), // exactly at cap
            final_attempt: false,
        };
        assert!(e.validate().is_ok());
    }

    #[test]
    fn task_failed_round_trip() {
        let e = TaskFailed {
            task_job_id: id(),
            kind: "advisory-watch-tick".into(),
            reason: "upstream timeout".into(),
            final_attempt: true,
        };
        let json = serde_json::to_string(&e).expect("serialise");
        let back: TaskFailed = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back, e);
    }

    // -- Wire-format contract tests (LOAD-BEARING) ----------------------------
    //
    // These tests pin the JSON wire names for `task_job_id` on both events.
    // Every downstream consumer (admin HTTP handlers, hort-cli table renderer,
    // audit log forensic queries) reads `"task_job_id"` — not `"job_id"`.
    // A rename on the Rust identifier without a matching serde attribute
    // would change the wire form silently; this test catches it before
    // it reaches the Postgres event-store adapter.

    #[test]
    fn task_invoked_wire_format_uses_task_job_id_not_job_id() {
        let jid = Uuid::nil();
        let e = TaskInvoked {
            task_job_id: jid,
            kind: "noop".into(),
            params_digest: "0".repeat(64),
            duplicate_of: None,
        };
        let json = serde_json::to_string(&e).expect("serialise");
        assert!(
            json.contains("\"task_job_id\""),
            "wire format must use key \"task_job_id\"; got: {json}"
        );
        assert!(
            !json.contains("\"job_id\""),
            "wire format must NOT contain bare \"job_id\" key; got: {json}"
        );
        // Round-trip confirms the key is stable both ways.
        let back: TaskInvoked = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back.task_job_id, jid);
    }

    #[test]
    fn task_failed_wire_format_uses_task_job_id_not_job_id() {
        let jid = Uuid::nil();
        let e = TaskFailed {
            task_job_id: jid,
            kind: "noop".into(),
            reason: "something went wrong".into(),
            final_attempt: true,
        };
        let json = serde_json::to_string(&e).expect("serialise");
        assert!(
            json.contains("\"task_job_id\""),
            "wire format must use key \"task_job_id\"; got: {json}"
        );
        assert!(
            !json.contains("\"job_id\""),
            "wire format must NOT contain bare \"job_id\" key; got: {json}"
        );
        assert!(
            json.contains("\"final_attempt\""),
            "wire format must include \"final_attempt\"; got: {json}"
        );
        // Round-trip confirms all three new-spec fields survive serde.
        let back: TaskFailed = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back.task_job_id, jid);
        assert!(back.final_attempt);
    }

    // -- quarantine-release-sweep kind registration --------------------------

    /// The periodic release-sweep handler kind must be
    /// registered in [`ADMIN_INVOKABLE_TASK_KINDS`] so the kind literal:
    /// 1. validates on `TaskInvoked` / `TaskFailed` events,
    /// 2. is accepted by the `jobs.kind` CHECK constraint (defined in
    ///    migration 009 — all kinds live in place there per
    ///    `feedback_pre_release_migrations`; see the constant's doc),
    /// 3. enqueues without error through `enqueue_task` (covered by the
    ///    `task_use_case_enqueue_real_db.rs` walk over every kind).
    ///
    /// The kind is **non-destructive**: it carries no authority of its
    /// own; `QuarantineUseCase::release_expired` re-evaluates the
    /// fail-closed release predicate (ADR 0007) per artifact, so
    /// invoking the sweep arbitrarily
    /// can release only what is already releasable.
    #[test]
    fn valid_task_kinds_contains_quarantine_release_sweep() {
        assert!(
            ADMIN_INVOKABLE_TASK_KINDS.contains(&"quarantine-release-sweep"),
            "`quarantine-release-sweep` MUST be in ADMIN_INVOKABLE_TASK_KINDS so the \
             handler dispatches and the CHECK constraint (migration 009) lines up; if this fails \
             the keyspace registry and the SQL CHECK have drifted apart"
        );
    }

    /// The release-sweep kind is **not** destructive (no destructive
    /// permission required). The release sweep delegates
    /// release authority to `QuarantineUseCase::release_expired`, which
    /// enforces the fail-closed release predicate (ADR 0007) per
    /// artifact (`ScanSucceeded`/`ScanWaived`
    /// only) — the kind itself carries no privilege.
    #[test]
    fn quarantine_release_sweep_is_not_destructive() {
        assert!(
            !task_kind_is_destructive("quarantine-release-sweep"),
            "`quarantine-release-sweep` MUST NOT be destructive; \
             release authority is enforced per-artifact in release_expired (ADR 0007)"
        );
    }

    /// The prefetch scheduled-tick handler kind must be
    /// registered in [`ADMIN_INVOKABLE_TASK_KINDS`] so the kind literal:
    /// 1. validates on `TaskInvoked` / `TaskFailed` events,
    /// 2. is accepted by the `jobs.kind` CHECK constraint (migration 009 —
    ///    in place per `feedback_pre_release_migrations`),
    /// 3. enqueues without error through `enqueue_task` (the DB-backed
    ///    walk over every kind in `task_use_case_enqueue_real_db.rs`).
    #[test]
    fn valid_task_kinds_contains_prefetch_tick() {
        assert!(
            ADMIN_INVOKABLE_TASK_KINDS.contains(&"prefetch-tick"),
            "`prefetch-tick` MUST be in ADMIN_INVOKABLE_TASK_KINDS so the \
             handler dispatches and the migration-009 CHECK constraint lines up; if this \
             fails the keyspace registry and the SQL CHECK have drifted apart"
        );
    }

    /// `prefetch-tick` is **not** destructive (the
    /// scheduled tick is a planner invocation, not a release-of-authority
    /// path; the planner only emits intent counters and may schedule
    /// pull-through prefetches, which themselves ride the same authority
    /// gates as a client-driven pull).
    #[test]
    fn prefetch_tick_is_not_destructive() {
        assert!(
            !task_kind_is_destructive("prefetch-tick"),
            "`prefetch-tick` MUST NOT be destructive; the \
             scheduled tick only invokes the prefetch planner and never elevates authority"
        );
    }

    /// The three prefetch-cascade kinds MUST be registered
    /// in [`ADMIN_INVOKABLE_TASK_KINDS`] so:
    /// 1. `TaskInvoked` / `TaskFailed` validate on these kinds (events fire
    ///    through the `TaskDispatcher` for terminal failures + audit),
    /// 2. the `jobs.kind` SQL CHECK accepts them (migration 009 — added in
    ///    lock-step with this allowlist per `feedback_pre_release_migrations`
    ///    and the CLAUDE.md "ADMIN_INVOKABLE_TASK_KINDS + CHECK lock-step" mandate),
    /// 3. they enqueue through `enqueue_task` (DB-backed walk over every
    ///    kind in `task_use_case_enqueue_real_db.rs`).
    #[test]
    fn valid_task_kinds_contains_prefetch_cascade_kinds() {
        for kind in [
            "prefetch",
            "prefetch-dependencies",
            "prefetch-row-retention-sweep",
        ] {
            assert!(
                ADMIN_INVOKABLE_TASK_KINDS.contains(&kind),
                "`{kind}` MUST be in ADMIN_INVOKABLE_TASK_KINDS so the \
                 cascade handler dispatches and the migration-009 CHECK constraint \
                 lines up; if this fails the keyspace registry and the SQL CHECK \
                 have drifted apart"
            );
        }
    }

    /// None of the three cascade kinds are
    /// destructive. They:
    /// - `prefetch` — drives the format's pull-through path (same authority
    ///   as a client-driven pull; the scan / quarantine / policy gates
    ///   apply identically).
    /// - `prefetch-dependencies` — calls the planner + enqueues child rows;
    ///   enqueues no events of its own.
    /// - `prefetch-row-retention-sweep` — deletes only historical `jobs`
    ///   rows (no artifact / event-stream / scan data). The job-row
    ///   delete is GC of operational state, not a release of authority.
    #[test]
    fn prefetch_cascade_kinds_are_not_destructive() {
        for kind in [
            "prefetch",
            "prefetch-dependencies",
            "prefetch-row-retention-sweep",
        ] {
            assert!(
                !task_kind_is_destructive(kind),
                "`{kind}` MUST NOT be destructive; the cascade \
                 kinds invoke pull-through / planner / job-row GC paths and never \
                 elevate authority"
            );
        }
    }

    /// The wheel-metadata-backfill task kind MUST be in
    /// [`ADMIN_INVOKABLE_TASK_KINDS`] so the kind literal:
    /// 1. validates on `TaskInvoked` / `TaskFailed` events,
    /// 2. is accepted by the `jobs.kind` CHECK constraint (migration 009
    ///    — added in lock-step with this allowlist per
    ///    `feedback_pre_release_migrations`),
    /// 3. enqueues without error through `enqueue_task` (the DB-backed
    ///    walk over every kind in `task_use_case_enqueue_real_db.rs`),
    /// 4. is dispatched by `WheelMetadataBackfillHandler` in the worker.
    #[test]
    fn valid_task_kinds_contains_wheel_metadata_backfill() {
        assert!(
            ADMIN_INVOKABLE_TASK_KINDS.contains(&"wheel-metadata-backfill"),
            "`wheel-metadata-backfill` MUST be in ADMIN_INVOKABLE_TASK_KINDS so \
             the handler dispatches and the migration-009 CHECK constraint lines up; if \
             this fails the keyspace registry and the SQL CHECK have drifted apart"
        );
    }

    /// The backfill kind is **non-destructive**. It
    /// only walks read-only artifact rows, extracts the wheel's existing
    /// METADATA from CAS, and writes a derived-projection row
    /// (`content_references kind=wheel_metadata`). No artifact / event /
    /// scan-state mutation; no release-of-authority. The kind itself
    /// carries no privilege beyond `Permission::AdminTaskInvoke`.
    #[test]
    fn wheel_metadata_backfill_is_not_destructive() {
        assert!(
            !task_kind_is_destructive("wheel-metadata-backfill"),
            "`wheel-metadata-backfill` MUST NOT be destructive; it \
             only writes derived-projection ContentReference rows and never elevates \
             authority"
        );
    }

    // -- Destructive-kind classification (ADR 0028) --------------------------

    #[test]
    fn destructive_task_kinds_is_exactly_the_audited_three() {
        // The destructive set is closed at the three audited kinds;
        // scope-creep into other kinds is a regression.
        let mut got: Vec<&str> = DESTRUCTIVE_TASK_KINDS.to_vec();
        got.sort_unstable();
        let mut want = [
            "retention-purge",
            "eventstore-archive",
            "retention-evaluate",
        ];
        want.sort_unstable();
        assert_eq!(got, want);
    }

    #[test]
    fn destructive_task_kinds_are_a_subset_of_valid_task_kinds() {
        for k in DESTRUCTIVE_TASK_KINDS {
            assert!(
                ADMIN_INVOKABLE_TASK_KINDS.contains(k),
                "destructive kind {k:?} must also be a valid kind"
            );
        }
    }

    #[test]
    fn task_kind_is_destructive_classifies_every_valid_kind() {
        // Exhaustive over ADMIN_INVOKABLE_TASK_KINDS: each known kind is destructive
        // iff it is one of the audited three. No other kind reclassifies.
        for kind in ADMIN_INVOKABLE_TASK_KINDS {
            let expected = matches!(
                *kind,
                "retention-purge" | "eventstore-archive" | "retention-evaluate"
            );
            assert_eq!(
                task_kind_is_destructive(kind),
                expected,
                "kind {kind:?} destructive-classification mismatch"
            );
        }
    }

    #[test]
    fn task_kind_is_destructive_each_destructive_kind_true() {
        assert!(task_kind_is_destructive("retention-purge"));
        assert!(task_kind_is_destructive("eventstore-archive"));
        assert!(task_kind_is_destructive("retention-evaluate"));
    }

    #[test]
    fn task_kind_is_destructive_ordinary_kinds_false() {
        assert!(!task_kind_is_destructive("noop"));
        assert!(!task_kind_is_destructive("scan"));
        assert!(!task_kind_is_destructive("staging-sweep"));
    }

    #[test]
    fn task_kind_is_destructive_unknown_kind_is_not_destructive() {
        // Unknown kinds are rejected upstream by the kind allowlist; the
        // classifier must not over-claim them as destructive.
        assert!(!task_kind_is_destructive("bogus-kind"));
        assert!(!task_kind_is_destructive(""));
    }

    /// Every in-process kind is admin-invokable (the invoke route is the
    /// only way one runs) and none is destructive (the destructive tier's
    /// durable single-flight key is a `jobs` row an in-process run never
    /// queues).
    #[test]
    fn in_process_kinds_are_invokable_and_not_destructive() {
        assert!(!IN_PROCESS_TASK_KINDS.is_empty());
        for kind in IN_PROCESS_TASK_KINDS {
            assert!(ADMIN_INVOKABLE_TASK_KINDS.contains(kind), "{kind}");
            assert!(!task_kind_is_destructive(kind), "{kind}");
            assert!(task_kind_runs_in_process(kind), "{kind}");
        }
        assert!(task_kind_runs_in_process("staging-sweep"));
        assert!(!task_kind_runs_in_process("noop"));
        assert!(!task_kind_runs_in_process(""));
    }

    /// The union const is exactly the two authority groups, so a kind
    /// cannot join the destructive tier without being given an authority
    /// and cannot be given one without joining the tier. This is the
    /// guard that makes the two groups the single declaration rather
    /// than a second list beside `DESTRUCTIVE_TASK_KINDS`.
    #[test]
    fn destructive_kinds_are_exactly_the_two_authority_groups() {
        assert!(
            !DESTROY_CONTENT_TASK_KINDS.is_empty() && !DESTROY_RECORD_TASK_KINDS.is_empty(),
            "an empty authority group would make the loops below vacuous"
        );
        let mut union: Vec<&str> = DESTROY_CONTENT_TASK_KINDS
            .iter()
            .chain(DESTROY_RECORD_TASK_KINDS.iter())
            .copied()
            .collect();
        union.sort_unstable();
        let mut declared: Vec<&str> = DESTRUCTIVE_TASK_KINDS.to_vec();
        declared.sort_unstable();
        assert_eq!(
            declared, union,
            "DESTRUCTIVE_TASK_KINDS must be the union of the two authority groups — a kind in \
             one and not the other either runs without the authority it needs, or carries an \
             authority nothing asks for"
        );
        for kind in DESTROY_CONTENT_TASK_KINDS {
            assert!(
                !DESTROY_RECORD_TASK_KINDS.contains(kind),
                "{kind:?} is in both authority groups, which would make the split decorative"
            );
        }
    }

    /// Every member of the closed kind set maps to exactly one
    /// destructive authority, and the split is the decided one: content
    /// for the two artifact kinds, record for the audit-stream kind.
    #[test]
    fn every_destructive_kind_maps_to_its_decided_authority() {
        let expected = [
            ("retention-evaluate", Permission::DestroyContent),
            ("retention-purge", Permission::DestroyContent),
            ("eventstore-archive", Permission::DestroyRecord),
        ];
        assert_eq!(
            DESTRUCTIVE_TASK_KINDS.len(),
            expected.len(),
            "the kind set is closed at three; a fourth member needs a decided authority,              not an inherited one"
        );
        for (kind, authority) in expected {
            assert!(
                DESTRUCTIVE_TASK_KINDS.contains(&kind),
                "{kind:?} left the closed set"
            );
            // Execute mode (the default) for every kind, so the mode-carrying
            // kind is read in the mode that destroys.
            assert_eq!(
                task_invocation_destructive_authority(kind, &serde_json::json!({}))
                    .expect("classified"),
                Some(authority),
                "{kind:?} must require {authority}"
            );
        }
    }

    /// The two authorities are not interchangeable: no destructive kind
    /// answers both, so holding one never authorises the other's kind.
    #[test]
    fn no_destructive_kind_requires_both_authorities() {
        let content: Vec<&str> = DESTRUCTIVE_TASK_KINDS
            .iter()
            .copied()
            .filter(|kind| {
                task_invocation_destructive_authority(kind, &serde_json::json!({}))
                    .expect("classified")
                    == Some(Permission::DestroyContent)
            })
            .collect();
        let record: Vec<&str> = DESTRUCTIVE_TASK_KINDS
            .iter()
            .copied()
            .filter(|kind| {
                task_invocation_destructive_authority(kind, &serde_json::json!({}))
                    .expect("classified")
                    == Some(Permission::DestroyRecord)
            })
            .collect();
        assert_eq!(content, DESTROY_CONTENT_TASK_KINDS);
        assert_eq!(record, DESTROY_RECORD_TASK_KINDS);
        assert!(
            content.iter().all(|kind| !record.contains(kind)),
            "a kind in both halves would make the split decorative"
        );
    }

    /// The authority lookup is total: a kind in neither group — including
    /// every ordinary invokable kind and an unrecognised string — names
    /// no destructive authority, which is the same fail-safe answer
    /// `task_kind_is_destructive` gives.
    #[test]
    fn a_kind_in_neither_group_names_no_destructive_authority() {
        for kind in ADMIN_INVOKABLE_TASK_KINDS
            .iter()
            .copied()
            .chain(["bogus-kind", ""])
        {
            let authority = destructive_task_kind_authority(kind);
            assert_eq!(
                authority.is_some(),
                task_kind_is_destructive(kind),
                "kind {kind:?}: the tier membership and the authority lookup are one answer"
            );
            if !DESTRUCTIVE_TASK_KINDS.contains(&kind) {
                assert_eq!(authority, None, "kind {kind:?} must name no authority");
            }
        }
    }

    /// Both destructive authorities are declared orthogonal to `Admin`:
    /// the whole point of the gate is that nobody holds it implicitly.
    #[test]
    fn both_destructive_authorities_are_admin_orthogonal() {
        for kind in DESTRUCTIVE_TASK_KINDS {
            let authority = task_invocation_destructive_authority(kind, &serde_json::json!({}))
                .expect("classified")
                .expect("a destructive kind in execute mode names an authority");
            assert!(
                authority.is_admin_orthogonal(),
                "{kind:?} requires {authority}, which an admin would hold implicitly"
            );
        }
    }

    // -----------------------------------------------------------------
    // Per-invocation destructive classification
    // -----------------------------------------------------------------

    #[test]
    fn retention_evaluate_task_kind_is_one_of_the_destructive_kinds() {
        // The mode-carrying kind must stay a member of the closed set, or
        // `task_invocation_destructive_authority` would short-circuit to
        // `None` before it ever read the mode.
        assert!(DESTRUCTIVE_TASK_KINDS.contains(&RETENTION_EVALUATE_TASK_KIND));
        assert!(ADMIN_INVOKABLE_TASK_KINDS.contains(&RETENTION_EVALUATE_TASK_KIND));
    }

    #[test]
    fn retention_evaluate_mode_defaults_to_execute_when_absent_or_not_a_string() {
        // The shipped CronJob posts `{}`; a non-string `mode` is not a mode
        // the evaluator can read either. Both must keep executing rather
        // than silently downgrading a scheduled sweep to an observation.
        for params in [
            serde_json::json!({}),
            serde_json::json!({ "mode": null }),
            serde_json::json!({ "mode": 7 }),
            serde_json::json!({ "mode": ["dry_run"] }),
        ] {
            assert_eq!(
                retention_evaluate_mode(&params).expect("defaults, never errors"),
                RetentionEvaluationMode::Execute,
                "params {params} must read as execute"
            );
        }
    }

    #[test]
    fn retention_evaluate_mode_reads_both_vocabulary_values() {
        assert_eq!(
            retention_evaluate_mode(&serde_json::json!({ "mode": "execute" })).expect("parses"),
            RetentionEvaluationMode::Execute
        );
        assert_eq!(
            retention_evaluate_mode(&serde_json::json!({ "mode": "dry_run" })).expect("parses"),
            RetentionEvaluationMode::DryRun
        );
    }

    #[test]
    fn retention_evaluate_mode_rejects_a_value_outside_the_vocabulary() {
        let err = retention_evaluate_mode(&serde_json::json!({ "mode": "preview" }))
            .expect_err("outside the closed vocabulary");
        assert!(
            matches!(err, DomainError::Validation(ref m) if m.contains("execute, dry_run")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn task_invocation_destructive_authority_matches_the_kind_classifier_where_there_is_no_mode() {
        // For every kind except the mode-carrying one, the per-invocation
        // answer is exactly the per-kind answer, whatever the params say.
        for kind in ADMIN_INVOKABLE_TASK_KINDS
            .iter()
            .filter(|k| **k != RETENTION_EVALUATE_TASK_KIND)
        {
            for params in [
                serde_json::json!({}),
                serde_json::json!({ "mode": "dry_run" }),
                serde_json::json!({ "mode": "nonsense" }),
            ] {
                assert_eq!(
                    task_invocation_destructive_authority(kind, &params)
                        .expect("total for these kinds")
                        .is_some(),
                    task_kind_is_destructive(kind),
                    "kind {kind:?} with params {params} diverged from the per-kind answer"
                );
            }
        }
    }

    #[test]
    fn task_invocation_destructive_authority_splits_the_retention_evaluate_modes() {
        let execute = serde_json::json!({ "mode": "execute" });
        let dry_run = serde_json::json!({ "mode": "dry_run" });
        let defaulted = serde_json::json!({});

        assert_eq!(
            task_invocation_destructive_authority(RETENTION_EVALUATE_TASK_KIND, &execute)
                .expect("parses"),
            Some(Permission::DestroyContent),
        );
        assert_eq!(
            task_invocation_destructive_authority(RETENTION_EVALUATE_TASK_KIND, &defaulted)
                .expect("parses"),
            Some(Permission::DestroyContent),
            "an absent mode is the shipped CronJob's execute",
        );
        assert_eq!(
            task_invocation_destructive_authority(RETENTION_EVALUATE_TASK_KIND, &dry_run)
                .expect("parses"),
            None,
            "a dry run appends nothing, is not destructive, and needs no destructive authority",
        );

        // The finer classifier disagrees with the coarser one exactly here,
        // and that divergence is the point: audit routing wants the kind,
        // the authority gate and the idempotency key want the invocation.
        assert!(task_kind_is_destructive(RETENTION_EVALUATE_TASK_KIND));
    }

    #[test]
    fn task_invocation_destructive_authority_propagates_an_unreadable_mode() {
        let err = task_invocation_destructive_authority(
            RETENTION_EVALUATE_TASK_KIND,
            &serde_json::json!({ "mode": "preview" }),
        )
        .expect_err("an unreadable mode cannot be classified");
        assert!(matches!(err, DomainError::Validation(_)), "{err:?}");
    }

    #[test]
    fn task_invocation_destructive_authority_never_over_claims_an_unknown_kind() {
        for kind in ["bogus-kind", ""] {
            assert_eq!(
                task_invocation_destructive_authority(
                    kind,
                    &serde_json::json!({ "mode": "execute" })
                )
                .expect("total"),
                None,
                "kind {kind:?} must not be classified destructive"
            );
        }
    }

    // -----------------------------------------------------------------
    // task_invocation_repository_scope
    // -----------------------------------------------------------------

    #[test]
    fn an_invocation_that_names_no_repository_is_instance_wide() {
        for params in [
            serde_json::json!({}),
            serde_json::json!({ "mode": "execute" }),
            serde_json::json!({ "mode": "dry_run", "repository_id": null }),
        ] {
            assert_eq!(
                task_invocation_repository_scope(RETENTION_EVALUATE_TASK_KIND, &params)
                    .expect("total"),
                None,
                "params {params} must stay instance-wide",
            );
        }
    }

    #[test]
    fn a_named_repository_is_the_scope_in_every_mode() {
        let repository = Uuid::new_v4();
        for mode in ["execute", "dry_run"] {
            let params = serde_json::json!({
                "mode": mode,
                "repository_id": repository.to_string(),
            });
            assert_eq!(
                task_invocation_repository_scope(RETENTION_EVALUATE_TASK_KIND, &params)
                    .expect("a UUID string resolves"),
                Some(repository),
                "mode {mode:?}: the scope is read the same way whether or not the \
                 invocation is destructive — a dry run is confined too",
            );
        }
    }

    #[test]
    fn an_unreadable_scope_is_an_error_and_never_a_fall_back_to_instance_wide() {
        for raw in [
            serde_json::json!({ "repository_id": "not-a-uuid" }),
            serde_json::json!({ "repository_id": "" }),
            serde_json::json!({ "repository_id": 7 }),
            serde_json::json!({ "repository_id": [] }),
            serde_json::json!({ "repository_id": { "key": "npm-proxy" } }),
        ] {
            let err = task_invocation_repository_scope(RETENTION_EVALUATE_TASK_KIND, &raw)
                .expect_err("an unreadable scope must not resolve");
            assert!(
                matches!(err, DomainError::Validation(_)),
                "params {raw}: expected a Validation error, got {err:?}",
            );
        }
    }

    /// The dispatch is what stops a `repository_id` in a permissive
    /// pass-through body from narrowing the question the gate asks about
    /// a sweep that cannot be confined. Walks the whole destructive set
    /// so a fourth kind cannot quietly inherit a scope it does not
    /// honour.
    #[test]
    fn only_retention_evaluate_can_be_scoped() {
        let params = serde_json::json!({ "repository_id": Uuid::new_v4().to_string() });
        for kind in DESTRUCTIVE_TASK_KINDS
            .iter()
            .chain(["noop", "scan", "bogus-kind", ""].iter())
        {
            let scope = task_invocation_repository_scope(kind, &params).expect("total");
            if *kind == RETENTION_EVALUATE_TASK_KIND {
                assert!(scope.is_some(), "retention-evaluate reads its own scope");
            } else {
                assert_eq!(
                    scope, None,
                    "kind {kind:?} sweeps the instance, so a repository_id in its params \
                     must not narrow the authority question asked about it",
                );
            }
        }
    }

    /// The error arm is per kind too: an unreadable scope on a kind that
    /// has none is not this function's business, and refusing it there
    /// would reject bodies that have always been accepted.
    #[test]
    fn an_unreadable_scope_on_an_unscopable_kind_is_not_read_at_all() {
        let params = serde_json::json!({ "repository_id": "not-a-uuid" });
        for kind in ["retention-purge", "eventstore-archive", "noop"] {
            assert_eq!(
                task_invocation_repository_scope(kind, &params).expect("not read"),
                None,
            );
        }
    }

    #[test]
    fn the_scope_key_is_the_one_the_reader_uses() {
        let repository = Uuid::new_v4();
        let params = serde_json::json!({
            RETENTION_EVALUATE_REPOSITORY_SCOPE_KEY: repository.to_string(),
        });
        assert_eq!(
            task_invocation_repository_scope(RETENTION_EVALUATE_TASK_KIND, &params).expect("total"),
            Some(repository),
        );
    }
}
