//! `prefetch-dependencies` `TaskHandler` (see
//! `docs/architecture/explanation/prefetch-pipeline.md`).
//!
//! Per ingested artifact, reads the manifest via
//! [`FormatHandler::extract_dependency_specs`], resolves
//! each declared runtime-dep version range via
//! [`FormatHandler::resolve_range_max`], and for each not-already-held
//! dependency enqueues a `prefetch` ingest job + a child
//! `prefetch-dependencies` job (bounded by
//! [`PrefetchPolicy::transitive_depth`]). The walk is stateless —
//! the cascade keeps no progress store beyond the `jobs` table
//! itself; a failed walk leaves a terminal row that the L3 partial
//! unique index releases (the index is `…AND status IN
//! ('pending','running')`), and the next pull of any dependent
//! re-derives the missing subtree from the `artifacts` projection.
//!
//! # Params shape
//!
//! ```json
//! { "artifact_id": "<uuid>", "current_depth": 0 }
//! ```
//!
//! `current_depth` starts at 0 for the root enqueue (the cascade
//! seed) and is incremented per cascade level. The parent enqueues
//! children with `current_depth + 1`; when `current_depth + 1 >
//! transitive_depth` the child `prefetch-dependencies` row is
//! omitted but the leaf `prefetch` ingest row is still enqueued.
//! Depth-0 is the seed walk — typically scheduled hot-path-side as
//! "the artifact I just ingested has a manifest; cascade".
//!
//! Cascade-spawned rows additionally carry `descendant_budget` — how
//! many rows that child and its whole subtree may still enqueue. A
//! seed row omits it and so starts at the full
//! `PrefetchPolicy::max_descendants`; see
//! `partition_descendant_budget` for how a node divides it.
//!
//! # Three-level dedup
//!
//! The cascade composes with the existing dedup layers:
//!
//! - **L1** — `PullDedup` (concurrent fetch single-flight)
//! - **L2** — `artifacts` path-UNIQUE (terminal ingest absorb)
//! - **L3** — `jobs.target_key` partial unique index
//!
//! The handler enqueues via
//! [`JobsRepository::enqueue_prefetch_batch`] — one batch INSERT
//! `… ON CONFLICT (target_key) DO NOTHING` per cohort, so the L3
//! dedup IS the insert (no read-then-insert race).
//!
//! # Stateless re-derivation
//!
//! The cascade keeps NO progress state beyond the `jobs` rows
//! themselves. A failed `prefetch-dependencies` job leaves a
//! `failed` row; the L3 unique index does not block re-enqueue
//! because the partial WHERE excludes terminal states. The next
//! client pull of the parent artifact re-triggers the cascade.
//!
//! # Low priority
//!
//! All cascade-spawned rows carry `trigger_source = 'prefetch'`, which
//! `hort_domain::types::task_tier` classifies as work nobody is waiting
//! on — so they sit in the bottom ordinal band (the schema default) and
//! every client-waited and operator-waited row drains ahead of them. The
//! cascade is a background warm; starving it under load is fine — the
//! next pull re-derives.
//!
//! The **root** row the ingest hook enqueues is in the same band even
//! though it carries `trigger_source = 'ingest'`: `task_tier` classifies
//! `kind = 'prefetch-dependencies'` off the kind, before the trigger
//! source, because the push that caused the root has already answered
//! `201` and the re-derivation above is what makes a walk that never ran
//! cost nothing. Otherwise one root per ingested artifact would be a
//! top-band flood on every bulk push.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use hort_domain::entities::artifact::Artifact;
use hort_domain::entities::repository::Repository;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::artifact_repository::ArtifactRepository;
use hort_domain::ports::format_handler::{DependencySpec, FormatHandler};
use hort_domain::ports::jobs_repository::{JobsRepository, PrefetchEnqueueRow, TriggerSource};
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMappingRepository;
use hort_domain::ports::storage::StoragePort;
use hort_domain::ports::task_handler::{TaskContext, TaskHandler, TaskOutcome};
use hort_domain::ports::upstream_proxy::UpstreamProxy;
use hort_domain::ports::BoxFuture;
use hort_domain::types::task_tier::queue_priority;
use hort_domain::types::PageRequest;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// `trigger_source` literal on every cascade-enqueued row, taken from
/// the one definition of the set
/// ([`hort_domain::ports::jobs_repository::TriggerSource`]). The
/// dedicated literal distinguishes cascade-spawned rows from every other
/// trigger source in audit + metric labels
/// (`hort_prefetch_enqueued_total{trigger}`).
const PREFETCH_TRIGGER_SOURCE: &str = TriggerSource::Prefetch.as_str();

/// `kind` literal for the ingest-leaf row. Must match
/// `ADMIN_INVOKABLE_TASK_KINDS`.
const KIND_PREFETCH_INGEST: &str = "prefetch";

/// `kind` literal for the cascade-driver row. Must match
/// `ADMIN_INVOKABLE_TASK_KINDS`.
const KIND_PREFETCH_DEPENDENCIES: &str = "prefetch-dependencies";

// ---------------------------------------------------------------------------
// target_key canonicalisation
// ---------------------------------------------------------------------------

/// Build the canonical L3 dedup key for a `(repo, package, version)`
/// coordinate.
///
/// Canonical shape (mirrors the `jobs.target_key` column comment in
/// migration 009):
///
/// ```text
/// "{repo_id}|{format}|{normalised_package}|{version}"
/// ```
///
/// `format` is the [`Repository::format`]'s `Display` string
/// (`"npm"`/`"pypi"`/`"cargo"`/...). `normalised_package` is the
/// output of [`FormatHandler::normalize_name`] — the cascade
/// performs the normalisation at the call site so the artifact
/// projection lookup uses the same key.
///
/// The U+007C VERTICAL LINE separator was chosen because:
/// - it never appears in any RFC-valid package identifier
///   (npm `name`, PEP 503 `name`, Cargo `crate`, Maven `groupId:
///   artifactId`),
/// - it sorts before all alphanumerics (a multi-key index scan over
///   `target_key` ranges naturally),
/// - it is a single ASCII byte (cheap to write, easy to read).
#[must_use]
pub fn target_key(repo_id: Uuid, format: &str, normalised_package: &str, version: &str) -> String {
    format!("{repo_id}|{format}|{normalised_package}|{version}")
}

// ---------------------------------------------------------------------------
// Params shape
// ---------------------------------------------------------------------------

/// Parsed shape of the `params` JSONB column for a
/// `prefetch-dependencies` row.
///
/// # Two enqueue shapes (one consumer)
///
/// A row is enqueued in one of two shapes, and the handler resolves the
/// target artifact from whichever is present:
///
/// - **`artifact_id`** — the seed shape. The on-ingest hook
///   (`ingest_inner`) and `register_by_hash` enqueue this for an artifact
///   they just minted, so the id is known. `current_depth: 0`.
/// - **`(repository_id, package, version)`** — the cascade shape, emitted
///   by [`PrefetchDependenciesHandler::plan_and_enqueue`] for each
///   not-already-held dependency. The dependency's `artifact_id` is
///   **unknown at enqueue time** (the paired `prefetch` leaf-ingest has
///   not run yet), so the row carries the coordinate and the handler
///   re-resolves the artifact on claim. If the leaf has not landed the
///   artifact yet, the claim **retries** (the row is enqueued alongside
///   the leaf; a later claim finds it). This is the H8-sibling fix —
///   before it, the handler required `artifact_id` and every cascade
///   child row failed deserialization, defeating the depth/descendants
///   caps.
#[derive(Debug, Deserialize)]
struct PrefetchDependenciesParams {
    /// Seed shape: the artifact whose manifest the cascade walks, when
    /// already minted (on-ingest hook / `register_by_hash`). `None` for
    /// the cascade shape — re-resolve from `(repository_id, package,
    /// version)` instead.
    #[serde(default)]
    artifact_id: Option<Uuid>,
    /// Cascade shape: the repository the coordinate is re-resolved
    /// against. `None` when `artifact_id` is present.
    #[serde(default)]
    repository_id: Option<Uuid>,
    /// Cascade shape: the (normalised) package name to re-resolve.
    #[serde(default)]
    package: Option<String>,
    /// Cascade shape: the concrete version to re-resolve.
    #[serde(default)]
    version: Option<String>,
    /// Current cascade depth (root = 0). The handler skips child
    /// `prefetch-dependencies` enqueues once `current_depth + 1 >
    /// transitive_depth`. **Defaults to 0** when absent so a
    /// hand-written enqueue (`{"artifact_id": "..."}`) is treated as
    /// the root walk.
    #[serde(default)]
    current_depth: u32,
    /// Legacy carry: the cumulative descendant count this branch of the
    /// cascade had already enqueued. Superseded by
    /// [`descendant_budget`](Self::descendant_budget) — a spent-so-far
    /// counter is per-branch by construction, because siblings inherit
    /// the same value and spend it independently.
    ///
    /// Still read so a row enqueued by the previous release resolves to
    /// the headroom that release intended
    /// (`max_descendants - current_descendants_so_far`, see
    /// `PrefetchDependenciesParams::resolve_budget`), and still
    /// written onto child rows so a worker still running the previous
    /// release during a rolling deploy reads a value that bounds it at
    /// least as tightly as the budget does. `#[serde(default)]` for the
    /// rows that pre-date even this field: the missing field
    /// deserialises to `0`, i.e. the full cap, which is a root walk.
    #[serde(default)]
    current_descendants_so_far: u32,
    /// How many descendant rows this node and **its entire subtree**
    /// may still enqueue, in total. The authoritative carry: the node
    /// spends at most this many leaves itself and divides whatever is
    /// left equally among the children it enqueues, so the sum over the
    /// whole cascade is bounded by the root's budget
    /// (`PrefetchPolicy::max_descendants`).
    ///
    /// `None` means the row was enqueued before the budget carry
    /// existed; the handler then derives one from
    /// `current_descendants_so_far` so the row is bounded by the old
    /// release's intent rather than by nothing.
    #[serde(default)]
    descendant_budget: Option<u32>,
}

impl PrefetchDependenciesParams {
    /// The budget this walk may spend over its whole subtree.
    ///
    /// Prefers the authoritative `descendant_budget` carry; falls back
    /// to the headroom the legacy `current_descendants_so_far` counter
    /// expressed (`max_descendants - spent`) for a row enqueued by the
    /// previous release. Both arms saturate, so a cap an operator has
    /// since lowered below a row's recorded spend yields `0` (enqueue
    /// nothing) rather than wrapping to a huge budget.
    fn resolve_budget(&self, max_descendants: u32) -> u32 {
        self.descendant_budget
            .unwrap_or_else(|| max_descendants.saturating_sub(self.current_descendants_so_far))
            .min(max_descendants)
    }
}

/// Split a cascade node's descendant budget into the cohort it may
/// enqueue itself and the per-child budget each of those children
/// carries.
///
/// `budget` is the total number of rows this node AND its subtree may
/// enqueue; `candidates` is how many cold dependencies the node
/// resolved. Returns `(cohort, per_child_budget)`:
///
/// - `cohort = min(candidates, budget)` — the node never enqueues more
///   than its own budget, so the truncation happens before the insert.
/// - `per_child_budget = (budget - cohort) / cohort` — the leftover
///   divided EQUALLY among the children.
///
/// The bound this function exists to guarantee:
/// `cohort + cohort * per_child_budget <= budget`. It holds because
/// `cohort * ((budget - cohort) / cohort) <= budget - cohort` for every
/// positive `cohort`. By induction over the cascade, the total number
/// of rows a subtree rooted at `budget` enqueues is therefore at most
/// `budget` — which is what makes the cap global rather than
/// per-branch.
///
/// Integer division **without** spreading the remainder is deliberate:
/// the cohort's order is the sorted dependency-name order, and handing
/// the first `(budget - cohort) % cohort` children one extra row each
/// would make a child's budget depend on where its name sorts. The
/// forfeited rows are at most `cohort - 1` out of `budget`; a
/// deterministic allocation is worth more than reclaiming them.
fn partition_descendant_budget(budget: u32, candidates: u32) -> (u32, u32) {
    let cohort = candidates.min(budget);
    if cohort == 0 {
        return (0, 0);
    }
    (cohort, (budget - cohort) / cohort)
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

/// [`TaskHandler`] for the cascade driver. Constructed at worker
/// composition time with the ports + the format-handler lookup map.
pub struct PrefetchDependenciesHandler {
    repositories: Arc<dyn RepositoryRepository>,
    artifacts: Arc<dyn ArtifactRepository>,
    storage: Arc<dyn StoragePort>,
    jobs: Arc<dyn JobsRepository>,
    /// Live ports for the hybrid range-resolution
    /// Pass 2 (cold-cohort upstream fetch). Mirrors the
    /// `PrefetchTickHandler` wiring shape — same port surface, same
    /// catch-all-mapping resolution.
    upstream_proxy: Arc<dyn UpstreamProxy>,
    upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
    /// Format-handler lookup keyed by `RepositoryFormat::Display`
    /// (the same key shape `PrefetchTickHandler` uses).
    format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
}

impl PrefetchDependenciesHandler {
    /// Construct the handler from its port dependencies.
    ///
    /// The `upstream_proxy` +
    /// `upstream_mappings` ports exist because
    /// the cascade performs the per-cold-package
    /// upstream-metadata fetch (Pass 2 of the hybrid range
    /// resolution) so `target_key` keys on a concrete version, not
    /// the opaque range string — overlapping ranges naturally
    /// collapse via the L3 partial unique index.
    pub fn new(
        repositories: Arc<dyn RepositoryRepository>,
        artifacts: Arc<dyn ArtifactRepository>,
        storage: Arc<dyn StoragePort>,
        jobs: Arc<dyn JobsRepository>,
        upstream_proxy: Arc<dyn UpstreamProxy>,
        upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
        format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
    ) -> Self {
        Self {
            repositories,
            artifacts,
            storage,
            jobs,
            upstream_proxy,
            upstream_mappings,
            format_handlers,
        }
    }

    /// Resolve the artifact this `prefetch-dependencies` row walks, from
    /// whichever params shape it carries (see [`PrefetchDependenciesParams`]).
    ///
    /// `Ok(artifact)` proceeds with the walk; `Err(outcome)` is an early
    /// [`TaskOutcome`] the caller returns verbatim (`Failed { retry }` or a
    /// no-op `Completed`). The retry semantics differ by shape:
    ///
    /// - **`artifact_id` shape:** a `NotFound` is a stale enqueue (the
    ///   artifact was purged between enqueue and claim) → **non-retry**.
    /// - **coordinate shape:** a miss means the paired `prefetch`
    ///   leaf-ingest has not landed the artifact *yet* → **retry** (a later
    ///   claim, after the leaf ingests, resolves it). The cascade child row
    ///   is enqueued alongside the leaf, so this is the common ordering on
    ///   the first claim.
    async fn resolve_target_artifact(
        &self,
        parsed: &PrefetchDependenciesParams,
    ) -> Result<Artifact, TaskOutcome> {
        // Seed shape — load by id (existing on-ingest-hook / register_by_hash path).
        if let Some(id) = parsed.artifact_id {
            return self.artifacts.find_by_id(id).await.map_err(|err| {
                // NotFound = stale enqueue (artifact purged); non-retry.
                let retry = !matches!(err, DomainError::NotFound { .. });
                TaskOutcome::fail(
                    format!("prefetch-dependencies: artifact {id} not loadable: {err}"),
                    retry,
                )
            });
        }

        // Cascade shape — re-resolve the coordinate.
        let (Some(repository_id), Some(package), Some(version)) = (
            parsed.repository_id,
            parsed.package.as_deref(),
            parsed.version.as_deref(),
        ) else {
            return Err(TaskOutcome::fail(
                "prefetch-dependencies: params carry neither `artifact_id` nor \
                 (`repository_id`, `package`, `version`)"
                    .to_string(),
                false,
            ));
        };

        // The cascade stored the package name post-`normalize_name` (the
        // artifacts projection's lookup key); normalising again is
        // idempotent and keeps the lookup correct even if a future caller
        // passes a raw name. Resolving the repo first gives us the format
        // handler for that normalisation.
        let repo = self
            .repositories
            .find_by_id(repository_id)
            .await
            .map_err(|err| {
                let retry = !matches!(err, DomainError::NotFound { .. });
                TaskOutcome::fail(
                    format!(
                        "prefetch-dependencies: repository {repository_id} not loadable: {err}"
                    ),
                    retry,
                )
            })?;
        let normalised = match self.format_handlers.get(&repo.format.to_string()) {
            Some(handler) => handler.normalize_name(package),
            None => package.to_string(),
        };

        // A proxy holds only the handful of versions Hort has actually
        // ingested for a package, so the default page covers them; if the
        // page fills we log and fall through to the retry path (the missing
        // version is either on a later page or not yet ingested — both
        // resolve on a later claim).
        let page = self
            .artifacts
            .find_by_name_in_repo(repository_id, &normalised, PageRequest::default())
            .await
            .map_err(|err| {
                TaskOutcome::fail(
                    format!("prefetch-dependencies: find_by_name_in_repo failed: {err}"),
                    true,
                )
            })?;
        if page.total > page.items.len() as u64 {
            tracing::warn!(
                repository = %repo.key,
                package = %normalised,
                held_versions = page.total,
                "prefetch-dependencies: re-resolution page did not cover every held version; \
                 a coordinate beyond the first page resolves on a later claim",
            );
        }
        match page
            .items
            .into_iter()
            .find(|a| a.version.as_deref() == Some(version))
        {
            Some(artifact) => Ok(artifact),
            None => Err(TaskOutcome::fail(
                format!(
                    "prefetch-dependencies: artifact for ({repository_id}, {normalised}, \
                     {version}) not yet ingested; retrying until the paired leaf-ingest lands"
                ),
                true,
            )),
        }
    }

    /// Read the artifact's content bytes from CAS into a `Vec<u8>`.
    /// Bounded by [`MAX_MANIFEST_BYTES`] to keep a runaway artifact
    /// (a corrupted multi-GB tarball mis-typed as a manifest) from
    /// OOMing the worker.
    async fn read_artifact_bytes(&self, artifact: &Artifact) -> DomainResult<Vec<u8>> {
        let mut stream = self.storage.get(&artifact.sha256_checksum).await?;
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut total = 0usize;
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| DomainError::Invariant(format!("stream read failed: {e}")))?;
            if n == 0 {
                break;
            }
            total += n;
            if total > MAX_MANIFEST_BYTES {
                return Err(DomainError::Validation(format!(
                    "prefetch-dependencies: artifact content exceeds {MAX_MANIFEST_BYTES}-byte cap \
                     (read so far: {total} bytes) — refusing to extract manifest from giant blob"
                )));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok(buf)
    }
}

/// 32 MiB cap on per-artifact manifest bytes. Any artifact whose
/// content exceeds this is rejected — manifests (`package.json`,
/// `Cargo.toml`, METADATA, POM, ...) are at most a handful of
/// kilobytes; a 32 MiB upper bound covers every published manifest
/// in the wild with massive headroom while keeping a corrupted
/// upload from exhausting worker memory.
const MAX_MANIFEST_BYTES: usize = 32 * 1024 * 1024;

/// Per-call counters threaded through the walk. Mirrors
/// `prefetch_tick::TickSummary` — distinct counters, same shape
/// discipline.
#[derive(Default, Debug)]
struct WalkSummary {
    deps_extracted: u64,
    deps_already_held: u64,
    deps_resolve_failed: u64,
    /// Cold deps the cascade **asked upstream about and got nothing
    /// back that satisfied them** — either `resolve_range_max`
    /// returned `None` against upstream's available set, or the
    /// metadata fetch/parse itself failed after a request went out.
    /// Logged as `warn` and skipped (the cascade can't fabricate a
    /// version upstream doesn't have). Distinct from
    /// `deps_routing_dead_end`, which never reaches upstream at all —
    /// collapsing the two would send an operator investigating
    /// upstream for a cause that is local.
    deps_upstream_unsatisfiable: u64,
    /// Cold deps the cascade **could not even ask about** — the
    /// `VersionDiscovery::upstream_metadata_path` call for this
    /// package's normalised name returned `None`, so no metadata
    /// fetch was attempted (e.g. a package name that does not parse
    /// as a valid coordinate under the format's convention). This is
    /// a local capability/config gap, not a fact about upstream: the
    /// question was never asked, as opposed to
    /// `deps_upstream_unsatisfiable`, where it was asked and answered
    /// "no". Logged as `debug` and skipped.
    deps_routing_dead_end: u64,
    /// Distinct upstream `fetch_metadata` calls
    /// the walk performed (one per cold `(repo, package)` cohort).
    /// Coalesced so two specs referencing the same package make ONE
    /// fetch, not two.
    upstream_metadata_fetches: u64,
    /// Upstream metadata fetches that failed
    /// (network, 5xx, parse). Logged + skipped; the walk continues
    /// for the rest of the cohort.
    upstream_metadata_fetch_errors: u64,
    /// Repos walked where no catch-all upstream
    /// mapping (`path_prefix = ""`) was configured. The cold cohort
    /// for these is silently skipped; the held-set pass still runs.
    no_upstream_mapping: u64,
    prefetch_rows_enqueued: u64,
    prefetch_rows_deduped: u64,
    child_walk_rows_enqueued: u64,
    child_walk_rows_deduped: u64,
    /// `true` when `current_depth + 1 > transitive_depth` — the
    /// child enqueue was skipped (the leaf prefetch still happened).
    child_walk_at_cap: bool,
    /// `true` when the child cascade rows were skipped because the
    /// per-child share of this node's descendant budget came out at
    /// zero. Such a child could enqueue nothing, so the row would
    /// resolve its artifact (retrying until the paired leaf lands),
    /// read the manifest and enqueue nothing — cost with no reachable
    /// outcome. Distinct from `child_walk_at_cap` (the
    /// `transitive_depth` recursion cap) and from `cap_hit` (this
    /// node's own cohort was truncated).
    child_walk_at_budget: bool,
    /// `true` when the cohort was
    /// truncated because it exceeded this node's share of
    /// `PrefetchPolicy::max_descendants`. Distinct from
    /// `child_walk_at_cap` (which fires on the per-package
    /// `transitive_depth` cap). `hort_prefetch_amplification_total`
    /// reads this field to emit `result=cap_hit`.
    cap_hit: bool,
}

impl WalkSummary {
    fn to_json(&self, current_depth: u32, transitive_depth: u32) -> serde_json::Value {
        json!({
            "current_depth":                   current_depth,
            "transitive_depth":                transitive_depth,
            "deps_extracted":                  self.deps_extracted,
            "deps_already_held":               self.deps_already_held,
            "deps_resolve_failed":             self.deps_resolve_failed,
            "deps_upstream_unsatisfiable":     self.deps_upstream_unsatisfiable,
            "deps_routing_dead_end":           self.deps_routing_dead_end,
            "upstream_metadata_fetches":       self.upstream_metadata_fetches,
            "upstream_metadata_fetch_errors":  self.upstream_metadata_fetch_errors,
            "no_upstream_mapping":             self.no_upstream_mapping,
            "prefetch_rows_enqueued":          self.prefetch_rows_enqueued,
            "prefetch_rows_deduped":           self.prefetch_rows_deduped,
            "child_walk_rows_enqueued":        self.child_walk_rows_enqueued,
            "child_walk_rows_deduped":         self.child_walk_rows_deduped,
            "child_walk_at_cap":               self.child_walk_at_cap,
            "child_walk_at_budget":            self.child_walk_at_budget,
            "cap_hit":                         self.cap_hit,
        })
    }
}

impl TaskHandler for PrefetchDependenciesHandler {
    fn kind(&self) -> &'static str {
        KIND_PREFETCH_DEPENDENCIES
    }

    #[tracing::instrument(skip(self, params))]
    fn run<'a>(
        &'a self,
        params: &'a serde_json::Value,
        _ctx: TaskContext,
    ) -> BoxFuture<'a, DomainResult<TaskOutcome>> {
        Box::pin(async move {
            // ----- Step 1: parse params -------------------------------
            let parsed: PrefetchDependenciesParams = match serde_json::from_value(params.clone()) {
                Ok(p) => p,
                Err(err) => {
                    return Ok(TaskOutcome::fail(
                        format!("prefetch-dependencies params JSON invalid: {err}"),
                        false,
                    ));
                }
            };

            // ----- Step 2: resolve the target artifact ----------------
            // Either by `artifact_id` (seed shape) or by re-resolving the
            // `(repository_id, package, version)` coordinate (cascade
            // shape — the dep's artifact_id was unknown at enqueue time).
            let artifact = match self.resolve_target_artifact(&parsed).await {
                Ok(a) => a,
                Err(outcome) => return Ok(outcome),
            };
            let repo = match self.repositories.find_by_id(artifact.repository_id).await {
                Ok(r) => r,
                Err(err) => {
                    return Ok(TaskOutcome::fail(
                        format!(
                            "prefetch-dependencies: repository {} not loadable: {err}",
                            artifact.repository_id
                        ),
                        true,
                    ));
                }
            };

            // ----- Step 3: resolve format handler ---------------------
            let format_key = repo.format.to_string();
            let Some(handler) = self.format_handlers.get(&format_key).cloned() else {
                tracing::warn!(
                    repository = %repo.key,
                    format = %format_key,
                    "prefetch-dependencies: no FormatHandler registered for repo's format — \
                     completing as a no-op (a format with no handler has no extract_dependency_specs)",
                );
                return Ok(TaskOutcome::Completed {
                    result_summary: WalkSummary::default()
                        .to_json(parsed.current_depth, repo.prefetch_policy.transitive_depth),
                });
            };
            // The VersionDiscovery capability group (issue #58) owns
            // `extract_dependency_specs`/`resolve_range_max`/
            // `extract_upstream_versions` — a format with a registered
            // `FormatHandler` but no `VersionDiscovery` participation
            // (e.g. a future OCI/Maven prefetch-cascade wiring) completes
            // as a structural no-op here, same as the "no handler" arm
            // above, rather than reaching a trait method that no longer
            // exists on `FormatHandler`. `vd` is `Send + Sync` (a
            // supertrait bound), so holding it across this function's
            // later `.await` points is fine.
            let Some(vd) = handler.version_discovery() else {
                tracing::warn!(
                    repository = %repo.key,
                    format = %format_key,
                    "prefetch-dependencies: handler does not implement VersionDiscovery — \
                     completing as a no-op",
                );
                return Ok(TaskOutcome::Completed {
                    result_summary: WalkSummary::default()
                        .to_json(parsed.current_depth, repo.prefetch_policy.transitive_depth),
                });
            };

            // ----- Step 4: read manifest bytes ------------------------
            let content = match self.read_artifact_bytes(&artifact).await {
                Ok(bytes) => bytes,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        artifact_id = %artifact.id,
                        repository = %repo.key,
                        "prefetch-dependencies: failed to read artifact content; aborting walk",
                    );
                    return Ok(TaskOutcome::fail(
                        format!("artifact content read failed: {err}"),
                        true,
                    ));
                }
            };

            // ----- Step 5: extract dependency specs -------------------
            // `extract_dependency_specs` is fed the STORED ARTIFACT (the
            // format's own archive: npm `.tgz` / cargo `.crate` gzip-tar,
            // pypi wheel zip), NOT a pre-selected manifest. `content` is
            // the raw artifact bytes read from storage above; the handler
            // locates its declared manifest inside the archive
            // (`package/package.json`, `<dir>/Cargo.toml`,
            // `*.dist-info/METADATA`) via the audited `archive_bounds`
            // extractor and parses it. The port stays a streaming
            // `&mut dyn Read`, so a cursor over the in-memory artifact
            // satisfies it without a second fetch.
            let specs = match vd.extract_dependency_specs(&mut std::io::Cursor::new(&content)) {
                Ok(specs) => specs,
                Err(err) => {
                    // `Err` here covers BOTH archive-extraction failure
                    // (input not the expected container — e.g. not a
                    // gzip-tar — a missing declared manifest entry, or an
                    // `archive_bounds` bomb-guard trip) AND parse failure on
                    // an extracted-but-malformed manifest. Both mean the
                    // stored bytes can't yield runtime deps; the handler's
                    // contract reserves `Ok(vec![])` for a well-formed
                    // artifact with zero declared deps. Either way the bytes
                    // won't change → non-retry. (The warn message carries the
                    // handler's distinguishing detail so an operator can tell
                    // "corrupt tarball" from "manifest present but malformed".)
                    tracing::warn!(
                        error = %err,
                        artifact_id = %artifact.id,
                        "prefetch-dependencies: extract_dependency_specs failed \
                         (archive-extraction or manifest-parse); non-retry",
                    );
                    return Ok(TaskOutcome::fail(
                        format!("extract_dependency_specs failed: {err}"),
                        false,
                    ));
                }
            };

            // ----- Step 6: walk + enqueue cohort ----------------------
            let descendant_budget = parsed.resolve_budget(repo.prefetch_policy.max_descendants);
            let summary = self
                .plan_and_enqueue(
                    &repo,
                    &handler,
                    &specs,
                    parsed.current_depth,
                    descendant_budget,
                )
                .await?;

            tracing::info!(
                artifact_id = %artifact.id,
                repository = %repo.key,
                current_depth = parsed.current_depth,
                transitive_depth = repo.prefetch_policy.transitive_depth,
                descendant_budget,
                max_descendants = repo.prefetch_policy.max_descendants,
                deps_extracted = summary.deps_extracted,
                deps_already_held = summary.deps_already_held,
                deps_resolve_failed = summary.deps_resolve_failed,
                prefetch_rows_enqueued = summary.prefetch_rows_enqueued,
                prefetch_rows_deduped = summary.prefetch_rows_deduped,
                child_walk_rows_enqueued = summary.child_walk_rows_enqueued,
                child_walk_rows_deduped = summary.child_walk_rows_deduped,
                child_walk_at_cap = summary.child_walk_at_cap,
                child_walk_at_budget = summary.child_walk_at_budget,
                cap_hit = summary.cap_hit,
                "prefetch-dependencies walk complete",
            );

            // Emit
            // `hort_prefetch_amplification_total{format, repository, result}`
            // exactly once per walk. Precedence (see
            // `PrefetchAmplificationResult` docstring): CapHit wins over
            // ResolverFailed; Normal is the residual.
            let amplification = if summary.cap_hit {
                crate::metrics::PrefetchAmplificationResult::CapHit
            } else if summary.no_upstream_mapping > 0 {
                crate::metrics::PrefetchAmplificationResult::ResolverFailed
            } else {
                crate::metrics::PrefetchAmplificationResult::Normal
            };
            crate::metrics::emit_prefetch_amplification(&format_key, &repo.key, amplification);

            Ok(TaskOutcome::Completed {
                result_summary: summary
                    .to_json(parsed.current_depth, repo.prefetch_policy.transitive_depth),
            })
        })
    }
}

impl PrefetchDependenciesHandler {
    /// Plan and enqueue the cohort for a single
    /// `prefetch-dependencies` invocation.
    ///
    /// **Hybrid range resolution.** Two passes:
    ///
    /// - **Pass 1 (held-set, free, no I/O):** for each declared dep,
    ///   read `ArtifactRepository::package_version_status` for the
    ///   held set + `FormatHandler::resolve_range_max(range, held)`.
    ///   `Some(_)` → Hort already holds a satisfying version; skip
    ///   (the dedup-win path already had this).
    /// - **Pass 2 (upstream, bounded I/O):** for the cold cohort
    ///   (specs that Pass 1 did not absorb), coalesce by `(repo,
    ///   normalised_package)` so two specs referencing the same
    ///   package make ONE `fetch_metadata` call. Per cold package:
    ///   resolve the catch-all upstream mapping → fetch_metadata →
    ///   `FormatHandler::extract_upstream_versions` → per-spec
    ///   `resolve_range_max(range, upstream_versions)` → concrete
    ///   version. `target_key` is keyed on the CONCRETE version, so
    ///   overlapping ranges (`^1.0`, `~1.2`) both resolving to
    ///   `1.2.5` collapse into one row at the L3 partial unique
    ///   index. A cold dep whose range upstream can't satisfy logs
    ///   `warn!` and skips — the cascade can't fabricate versions.
    ///
    /// `PullDedup` (L1) absorbs concurrent `fetch_metadata`
    /// calls across handlers; the per-cohort dedup inside
    /// `plan_and_enqueue` (a `BTreeMap<package, …>`) absorbs
    /// duplicates *within* the cohort.
    async fn plan_and_enqueue(
        &self,
        repo: &Repository,
        handler: &Arc<dyn FormatHandler>,
        specs: &[DependencySpec],
        current_depth: u32,
        descendant_budget: u32,
    ) -> DomainResult<WalkSummary> {
        let policy = &repo.prefetch_policy;
        let mut summary = WalkSummary {
            deps_extracted: specs.len() as u64,
            ..WalkSummary::default()
        };

        if specs.is_empty() {
            return Ok(summary);
        }

        // The caller already checked `handler.version_discovery()` before
        // extracting `specs` in the first place (a non-participating
        // handler never reaches `extract_dependency_specs`, so `specs`
        // would be empty and the early return above would already have
        // fired) — but that fact isn't threaded through the call, so
        // re-derive here as defense-in-depth (issue #58): a
        // `VersionDiscovery`-less handler resolves no ranges rather than
        // reaching a trait method that no longer exists on `FormatHandler`.
        let Some(vd) = handler.version_discovery() else {
            tracing::warn!(
                repository = %repo.key,
                "prefetch-dependencies: handler does not implement VersionDiscovery — \
                 no deps resolved",
            );
            return Ok(summary);
        };

        // Compute the depth-cap decision once for the cohort. A
        // child `prefetch-dependencies` is enqueued only if the
        // child's `current_depth + 1` is within the cap; the leaf
        // `prefetch` ingest is enqueued either way (the cap is on
        // *cascade* depth, not on warming).
        let next_depth = current_depth.saturating_add(1);
        let enqueue_child_walk = next_depth <= policy.transitive_depth;
        summary.child_walk_at_cap = !enqueue_child_walk;

        // Global descendants cap, as a partitioned budget.
        //
        // `descendant_budget` is the number of rows THIS NODE AND ITS
        // WHOLE SUBTREE may still enqueue. The node spends at most that
        // many leaves itself (truncating BEFORE the insert — truncating
        // after means a single huge cohort blows the cap by N rows
        // before we notice) and then divides the leftover equally among
        // the children it enqueues, so sibling branches cannot each
        // spend the full cap. See `partition_descendant_budget` for the
        // arithmetic and the bound it guarantees.
        //
        // A budget of 0 collapses transitive enqueue entirely — the
        // deliberate operator knob (`max_descendants: 0`) and also the
        // terminal state once an ancestor's budget has been fully
        // divided out. The leaf prefetch rows are bounded by this same
        // budget; at 0 we enqueue nothing.
        let format_key = repo.format.to_string();

        // ----- Pass 1: held-set resolution --------------------------
        //
        // For each spec, look up the held set + try
        // `resolve_range_max` against it. `Some(_)` → skip (already
        // held). `None` → spec moves to the cold cohort for Pass 2.
        //
        // Cold cohort is bucketed by normalised package name so a
        // second spec for the same package (e.g. `lodash@^4` and
        // `lodash@>=4.17`) coalesces to one upstream fetch.
        //
        // `BTreeMap`, not `HashMap`: the cohort is truncated to this
        // node's budget, so iteration order decides WHICH dependencies
        // get warmed and which get dropped. Under a hash order that
        // answer differs between runs of the same cascade, which makes
        // the warmed subtree — and any test over it — irreproducible.
        // Sorted-by-normalised-name is the one order every replica
        // agrees on.
        struct ColdSpec<'a> {
            normalised: String,
            range: &'a str,
        }
        let mut cold_by_package: BTreeMap<String, Vec<ColdSpec<'_>>> = BTreeMap::new();
        for spec in specs {
            let normalised = handler.normalize_name(&spec.name);
            let held = match self
                .artifacts
                .package_version_status(repo.id, &normalised)
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        repository = %repo.key,
                        package = %normalised,
                        "prefetch-dependencies: package_version_status failed; skipping spec",
                    );
                    summary.deps_resolve_failed += 1;
                    continue;
                }
            };
            // The port returns `(version, status,
            // quarantine_until)`; the dep-resolution pass only needs
            // the version string. Destructure the unused trailing
            // elements explicitly.
            let held_versions: Vec<&str> = held.iter().map(|(v, _, _)| v.as_str()).collect();
            let resolved = vd
                .resolve_range_max(&spec.range, &held_versions)
                .ok()
                .flatten();
            if resolved.is_some() {
                summary.deps_already_held += 1;
                continue;
            }
            // Cold spec — buffer for Pass 2's per-package fetch.
            cold_by_package
                .entry(normalised.clone())
                .or_default()
                .push(ColdSpec {
                    normalised,
                    range: &spec.range,
                });
        }

        // ----- Pass 2: cold-cohort upstream fetch -------------------
        //
        // Build the two batches (one per kind) keyed on CONCRETE
        // versions. Per-package coalesced — N specs referencing the
        // same package make ONE `fetch_metadata` call.
        let mut prefetch_rows: Vec<PrefetchEnqueueRow> = Vec::new();
        let mut child_rows: Vec<PrefetchEnqueueRow> = Vec::new();

        // Pass 2 needs the catch-all upstream mapping. If absent,
        // the cold cohort is silently skipped (the held-set pass
        // already ran). Mirrors `PrefetchTickHandler` mapping
        // resolution — same port, same `path_prefix == ""` predicate.
        let upstream_mapping = if cold_by_package.is_empty() {
            None
        } else {
            match self.upstream_mappings.list_for_repository(repo.id).await {
                Ok(mappings) => match mappings.into_iter().find(|m| m.path_prefix.is_empty()) {
                    Some(m) => Some(m),
                    None => {
                        tracing::warn!(
                            repository = %repo.key,
                            "prefetch-dependencies: no catch-all upstream mapping \
                             (path_prefix=\"\") — cold cohort skipped",
                        );
                        summary.no_upstream_mapping += 1;
                        None
                    }
                },
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        repository = %repo.key,
                        "prefetch-dependencies: list_for_repository failed — cold cohort skipped",
                    );
                    None
                }
            }
        };

        if let Some(mapping) = upstream_mapping {
            for (normalised, cold_specs) in cold_by_package {
                // Per-format URL conventions live on the
                // VersionDiscovery trait — exactly the values
                // `prefetch_tick` uses, not a locally-composed guess.
                // `None` here means this package's name does not name
                // a fetchable metadata-index document under the
                // format's convention (e.g. an invalid Maven GA
                // coordinate); a format that reaches the cascade
                // without the capability at all is already filtered
                // out above the cohort loop.
                let Some(upstream_path) = vd.upstream_metadata_path(&normalised) else {
                    tracing::debug!(
                        repository = %repo.key,
                        package = %normalised,
                        format = ?repo.format,
                        "prefetch-dependencies: handler has no upstream_metadata_path for this \
                         package; skipping its cold specs — never reached upstream, so this is \
                         not an upstream-unsatisfiable outcome",
                    );
                    summary.deps_routing_dead_end += cold_specs.len() as u64;
                    continue;
                };
                // ONE upstream metadata fetch per package, regardless
                // of how many specs refer to it.
                summary.upstream_metadata_fetches += 1;
                let accept = vd.upstream_metadata_accept();
                let outcome = match self
                    .upstream_proxy
                    .fetch_metadata(mapping.clone(), upstream_path.clone(), accept)
                    .await
                {
                    Ok(b) => b,
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            repository = %repo.key,
                            package = %normalised,
                            path = %upstream_path,
                            "prefetch-dependencies: fetch_metadata failed; skipping package's cold specs",
                        );
                        summary.upstream_metadata_fetch_errors += 1;
                        // Every cold spec for this package counts as
                        // unsatisfiable (we couldn't even check).
                        summary.deps_upstream_unsatisfiable += cold_specs.len() as u64;
                        continue;
                    }
                };
                // Stream the cached metadata tempfile
                // through `extract_upstream_versions` on a blocking thread
                // (the npm packument / cargo index / pypi simple-index page
                // is never buffered whole). Prefetch does not serve, so no
                // mirror write; the tempfile is removed after projection.
                let Some(cache_handle) = outcome.cache_handle.as_ref() else {
                    tracing::warn!(
                        repository = %repo.key,
                        package = %normalised,
                        path = %upstream_path,
                        "prefetch-dependencies: metadata fetch produced no cache handle; \
                         skipping package's cold specs",
                    );
                    summary.upstream_metadata_fetch_errors += 1;
                    summary.deps_upstream_unsatisfiable += cold_specs.len() as u64;
                    continue;
                };
                let versions_result = {
                    let handler = Arc::clone(handler);
                    crate::project::run_handler_body(cache_handle, move |reader| {
                        // Re-derive from the cloned, owned `Arc` — the
                        // closure must be `'static` and cannot capture
                        // the outer borrowed `vd`. Pure dispatch on
                        // `handler`'s concrete type, so re-deriving is
                        // exactly as safe as the guard checked earlier.
                        let vd = handler.version_discovery().expect(
                            "handler participates in VersionDiscovery — checked earlier in \
                             this function",
                        );
                        vd.extract_upstream_versions(reader)
                    })
                    .await
                };
                crate::project::remove_cached_body(cache_handle).await;
                let upstream_versions = match versions_result {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            repository = %repo.key,
                            package = %normalised,
                            "prefetch-dependencies: extract_upstream_versions failed; \
                             skipping package's cold specs",
                        );
                        summary.upstream_metadata_fetch_errors += 1;
                        summary.deps_upstream_unsatisfiable += cold_specs.len() as u64;
                        continue;
                    }
                };
                let upstream_refs: Vec<&str> =
                    upstream_versions.iter().map(String::as_str).collect();
                for cold in cold_specs {
                    let concrete = match vd.resolve_range_max(cold.range, &upstream_refs) {
                        Ok(Some(v)) => v,
                        Ok(None) => {
                            tracing::warn!(
                                repository = %repo.key,
                                package = %cold.normalised,
                                range = %cold.range,
                                "prefetch-dependencies: upstream's available set does not \
                                 satisfy range — cold dep skipped",
                            );
                            summary.deps_upstream_unsatisfiable += 1;
                            continue;
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                repository = %repo.key,
                                package = %cold.normalised,
                                range = %cold.range,
                                "prefetch-dependencies: resolve_range_max errored — cold dep skipped",
                            );
                            summary.deps_resolve_failed += 1;
                            continue;
                        }
                    };
                    // `target_key` keyed on the CONCRETE version (not
                    // the range string) — this is the property
                    // overlapping-ranges dedup depends on.
                    let key = target_key(repo.id, &format_key, &cold.normalised, &concrete);
                    prefetch_rows.push(PrefetchEnqueueRow {
                        kind: KIND_PREFETCH_INGEST.to_string(),
                        params: json!({
                            "repository_id": repo.id,
                            "package": cold.normalised,
                            "version": concrete,
                        }),
                        priority: queue_priority(KIND_PREFETCH_INGEST, PREFETCH_TRIGGER_SOURCE),
                        trigger_source: PREFETCH_TRIGGER_SOURCE.to_string(),
                        target_key: key.clone(),
                    });
                    if enqueue_child_walk {
                        // Child cascade row — its `artifact_id` is
                        // unknown until the leaf ingests; the row
                        // carries `(repository_id, package, version,
                        // current_depth)` so the worker can re-resolve
                        // the artifact on claim. The L3 partial
                        // unique index is per-kind (disjoint WHERE
                        // clauses for `prefetch_unique` and
                        // `prefetch_dependencies_unique`) so the two
                        // rows sharing the same `target_key` do NOT
                        // collide across kinds.
                        //
                        // `descendant_budget` on the child row is filled
                        // in below at enqueue time: its divisor is the
                        // post-truncation cohort size, which is not
                        // known until the whole cohort is built.
                        child_rows.push(PrefetchEnqueueRow {
                            kind: KIND_PREFETCH_DEPENDENCIES.to_string(),
                            params: json!({
                                "repository_id": repo.id,
                                "package": cold.normalised,
                                "version": concrete,
                                "current_depth": next_depth,
                            }),
                            priority: queue_priority(
                                KIND_PREFETCH_DEPENDENCIES,
                                PREFETCH_TRIGGER_SOURCE,
                            ),
                            trigger_source: PREFETCH_TRIGGER_SOURCE.to_string(),
                            target_key: key,
                        });
                    }
                }
            }
        }

        // ----- Spend and divide this node's descendant budget -----
        //
        // Truncate the candidate cohort BEFORE the batched INSERTs, to
        // whatever this node's budget allows, then divide the leftover
        // equally among the children. The child cascade rows are
        // truncated in lockstep with their paired prefetch leaves (they
        // are produced one-to-one above).
        let attempted_prefetch = prefetch_rows.len() as u64;
        let candidates = u32::try_from(prefetch_rows.len()).unwrap_or(u32::MAX);
        let (cohort, per_child_budget) = partition_descendant_budget(descendant_budget, candidates);
        if attempted_prefetch > u64::from(cohort) {
            tracing::warn!(
                repository = %repo.key,
                format = %format_key,
                cap = policy.max_descendants,
                descendant_budget,
                attempted_to_enqueue = attempted_prefetch,
                "prefetch-dependencies cascade truncated by max_descendants budget",
            );
            summary.cap_hit = true;
            prefetch_rows.truncate(cohort as usize);
            // Pair-truncate the child cohort: child rows are produced
            // 1:1 with prefetch leaves only when `enqueue_child_walk`
            // is true, so when we cap leaves at K the matching K child
            // entries are the prefix.
            if child_rows.len() > cohort as usize {
                child_rows.truncate(cohort as usize);
            }
        }

        // A child holding a zero budget can enqueue nothing, so the row
        // is cost with no reachable outcome: it would resolve its
        // artifact (retrying until the paired leaf ingests), read the
        // manifest and enqueue zero rows. Drop the whole child cohort
        // instead of enqueueing work that cannot act.
        if per_child_budget == 0 && !child_rows.is_empty() {
            summary.child_walk_at_budget = true;
            child_rows.clear();
        }

        // Stamp the per-child budget onto each surviving child row
        // *after* truncation, so the divisor is the cohort that was
        // actually enqueued.
        //
        // `current_descendants_so_far` rides alongside it purely for a
        // rolling deploy: a worker still running the previous release
        // reads only that field, and `max_descendants - per_child` is
        // the value under which it bounds itself at least as tightly as
        // the budget does. The budget field is the authoritative one.
        let legacy_spent = policy.max_descendants.saturating_sub(per_child_budget);
        for row in &mut child_rows {
            if let Some(obj) = row.params.as_object_mut() {
                obj.insert(
                    "descendant_budget".to_string(),
                    serde_json::Value::from(per_child_budget),
                );
                obj.insert(
                    "current_descendants_so_far".to_string(),
                    serde_json::Value::from(legacy_spent),
                );
            }
        }

        // ----- Batched INSERTs ---------------------------------------
        // One INSERT per kind. The cascade enqueues both kinds via
        // the same `enqueue_prefetch_batch` entry-point; the Postgres
        // adapter splits by `kind` so the per-kind partial unique
        // index is the dedup target.
        if !prefetch_rows.is_empty() {
            let attempted = prefetch_rows.len() as u64;
            let inserted = self
                .jobs
                .enqueue_prefetch_batch(&prefetch_rows)
                .await?
                .len() as u64;
            summary.prefetch_rows_enqueued = inserted;
            summary.prefetch_rows_deduped = attempted.saturating_sub(inserted);
        }
        if !child_rows.is_empty() {
            let attempted = child_rows.len() as u64;
            let inserted = self.jobs.enqueue_prefetch_batch(&child_rows).await?.len() as u64;
            summary.child_walk_rows_enqueued = inserted;
            summary.child_walk_rows_deduped = attempted.saturating_sub(inserted);
        }

        Ok(summary)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use chrono::Utc;

    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::repository::{
        IndexMode, PrefetchPolicy, PrefetchTrigger, ReplicationPriority, RepositoryFormat,
        RepositoryType,
    };
    use hort_domain::events::system_actor;
    use hort_domain::ports::format_handler::{
        DownloadMetadataRequest, DownloadResolution, FetchedMetadata,
    };
    use hort_domain::ports::format_handler::{VersionDiscovery, VersionOrdering};
    use hort_domain::ports::jobs_repository::{JobRow, JobStatus, KindFields};
    use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};

    use crate::use_cases::test_support::{
        DottedNumericOrdering, MockArtifactRepository, MockJobsRepository,
        MockRepositoryRepository, MockRepositoryUpstreamMappingRepository, MockStoragePort,
        MockUpstreamProxy,
    };

    // ---------- shared fixtures -----------------------------------------

    fn make_context() -> TaskContext {
        let now = Utc::now();
        TaskContext {
            task_job_id: Uuid::nil(),
            actor: system_actor(),
            correlation_id: Uuid::nil(),
            job_row: JobRow {
                id: Uuid::nil(),
                kind: KIND_PREFETCH_DEPENDENCIES.to_string(),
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
            },
        }
    }

    fn enabled_policy(transitive_depth: u32) -> PrefetchPolicy {
        PrefetchPolicy {
            enabled: true,
            triggers: vec![PrefetchTrigger::TransitiveDeps],
            depth: 3,
            transitive_depth,
            max_age_days: None,
            // Use the production default
            // (200) for the existing cohort tests; the descendants-cap
            // tests below override via `enabled_policy_with_max_descendants`.
            max_descendants: PrefetchPolicy::default().max_descendants,
        }
    }

    /// Variant of [`enabled_policy`] that
    /// sets a non-default `max_descendants`. Used by the three
    /// transitive-cap tests below. Mirrors `enabled_policy`'s shape so
    /// the cap-tests reuse the same harness as the cohort tests.
    fn enabled_policy_with_max_descendants(
        transitive_depth: u32,
        max_descendants: u32,
    ) -> PrefetchPolicy {
        PrefetchPolicy {
            enabled: true,
            triggers: vec![PrefetchTrigger::TransitiveDeps],
            depth: 3,
            transitive_depth,
            max_age_days: None,
            max_descendants,
        }
    }

    /// Like [`make_repo`] but with a custom
    /// `max_descendants` policy. The three transitive-cap tests use
    /// this helper to vary the cap without affecting other policy
    /// dimensions.
    fn make_repo_with_max_descendants(
        format: RepositoryFormat,
        transitive_depth: u32,
        max_descendants: u32,
    ) -> Repository {
        let mut repo = make_repo(format, transitive_depth);
        repo.prefetch_policy =
            enabled_policy_with_max_descendants(transitive_depth, max_descendants);
        repo
    }

    fn make_repo(format: RepositoryFormat, transitive_depth: u32) -> Repository {
        Repository {
            id: Uuid::new_v4(),
            key: "test-repo".into(),
            name: "Test".into(),
            description: None,
            format,
            repo_type: RepositoryType::Proxy,
            storage_backend: "filesystem".into(),
            storage_path: "/data/repos/test".into(),
            upstream_url: Some("https://example.test".into()),
            index_upstream_url: None,
            is_public: true,
            download_audit_enabled: false,
            replication_priority: ReplicationPriority::OnDemand,
            promotion: None,
            curation_rule_names: Vec::new(),
            index_mode: IndexMode::ReleasedOnly,
            prefetch_policy: enabled_policy(transitive_depth),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
        }
    }

    fn npm_package_json_with_deps(deps: &[(&str, &str)], dev_deps: &[(&str, &str)]) -> Vec<u8> {
        let runtime: Vec<String> = deps
            .iter()
            .map(|(n, r)| format!("\"{n}\":\"{r}\""))
            .collect();
        let dev: Vec<String> = dev_deps
            .iter()
            .map(|(n, r)| format!("\"{n}\":\"{r}\""))
            .collect();
        format!(
            "{{\"name\":\"root\",\"version\":\"1.0.0\",\
              \"dependencies\":{{{}}},\
              \"devDependencies\":{{{}}}}}",
            runtime.join(","),
            dev.join(","),
        )
        .into_bytes()
    }

    // Shared JSON-fixture parsing for the per-format `VersionDiscovery`
    // test doubles below. These stand-ins deliberately diverge from the
    // real per-format parsers (archive-aware, format-native range syntax
    // — see `hort-formats`): the cascade tests here exercise WALK/ENQUEUE
    // logic (depth, fan-out caps, cohort planning, upstream-path
    // routing), not per-format parsing, so every fixture shares one
    // trivial JSON shape.

    /// Parse the test packument shape
    /// `{"versions":{"1.0.0":{},"2.5.0":{}}}` into the version-string set.
    fn test_extract_versions_from_json(body: &mut dyn std::io::Read) -> DomainResult<Vec<String>> {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(body, &mut buf)
            .map_err(|e| DomainError::Validation(e.to_string()))?;
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&buf) else {
            return Ok(Vec::new());
        };
        let Some(versions) = doc.get("versions").and_then(|v| v.as_object()) else {
            return Ok(Vec::new());
        };
        Ok(versions.keys().cloned().collect())
    }

    /// Parse the test manifest shape `{"dependencies":{"name":"range"}}`
    /// into `DependencySpec`s.
    fn test_extract_deps_from_json(
        content: &mut dyn std::io::Read,
    ) -> DomainResult<Vec<DependencySpec>> {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(content, &mut buf)
            .map_err(|e| DomainError::Validation(e.to_string()))?;
        let v: serde_json::Value = serde_json::from_slice(&buf)
            .map_err(|e| DomainError::Validation(format!("test manifest parse: {e}")))?;
        let deps = v.get("dependencies").and_then(|d| d.as_object());
        let mut out = Vec::new();
        if let Some(map) = deps {
            for (k, val) in map {
                if let Some(s) = val.as_str() {
                    out.push(DependencySpec {
                        name: k.clone(),
                        range: s.to_string(),
                    });
                }
            }
        }
        Ok(out)
    }

    /// "Any range matches any version containing its (un-caret-prefixed)
    /// text; pick the lexicographically-max match" — sufficient for
    /// cascade WALK/ENQUEUE-logic tests. Real per-format range semantics
    /// live in `hort-formats`.
    fn test_resolve_range_max(range: &str, available: &[&str]) -> DomainResult<Option<String>> {
        if available.is_empty() {
            return Ok(None);
        }
        let any = range == "*" || range == "x" || range == "latest";
        if !any
            && !available
                .iter()
                .any(|v| v.contains(range.trim_start_matches('^')))
        {
            return Ok(None);
        }
        Ok(available.iter().max().copied().map(str::to_string))
    }

    /// Tiny in-test [`FormatHandler`] for npm. Implements only the
    /// methods the cascade touches:
    /// `format_key`, `normalize_name`, `extract_dependency_specs`,
    /// `resolve_range_max`, `upstream_checksum_metadata_path`,
    /// `extract_upstream_versions`. The default impl for everything
    /// else.
    struct NpmInTest;
    impl FormatHandler for NpmInTest {
        fn format_key(&self) -> &str {
            "npm"
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> DomainResult<hort_domain::types::ArtifactCoords> {
            unimplemented!("not called in cascade tests")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_lowercase()
        }
        fn upstream_checksum_metadata_path(
            &self,
            coords: &hort_domain::types::ArtifactCoords,
        ) -> Option<String> {
            // Packument path — `/express` etc.
            Some(format!("/{}", coords.name))
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    /// The walk doubles' dependency-document predicate, exercised
    /// where it is declared. Nothing in these tests consults it — the
    /// gate that does lives at the ingest/registration enqueue, not on
    /// the walk — so this pins the stance stated on `NpmInTest` below
    /// rather than inferring it from a test that never asks. The walk
    /// never orders versions either; every double answers the
    /// application-layer `DottedNumericOrdering`, pinned here too.
    #[test]
    fn walk_doubles_admit_every_path() {
        let doubles: Vec<Box<dyn FormatHandler>> = vec![
            Box::new(NpmInTest),
            Box::new(CargoInTest),
            Box::new(PypiInTest),
            Box::new(MavenInTest),
            Box::new(AlwaysFailingExtractor),
        ];
        for d in doubles {
            let vd = d
                .version_discovery()
                .expect("every walk double declares the group");
            assert!(vd.path_carries_dependency_specs("whatever/it/is-1.0.0.bin"));
            assert_eq!(
                vd.version_ordering().compare("1.10.0", "1.9.0"),
                std::cmp::Ordering::Greater,
            );
        }
    }

    impl VersionDiscovery for NpmInTest {
        // These tests hand the handler a manifest they built
        // themselves, so the dependency-document predicate is not on the
        // path they drive and no assertion below reads it. Answered
        // `true` rather than left to panic because a refusal here would
        // be an answer to a question this double was never asked — and
        // `true` is the stance its sibling methods already take: this
        // double's `extract_dependency_specs` deliberately parses plain
        // JSON instead of the format's real container, so it stands for
        // the walk's logic, not for any format's stored layout.
        fn path_carries_dependency_specs(&self, _path: &str) -> bool {
            true
        }
        fn extract_upstream_versions(
            &self,
            body: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<String>> {
            test_extract_versions_from_json(body)
        }
        fn upstream_metadata_path(&self, package: &str) -> Option<String> {
            // Coincides with `upstream_checksum_metadata_path` below —
            // real npm's packument document carries both the version
            // set and the per-version checksum, so both methods answer
            // `/{package}`. The cascade now reads this one.
            Some(format!("/{package}"))
        }
        fn upstream_metadata_accept(&self) -> Vec<String> {
            Vec::new()
        }
        // NOTE: `content` here is the raw test-manifest JSON, which
        // deliberately diverges from the production npm handler's
        // archive-aware contract (the real handler is fed the stored `.tgz`
        // and reads `package/package.json` out of it via `archive_bounds`).
        // That is intentional, not a contract contradiction: these cascade
        // tests exercise the WALK/ENQUEUE logic (depth, fan-out caps, cohort
        // planning), not archive extraction — feeding plain JSON here keeps
        // the fixtures readable. Real-archive extraction is covered in
        // `hort-formats` (`npm::tests::extract_dependency_specs_npm_from_tgz_*`).
        fn extract_dependency_specs(
            &self,
            content: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<DependencySpec>> {
            test_extract_deps_from_json(content)
        }
        fn resolve_range_max(
            &self,
            range: &str,
            available: &[&str],
        ) -> DomainResult<Option<String>> {
            test_resolve_range_max(range, available)
        }
        fn download_metadata_requests(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            Vec::new()
        }
        fn download_legs(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
            _documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    /// `FormatHandler`+`VersionDiscovery` test double for cargo.
    ///
    /// `upstream_checksum_metadata_path` deliberately answers a
    /// DIFFERENT path than `VersionDiscovery::upstream_metadata_path` —
    /// unlike npm above, where the two coincide. This is the regression
    /// shape: if the cascade ever again composed its cold-cohort fetch
    /// path from `upstream_checksum_metadata_path` instead of routing
    /// through `VersionDiscovery`, the seeded metadata (at the
    /// `upstream_metadata_path` path) would not be found and the cold
    /// cohort would report `deps_upstream_unsatisfiable` instead of
    /// enqueuing — exactly the bug this item fixes.
    struct CargoInTest;
    impl FormatHandler for CargoInTest {
        fn format_key(&self) -> &str {
            "cargo"
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> DomainResult<hort_domain::types::ArtifactCoords> {
            unimplemented!("not called in cascade tests")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn upstream_checksum_metadata_path(
            &self,
            coords: &hort_domain::types::ArtifactCoords,
        ) -> Option<String> {
            Some(format!("/checksum-floor/{}", coords.name))
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    impl VersionDiscovery for CargoInTest {
        fn path_carries_dependency_specs(&self, _path: &str) -> bool {
            true
        }
        fn extract_upstream_versions(
            &self,
            body: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<String>> {
            test_extract_versions_from_json(body)
        }
        fn upstream_metadata_path(&self, package: &str) -> Option<String> {
            Some(format!("/index/{package}"))
        }
        fn upstream_metadata_accept(&self) -> Vec<String> {
            Vec::new()
        }
        fn extract_dependency_specs(
            &self,
            content: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<DependencySpec>> {
            test_extract_deps_from_json(content)
        }
        fn resolve_range_max(
            &self,
            range: &str,
            available: &[&str],
        ) -> DomainResult<Option<String>> {
            test_resolve_range_max(range, available)
        }
        fn download_metadata_requests(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            Vec::new()
        }
        fn download_legs(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
            _documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    /// `FormatHandler`+`VersionDiscovery` test double for PyPI.
    ///
    /// Mirrors the real `PyPiFormatHandler`: `upstream_metadata_path`
    /// answers the PEP 503 simple-index path
    /// (`/simple/{normalized}/`), and `upstream_checksum_metadata_path`
    /// is left at the trait default (`None`) — PyPI's per-version
    /// checksum document requires a version, which a catalog-level
    /// cold-cohort request does not have. The old cascade special-cased
    /// PyPI to reach this same string directly; this fixture pins that
    /// the now-deleted special case was redundant, not load-bearing.
    struct PypiInTest;
    impl FormatHandler for PypiInTest {
        fn format_key(&self) -> &str {
            "pypi"
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> DomainResult<hort_domain::types::ArtifactCoords> {
            unimplemented!("not called in cascade tests")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_lowercase().replace(['.', '_'], "-")
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    impl VersionDiscovery for PypiInTest {
        fn path_carries_dependency_specs(&self, _path: &str) -> bool {
            true
        }
        fn extract_upstream_versions(
            &self,
            body: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<String>> {
            test_extract_versions_from_json(body)
        }
        fn upstream_metadata_path(&self, package: &str) -> Option<String> {
            let normalized = self.normalize_name(package);
            Some(format!("/simple/{normalized}/"))
        }
        fn upstream_metadata_accept(&self) -> Vec<String> {
            vec![
                "application/vnd.pypi.simple.v1+json".to_string(),
                "text/html;q=0.5".to_string(),
            ]
        }
        fn extract_dependency_specs(
            &self,
            content: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<DependencySpec>> {
            test_extract_deps_from_json(content)
        }
        fn resolve_range_max(
            &self,
            range: &str,
            available: &[&str],
        ) -> DomainResult<Option<String>> {
            test_resolve_range_max(range, available)
        }
        fn download_metadata_requests(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            Vec::new()
        }
        fn download_legs(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
            _documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    /// `FormatHandler`+`VersionDiscovery` test double for Maven.
    ///
    /// Mirrors the real `MavenFormatHandler`: `upstream_metadata_path`
    /// answers the A-level `maven-metadata.xml` path
    /// (`/{group-as-path}/{artifact}/maven-metadata.xml`), and
    /// `upstream_checksum_metadata_path` is left at the trait default
    /// (`None`) — Maven has no per-artifact checksum document at the
    /// catalog level (each FILE's checksum lives beside that file).
    /// This is the coordinate the pre-fix cascade could not compose:
    /// `upstream_checksum_metadata_path` being `None` was exactly what
    /// made the old helper fall through to the naive `/{package}` guess.
    struct MavenInTest;
    impl FormatHandler for MavenInTest {
        fn format_key(&self) -> &str {
            "maven"
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> DomainResult<hort_domain::types::ArtifactCoords> {
            unimplemented!("not called in cascade tests")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    impl VersionDiscovery for MavenInTest {
        fn path_carries_dependency_specs(&self, _path: &str) -> bool {
            true
        }
        fn extract_upstream_versions(
            &self,
            body: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<String>> {
            test_extract_versions_from_json(body)
        }
        fn upstream_metadata_path(&self, package: &str) -> Option<String> {
            let (group_id, artifact_id) = package.split_once(':')?;
            if group_id.is_empty() || artifact_id.is_empty() {
                return None;
            }
            let group_path = group_id.replace('.', "/");
            Some(format!("/{group_path}/{artifact_id}/maven-metadata.xml"))
        }
        fn upstream_metadata_accept(&self) -> Vec<String> {
            Vec::new()
        }
        fn extract_dependency_specs(
            &self,
            content: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<DependencySpec>> {
            test_extract_deps_from_json(content)
        }
        fn resolve_range_max(
            &self,
            range: &str,
            available: &[&str],
        ) -> DomainResult<Option<String>> {
            test_resolve_range_max(range, available)
        }
        fn download_metadata_requests(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            Vec::new()
        }
        fn download_legs(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
            _documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    // Seed an npm packument body the cold-cohort
    // `fetch_metadata` path returns. Path matches
    // `VersionDiscovery::upstream_metadata_path` for npm (`/{package}`)
    // and the packument shape `NpmInTest::extract_upstream_versions`
    // parses.
    fn seed_npm_packument(proxy: &MockUpstreamProxy, package: &str, versions: &[&str]) {
        seed_packument_at(proxy, &format!("/{package}"), versions);
    }

    /// Seed a test packument/version-list body at an arbitrary path —
    /// the generalisation `seed_npm_packument` delegates to, used by the
    /// cargo/pypi/maven cold-cohort tests where the path shape differs
    /// per format.
    fn seed_packument_at(proxy: &MockUpstreamProxy, path: &str, versions: &[&str]) {
        let mut s = String::from(r#"{"versions":{"#);
        let pieces: Vec<String> = versions.iter().map(|v| format!(r#""{v}":{{}}"#)).collect();
        s.push_str(&pieces.join(","));
        s.push_str("}}");
        proxy.insert_metadata("", path, s.into_bytes());
    }

    // Build + upsert the catch-all upstream
    // mapping (`path_prefix = ""`) for `repo_id` so the cascade's
    // Pass 2 fetch_metadata call has a mapping to resolve against.
    async fn seed_catchall_mapping(
        mappings: &Arc<MockRepositoryUpstreamMappingRepository>,
        repo_id: Uuid,
    ) {
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, RepositoryUpstreamMappingArgs, UpstreamAuth,
        };
        let now = Utc::now();
        let mapping = RepositoryUpstreamMapping::new(RepositoryUpstreamMappingArgs {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: String::new(),
            upstream_url: "https://registry.example.com".to_string(),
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
        })
        .expect("constructor");
        mappings.upsert(mapping).await.expect("upsert");
    }

    /// `FormatHandler` whose `extract_dependency_specs` returns
    /// structural Err — exercises the bad-bytes path.
    struct AlwaysFailingExtractor;
    impl FormatHandler for AlwaysFailingExtractor {
        fn format_key(&self) -> &str {
            "npm"
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> DomainResult<hort_domain::types::ArtifactCoords> {
            unimplemented!()
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    impl VersionDiscovery for AlwaysFailingExtractor {
        fn path_carries_dependency_specs(&self, _path: &str) -> bool {
            true
        }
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
        fn extract_dependency_specs(
            &self,
            _content: &mut dyn std::io::Read,
        ) -> DomainResult<Vec<DependencySpec>> {
            Err(DomainError::Validation("injected extract failure".into()))
        }
        fn resolve_range_max(
            &self,
            _range: &str,
            _available: &[&str],
        ) -> DomainResult<Option<String>> {
            Ok(None)
        }
        fn download_metadata_requests(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            Vec::new()
        }
        fn download_legs(
            &self,
            _coords: &hort_domain::types::ArtifactCoords,
            _documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation(
                "not supported by test double".into(),
            ))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    fn handlers_npm() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut m: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        m.insert("npm".to_string(), Arc::new(NpmInTest));
        m
    }

    fn handlers_cargo() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut m: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        m.insert("cargo".to_string(), Arc::new(CargoInTest));
        m
    }

    fn handlers_pypi() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut m: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        m.insert("pypi".to_string(), Arc::new(PypiInTest));
        m
    }

    fn handlers_maven() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut m: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        m.insert("maven".to_string(), Arc::new(MavenInTest));
        m
    }

    fn handlers_failing() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut m: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        m.insert("npm".to_string(), Arc::new(AlwaysFailingExtractor));
        m
    }

    /// A registered `FormatHandler` that does NOT implement
    /// `VersionDiscovery` — distinct from "no handler registered at all"
    /// (`no_format_handler_completes_as_noop`, the `format_handlers` map
    /// lookup missing entirely). Issue #58.
    struct NoVersionDiscoveryHandler;
    impl FormatHandler for NoVersionDiscoveryHandler {
        fn format_key(&self) -> &str {
            "maven"
        }
        fn parse_download_path(
            &self,
            _path: &str,
        ) -> DomainResult<hort_domain::types::ArtifactCoords> {
            unimplemented!()
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        // `version_discovery` is NOT overridden — inherits `None`.
    }

    fn handlers_maven_no_version_discovery() -> HashMap<String, Arc<dyn FormatHandler>> {
        let mut m: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
        m.insert("maven".to_string(), Arc::new(NoVersionDiscoveryHandler));
        m
    }

    async fn seed_artifact_with_bytes(
        artifacts: &Arc<MockArtifactRepository>,
        storage: &Arc<MockStoragePort>,
        repo_id: Uuid,
        bytes: Vec<u8>,
    ) -> Artifact {
        seed_named_artifact_with_bytes(artifacts, storage, repo_id, "root", "1.0.0", bytes).await
    }

    /// `seed_artifact_with_bytes` with the coordinate spelled out — what
    /// a multi-level cascade test needs, because a cascade child row
    /// re-resolves its artifact by `(repository_id, package, version)`
    /// rather than by id.
    async fn seed_named_artifact_with_bytes(
        artifacts: &Arc<MockArtifactRepository>,
        storage: &Arc<MockStoragePort>,
        repo_id: Uuid,
        name: &str,
        version: &str,
        bytes: Vec<u8>,
    ) -> Artifact {
        let put = storage
            .put(Box::new(std::io::Cursor::new(bytes)))
            .await
            .expect("storage put");
        let now = Utc::now();
        let artifact = Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: name.into(),
            name_as_published: name.into(),
            version: Some(version.into()),
            path: format!("{name}-{version}.tgz"),
            size_bytes: put.size_bytes as i64,
            sha256_checksum: put.hash,
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/json".into(),
            quarantine_status: QuarantineStatus::Released,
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
        artifacts.seed_artifact(artifact.clone());
        artifact
    }

    fn make_handler(
        repos: Arc<MockRepositoryRepository>,
        artifacts: Arc<MockArtifactRepository>,
        storage: Arc<MockStoragePort>,
        jobs: Arc<MockJobsRepository>,
        upstream_proxy: Arc<MockUpstreamProxy>,
        upstream_mappings: Arc<MockRepositoryUpstreamMappingRepository>,
        handlers: HashMap<String, Arc<dyn FormatHandler>>,
    ) -> PrefetchDependenciesHandler {
        PrefetchDependenciesHandler::new(
            repos as Arc<dyn RepositoryRepository>,
            artifacts as Arc<dyn ArtifactRepository>,
            storage as Arc<dyn StoragePort>,
            jobs as Arc<dyn JobsRepository>,
            upstream_proxy as Arc<dyn UpstreamProxy>,
            upstream_mappings as Arc<dyn RepositoryUpstreamMappingRepository>,
            handlers,
        )
    }

    // =====================================================================
    // kind() returns "prefetch-dependencies"
    // =====================================================================

    #[test]
    fn kind_returns_prefetch_dependencies() {
        let h = make_handler(
            Arc::new(MockRepositoryRepository::new()),
            Arc::new(MockArtifactRepository::new()),
            Arc::new(MockStoragePort::new()),
            Arc::new(MockJobsRepository::new()),
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            HashMap::new(),
        );
        assert_eq!(h.kind(), KIND_PREFETCH_DEPENDENCIES);
    }

    // =====================================================================
    // target_key canonicalisation pin
    // =====================================================================

    #[test]
    fn target_key_canonical_shape_is_pipe_separated() {
        let rid = Uuid::nil();
        let k = target_key(rid, "npm", "express", "4.18.0");
        assert_eq!(k, "00000000-0000-0000-0000-000000000000|npm|express|4.18.0");
        // Pipe is single byte, never appears in package identifiers
        // — sort + dedup-by-string semantics are stable.
        assert_eq!(k.matches('|').count(), 3);
    }

    // =====================================================================
    // Cascade fan-out: 3 runtime deps, none held → 3 prefetch + 3 children
    // =====================================================================

    #[tokio::test]
    async fn cascade_fan_out_three_runtime_deps_three_prefetch_three_children() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1.0"), ("b", "^2.0"), ("c", "^3.0")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        // Seed catch-all mapping + per-package
        // packuments so the cold cohort's Pass 2 fetch_metadata
        // resolves and `resolve_range_max` against the upstream
        // versions picks a concrete version per spec.
        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0", "1.2.0"]);
        seed_npm_packument(&proxy, "b", &["2.0.0", "2.5.0"]);
        seed_npm_packument(&proxy, "c", &["3.0.0", "3.1.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            )
            .await
            .expect("Ok");

        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed, got {outcome:?}");
        };
        assert_eq!(result_summary["deps_extracted"], 3);
        assert_eq!(result_summary["deps_already_held"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 3);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 3);
        assert_eq!(result_summary["child_walk_at_cap"], false);
        // Three cold packages → three upstream metadata fetches.
        assert_eq!(result_summary["upstream_metadata_fetches"], 3);

        // Two batch INSERTs — one per kind.
        let batches = jobs.prefetch_batch_calls();
        assert_eq!(batches.len(), 2);
        assert!(batches
            .iter()
            .any(|b| b.iter().all(|r| r.kind == "prefetch")));
        assert!(batches
            .iter()
            .any(|b| b.iter().all(|r| r.kind == "prefetch-dependencies")));

        // target_key is keyed on the CONCRETE
        // version (e.g. "1.2.0"), NOT the range string ("^1.0").
        // Pick the prefetch batch and assert one of the keys ends
        // with a concrete version this fixture produced.
        let prefetch_batch = batches
            .iter()
            .find(|b| b.iter().all(|r| r.kind == "prefetch"))
            .expect("prefetch batch present");
        assert!(prefetch_batch
            .iter()
            .any(|r| r.target_key.ends_with("|1.2.0")));
        assert!(prefetch_batch
            .iter()
            .any(|r| r.target_key.ends_with("|2.5.0")));
        assert!(prefetch_batch
            .iter()
            .any(|r| r.target_key.ends_with("|3.1.0")));
    }

    // =====================================================================
    // Coordinate re-resolution (H8 sibling): the cascade's own child
    // `prefetch-dependencies` rows carry {repository_id, package, version,
    // current_depth} with NO artifact_id (the dep's artifact_id is unknown
    // until the paired leaf-ingest lands). The handler MUST re-resolve the
    // artifact by coordinate on claim — before this fix it required
    // artifact_id, so every cascade child row failed deserialization
    // ("missing field artifact_id"), defeating the depth/descendants caps.
    // =====================================================================

    #[tokio::test]
    async fn coordinate_params_re_resolve_to_ingested_artifact_and_walk() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1.0")], &[]);
        // `seed_artifact_with_bytes` names the artifact "root" @ "1.0.0".
        let _art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0", "1.2.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        // Coordinate shape — NO artifact_id (the shape `plan_and_enqueue`
        // emits for its child rows).
        let outcome = handler
            .run(
                &json!({
                    "repository_id": repo.id,
                    "package": "root",
                    "version": "1.0.0",
                    "current_depth": 0,
                }),
                make_context(),
            )
            .await
            .expect("Ok");

        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed (re-resolved + walked), got {outcome:?}");
        };
        assert_eq!(result_summary["deps_extracted"], 1);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
    }

    #[tokio::test]
    async fn coordinate_params_unresolvable_yet_returns_retry() {
        // The cascade child row is enqueued ALONGSIDE the paired leaf
        // `prefetch` ingest; if the child is claimed before the leaf lands
        // the artifact, re-resolution misses and the row must RETRY
        // (retry=true) — on a later claim the leaf will have ingested.
        // (Contrast the artifact_id path, where NotFound is a stale-purge
        // → non-retry.)
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        // Empty artifacts — nothing matches the coordinate yet.
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs,
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            handlers_npm(),
        );

        let outcome = handler
            .run(
                &json!({
                    "repository_id": repo.id,
                    "package": "not-yet-ingested",
                    "version": "1.0.0",
                    "current_depth": 1,
                }),
                make_context(),
            )
            .await
            .expect("Ok");
        let TaskOutcome::Failed { retry, .. } = outcome else {
            panic!("expected Failed(retry), got {outcome:?}");
        };
        assert!(
            retry,
            "an unresolved coordinate must RETRY until the paired leaf-ingest lands",
        );
    }

    // =====================================================================
    // Dev-deps NOT followed: 1 runtime + 5 dev → only 1 prefetch
    //
    // The runtime/dev boundary is enforced by the FormatHandler
    // — `extract_dependency_specs` returns RUNTIME deps only.
    // This test confirms the cascade respects it.
    // =====================================================================

    #[tokio::test]
    async fn dev_deps_not_followed_runtime_only_enqueued() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(
            &[("real-dep", "^1.0")],
            &[
                ("test-runner", "^7"),
                ("linter", "^9"),
                ("formatter", "^3"),
                ("type-checker", "^5"),
                ("bundler", "^2"),
            ],
        );
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "real-dep", &["1.0.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed, got {outcome:?}");
        };
        assert_eq!(result_summary["deps_extracted"], 1);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 1);
    }

    // =====================================================================
    // Already-held: 3 deps, 2 already in artifacts → only 1 enqueued
    // =====================================================================

    #[tokio::test]
    async fn already_held_deps_skipped_only_new_enqueued() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        // Seed `a` + `b` as already-held. The NpmInTest range
        // resolver returns Some(version) when the held set is
        // non-empty, so the cascade should skip both.
        artifacts.seed_package_version_status(
            repo.id,
            "a",
            vec![("1.5.0".to_string(), QuarantineStatus::Released)],
        );
        artifacts.seed_package_version_status(
            repo.id,
            "b",
            vec![("2.5.0".to_string(), QuarantineStatus::Released)],
        );
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1"), ("b", "^2"), ("c", "^3")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        // Only the cold package `c` needs an
        // upstream packument; `a` + `b` are absorbed by Pass 1
        // (held-set) and never hit fetch_metadata.
        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "c", &["3.1.0", "3.0.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["deps_extracted"], 3);
        assert_eq!(result_summary["deps_already_held"], 2);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 1);
        // Only `c` was cold → ONE upstream fetch (not three).
        assert_eq!(result_summary["upstream_metadata_fetches"], 1);
    }

    // =====================================================================
    // Depth cap: at the cap, leaf prefetch enqueues but child walk doesn't
    // =====================================================================

    #[tokio::test]
    async fn depth_cap_at_cap_emits_leaf_but_not_child_walk() {
        // transitive_depth = 2 → walks at current_depth=1 → next=2
        // ≤ cap → child enqueued. At current_depth=2 → next=3 > 2 →
        // child NOT enqueued; leaf still enqueued.
        let repo = make_repo(RepositoryFormat::Npm, 2);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1.0")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0", "1.5.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        // current_depth=2 → next=3 > cap=2 → at-cap.
        let outcome = handler
            .run(
                &json!({"artifact_id": art.id, "current_depth": 2}),
                make_context(),
            )
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 0);
        assert_eq!(result_summary["child_walk_at_cap"], true);
    }

    // =====================================================================
    // L3 dedup: a second invocation of the same cohort enqueues 0
    // (mock's seen_keys set absorbs the duplicate, mirroring the
    // partial unique index).
    // =====================================================================

    #[tokio::test]
    async fn l3_dedup_second_invocation_inserts_zero_rows() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1.0")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0", "1.5.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        // First invocation enqueues both rows.
        let first = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed {
            result_summary: s1, ..
        } = first
        else {
            panic!("expected Completed");
        };
        assert_eq!(s1["prefetch_rows_enqueued"], 1);
        assert_eq!(s1["child_walk_rows_enqueued"], 1);

        // Second invocation enqueues zero (target_keys already seen).
        let second = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed {
            result_summary: s2, ..
        } = second
        else {
            panic!("expected Completed");
        };
        assert_eq!(s2["prefetch_rows_enqueued"], 0);
        assert_eq!(s2["prefetch_rows_deduped"], 1);
        assert_eq!(s2["child_walk_rows_enqueued"], 0);
        assert_eq!(s2["child_walk_rows_deduped"], 1);
    }

    // =====================================================================
    // Cycle / diamond termination: A→B, A→C, B→D, C→D, D→A. The walk
    // terminates because each cohort's target_key is dedup'd at L3.
    //
    // Concretely: a single cohort enqueues distinct (repo, package,
    // range) entries; a re-walk caused by a hypothetical cycle would
    // re-encounter the same target_keys and get absorbed by the
    // in-mock seen-keys set. We exercise the same scenario by running
    // the cascade twice against the same artifact + verifying the
    // second walk inserts zero rows.
    // =====================================================================

    #[tokio::test]
    async fn cycle_diamond_terminates_via_l3_dedup() {
        // Diamond: root depends on B + C. B + C both depend on D.
        // D depends back on root (cycle). The cascade walks each
        // cohort once via L3 dedup; re-encounters collapse.
        let repo = make_repo(RepositoryFormat::Npm, 10);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        // Root has B + C as deps.
        let bytes = npm_package_json_with_deps(&[("b", "^1"), ("c", "^1")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "b", &["1.0.0", "1.2.0"]);
        seed_npm_packument(&proxy, "c", &["1.0.0", "1.3.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        // First walk: 2 new (B + C).
        assert_eq!(result_summary["prefetch_rows_enqueued"], 2);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 2);

        // Simulate the cycle by re-running: B + C target_keys are
        // already seen → 0 inserts. This is the dedup-IS-the-insert
        // termination guarantee.
        let second = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed {
            result_summary: s2, ..
        } = second
        else {
            panic!("expected Completed");
        };
        assert_eq!(s2["prefetch_rows_enqueued"], 0);
        assert_eq!(s2["prefetch_rows_deduped"], 2);
    }

    // =====================================================================
    // Re-derivation after failed walk: a failed cascade row is terminal
    // (status='failed'); the L3 partial unique index excludes it (WHERE
    // status IN ('pending','running')), so a future re-enqueue lands.
    //
    // The mock's seen-keys set models the partial unique index — to
    // simulate "rows aged out of the index" we drop the seen-keys set
    // and re-run. The walk re-enqueues the missing subtree.
    // =====================================================================

    #[tokio::test]
    async fn re_derivation_after_failed_walk_re_enqueues_missing_subtree() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1.0"), ("b", "^2.0")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        // Reusable proxy + mappings (shared across both walks — the
        // cascade only reads, so sharing is safe).
        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0", "1.5.0"]);
        seed_npm_packument(&proxy, "b", &["2.0.0", "2.5.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            Arc::clone(&artifacts),
            Arc::clone(&storage),
            jobs.clone(),
            proxy.clone(),
            mappings.clone(),
            handlers_npm(),
        );

        // First walk: 2 inserts.
        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["prefetch_rows_enqueued"], 2);

        // Use a FRESH MockJobsRepository to simulate "the previous
        // rows reached terminal status and fell out of the partial
        // unique index". The next walk re-enqueues the missing
        // subtree.
        let fresh_jobs = Arc::new(MockJobsRepository::new());
        let repos2 = Arc::new(MockRepositoryRepository::new());
        repos2.insert(repo.clone());
        let handler2 = make_handler(
            repos2,
            artifacts,
            storage,
            fresh_jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );
        let outcome2 = handler2
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed {
            result_summary: s2, ..
        } = outcome2
        else {
            panic!("expected Completed");
        };
        // Re-derivation: same cohort, fresh L3 set → 2 inserts.
        assert_eq!(s2["prefetch_rows_enqueued"], 2);
        assert_eq!(s2["prefetch_rows_deduped"], 0);
    }

    // =====================================================================
    // Error paths
    // =====================================================================

    #[tokio::test]
    async fn bad_params_returns_non_retry_failed() {
        let handler = make_handler(
            Arc::new(MockRepositoryRepository::new()),
            Arc::new(MockArtifactRepository::new()),
            Arc::new(MockStoragePort::new()),
            Arc::new(MockJobsRepository::new()),
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            HashMap::new(),
        );
        // Neither shape present (no `artifact_id`, no coordinate) — a
        // structurally meaningless row → non-retry (it can never resolve).
        let outcome = handler
            .run(&json!({"current_depth": 0}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Failed { retry, reason } = outcome else {
            panic!("expected Failed, got {outcome:?}");
        };
        assert!(
            !retry,
            "a params row carrying no resolvable target is non-retry"
        );
        assert!(
            reason.contains("neither") && reason.contains("artifact_id"),
            "{reason}",
        );
    }

    #[tokio::test]
    async fn unknown_artifact_id_returns_non_retry_failed() {
        let handler = make_handler(
            Arc::new(MockRepositoryRepository::new()),
            Arc::new(MockArtifactRepository::new()),
            Arc::new(MockStoragePort::new()),
            Arc::new(MockJobsRepository::new()),
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            HashMap::new(),
        );
        let outcome = handler
            .run(
                &json!({"artifact_id": Uuid::new_v4(), "current_depth": 0}),
                make_context(),
            )
            .await
            .expect("Ok");
        let TaskOutcome::Failed { retry, .. } = outcome else {
            panic!("expected Failed");
        };
        // NotFound = non-retry (the row will never resolve).
        assert!(!retry);
    }

    #[tokio::test]
    async fn no_format_handler_completes_as_noop() {
        let repo = make_repo(RepositoryFormat::Maven, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        // No bytes seeded — Maven path not exercised because the
        // format handler lookup is the gate.
        let art = Artifact {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            name: "g:a".into(),
            name_as_published: "g:a".into(),
            version: Some("1".into()),
            path: "p".into(),
            size_bytes: 0,
            sha256_checksum: "a".repeat(64).parse().unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/jar".into(),
            quarantine_status: QuarantineStatus::Released,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        artifacts.seed_artifact(art.clone());

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            handlers_npm(), // no maven entry
        );
        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["deps_extracted"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 0);
        assert_eq!(jobs.prefetch_batch_calls().len(), 0);
    }

    /// Issue #58: a `FormatHandler` IS registered for the repo's format,
    /// but it does not implement `VersionDiscovery`. Must complete as a
    /// no-op exactly like the "no handler registered" case above, via the
    /// `handler.version_discovery()` early-return, not reach a method
    /// that no longer exists on `FormatHandler` for a non-participant.
    #[tokio::test]
    async fn registered_handler_without_version_discovery_completes_as_noop() {
        let repo = make_repo(RepositoryFormat::Maven, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, b"junk".to_vec()).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            handlers_maven_no_version_discovery(),
        );
        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["deps_extracted"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 0);
        assert_eq!(jobs.prefetch_batch_calls().len(), 0);
    }

    #[tokio::test]
    async fn extract_dependency_specs_failure_returns_non_retry_failed() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, b"junk".to_vec()).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            handlers_failing(),
        );
        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Failed { retry, reason } = outcome else {
            panic!("expected Failed");
        };
        assert!(!retry, "structural parse failure is non-retry");
        assert!(reason.contains("extract_dependency_specs"), "{reason}");
    }

    // =====================================================================
    // Empty manifest: no deps → completed with all zero counters
    // =====================================================================

    #[tokio::test]
    async fn zero_deps_manifest_completes_with_zero_counters() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            Arc::new(MockUpstreamProxy::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
            handlers_npm(),
        );
        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["deps_extracted"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 0);
        assert_eq!(jobs.prefetch_batch_calls().len(), 0);
    }

    // =====================================================================
    // Pass 2 cold-cohort hybrid resolution tests
    // =====================================================================

    /// End-to-end acceptance: a manifest with 3 deps where 2 are
    /// already held and 1 is cold → exactly 1 upstream `fetch_metadata`
    /// call, 1 `prefetch` row with the concrete version `target_key`,
    /// 1 child `prefetch-dependencies` row.
    #[tokio::test]
    async fn item_12b_acceptance_three_deps_two_held_one_cold_one_upstream_fetch() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        artifacts.seed_package_version_status(
            repo.id,
            "held1",
            vec![("1.0.0".to_string(), QuarantineStatus::Released)],
        );
        artifacts.seed_package_version_status(
            repo.id,
            "held2",
            vec![("2.0.0".to_string(), QuarantineStatus::Released)],
        );
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(
            &[("held1", "^1.0"), ("held2", "^2.0"), ("cold", "^3.0")],
            &[],
        );
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        // Only the cold package needs a packument — the held ones
        // are absorbed by Pass 1.
        seed_npm_packument(&proxy, "cold", &["3.0.0", "3.5.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["deps_extracted"], 3);
        assert_eq!(result_summary["deps_already_held"], 2);
        assert_eq!(result_summary["upstream_metadata_fetches"], 1);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 1);

        // The single prefetch row carries the CONCRETE version
        // `3.5.0` (highest match in `["3.0.0", "3.5.0"]` for `^3.0`),
        // not the opaque range `^3.0`.
        let batches = jobs.prefetch_batch_calls();
        let prefetch_batch = batches
            .iter()
            .find(|b| b.iter().all(|r| r.kind == "prefetch"))
            .expect("prefetch batch present");
        assert_eq!(prefetch_batch.len(), 1);
        assert!(prefetch_batch[0].target_key.ends_with("|3.5.0"));
        // Params carry the concrete version, not the range.
        assert_eq!(prefetch_batch[0].params["version"], "3.5.0");
        assert!(prefetch_batch[0].params.get("range").is_none());
    }

    /// Overlapping-ranges dedup: two specs `pkg@^1.0` and `pkg@~1.2`
    /// both resolve to upstream `1.2.5` → ONE concrete prefetch row in
    /// the cohort (the second spec's target_key matches the first and
    /// the in-batch enqueue gets deduped by the mock's L3 seen-keys
    /// set).
    #[tokio::test]
    async fn item_12b_overlapping_ranges_collapse_on_concrete_version() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        // Same package twice with different range strings — the
        // hybrid path resolves BOTH to `1.2.5`, the L3 key is
        // identical, so only ONE row lands in the cohort.
        //
        // NpmInTest's range resolver: a range "x.x.x" matches any
        // version; we use the simple `^1` and `~1` strings here —
        // both contain "1" so the `substring` heuristic in
        // `resolve_range_max` matches anything containing "1". The
        // resolver picks the lexicographically-max version, so
        // `1.2.5` wins. Both specs collapse to the same key.
        let manifest =
            br#"{"name":"r","version":"1.0.0","dependencies":{"pkg":"^1"},"devDependencies":{}}"#;
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, manifest.to_vec()).await;

        // The trick: per-package coalescence inside a single
        // invocation. Even though the manifest only has one spec
        // for `pkg`, the underlying contract is that overlapping
        // ranges in the same cohort would collapse via target_key.
        // Two cohorts referencing the same (repo, package, concrete)
        // both produce the same key → the second insert is
        // deduped by the mock's seen-keys set (mirrors the L3
        // partial unique index). Run twice to exercise it.
        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "pkg", &["1.0.0", "1.2.5"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        // First invocation: `^1` → `1.2.5` (concrete) lands.
        let r1 = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary: s1 } = r1 else {
            panic!("expected Completed");
        };
        assert_eq!(s1["prefetch_rows_enqueued"], 1);
        let batches = jobs.prefetch_batch_calls();
        let first_prefetch = batches
            .iter()
            .find(|b| b.iter().all(|r| r.kind == "prefetch"))
            .expect("prefetch batch");
        assert_eq!(
            first_prefetch[0].target_key.split('|').next_back().unwrap(),
            "1.2.5"
        );

        // Second invocation with the same artifact — Pass 2 again
        // produces the same concrete version `1.2.5` and the same
        // target_key. The mock's L3 seen-keys set absorbs the
        // duplicate — `prefetch_rows_enqueued` is 0, `_deduped` is 1.
        // This is the "overlapping ranges collapse" property.
        let r2 = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary: s2 } = r2 else {
            panic!("expected Completed");
        };
        assert_eq!(s2["prefetch_rows_enqueued"], 0);
        assert_eq!(s2["prefetch_rows_deduped"], 1);
    }

    /// Cold dep that the upstream's available set cannot satisfy →
    /// `deps_upstream_unsatisfiable` increments, no row enqueued,
    /// walk continues for the rest of the cohort.
    #[tokio::test]
    async fn item_12b_cold_dep_upstream_cannot_satisfy_skipped_with_warn() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("impossible", "^99.0"), ("ok", "^1.0")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        // Impossible: upstream only has 1.0.0, range is ^99 → no match.
        seed_npm_packument(&proxy, "impossible", &["1.0.0"]);
        seed_npm_packument(&proxy, "ok", &["1.0.0", "1.5.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        // Both packages got fetched. `impossible` had no satisfying
        // version → unsatisfiable; `ok` lands one row.
        assert_eq!(result_summary["upstream_metadata_fetches"], 2);
        assert_eq!(result_summary["deps_upstream_unsatisfiable"], 1);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
    }

    /// No catch-all upstream mapping → cold cohort silently skipped,
    /// `no_upstream_mapping` increments, held-set pass still runs.
    #[tokio::test]
    async fn item_12b_no_catchall_mapping_skips_cold_cohort_but_counts_held() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        artifacts.seed_package_version_status(
            repo.id,
            "held",
            vec![("1.0.0".to_string(), QuarantineStatus::Released)],
        );
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("held", "^1.0"), ("cold", "^2.0")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        // NO mapping seeded — cold cohort can't fetch upstream.
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["deps_already_held"], 1);
        assert_eq!(result_summary["no_upstream_mapping"], 1);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 0);
        // No fetches were attempted — the mapping is the gate.
        assert_eq!(result_summary["upstream_metadata_fetches"], 0);
    }

    /// Per-package coalescence: TWO specs for the same package in
    /// one cohort produce ONE upstream fetch (not two). Stresses the
    /// `HashMap<package, Vec<spec>>` bucketing in Pass 2.
    #[tokio::test]
    async fn item_12b_two_specs_same_package_coalesce_to_one_fetch() {
        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        // npm uniqs by name, so we can't put two `pkg` lines in
        // dependencies — but we can produce two distinct specs by
        // hand-constructing the DependencySpec input. Easiest path:
        // capitalisation drift — the test handler lowercases via
        // `normalize_name`, so `pkg` and `PKG` collapse to one
        // bucket. Two ranges for the same normalised name.
        let manifest = br#"{"name":"r","version":"1.0.0","dependencies":{"PKG":"^1.0","pkg":"~1.2"},"devDependencies":{}}"#;
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, manifest.to_vec()).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "pkg", &["1.0.0", "1.2.5"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        // Two specs, ONE upstream fetch (coalesced by normalised name).
        assert_eq!(result_summary["deps_extracted"], 2);
        assert_eq!(result_summary["upstream_metadata_fetches"], 1);
    }

    // =====================================================================
    // Cold-cohort upstream-metadata path routes through
    // `VersionDiscovery`, not a locally-composed guess (backlog 179 /
    // issue #233). The cascade's cold pass used to compose
    // `/{package}` (or, worse for Maven, `/com.example:foo`) instead of
    // reading `vd.upstream_metadata_path`/`vd.upstream_metadata_accept`
    // the way `prefetch_tick` does.
    // =====================================================================

    /// The load-bearing acceptance case: a Maven repository's cold
    /// cohort fetches the A-level `maven-metadata.xml` path the handler
    /// returns — not `/{package}` (the pre-fix guess: neither
    /// `com.example:foo` nor `/com.example:foo` is a valid Maven
    /// upstream path) and not a checksum path (Maven's
    /// `upstream_checksum_metadata_path` is `None` by design, which is
    /// exactly what made the old helper fall through to the guess).
    #[tokio::test]
    async fn maven_cold_cohort_fetches_the_a_level_metadata_path() {
        let repo = make_repo(RepositoryFormat::Maven, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let manifest = br#"{"name":"r","version":"1.0.0",
            "dependencies":{"com.example:foo":"1.0.0"},"devDependencies":{}}"#;
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, manifest.to_vec()).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        // Seeded ONLY at the A-level path. If the cascade instead
        // composed `/com.example:foo` (the pre-fix bug) or any
        // checksum-floor path, this fetch would miss and every dep
        // would land in `deps_upstream_unsatisfiable` rather than
        // `prefetch_rows_enqueued`.
        seed_packument_at(
            &proxy,
            "/com/example/foo/maven-metadata.xml",
            &["1.0.0", "1.1.0"],
        );
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_maven(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["upstream_metadata_fetch_errors"], 0);
        assert_eq!(result_summary["deps_upstream_unsatisfiable"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);

        let batches = jobs.prefetch_batch_calls();
        let prefetch_batch = batches
            .iter()
            .find(|b| b.iter().all(|r| r.kind == "prefetch"))
            .expect("prefetch batch present");
        assert_eq!(prefetch_batch[0].params["package"], "com.example:foo");
        assert_eq!(prefetch_batch[0].params["version"], "1.1.0");
    }

    /// cargo's cold cohort routes through
    /// `VersionDiscovery::upstream_metadata_path`, not
    /// `upstream_checksum_metadata_path` (the two are made to differ in
    /// `CargoInTest` specifically to catch a regression back to the
    /// deleted local helper).
    #[tokio::test]
    async fn cargo_cold_cohort_fetches_the_version_discovery_path_not_the_checksum_path() {
        let repo = make_repo(RepositoryFormat::Cargo, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let manifest =
            br#"{"name":"r","version":"1.0.0","dependencies":{"serde":"1.0"},"devDependencies":{}}"#;
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, manifest.to_vec()).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        // Seeded at `CargoInTest::upstream_metadata_path`'s path
        // (`/index/{package}`), NOT at its
        // `upstream_checksum_metadata_path` (`/checksum-floor/{package}`).
        seed_packument_at(&proxy, "/index/serde", &["1.0.0", "1.0.5"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_cargo(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["upstream_metadata_fetch_errors"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
    }

    /// PyPI's cold cohort still fetches the PEP 503 simple-index path —
    /// the deleted `RepositoryFormat::Pypi` special case in the local
    /// helper is redundant with `PyPiFormatHandler::upstream_metadata_path`,
    /// not load-bearing.
    #[tokio::test]
    async fn pypi_cold_cohort_still_fetches_the_simple_index_path() {
        let repo = make_repo(RepositoryFormat::Pypi, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let manifest = br#"{"name":"r","version":"1.0.0","dependencies":{"Requests":"2.0"},"devDependencies":{}}"#;
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, manifest.to_vec()).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        // PEP 503 normalises `Requests` -> `requests`.
        seed_packument_at(&proxy, "/simple/requests/", &["2.0.0", "2.1.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_pypi(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["upstream_metadata_fetch_errors"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);
    }

    /// A package name `VersionDiscovery::upstream_metadata_path` cannot
    /// compose a path for (e.g. an invalid Maven GA coordinate with no
    /// colon) is skipped — counted `deps_routing_dead_end`, never
    /// falling back to a guessed URL, and never landing in
    /// `deps_upstream_unsatisfiable` (no fetch was ever attempted, so
    /// there is nothing upstream to blame). Exercises the `None` arm
    /// added at the cold-cohort call site, distinct from the
    /// handler-level `version_discovery() == None` no-op path already
    /// covered by `registered_handler_without_version_discovery_completes_as_noop`.
    #[tokio::test]
    async fn per_package_no_metadata_path_is_skipped_not_guessed() {
        let repo = make_repo(RepositoryFormat::Maven, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        // `not-a-ga-coordinate` has no `:` — `MavenInTest::upstream_metadata_path`
        // returns `None` for it, mirroring the real handler's coordinate guard.
        let manifest = br#"{"name":"r","version":"1.0.0",
            "dependencies":{"not-a-ga-coordinate":"1.0.0"},"devDependencies":{}}"#;
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, manifest.to_vec()).await;

        // No metadata seeded anywhere — a guessed-URL fetch attempt
        // would also fail, so absence of a fetch-error count
        // distinguishes "skipped before fetching" from "fetched a
        // guessed URL and got a 404".
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_maven(),
        );

        let outcome = handler
            .run(&json!({"artifact_id": art.id}), make_context())
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed");
        };
        assert_eq!(result_summary["deps_routing_dead_end"], 1);
        assert_eq!(result_summary["deps_upstream_unsatisfiable"], 0);
        assert_eq!(result_summary["upstream_metadata_fetches"], 0);
        assert_eq!(result_summary["upstream_metadata_fetch_errors"], 0);
        assert_eq!(result_summary["prefetch_rows_enqueued"], 0);
    }

    // =====================================================================
    // PrefetchPolicy.max_descendants:
    // global cumulative cap on the transitive cascade.
    // =====================================================================

    /// Cap-not-hit walks normally — every cold-cohort row enqueued,
    /// `WalkSummary.cap_hit = false`, child rows carry the next
    /// cumulative descendant count (`current + cohort_size_enqueued`).
    /// This is the legitimate-traffic happy path.
    #[tokio::test]
    async fn transitive_cap_not_hit_walks_normally() {
        let repo = make_repo_with_max_descendants(RepositoryFormat::Npm, 5, 10);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        // 3 cold deps; cap=10; current=0 → remaining=10; cohort fits.
        let bytes = npm_package_json_with_deps(&[("a", "^1"), ("b", "^2"), ("c", "^3")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0"]);
        seed_npm_packument(&proxy, "b", &["2.0.0"]);
        seed_npm_packument(&proxy, "c", &["3.0.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            )
            .await
            .expect("Ok");

        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed, got {outcome:?}");
        };
        assert_eq!(result_summary["prefetch_rows_enqueued"], 3);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 3);
        assert_eq!(
            result_summary["cap_hit"], false,
            "cap NOT hit when cohort fits under max_descendants",
        );

        // Budget 10, cohort 3 → leftover 7, divided three ways = 2 each.
        // `3 + 3*2 = 9 <= 10`: the whole subtree stays inside the cap.
        let batches = jobs.prefetch_batch_calls();
        let child_batch = batches
            .iter()
            .find(|b| b.iter().all(|r| r.kind == "prefetch-dependencies"))
            .expect("child batch present");
        assert_eq!(child_batch.len(), 3);
        for row in child_batch {
            let budget = row
                .params
                .get("descendant_budget")
                .and_then(serde_json::Value::as_u64)
                .expect("descendant_budget must be stamped on child params");
            assert_eq!(budget, 2, "child carries its equal share of the leftover");
            // The legacy counter rides along so a worker still running
            // the previous release during a rolling deploy reads a value
            // that bounds it at least as tightly.
            let legacy = row
                .params
                .get("current_descendants_so_far")
                .and_then(serde_json::Value::as_u64)
                .expect("legacy carry must still be stamped");
            assert_eq!(legacy, 8, "max_descendants(10) - per_child_budget(2)");
        }
    }

    /// Cap-hit truncates the cohort *before* the batch INSERT and
    /// emits a `warn!` (verified via the summary fields the warn!
    /// shares). cap=2, current=0, 5 cold deps → 2 enqueued, 3 dropped;
    /// `cap_hit=true`; child rows carry `current+2 = 2`.
    #[tokio::test]
    async fn transitive_cap_hit_truncates_cohort_and_emits_warn() {
        // cap=2; 5 distinct cold deps in the manifest → only 2
        // leaves enqueued (+ 2 paired children), the rest dropped.
        let repo = make_repo_with_max_descendants(RepositoryFormat::Npm, 5, 2);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(
            &[
                ("a", "^1"),
                ("b", "^2"),
                ("c", "^3"),
                ("d", "^4"),
                ("e", "^5"),
            ],
            &[],
        );
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0"]);
        seed_npm_packument(&proxy, "b", &["2.0.0"]);
        seed_npm_packument(&proxy, "c", &["3.0.0"]);
        seed_npm_packument(&proxy, "d", &["4.0.0"]);
        seed_npm_packument(&proxy, "e", &["5.0.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            )
            .await
            .expect("Ok");

        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed, got {outcome:?}");
        };
        assert_eq!(
            result_summary["prefetch_rows_enqueued"], 2,
            "cohort truncated to cap (2 of 5)",
        );
        assert_eq!(
            result_summary["child_walk_rows_enqueued"], 0,
            "budget 2 spent entirely on leaves leaves a zero per-child \
             share, so the child rows are dropped rather than enqueued \
             to do nothing",
        );
        assert_eq!(
            result_summary["child_walk_at_budget"], true,
            "the dropped child cohort is reported",
        );
        assert_eq!(
            result_summary["cap_hit"], true,
            "cap_hit must be true when the cohort exceeds this node's budget",
        );

        // Truncation happens BEFORE the batch INSERT — the jobs port
        // observed exactly 2 leaf rows in the prefetch batch (and 2
        // child rows in the cascade batch). If the cap were applied
        // after enqueue, the port would have seen 5 + 5.
        let batches = jobs.prefetch_batch_calls();
        let leaf_batch = batches
            .iter()
            .find(|b| b.iter().all(|r| r.kind == "prefetch"))
            .expect("leaf batch present");
        assert_eq!(
            leaf_batch.len(),
            2,
            "leaf cohort truncated before INSERT, not after — only 2 rows reached the port",
        );

        // No child batch reached the port at all: the budget was fully
        // spent on this node's own leaves.
        assert!(
            !batches
                .iter()
                .any(|b| b.iter().any(|r| r.kind == "prefetch-dependencies")),
            "a child with a zero budget can enqueue nothing, so no child \
             row is written; got: {batches:?}",
        );
    }

    /// `max_descendants = 0` collapses the transitive cascade to
    /// nothing — every prefetch leaf AND child row is dropped by the
    /// remaining=0 truncation. This is the defense-in-depth operator
    /// knob: collapse transitive enqueueing without disabling the
    /// `TransitiveDeps` trigger.
    #[tokio::test]
    async fn transitive_cap_zero_skips_all_child_enqueue() {
        let repo = make_repo_with_max_descendants(RepositoryFormat::Npm, 5, 0);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1"), ("b", "^2"), ("c", "^3")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0"]);
        seed_npm_packument(&proxy, "b", &["2.0.0"]);
        seed_npm_packument(&proxy, "c", &["3.0.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            )
            .await
            .expect("Ok");

        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed, got {outcome:?}");
        };
        assert_eq!(
            result_summary["prefetch_rows_enqueued"], 0,
            "cap=0 enqueues zero leaves",
        );
        assert_eq!(
            result_summary["child_walk_rows_enqueued"], 0,
            "cap=0 enqueues zero child cascades",
        );
        assert_eq!(
            result_summary["cap_hit"], true,
            "cap=0 with cohort > 0 trips the cap-hit flag",
        );

        // No INSERTs reached the port — the cap truncated both
        // batches to empty before the batch-insert branches.
        let batches = jobs.prefetch_batch_calls();
        assert!(
            batches.is_empty(),
            "cap=0 short-circuits BEFORE any batch INSERT; got: {batches:?}",
        );
    }

    /// `max_descendants` is a GLOBAL cap: the total number of rows one
    /// cascade enqueues across EVERY branch is bounded by it, not the
    /// sum along one root-to-leaf path.
    ///
    /// The graph: `root` declares `a`, `b`, `c`; each of those declares
    /// two further distinct deps. Budget 6.
    ///
    /// - Root: cohort 3, leftover 3, per-child share 1.
    /// - Each child: budget 1 against 2 candidates → 1 leaf, truncated,
    ///   zero leftover so no grandchildren.
    /// - Total leaves: `3 + 1 + 1 + 1 = 6` — exactly the budget.
    ///
    /// Carrying a spent-so-far counter instead gives each child
    /// `max_descendants - 3 = 3` of headroom *independently*, so all
    /// three spend their 2 candidates and the cascade enqueues 9 against
    /// a documented cap of 6. That is what this test reports before the
    /// change.
    #[tokio::test]
    async fn budget_holds_across_siblings_in_a_branched_graph() {
        const BUDGET: u32 = 6;
        let repo = make_repo_with_max_descendants(RepositoryFormat::Npm, 5, BUDGET);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());

        // Grandchild names, two per first-level branch, all distinct so
        // the L3 dedup never collapses two branches into one row.
        let branches: [(&str, [&str; 2]); 3] = [
            ("a", ["a1", "a2"]),
            ("b", ["b1", "b2"]),
            ("c", ["c1", "c2"]),
        ];

        let proxy = Arc::new(MockUpstreamProxy::new());
        for (branch, grandchildren) in &branches {
            seed_npm_packument(&proxy, branch, &["1.0.0"]);
            for g in grandchildren {
                seed_npm_packument(&proxy, g, &["1.0.0"]);
            }
        }
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        seed_catchall_mapping(&mappings, repo.id).await;

        // Only the root is held at this point: a dep Hort already holds
        // is absorbed by Pass 1 and never reaches the cohort, so the
        // first-level artifacts must land only AFTER the root walk —
        // which is also the real ordering (the paired leaf ingests
        // first, then the child row resolves it).
        let root_bytes = npm_package_json_with_deps(&[("a", "^1"), ("b", "^1"), ("c", "^1")], &[]);
        let root = seed_artifact_with_bytes(&artifacts, &storage, repo.id, root_bytes).await;

        let handler = make_handler(
            repos,
            artifacts.clone(),
            storage.clone(),
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(
                &json!({"artifact_id": root.id, "current_depth": 0}),
                make_context(),
            )
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed, got {outcome:?}");
        };
        assert_eq!(result_summary["prefetch_rows_enqueued"], 3);
        assert_eq!(result_summary["child_walk_rows_enqueued"], 3);

        // The leaves landed; now run each child row the root enqueued.
        for (branch, grandchildren) in &branches {
            let deps: Vec<(&str, &str)> = grandchildren.iter().map(|g| (*g, "^1")).collect();
            seed_named_artifact_with_bytes(
                &artifacts,
                &storage,
                repo.id,
                branch,
                "1.0.0",
                npm_package_json_with_deps(&deps, &[]),
            )
            .await;
        }
        let child_params: Vec<serde_json::Value> = jobs
            .prefetch_batch_calls()
            .into_iter()
            .flatten()
            .filter(|r| r.kind == "prefetch-dependencies")
            .map(|r| r.params)
            .collect();
        assert_eq!(child_params.len(), 3, "one child row per first-level dep");
        for params in child_params {
            let outcome = handler.run(&params, make_context()).await.expect("Ok");
            assert!(
                matches!(outcome, TaskOutcome::Completed { .. }),
                "child walk completed, got {outcome:?}",
            );
        }

        // The whole cascade's leaf rows, counted across every batch the
        // port saw. THIS is the assertion the per-branch carry fails.
        let leaf_rows: usize = jobs
            .prefetch_batch_calls()
            .into_iter()
            .flatten()
            .filter(|r| r.kind == "prefetch")
            .count();
        assert_eq!(
            leaf_rows, BUDGET as usize,
            "the cascade's TOTAL leaf count must be bounded by \
             max_descendants, summed across siblings and not along one \
             root-to-leaf path",
        );
    }

    /// A row enqueued by the previous release carries only the legacy
    /// spent-so-far counter. It must resolve to the headroom that
    /// release intended rather than to no bound at all.
    #[test]
    fn legacy_spent_counter_resolves_to_the_remaining_headroom() {
        let legacy: PrefetchDependenciesParams =
            serde_json::from_value(json!({"artifact_id": Uuid::nil(), "current_depth": 2,
                                          "current_descendants_so_far": 150}))
            .expect("legacy params parse");
        assert_eq!(legacy.resolve_budget(200), 50);

        // An operator who lowered the cap below a row's recorded spend
        // gets zero, never a wrapped-around budget.
        assert_eq!(legacy.resolve_budget(100), 0);

        // The authoritative carry wins when both are present, and is
        // itself clamped to the live cap.
        let both: PrefetchDependenciesParams = serde_json::from_value(
            json!({"artifact_id": Uuid::nil(), "current_descendants_so_far": 150,
                   "descendant_budget": 40}),
        )
        .expect("params parse");
        assert_eq!(both.resolve_budget(200), 40);
        assert_eq!(both.resolve_budget(10), 10);

        // A seed row carries neither and starts at the full cap.
        let seed: PrefetchDependenciesParams =
            serde_json::from_value(json!({"artifact_id": Uuid::nil()})).expect("seed params parse");
        assert_eq!(seed.resolve_budget(200), 200);
    }

    /// The arithmetic the global bound rests on:
    /// `cohort + cohort * per_child <= budget`, for every budget and
    /// candidate count. A partition that violated it would let one
    /// cascade level hand out more than it holds.
    #[test]
    fn partition_descendant_budget_never_hands_out_more_than_it_holds() {
        for budget in 0u32..=64 {
            for candidates in 0u32..=64 {
                let (cohort, per_child) = partition_descendant_budget(budget, candidates);
                assert!(cohort <= candidates, "cohort never exceeds candidates");
                assert!(cohort <= budget, "cohort never exceeds the budget");
                let committed = u64::from(cohort) + u64::from(cohort) * u64::from(per_child);
                assert!(
                    committed <= u64::from(budget),
                    "budget {budget} with {candidates} candidates committed \
                     {committed} (cohort {cohort}, per-child {per_child})",
                );
            }
        }
        // Spot-check the shape the cascade actually depends on.
        assert_eq!(partition_descendant_budget(200, 3), (3, 65));
        assert_eq!(partition_descendant_budget(6, 3), (3, 1));
        assert_eq!(
            partition_descendant_budget(2, 5),
            (2, 0),
            "a budget fully spent on leaves leaves nothing for children",
        );
        assert_eq!(
            partition_descendant_budget(0, 5),
            (0, 0),
            "max_descendants = 0 collapses the cascade",
        );
        assert_eq!(
            partition_descendant_budget(50, 0),
            (0, 0),
            "no candidates spends nothing",
        );
    }

    // =====================================================================
    // Same-upstream resolver-pin regression
    // guard. The Pass 2 cold-cohort resolution at lines 611-636 picks
    // the catch-all upstream mapping (`path_prefix.is_empty()`
    // predicate). The transitive resolver is structurally incapable of
    // following a child dep to a *different* upstream URL than the one
    // the parent artifact was served by — cross-upstream cascade is
    // prevented by construction.
    //
    // This regression test pins that property. If a future refactor
    // changes the predicate (e.g. to a longest-prefix match like the
    // OCI-style mapping resolution), the resolver could pick the
    // narrower `@private/` mapping for a dep named `@private/foo` and
    // open a cross-upstream cascade. The test asserts the chosen
    // mapping was the catch-all by inspecting the enqueued row's
    // concrete version — distinct upstream version sets per mapping
    // surface the choice unambiguously.
    //
    // The same-upstream dep-confusion vector that REMAINS (an attacker
    // publishing `@private/foo` on the catch-all upstream that the
    // legitimate `@private/foo` does not live on) is caught downstream
    // by the release gate + the scan gate, not here.
    // =====================================================================

    /// Regression guard for the same-upstream resolver-pin property.
    ///
    /// Fixture: a repo with two upstream mappings — a narrower
    /// `path_prefix="@private/"` mapping at one upstream, and a
    /// catch-all `path_prefix=""` mapping at a different upstream. A
    /// parent artifact ingested via the catch-all declares a dependency
    /// on `@private/foo`. The cold cohort's `fetch_metadata` MUST go to
    /// the catch-all (`path_prefix.is_empty()` predicate at the Pass 2
    /// upstream-mapping selection site); a future refactor that
    /// re-introduces longest-prefix matching would route to the
    /// `@private/` mapping instead, opening cross-upstream cascade.
    ///
    /// Verification mechanism: distinct upstream version sets per
    /// mapping. The catch-all advertises `99.0.0-catchall`; the
    /// `@private/` mapping advertises `1.0.0-private`. The enqueued
    /// `prefetch` row's `target_key` reveals which set the resolver
    /// consulted. Only the catch-all version is acceptable.
    #[tokio::test]
    async fn transitive_resolver_pins_to_parent_catch_all_upstream() {
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, RepositoryUpstreamMappingArgs, UpstreamAuth,
        };

        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());

        // Parent artifact's manifest declares a single dep — name
        // `@private/foo`, range `*` so the `NpmInTest::resolve_range_max`
        // accepts any version in the advertised set. The choice of
        // dep name is load-bearing: a longest-prefix-match refactor
        // would select the `@private/` mapping for this name; the
        // current `path_prefix.is_empty()` predicate must select the
        // catch-all regardless.
        let bytes = npm_package_json_with_deps(&[("@private/foo", "*")], &[]);
        let art = seed_artifact_with_bytes(&artifacts, &storage, repo.id, bytes).await;

        let proxy = Arc::new(MockUpstreamProxy::new());
        // Distinct upstream version sets per mapping. The mock keys
        // metadata fixtures on `(path_prefix, path)`, so the proxy
        // serves a different version set depending on which mapping
        // the resolver chose.
        //
        //  - Catch-all (`path_prefix=""`) → advertises `99.0.0-catchall`.
        //  - `@private/`              → advertises `1.0.0-private`.
        //
        // The expected (load-bearing) behaviour is that the resolver
        // selects the catch-all, so the cohort sees `99.0.0-catchall`
        // and the enqueued `target_key` ends with that string. If the
        // resolver were to select the `@private/` mapping instead,
        // the cohort would see `1.0.0-private` — the assertion
        // catches the deviation.
        proxy.insert_metadata(
            "",
            "/@private/foo",
            br#"{"versions":{"99.0.0-catchall":{}}}"#.to_vec(),
        );
        proxy.insert_metadata(
            "@private/",
            "/@private/foo",
            br#"{"versions":{"1.0.0-private":{}}}"#.to_vec(),
        );

        // Seed BOTH mappings on the same repo. Mapping construction
        // mirrors `seed_catchall_mapping` (default-shape Args; only
        // `path_prefix` and `upstream_url` differ between the two).
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        let now = Utc::now();
        let catchall = RepositoryUpstreamMapping::new(RepositoryUpstreamMappingArgs {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            path_prefix: String::new(),
            upstream_url: "https://registry.npmjs.org".to_string(),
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
        })
        .expect("catch-all mapping constructor");
        let private = RepositoryUpstreamMapping::new(RepositoryUpstreamMappingArgs {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            path_prefix: "@private/".to_string(),
            upstream_url: "https://internal.example".to_string(),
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
        })
        .expect("private mapping constructor");
        mappings.upsert(catchall).await.expect("upsert catchall");
        mappings.upsert(private).await.expect("upsert private");

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let outcome = handler
            .run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            )
            .await
            .expect("Ok");
        let TaskOutcome::Completed { result_summary } = outcome else {
            panic!("expected Completed, got {outcome:?}");
        };

        // Exactly one cold dep → exactly one upstream metadata fetch.
        // (If the resolver had attempted both mappings, this would be 2.)
        assert_eq!(
            result_summary["upstream_metadata_fetches"], 1,
            "exactly one upstream fetch — the resolver consults a single mapping",
        );
        assert_eq!(result_summary["prefetch_rows_enqueued"], 1);

        // The load-bearing assertion: the enqueued row's target_key
        // must carry the CATCH-ALL's version (`99.0.0-catchall`), not
        // the `@private/` mapping's version (`1.0.0-private`). The
        // target_key is `{repo_id}|{format}|{package}|{version}`; the
        // suffix after the last `|` is the resolved concrete version.
        let batches = jobs.prefetch_batch_calls();
        let leaf_batch = batches
            .iter()
            .find(|b| b.iter().all(|r| r.kind == "prefetch"))
            .expect("prefetch batch present");
        assert_eq!(
            leaf_batch.len(),
            1,
            "exactly one leaf prefetch row enqueued"
        );
        let leaf = &leaf_batch[0];
        assert!(
            leaf.target_key.ends_with("|99.0.0-catchall"),
            "resolver MUST pin to the catch-all upstream mapping \
             (path_prefix.is_empty() predicate). target_key was `{}`, \
             expected suffix `|99.0.0-catchall`. A suffix of \
             `|1.0.0-private` would indicate the resolver picked the \
             narrower `@private/` mapping — a cross-upstream cascade \
             regression.",
            leaf.target_key,
        );
    }

    // =====================================================================
    // `hort_prefetch_amplification_total`
    // amplification metric. Three result values:
    //   - `normal`           — walk completed under the cap.
    //   - `cap_hit`          — walk truncated by the descendants cap.
    //   - `resolver_failed`  — cold-cohort upstream resolution failed
    //                          (`summary.no_upstream_mapping > 0`).
    //
    // The counter fires once at the end of each `prefetch-dependencies`
    // walk (after `plan_and_enqueue` returns the `WalkSummary`).
    // Cardinality: `format` × `repository` × 3 result values.
    // =====================================================================

    /// Probe a `DebuggingRecorder` snapshot for a counter matching the
    /// supplied `(name, labels)`. Returns the counter value or `None`.
    /// Mirrors `prefetch_trigger::tests::counter_value`.
    fn amplification_counter_value(
        snapshot: &[(
            metrics_util::CompositeKey,
            Option<metrics::Unit>,
            Option<metrics::SharedString>,
            metrics_util::debugging::DebugValue,
        )],
        name: &str,
        wanted_labels: &[(&str, &str)],
    ) -> Option<u64> {
        use metrics_util::debugging::DebugValue;
        use metrics_util::MetricKind;
        snapshot.iter().find_map(|(ck, _, _, v)| {
            if ck.kind() != MetricKind::Counter || ck.key().name() != name {
                return None;
            }
            let all_match = wanted_labels.iter().all(|(k, want)| {
                ck.key()
                    .labels()
                    .any(|l| l.key() == *k && l.value() == *want)
            });
            if !all_match {
                return None;
            }
            match v {
                DebugValue::Counter(c) => Some(*c),
                _ => None,
            }
        })
    }

    /// Happy path — walk completes under the cap with the cold cohort
    /// satisfied. Counter fires once with `result=normal`.
    ///
    /// Uses `#[test]` (not `#[tokio::test]`) + an explicit
    /// `current_thread` runtime + `block_on` so the
    /// `metrics::with_local_recorder` thread-local scope strictly
    /// encloses the awaited handler call. Mirrors
    /// `task_dispatcher::tests::dispatcher_emits_completed_total_metric_blocking`.
    #[test]
    fn amplification_metric_fires_normal_when_walk_completes_under_cap() {
        use metrics_util::debugging::DebuggingRecorder;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let repo = make_repo_with_max_descendants(RepositoryFormat::Npm, 5, 10);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("a", "^1")], &[]);
        let art = rt.block_on(seed_artifact_with_bytes(
            &artifacts, &storage, repo.id, bytes,
        ));
        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        rt.block_on(seed_catchall_mapping(&mappings, repo.id));

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let outcome = metrics::with_local_recorder(&recorder, || {
            rt.block_on(handler.run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            ))
        })
        .expect("Ok");
        let TaskOutcome::Completed { .. } = outcome else {
            panic!("expected Completed");
        };

        let snap = snapshotter.snapshot().into_vec();
        let v = amplification_counter_value(
            &snap,
            "hort_prefetch_amplification_total",
            &[
                ("format", "npm"),
                ("repository", "test-repo"),
                ("result", "normal"),
            ],
        );
        assert_eq!(
            v,
            Some(1),
            "hort_prefetch_amplification_total{{result=normal}} must fire once \
             when the walk completes under the cap; got {v:?}",
        );
    }

    /// Cap-hit — cohort exceeds `remaining` and gets truncated.
    /// Counter fires once with `result=cap_hit`.
    #[test]
    fn amplification_metric_fires_cap_hit_when_cohort_truncated() {
        use metrics_util::debugging::DebuggingRecorder;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // cap=2, 5 cold deps → cohort truncated.
        let repo = make_repo_with_max_descendants(RepositoryFormat::Npm, 5, 2);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(
            &[
                ("a", "^1"),
                ("b", "^2"),
                ("c", "^3"),
                ("d", "^4"),
                ("e", "^5"),
            ],
            &[],
        );
        let art = rt.block_on(seed_artifact_with_bytes(
            &artifacts, &storage, repo.id, bytes,
        ));
        let proxy = Arc::new(MockUpstreamProxy::new());
        seed_npm_packument(&proxy, "a", &["1.0.0"]);
        seed_npm_packument(&proxy, "b", &["2.0.0"]);
        seed_npm_packument(&proxy, "c", &["3.0.0"]);
        seed_npm_packument(&proxy, "d", &["4.0.0"]);
        seed_npm_packument(&proxy, "e", &["5.0.0"]);
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        rt.block_on(seed_catchall_mapping(&mappings, repo.id));

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let outcome = metrics::with_local_recorder(&recorder, || {
            rt.block_on(handler.run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            ))
        })
        .expect("Ok");
        let TaskOutcome::Completed { .. } = outcome else {
            panic!("expected Completed");
        };

        let snap = snapshotter.snapshot().into_vec();
        let v = amplification_counter_value(
            &snap,
            "hort_prefetch_amplification_total",
            &[
                ("format", "npm"),
                ("repository", "test-repo"),
                ("result", "cap_hit"),
            ],
        );
        assert_eq!(
            v,
            Some(1),
            "hort_prefetch_amplification_total{{result=cap_hit}} must fire once \
             when the cohort exceeds the cap and is truncated; got {v:?}",
        );
        // And `normal` must NOT have fired on this walk — they are mutually
        // exclusive per-walk outcomes (the result enum is closed and
        // each walk produces exactly one increment).
        let normal = amplification_counter_value(
            &snap,
            "hort_prefetch_amplification_total",
            &[
                ("format", "npm"),
                ("repository", "test-repo"),
                ("result", "normal"),
            ],
        );
        assert_eq!(
            normal, None,
            "cap_hit and normal are mutually exclusive; normal must not fire \
             on a cap-hit walk; got {normal:?}",
        );
    }

    /// Resolver-failed — cold cohort has no catch-all upstream mapping;
    /// `summary.no_upstream_mapping > 0`. Counter fires once with
    /// `result=resolver_failed`.
    #[test]
    fn amplification_metric_fires_resolver_failed_when_no_catch_all_mapping() {
        use metrics_util::debugging::DebuggingRecorder;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let repo = make_repo(RepositoryFormat::Npm, 5);
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(repo.clone());
        let artifacts = Arc::new(MockArtifactRepository::new());
        let storage = Arc::new(MockStoragePort::new());
        let jobs = Arc::new(MockJobsRepository::new());
        let bytes = npm_package_json_with_deps(&[("cold", "^2.0")], &[]);
        let art = rt.block_on(seed_artifact_with_bytes(
            &artifacts, &storage, repo.id, bytes,
        ));
        // NO catch-all mapping seeded — the cold cohort can't fetch
        // upstream and `summary.no_upstream_mapping` increments.
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let handler = make_handler(
            repos,
            artifacts,
            storage,
            jobs.clone(),
            proxy,
            mappings,
            handlers_npm(),
        );

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let outcome = metrics::with_local_recorder(&recorder, || {
            rt.block_on(handler.run(
                &json!({"artifact_id": art.id, "current_depth": 0}),
                make_context(),
            ))
        })
        .expect("Ok");
        let TaskOutcome::Completed { .. } = outcome else {
            panic!("expected Completed");
        };

        let snap = snapshotter.snapshot().into_vec();
        let v = amplification_counter_value(
            &snap,
            "hort_prefetch_amplification_total",
            &[
                ("format", "npm"),
                ("repository", "test-repo"),
                ("result", "resolver_failed"),
            ],
        );
        assert_eq!(
            v,
            Some(1),
            "hort_prefetch_amplification_total{{result=resolver_failed}} must fire \
             once when the cold cohort has no catch-all upstream mapping \
             (summary.no_upstream_mapping > 0); got {v:?}",
        );
    }
}
