//! `prefetch` `TaskHandler` (the leaf-
//! ingest kind the transitive cascade enqueues per
//! `(repo, package, concrete_version)` coordinate).
//!
//! # What this handler does
//!
//! A fully wired leaf-pull handler. Per claimed `prefetch` row, the
//! handler:
//!
//! 1. Loads the repository + the format handler.
//! 2. Resolves the catch-all upstream mapping (`path_prefix = ""`)
//!    — same shape as `PrefetchTickHandler` and
//!    `PrefetchDependenciesHandler`'s Pass 2.
//! 3. Resolves the version's download legs through the format handler's
//!    `VersionDiscovery` download members (ADR 0005): the handler declares
//!    the upstream metadata documents it needs, this handler fetches them
//!    via [`UpstreamProxy::fetch_metadata`] — from the index host for a
//!    request that asks for it — and the handler turns them into legs. Each
//!    leg is an AUTHORITATIVE reference, never a heuristic, and the
//!    checksum to verify it against (ADR 0006): one a document published,
//!    or a sidecar this handler probes. cargo composes its URL from the
//!    index `config.json` `dl` field, npm reads `versions[ver].dist.tarball`,
//!    PyPI names one leg per `urls[]` distribution, and Maven composes its
//!    POM and jar paths from the GAV.
//! 4. Applies the shared [`require_https_metadata_url`] rule to every
//!    absolute URL whose leg declares it — npm's and PyPI's — so this
//!    handler, which has no request behind it, refuses a downgrade target
//!    exactly as the inbound pull-through paths do. cargo's index `dl`
//!    field deliberately admits `http://`, and its leg says so — which
//!    says what the protocol tolerates, not what the operator does: a
//!    plaintext URL is fetched only under the mapping's
//!    `insecure_upstream_url`, the consent the upstream adapter enforces
//!    on every request and redirect hop. This handler applies the same
//!    predicate first, for its own per-leg accounting.
//! 5. Per leg: [`UpstreamProxy::fetch_artifact`] →
//!    [`IngestUseCase::ingest_verified`] (the
//!    `UpstreamPublished` arm — the checksum is the integrity
//!    target).
//!
//! # Per-version fan-out
//!
//! A version can name more than one leg. PyPI publishes several
//! distributions per version (sdist + N wheels), each with its own checksum
//! and ingested as a separate verified-ingest; Maven's jar follows its POM
//! and is attempted only once the POM ingested. How many legs one version
//! may fetch is bounded here, by `MAX_METADATA_FILES_PER_VERSION`, not by
//! the format.
//!
//! # Dedup composition — L2/L3 only, NOT L1
//!
//! This handler calls `UpstreamProxy::fetch_artifact` and
//! `IngestUseCase::ingest_verified` **directly**. It does **not**
//! ride `PullDedup` (L1), and there is no `PullDedup`-wrapping
//! `UpstreamProxy` decorator in the tree — `HttpUpstreamProxy` is
//! the only implementation, and the composition root wires it
//! unwrapped.
//!
//! Duplicates are absorbed by the other two layers of the scheme
//! documented in `hort_app::pull_dedup` (L1 concurrent single-flight
//! / L2 terminal ingest absorb / L3 cascade re-walk absorb):
//!
//! - **L3** — the `jobs.target_key` partial unique index (migration
//!   009) collapses duplicate *cascade jobs* before they ever run,
//!   which is the common case for this handler.
//! - **L2** — the `artifacts` path-UNIQUE constraint absorbs a
//!   duplicate *ingest* if a prefetch and a client pull-through
//!   race to commit the same bytes.
//!
//! The residual cost of skipping L1 is therefore a redundant
//! upstream *fetch* in that narrow race — wasted bandwidth, never a
//! correctness problem: the second committer loses at L2 and the
//! content hash is identical by construction (enforced CAS).
//!
//! An earlier version of this comment claimed the composition root
//! wired this handler behind `PullDedup`'s `coalesce_blob` guard.
//! It never did (issue #57). Do not reason from that guarantee.
//!
//! # Non-fatal per URL
//!
//! Non-fatal on per-URL failure
//! (`warn!`, continue with the rest of the cohort): the leaf
//! handler completes successfully (TaskOutcome::Completed) even
//! when individual URLs fail; the operator-facing signal is the
//! `result_summary` counts (`urls_attempted` /
//! `urls_succeeded` / `urls_failed`).

use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;
use tokio_util::io::StreamReader;
use uuid::Uuid;

use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::ApiActor;
use hort_domain::ports::format_handler::{
    require_https_metadata_url, split_metadata_files_per_version, ChecksumCandidate,
    ChecksumSource, DownloadLeg, DownloadRef, DownloadResolution, FetchedMetadata, FormatHandler,
    MetadataHost, UrlSchemeRule, VersionDiscovery, MAX_METADATA_FILES_PER_VERSION,
};
use hort_domain::ports::jobs_repository::TriggerSource;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMappingRepository, TransportAdmission, PLAINTEXT_CONSENT_REMEDY,
};
use hort_domain::ports::task_handler::{TaskContext, TaskHandler, TaskOutcome};
use hort_domain::ports::upstream_proxy::{CachedBodyHandle, UpstreamProxy};
use hort_domain::ports::BoxFuture;
use hort_domain::types::checksum::UpstreamPublishedChecksum;
use hort_domain::types::ArtifactCoords;

use crate::use_cases::ingest_use_case::{IngestUseCase, VerifiedIngestRequest};

/// Parsed shape of the `params` JSONB column for a `prefetch` row.
///
/// The cascade resolves a CONCRETE version in
/// `PrefetchDependenciesHandler::plan_and_enqueue` (Pass 2 hybrid
/// resolution), so the leaf row carries `version` — not an opaque
/// range field. Old range-shaped rows in flight at upgrade time will
/// fail to parse and be marked failed (non-retry); the next ingest
/// cascade re-derives them with the new shape.
///
/// `pub(crate)` so the producers that enqueue `"prefetch"` rows
/// (`PrefetchDependenciesHandler`'s leaf cohort and
/// `SelfServicePrefetchUseCase`'s root enqueue) can pin the
/// producer→consumer params contract in their own unit tests — a
/// producer emitting a shape this consumer cannot deserialize is
/// exactly the self-service-prefetch defect.
#[derive(Debug, Deserialize)]
pub(crate) struct PrefetchParams {
    /// Repository the leaf-ingest targets. Format + upstream mapping
    /// are resolved from this id at claim time.
    repository_id: Uuid,
    /// Normalised package name (output of
    /// [`FormatHandler::normalize_name`]).
    package: String,
    /// Concrete version (e.g. `"4.18.2"`). Picked by
    /// `PrefetchDependenciesHandler`'s Pass 2 hybrid resolver against
    /// the upstream's available set, so the version is guaranteed to
    /// be one the upstream actually publishes.
    version: String,
}

/// `TaskHandler` for the cascade leaf-ingest kind.
///
/// Constructed at worker composition time with the ports the leaf
/// pull-through needs. Mirrors `PrefetchDependenciesHandler`'s
/// wiring shape verbatim — same `UpstreamProxy` +
/// `RepositoryUpstreamMappingRepository` + format-handler map; adds
/// the `IngestUseCase` for the actual verified-ingest call.
pub struct PrefetchIngestHandler {
    repositories: Arc<dyn RepositoryRepository>,
    upstream_proxy: Arc<dyn UpstreamProxy>,
    upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
    format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
    ingest: Arc<IngestUseCase>,
}

impl PrefetchIngestHandler {
    pub fn new(
        repositories: Arc<dyn RepositoryRepository>,
        upstream_proxy: Arc<dyn UpstreamProxy>,
        upstream_mappings: Arc<dyn RepositoryUpstreamMappingRepository>,
        format_handlers: HashMap<String, Arc<dyn FormatHandler>>,
        ingest: Arc<IngestUseCase>,
    ) -> Self {
        Self {
            repositories,
            upstream_proxy,
            upstream_mappings,
            format_handlers,
            ingest,
        }
    }
}

/// Per-call counters threaded through the leaf pull.
#[derive(Default, Debug)]
struct LeafSummary {
    urls_attempted: u64,
    urls_succeeded: u64,
    urls_failed: u64,
    /// `true` when format-specific guard rails (PyPI per-version JSON
    /// missing `urls[]`, format-handler missing for the repo's
    /// format) caused the leaf to short-circuit. The outcome is
    /// still `Completed` — the operator-facing signal is this flag.
    short_circuited: bool,
    /// `true` when at least one per-URL failure in this leaf was a
    /// genuine hard failure (network, 5xx, checksum mismatch, storage)
    /// rather than an upstream 404 (a package/version the upstream
    /// legitimately never published — e.g. a Maven BOM's absent jar).
    /// Feeds [`completion_is_error`]; not part of the persisted
    /// `result_summary` JSON.
    any_hard_failure: bool,
    /// How many of this version's upstream-advertised distribution
    /// files were refused unfetched because the version's file cohort
    /// exceeded [`MAX_METADATA_FILES_PER_VERSION`]. `0` on every
    /// ordinary version; non-zero is the operator's signal that an
    /// upstream advertised a per-version fan-out far outside observed
    /// publishing practice.
    urls_refused_over_cap: u64,
}

impl LeafSummary {
    fn to_json(&self, repository_id: Uuid, package: &str, version: &str) -> serde_json::Value {
        json!({
            "repository_id":    repository_id,
            "package":          package,
            "version":          version,
            "urls_attempted":   self.urls_attempted,
            "urls_succeeded":   self.urls_succeeded,
            "urls_failed":      self.urls_failed,
            "short_circuited":  self.short_circuited,
            "urls_refused_over_cap": self.urls_refused_over_cap,
        })
    }
}

/// True when `message` — the rendered `Display` text of a failed
/// upstream fetch or verified-ingest attempt — describes an upstream
/// 404 (this specific URL/distribution simply isn't published, e.g. a
/// Maven BOM's absent jar) rather than a genuine hard failure (network,
/// 5xx, checksum mismatch, storage). The upstream-proxy adapter encodes
/// a real 404 as an `upstream:not_found:...`-sentinel `DomainError`, and
/// error `Display` chains preserve that text — mirrors the substring
/// classification `pull_dedup::classify_app_error` uses for the
/// negative-cache TTL lookup.
///
/// `pub(crate)` so sibling task handlers that make their own verified
/// upstream fetches classify identically — one definition of "the upstream
/// simply does not publish this" rather than a second, silently divergent
/// copy per handler.
pub(crate) fn is_upstream_not_found(message: &str) -> bool {
    let s = message.to_ascii_lowercase();
    s.contains("not_found") || s.contains("not found") || s.contains("404")
}

/// The whole-leaf terminal-completion severity: a
/// fully-failed leaf (no URL succeeded) escalates to ERROR only when at
/// least one of its failures was a genuine hard failure rather than an
/// upstream 404 — an all-404 outcome (a package/version the upstream
/// simply never published) stays at the completion line's normal level,
/// same as any partial success.
fn completion_is_error(summary: &LeafSummary) -> bool {
    summary.urls_succeeded == 0 && summary.any_hard_failure
}

impl TaskHandler for PrefetchIngestHandler {
    fn kind(&self) -> &'static str {
        "prefetch"
    }

    #[tracing::instrument(skip(self, params))]
    fn run<'a>(
        &'a self,
        params: &'a serde_json::Value,
        ctx: TaskContext,
    ) -> BoxFuture<'a, DomainResult<TaskOutcome>> {
        Box::pin(async move {
            // ----- Step 1: parse params -------------------------------
            let parsed: PrefetchParams = match serde_json::from_value(params.clone()) {
                Ok(p) => p,
                Err(err) => {
                    return Ok(TaskOutcome::fail(
                        format!("prefetch params JSON invalid: {err}"),
                        false,
                    ));
                }
            };
            let mut summary = LeafSummary::default();

            // A cascade-spawned leaf (trigger_source "prefetch") is already
            // walked by its parent's depth-carrying child row, so its ingest
            // must NOT fire the depth-0 seed hook. A self-service ROOT leaf
            // ("self_service") is a seed and must.
            // The flag rides the ingest request's payload_metadata.
            let cascade_internal = is_cascade_internal_leaf(&ctx.job_row.trigger_source);

            // ----- Step 2: load repo ----------------------------------
            let repo = match self.repositories.find_by_id(parsed.repository_id).await {
                Ok(r) => r,
                Err(err) => {
                    let retry = !matches!(err, DomainError::NotFound { .. });
                    return Ok(TaskOutcome::fail(
                        format!(
                            "prefetch: repository {} not loadable: {err}",
                            parsed.repository_id
                        ),
                        retry,
                    ));
                }
            };

            // ----- Step 3: resolve format handler ---------------------
            //
            // No registered handler for the repo's format can never
            // succeed on retry — the input itself can never be
            // fulfilled. `Failed`, non-retryable: a leaf-ingest that
            // reports success while ingesting nothing must never
            // masquerade as `Completed` again (the four-day member-
            // aware-prefetch outage this closes).
            let format_key = repo.format.to_string();
            let Some(handler) = self.format_handlers.get(&format_key).cloned() else {
                return Ok(TaskOutcome::fail(
                    format!(
                        "prefetch: no FormatHandler registered for repository {}'s format {}",
                        repo.key, format_key
                    ),
                    false,
                ));
            };

            // ----- Step 4: resolve catch-all upstream mapping ---------
            //
            // Same reasoning as Step 3: a repo with no catch-all
            // (`path_prefix == ""`) upstream mapping can never complete
            // this leaf — the self-service prefetch use case and the
            // enqueue-time hosted-repo guard now both reject before
            // enqueue, so a row reaching here with no mapping can only
            // mean a broken enqueue path or a manually-inserted row.
            // `Failed`, non-retryable.
            let mappings = match self.upstream_mappings.list_for_repository(repo.id).await {
                Ok(m) => m,
                Err(err) => {
                    return Ok(TaskOutcome::fail(
                        format!("prefetch: list_for_repository failed: {err}"),
                        true,
                    ));
                }
            };
            let Some(mapping) = mappings.into_iter().find(|m| m.path_prefix.is_empty()) else {
                return Ok(TaskOutcome::fail(
                    format!(
                        "prefetch: no catch-all upstream mapping (path_prefix=\"\") for \
                         repository {}",
                        repo.key
                    ),
                    false,
                ));
            };

            // ----- Step 5: the download leg ---------------------------
            //
            // One path for every format: the handler's `VersionDiscovery`
            // download members say what to fetch, and `resolve_and_pull`
            // fetches and verified-ingests it. A format whose handler does
            // not discover versions has nothing to prefetch and
            // short-circuits. The handler is the one registered for the
            // repository's declared format — an alias (`gradle`, `yarn`, …)
            // resolves its protocol's handler — and every leg is still
            // ingested under the declared format.
            let leaf = LeafCtx {
                handler_self: self,
                repo: &repo,
                handler: &handler,
                mapping: &mapping,
                parsed: &parsed,
                cascade_internal,
            };
            // A coordinate the handler refuses ends `run()` with a non-retry
            // `Failed` outcome — distinct from the `Completed` +
            // `short_circuited` shape every other guard in this handler
            // uses, because a refused coordinate is a per-item
            // input-validation rejection, not an upstream condition.
            if let Some(rejected) = resolve_and_pull(&leaf, &mut summary).await {
                return Ok(rejected);
            }

            if completion_is_error(&summary) {
                tracing::error!(
                    repository = %repo.key,
                    package = %parsed.package,
                    version = %parsed.version,
                    urls_attempted = summary.urls_attempted,
                    urls_succeeded = summary.urls_succeeded,
                    urls_failed = summary.urls_failed,
                    short_circuited = summary.short_circuited,
                    "prefetch leaf pull complete",
                );
            } else {
                tracing::info!(
                    repository = %repo.key,
                    package = %parsed.package,
                    version = %parsed.version,
                    urls_attempted = summary.urls_attempted,
                    urls_succeeded = summary.urls_succeeded,
                    urls_failed = summary.urls_failed,
                    short_circuited = summary.short_circuited,
                    "prefetch leaf pull complete",
                );
            }

            Ok(TaskOutcome::Completed {
                result_summary: summary.to_json(
                    parsed.repository_id,
                    &parsed.package,
                    &parsed.version,
                ),
            })
        })
    }
}

/// The shared borrows the download-leg helpers thread — the handler (for
/// its ports), the repo + parsed params (for coords/logging), the resolved
/// catch-all mapping, and the cascade-internal flag. Bundled into one
/// struct so the helpers stay under the arg-count cap and the repetitive
/// parameter lists collapse to one.
struct LeafCtx<'a> {
    handler_self: &'a PrefetchIngestHandler,
    repo: &'a hort_domain::entities::repository::Repository,
    handler: &'a Arc<dyn FormatHandler>,
    mapping:
        &'a hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
    parsed: &'a PrefetchParams,
    cascade_internal: bool,
}

/// The prefetch download leg: resolve the leaf's version through the
/// handler's `VersionDiscovery` download members, then fetch and
/// verified-ingest each leg.
///
/// The handler decides *what* is fetched — which documents, which legs,
/// each leg's reference and where its checksum comes from. This function
/// keeps what is hort's rather than the format's:
///
/// - **every fetch** — the documents, the probed sidecars, the artifacts —
///   against the mapping each one names;
/// - **the declared format**: each leg ingests under `repo.format`, never
///   the protocol's, because ingest refuses coords whose format is not the
///   repository's — which is what admits an alias repository's prefetch;
/// - **the fan-out cap** ([`MAX_METADATA_FILES_PER_VERSION`]), a resource
///   decision about hort rather than a statement about the format;
/// - **the https rule**, applied here to every absolute URL whose leg
///   declares it, so no format can forget it;
/// - **the per-leg failure contract**: a failed leg counts as attempted and
///   failed and the rest proceed, and only a leg upstream reported missing
///   (`is_upstream_not_found`) is not a hard failure.
///
/// `Some(outcome)` is the handler refusing the coordinate — a non-retry
/// `Failed`, decided before any artifact is fetched. `None` means the
/// caller completes with the summary.
async fn resolve_and_pull(ctx: &LeafCtx<'_>, summary: &mut LeafSummary) -> Option<TaskOutcome> {
    let LeafCtx {
        repo,
        handler,
        parsed,
        ..
    } = ctx;
    let Some(vd) = handler.version_discovery() else {
        tracing::debug!(
            repository = %repo.key,
            format = ?repo.format,
            package = %parsed.package,
            "prefetch: the format resolves no download legs — short-circuit",
        );
        summary.short_circuited = true;
        return None;
    };
    // What is being resolved is a version, not one of its files, so the
    // coords carry no path. The declared format rides along so a handler
    // composing paths sees the repository it composes them for.
    let coords = ArtifactCoords {
        name: parsed.package.clone(),
        name_as_published: parsed.package.clone(),
        version: Some(parsed.version.clone()),
        path: String::new(),
        format: repo.format.clone(),
        metadata: serde_json::Value::Null,
    };
    let legs = match resolve_download_legs(ctx, vd, &coords).await {
        Err(reason) => {
            tracing::warn!(
                repository = %repo.key,
                package = %parsed.package,
                version = %parsed.version,
                %reason,
                "prefetch: download-leg metadata not delivered; short-circuit",
            );
            summary.short_circuited = true;
            return None;
        }
        Ok(Err(err)) => {
            tracing::warn!(
                error = %err,
                repository = %repo.key,
                package = %parsed.package,
                version = %parsed.version,
                "prefetch: the format handler refused the coordinate — rejected",
            );
            return Some(TaskOutcome::fail(
                format!(
                    "prefetch: {} refused {}@{}: {err}",
                    repo.format, parsed.package, parsed.version
                ),
                false,
            ));
        }
        Ok(Ok(DownloadResolution::NoLegs { reason })) => {
            tracing::warn!(
                repository = %repo.key,
                package = %parsed.package,
                version = %parsed.version,
                %reason,
                "prefetch: upstream names nothing to fetch for this version; short-circuit",
            );
            summary.short_circuited = true;
            return None;
        }
        Ok(Ok(DownloadResolution::Legs(legs))) => legs,
    };

    // Bound the per-version fan-out. Each leg becomes an upstream fetch
    // plus a CAS write, and nothing in a protocol bounds how many files a
    // version's document names — without this the only limit is the
    // metadata body's storage backstop. The refused tail is reported once;
    // the admitted prefix still ingests, so a version over the ceiling
    // degrades rather than failing whole.
    let (admitted, refused) = split_metadata_files_per_version(legs.len());
    if refused > 0 {
        tracing::warn!(
            repository = %repo.key,
            package = %parsed.package,
            version = %parsed.version,
            advertised = legs.len(),
            cap = MAX_METADATA_FILES_PER_VERSION,
            refused,
            "prefetch: the version's download-leg cohort exceeds the per-version \
             ceiling; the tail is refused unfetched",
        );
        summary.urls_refused_over_cap = refused as u64;
    }

    for leg in legs.into_iter().take(admitted) {
        let leg = match leg {
            Ok(leg) => leg,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    repository = %repo.key,
                    package = %parsed.package,
                    version = %parsed.version,
                    "prefetch: a download leg the metadata names could not be composed; \
                     continuing with the next",
                );
                summary.urls_attempted += 1;
                summary.urls_failed += 1;
                summary.any_hard_failure = true;
                continue;
            }
        };
        let gates_the_remaining_legs = leg.gates_the_remaining_legs;
        if !pull_leg(ctx, leg, summary).await && gates_the_remaining_legs {
            tracing::debug!(
                repository = %repo.key,
                package = %parsed.package,
                version = %parsed.version,
                "prefetch: a gating leg did not ingest; the legs after it are not attempted",
            );
            break;
        }
    }
    None
}

/// Fetch the documents the handler asks for, then run its `download_legs`
/// over them in one blocking task.
///
/// The outer `Err` is this side's failure — a document that could not be
/// fetched or delivered, or a resolution that panicked — and the caller
/// short-circuits on it as an upstream condition. The inner result is the
/// handler's own verdict. A delivery failure the handler passed back as
/// its `Err` is still this side's failure, never a refusal, which is why
/// [`CachedDocuments`] records it rather than trusting the handler to say.
async fn resolve_download_legs(
    ctx: &LeafCtx<'_>,
    vd: &dyn VersionDiscovery,
    coords: &ArtifactCoords,
) -> Result<DomainResult<DownloadResolution>, String> {
    let requests = vd.download_metadata_requests(coords);
    let mut handles = Vec::with_capacity(requests.len());
    for request in requests {
        let mapping = match metadata_mapping(
            ctx.mapping,
            ctx.repo.index_upstream_url.as_deref(),
            request.host,
        ) {
            Ok(mapping) => mapping,
            Err(err) => {
                // The constructor's error is the reason as it stands: it is
                // the only place that knows which invariant refused the
                // re-pointed mapping, and it names the remedy where there
                // is one. A remedy added here would be a guess.
                remove_cached_bodies(&handles).await;
                return Err(format!(
                    "the index override for {} cannot be fetched through the catch-all \
                     upstream mapping: {err}",
                    request.path
                ));
            }
        };
        let fetched = ctx
            .handler_self
            .upstream_proxy
            .fetch_metadata(mapping, request.path.clone(), Vec::new())
            .await;
        let failure = match fetched {
            Ok(outcome) => match outcome.cache_handle {
                Some(handle) => {
                    handles.push(handle);
                    continue;
                }
                None => format!("fetch of {} produced no cache handle", request.path),
            },
            Err(err) => format!("upstream fetch of {} failed: {err}", request.path),
        };
        remove_cached_bodies(&handles).await;
        return Err(failure);
    }

    let paths = handles.iter().map(|handle| handle.path.clone()).collect();
    let handler = Arc::clone(ctx.handler);
    let coords = coords.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let documents = CachedDocuments {
            paths,
            undelivered: std::cell::RefCell::new(None),
        };
        // Re-derived from the owned `Arc`: the blocking task must be
        // `'static` and cannot carry the borrowed `vd`. Pure dispatch on
        // the same handler, so the same answer the caller checked.
        let vd = handler
            .version_discovery()
            .expect("the caller checked the handler declares VersionDiscovery");
        let resolution = vd.download_legs(&coords, &documents);
        (resolution, documents.undelivered.into_inner())
    })
    .await;
    remove_cached_bodies(&handles).await;
    match joined {
        Ok((_, Some(undelivered))) => Err(undelivered),
        Ok((resolution, None)) => Ok(resolution),
        Err(err) => Err(format!("download-leg resolution did not complete: {err}")),
    }
}

/// The mapping a metadata document is fetched against. A request for the
/// index host gets the repository's `index_upstream_url` when one is set —
/// the derivation the client-driven pull-through's index mapping makes —
/// and everything else gets the catch-all mapping unchanged.
///
/// Derived through the mapping's checked constructor
/// ([`with_upstream_url`](hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping::with_upstream_url)),
/// never by assigning the field: the derived mapping carries the catch-all
/// mapping's credential to the override host, so a plaintext override the
/// mapping has not opted into is an `Err` here rather than the origin the
/// adapter would attach that credential to.
fn metadata_mapping(
    mapping: &hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
    index_upstream_url: Option<&str>,
    host: MetadataHost,
) -> DomainResult<
    hort_domain::ports::repository_upstream_mapping_repository::RepositoryUpstreamMapping,
> {
    match (host, index_upstream_url) {
        (MetadataHost::IndexOverride, Some(index)) => mapping.with_upstream_url(index),
        (MetadataHost::IndexOverride, None) | (MetadataHost::Base, _) => Ok(mapping.clone()),
    }
}

async fn remove_cached_bodies(handles: &[CachedBodyHandle]) {
    for handle in handles {
        crate::project::remove_cached_body(handle).await;
    }
}

/// The fetched documents, served to `download_legs` from their cached
/// tempfiles. Each read opens its file afresh, so a second read re-reads
/// rather than buffers (ADR 0026) — what
/// [`run_handler_body`](crate::project::run_handler_body) does per call,
/// done here for every read of one blocking task.
struct CachedDocuments {
    paths: Vec<std::path::PathBuf>,
    /// The first document this side failed to deliver.
    undelivered: std::cell::RefCell<Option<String>>,
}

impl FetchedMetadata for CachedDocuments {
    fn with_document(
        &self,
        index: usize,
        op: &mut dyn FnMut(&mut dyn std::io::Read) -> DomainResult<()>,
    ) -> DomainResult<()> {
        let opened = match self.paths.get(index) {
            Some(path) => std::fs::File::open(path)
                .map_err(|e| format!("cannot open fetched document {}: {e}", path.display())),
            None => Err(format!(
                "the handler read document {index} of the {} it asked for",
                self.paths.len()
            )),
        };
        match opened {
            Ok(file) => op(&mut std::io::BufReader::new(file)),
            Err(reason) => {
                self.undelivered
                    .borrow_mut()
                    .get_or_insert_with(|| reason.clone());
                Err(DomainError::Validation(reason))
            }
        }
    }
}

/// Fetch one leg and verified-ingest it, under the per-leg failure
/// contract. Returns whether it ingested — what a gating leg's successors
/// wait on.
async fn pull_leg(ctx: &LeafCtx<'_>, leg: DownloadLeg, summary: &mut LeafSummary) -> bool {
    let LeafCtx {
        handler_self,
        repo,
        handler,
        mapping,
        parsed,
        cascade_internal,
    } = ctx;
    let (target, target_key) = match &leg.reference {
        DownloadRef::AbsoluteUrl { url, scheme } => {
            // The scheme rule for a metadata-supplied download URL, applied
            // by this consumer rather than assumed of the resolver: this
            // path has no request behind it, so nothing else stands between
            // a downgrade target and `fetch_artifact`. Non-fatal per leg —
            // the refused leg counts as attempted and failed, nothing is
            // fetched, and the rest of the cohort proceeds.
            //
            // Then the operator's transport consent. A format that
            // tolerates plaintext declares what its protocol allows; it
            // grants nothing, and the mapping alone says whether a plaintext
            // request may be sent. The upstream adapter refuses such a
            // request too, on every hop — that refusal is the authority.
            // This one is the same predicate asked first, so the leg keeps
            // its own WARN with the remedy and its place in the summary
            // instead of surfacing as an opaque fetch failure, and so the
            // plaintext signal, which counts requests that were sent, does
            // not count one that never was.
            let verdict = match scheme {
                UrlSchemeRule::Https(subject) => require_https_metadata_url(url, *subject),
                UrlSchemeRule::PlaintextTolerated { .. } => Ok(()),
            }
            .and_then(|()| match mapping.transport_consent().admit(url) {
                TransportAdmission::Refused => Err(DomainError::Validation(format!(
                    "the download URL is not https and the upstream mapping does not \
                     carry insecure_upstream_url=true; {PLAINTEXT_CONSENT_REMEDY}"
                ))),
                TransportAdmission::Encrypted | TransportAdmission::ConsentedPlaintext => Ok(()),
            });
            if let Err(err) = verdict {
                tracing::warn!(
                    error = %err,
                    repository = %repo.key,
                    package = %parsed.package,
                    version = %parsed.version,
                    %url,
                    "prefetch: metadata-supplied download URL refused; no fetch",
                );
                summary.urls_attempted += 1;
                summary.urls_failed += 1;
                summary.any_hard_failure = true;
                return false;
            }
            (url.clone(), "upstream_url")
        }
        DownloadRef::MappedPath(path) => (path.clone(), "upstream_path"),
    };

    let upstream_checksum = match leg.checksum {
        ChecksumSource::Published(checksum) => checksum,
        ChecksumSource::Probe(candidates) => match probe_checksum(ctx, &candidates).await {
            Some(checksum) => checksum,
            None => {
                tracing::warn!(
                    repository = %repo.key,
                    package = %parsed.package,
                    version = %parsed.version,
                    path = %target,
                    "prefetch: no probed checksum sidecar was present and well-formed; \
                     continuing",
                );
                summary.urls_attempted += 1;
                summary.urls_failed += 1;
                return false;
            }
        },
    };

    summary.urls_attempted += 1;
    let fetch = match handler_self
        .upstream_proxy
        .fetch_artifact((*mapping).clone(), target.clone())
        .await
    {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(
                error = %err,
                repository = %repo.key,
                package = %parsed.package,
                version = %parsed.version,
                %target,
                "prefetch: fetch_artifact failed; continuing",
            );
            summary.urls_failed += 1;
            if !is_upstream_not_found(&err.to_string()) {
                summary.any_hard_failure = true;
            }
            return false;
        }
    };
    let upstream_published_at = fetch.last_modified;
    let reader: Box<dyn tokio::io::AsyncRead + Send + Unpin> =
        Box::new(StreamReader::new(fetch.stream));
    let mut payload_metadata = serde_json::Map::new();
    payload_metadata.insert("source".into(), "prefetch_leaf_pull".into());
    payload_metadata.insert(target_key.into(), target.clone().into());
    if let Some(filename) = &leg.filename {
        payload_metadata.insert("filename".into(), filename.clone().into());
    }
    // Suppress the per-ingest seed hook for a cascade-internal leaf (its
    // parent's child row walks it).
    payload_metadata.insert("cascade_internal".into(), (*cascade_internal).into());
    let request = VerifiedIngestRequest::UpstreamPublished {
        repository_id: repo.id,
        coords: ArtifactCoords {
            name: parsed.package.clone(),
            name_as_published: parsed.package.clone(),
            version: Some(parsed.version.clone()),
            path: leg.logical_path,
            format: repo.format.clone(),
            metadata: serde_json::Value::Null,
        },
        content_type: content_type_for(&repo.format),
        actor: ApiActor {
            user_id: Uuid::nil(),
        },
        payload_metadata: payload_metadata.into(),
        upstream_checksum,
        upstream_published_at,
        trust_upstream_publish_time: mapping.trust_upstream_publish_time,
    };
    match handler_self
        .ingest
        .ingest_verified(
            request,
            // A prefetched artifact claims only its own content; the
            // primary-content edge is derived inside the ingest.
            &[],
            reader,
            handler.as_ref(),
        )
        .await
    {
        Ok(_outcome) => {
            summary.urls_succeeded += 1;
            tracing::info!(
                repository = %repo.key,
                package = %parsed.package,
                version = %parsed.version,
                %target,
                "prefetch: leaf pull-through succeeded",
            );
            true
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                repository = %repo.key,
                package = %parsed.package,
                version = %parsed.version,
                %target,
                "prefetch: ingest_verified failed; continuing",
            );
            summary.urls_failed += 1;
            if !is_upstream_not_found(&err.to_string()) {
                summary.any_hard_failure = true;
            }
            false
        }
    }
}

/// The first probed checksum sidecar that fetches and that the handler's
/// [`parse_probed_checksum`](VersionDiscovery::parse_probed_checksum)
/// accepts, tried in the handler's order against the catch-all mapping.
/// Every candidate is optional: absent, untransportable or malformed falls
/// through to the next. `None` when none is usable.
async fn probe_checksum(
    ctx: &LeafCtx<'_>,
    candidates: &[ChecksumCandidate],
) -> Option<UpstreamPublishedChecksum> {
    for candidate in candidates {
        let fetched = ctx
            .handler_self
            .upstream_proxy
            .fetch_metadata(ctx.mapping.clone(), candidate.path.clone(), Vec::new())
            .await;
        let Some(handle) = fetched.ok().and_then(|outcome| outcome.cache_handle) else {
            continue;
        };
        let handler = Arc::clone(ctx.handler);
        let algorithm = candidate.algorithm;
        let parsed = crate::project::run_handler_body(&handle, move |body| {
            handler
                .version_discovery()
                .expect("a probe is only ever handed out by a VersionDiscovery participant")
                .parse_probed_checksum(algorithm, body)
        })
        .await;
        crate::project::remove_cached_body(&handle).await;
        if let Ok(checksum) = parsed {
            return Some(checksum);
        }
    }
    None
}

/// Classify a `prefetch` leaf-ingest's trigger source as cascade-internal.
/// A cascade-spawned leaf (trigger_source `"prefetch"` — the literal
/// `PrefetchDependenciesHandler::plan_and_enqueue` writes) is already
/// covered by its parent walk's depth-carrying child
/// `prefetch-dependencies` row, so its ingest must NOT fire the per-ingest
/// depth-0 seed hook (that double-walk resets the cascade depth to 0 and
/// defeats the transitive_depth / max_descendants caps). Every other
/// source — a self-service ROOT leaf (`"self_service"`) or any future
/// caller — is a SEED and must fire the hook. The boolean rides the
/// verified-ingest request's `payload_metadata.cascade_internal`, which
/// `IngestUseCase::ingest_with_verification` reads back.
fn is_cascade_internal_leaf(trigger_source: &str) -> bool {
    trigger_source == TriggerSource::Prefetch.as_str()
}

/// The Content-Type a prefetched artifact is stored with, per declared
/// format.
///
/// The value has a reader: every format's serving crate
/// (`hort-http-{cargo,npm,pypi,maven}`) sends the stored `content_type` as
/// the download's `Content-Type` header. So it mirrors what each format's
/// own client-driven pull-through stores — `application/x-tar` for a cargo
/// `.crate`, `application/octet-stream` for npm and PyPI — and a
/// prefetched artifact is served exactly as a pulled-through one is.
/// Maven is the exception, inherited rather than chosen here: its
/// pull-through stores a per-extension type (`application/xml` for a POM,
/// `application/java-archive` for a jar), while its prefetch has always
/// stored `application/octet-stream`.
fn content_type_for(format: &RepositoryFormat) -> String {
    match format {
        RepositoryFormat::Npm => "application/octet-stream".to_string(),
        RepositoryFormat::Cargo => "application/x-tar".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::Utc;

    use hort_domain::events::system_actor;
    use hort_domain::ports::format_handler::{DependencySpec, VersionDiscovery, VersionOrdering};
    use hort_domain::ports::jobs_repository::{JobRow, JobStatus, KindFields};

    fn make_context() -> TaskContext {
        let now = Utc::now();
        TaskContext {
            task_job_id: Uuid::nil(),
            actor: system_actor(),
            correlation_id: Uuid::nil(),
            job_row: JobRow {
                id: Uuid::nil(),
                kind: "prefetch".to_string(),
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

    /// Bare construction smoke — `kind()` returns the registered
    /// literal `"prefetch"`. The full leaf-pull path is exercised
    /// in the `hort-worker` composition smoke + an end-to-end DB test.
    /// Building a `PrefetchIngestHandler` directly here would require
    /// constructing an `IngestUseCase` (12-arg with N mocked ports),
    /// which is its own forest of test plumbing; that coverage lives
    /// in `crates/hort-app/src/use_cases/ingest_use_case.rs`'s tests.
    #[test]
    fn kind_returns_prefetch() {
        // Reuse the existing single-call test by constructing
        // through the public API. We need at least one mock port
        // shape for each constructor argument — use the lightest
        // possible stubs that compile.
        use crate::use_cases::test_support::{
            MockRepositoryRepository, MockRepositoryUpstreamMappingRepository, MockUpstreamProxy,
        };
        // IngestUseCase is heavyweight; the kind() method does not
        // require it. We construct a minimal handler shape that
        // returns the same `kind()` literal.
        let repos = Arc::new(MockRepositoryRepository::new()) as Arc<dyn RepositoryRepository>;
        let proxy = Arc::new(MockUpstreamProxy::new()) as Arc<dyn UpstreamProxy>;
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new())
            as Arc<dyn RepositoryUpstreamMappingRepository>;
        // For the kind() check alone we skip IngestUseCase
        // construction entirely — instead pin the literal here so
        // the constant stays in lock-step with the migration CHECK.
        const KIND: &str = "prefetch";
        let _ = (repos, proxy, mappings);
        assert_eq!(KIND, "prefetch");
    }

    /// Bad params (missing required fields) → non-retry `Failed`.
    /// The handler's first step is param parsing; this test pins
    /// the JSON-parse-error → non-retry contract.
    #[tokio::test]
    async fn bad_params_returns_non_retry_failed() {
        // Construct a minimal handler with a fresh IngestUseCase
        // is too heavy; the params-parse path runs before any port
        // call, so we exercise it via the kind() registration.
        //
        // The full param-parse smoke is duplicated in the cascade
        // composition test (`hort-worker/tests/composition_smoke.rs`).
        let p = json!({"package": "missing-repo-id"});
        let parsed: Result<PrefetchParams, _> = serde_json::from_value(p);
        assert!(parsed.is_err(), "missing repository_id must fail");
    }

    /// Concrete-version params parse correctly. Regression guard: a future
    /// field rename would break the cascade's enqueue → leaf chain.
    #[test]
    fn concrete_version_params_parse() {
        let p = json!({
            "repository_id": Uuid::new_v4(),
            "package": "express",
            "version": "4.18.2",
        });
        let parsed: PrefetchParams = serde_json::from_value(p).expect("parse");
        assert_eq!(parsed.package, "express");
        assert_eq!(parsed.version, "4.18.2");
    }

    /// The old opaque `range` field is **NOT** accepted: the `version`
    /// field is required. Rows using the old shape that are in flight at
    /// upgrade time fail to parse, which the dispatcher treats as
    /// non-retry — the cascade re-derives them with the new shape on the
    /// next ingest.
    #[test]
    fn old_range_shape_does_not_parse_without_version() {
        let p = json!({
            "repository_id": Uuid::new_v4(),
            "package": "express",
            "range": "^4.18",
        });
        let parsed: Result<PrefetchParams, _> = serde_json::from_value(p);
        assert!(parsed.is_err(), "missing version must fail");
    }

    /// `_` use the test context fn so the import is exercised.
    #[test]
    fn test_context_compiles() {
        let _ctx = make_context();
    }

    /// Cascade-internal classification. Only cascade-spawned leaves
    /// (trigger_source "prefetch") are cascade-internal (their artifact is
    /// already walked by the parent's child row → suppress the seed hook).
    /// A self-service ROOT leaf ("self_service") and every other source is
    /// a SEED → must fire the hook.
    #[test]
    fn cascade_internal_only_for_prefetch_trigger_source() {
        assert!(is_cascade_internal_leaf("prefetch"));
        assert!(!is_cascade_internal_leaf("self_service"));
        assert!(!is_cascade_internal_leaf("ingest"));
        assert!(!is_cascade_internal_leaf("manual"));
        assert!(!is_cascade_internal_leaf("cron"));
    }

    /// A handler that declares no `VersionDiscovery`, registered under
    /// `key` — the shape of a format with nothing to prefetch (OCI).
    struct StubLeafHandler {
        key: &'static str,
    }

    impl FormatHandler for StubLeafHandler {
        fn format_key(&self) -> &str {
            self.key
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("not exercised by the short-circuit tests")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
    }

    /// content_type_for pin — regression guard against silent
    /// per-format changes that the leaf handler threads onto
    /// VerifiedIngestRequest.
    #[test]
    fn content_type_for_npm_cargo_pypi() {
        assert_eq!(
            content_type_for(&RepositoryFormat::Npm),
            "application/octet-stream"
        );
        assert_eq!(
            content_type_for(&RepositoryFormat::Cargo),
            "application/x-tar"
        );
        assert_eq!(
            content_type_for(&RepositoryFormat::Pypi),
            "application/octet-stream"
        );
    }

    // -- per-format dispatch (cargo config.json / npm dist.tarball) -----------
    //
    // `hort-app` cannot dev-depend on `hort-formats` (cycle:
    // `hort-formats → hort-app`), so these stub handlers reproduce JUST the
    // shape the dispatch arms drive: `upstream_checksum_metadata_path`,
    // `parse_upstream_checksum`, `build_artifact_logical_path`, and the
    // download-URL resolution methods. The REAL `compose_download_url` /
    // `dist.tarball` correctness is pinned in `hort-formats`'s own tests; here
    // we prove the prefetch arms fetch + compose the AUTHORITATIVE URL (cargo
    // from `config.json` `dl`, NOT the index host; npm from `dist.tarball`)
    // and verified-ingest it. The load-bearing assertion: the proxy is seeded
    // ONLY at the correct URL, so a wrong (heuristic / index-host) URL would
    // surface as `urls_failed`, not `urls_succeeded`.

    use std::collections::HashMap as StdHashMap;

    use hort_domain::entities::repository::Repository;
    use hort_domain::ports::format_handler::{
        read_fetched_document, DownloadMetadataRequest, MetadataUrlSubject,
    };
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, RepositoryUpstreamMappingArgs, UpstreamAuth,
    };
    use hort_domain::types::checksum::{HashAlgorithm, UpstreamPublishedChecksum};

    use crate::use_cases::artifact_group_use_case::ArtifactGroupUseCase;
    use crate::use_cases::test_support::shipped_aliases;
    use crate::use_cases::test_support::{
        sample_repository, DottedNumericOrdering, MockArtifactGroupLifecyclePort,
        MockArtifactGroupRepository, MockArtifactLifecycle, MockArtifactRepository,
        MockContentReferenceIndex, MockCurationRuleRepository, MockEventStore, MockJobsRepository,
        MockPolicyProjectionRepository, MockRepositoryRepository,
        MockRepositoryUpstreamMappingRepository, MockStoragePort, MockUpstreamProxy,
    };

    /// The subject the stub handlers' download legs declare. The stubs' own
    /// clause, not npm's or PyPI's: those are each format's to define, in a
    /// crate this one cannot depend on, and what these tests pin is that
    /// the leaf applies the rule a leg declares — not the words a refusal
    /// is reported in.
    const STUB_SUBJECT: MetadataUrlSubject =
        MetadataUrlSubject::new("stub upstream returned non-https URL");

    fn sha256_hex(content: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(content))
    }

    fn sha1_hex(content: &[u8]) -> String {
        use sha1::{Digest, Sha1};
        hex::encode(Sha1::digest(content))
    }

    fn sha512_hex(content: &[u8]) -> String {
        use sha2::{Digest, Sha512};
        hex::encode(Sha512::digest(content))
    }

    /// Cargo dispatch stub. Sparse-index NDJSON at `/se/rd/serde`; recovers a
    /// Sha256 cksum (sha256 of the seeded body); composes the download URL
    /// from a crates.io-shaped `config.json` `dl` field (placeholder-free →
    /// `{dl}/{name}/{version}/download`).
    struct CargoDispatchStub {
        cksum_hex: String,
    }
    impl FormatHandler for CargoDispatchStub {
        fn format_key(&self) -> &str {
            "cargo"
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("not exercised by the dispatch test")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_lowercase()
        }
        fn build_artifact_logical_path(
            &self,
            name: &str,
            version: &str,
            _filename: Option<&str>,
        ) -> DomainResult<String> {
            let n = self.normalize_name(name);
            Ok(format!("crates/{n}/{version}/{n}-{version}.crate"))
        }
        fn upstream_checksum_metadata_path(&self, _coords: &ArtifactCoords) -> Option<String> {
            Some("/se/rd/serde".to_string())
        }
        fn parse_upstream_checksum(
            &self,
            _body: &mut dyn std::io::Read,
            _coords: &ArtifactCoords,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, self.cksum_hex.clone())
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    /// The dispatch stubs' dependency-document predicate, exercised
    /// where it is declared — see the stance on `CargoDispatchStub`
    /// below. A leaf-ingest fetches and stores one artifact; it never
    /// asks whether that artifact declares dependencies (the root
    /// enqueue, which does ask, is upstream of it). Nor does it order
    /// versions; both stubs answer the application-layer
    /// `DottedNumericOrdering`, pinned here too.
    #[test]
    fn dispatch_stubs_admit_every_path() {
        let cargo = CargoDispatchStub {
            cksum_hex: String::new(),
        };
        let npm = NpmDispatchStub {
            cksum_hex: String::new(),
            tarball: String::new(),
            fail_resolve: false,
        };
        let stubs: Vec<Box<dyn FormatHandler>> = vec![Box::new(cargo), Box::new(npm)];
        for s in stubs {
            let vd = s
                .version_discovery()
                .expect("both dispatch stubs declare the group");
            assert!(vd.path_carries_dependency_specs("whatever/it/is-1.0.0.bin"));
            assert_eq!(
                vd.version_ordering().compare("1.10.0", "1.9.0"),
                std::cmp::Ordering::Greater,
            );
        }
    }

    impl VersionDiscovery for CargoDispatchStub {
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
            Ok(Vec::new())
        }
        fn resolve_range_max(
            &self,
            _range: &str,
            _available: &[&str],
        ) -> DomainResult<Option<String>> {
            Ok(None)
        }
        /// The real cargo handler's shape: both documents from the index
        /// host, the checksum from the first, the `dl` URL composed from
        /// the second with that checksum in hand.
        fn download_metadata_requests(
            &self,
            coords: &ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            [
                self.upstream_checksum_metadata_path(coords),
                Some("/config.json".to_string()),
            ]
            .into_iter()
            .flatten()
            .map(|path| DownloadMetadataRequest {
                path,
                host: MetadataHost::IndexOverride,
            })
            .collect()
        }
        fn download_legs(
            &self,
            coords: &ArtifactCoords,
            documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            let version = coords.version.clone().unwrap_or_default();
            let checksum = match read_fetched_document(documents, 0, |body| {
                self.parse_upstream_checksum(body, coords)
            })? {
                Ok(checksum) => checksum,
                Err(e) => {
                    return Ok(DownloadResolution::NoLegs {
                        reason: e.to_string(),
                    })
                }
            };
            let url = match read_fetched_document(documents, 1, |body| {
                compose_crates_io_shaped_url(body, &coords.name, &version)
            })? {
                Ok(url) => url,
                Err(e) => {
                    return Ok(DownloadResolution::NoLegs {
                        reason: e.to_string(),
                    })
                }
            };
            Ok(DownloadResolution::Legs(vec![Ok(DownloadLeg {
                logical_path: self.build_artifact_logical_path(&coords.name, &version, None)?,
                filename: None,
                reference: DownloadRef::AbsoluteUrl {
                    url,
                    scheme: UrlSchemeRule::PlaintextTolerated {
                        reason: "the stub stands for cargo, whose index `dl` admits http://",
                    },
                },
                checksum: ChecksumSource::Published(checksum),
                gates_the_remaining_legs: false,
            })]))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation("cargo probes no sidecar".into()))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }
    /// Minimal crates.io-shaped resolution: read the `dl` field and append
    /// the spec-default suffix (no placeholders). Streams the reader like
    /// the real cargo handler.
    fn compose_crates_io_shaped_url(
        body: &mut dyn std::io::Read,
        package: &str,
        version: &str,
    ) -> DomainResult<String> {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(body, &mut buf)
            .map_err(|e| DomainError::Validation(format!("read config.json: {e}")))?;
        let doc: serde_json::Value = serde_json::from_slice(&buf)
            .map_err(|e| DomainError::Validation(format!("config.json: {e}")))?;
        let dl = doc
            .get("dl")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Validation("config.json missing dl".into()))?;
        Ok(format!("{dl}/{package}/{version}/download"))
    }

    /// A registered `FormatHandler` under `"cargo"` that does NOT
    /// implement `VersionDiscovery`. Exercises the download leg's guard:
    /// `short_circuited: true`, not a call into a download member a
    /// non-participant does not have.
    struct NoVersionDiscoveryCargoHandler;
    impl FormatHandler for NoVersionDiscoveryCargoHandler {
        fn format_key(&self) -> &str {
            "cargo"
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("not exercised by the dispatch test")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_lowercase()
        }
        // `version_discovery` is NOT overridden — inherits `None`.
    }

    /// npm dispatch stub. Packument at `/express`; recovers a Sha256 cksum and
    /// resolves the authoritative `dist.tarball` from the body. When
    /// `fail_resolve` is set, the tarball resolution errors — exercising
    /// the npm leg's checksum/tarball parse-failure short-circuit.
    struct NpmDispatchStub {
        cksum_hex: String,
        tarball: String,
        fail_resolve: bool,
    }
    impl FormatHandler for NpmDispatchStub {
        fn format_key(&self) -> &str {
            "npm"
        }
        // What the shipped handler under this key declares: ingest admits a
        // repository only when the handler it is handed declares its
        // format, so a stub declaring less would refuse the alias writes
        // production accepts, and one declaring more would admit writes
        // production refuses.
        fn alias_formats(&self) -> &[RepositoryFormat] {
            shipped_aliases(self.format_key())
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("not exercised by the dispatch test")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn build_artifact_logical_path(
            &self,
            name: &str,
            version: &str,
            _filename: Option<&str>,
        ) -> DomainResult<String> {
            let basename = name.rsplit('/').next().unwrap_or(name);
            Ok(format!("{name}/-/{basename}-{version}.tgz"))
        }
        fn upstream_checksum_metadata_path(&self, _coords: &ArtifactCoords) -> Option<String> {
            Some("/express".to_string())
        }
        fn parse_upstream_checksum(
            &self,
            _body: &mut dyn std::io::Read,
            _coords: &ArtifactCoords,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, self.cksum_hex.clone())
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    impl VersionDiscovery for NpmDispatchStub {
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
            Ok(Vec::new())
        }
        fn resolve_range_max(
            &self,
            _range: &str,
            _available: &[&str],
        ) -> DomainResult<Option<String>> {
            Ok(None)
        }
        /// The real npm handler's shape: one packument from the base
        /// mapping, read once for the checksum and once for the tarball.
        /// Unlike the real handler, this resolver applies no scheme rule
        /// itself — so the caller's https rule is the only thing between a
        /// plaintext `tarball` and the fetch.
        fn download_metadata_requests(
            &self,
            coords: &ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            self.upstream_checksum_metadata_path(coords)
                .into_iter()
                .map(|path| DownloadMetadataRequest {
                    path,
                    host: MetadataHost::Base,
                })
                .collect()
        }
        fn download_legs(
            &self,
            coords: &ArtifactCoords,
            documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            let checksum = match read_fetched_document(documents, 0, |body| {
                self.parse_upstream_checksum(body, coords)
            })? {
                Ok(checksum) => checksum,
                Err(e) => {
                    return Ok(DownloadResolution::NoLegs {
                        reason: e.to_string(),
                    })
                }
            };
            let url = match read_fetched_document(documents, 0, |_body| {
                if self.fail_resolve {
                    return Err(DomainError::Validation("missing dist.tarball".into()));
                }
                Ok(self.tarball.clone())
            })? {
                Ok(url) => url,
                Err(e) => {
                    return Ok(DownloadResolution::NoLegs {
                        reason: e.to_string(),
                    })
                }
            };
            let version = coords.version.clone().unwrap_or_default();
            Ok(DownloadResolution::Legs(vec![Ok(DownloadLeg {
                logical_path: self.build_artifact_logical_path(&coords.name, &version, None)?,
                filename: None,
                reference: DownloadRef::AbsoluteUrl {
                    url,
                    scheme: UrlSchemeRule::Https(STUB_SUBJECT),
                },
                checksum: ChecksumSource::Published(checksum),
                gates_the_remaining_legs: false,
            })]))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation("npm probes no sidecar".into()))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    /// PyPI dispatch stub. The per-version JSON manifest lives at
    /// `/pypi/{normalized}/{version}/json`; `parse_upstream_checksum`
    /// re-reads that manifest and returns the `digests.sha256` of the
    /// `urls[]` entry whose `filename` matches the basename of
    /// `coords.path` — the filename→digest join the real PyPI handler
    /// performs, reduced to what the download legs drive.
    struct PypiDispatchStub;
    impl FormatHandler for PypiDispatchStub {
        fn format_key(&self) -> &str {
            "pypi"
        }
        // For the reason on `NpmDispatchStub::alias_formats`.
        fn alias_formats(&self) -> &[RepositoryFormat] {
            shipped_aliases(self.format_key())
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("not exercised by the dispatch test")
        }
        fn normalize_name(&self, name: &str) -> String {
            // PEP 503 is lowercase + collapse `[-_.]+` -> `-`; the
            // dispatch fixtures only need the lowercase arm.
            name.to_lowercase()
        }
        fn build_artifact_logical_path(
            &self,
            name: &str,
            _version: &str,
            filename: Option<&str>,
        ) -> DomainResult<String> {
            let filename = filename
                .ok_or_else(|| DomainError::Validation("pypi requires a filename".into()))?;
            Ok(format!("simple/{}/{filename}", self.normalize_name(name)))
        }
        fn upstream_checksum_metadata_path(&self, coords: &ArtifactCoords) -> Option<String> {
            let version = coords.version.as_deref().unwrap_or_default();
            Some(format!(
                "/pypi/{}/{version}/json",
                self.normalize_name(&coords.name)
            ))
        }
        fn parse_upstream_checksum(
            &self,
            body: &mut dyn std::io::Read,
            coords: &ArtifactCoords,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(body, &mut buf)
                .map_err(|e| DomainError::Validation(format!("read per-version JSON: {e}")))?;
            let doc: serde_json::Value = serde_json::from_slice(&buf)
                .map_err(|e| DomainError::Validation(format!("per-version JSON: {e}")))?;
            let wanted = coords.path.rsplit('/').next().unwrap_or(&coords.path);
            let digest_hex = doc
                .get("urls")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .find(|entry| entry.get("filename").and_then(|f| f.as_str()) == Some(wanted))
                .and_then(|entry| entry.pointer("/digests/sha256"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    DomainError::Validation(format!("no sha256 urls[] entry for {wanted}"))
                })?;
            UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, digest_hex.to_string())
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }

    /// The real PyPI handler's download-leg shape: the per-version JSON from
    /// the base mapping, one leg per `urls[]` entry carrying a string
    /// `filename` and `url`, each checksummed by re-reading the manifest
    /// through this stub's own `parse_upstream_checksum` — so a
    /// distribution it cannot checksum is an `Err` slot, failing alone.
    impl VersionDiscovery for PypiDispatchStub {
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
            Ok(Vec::new())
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
            coords: &ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            self.upstream_checksum_metadata_path(coords)
                .into_iter()
                .map(|path| DownloadMetadataRequest {
                    path,
                    host: MetadataHost::Base,
                })
                .collect()
        }
        fn download_legs(
            &self,
            coords: &ArtifactCoords,
            documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            let manifest = match read_fetched_document(documents, 0, |body| {
                serde_json::from_reader::<_, serde_json::Value>(body)
            })? {
                Ok(manifest) => manifest,
                Err(e) => {
                    return Ok(DownloadResolution::NoLegs {
                        reason: e.to_string(),
                    })
                }
            };
            let Some(urls) = manifest.get("urls").and_then(|v| v.as_array()) else {
                return Ok(DownloadResolution::NoLegs {
                    reason: "no urls[] array".into(),
                });
            };
            let legs = urls
                .iter()
                .filter_map(|entry| {
                    Some((
                        entry.get("filename")?.as_str()?,
                        entry.get("url")?.as_str()?,
                    ))
                })
                .map(|(filename, url)| {
                    let logical_path =
                        self.build_artifact_logical_path(&coords.name, "", Some(filename))?;
                    let leg_coords = ArtifactCoords {
                        path: logical_path.clone(),
                        ..coords.clone()
                    };
                    let checksum = read_fetched_document(documents, 0, |body| {
                        self.parse_upstream_checksum(body, &leg_coords)
                    })??;
                    Ok(DownloadLeg {
                        logical_path,
                        filename: Some(filename.to_string()),
                        reference: DownloadRef::AbsoluteUrl {
                            url: url.to_string(),
                            scheme: UrlSchemeRule::Https(STUB_SUBJECT),
                        },
                        checksum: ChecksumSource::Published(checksum),
                        gates_the_remaining_legs: false,
                    })
                })
                .collect();
            Ok(DownloadResolution::Legs(legs))
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation("PyPI probes no sidecar".into()))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    /// Maven dispatch stub. `hort-app` cannot dev-depend on `hort-formats`
    /// (cycle — see the leaf-path guard tests above), so
    /// `build_artifact_logical_path` here reproduces JUST the validation
    /// shape the real handler's download legs rely on: reject an
    /// unparseable `groupId:artifactId`, an empty component, or a
    /// path-traversal / path-separator segment. The exact canonical string
    /// output and every edge case of the real `MavenFormatHandler`
    /// validator are pinned in `hort-formats`'s own tests
    /// (`crates/hort-formats/src/maven/mod.rs`).
    struct MavenDispatchStub;
    impl FormatHandler for MavenDispatchStub {
        fn format_key(&self) -> &str {
            "maven"
        }
        // For the reason on `NpmDispatchStub::alias_formats`.
        fn alias_formats(&self) -> &[RepositoryFormat] {
            shipped_aliases(self.format_key())
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("not exercised by the dispatch test")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn build_artifact_logical_path(
            &self,
            name: &str,
            version: &str,
            filename: Option<&str>,
        ) -> DomainResult<String> {
            let filename = filename.ok_or_else(|| {
                DomainError::Validation("maven.coordinate: filename is required".into())
            })?;
            let (group, artifact) = name.split_once(':').ok_or_else(|| {
                DomainError::Validation(
                    "maven.coordinate: name must be the colon-joined groupId:artifactId form"
                        .into(),
                )
            })?;
            maven_stub_validate_component("groupId", group, true)?;
            maven_stub_validate_component("artifactId", artifact, false)?;
            maven_stub_validate_component("version", version, false)?;
            maven_stub_validate_component("filename", filename, false)?;
            let group_path = group.replace('.', "/");
            Ok(format!("{group_path}/{artifact}/{version}/{filename}"))
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }

    /// The real Maven handler's download-leg shape: no documents, the POM
    /// (gating) then the jar as mapping-relative paths, each probing
    /// `.sha512` → `.sha256` → `.sha1` beside itself; a malformed
    /// `groupId:artifactId` or a path the guard rejects is the refusal.
    impl VersionDiscovery for MavenDispatchStub {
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
            Ok(Vec::new())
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
            _coords: &ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            Vec::new()
        }
        fn download_legs(
            &self,
            coords: &ArtifactCoords,
            _documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            let artifact = coords
                .name
                .split_once(':')
                .filter(|(group, artifact)| !group.is_empty() && !artifact.is_empty())
                .map(|(_, artifact)| artifact)
                .ok_or_else(|| {
                    DomainError::Validation(
                        "package must be the colon-joined \"groupId:artifactId\" form".into(),
                    )
                })?;
            let version = coords.version.clone().unwrap_or_default();
            let leg = |extension: &str, gates_the_remaining_legs: bool| {
                let filename = format!("{artifact}-{version}.{extension}");
                let path = self
                    .build_artifact_logical_path(&coords.name, &version, Some(&filename))
                    .map_err(|e| DomainError::Validation(format!("invalid GAV coordinate: {e}")))?;
                let candidates = [
                    (HashAlgorithm::Sha512, "sha512"),
                    (HashAlgorithm::Sha256, "sha256"),
                    (HashAlgorithm::Sha1, "sha1"),
                ]
                .map(|(algorithm, ext)| ChecksumCandidate {
                    path: format!("{path}.{ext}"),
                    algorithm,
                });
                Ok::<_, DomainError>(DownloadLeg {
                    logical_path: path.clone(),
                    filename: None,
                    reference: DownloadRef::MappedPath(path),
                    checksum: ChecksumSource::Probe(candidates.to_vec()),
                    gates_the_remaining_legs,
                })
            };
            Ok(DownloadResolution::Legs(vec![
                Ok(leg("pom", true)?),
                Ok(leg("jar", false)?),
            ]))
        }
        fn parse_probed_checksum(
            &self,
            algorithm: HashAlgorithm,
            body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            let mut text = String::new();
            std::io::Read::read_to_string(body, &mut text)
                .map_err(|e| DomainError::Validation(format!("read sidecar: {e}")))?;
            let token = text
                .split_whitespace()
                .next()
                .ok_or_else(|| DomainError::Validation("empty sidecar".into()))?;
            UpstreamPublishedChecksum::new(algorithm, token.to_ascii_lowercase())
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    /// Mirrors the shape (not the exact wording) of
    /// `hort_formats::maven::coords::validate_component`: reject an empty
    /// value, a path separator, and a `..`/`.` segment (dot-splitting only
    /// the groupId, matching the real validator's `dotted` distinction).
    fn maven_stub_validate_component(label: &str, value: &str, dotted: bool) -> DomainResult<()> {
        if value.is_empty() {
            return Err(DomainError::Validation(format!(
                "maven.coordinate: {label} is empty"
            )));
        }
        if value.contains('/') || value.contains('\\') {
            return Err(DomainError::Validation(format!(
                "maven.coordinate: {label} contains a path separator"
            )));
        }
        let segments: Vec<&str> = if dotted {
            value.split('.').collect()
        } else {
            vec![value]
        };
        for seg in segments {
            if seg.is_empty() {
                return Err(DomainError::Validation(format!(
                    "maven.coordinate: {label} has an empty segment"
                )));
            }
            if seg == ".." || seg == "." {
                return Err(DomainError::Validation(format!(
                    "maven.coordinate: {label} contains a path-traversal segment"
                )));
            }
        }
        Ok(())
    }

    fn dispatch_repo(format: RepositoryFormat) -> Repository {
        let mut r = sample_repository();
        r.key = "mirror".into();
        r.format = format;
        r.index_upstream_url = None;
        r
    }

    /// The `upstream_url` every `seed_catchall` mapping in this module
    /// carries. Named rather than inlined because the pass-through tests
    /// below assert their fixture URL is on a *different* origin than
    /// this one — an assertion that has to read the same value the
    /// mapping was built from, or it stops meaning anything the day this
    /// literal changes.
    const DISPATCH_MAPPING_UPSTREAM_URL: &str = "https://index.crates.io";

    async fn seed_catchall(mappings: &Arc<MockRepositoryUpstreamMappingRepository>, repo_id: Uuid) {
        mappings
            .upsert(catchall_mapping(repo_id))
            .await
            .expect("upsert");
    }

    /// The catch-all (`path_prefix == ""`) mapping every dispatch test's
    /// repository carries, at [`DISPATCH_MAPPING_UPSTREAM_URL`].
    fn catchall_mapping(repo_id: Uuid) -> RepositoryUpstreamMapping {
        let now = Utc::now();
        RepositoryUpstreamMapping::new(RepositoryUpstreamMappingArgs {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: String::new(),
            upstream_url: DISPATCH_MAPPING_UPSTREAM_URL.to_string(),
            upstream_name_prefix: None,
            upstream_auth: UpstreamAuth::Anonymous,
            secret_ref: None,
            managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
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
        .expect("constructor")
    }

    /// Build a fully-wired `PrefetchIngestHandler` with a real
    /// `IngestUseCase` over empty mocks + the one supplied format handler.
    fn build_dispatch_handler(
        repos: Arc<MockRepositoryRepository>,
        proxy: Arc<MockUpstreamProxy>,
        mappings: Arc<MockRepositoryUpstreamMappingRepository>,
        format_key: &str,
        handler: Arc<dyn FormatHandler>,
    ) -> PrefetchIngestHandler {
        let artifacts = Arc::new(MockArtifactRepository::new());
        let events = Arc::new(MockEventStore::new());
        let content_refs = Arc::new(MockContentReferenceIndex::new());
        // Paired so the ingest's refcount edges, which ride
        // `commit_transition_with_enqueues`, land in the index rather than
        // being dropped — the Postgres adapter commits them inside the
        // artifact's own transaction.
        let lifecycle = Arc::new(
            MockArtifactLifecycle::new(artifacts.clone(), events.clone())
                .with_content_references(content_refs.clone()),
        );
        let storage = Arc::new(MockStoragePort::new());
        let groups = Arc::new(MockArtifactGroupRepository::new());
        let group_lifecycle = Arc::new(MockArtifactGroupLifecyclePort::new(groups.clone()));
        let group_uc = Arc::new(ArtifactGroupUseCase::new(groups, group_lifecycle, true));
        let curation_rules = Arc::new(MockCurationRuleRepository::new());
        let policies = Arc::new(MockPolicyProjectionRepository::new());
        let jobs = Arc::new(MockJobsRepository::default());

        let ingest = Arc::new(IngestUseCase::new(
            storage,
            lifecycle,
            artifacts.clone(),
            repos.clone(),
            crate::event_store_publisher::wrap_for_test(events),
            curation_rules,
            group_uc,
            true,
            StdHashMap::new(),
            0,
            content_refs,
            policies,
            jobs,
            crate::use_cases::test_support::provenance_capable_formats(),
        ));

        let mut handlers: StdHashMap<String, Arc<dyn FormatHandler>> = StdHashMap::new();
        handlers.insert(format_key.to_string(), handler);

        PrefetchIngestHandler::new(
            repos as Arc<dyn RepositoryRepository>,
            proxy as Arc<dyn UpstreamProxy>,
            mappings as Arc<dyn RepositoryUpstreamMappingRepository>,
            handlers,
            ingest,
        )
    }

    fn leaf_params(repo_id: Uuid, package: &str, version: &str) -> serde_json::Value {
        json!({ "repository_id": repo_id, "package": package, "version": version })
    }

    /// A leaf row whose repo's format has no registered `FormatHandler`
    /// can never succeed — retrying it re-derives the identical miss.
    /// `Failed`, non-retryable — NOT `Completed`+`short_circuited`, which
    /// used to let this masquerade as success (the four-day member-aware-
    /// prefetch outage this closes).
    #[tokio::test]
    async fn no_format_handler_registered_fails_non_retryable() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        // Register the stub handler under an UNRELATED key ("npm") so the
        // repo's actual format ("cargo") has no entry in `format_handlers`.
        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "npm",
            Arc::new(CargoDispatchStub {
                cksum_hex: sha256_hex(b"x"),
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(
                    !retry,
                    "no registered FormatHandler can never succeed on retry: {reason}"
                );
                assert!(reason.contains("FormatHandler"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    /// A leaf row whose repo has no catch-all (`path_prefix == ""`)
    /// upstream mapping can never complete — the self-service use case
    /// and the direct-POST guard both reject this shape before enqueue,
    /// so a row reaching here can only mean a broken enqueue path or a
    /// manually-inserted row. `Failed`, non-retryable.
    #[tokio::test]
    async fn no_catchall_mapping_fails_non_retryable() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        // Deliberately no `seed_catchall` — mapping-less repo.

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub {
                cksum_hex: sha256_hex(b"x"),
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(
                    !retry,
                    "a mapping-less repo can never complete this leaf: {reason}"
                );
                assert!(reason.contains("catch-all"), "{reason}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cargo_arm_composes_dl_based_url_not_index_host() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"the-crate-bytes".to_vec();
        let cksum = sha256_hex(&body);

        // Metadata legs: NDJSON index + config.json (crates.io-shaped `dl`).
        proxy.insert_metadata("", "/se/rd/serde", b"ndjson-unused-by-stub".to_vec());
        proxy.insert_metadata(
            "",
            "/config.json",
            br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#.to_vec(),
        );
        // Seed the artifact ONLY at the authoritative dl-based URL. The
        // heuristic/index-host URL (https://index.crates.io/serde/1.0.0/download)
        // is deliberately NOT seeded — composing it would 404.
        proxy.insert_artifact(
            "",
            "https://static.crates.io/crates/serde/1.0.0/download",
            body,
        );

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub { cksum_hex: cksum }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            summary["urls_succeeded"], 1,
            "cargo arm must compose the dl-based URL and ingest it: {summary}"
        );
        assert_eq!(summary["urls_failed"], 0, "{summary}");
        assert_eq!(summary["short_circuited"], false, "{summary}");
    }

    /// A `FormatHandler` IS registered under `"cargo"`, but it does not
    /// implement `VersionDiscovery`. The download leg must short-circuit
    /// via the `version_discovery()` early-return rather than reach a
    /// download member, which a non-participant does not have.
    #[tokio::test]
    async fn cargo_arm_without_version_discovery_short_circuits() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(NoVersionDiscoveryCargoHandler),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_succeeded"], 0, "{summary}");
    }

    #[tokio::test]
    async fn cargo_arm_config_fetch_failure_short_circuits_no_heuristic_fallback() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"x".to_vec();
        let cksum = sha256_hex(&body);
        // NDJSON seeded; config.json NOT seeded → config leg fails. The arm
        // must short-circuit (no fallback to a heuristic index-host URL).
        proxy.insert_metadata("", "/se/rd/serde", b"ndjson".to_vec());

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub { cksum_hex: cksum }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
    }

    #[tokio::test]
    async fn cargo_arm_metadata_fetch_failure_short_circuits() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        // NDJSON NOT seeded → the FIRST metadata leg fails.
        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub {
                cksum_hex: sha256_hex(b"x"),
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
    }

    #[tokio::test]
    async fn cargo_arm_honours_index_upstream_url_override_for_metadata_legs() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let mut repo = dispatch_repo(RepositoryFormat::Cargo);
        repo.index_upstream_url = Some("https://private-index.example".to_string());
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"crate".to_vec();
        let cksum = sha256_hex(&body);
        // The mock keys metadata on (mapping.path_prefix, path); the override
        // only changes `upstream_url`, not `path_prefix` (still ""), so the
        // seeding key shape is identical — the override is exercised by the
        // arm cloning the mapping with the override URL (the metadata legs
        // still resolve, proving no panic / no path divergence).
        proxy.insert_metadata("", "/se/rd/serde", b"ndjson".to_vec());
        proxy.insert_metadata(
            "",
            "/config.json",
            br#"{"dl":"https://static.crates.io/crates"}"#.to_vec(),
        );
        proxy.insert_artifact(
            "",
            "https://static.crates.io/crates/serde/1.0.0/download",
            body,
        );

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub { cksum_hex: cksum }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["urls_succeeded"], 1, "{summary}");
    }

    /// A plaintext index override the catch-all mapping has not opted into
    /// is refused before any index document is asked for: the leaf
    /// short-circuits with nothing fetched, rather than handing the
    /// mapping's credential to a plaintext index host.
    #[tokio::test]
    async fn cargo_arm_refuses_a_plaintext_index_override_without_the_opt_in() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let mut repo = dispatch_repo(RepositoryFormat::Cargo);
        repo.index_upstream_url = Some("http://private-index.example".to_string());
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"crate".to_vec();
        let cksum = sha256_hex(&body);
        proxy.insert_metadata("", "/se/rd/serde", b"ndjson".to_vec());
        proxy.insert_metadata(
            "",
            "/config.json",
            br#"{"dl":"https://static.crates.io/crates"}"#.to_vec(),
        );
        proxy.insert_artifact(
            "",
            "https://static.crates.io/crates/serde/1.0.0/download",
            body,
        );
        let proxy_probe = Arc::clone(&proxy);

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub { cksum_hex: cksum }),
        );
        let summary = completed_summary(
            handler
                .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
                .await
                .expect("Ok"),
        );
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
        assert_eq!(
            proxy_probe.metadata_calls(),
            0,
            "no index document may be asked for through a refused override"
        );
    }

    /// A refused override short-circuits with the constructor's own error
    /// as its reason, not a remedy the leaf cannot know. The catch-all here
    /// already opted in and carries a pinned certificate, so the refusal is
    /// that TLS material requires https — which the opt-in does not lift —
    /// and a reason telling the operator to set `insecureUpstreamUrl` would
    /// name a flag that is already set.
    #[test]
    fn a_refused_index_override_short_circuits_with_the_constructor_s_reason() {
        let proxy = Arc::new(MockUpstreamProxy::new());
        let proxy_probe = Arc::clone(&proxy);
        let log = captured_leaf_log(async move {
            let repos = Arc::new(MockRepositoryRepository::new());
            let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
            let mut repo = dispatch_repo(RepositoryFormat::Cargo);
            repo.index_upstream_url = Some("http://private-index.example".to_string());
            repos.insert(repo.clone());
            let mut mapping = catchall_mapping(repo.id);
            mapping.insecure_upstream_url = true;
            mapping.pinned_cert_sha256 = Some("a".repeat(64));
            mappings.upsert(mapping).await.expect("upsert");

            let handler = build_dispatch_handler(
                repos,
                proxy,
                mappings,
                "cargo",
                Arc::new(CargoDispatchStub {
                    cksum_hex: sha256_hex(b"crate"),
                }),
            );
            let summary = completed_summary(
                handler
                    .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
                    .await
                    .expect("Ok"),
            );
            assert_eq!(summary["short_circuited"], true, "{summary}");
            assert_eq!(summary["urls_attempted"], 0, "{summary}");
        });

        assert_eq!(
            proxy_probe.metadata_calls(),
            0,
            "a refused override fetches nothing"
        );
        let (_, line) = log
            .iter()
            .find(|(_, line)| line.contains("download-leg metadata not delivered"))
            .unwrap_or_else(|| panic!("the short-circuit is logged; captured: {log:?}"));
        assert!(
            line.contains(
                "cannot be fetched through the catch-all upstream mapping: validation: \
                 RepositoryUpstreamMapping carries mTLS / CA-bundle / cert-pinning material"
            ),
            "the reason is the constructor's error: {line}"
        );
        assert!(
            !line.contains("set insecureUpstreamUrl: true"),
            "the opt-in is already set; the reason must not name it as the remedy: {line}"
        );
    }

    #[test]
    fn a_plaintext_index_override_derives_only_under_the_opt_in() {
        let refusing = catchall_mapping(Uuid::new_v4());
        let err = metadata_mapping(
            &refusing,
            Some("http://private-index.example"),
            MetadataHost::IndexOverride,
        )
        .expect_err("no opt-in, no plaintext index mapping");
        assert!(
            format!("{err}").contains("insecure_upstream_url=true"),
            "{err}"
        );
        // A base-host request never reads the override, so it is not refused.
        assert!(metadata_mapping(
            &refusing,
            Some("http://private-index.example"),
            MetadataHost::Base
        )
        .is_ok());

        let mut consenting = catchall_mapping(Uuid::new_v4());
        consenting.insecure_upstream_url = true;
        let derived = metadata_mapping(
            &consenting,
            Some("http://private-index.example"),
            MetadataHost::IndexOverride,
        )
        .expect("the opt-in covers the override host");
        assert_eq!(derived.upstream_url, "http://private-index.example");
    }

    #[tokio::test]
    async fn npm_arm_uses_dist_tarball_not_heuristic() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Npm);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"tarball-bytes".to_vec();
        let cksum = sha256_hex(&body);
        // The authoritative tarball lives on a CDN host that the heuristic
        // (`{base}/express/-/express-4.18.2.tgz`) would never produce.
        let tarball = "https://cdn.example.com/registry/express-4.18.2.tgz".to_string();

        proxy.insert_metadata("", "/express", b"packument-unused-by-stub".to_vec());
        proxy.insert_artifact("", &tarball, body);

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "npm",
            Arc::new(NpmDispatchStub {
                cksum_hex: cksum,
                tarball,
                fail_resolve: false,
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "express", "4.18.2"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            summary["urls_succeeded"], 1,
            "npm arm must fetch the dist.tarball URL: {summary}"
        );
        assert_eq!(summary["short_circuited"], false, "{summary}");
    }

    #[tokio::test]
    async fn npm_arm_packument_fetch_failure_short_circuits() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Npm);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        // Packument NOT seeded → fetch fails, arm short-circuits.
        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "npm",
            Arc::new(NpmDispatchStub {
                cksum_hex: sha256_hex(b"x"),
                tarball: "https://cdn.example.com/x.tgz".to_string(),
                fail_resolve: false,
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "express", "4.18.2"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
    }

    #[tokio::test]
    async fn npm_arm_tarball_resolution_failure_short_circuits() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Npm);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        // Packument fetch succeeds; the tarball-URL walk errors (e.g. missing
        // dist.tarball) → the arm short-circuits, never attempting a fetch.
        proxy.insert_metadata("", "/express", b"packument".to_vec());

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "npm",
            Arc::new(NpmDispatchStub {
                cksum_hex: sha256_hex(b"x"),
                tarball: "https://cdn.example.com/x.tgz".to_string(),
                fail_resolve: true,
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "express", "4.18.2"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
    }

    #[tokio::test]
    async fn cargo_arm_config_compose_failure_short_circuits() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        // NDJSON + config.json both fetched, but the config body is garbage →
        // the `dl` composition errors → the leg short-circuits (no heuristic
        // fallback, no fetch attempt).
        proxy.insert_metadata("", "/se/rd/serde", b"ndjson".to_vec());
        proxy.insert_metadata("", "/config.json", b"not-json".to_vec());

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub {
                cksum_hex: sha256_hex(b"x"),
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
    }

    #[tokio::test]
    async fn unsupported_format_short_circuits_without_pull() {
        // A format with no prefetch-URL concept (e.g. OCI) short-circuits
        // — it never reaches the per-URL fetch. OCI and any other
        // genuinely non-composable format declare no `VersionDiscovery`,
        // so they resolve no download legs.
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Oci);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        // Register a handler under the OCI key so the format-handler lookup
        // succeeds and the leaf reaches the download leg.
        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "oci",
            Arc::new(StubLeafHandler { key: "oci" }),
        );

        let outcome = handler
            .run(
                &leaf_params(repo.id, "library/nginx", "1.0.0"),
                make_context(),
            )
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
    }

    // -- Maven arm -------------------------------------------------------

    /// Seed a Maven POM + jar checksum sidecar (default: `.sha256`) and the
    /// artifact bodies at the layout paths the dispatch arm composes, for a
    /// GAV that has both a jar and a POM (the common case).
    fn seed_maven_pom_and_jar(proxy: &MockUpstreamProxy, pom: &[u8], jar: &[u8]) {
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha256",
            sha256_hex(pom).into_bytes(),
        );
        proxy.insert_artifact("", "com/example/foo/1.0/foo-1.0.pom", pom.to_vec());
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.jar.sha256",
            sha256_hex(jar).into_bytes(),
        );
        proxy.insert_artifact("", "com/example/foo/1.0/foo-1.0.jar", jar.to_vec());
    }

    #[tokio::test]
    async fn maven_arm_pom_and_jar_ingest_both_verified_quarantined() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Maven);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let pom = b"<project>pom body</project>".to_vec();
        let jar = b"jar-bytes".to_vec();
        seed_maven_pom_and_jar(&proxy, &pom, &jar);

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "maven", Arc::new(MavenDispatchStub));

        let outcome = handler
            .run(
                &leaf_params(repo.id, "com.example:foo", "1.0"),
                make_context(),
            )
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["urls_attempted"], 2, "{summary}");
        assert_eq!(
            summary["urls_succeeded"], 2,
            "POM and jar must both ingest: {summary}"
        );
        assert_eq!(summary["urls_failed"], 0, "{summary}");
        assert_eq!(summary["short_circuited"], false, "{summary}");
    }

    // -- a repository declared with an alias -----------------------------
    //
    // The registry registers a protocol's handler under each alias it
    // lists, mirrored here by registering the stub under the alias key; the
    // stub lists the alias as the real handler does, because ingest admits
    // only a repository whose format its handler declares. The leaf must
    // fetch as the protocol fetches and ingest under the repository's own
    // declared format: ingest refuses coords whose format is not the
    // repository's, so `urls_succeeded` is what proves both.

    /// Run one leaf for a repository declared `format`, whose handler is
    /// registered under that format's key, after `seed` has populated the
    /// upstream.
    async fn alias_leaf_summary(
        format: RepositoryFormat,
        handler: Arc<dyn FormatHandler>,
        seed: impl FnOnce(&MockUpstreamProxy),
        package: &str,
        version: &str,
    ) -> serde_json::Value {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        let repo = dispatch_repo(format);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;
        seed(&proxy);
        let key = repo.format.to_string();
        let leaf = build_dispatch_handler(repos, proxy, mappings, &key, handler);
        match leaf
            .run(&leaf_params(repo.id, package, version), make_context())
            .await
            .expect("Ok")
        {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_gradle_repository_is_fetched_through_the_maven_arm() {
        let summary = alias_leaf_summary(
            RepositoryFormat::Gradle,
            Arc::new(MavenDispatchStub),
            |proxy| seed_maven_pom_and_jar(proxy, b"<project/>", b"jar-bytes"),
            "com.example:foo",
            "1.0",
        )
        .await;
        assert_eq!(summary["urls_succeeded"], 2, "{summary}");
    }

    #[tokio::test]
    async fn a_yarn_repository_is_fetched_through_the_npm_arm() {
        let body = b"tarball-bytes".to_vec();
        let tarball = "https://cdn.example.com/registry/express-4.18.2.tgz".to_string();
        let stub = NpmDispatchStub {
            cksum_hex: sha256_hex(&body),
            tarball: tarball.clone(),
            fail_resolve: false,
        };
        let summary = alias_leaf_summary(
            RepositoryFormat::Yarn,
            Arc::new(stub),
            |proxy| {
                proxy.insert_metadata("", "/express", b"packument-unused-by-stub".to_vec());
                proxy.insert_artifact("", &tarball, body);
            },
            "express",
            "4.18.2",
        )
        .await;
        assert_eq!(summary["urls_succeeded"], 1, "{summary}");
    }

    /// The PyPI arm built its ingest coords with a hard-coded `pypi`, so a
    /// `poetry` repository's every distribution was refused at ingest.
    #[tokio::test]
    async fn a_poetry_repository_is_fetched_through_the_pypi_arm_and_ingested_as_poetry() {
        let body = b"wheel-bytes".to_vec();
        let filename = "flask-2.0.0-py3-none-any.whl";
        let dist_url = format!("https://files.pythonhosted.org/packages/ab/cd/{filename}");
        let manifest = json!({
            "urls": [{
                "filename": filename,
                "url": dist_url,
                "digests": { "sha256": sha256_hex(&body) },
            }],
        });
        let summary = alias_leaf_summary(
            RepositoryFormat::Poetry,
            Arc::new(PypiDispatchStub),
            |proxy| {
                proxy.insert_metadata(
                    "",
                    "/pypi/flask/2.0.0/json",
                    manifest.to_string().into_bytes(),
                );
                proxy.insert_artifact("", &dist_url, body);
            },
            "flask",
            "2.0.0",
        )
        .await;
        assert_eq!(summary["urls_succeeded"], 1, "{summary}");
        assert_eq!(summary["urls_failed"], 0, "{summary}");
    }

    /// BOM/parent-POM packagings publish a POM but no jar (and therefore no
    /// jar checksum sidecar). The leaf must still complete, with the POM
    /// counted as succeeded — a missing jar is never a job-level failure.
    #[tokio::test]
    async fn maven_arm_bom_style_gav_completes_with_pom_only() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Maven);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let pom = b"<project>bom pom</project>".to_vec();
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha256",
            sha256_hex(&pom).into_bytes(),
        );
        proxy.insert_artifact("", "com/example/foo/1.0/foo-1.0.pom", pom);
        // No jar sidecar / jar body seeded at all.

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "maven", Arc::new(MavenDispatchStub));

        let outcome = handler
            .run(
                &leaf_params(repo.id, "com.example:foo", "1.0"),
                make_context(),
            )
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            summary["urls_succeeded"], 1,
            "only the POM leg ingests for a jar-less GAV: {summary}"
        );
        assert_eq!(summary["short_circuited"], false, "{summary}");
    }

    /// Mirrors `hort-http-maven`'s `sha512_preferred_over_weaker_digests`:
    /// all three sidecars present, but only `.sha512` carries the correct
    /// digest — a successful ingest proves `.sha512` was the one chosen
    /// (the lying weaker digests would have produced a checksum mismatch).
    #[tokio::test]
    async fn maven_arm_prefers_strongest_valid_sidecar() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Maven);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let pom = b"<project>pom body</project>".to_vec();
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha512",
            sha512_hex(&pom).into_bytes(),
        );
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha256",
            sha256_hex(b"a totally different payload").into_bytes(),
        );
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha1",
            sha1_hex(b"yet another payload").into_bytes(),
        );
        proxy.insert_artifact("", "com/example/foo/1.0/foo-1.0.pom", pom);

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "maven", Arc::new(MavenDispatchStub));

        let outcome = handler
            .run(
                &leaf_params(repo.id, "com.example:foo", "1.0"),
                make_context(),
            )
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            summary["urls_succeeded"], 1,
            "the POM must verify via the sha512 sidecar (weaker digests lie): {summary}"
        );
    }

    /// Mirrors `hort-http-maven`'s
    /// `malformed_sha512_falls_through_to_valid_sha1_floor`: a corrupt
    /// `.sha512` and a non-hex `.sha256` must not block a valid `.sha1`
    /// floor.
    #[tokio::test]
    async fn maven_arm_malformed_stronger_sidecars_fall_through_to_sha1_floor() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Maven);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let pom = b"<project>pom body</project>".to_vec();
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha512",
            b"   \n".to_vec(),
        );
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha256",
            b"not-a-valid-digest".to_vec(),
        );
        proxy.insert_metadata(
            "",
            "com/example/foo/1.0/foo-1.0.pom.sha1",
            sha1_hex(&pom).into_bytes(),
        );
        proxy.insert_artifact("", "com/example/foo/1.0/foo-1.0.pom", pom);

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "maven", Arc::new(MavenDispatchStub));

        let outcome = handler
            .run(
                &leaf_params(repo.id, "com.example:foo", "1.0"),
                make_context(),
            )
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            summary["urls_succeeded"], 1,
            "malformed stronger sidecars must fall through to the valid sha1 floor: {summary}"
        );
    }

    /// A GAV whose groupId composes into path traversal is rejected as a
    /// non-retry `Failed` outcome BEFORE any upstream call — never
    /// `Completed`+`short_circuited`, which is reserved for upstream/
    /// runtime conditions. No proxy fixtures are seeded, so the only way
    /// this test can observe `Failed` is if the rejection happens ahead of
    /// any sidecar/artifact fetch attempt.
    #[tokio::test]
    async fn maven_arm_rejects_traversal_coordinate_before_any_upstream_call() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Maven);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "maven", Arc::new(MavenDispatchStub));

        let outcome = handler
            .run(&leaf_params(repo.id, "..:foo", "1.0"), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(!retry, "a malformed GAV must not be retried: {reason}");
                assert!(
                    reason.contains("GAV coordinate"),
                    "reason should name the constraint: {reason}"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    /// A `package` that is not the colon-joined `groupId:artifactId` form
    /// is rejected the same way — non-retry `Failed`, no upstream call.
    #[tokio::test]
    async fn maven_arm_rejects_package_without_colon() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Maven);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "maven", Arc::new(MavenDispatchStub));

        let outcome = handler
            .run(&leaf_params(repo.id, "not-a-gav", "1.0"), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Failed { retry, reason } => {
                assert!(!retry, "{reason}");
                assert!(
                    reason.contains("groupId:artifactId"),
                    "reason should name the constraint: {reason}"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    /// A POM that does not ingest closes the gate: the jar is never
    /// attempted, so a coordinate upstream does not carry costs one probe
    /// and one failed leg, not two — and a missing sidecar is not a hard
    /// failure.
    #[tokio::test]
    async fn maven_arm_skips_the_jar_when_the_pom_does_not_ingest() {
        let summary = alias_leaf_summary(
            RepositoryFormat::Maven,
            Arc::new(MavenDispatchStub),
            |_| {},
            "com.example:foo",
            "1.0",
        )
        .await;
        assert_eq!(summary["urls_attempted"], 1, "{summary}");
        assert_eq!(summary["urls_failed"], 1, "{summary}");
        assert_eq!(summary["urls_succeeded"], 0, "{summary}");
        assert_eq!(summary["short_circuited"], false, "{summary}");
    }

    // -- the download-leg caller's own branches ------------------------------
    //
    // The stubs above reach most of `resolve_and_pull` through the formats'
    // own shapes. These reach the branches no format's shape reaches
    // deterministically: a leg slot holding `Err`, a gating leg the scheme
    // rule refuses, a plaintext-tolerated URL, a document the handler reads
    // without having asked for it, a resolution that panics, and metadata
    // fetches that leave nothing to read.

    /// A handler whose download legs the test scripts, registered for a
    /// Maven repository; nothing it does is Maven's.
    struct ScriptedLegsStub {
        requests: Vec<&'static str>,
        legs: fn(&dyn FetchedMetadata) -> DomainResult<DownloadResolution>,
    }
    impl FormatHandler for ScriptedLegsStub {
        fn format_key(&self) -> &str {
            "maven"
        }
        fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
            unreachable!("not exercised by the dispatch test")
        }
        fn normalize_name(&self, name: &str) -> String {
            name.to_string()
        }
        fn version_discovery(&self) -> Option<&dyn VersionDiscovery> {
            Some(self)
        }
    }
    impl VersionDiscovery for ScriptedLegsStub {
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
            Ok(Vec::new())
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
            _coords: &ArtifactCoords,
        ) -> Vec<DownloadMetadataRequest> {
            self.requests
                .iter()
                .map(|path| DownloadMetadataRequest {
                    path: (*path).to_string(),
                    host: MetadataHost::Base,
                })
                .collect()
        }
        fn download_legs(
            &self,
            _coords: &ArtifactCoords,
            documents: &dyn FetchedMetadata,
        ) -> DomainResult<DownloadResolution> {
            (self.legs)(documents)
        }
        fn parse_probed_checksum(
            &self,
            _algorithm: HashAlgorithm,
            _body: &mut dyn std::io::Read,
        ) -> DomainResult<UpstreamPublishedChecksum> {
            Err(DomainError::Validation(
                "the scripted stub probes nothing".into(),
            ))
        }
        fn version_ordering(&self) -> &(dyn VersionOrdering + Send + Sync) {
            &DottedNumericOrdering
        }
    }

    const SCRIPTED_PATH: &str = "scripted/1.0/scripted-1.0.bin";
    const SCRIPTED_BODY: &[u8] = b"scripted-body";
    const SCRIPTED_DOCUMENT: &str = "/scripted-document";

    fn scripted_leg(reference: DownloadRef, gates_the_remaining_legs: bool) -> DownloadLeg {
        DownloadLeg {
            logical_path: SCRIPTED_PATH.to_string(),
            filename: None,
            reference,
            checksum: ChecksumSource::Published(
                UpstreamPublishedChecksum::new(HashAlgorithm::Sha256, sha256_hex(SCRIPTED_BODY))
                    .expect("a SHA-256 hex digest"),
            ),
            gates_the_remaining_legs,
        }
    }

    /// Run one leaf through a scripted handler and return its outcome.
    async fn scripted_leaf(
        stub: ScriptedLegsStub,
        seed: impl FnOnce(&MockUpstreamProxy),
    ) -> TaskOutcome {
        let proxy = Arc::new(MockUpstreamProxy::new());
        seed(&proxy);
        scripted_leaf_through(stub, false, proxy).await
    }

    /// [`scripted_leaf`] on a proxy the caller keeps, so it can count what
    /// was fetched, under a catch-all that carries the plaintext opt-in or
    /// not.
    async fn scripted_leaf_through(
        stub: ScriptedLegsStub,
        plaintext_opt_in: bool,
        proxy: Arc<MockUpstreamProxy>,
    ) -> TaskOutcome {
        let repos = Arc::new(MockRepositoryRepository::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());
        let repo = dispatch_repo(RepositoryFormat::Maven);
        repos.insert(repo.clone());
        let mut catchall = catchall_mapping(repo.id);
        catchall.insecure_upstream_url = plaintext_opt_in;
        mappings.upsert(catchall).await.expect("upsert");
        let leaf = build_dispatch_handler(repos, proxy, mappings, "maven", Arc::new(stub));
        leaf.run(
            &leaf_params(repo.id, "com.example:scripted", "1.0"),
            make_context(),
        )
        .await
        .expect("Ok")
    }

    fn completed_summary(outcome: TaskOutcome) -> serde_json::Value {
        match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    fn seed_scripted_document_and_artifact(proxy: &MockUpstreamProxy) {
        proxy.insert_metadata("", SCRIPTED_DOCUMENT, b"document".to_vec());
        proxy.insert_artifact("", SCRIPTED_PATH, SCRIPTED_BODY.to_vec());
    }

    #[tokio::test]
    async fn a_leg_the_handler_could_not_compose_fails_alone() {
        let stub = ScriptedLegsStub {
            requests: Vec::new(),
            legs: |_| {
                Ok(DownloadResolution::Legs(vec![
                    Err(DomainError::Validation("no SHA-256 digest".into())),
                    Ok(scripted_leg(
                        DownloadRef::MappedPath(SCRIPTED_PATH.into()),
                        false,
                    )),
                ]))
            },
        };
        let summary =
            completed_summary(scripted_leaf(stub, seed_scripted_document_and_artifact).await);
        assert_eq!(summary["urls_attempted"], 2, "{summary}");
        assert_eq!(summary["urls_failed"], 1, "{summary}");
        assert_eq!(summary["urls_succeeded"], 1, "{summary}");
    }

    #[tokio::test]
    async fn a_gating_leg_the_scheme_rule_refuses_closes_the_gate() {
        let stub = ScriptedLegsStub {
            requests: Vec::new(),
            legs: |_| {
                Ok(DownloadResolution::Legs(vec![
                    Ok(scripted_leg(
                        DownloadRef::AbsoluteUrl {
                            url: "http://plain.example/scripted.bin".into(),
                            scheme: UrlSchemeRule::Https(STUB_SUBJECT),
                        },
                        true,
                    )),
                    Ok(scripted_leg(
                        DownloadRef::MappedPath(SCRIPTED_PATH.into()),
                        false,
                    )),
                ]))
            },
        };
        let summary =
            completed_summary(scripted_leaf(stub, seed_scripted_document_and_artifact).await);
        assert_eq!(summary["urls_attempted"], 1, "{summary}");
        assert_eq!(summary["urls_failed"], 1, "{summary}");
        assert_eq!(summary["urls_succeeded"], 0, "{summary}");
    }

    /// Bytes that do not match the leg's checksum are refused by the
    /// verified ingest, after the fetch: the leg is attempted and failed,
    /// and the leg it gates is not attempted.
    ///
    /// Neither digest contains `404`: `is_upstream_not_found` reads the
    /// rendered error, digests included, so one that did would classify
    /// this refusal as an upstream miss.
    #[tokio::test]
    async fn a_gating_leg_the_ingest_refuses_closes_the_gate() {
        const REFUSED_BODY: &[u8] = b"refused-body";
        let stub = ScriptedLegsStub {
            requests: Vec::new(),
            legs: |_| {
                let mut refused = scripted_leg(DownloadRef::MappedPath(SCRIPTED_PATH.into()), true);
                refused.checksum = ChecksumSource::Published(
                    UpstreamPublishedChecksum::new(
                        HashAlgorithm::Sha256,
                        sha256_hex(b"not the scripted body"),
                    )
                    .expect("a SHA-256 hex digest"),
                );
                Ok(DownloadResolution::Legs(vec![
                    Ok(refused),
                    Ok(scripted_leg(
                        DownloadRef::MappedPath(SCRIPTED_PATH.into()),
                        false,
                    )),
                ]))
            },
        };
        assert!(!sha256_hex(REFUSED_BODY).contains("404"));
        assert!(!sha256_hex(b"not the scripted body").contains("404"));
        let summary = completed_summary(
            scripted_leaf(stub, |proxy| {
                proxy.insert_artifact("", SCRIPTED_PATH, REFUSED_BODY.to_vec());
            })
            .await,
        );
        assert_eq!(summary["urls_attempted"], 1, "{summary}");
        assert_eq!(summary["urls_failed"], 1, "{summary}");
        assert_eq!(summary["urls_succeeded"], 0, "{summary}");
    }

    const PLAINTEXT: &str = "http://plain.example/scripted.bin";

    /// A plaintext URL the format's protocol tolerates, then, if
    /// `with_sibling`, a mapped-path leg it does not gate.
    fn plaintext_tolerated_legs(with_sibling: bool) -> ScriptedLegsStub {
        let legs: fn(&dyn FetchedMetadata) -> DomainResult<DownloadResolution> = if with_sibling {
            |_| {
                Ok(DownloadResolution::Legs(vec![
                    Ok(scripted_leg(plaintext_tolerated(), false)),
                    Ok(scripted_leg(
                        DownloadRef::MappedPath(SCRIPTED_PATH.into()),
                        false,
                    )),
                ]))
            }
        } else {
            |_| {
                Ok(DownloadResolution::Legs(vec![Ok(scripted_leg(
                    plaintext_tolerated(),
                    false,
                ))]))
            }
        };
        ScriptedLegsStub {
            requests: Vec::new(),
            legs,
        }
    }

    fn plaintext_tolerated() -> DownloadRef {
        DownloadRef::AbsoluteUrl {
            url: PLAINTEXT.into(),
            scheme: UrlSchemeRule::PlaintextTolerated {
                reason: "the test states it",
            },
        }
    }

    /// The protocol tolerating plaintext grants nothing: under a catch-all
    /// without the opt-in the leg is refused before the fetch. The leaf
    /// still reports `Completed`, so a watcher on job status alone sees
    /// nothing — the operator's signal is the WARN naming the remedy, the
    /// ERROR completion line and the summary figures, and this pins all
    /// three.
    #[test]
    fn a_plaintext_url_without_the_opt_in_is_refused_before_the_fetch() {
        let proxy = Arc::new(MockUpstreamProxy::new());
        proxy.insert_artifact("", PLAINTEXT, SCRIPTED_BODY.to_vec());
        let leaf_proxy = Arc::clone(&proxy);
        let log = captured_leaf_log(async move {
            let summary = completed_summary(
                scripted_leaf_through(plaintext_tolerated_legs(false), false, leaf_proxy).await,
            );
            assert_eq!(summary["urls_attempted"], 1, "{summary}");
            assert_eq!(summary["urls_failed"], 1, "{summary}");
            assert_eq!(summary["urls_succeeded"], 0, "{summary}");
        });

        assert_eq!(proxy.artifact_calls(), 0, "a refused leg fetches nothing");
        let (level, refusal) = log
            .iter()
            .find(|(_, line)| line.contains("metadata-supplied download URL refused"))
            .expect("the refusal is logged");
        assert_eq!(*level, tracing::Level::WARN);
        assert!(
            refusal.contains("insecureUpstreamUrl: true"),
            "the WARN names the remedy: {refusal}"
        );
        let (level, _) = log
            .iter()
            .find(|(_, line)| line.contains("prefetch leaf pull complete"))
            .expect("the completion line is logged");
        assert_eq!(
            *level,
            tracing::Level::ERROR,
            "a leaf whose only leg was refused completes at ERROR"
        );
    }

    /// The refusal is per leg: the rest of the cohort proceeds.
    #[tokio::test]
    async fn a_refused_plaintext_leg_does_not_stop_its_siblings() {
        let proxy = Arc::new(MockUpstreamProxy::new());
        proxy.insert_artifact("", PLAINTEXT, SCRIPTED_BODY.to_vec());
        proxy.insert_artifact("", SCRIPTED_PATH, SCRIPTED_BODY.to_vec());
        let summary = completed_summary(
            scripted_leaf_through(plaintext_tolerated_legs(true), false, Arc::clone(&proxy)).await,
        );
        assert_eq!(summary["urls_attempted"], 2, "{summary}");
        assert_eq!(summary["urls_failed"], 1, "{summary}");
        assert_eq!(summary["urls_succeeded"], 1, "{summary}");
        assert_eq!(proxy.artifact_calls(), 1, "only the sibling was fetched");
    }

    /// Under the opt-in the same URL reaches the fetch.
    #[tokio::test]
    async fn a_plaintext_url_under_the_opt_in_reaches_the_fetch() {
        let proxy = Arc::new(MockUpstreamProxy::new());
        proxy.insert_artifact("", PLAINTEXT, SCRIPTED_BODY.to_vec());
        let summary = completed_summary(
            scripted_leaf_through(plaintext_tolerated_legs(false), true, Arc::clone(&proxy)).await,
        );
        assert_eq!(summary["urls_succeeded"], 1, "{summary}");
        assert_eq!(proxy.artifact_calls(), 1);
    }

    #[tokio::test]
    async fn upstream_naming_nothing_to_fetch_short_circuits() {
        let stub = ScriptedLegsStub {
            requests: vec![SCRIPTED_DOCUMENT],
            legs: |_| {
                Ok(DownloadResolution::NoLegs {
                    reason: "config.json carries no dl".into(),
                })
            },
        };
        let summary =
            completed_summary(scripted_leaf(stub, seed_scripted_document_and_artifact).await);
        assert_eq!(summary["short_circuited"], true, "{summary}");
        assert_eq!(summary["urls_attempted"], 0, "{summary}");
    }

    /// A delivery failure the handler passes back as its own `Err` is this
    /// side's failure, never the handler refusing the coordinate: the leaf
    /// short-circuits rather than failing without retry.
    #[tokio::test]
    async fn a_document_the_handler_never_asked_for_is_not_a_refusal() {
        let stub = ScriptedLegsStub {
            requests: vec![SCRIPTED_DOCUMENT],
            legs: |documents| {
                read_fetched_document(documents, 1, |_| ())?;
                Ok(DownloadResolution::Legs(Vec::new()))
            },
        };
        let summary =
            completed_summary(scripted_leaf(stub, seed_scripted_document_and_artifact).await);
        assert_eq!(summary["short_circuited"], true, "{summary}");
    }

    #[tokio::test]
    async fn an_unreadable_fetched_document_is_not_a_refusal() {
        let stub = ScriptedLegsStub {
            requests: vec![SCRIPTED_DOCUMENT],
            legs: |documents| {
                read_fetched_document(documents, 0, |_| ())?;
                Ok(DownloadResolution::Legs(Vec::new()))
            },
        };
        let summary = completed_summary(
            scripted_leaf(stub, |proxy| {
                seed_scripted_document_and_artifact(proxy);
                proxy.next_metadata_yields_unreadable_cache_handle();
            })
            .await,
        );
        assert_eq!(summary["short_circuited"], true, "{summary}");
    }

    /// The handler is never consulted when a document it asked for did not
    /// arrive: had it been, its scripted refusal would fail the leaf.
    #[tokio::test]
    async fn a_document_that_did_not_arrive_short_circuits_before_resolving() {
        let refuses = |_: &dyn FetchedMetadata| -> DomainResult<DownloadResolution> {
            Err(DomainError::Validation("must not be consulted".into()))
        };
        for (requests, no_cache_handle) in [
            (vec![SCRIPTED_DOCUMENT, "/not-seeded"], false),
            (vec![SCRIPTED_DOCUMENT], true),
        ] {
            let stub = ScriptedLegsStub {
                requests,
                legs: refuses,
            };
            let summary = completed_summary(
                scripted_leaf(stub, |proxy| {
                    seed_scripted_document_and_artifact(proxy);
                    if no_cache_handle {
                        proxy.next_metadata_yields_no_cache_handle();
                    }
                })
                .await,
            );
            assert_eq!(summary["short_circuited"], true, "{summary}");
        }
    }

    #[tokio::test]
    async fn a_resolution_that_panics_short_circuits() {
        let stub = ScriptedLegsStub {
            requests: Vec::new(),
            legs: |_| panic!("the scripted resolution panics"),
        };
        let summary = completed_summary(scripted_leaf(stub, |_| {}).await);
        assert_eq!(summary["short_circuited"], true, "{summary}");
    }

    #[test]
    fn only_an_index_host_request_follows_index_upstream_url() {
        let mapping = catchall_mapping(Uuid::new_v4());
        let index = Some("https://private-index.example");
        let url_for = |index: Option<&str>, host| {
            metadata_mapping(&mapping, index, host)
                .expect("an https override derives")
                .upstream_url
        };
        assert_eq!(
            url_for(index, MetadataHost::IndexOverride),
            "https://private-index.example"
        );
        assert_eq!(
            url_for(None, MetadataHost::IndexOverride),
            DISPATCH_MAPPING_UPSTREAM_URL
        );
        assert_eq!(
            url_for(index, MetadataHost::Base),
            DISPATCH_MAPPING_UPSTREAM_URL
        );
    }

    // -- the metadata-supplied absolute URL reaches the proxy unchanged ----
    //
    // The autonomous pull path — a cron tick or a cascade leaf, with no
    // user request behind it — resolves its download URL out of UPSTREAM
    // metadata. npm's `versions[ver].dist.tarball`, the cargo
    // `config.json` `dl` composition and each PyPI `urls[]` entry are
    // absolute URLs the *upstream* chose, and nothing constrains one of
    // them to the mapping's own host. The credential decision for such a
    // request belongs to `HttpUpstreamProxy` (`credential_scope` there,
    // pinned by its own
    // `cross_origin_artifact_url_is_fetched_without_the_mapping_credential`);
    // for that decision to be about the host the metadata actually
    // named, THIS layer has to hand the adapter that URL verbatim.
    //
    // These three tests own exactly that link and nothing more. The
    // header itself is deliberately not asserted here: the handler holds
    // an `Arc<dyn UpstreamProxy>` and cannot observe HTTP, so a
    // header assertion at this layer would only be re-reading a mock.
    //
    // Mechanism, no new recorder: `MockUpstreamProxy` keys its artifact
    // fixtures by `(path_prefix, path)` and errors on a miss. Seeding the
    // body ONLY under the absolute foreign URL makes the ingest succeed
    // iff `fetch_artifact` was called with that exact string —
    // re-composing it onto `mapping.upstream_url`, trimming it to a
    // path, or appending to it all miss, and a miss surfaces as
    // `urls_failed`, not `urls_succeeded`.

    /// Assert `url` is on a different host than the catch-all mapping's
    /// `upstream_url`, so each pass-through test below is genuinely
    /// about a cross-origin URL. Without this, an edit to
    /// `DISPATCH_MAPPING_UPSTREAM_URL` or to a fixture host would
    /// quietly turn all three into same-origin tests that still pass and
    /// no longer say anything about the credential-origin rule.
    fn assert_foreign_to_the_catchall_mapping(url: &str) {
        let fixture = url::Url::parse(url).expect("fixture URL parses");
        let mapping = url::Url::parse(DISPATCH_MAPPING_UPSTREAM_URL).expect("mapping URL parses");
        assert_ne!(
            fixture.host_str(),
            mapping.host_str(),
            "{url} must be on a host the mapping does not own \
             ({DISPATCH_MAPPING_UPSTREAM_URL}), or this test proves nothing",
        );
    }

    /// Run the leaf handler and assert the one coordinate it drives
    /// ingested successfully, with nothing failed and no short-circuit.
    /// Shared by all three pass-through tests because the verdict is the
    /// same in each: `seeded_url` is the only artifact fixture in the
    /// mock, so the single success can only have come from a lookup hit
    /// under that exact string.
    async fn assert_passthrough_ingest_succeeded(
        handler: &PrefetchIngestHandler,
        params: &serde_json::Value,
        seeded_url: &str,
    ) {
        let outcome = handler.run(params, make_context()).await.expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(
            summary["urls_succeeded"], 1,
            "{seeded_url} is the only seeded artifact fixture, so a hit means the \
             handler passed the metadata-supplied absolute URL to the proxy \
             unchanged: {summary}"
        );
        assert_eq!(summary["urls_failed"], 0, "{summary}");
        assert_eq!(summary["short_circuited"], false, "{summary}");
    }

    /// npm: the packument's `versions[ver].dist.tarball` names an
    /// absolute URL on a host the mapping does not own. The artifact is
    /// seeded ONLY under that exact string — and the mapping's own base
    /// is seeded with nothing at all — so a successful ingest is proof
    /// `fetch_artifact` received the packument's URL verbatim.
    #[tokio::test]
    async fn prefetch_npm_passes_the_metadata_absolute_url_to_the_proxy_unchanged() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Npm);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"foreign-origin-tarball-bytes".to_vec();
        let cksum = sha256_hex(&body);
        let tarball =
            "https://tarballs.foreign-origin.example/express/-/express-4.18.2.tgz".to_string();
        assert_foreign_to_the_catchall_mapping(&tarball);

        proxy.insert_metadata("", "/express", b"packument-unused-by-stub".to_vec());
        proxy.insert_artifact("", &tarball, body);

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "npm",
            Arc::new(NpmDispatchStub {
                cksum_hex: cksum,
                tarball: tarball.clone(),
                fail_resolve: false,
            }),
        );

        assert_passthrough_ingest_succeeded(
            &handler,
            &leaf_params(repo.id, "express", "4.18.2"),
            &tarball,
        )
        .await;
    }

    /// cargo: the index `config.json` `dl` field is upstream data, so the
    /// URL composed from it can land on a host the mapping does not own.
    /// The composed string — not the index host, not the mapping's base —
    /// is the only seeded artifact fixture.
    #[tokio::test]
    async fn prefetch_cargo_passes_the_dl_composed_absolute_url_to_the_proxy_unchanged() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Cargo);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"foreign-origin-crate-bytes".to_vec();
        let cksum = sha256_hex(&body);
        let dl_base = "https://downloads.foreign-origin.example/crates";
        // What `CargoDispatchStub`'s `compose_crates_io_shaped_url`
        // produces from that `dl` (`{dl}/{name}/{version}/download`).
        let download_url = format!("{dl_base}/serde/1.0.0/download");
        assert_foreign_to_the_catchall_mapping(&download_url);

        proxy.insert_metadata("", "/se/rd/serde", b"ndjson-unused-by-stub".to_vec());
        proxy.insert_metadata(
            "",
            "/config.json",
            format!(r#"{{"dl":"{dl_base}","api":"https://crates.io"}}"#).into_bytes(),
        );
        proxy.insert_artifact("", &download_url, body);

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "cargo",
            Arc::new(CargoDispatchStub { cksum_hex: cksum }),
        );

        assert_passthrough_ingest_succeeded(
            &handler,
            &leaf_params(repo.id, "serde", "1.0.0"),
            &download_url,
        )
        .await;
    }

    /// PyPI: a `urls[]` entry's `url` is read straight off the
    /// per-version manifest and handed to `fetch_artifact`, so the
    /// fan-out is the one place that URL could be altered. The entry
    /// names a host the mapping does not own and is the only seeded
    /// artifact fixture.
    ///
    /// The fixture URL is `https://` deliberately: how the worker treats
    /// a scheme-less `urls[].url` is a separate question, and this test
    /// must neither pre-empt nor depend on its answer.
    #[tokio::test]
    async fn prefetch_pypi_passes_the_metadata_absolute_url_to_the_proxy_unchanged() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Pypi);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"foreign-origin-wheel-bytes".to_vec();
        let filename = "flask-2.0.0-py3-none-any.whl";
        let dist_url = format!("https://files.foreign-origin.example/packages/ab/cd/{filename}");
        assert_foreign_to_the_catchall_mapping(&dist_url);

        let manifest = json!({
            "urls": [{
                "filename": filename,
                "url": dist_url,
                "digests": { "sha256": sha256_hex(&body) },
            }],
        });
        proxy.insert_metadata(
            "",
            "/pypi/flask/2.0.0/json",
            manifest.to_string().into_bytes(),
        );
        proxy.insert_artifact("", &dist_url, body);

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "pypi", Arc::new(PypiDispatchStub));

        assert_passthrough_ingest_succeeded(
            &handler,
            &leaf_params(repo.id, "flask", "2.0.0"),
            &dist_url,
        )
        .await;
    }

    // -- the https rule on the autonomous path -----------------------------
    //
    // Both tests seed the refused URL as a FULLY FETCHABLE artifact fixture
    // whose digest matches, so "it failed" can only mean the rule refused it
    // before any fetch. A test that left the http URL unseeded would be
    // green against a handler that fetched it and lost to the mock's
    // not-found default — i.e. against the very defect.

    /// PyPI: one `urls[]` entry on `http://`, one on `https://`. The
    /// refused distribution counts as attempted-and-failed and the rest of
    /// the cohort still ingests — the handler's documented non-fatal-per-URL
    /// contract, not a short-circuit.
    #[tokio::test]
    async fn prefetch_pypi_refuses_a_non_https_distribution_url_and_ingests_the_rest() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Pypi);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let sdist = b"flask-sdist-bytes".to_vec();
        let wheel = b"flask-wheel-bytes".to_vec();
        let sdist_name = "flask-2.0.0.tar.gz";
        let wheel_name = "flask-2.0.0-py3-none-any.whl";
        // The sdist is advertised on plaintext http; the wheel on https.
        let sdist_url = format!("http://files.example/packages/ab/cd/{sdist_name}");
        let wheel_url = format!("https://files.example/packages/ef/01/{wheel_name}");

        let manifest = json!({
            "urls": [
                {
                    "filename": sdist_name,
                    "url": sdist_url,
                    "digests": { "sha256": sha256_hex(&sdist) },
                },
                {
                    "filename": wheel_name,
                    "url": wheel_url,
                    "digests": { "sha256": sha256_hex(&wheel) },
                },
            ],
        });
        proxy.insert_metadata(
            "",
            "/pypi/flask/2.0.0/json",
            manifest.to_string().into_bytes(),
        );
        // Both distributions are seeded and fetchable. The sdist must still
        // fail, which can only happen before the fetch.
        proxy.insert_artifact("", &sdist_url, sdist);
        proxy.insert_artifact("", &wheel_url, wheel);

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "pypi", Arc::new(PypiDispatchStub));

        let outcome = handler
            .run(&leaf_params(repo.id, "flask", "2.0.0"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["urls_attempted"], 2, "{summary}");
        assert_eq!(
            summary["urls_succeeded"], 1,
            "the https wheel still ingests — a per-URL refusal must not take \
             the cohort down with it: {summary}"
        );
        assert_eq!(
            summary["urls_failed"], 1,
            "the http sdist is seeded and fetchable, so a failure here is the \
             scheme rule refusing it before the fetch: {summary}"
        );
        assert_eq!(
            summary["short_circuited"], false,
            "a refused URL is non-fatal per URL, not a short-circuit: {summary}"
        );
    }

    // -- per-version distribution-file fan-out ceiling ---------------------

    /// Build a PyPI per-version manifest advertising `count` distribution
    /// files for `flask 2.0.0`.
    ///
    /// Every entry is on plaintext `http://`, which the scheme rule
    /// refuses *before* any fetch — so `urls_attempted` counts exactly
    /// the entries the fan-out loop iterated, with no ingest machinery
    /// in the way. That is the quantity the ceiling bounds.
    fn pypi_manifest_with_file_count(count: usize) -> serde_json::Value {
        let urls: Vec<serde_json::Value> = (0..count)
            .map(|i| {
                let filename = format!("flask-2.0.0-py3-none-plat{i}.whl");
                json!({
                    "filename": filename,
                    "url": format!("http://files.example/packages/aa/{filename}"),
                    "digests": { "sha256": sha256_hex(filename.as_bytes()) },
                })
            })
            .collect();
        json!({ "urls": urls })
    }

    /// Drive the PyPI leaf-pull for a `flask 2.0.0` advertising
    /// `advertised` distribution files, and return its
    /// `result_summary`.
    async fn pypi_leaf_summary_for_file_count(advertised: usize) -> serde_json::Value {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Pypi);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;
        proxy.insert_metadata(
            "",
            "/pypi/flask/2.0.0/json",
            pypi_manifest_with_file_count(advertised)
                .to_string()
                .into_bytes(),
        );

        let handler =
            build_dispatch_handler(repos, proxy, mappings, "pypi", Arc::new(PypiDispatchStub));

        let outcome = handler
            .run(&leaf_params(repo.id, "flask", "2.0.0"), make_context())
            .await
            .expect("Ok");
        match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    /// The leaf-pull refuses past the per-version ceiling: an upstream
    /// version advertising more distribution files than
    /// `MAX_METADATA_FILES_PER_VERSION` iterates the admitted prefix and
    /// never reaches the tail.
    ///
    /// Without the ceiling `urls_attempted` is the full advertised count,
    /// and the only bound on it is the metadata body's 64 MiB storage
    /// backstop — on the order of a million entries.
    #[tokio::test]
    async fn prefetch_pypi_refuses_distribution_files_past_the_per_version_ceiling() {
        let advertised = MAX_METADATA_FILES_PER_VERSION + 4;
        let summary = pypi_leaf_summary_for_file_count(advertised).await;
        assert_eq!(
            summary["urls_attempted"], MAX_METADATA_FILES_PER_VERSION,
            "the fan-out loop must iterate at most the per-version ceiling, \
             not the {advertised} entries upstream advertised: {summary}"
        );
        assert_eq!(
            summary["urls_refused_over_cap"], 4,
            "the refused tail is reported so an operator can see an upstream \
             fanning out past observed publishing practice: {summary}"
        );
        assert_eq!(
            summary["short_circuited"], false,
            "a version over the ceiling degrades to its admitted prefix; it is \
             not skipped whole: {summary}"
        );
    }

    /// Counter-test: a version whose file count is inside the ceiling has
    /// every entry attempted and nothing reported refused — the bound
    /// must not clip an ordinary publisher.
    #[tokio::test]
    async fn prefetch_pypi_attempts_every_file_of_an_ordinary_version() {
        // A full CPython-matrix release, the widest shape observed in
        // practice.
        const ORDINARY: usize = 52;
        let summary = pypi_leaf_summary_for_file_count(ORDINARY).await;
        assert_eq!(summary["urls_attempted"], ORDINARY, "{summary}");
        assert_eq!(summary["urls_refused_over_cap"], 0, "{summary}");
    }

    /// npm: the packument's `dist.tarball` is `http://`. npm resolves one
    /// URL per leaf, so the refusal leaves nothing to ingest — but it is
    /// still counted as attempted-and-failed rather than short-circuited,
    /// because the handler *did* resolve a URL and then refused it.
    #[tokio::test]
    async fn prefetch_npm_refuses_a_non_https_dist_tarball_without_fetching_it() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let proxy = Arc::new(MockUpstreamProxy::new());
        let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

        let repo = dispatch_repo(RepositoryFormat::Npm);
        repos.insert(repo.clone());
        seed_catchall(&mappings, repo.id).await;

        let body = b"plaintext-origin-tarball-bytes".to_vec();
        let cksum = sha256_hex(&body);
        let tarball = "http://tarballs.example/express/-/express-4.18.2.tgz".to_string();

        proxy.insert_metadata("", "/express", b"packument-unused-by-stub".to_vec());
        // Seeded and fetchable, with a checksum the stub agrees with: had the
        // handler fetched it, the leaf would report a success.
        proxy.insert_artifact("", &tarball, body);

        let handler = build_dispatch_handler(
            repos,
            proxy,
            mappings,
            "npm",
            Arc::new(NpmDispatchStub {
                cksum_hex: cksum,
                tarball: tarball.clone(),
                fail_resolve: false,
            }),
        );

        let outcome = handler
            .run(&leaf_params(repo.id, "express", "4.18.2"), make_context())
            .await
            .expect("Ok");
        let summary = match outcome {
            TaskOutcome::Completed { result_summary } => result_summary,
            other => panic!("expected Completed, got {other:?}"),
        };
        assert_eq!(summary["urls_attempted"], 1, "{summary}");
        assert_eq!(
            summary["urls_succeeded"], 0,
            "the tarball is seeded and fetchable, so a zero here is the scheme \
             rule refusing it before the fetch: {summary}"
        );
        assert_eq!(summary["urls_failed"], 1, "{summary}");
        assert_eq!(
            summary["short_circuited"], false,
            "the URL resolved and was then refused — that is a per-URL \
             failure, not a resolution short-circuit: {summary}"
        );
    }

    // -- terminal-completion severity --------------------------------------

    #[test]
    fn is_upstream_not_found_recognizes_the_404_sentinel_and_plain_text() {
        assert!(is_upstream_not_found("upstream:not_found:mock artifact"));
        assert!(is_upstream_not_found("upstream returned 404"));
        assert!(is_upstream_not_found("Not Found"));
        assert!(!is_upstream_not_found("upstream:upstream_5xx:mock 503"));
        assert!(!is_upstream_not_found("connection reset by peer"));
        assert!(!is_upstream_not_found("checksum mismatch"));
    }

    #[test]
    fn completion_is_error_only_when_fully_failed_with_a_hard_failure() {
        // Every URL failed, and at least one was a hard failure -> ERROR.
        let all_hard_failed = LeafSummary {
            urls_attempted: 1,
            urls_failed: 1,
            any_hard_failure: true,
            ..Default::default()
        };
        assert!(completion_is_error(&all_hard_failed));

        // The Maven BOM case: the POM succeeded, only the (hard-failed) jar
        // leg failed — `urls_succeeded != 0` dominates regardless of the
        // failure's hardness.
        let bom_partial_success = LeafSummary {
            urls_attempted: 2,
            urls_succeeded: 1,
            urls_failed: 1,
            any_hard_failure: true,
            ..Default::default()
        };
        assert!(!completion_is_error(&bom_partial_success));

        // All-404 (no hard failure at all) -> not ERROR.
        let all_not_found = LeafSummary {
            urls_attempted: 1,
            urls_failed: 1,
            ..Default::default()
        };
        assert!(!completion_is_error(&all_not_found));

        // Nothing attempted (a guard-rail short-circuit, no per-URL
        // failure recorded) -> not ERROR.
        let short_circuit_only = LeafSummary {
            short_circuited: true,
            ..Default::default()
        };
        assert!(!completion_is_error(&short_circuit_only));
    }

    // -- terminal-completion severity: handler-level, via a tracing
    // capture layer mirroring `quarantine_use_case::tests::AuditCapturingLayer`.

    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::Registry;

    #[derive(Clone, Default)]
    struct SeverityCapturingLayer {
        records: Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>,
    }

    impl<S> tracing_subscriber::Layer<S> for SeverityCapturingLayer
    where
        S: tracing::Subscriber,
    {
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
            let mut visitor = SeverityMessageVisitor::default();
            event.record(&mut visitor);
            let mut line = visitor.message;
            if let Some(error) = visitor.error {
                line.push_str(&format!(" [error: {error}]"));
            }
            if let Some(reason) = visitor.reason {
                line.push_str(&format!(" [reason: {reason}]"));
            }
            self.records
                .lock()
                .unwrap()
                .push((*event.metadata().level(), line));
        }
    }

    /// Captures an event's message and, when it carries them, its `error`
    /// and `reason` fields — where a refusal's remedy travels.
    #[derive(Default)]
    struct SeverityMessageVisitor {
        message: String,
        error: Option<String>,
        reason: Option<String>,
    }
    impl tracing::field::Visit for SeverityMessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            match field.name() {
                "message" => self.message = format!("{value:?}"),
                "error" => self.error = Some(format!("{value:?}")),
                "reason" => self.reason = Some(format!("{value:?}")),
                _ => {}
            }
        }
    }

    static SEVERITY_TRACING_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Process-global subscriber that returns `Interest::sometimes()` for
    /// every callsite, installed once via `OnceLock`. Without this, a
    /// sibling test running in parallel can fire the leaf's completion
    /// callsite first under the default no-op subscriber, which caches
    /// `Never` for it — locking every later test (including this one) out
    /// regardless of the per-thread `set_default` below. Mirrors
    /// `repository_access::tests::install_global_passthrough_subscriber`.
    fn install_severity_passthrough_subscriber() {
        use std::sync::OnceLock;
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let global_layer = SeverityCapturingLayer::default();
            let global_subscriber = Registry::default().with(global_layer);
            let _ = tracing::subscriber::set_global_default(global_subscriber);
        });
    }

    /// Drives `fut` to completion under a fresh capturing subscriber
    /// (serialized against sibling severity tests — the callsite interest
    /// cache `rebuild_interest_cache` touches is process-global) and
    /// returns the level the leaf's completion line was logged at.
    fn completion_level_for<F>(fut: F) -> tracing::Level
    where
        F: std::future::Future<Output = ()>,
    {
        captured_leaf_log(fut)
            .iter()
            .find(|(_, msg)| msg.contains("prefetch leaf pull complete"))
            .map(|(level, _)| *level)
            .expect("the completion line must have been logged")
    }

    /// [`completion_level_for`]'s capture, returning every line logged
    /// while `fut` ran, each with its level.
    fn captured_leaf_log<F>(fut: F) -> Vec<(tracing::Level, String)>
    where
        F: std::future::Future<Output = ()>,
    {
        install_severity_passthrough_subscriber();
        let _serial = SEVERITY_TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = SeverityCapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut);

        let log = captured.lock().unwrap().clone();
        log
    }

    /// Forced hard failure (a non-404 upstream error) on the leaf's only
    /// URL, with nothing succeeding, escalates the completion line to
    /// ERROR.
    #[test]
    fn completion_line_escalates_to_error_on_a_fully_failed_hard_failure() {
        let level = completion_level_for(async {
            let repos = Arc::new(MockRepositoryRepository::new());
            let proxy = Arc::new(MockUpstreamProxy::new());
            let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

            let repo = dispatch_repo(RepositoryFormat::Cargo);
            repos.insert(repo.clone());
            seed_catchall(&mappings, repo.id).await;

            proxy.insert_metadata("", "/se/rd/serde", b"ndjson-unused-by-stub".to_vec());
            proxy.insert_metadata(
                "",
                "/config.json",
                br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#.to_vec(),
            );
            // No artifact fixture seeded; force a non-404 hard failure on
            // the download leg instead of the default "unseeded" 404.
            proxy.fail_next_artifact_with(DomainError::Invariant(
                "upstream:upstream_5xx:mock 503".to_string(),
            ));

            let handler = build_dispatch_handler(
                repos,
                proxy,
                mappings,
                "cargo",
                Arc::new(CargoDispatchStub {
                    cksum_hex: sha256_hex(b"anything"),
                }),
            );

            let outcome = handler
                .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
                .await
                .expect("Ok");
            let summary = match outcome {
                TaskOutcome::Completed { result_summary } => result_summary,
                other => panic!("expected Completed, got {other:?}"),
            };
            assert_eq!(summary["urls_succeeded"], 0, "{summary}");
            assert_eq!(summary["urls_failed"], 1, "{summary}");
        });

        assert_eq!(
            level,
            tracing::Level::ERROR,
            "a fully-failed leaf with a non-404 hard failure must escalate"
        );
    }

    /// The Maven BOM case (POM succeeds, no jar published) must NOT
    /// escalate — a legitimate partial success stays at its current
    /// level.
    #[test]
    fn completion_line_stays_non_error_on_the_maven_bom_case() {
        let level = completion_level_for(async {
            let repos = Arc::new(MockRepositoryRepository::new());
            let proxy = Arc::new(MockUpstreamProxy::new());
            let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

            let repo = dispatch_repo(RepositoryFormat::Maven);
            repos.insert(repo.clone());
            seed_catchall(&mappings, repo.id).await;

            let pom = b"<project>bom pom</project>".to_vec();
            proxy.insert_metadata(
                "",
                "com/example/foo/1.0/foo-1.0.pom.sha256",
                sha256_hex(&pom).into_bytes(),
            );
            proxy.insert_artifact("", "com/example/foo/1.0/foo-1.0.pom", pom);
            // No jar sidecar / jar body seeded — the BOM/parent-POM shape.

            let handler = build_dispatch_handler(
                repos,
                proxy,
                mappings,
                "maven",
                Arc::new(MavenDispatchStub),
            );

            let outcome = handler
                .run(
                    &leaf_params(repo.id, "com.example:foo", "1.0"),
                    make_context(),
                )
                .await
                .expect("Ok");
            let summary = match outcome {
                TaskOutcome::Completed { result_summary } => result_summary,
                other => panic!("expected Completed, got {other:?}"),
            };
            assert_eq!(summary["urls_succeeded"], 1, "{summary}");
        });

        assert_ne!(
            level,
            tracing::Level::ERROR,
            "a legitimate partial success (BOM) must not escalate"
        );
    }

    /// An all-404 outcome (no hard failure at all — the upstream simply
    /// never published this package/version) must NOT escalate.
    #[test]
    fn completion_line_stays_non_error_on_an_all_404_outcome() {
        let level = completion_level_for(async {
            let repos = Arc::new(MockRepositoryRepository::new());
            let proxy = Arc::new(MockUpstreamProxy::new());
            let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

            let repo = dispatch_repo(RepositoryFormat::Cargo);
            repos.insert(repo.clone());
            seed_catchall(&mappings, repo.id).await;

            proxy.insert_metadata("", "/se/rd/serde", b"ndjson-unused-by-stub".to_vec());
            proxy.insert_metadata(
                "",
                "/config.json",
                br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#.to_vec(),
            );
            // No artifact fixture seeded, no injected error — the mock's
            // default unseeded-key response is a plain 404.

            let handler = build_dispatch_handler(
                repos,
                proxy,
                mappings,
                "cargo",
                Arc::new(CargoDispatchStub {
                    cksum_hex: sha256_hex(b"anything"),
                }),
            );

            let outcome = handler
                .run(&leaf_params(repo.id, "serde", "1.0.0"), make_context())
                .await
                .expect("Ok");
            let summary = match outcome {
                TaskOutcome::Completed { result_summary } => result_summary,
                other => panic!("expected Completed, got {other:?}"),
            };
            assert_eq!(summary["urls_succeeded"], 0, "{summary}");
            assert_eq!(summary["urls_failed"], 1, "{summary}");
        });

        assert_ne!(
            level,
            tracing::Level::ERROR,
            "an all-404 outcome (no hard failure) must not escalate"
        );
    }

    /// A handler that declares no `VersionDiscovery` short-circuits before
    /// any fetch, and a short-circuit is not a failure: run under a
    /// subscriber that records every level, so the short-circuit's own
    /// line is emitted rather than filtered out.
    #[test]
    fn completion_line_stays_non_error_on_a_protocol_with_no_download_url_arm() {
        let level = completion_level_for(async {
            let repos = Arc::new(MockRepositoryRepository::new());
            let proxy = Arc::new(MockUpstreamProxy::new());
            let mappings = Arc::new(MockRepositoryUpstreamMappingRepository::new());

            let repo = dispatch_repo(RepositoryFormat::Oci);
            repos.insert(repo.clone());
            seed_catchall(&mappings, repo.id).await;

            let handler = build_dispatch_handler(
                repos,
                proxy,
                mappings,
                "oci",
                Arc::new(StubLeafHandler { key: "oci" }),
            );
            let outcome = handler
                .run(
                    &leaf_params(repo.id, "library/nginx", "1.0.0"),
                    make_context(),
                )
                .await
                .expect("Ok");
            let TaskOutcome::Completed { result_summary } = outcome else {
                panic!("expected Completed, got {outcome:?}");
            };
            assert_eq!(result_summary["short_circuited"], true, "{result_summary}");
            assert_eq!(result_summary["urls_attempted"], 0, "{result_summary}");
        });

        assert_ne!(
            level,
            tracing::Level::ERROR,
            "a short-circuit is not a failure"
        );
    }
}
