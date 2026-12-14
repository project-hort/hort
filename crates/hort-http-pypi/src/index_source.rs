//! PyPI `IndexSource` impls (see `docs/architecture/how-to/pypi-pull-through.md`
//! and `docs/architecture/explanation/index-construction.md`).
//!
//! The per-format-internal [`IndexSource`] trait is `pub(crate)` (sources
//! stay in the format HTTP crate because hosted needs `ArtifactUseCase`
//! access and proxy needs the upstream-fetch ports) and has two
//! PyPI implementations:
//!
//! - [`HostedPypiSource`] — reads hort's local artifact projection via
//!   [`ArtifactUseCase::list_by_raw_name_visible`] (threading the
//!   caller principal so anti-enumeration applies — denied / no-rows /
//!   missing-repo all collapse to `NotFound` at the unified handler).
//! - [`ProxyPypiSource`] — reuses the existing
//!   [`crate::simple_index::fetch_with_cache`] port — which drives
//!   `UpstreamProxy::fetch_metadata` through the established cache +
//!   dedup + stale-while-error + URL-rewrite + quarantine-filter
//!   pipeline — and then *re-parses* the served body into per-version
//!   `VersionEntry` rows the filter pipeline + builder consume.
//!   Re-parsing post-filter bytes is idempotent
//!   (`NonServableStatusFilter`/`IndexModeFilter` would have dropped
//!   the same entries `fetch_with_cache`'s `apply_quarantine_filter`
//!   already removed); the pass-through keeps every URL-rewrite and
//!   quarantine invariant verbatim and adds zero new port shape.
//!
//! # Why call the existing `fetch_with_cache` rather than rewire the
//! # upstream path
//!
//! `fetch_with_cache` already implements all the invariants the unified
//! handler must preserve byte-for-byte:
//!
//! - cache key format / mapping-id invalidation axis (ADR 0006);
//! - `PullDedup` single-flight coalescing;
//! - quarantine-aware serve filter (per-format-arm — HTML / JSON);
//! - prefetch trigger fire-after-decode placement
//!   (see `docs/architecture/explanation/prefetch-pipeline.md`);
//! - stale-while-error fallback.
//!
//! Replicating those in the proxy source would duplicate ~250 lines
//! of stale-while-error + dedup + URL-rewrite logic. The cost of
//! re-parsing the rewritten body is one regex pass (HTML) or one
//! serde_json::from_slice (JSON) — sub-millisecond.
//!
//! # Output of the proxy source
//!
//! [`ProxyPypiSource::fetch`] returns one [`VersionEntry`] per
//! upstream version (group-by version of the served files), with
//! `status` hydrated from
//! [`ArtifactUseCase::package_version_status`] (`None` when hort has
//! never seen the version). Each entry's `payload.Pypi.files` carries
//! the per-file rows (sdist + N wheels) the builder turns back into
//! `<a>` anchors or `files[]` rows.
//!
//! Each of those rows' advertised `sha256` is decided per FILE by
//! [`advertised_digest`] against [`ArtifactUseCase::package_file_digests`]:
//! the served `href` points back at hort, so for a file hort holds the
//! advertisement is hort's own stored digest — the one the CAS read is
//! verified against — and only a file hort does not hold keeps the
//! upstream's value. Per-file rather than per-version because a version
//! holds several files and hort may hold only some of them.
//!
//! # `truncated` channel
//!
//! The `IndexSourceOutput.truncated` channel lets the hosted source
//! propagate the `LimitedList::truncated` flag into a `Warning: 299`
//! header. PyPI mirrors that shape: hosted sources can be truncated
//! (the paginated read caps at `LIMIT_LIST_MAX_ITEMS`); proxy sources
//! cannot (upstream simple indices are not paginated on the wire).
//! `IndexSourceOutput` is re-declared here per the crate-private
//! convention (sources are crate-private; the support type is also
//! crate-private and per-crate-local).

use std::sync::Arc;

use async_trait::async_trait;
// `Bytes` is used only by the `#[cfg(test)]` `parse_body_to_entries`
// compat helper (the production serve path renders the cached projection).
#[cfg(test)]
use bytes::Bytes;

use hort_app::error::AppError;
use hort_app::use_cases::index_serve::{
    PerVersionPayload, PypiVersionFile, PypiVersionPayload, VersionEntry,
};
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::repository::{Repository, RepositoryType};
use hort_domain::ports::format_handler::FormatHandler;
use hort_formats::pypi::projection::PypiSimpleIndexProjection;
use hort_formats::pypi::PyPiFormatHandler;
use hort_http_core::context::AppContext;

use crate::simple_index::IndexFetchError;

/// Output of one [`IndexSource::fetch`] call.
///
/// `truncated` is the channel the hosted source uses to propagate the
/// [`LimitedList::truncated`] flag from
/// [`ArtifactUseCase::list_by_raw_name_limited`]; the unified handler
/// converts it into the `Warning: 299` response header. The proxy
/// source always sets it to `false` (PyPI simple indices are not
/// paginated at the wire layer).
#[derive(Debug)]
pub(crate) struct IndexSourceOutput {
    /// Per-version entries the source produced — fed verbatim into
    /// the [`crate::serve`] handler's filter pipeline.
    pub entries: Vec<VersionEntry>,
    /// True iff the underlying paginated read hit
    /// [`LIMIT_LIST_MAX_ITEMS`](hort_domain::types::LIMIT_LIST_MAX_ITEMS).
    /// The unified handler emits a `Warning: 299` header when this is
    /// true; only the hosted source is paginated.
    pub truncated: bool,
    /// Canonical package name to embed as the served document's
    /// top-level `name` / `<title>`. For the hosted source this is
    /// the *stored* canonical name (the PyPI drift-resilience pin —
    /// the stored form from `artifacts.first().map(|a| a.name)`);
    /// for the proxy source this is the normalised project name.
    /// Threaded through to `BuildContext::package_name`.
    pub canonical_name: String,
}

/// Per-format index source. Stays `pub(crate)` —
/// sources are an implementation detail of the format HTTP crate.
#[async_trait]
pub(crate) trait IndexSource: Send + Sync {
    /// Produce per-version entries for `package_name` on `repo`.
    /// `caller` is threaded for anti-enumeration (the hosted
    /// source's use-case call requires it).
    async fn fetch(
        &self,
        ctx: &Arc<AppContext>,
        repo: &Repository,
        package_name: &str,
        caller: Option<&CallerPrincipal>,
    ) -> Result<IndexSourceOutput, AppError>;
}

// ---------------------------------------------------------------------------
// Hosted
// ---------------------------------------------------------------------------

/// `IndexSource` impl for hosted / staging / virtual repos.
///
/// Reads the local artifact projection via
/// [`ArtifactUseCase::list_by_raw_name_visible`] (the anti-enumeration-
/// enforcing entry point) and groups artifacts by their
/// `version` field to produce one [`VersionEntry`] per version with
/// `payload.Pypi.files` carrying one [`PypiVersionFile`] per artifact
/// row in that version's group: each artifact row → one `<a>`.
///
/// **Drift-resilience pin** — emits `IndexSourceOutput.canonical_name`
/// as `artifacts.first().map(|a| a.name)` (or the request `package_name`
/// when no artifacts exist), so the unified handler's `BuildContext.
/// package_name` carries the stored form, not the request parameter.
/// Mirrors the npm `HostedNpmSource`'s same rule.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct HostedPypiSource;

#[async_trait]
impl IndexSource for HostedPypiSource {
    #[tracing::instrument(skip(self, ctx, caller), fields(repo_key = %repo.key))]
    async fn fetch(
        &self,
        ctx: &Arc<AppContext>,
        repo: &Repository,
        package_name: &str,
        caller: Option<&CallerPrincipal>,
    ) -> Result<IndexSourceOutput, AppError> {
        // Anti-enumeration + drift fallback — `list_by_raw_name_visible`
        // resolves visibility first (anonymous/denied/invisible-repo
        // collapses to `NotFound { entity: "Repository" }`), then runs
        // the drift-resilient raw-name listing.
        let handler = PyPiFormatHandler;
        let (resolved_repo, artifact_list) = ctx
            .artifact_use_case
            .list_by_raw_name_visible(
                crate::served(ctx),
                &repo.key,
                &handler,
                package_name,
                caller,
            )
            .await?;
        debug_assert_eq!(resolved_repo.id, repo.id);
        let truncated = artifact_list.truncated;
        let artifacts = artifact_list.items;

        // Drift-resilience pin — `artifacts.first().map(|a| a.name)`.
        // When no artifacts exist the unified handler emits a 404 anyway,
        // so the fallback to the request parameter is purely defensive.
        let canonical_name = artifacts
            .first()
            .map(|a| a.name.clone())
            .unwrap_or_else(|| handler.normalize_name(package_name));

        // Batch-fetch metadata once for `requires_python` rendering.
        // Every id was authz'd via `list_by_raw_name_visible` so this
        // is safe to bulk-query directly.
        let ids: Vec<uuid::Uuid> = artifacts.iter().map(|a| a.id).collect();
        let metadata_map = ctx.artifact_use_case.batch_metadata(&ids).await?;

        // Batch-fetch PEP 658 wheel_metadata ContentReference rows for
        // the artifact set in ONE call, not N round-trips.
        // The returned `HashMap<ArtifactId, ContentReference>` is keyed
        // by `source_artifact_id`; artifacts without a matching row are
        // absent (sdists, un-backfilled wheels, or wheels whose
        // `extract_wheel_metadata_bytes` returned None at ingest).
        // The simple-index serve folds an absent row into
        // `PypiVersionFile.metadata_hash = None` → builder omits
        // the PEP 658 advertisement.
        //
        // Goes via `ContentReferenceUseCase` — `ctx.content_references`
        // is `pub(crate)` on AppContext, off-limits to format crates
        // (ADR 0008). The caller's `source_artifact_ids` are already
        // authz'd via `list_by_raw_name_visible`.
        let wheel_metadata_map = ctx
            .content_reference_use_case
            .find_by_sources_and_kind_for_repo(repo.id, &ids, "wheel_metadata")
            .await?;

        // Group by version. PyPI's simple index per-version "entry" is
        // a *list* of files (sdist + wheels), not a single tarball;
        // the artifact rows are flat (one per file), so we group them.
        // A version-less artifact (Versionless row) is skipped — same
        // as npm's hosted source.
        use std::collections::BTreeMap;
        let mut per_version: BTreeMap<
            String,
            (
                hort_domain::entities::artifact::QuarantineStatus,
                Vec<PypiVersionFile>,
            ),
        > = BTreeMap::new();
        for artifact in &artifacts {
            let Some(version) = artifact.version.clone() else {
                continue;
            };
            let filename = artifact
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&artifact.path)
                .to_string();
            // Already a `ContentHash` on the stored row — carried across
            // typed rather than widened to `String` and re-parsed.
            let hash_sha256 = Some(artifact.sha256_checksum.clone());
            // `load_full_metadata` and not `row.metadata`: the row's
            // own field is the full `{"pkg_info": …}` object only when
            // that object fit in the `ArtifactIngested` event. Past the
            // cap the payload is in CAS and the row holds `Null` —
            // PyPI's `MetadataStrategy::Inline` declares no summary
            // extractor, so there is nothing smaller to fall back to —
            // and the chain off `row.metadata` would yield `None`, which
            // this builder renders by *omitting* `data-requires-python`
            // from the simple index. A resolver reads that as "no Python
            // requirement" rather than as "not stated", so the largest
            // METADATA documents are exactly the ones that would install
            // on an interpreter the release excludes.
            //
            // Batching answer: the one batched `batch_metadata` query
            // above still serves the whole version set — this adds no
            // query. The accessor is per-row, but its no-blob arm is a
            // clone with no I/O, so the listing's CAS round-trips equal
            // the number of *spilled* versions and are zero for a
            // package whose releases all fit, which is the ordinary
            // case. A batched variant would be new port surface sized
            // for a set that is empty today; this mirrors the hosted
            // cargo source, which resolves per row inside its own loop.
            let requires_python = match metadata_map.get(&artifact.id) {
                Some(row) => ctx
                    .artifact_use_case
                    .load_full_metadata(row)
                    .await?
                    .get("pkg_info")
                    .and_then(|p| p.get("requires_python"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                None => None,
            };

            // Populate `metadata_hash` from the batched
            // `wheel_metadata` ContentReference lookup (PEP 658).
            // Absent → `None` → builder omits the PEP 658 attribute
            // / emits `dist-info-metadata: false`. Sdists are
            // structurally absent (the `wheel_metadata` kind is only
            // ever written for `.whl` ingest paths) so they collapse
            // here naturally.
            let metadata_hash = wheel_metadata_map
                .get(&artifact.id)
                .map(|row| row.target_content_hash.clone());

            let file = PypiVersionFile {
                filename,
                hash_sha256,
                requires_python,
                metadata_hash,
            };

            // A version's reported status is the WORST across its files
            // — the operator contract is "a version is in or out as a
            // whole", not "per-file", so one non-servable file takes
            // the version out. Taking the first file's status instead
            // let a quarantined wheel ride into the served index behind
            // a released sdist, and *which* file was first was not even
            // stable: the artifact read orders by `version` alone, which
            // does not order files sharing a version.
            // `QuarantineStatus::worst_of` is order-independent, so the
            // fold is the fix rather than a tiebreak on the query.
            per_version
                .entry(version)
                .and_modify(|(status, files)| {
                    *status = status.worst_of(artifact.quarantine_status);
                    files.push(file.clone());
                })
                .or_insert_with(|| (artifact.quarantine_status, vec![file]));
        }

        let mut entries: Vec<VersionEntry> = Vec::with_capacity(per_version.len());
        for (version, (status, files)) in per_version {
            entries.push(VersionEntry {
                version,
                status: Some(status),
                payload: PerVersionPayload::Pypi(PypiVersionPayload { files }),
            });
        }

        Ok(IndexSourceOutput {
            entries,
            truncated,
            canonical_name,
        })
    }
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

/// `IndexSource` impl for `RepositoryType::Proxy`.
///
/// Calls the existing [`crate::simple_index::fetch_with_cache`] (which
/// drives `UpstreamProxy::fetch_metadata` through the established
/// cache + dedup + stale-while-error + URL-rewrite + quarantine-filter
/// pipeline — preserving every invariant byte-for-byte), then
/// re-parses the served body into per-version [`VersionEntry`] rows
/// with status hydrated via
/// [`ArtifactUseCase::package_version_status`]. No new port shape.
///
/// **Why re-parse the already-filtered body** — `fetch_with_cache`
/// applies `apply_quarantine_filter` against the same
/// `package_version_status` snapshot the filter pipeline would query.
/// Re-running `NonServableStatusFilter` + `IndexModeFilter` over the
/// post-filter entries is idempotent (the dropped entries are gone;
/// the kept ones survive the same predicate). The unified-pipeline
/// contract is preserved: the builder emits exactly the served set.
///
/// **No `format` field (#72 Mode 1).** Unlike npm's single packument
/// JSON, PyPI's client-facing serve picks HTML / JSON via the request's
/// `Accept` header — but the UPSTREAM fetch this source drives no
/// longer varies by that choice: `fetch_raw_with_cache` always prefers
/// PEP 691 JSON and content-sniffs the actual response, independent of
/// what the requesting client wants rendered. The resolved
/// [`SimpleIndexFormat`] stays purely a `serve.rs`-level rendering
/// decision (which builder emits the response), so this source no
/// longer needs to carry or forward it.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ProxyPypiSource;

#[async_trait]
impl IndexSource for ProxyPypiSource {
    #[tracing::instrument(skip(self, ctx, caller), fields(repo_key = %repo.key))]
    async fn fetch(
        &self,
        ctx: &Arc<AppContext>,
        repo: &Repository,
        package_name: &str,
        caller: Option<&CallerPrincipal>,
    ) -> Result<IndexSourceOutput, AppError> {
        // Anti-enumeration thread-through. Re-resolve here defensively
        // so the invariant holds even if a future caller bypasses the
        // dispatch hop. Mirrors `ProxyNpmSource`'s same defensive
        // re-resolve.
        let _ = ctx
            .repository_access_use_case
            .resolve(
                crate::served(ctx),
                &repo.key,
                caller,
                hort_app::use_cases::repository_access::AccessLevel::Read,
            )
            .await?;

        // Drive the existing cache + dedup + stale-while-error pipeline.
        // The helper streams the upstream body through the
        // format-appropriate projector and returns the small
        // `PypiSimpleIndexProjection` (the raw body went to the
        // mirror, the projection to Redis under the unified, format-
        // independent `pypi_simple_proj:` key). Serve renders the
        // projection directly; no re-parse here.
        //
        // The helper takes explicit deps (rather than `&Arc<AppContext>`)
        // to keep `hort-formats-upstream` from creating a construction
        // cycle. In-crate callers pass the corresponding ctx fields by
        // ref (+ `Some(ctx.metadata_mirror.as_ref())` + the projector cap).
        let projection = match crate::simple_index::fetch_raw_with_cache(
            ctx.upstream_resolver.as_ref(),
            ctx.ephemeral_evictable.as_ref(),
            ctx.upstream_proxy
                .for_format(&crate::UPSTREAM_PROXY_FORMAT)
                .as_ref(),
            ctx.pull_dedup.as_ref(),
            Some(ctx.metadata_mirror.as_ref()),
            ctx.upstream_projector_version_object_max_bytes,
            repo,
            package_name,
        )
        .await
        {
            Ok(p) => p,
            Err(IndexFetchError::NoUpstream) => {
                return Err(AppError::Domain(
                    hort_domain::error::DomainError::NotFound {
                        entity: "Artifact",
                        id: package_name.to_string(),
                    },
                ));
            }
            Err(IndexFetchError::InvalidName { cause }) => {
                // A traversal-shaped / illegal project name fails closed
                // BEFORE any cache-key / upstream-URL construction.
                // Surface as `Validation` → 400 (a client fault), mirroring
                // the `MetadataMalformed` parse-class arm below, NOT the
                // network / `upstream_unavailable` bucket.
                return Err(AppError::Domain(
                    hort_domain::error::DomainError::Validation(cause),
                ));
            }
            Err(IndexFetchError::UpstreamUnavailable) => {
                return Err(AppError::External(
                    "pypi upstream unavailable; no cached fallback".to_string(),
                ));
            }
            Err(IndexFetchError::UpstreamBodyTooLarge {
                fetch_class,
                bytes_read,
                cap,
            }) => {
                // Honest storage-backstop classification
                // (ADR 0026: 502 + bytes_read/cap structured body), not
                // the generic "upstream unavailable" envelope.
                return Err(AppError::Domain(
                    hort_domain::error::DomainError::UpstreamBodyTooLarge {
                        fetch_class,
                        bytes_read,
                        cap,
                    },
                ));
            }
            Err(IndexFetchError::VersionObjectTooLarge { cause }) => {
                // A per-file-object cap trip fails closed (nothing cached).
                // Emit the `version_object_too_large` metric so the
                // rejection is observable, then surface as `Validation`
                // → 400 (parse-class, NOT the network bucket).
                // Mirrors npm's typed `VersionObjectTooLarge` arm; the
                // discrimination is the projector's typed `cap_trip_flag`,
                // not a brittle `cause.contains("too large")` substring
                // match.
                let repo_label = if ctx.include_repository_label {
                    repo.key.as_str()
                } else {
                    hort_app::metrics::values::REPOSITORY_ALL
                };
                hort_app::metrics::emit_upstream_version_object_too_large("pypi", repo_label);
                return Err(AppError::Domain(
                    hort_domain::error::DomainError::Validation(cause),
                ));
            }
            Err(IndexFetchError::MetadataMalformed { cause: _ }) => {
                // A malformed upstream body surfaces as `result=parse_error`
                // (502 via the typed `UpstreamMetadataInvalid` mapping —
                // mirrors the established `upstream_pull::map_upstream_pull_error`
                // `ParseError` wire shape), NEVER the network /
                // `upstream_unavailable` bucket, and NEVER the raw
                // upstream-derived `cause` (already logged server-side at
                // the construction site in `simple_index.rs`). Fail-closed:
                // nothing was cached or mirrored.
                let repo_label = if ctx.include_repository_label {
                    repo.key.as_str()
                } else {
                    hort_app::metrics::values::REPOSITORY_ALL
                };
                hort_app::metrics::emit_upstream_parse_error("pypi", repo_label);
                return Err(AppError::Domain(
                    hort_domain::error::DomainError::UpstreamMetadataInvalid,
                ));
            }
            Err(IndexFetchError::Internal(msg)) => {
                return Err(AppError::Domain(
                    hort_domain::error::DomainError::Invariant(msg),
                ));
            }
        };

        // Per-version status hydration, propagated and never degraded
        // — see the npm proxy source for the full reasoning: an empty
        // status map is the claim "hort holds nothing non-servable
        // here", which under `IncludePending` re-advertises every
        // version hort is holding back.
        let handler = PyPiFormatHandler;
        let normalized = handler.normalize_name(package_name);
        let pkg_status = ctx
            .artifact_use_case
            .package_version_status(repo.id, &normalized)
            .await?;

        // Fire the prefetch trigger on every successful fetch
        // (see `docs/architecture/explanation/prefetch-pipeline.md`).
        // The trigger consumes the already-computed projection directly
        // (no second parse of a raw body, which no longer exists at
        // this layer).
        crate::simple_index::fire_prefetch_trigger_pypi(
            ctx,
            repo,
            package_name,
            &normalized,
            &projection,
            &pkg_status,
            caller,
        );
        let status_map: std::collections::HashMap<
            String,
            hort_domain::entities::artifact::QuarantineStatus,
        > = pkg_status.into_iter().collect();

        // What hort actually holds, per FILE. The served `href` points
        // back at hort, so for a file hort stores it is hort's bytes the
        // client will check the advertised digest against — see
        // [`advertised_digest`]. `status_map` cannot carry this: it is
        // keyed by version, and a version holds several files of which
        // hort may hold only some.
        //
        // `?`, not a degrade-to-empty: an empty map is the claim "hort
        // holds none of these files", under which every advertisement
        // falls back to the upstream's claim about bytes hort serves
        // from its own store — exactly the substitution this read
        // closes. Unlike cargo's `pubtime`, there is no omittable field
        // to fall back to.
        let held_digests: HeldFileDigests = ctx
            .artifact_use_case
            .package_file_digests(repo.id, &normalized)
            .await?
            .into_iter()
            .map(|(path, hash)| (stored_filename(&path).to_string(), hash))
            .collect();

        // Map the cached projection into per-version entries. The
        // projection is already computed (the helper streamed the body
        // through the format-appropriate projector on the fetch path;
        // serve maps the cached projection with no re-parse). A
        // malformed/over-cap body fails closed inside `fetch_and_project`
        // and surfaces as `MetadataMalformed` above — it never reaches
        // here as a partially-projected body. The mapping is
        // format-INDEPENDENT (both arms share the same projection).
        let mut divergence: Vec<String> = Vec::new();
        let entries = projection_to_entries(
            projection,
            &normalized,
            &status_map,
            &held_digests,
            &mut divergence,
        );

        if !divergence.is_empty() {
            let repo_label = if ctx.include_repository_label {
                repo.key.as_str()
            } else {
                hort_app::metrics::values::REPOSITORY_ALL
            };
            metrics::counter!(
                "hort_index_digest_divergence_total",
                "format" => "pypi",
                "repository" => repo_label.to_string(),
            )
            .increment(divergence.len() as u64);
            // The filenames belong in the log, not the metric — a
            // per-file label would be unbounded cardinality.
            tracing::warn!(
                repository = %repo.key,
                package = %normalized,
                files = ?divergence,
                "pypi simple-index serve: upstream advertises a different sha256 than hort \
                 stored for these filenames; serving hort's own digest for the bytes hort \
                 will hand back",
            );
        }

        Ok(IndexSourceOutput {
            entries,
            truncated: false,
            canonical_name: normalized,
        })
    }
}

/// Filename → the SHA-256 of the bytes **hort itself holds** under that
/// filename for one `(repository, project)`.
///
/// Built from [`ArtifactUseCase::package_file_digests`], whose rows carry
/// the full logical projection path; pypi's
/// `build_artifact_logical_path` puts the filename last and verbatim
/// (`simple/{normalized}/{filename}`), so the basename is the key the
/// upstream projection's `files[].filename` is comparable against.
///
/// Presence means hort holds the file and a download of it is served
/// from hort's own store. Absence means hort does not hold it: the
/// upstream's advertisement is the only digest anyone knows, and is also
/// the one the pull-through will verify against (ADR 0006), so it is
/// kept as-is.
pub(crate) type HeldFileDigests =
    std::collections::HashMap<String, hort_domain::types::ContentHash>;

/// The filename a stored pypi artifact is served under — the last
/// segment of its logical projection path.
///
/// `PyPiFormatHandler::build_artifact_logical_path` is the single
/// constructor of that path and embeds the filename verbatim as the last
/// segment, which is why a basename is the whole derivation. Mirrors
/// what [`HostedPypiSource`] does with `artifact.path`.
fn stored_filename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Pick the digest the served simple index advertises for one file.
///
/// The `href` a proxy serve emits points back at hort, so whichever
/// digest lands in it is the one a client checks the bytes **hort**
/// hands back against. There are three cases and they are not
/// symmetric:
///
/// - **hort holds the file** → advertise hort's own stored digest. It is
///   the digest `VerifyingReader` checks that CAS read against (ADR
///   0003), so it is the only value for which the client's own
///   `hexdigest()` can agree.
/// - **hort does not hold it** → keep the upstream's value, whatever it
///   is, including `None`. hort will pull the file on first request and
///   verify it against exactly this advertisement (ADR 0006), so the
///   two agree by construction. Substituting a digest of hort's own
///   here would be an advertisement for bytes hort has never seen —
///   the same defect one step over.
/// - **both known and they DISAGREE** → hort's own wins, and the
///   divergence is reported. The upstream index now names different
///   bytes than hort stored under this filename: an upstream that
///   re-used a filename, a mapping repointed at a different index, or a
///   stale projection. Serving the upstream's value in that state is
///   not a weaker check, it is a *guaranteed-failing* one — hort will
///   never hand back those bytes, so the labelled comparison can only
///   fail. (The same reasoning the `hash_sha256` field documents for
///   dropping a non-hex digest: a check that cannot succeed is not a
///   check.) The honest answer is the digest of the bytes the client is
///   about to receive, plus a loud signal that upstream and hort
///   disagree about what this filename means — which is a supply-chain
///   fact an operator needs, not a serve-path detail.
///
/// Divergent filenames are pushed onto `divergence` rather than logged
/// here: this function is called once per file, and the caller holds
/// the repository/project context that makes a log line useful.
fn advertised_digest(
    filename: &str,
    upstream: Option<hort_domain::types::ContentHash>,
    held: Option<&hort_domain::types::ContentHash>,
    divergence: &mut Vec<String>,
) -> Option<hort_domain::types::ContentHash> {
    match held {
        Some(held) => {
            if upstream.as_ref().is_some_and(|up| up != held) {
                divergence.push(filename.to_string());
            }
            Some(held.clone())
        }
        None => upstream,
    }
}

/// Map a representation-independent [`PypiSimpleIndexProjection`] into
/// `Vec<VersionEntry>`. Each version groups its files; each file becomes
/// one [`PypiVersionFile`]. The `status_map` hydrates the entry's
/// `status` field via `(version, status)` lookup; absent → `None`
/// the "unknown" tier (status absent means hort has never seen the
/// version from upstream).
///
/// `held_digests` is the per-FILE half, and it is keyed by filename
/// rather than by version on purpose: a version holds several files
/// (sdist + N wheels) and hort may hold only some of them, so a
/// per-version answer derived from one file would mislabel its
/// siblings. It decides each file's advertised `hash_sha256` — see
/// [`advertised_digest`].
///
/// The serve cache holds the projection (produced once by the
/// format-appropriate projector on the fetch path; both the HTML and
/// JSON arms yield this same projection). This mapper is therefore
/// format-INDEPENDENT. The HTML→projection extraction lives in
/// [`crate::html_projection::HtmlSimpleIndexProjector`]; the JSON one
/// in [`hort_formats::pypi::projection::PypiSimpleIndexProjector`].
pub(crate) fn projection_to_entries(
    projection: PypiSimpleIndexProjection,
    normalized_project: &str,
    status_map: &std::collections::HashMap<
        String,
        hort_domain::entities::artifact::QuarantineStatus,
    >,
    held_digests: &HeldFileDigests,
    divergence: &mut Vec<String>,
) -> Vec<VersionEntry> {
    use std::collections::BTreeMap;
    let mut per_version: BTreeMap<String, Vec<PypiVersionFile>> = BTreeMap::new();
    for f in projection.files {
        // Filename is required to derive a version key; fall back to the
        // URL basename (PEP 691 `files[].url`) when the explicit filename
        // is absent.
        let Some(filename) = f.filename.or_else(|| {
            f.url
                .as_ref()
                .and_then(|u| u.rsplit('/').next().map(str::to_string))
        }) else {
            continue;
        };
        // Resolve the version key before deciding anything per file: a
        // filename this cannot parse is dropped from the document
        // entirely, and the digest decision below has a reportable
        // side effect, so counting a file nobody is served would
        // inflate the divergence signal with entries no client sees.
        let Some(version) = extract_version_from_filename(&filename, normalized_project) else {
            continue;
        };
        // The projection carries `metadata_sha256` as the verbatim hex
        // string (PEP 658 advertisement); parse to a `ContentHash` here.
        // A non-sha256 / unparseable value collapses to `None` → builder
        // emits no advertisement.
        let metadata_hash = f
            .metadata_sha256
            .as_deref()
            .and_then(|hex| hex.parse::<hort_domain::types::ContentHash>().ok());
        // Same narrowing for the file's own `hashes.sha256` / `#sha256=`
        // fragment: the projection carries the upstream's verbatim hex,
        // and the builder interpolates it into an `href`. Parsing here
        // means a value that is not a canonical SHA-256 digest collapses
        // to `None` (builder emits no fragment) instead of travelling
        // into the served document. Case is folded first because an
        // upstream that spells the digest in uppercase still named that
        // digest, and lowercase is the form a client's own `hexdigest()`
        // produces — dropping it would lose a check that can succeed,
        // which a non-hex or wrong-length value never could.
        let upstream_sha256 = f
            .sha256
            .as_deref()
            .map(str::to_ascii_lowercase)
            .and_then(|hex| hex.parse::<hort_domain::types::ContentHash>().ok());
        let hash_sha256 = advertised_digest(
            &filename,
            upstream_sha256,
            held_digests.get(&filename),
            divergence,
        );
        per_version
            .entry(version)
            .or_default()
            .push(PypiVersionFile {
                filename,
                hash_sha256,
                requires_python: f.requires_python,
                metadata_hash,
            });
    }

    per_version
        .into_iter()
        .map(|(version, files)| {
            let status = status_map.get(&version).copied();
            VersionEntry {
                version,
                status,
                payload: PerVersionPayload::Pypi(PypiVersionPayload { files }),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Virtual (aggregating)
// ---------------------------------------------------------------------------

/// `IndexSource` impl for `RepositoryType::Virtual` (ADR 0031).
///
/// A thin shim over the shared
/// [`VirtualResolutionUseCase::aggregate_virtual_index`](hort_app::use_cases::virtual_resolution::VirtualResolutionUseCase::aggregate_virtual_index):
/// it supplies only the per-member fetch closure (each member's OWN source
/// via [`select_source`]). The name-level pinning, authoritative-member
/// merge, and the fail-closed member-failure classification all live once
/// in `hort-app` (the dependency-confusion security boundary) — this
/// crate cannot diverge it. The serve handler runs the unchanged filter
/// pipeline + builder on the result; it never special-cases `Virtual`.
///
/// `resolve_members` yields only non-virtual members, so the
/// `select_source(member)` recursion bottoms out at hosted/proxy. No
/// `format` field (#72 Mode 1) — see [`ProxyPypiSource`]'s doc comment;
/// there is nothing left to re-thread to members.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct VirtualPypiSource;

#[async_trait]
impl IndexSource for VirtualPypiSource {
    #[tracing::instrument(skip(self, ctx, caller), fields(repo_key = %repo.key))]
    async fn fetch(
        &self,
        ctx: &Arc<AppContext>,
        repo: &Repository,
        package_name: &str,
        caller: Option<&CallerPrincipal>,
    ) -> Result<IndexSourceOutput, AppError> {
        let entries = ctx
            .virtual_resolution_use_case
            .aggregate_virtual_index(crate::served(ctx), repo, caller, move |member| async move {
                Ok(select_source(&member)
                    .fetch(ctx, &member, package_name, caller)
                    .await?
                    .entries)
            })
            .await?;

        Ok(IndexSourceOutput {
            entries,
            truncated: false,
            canonical_name: package_name.to_string(),
        })
    }
}

/// Pick the [`IndexSource`] for `repo` by type — the single dispatch point
/// the serve handler uses (so it stays virtual-agnostic) and that
/// [`VirtualPypiSource`] reuses per member.
pub(crate) fn select_source(repo: &Repository) -> Box<dyn IndexSource> {
    match repo.repo_type {
        RepositoryType::Proxy => Box::new(ProxyPypiSource),
        RepositoryType::Virtual => Box::new(VirtualPypiSource),
        RepositoryType::Hosted | RepositoryType::Staging => Box::new(HostedPypiSource),
    }
}

/// Test-/compat helper: project an in-memory simple-index body (HTML or
/// JSON) through the format-appropriate projector, then map to
/// `Vec<VersionEntry>`. Exercises the SAME body → projection → entries
/// path the production serve path runs (the helper streams via
/// `fetch_and_project`; this drives the projector directly over a
/// `Cursor`). Returns `(entries, cap_tripped)` — `cap_tripped` is `true`
/// when a per-file-object cap trip aborted projection.
///
/// Retained for the in-crate `index_source` / `lib.rs` parser tests that
/// pin the PEP 503 HTML + PEP 691 JSON → entry mapping (incl. PEP 658
/// hash handling). The production path no longer re-parses a raw body —
/// it renders the cached projection via [`projection_to_entries`].
#[cfg(test)]
pub(crate) fn parse_body_to_entries(
    body: &Bytes,
    format: crate::simple_index::SimpleIndexFormat,
    normalized_project: &str,
    status_map: &std::collections::HashMap<
        String,
        hort_domain::entities::artifact::QuarantineStatus,
    >,
    held_digests: &HeldFileDigests,
) -> (Vec<VersionEntry>, bool) {
    use crate::simple_index::SimpleIndexFormat;
    use hort_domain::ports::upstream_proxy::MetadataProjector;
    const CAP: u64 = 2 * 1024 * 1024;
    let (projection, cap_tripped) = match format {
        SimpleIndexFormat::Json => {
            let projector = hort_formats::pypi::projection::PypiSimpleIndexProjector::new(CAP);
            let flag = projector.cap_trip_flag();
            match projector.project(std::io::Cursor::new(body.as_ref())) {
                Ok(p) => (p, false),
                Err(_) => (
                    PypiSimpleIndexProjection::default(),
                    flag.load(std::sync::atomic::Ordering::Relaxed),
                ),
            }
        }
        SimpleIndexFormat::Html => {
            let projector = crate::html_projection::HtmlSimpleIndexProjector::with_default_cap();
            match projector.project(std::io::Cursor::new(body.as_ref())) {
                Ok(p) => (p, false),
                Err(_) => (PypiSimpleIndexProjection::default(), false),
            }
        }
    };
    (
        projection_to_entries(
            projection,
            normalized_project,
            status_map,
            held_digests,
            &mut Vec::new(),
        ),
        cap_tripped,
    )
}

/// Best-effort PEP 440 version extraction from a distribution
/// filename. The same logic exists in `simple_index.rs` where it
/// was internal to the filter; re-declared here because the
/// source-adapter is a different module.
fn extract_version_from_filename(filename: &str, _normalized_project: &str) -> Option<String> {
    if let Some(stem) = filename.strip_suffix(".whl") {
        let mut parts = stem.split('-');
        let _name = parts.next()?;
        let version = parts.next()?;
        if version.is_empty() {
            return None;
        }
        return Some(version.to_string());
    }
    for ext in [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".egg"] {
        if let Some(stem) = filename.strip_suffix(ext) {
            let (_, version) = stem.rsplit_once('-')?;
            if version.is_empty() {
                return None;
            }
            return Some(version.to_string());
        }
    }
    None
}

// The standalone `html_unescape_attr` was retired along with the
// raw-body `parse_html_to_entries`: the HTML arm now projects to
// `PypiSimpleIndexProjection` via
// `crate::html_projection::HtmlSimpleIndexProjector`, which carries its
// own `html_unescape` for every attribute-derived value.
