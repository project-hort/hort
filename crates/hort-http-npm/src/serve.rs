//! npm unified packument serve handler.
//!
//! This is the npm-side of the **Source → Filter → Builder** pipeline.
//! One handler covers both the hosted and proxy repo types:
//!
//! 1. **Source.** Dispatch on `repo.repo_type`:
//!    - `Proxy` → [`ProxyNpmSource`] (calls
//!      [`crate::packument::fetch_with_cache`] under the hood — see
//!      that function's docstring for the cache + dedup + stale-while-
//!      error contract);
//!    - anything else → [`HostedNpmSource`] (reads
//!      [`ArtifactUseCase::list_by_raw_name_visible`] — the
//!      anti-enumeration-enforcing entry point).
//! 2. **Filter pipeline.** `NonServableStatusFilter` then
//!    `IndexModeFilter::new(repo.index_mode)`. Future operator-defined
//!    exclusion filters append to this list.
//! 3. **Builder.** [`NpmIndexBuilder`] emits the packument JSON.
//!
//! # Anti-enumeration shape
//!
//! Anonymous / denied callers on a private repo receive `404`, not
//! `403`. The hosted source's `list_by_raw_name_visible` already
//! collapses denial / missing / invisible into
//! `NotFound { entity: "Repository" }`; the unified handler maps
//! that through to a 404 envelope. The proxy source re-resolves via
//! `RepositoryAccessUseCase` for defence-in-depth; same envelope.
//! Empty result sets (hosted produces zero rows; proxy parses an
//! empty `versions{}`) also map to 404 with the
//! `Artifact NotFound { id: <pkg_name> }` envelope.
//!
//! # `dist-tags.latest` regression guard
//!
//! Filtered out via the post-source filter pipeline + the builder's
//! `max_by(ordering)` over the post-filter entries. An empty served
//! set produces a packument with empty `versions{}` and **no
//! `dist-tags` block at all**. See
//! [`hort_formats::npm::index::NpmIndexBuilder`] for the per-builder
//! contract.
//!
//! # The `hort.held` block
//!
//! The filter pipeline's job is **resolution** safety: the served index
//! lists only versions hort holds in a servable status, so a range, a bare
//! install or `latest` can never resolve to something the content route
//! would answer `503`. That property says nothing about whether the
//! catalog may explain *why* a version is missing — and being silent
//! about it makes the two surfaces contradict each other, because the
//! tarball route answers a held version with `503` + `Retry-After` while
//! the packument answers "no such version".
//!
//! So the packument carries an additive top-level `hort.held` array
//! naming the withheld versions, their reason, and (for a timed hold) when
//! the hold elapses. It is outside the resolution surface —
//! `versions{}` and `dist-tags` come out byte-identical to what the same
//! input produced before it existed — and the abbreviated per-version /
//! tag route resolves through the filtered set alone, so nothing here
//! makes a held version reachable. The block is omitted entirely when
//! nothing is held. Wire shape and the honesty rules:
//! [`hort_formats::npm::index::HeldVersion`].
//!
//! Unlike the cargo index's hold-read exemption (ADR 0055), this block is
//! **identity-independent**: npm composes the pipeline with the ordinary
//! reader's `HeldVisibility::Hidden` for every caller, and the held list
//! is derived from repository state alone. The response therefore stays
//! as cacheable as it was — no `Vary: Authorization` is implied.
//!
//! # Truncation `Warning: 299` header
//!
//! Threaded through [`IndexSourceOutput::truncated`]. Only the
//! hosted source can be truncated (its `list_by_raw_name_visible`
//! is paginated and capped at
//! [`LIMIT_LIST_MAX_ITEMS`](hort_domain::types::LIMIT_LIST_MAX_ITEMS));
//! the proxy source always reports `truncated = false`.
//!
//! # Observability
//!
//! - **No new metrics.** The filter pipeline reuses the existing
//!   `hort_index_versions_filtered_total{format, repository}` counter
//!   (see `hort_app::use_cases::prefetch_trigger`). This handler emits it once per call across the
//!   number of versions the proxy source or filter pipeline dropped.
//! - **One `info!` line** carrying `format`, `repository`, `package`,
//!   `index_source = "hosted" | "proxy"`, and the
//!   `upstream_versions` / `served_versions` / `filtered_versions`
//!   triple. `index_source` is a tracing field only; no metric exists
//!   for it (operators dashboard from the tracing field).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::StatusCode;
use axum::response::Response;

use hort_app::error::AppError;
use hort_app::use_cases::index_filters::{IndexModeFilter, NonServableStatusFilter};
use hort_app::use_cases::index_serve::{BuildContext, IndexFilter, VersionEntry};
use hort_app::use_cases::repository_access::AccessLevel;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::repository::{IndexMode, Repository, RepositoryType};
use hort_formats::index_serve::IndexBuilder;
use hort_formats::npm::index::{
    intersect_dist_tags, resolve_served_latest, version_entry_json, HeldReason, HeldVersion,
    NpmIndexBuilder,
};
use hort_formats::npm::NpmSemverOrdering;
use hort_http_core::context::AppContext;
use hort_http_core::error::ApiError;
use hort_http_core::middleware::trust::RequestTrust;

use crate::index_source::{select_source, IndexSourceOutput};

/// Output of the shared Source → Filter step: a post-filter served set
/// plus everything both `serve_packument_unified` (full packument) and
/// `serve_npm_version_unified` (abbreviated per-version/tag route) need
/// to render their response. One definition of the filter pipeline —
/// a held / quarantined / non-servable version is absent from both
/// callers' resolution input.
struct ResolvedIndex {
    filtered: Vec<VersionEntry>,
    /// Served `dist-tags` — the source's stored map already intersected
    /// with `filtered`. Computed once here so the packument builder and
    /// the per-version/tag route resolve tags through the same map
    /// rather than two intersections that could drift.
    ///
    /// A dropped `latest` is NOT back-filled here: the derivation
    /// fallback stays at the two emission sites, which both call the
    /// single `resolve_served_latest` definition.
    dist_tags: BTreeMap<String, String>,
    /// The versions the filter pipeline withheld, for the packument's
    /// diagnostic `hort.held` block. Captured from the PRE-filter entry
    /// set — after the pipeline runs there is nothing left to report.
    ///
    /// Read only by the full-packument emission site: the abbreviated
    /// per-version/tag route resolves through `filtered` alone, so a held
    /// version stays unreachable there.
    held: Vec<HeldVersion>,
    canonical_name: String,
    base_str: String,
    truncated: bool,
    index_mode: IndexMode,
}

/// Classify the entries the filter pipeline withholds — in the order the
/// source produced them, not re-sorted — and attach each timed hold's
/// deadline.
///
/// Operates on the PRE-filter set for the obvious reason that the
/// post-filter set no longer contains them. The classification is
/// [`HeldReason::from_status`], which is exhaustive over
/// `QuarantineStatus`, so this set is exactly the one
/// `NonServableStatusFilter` drops.
///
/// A never-ingested entry (`status == None`) is deliberately NOT reported.
/// `IndexModeFilter` withholds those under `ReleasedOnly`, but hort has no
/// verdict on them and no hold over them: asking for one pulls it through
/// normally rather than answering `503`. They are "not fetched yet", not
/// "held" — and on a proxy repo they are most of the upstream catalog,
/// which would turn a diagnostic block into a second copy of it.
fn collect_held(
    entries: &[VersionEntry],
    deadlines: &std::collections::HashMap<String, chrono::DateTime<chrono::Utc>>,
) -> Vec<HeldVersion> {
    entries
        .iter()
        .filter_map(|entry| {
            let reason = HeldReason::from_status(entry.status?)?;
            Some(HeldVersion::new(
                entry.version.clone(),
                reason,
                deadlines.get(&entry.version).copied(),
            ))
        })
        .collect()
}

/// Resolve the repo, run the Source → Filter pipeline (`NonServableStatusFilter`
/// then `IndexModeFilter`), and return the post-filter served set. Shared by
/// [`serve_packument_unified`] and [`serve_npm_version_unified`] — see the
/// module docs' anti-enumeration and `dist-tags.latest` sections, which both
/// callers inherit unchanged.
#[tracing::instrument(
    skip(ctx, trust, caller),
    fields(repo_key = %repo_key, pkg = %pkg_name),
)]
async fn resolve_served_versions(
    ctx: &Arc<AppContext>,
    repo_key: &str,
    pkg_name: &str,
    trust: &RequestTrust,
    caller: Option<&CallerPrincipal>,
) -> Result<ResolvedIndex, ApiError> {
    // ---- Resolve the repo + access check -----------------------------
    // Anti-enumeration: anonymous on private collapses to
    // `NotFound { entity: "Repository" }`
    // — same 404 envelope as a missing repo. The hosted source re-
    // resolves through `list_by_raw_name_visible` (its own access check),
    // and the proxy source re-resolves defensively; this top-level
    // resolve gives the proxy branch a `Repository` to inspect
    // `repo_type` on without an extra check round.
    let repo: Repository = ctx
        .repository_access_use_case
        .resolve(crate::served(ctx), repo_key, caller, AccessLevel::Read)
        .await
        .map_err(ApiError::from)?;

    // Resolve the client-facing base URL once. The proxy source
    // borrows it; the builder constructs the absolute `dist.tarball`
    // from `{base_url}/npm/{repo_key}/...`.
    let base_url = ctx.url_resolver.resolve(trust);
    let base_str = format!(
        "{}/npm/{}",
        base_url.as_str().trim_end_matches('/'),
        repo_key
    );

    // ---- Step 1: Source dispatch (transparent to repo type) ----------
    // `select_source` returns the hosted / proxy / virtual source. The virtual
    // source aggregates its members behind this same seam (ADR 0031), so this
    // handler never special-cases `Virtual` — it dispatches by type for the
    // tracing label only, then runs the unchanged filter pipeline + builder.
    let index_source_label = match repo.repo_type {
        RepositoryType::Proxy => "proxy",
        RepositoryType::Virtual => "virtual",
        _ => "hosted",
    };
    let output: IndexSourceOutput = select_source(&repo)
        .fetch(ctx, &repo, pkg_name, caller)
        .await
        .map_err(map_source_error)?;

    // Empty hosted results → 404.
    // For proxy the equivalent path was: `NoUpstream` → 404 (raised
    // at the source layer above); a parsed-empty packument is allowed
    // and produces a packument with empty `versions{}`.
    if matches!(
        repo.repo_type,
        RepositoryType::Hosted | RepositoryType::Staging | RepositoryType::Virtual
    ) && output.entries.is_empty()
    {
        return Err(ApiError::from(AppError::Domain(
            hort_domain::error::DomainError::NotFound {
                entity: "Artifact",
                id: pkg_name.to_string(),
            },
        )));
    }

    // ---- Step 2: Filter pipeline -------------------------------------
    // `NonServableStatusFilter` first (universal — drops
    // Quarantined/Rejected/ScanIndeterminate regardless of mode), then
    // `IndexModeFilter` for the mode-specific never-ingested handling.
    // Future operator-exclusion filters append at the end of this list.
    let upstream_count = output.entries.len() + output.unverifiable_versions;

    // ---- Step 1b: what the pipeline is about to withhold --------------
    // Captured before the filters run, and rendered outside the
    // resolution surface (`hort.held`). The deadline read is skipped
    // entirely unless something is held under a timed hold, so a package
    // with nothing quarantined pays nothing for this.
    //
    // The lookup is keyed by the repository the request named. A virtual
    // repository holds no artifact rows of its own (ADR 0031) — its
    // entries belong to members — so it resolves no deadlines and its
    // held entries are reported without an `available_after` rather than
    // with a fabricated one.
    let deadlines =
        if output.entries.iter().any(|e| {
            e.status == Some(hort_domain::entities::artifact::QuarantineStatus::Quarantined)
        }) {
            ctx.artifact_use_case
                .package_hold_deadlines(repo.id, &output.canonical_name)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(
                        error = %e,
                        package = %pkg_name,
                        repository = %repo_key,
                        "npm serve: hold-deadline read failed; held versions reported without \
                         available_after",
                    );
                    std::collections::HashMap::new()
                })
        } else {
            std::collections::HashMap::new()
        };
    let held = collect_held(&output.entries, &deadlines);

    let filters: Vec<Arc<dyn IndexFilter>> = vec![
        Arc::new(NonServableStatusFilter::default()),
        Arc::new(IndexModeFilter::new(repo.index_mode)),
    ];
    let filtered: Vec<VersionEntry> = filters.iter().fold(output.entries, |acc, f| f.apply(acc));
    let served_count = filtered.len();
    let filtered_count = upstream_count.saturating_sub(served_count);

    if output.unverifiable_versions > 0 {
        tracing::warn!(
            package = %pkg_name,
            repository = %repo_key,
            withheld_versions = output.unverifiable_versions,
            "npm proxy packument: upstream versions have no verifiable dist.integrity; withheld from served packument",
        );
    }

    // ---- Step 2b: dist-tags ∩ served set -----------------------------
    // A tag whose target version did not survive the filters is dropped.
    // This is what keeps "never advertise what we won't serve" true for
    // the tag map as well as `versions{}` — a held or quarantined
    // version can never be reached through a tag.
    let dist_tags = intersect_dist_tags(&output.dist_tags, &filtered);
    let dropped_tags = output.dist_tags.len().saturating_sub(dist_tags.len());

    // Emit the per-call filter metric once, including source omissions
    // and the universal + mode filters. The catalog axis stays
    // `{format, repository}`.
    if filtered_count > 0 {
        metrics::counter!(
            "hort_index_versions_filtered_total",
            "format" => "npm",
            "repository" => repo_key.to_string(),
        )
        .increment(filtered_count as u64);
    }

    tracing::info!(
        package = %pkg_name,
        repository = %repo_key,
        index_source = index_source_label,
        index_mode = %repo.index_mode,
        upstream_versions = upstream_count,
        served_versions = served_count,
        filtered_versions = filtered_count,
        served_dist_tags = dist_tags.len(),
        dropped_dist_tags = dropped_tags,
        held_versions = held.len(),
        "npm unified packument serve completed",
    );

    Ok(ResolvedIndex {
        filtered,
        dist_tags,
        held,
        canonical_name: output.canonical_name,
        base_str,
        truncated: output.truncated,
        index_mode: repo.index_mode,
    })
}

/// Unified npm packument serve — the npm-side of the Source →
/// Filter → Builder pipeline.
///
/// `caller` is threaded through the source layer; both hosted and
/// proxy sources call `RepositoryAccessUseCase::resolve(_, caller,
/// Read)` (directly or via `list_by_raw_name_visible`), so denied /
/// invisible / missing repos all collapse to a 404
/// `Repository NotFound` envelope before any rows / upstream bytes
/// are surfaced.
///
/// On success returns a 200 `application/json` response carrying the
/// packument bytes; on truncation, the same response gains a
/// `Warning: 299 - "results truncated at <cap> items"` header
/// (see `hort_domain::types::LIMIT_LIST_MAX_ITEMS`).
#[tracing::instrument(
    skip(ctx, trust, caller),
    fields(repo_key = %repo_key, pkg = %pkg_name),
)]
pub(crate) async fn serve_packument_unified(
    ctx: &Arc<AppContext>,
    repo_key: &str,
    pkg_name: &str,
    trust: &RequestTrust,
    caller: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    let resolved = resolve_served_versions(ctx, repo_key, pkg_name, trust, caller).await?;

    // ---- Build the wire bytes -----------------------------------------
    let builder = NpmIndexBuilder::new(resolved.dist_tags).with_held(resolved.held);
    let body_bytes = builder.build(
        BuildContext {
            package_name: &resolved.canonical_name,
            base_url: &resolved.base_str,
            index_mode: resolved.index_mode,
            ordering: &NpmSemverOrdering,
        },
        resolved.filtered,
    );

    let mut builder_resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json");
    if resolved.truncated {
        builder_resp = builder_resp.header(
            "Warning",
            format!(
                "299 - \"results truncated at {} items\"",
                hort_domain::types::LIMIT_LIST_MAX_ITEMS
            ),
        );
    }
    Ok(builder_resp.body(Body::from(body_bytes)).unwrap())
}

/// Unified npm abbreviated per-version / dist-tag serve — the
/// npm-side of the same Source → Filter pipeline
/// [`serve_packument_unified`] uses, resolved down to a single
/// version instead of built into a full packument.
///
/// `{version_or_tag}` resolution, over the filtered served entries, in
/// this precedence:
/// - an exact version-string match → that entry. First, so a served
///   version is always reachable by its own version string even if some
///   tag happens to share its spelling;
/// - a tag in the **served** `dist-tags` map (the source's stored map ∩
///   the served set — the same map the packument emits, resolved once in
///   [`resolve_served_versions`]) → that tag's target entry. This is
///   what makes `GET /npm/{repo}/{pkg}/next` resolve;
/// - the literal `"latest"` when the served map carries no `latest` →
///   [`resolve_served_latest`] (the same derivation fallback the
///   packument builder applies — one definition, see that function's
///   docs). No other tag has a fallback: present or absent;
/// - anything else → `None`, which this function turns into the same
///   anti-enumeration `Artifact NotFound` envelope
///   [`serve_packument_unified`] uses for an unknown package. On this
///   abbreviated route, unknown tag, unknown version, held version,
///   unknown package, and invisible repo are therefore indistinguishable
///   on the wire. The full packument is not: its `hort.held[]` block
///   (see [`HeldVersion`]) names a held version and the reason it is
///   withheld, so a held version IS distinguishable there from an unknown
///   one — only this single-version/tag resolution collapses the two.
///
/// On a match, the response body is exactly the per-version object the
/// packument serves (`{name, version, dist: {tarball, shasum,
/// integrity?}}`), composed by the same [`version_entry_json`] the
/// builder calls — never a second URL-construction site.
pub(crate) async fn serve_npm_version_unified(
    ctx: &Arc<AppContext>,
    repo_key: &str,
    pkg_name: &str,
    version_or_tag: &str,
    trust: &RequestTrust,
    caller: Option<&CallerPrincipal>,
) -> Result<Response, ApiError> {
    let resolved = resolve_served_versions(ctx, repo_key, pkg_name, trust, caller).await?;

    let find = |version: &str| resolved.filtered.iter().find(|e| e.version == version);
    let entry = find(version_or_tag)
        .or_else(|| {
            resolved
                .dist_tags
                .get(version_or_tag)
                .and_then(|target| find(target))
        })
        .or_else(|| {
            if version_or_tag == "latest" {
                resolve_served_latest(&resolved.filtered, &NpmSemverOrdering).and_then(find)
            } else {
                None
            }
        });

    let body = entry.and_then(|e| version_entry_json(&resolved.base_str, e));

    let Some(body) = body else {
        // Unknown version / tag, or a version whose only entry carried a
        // non-Npm payload (unreachable in practice — see
        // `version_entry_json`) — same anti-enumeration envelope as an
        // unknown package.
        return Err(ApiError::from(AppError::Domain(
            hort_domain::error::DomainError::NotFound {
                entity: "Artifact",
                id: pkg_name.to_string(),
            },
        )));
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap())
}

/// Map an [`AppError`] coming out of [`ProxyNpmSource::fetch`] to an
/// [`ApiError`] preserving the wire shape:
///
/// - `External(_)` (upstream unavailable, no cache fallback) → 502
///   bad-gateway with the `{"error":"upstream unavailable"}` envelope.
/// - Anything else → default `ApiError::from(AppError)` mapping.
///
/// The proxy-source-only `External` arm is handled here so the
/// shared `ApiError::from(AppError::External(...))` mapping (which
/// is the generic 500 / 502 path) can stay agnostic of the npm
/// dispatch contract.
fn map_source_error(err: AppError) -> ApiError {
    match err {
        AppError::External(msg) if msg.contains("npm upstream unavailable") => {
            // Construct an `ApiError` whose response body matches the
            // wire shape byte-for-byte. The simplest path: build the
            // response through the
            // `ApiError::from(AppError::External(...))` mapping —
            // matches the 502 envelope the dispatch site hand-built.
            //
            // `ApiError` doesn't have a typed 502 constructor; the
            // closest analogue is to wrap as `External` and let the
            // generic mapping emit 502. We preserve the message so
            // downstream telemetry (if any keys on it) still sees the
            // same string.
            ApiError::from(AppError::External(msg))
        }
        other => ApiError::from(other),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! Unified packument serve handler tests:
    //!
    //! 1. Quarantined hosted artifact filtered out of the served
    //!    packument.
    //! 2. Rejected hosted artifact (rescan-driven) filtered out.
    //! 3. `dist-tags.latest` preservation under both `IndexMode` arms.
    //! 4. Anti-enumeration — anonymous caller on a private repo
    //!    receives `NotFound`, not `403`.
    //!
    //! Plus a smoke for the truncation-`Warning` header pass-through.
    //!
    //! All tests drive the unified handler directly via
    //! [`serve_packument_unified`]; the in-`lib.rs` router-level
    //! tests (which exercise the dispatch site → unified handler hop)
    //! retain their existing coverage and continue to pin the
    //! end-to-end wire shape.

    use std::sync::Arc;

    use axum::response::IntoResponse;
    use chrono::Utc;
    use hort_app::rbac::RbacEvaluator;
    use hort_app::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};
    use hort_app::use_cases::test_support::sample_repository;
    use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
    use hort_domain::entities::repository::{IndexMode, RepositoryFormat};
    use hort_domain::types::ContentHash;
    use hort_http_core::middleware::trust::RequestTrust;
    use hort_http_core::test_support::{
        build_mock_ctx, trust_config_untrusted_peer_fallback, with_repository_access,
        with_trust_config,
    };
    use metrics_exporter_prometheus::PrometheusBuilder;
    use uuid::Uuid;

    use super::*;

    fn handle() -> metrics_exporter_prometheus::PrometheusHandle {
        PrometheusBuilder::new().build_recorder().handle()
    }

    /// Build a `RequestTrust` matching the default unit-test
    /// bind-address fallback (`http://0.0.0.0:8080/`) so tests get a
    /// stable resolved public URL without depending on a per-request
    /// `Host` header.
    fn trust_for_tests() -> RequestTrust {
        RequestTrust {
            client_ip: "127.0.0.1".parse().unwrap(),
            public_url: url::Url::parse("http://0.0.0.0:8080/").unwrap(),
            transport: hort_http_core::middleware::trust::TransportSecurity::Unknown,
            peer_trusted: false,
            tls_requirement_waived: false,
        }
    }

    fn insert_hosted_repo(
        mocks: &hort_http_core::test_support::MockPorts,
        key: &str,
        mode: IndexMode,
    ) -> Repository {
        let mut repo = sample_repository();
        repo.key = key.into();
        repo.format = RepositoryFormat::Npm;
        repo.repo_type = RepositoryType::Hosted;
        repo.index_mode = mode;
        mocks.repositories.insert(repo.clone());
        repo
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_artifact(
        mocks: &hort_http_core::test_support::MockPorts,
        repo_id: Uuid,
        name: &str,
        version: &str,
        filename: &str,
        shasum: &str,
        status: QuarantineStatus,
    ) -> Artifact {
        let sha256: ContentHash = format!(
            "{:0>64}",
            format!("{name}{version}")
                .bytes()
                .map(|b| b as u64)
                .sum::<u64>()
        )
        .parse()
        .unwrap_or_else(|_| {
            "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap()
        });
        let now = Utc::now();
        let artifact = Artifact {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            name: name.into(),
            name_as_published: name.into(),
            version: Some(version.into()),
            path: format!("{name}/-/{filename}"),
            size_bytes: 100,
            sha256_checksum: sha256,
            sha1_checksum: Some(shasum.into()),
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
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
        mocks.artifacts.insert(artifact.clone());
        artifact
    }

    /// Insert a `type: virtual` npm repo aggregating `members` (in priority
    /// order — first = highest). Seeds the membership edges; the access default
    /// in `build_mock_ctx` is `RbacAccess::Disabled`, so all members resolve.
    fn insert_virtual_repo(
        mocks: &hort_http_core::test_support::MockPorts,
        key: &str,
        members: &[&Repository],
    ) -> Repository {
        let mut repo = sample_repository();
        repo.key = key.into();
        repo.format = RepositoryFormat::Npm;
        repo.repo_type = RepositoryType::Virtual;
        repo.index_mode = IndexMode::ReleasedOnly;
        mocks.repositories.insert(repo.clone());
        for member in members {
            mocks.repositories.seed_virtual_member(repo.id, member.id);
        }
        repo
    }

    async fn served_versions(res: Response) -> serde_json::Map<String, serde_json::Value> {
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        json["versions"].as_object().cloned().unwrap()
    }

    // -----------------------------------------------------------------
    // Virtual (aggregating) serve — ADR 0031. The serve handler is
    // transparent (no `Virtual` branch); these drive it end-to-end through
    // `select_source` → `VirtualNpmSource` → `aggregate_index_members`.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn virtual_merges_member_packuments() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let a = insert_hosted_repo(&mocks, "npm-a", IndexMode::ReleasedOnly);
        let b = insert_hosted_repo(&mocks, "npm-b", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            a.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            b.id,
            "pkg",
            "2.0.0",
            "pkg-2.0.0.tgz",
            "bbb",
            QuarantineStatus::Released,
        );
        insert_virtual_repo(&mocks, "npm-virt", &[&a, &b]);

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-virt", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("virtual serve must succeed"));
        assert_eq!(res.status(), StatusCode::OK);
        let versions = served_versions(res).await;
        assert!(versions.contains_key("1.0.0"), "member a's version served");
        assert!(versions.contains_key("2.0.0"), "member b's version served");
    }

    #[tokio::test]
    async fn virtual_same_version_held_primary_not_replaced_by_secondary() {
        // Dependency-confusion regression (same-version): the higher-priority
        // member holds 1.0.0 Quarantined; a lower-priority member has the SAME
        // version Released. The held copy wins the authoritative merge and is
        // then filtered out — it is NOT replaced by the secondary's released
        // copy.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let primary = insert_hosted_repo(&mocks, "npm-primary", IndexMode::ReleasedOnly);
        let secondary = insert_hosted_repo(&mocks, "npm-secondary", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            primary.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Quarantined,
        );
        insert_artifact(
            &mocks,
            secondary.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "bbb",
            QuarantineStatus::Released,
        );
        insert_virtual_repo(&mocks, "npm-virt", &[&primary, &secondary]);

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-virt", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("virtual serve must succeed"));
        assert_eq!(res.status(), StatusCode::OK);
        let versions = served_versions(res).await;
        assert!(
            !versions.contains_key("1.0.0"),
            "held primary copy filtered out, NOT replaced by the secondary's released copy"
        );
        assert!(versions.is_empty(), "no servable version remains");
    }

    #[tokio::test]
    async fn virtual_with_no_matching_versions_is_404() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let a = insert_hosted_repo(&mocks, "npm-a", IndexMode::ReleasedOnly);
        insert_virtual_repo(&mocks, "npm-virt", &[&a]);
        // No artifacts seeded → member returns empty → merged empty → 404.
        let trust = trust_for_tests();
        let err = serve_packument_unified(&ctx, "npm-virt", "pkg", &trust, None)
            .await
            .expect_err("empty virtual must 404");
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------
    // 1. Quarantined hosted artifact filtered out of the served packument.
    //    Three versions seeded; the Quarantined one (1.1.0) MUST NOT
    //    appear in `versions{}`. dist-tags.latest MUST point at 1.2.0
    //    (the semver-max of the served set), NOT 1.1.0.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn quarantined_hosted_artifact_is_filtered_from_served_packument() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.1.0",
            "pkg-1.1.0.tgz",
            "bbb",
            QuarantineStatus::Quarantined,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.2.0",
            "pkg-1.2.0.tgz",
            "ccc",
            QuarantineStatus::Released,
        );

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("unified serve must succeed"));
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let versions = json["versions"].as_object().unwrap();
        assert!(
            versions.contains_key("1.0.0"),
            "1.0.0 (Released) must be served"
        );
        assert!(
            !versions.contains_key("1.1.0"),
            "1.1.0 (Quarantined) MUST be filtered out by NonServableStatusFilter"
        );
        assert!(
            versions.contains_key("1.2.0"),
            "1.2.0 (Released) must be served"
        );
        assert_eq!(
            json["dist-tags"]["latest"].as_str().unwrap(),
            "1.2.0",
            "dist-tags.latest must be the semver-max of the SERVED set, not the upstream set"
        );
    }

    // -----------------------------------------------------------------
    // 2. Rejected hosted artifact (rescan-driven) filtered out.
    //    The operator-visible value-add — a long-released artifact that
    //    the rescan path transitioned to Rejected disappears from the
    //    served packument.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn rejected_hosted_artifact_is_filtered_from_served_packument() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.1.0",
            "pkg-1.1.0.tgz",
            "bbb",
            QuarantineStatus::Rejected,
        );

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("unified serve must succeed"));
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let versions = json["versions"].as_object().unwrap();
        assert!(versions.contains_key("1.0.0"));
        assert!(
            !versions.contains_key("1.1.0"),
            "1.1.0 (Rejected via rescan) MUST be filtered by NonServableStatusFilter",
        );
        assert_eq!(json["dist-tags"]["latest"].as_str().unwrap(), "1.0.0");
    }

    // -----------------------------------------------------------------
    // 3. dist-tags.latest preservation under both IndexMode arms.
    //    On hosted, the two modes collapse to "filter to {Released,
    //    None}" — but the explicit per-mode invocation pins the
    //    contract (a future mode-divergence wouldn't go unnoticed).
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn dist_tags_latest_preserved_under_released_only_mode() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "2.0.0",
            "pkg-2.0.0.tgz",
            "bbb",
            QuarantineStatus::Released,
        );

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("unified serve must succeed"));
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["dist-tags"]["latest"].as_str().unwrap(),
            "2.0.0",
            "ReleasedOnly mode: dist-tags.latest = semver-max of served Released set",
        );
    }

    #[tokio::test]
    async fn dist_tags_latest_preserved_under_include_pending_mode() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::IncludePending);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "2.0.0",
            "pkg-2.0.0.tgz",
            "bbb",
            QuarantineStatus::Released,
        );

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("unified serve must succeed"));
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["dist-tags"]["latest"].as_str().unwrap(),
            "2.0.0",
            "IncludePending mode: dist-tags.latest = semver-max of served set"
        );
    }

    // -----------------------------------------------------------------
    // 3b. dist-tags.latest never resolves to a prerelease while a
    //     release is served — a canary must not become the version a
    //     bare `npm i`/`pnpm add` installs.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn dist_tags_latest_excludes_canary_prerelease() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.1.0-canary.20260101",
            "pkg-1.1.0-canary.20260101.tgz",
            "bbb",
            QuarantineStatus::Released,
        );

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("unified serve must succeed"));
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let versions = json["versions"].as_object().unwrap();
        assert!(
            versions.contains_key("1.1.0-canary.20260101"),
            "the prerelease is still served — only excluded from dist-tags.latest"
        );
        assert_eq!(
            json["dist-tags"]["latest"].as_str().unwrap(),
            "1.0.0",
            "a released canary prerelease must never resolve as latest while a \
             release is served, even though it is semver-greater"
        );
    }

    // -----------------------------------------------------------------
    // 4. Anti-enumeration — anonymous caller on a private repo
    //    receives NotFound (not 403). Mirrors the existing
    //    `anonymous_get_packument_on_private_repo_returns_404` shape
    //    but tests the unified handler directly.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn anonymous_caller_on_private_repo_receives_not_found_not_forbidden() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());

        // Flip the access use case to Enabled with an empty RBAC
        // evaluator (no claims grant any access). The analogous test
        // (`enabled_rbac_harness` in `lib.rs::tests`) proves the
        // dispatch site honours this; the unified handler must preserve
        // the property.
        let access = Arc::new(RepositoryAccessUseCase::new(
            mocks.repositories.clone(),
            RbacAccess::Enabled(Arc::new(arc_swap::ArcSwap::from_pointee(
                RbacEvaluator::new(Vec::new()),
            ))),
            true,
        ));
        let ctx = with_repository_access(&ctx, access);

        let mut repo = sample_repository();
        repo.key = "private-npm".into();
        repo.format = RepositoryFormat::Npm;
        repo.repo_type = RepositoryType::Hosted;
        repo.is_public = false;
        mocks.repositories.insert(repo.clone());
        insert_artifact(
            &mocks,
            repo.id,
            "secret-pkg",
            "1.0.0",
            "secret-pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );

        let trust = trust_for_tests();
        let err = serve_packument_unified(&ctx, "private-npm", "secret-pkg", &trust, None)
            .await
            .expect_err("anonymous on private MUST be denied");
        // The unified handler returns `ApiError`; we inspect its
        // status mapping. Anti-enumeration: the envelope MUST be
        // 404, never 403.
        let response = err.into_response();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "anti-enumeration: denied caller MUST receive 404, NEVER 403",
        );
    }

    // -----------------------------------------------------------------
    // 5. Smoke: 404 envelope on a missing package, hosted repo
    //    visible. Pins the empty-entries-→ 404 path of the unified
    //    handler (the local-CAS-handler's `artifact_list.is_empty()` arm).
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn missing_package_on_visible_hosted_repo_returns_404() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let _repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);

        let trust = trust_for_tests();
        let err = serve_packument_unified(&ctx, "npm-test", "missing-pkg", &trust, None)
            .await
            .expect_err("missing package must 404");
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    // -----------------------------------------------------------------
    // 6. ProxyNpmSource — happy path through the unified handler.
    //    Pins the proxy-side of the new pipeline: upstream packument
    //    parsed → per-version `VersionEntry` materialised → builder
    //    emits the same `dist.tarball` URL shape the rewriter produced.
    //    The cache + dedup + stale-while-error machinery
    //    (`fetch_with_cache`) is exercised in `packument::tests`; this
    //    test covers the new parse-and-construct step `ProxyNpmSource`
    //    layers on top.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn proxy_repo_unified_serve_emits_rewritten_tarball_url() {
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());

        let mut repo = sample_repository();
        repo.key = "npm-mirror".into();
        repo.format = RepositoryFormat::Npm;
        repo.repo_type = RepositoryType::Proxy;
        repo.upstream_url = Some("https://registry.npmjs.org".into());
        repo.index_mode = IndexMode::IncludePending;
        mocks.repositories.insert(repo.clone());

        // Seed an upstream mapping so `fetch_with_cache` resolves it.
        let now = Utc::now();
        mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            path_prefix: "".into(),
            upstream_url: "https://registry.npmjs.org".into(),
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
        });

        let upstream = serde_json::json!({
            "name": "express",
            "versions": {
                "1.0.0": {
                    "name": "express",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/express/-/express-1.0.0.tgz",
                        "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                        "shasum": "abc123",
                    },
                },
            },
        });
        mocks.upstream_proxy.insert_metadata(
            "",
            "/express",
            serde_json::to_vec(&upstream).unwrap(),
        );

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-mirror", "express", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("proxy unified serve must succeed"));
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // dist.tarball MUST be rewritten — never carries the raw
        // upstream host bytes.
        let tarball = json["versions"]["1.0.0"]["dist"]["tarball"]
            .as_str()
            .unwrap();
        assert!(
            tarball.contains("/npm/npm-mirror/express/-/express-1.0.0.tgz"),
            "rewritten tarball must embed the local base URL: {tarball}"
        );
        assert!(
            !tarball.contains("registry.npmjs.org"),
            "rewritten tarball must NOT carry the upstream host: {tarball}"
        );
        // dist.integrity / dist.shasum preserved verbatim.
        assert_eq!(
            json["versions"]["1.0.0"]["dist"]["integrity"]
                .as_str()
                .unwrap(),
            "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
        );
        assert_eq!(
            json["versions"]["1.0.0"]["dist"]["shasum"]
                .as_str()
                .unwrap(),
            "abc123"
        );
        // dist-tags.latest is the served-max (1.0.0 is the only entry).
        assert_eq!(json["dist-tags"]["latest"].as_str().unwrap(), "1.0.0");
    }

    // -----------------------------------------------------------------
    // 7. The drift-resilience pin — top-level `name` reflects the
    //    STORED canonical name, not the request parameter. Mirrors
    //    `packument_recovers_drift_era_artifact_and_follow_up_download_hits`
    //    from `lib.rs::tests` but exercises the unified handler.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn unified_handler_reflects_stored_canonical_name_under_drift() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);

        // The drift: request is for "drift-pkg" but the stored
        // artifact's name is "legacy-name". The use case's
        // `list_by_raw_name_visible` performs the normalisation-drift
        // fallback; the unified handler embeds the stored name.
        let artifact = Artifact {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            name: "legacy-name".into(),
            name_as_published: "drift-pkg".into(),
            version: Some("1.0.0".into()),
            path: "legacy-name/-/legacy-name-1.0.0.tgz".into(),
            size_bytes: 100,
            sha256_checksum: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap(),
            sha1_checksum: Some("aaa".into()),
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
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
        mocks.artifacts.insert(artifact);

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "drift-pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("drift recovery must succeed"));
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Top-level name carries the STORED form.
        assert_eq!(json["name"].as_str().unwrap(), "legacy-name");
        // Per-version name embeds the stored form too (drives the
        // tarball URL).
        assert_eq!(
            json["versions"]["1.0.0"]["name"].as_str().unwrap(),
            "legacy-name"
        );
        let tarball = json["versions"]["1.0.0"]["dist"]["tarball"]
            .as_str()
            .unwrap();
        // The base URL (RequestTrust default) is http://0.0.0.0:8080/;
        // the unified handler composes `/npm/{repo_key}` onto it.
        assert!(
            tarball.contains("/npm/npm-test/legacy-name/-/legacy-name-1.0.0.tgz"),
            "tarball URL must embed the stored name: {tarball}",
        );
        assert!(
            !tarball.contains("/drift-pkg/"),
            "tarball URL must NOT re-normalise the request parameter: {tarball}"
        );
    }

    // -----------------------------------------------------------------
    // Abbreviated per-version / dist-tag route —
    // `serve_npm_version_unified` handler-level coverage. Router-level
    // dispatch (`GET /{repo}/{pkg}/{version}` etc.) is pinned in
    // `lib.rs::tests`; these drive the shared `resolve_served_versions`
    // pipeline directly to pin the filter-leak and `latest` invariants.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn quarantined_version_404s_through_per_version_route() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.1.0",
            "pkg-1.1.0.tgz",
            "bbb",
            QuarantineStatus::Quarantined,
        );

        let trust = trust_for_tests();
        let res = serve_npm_version_unified(&ctx, "npm-test", "pkg", "1.0.0", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("released version must serve"));
        assert_eq!(res.status(), StatusCode::OK);

        let err = serve_npm_version_unified(&ctx, "npm-test", "pkg", "1.1.0", &trust, None)
            .await
            .expect_err("a quarantined version MUST 404 through the per-version route, never leak");
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn version_route_latest_excludes_served_prerelease() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.1.0-canary.0",
            "pkg-1.1.0-canary.0.tgz",
            "bbb",
            QuarantineStatus::Released,
        );

        let trust = trust_for_tests();
        let res = serve_npm_version_unified(&ctx, "npm-test", "pkg", "latest", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("latest resolution must succeed"));
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["version"].as_str().unwrap(),
            "1.0.0",
            "a prerelease must never resolve as latest via the per-version route \
             while a release is served, even though it is semver-greater"
        );
    }

    // -----------------------------------------------------------------
    // install-v1 per-version manifest fields. Without these a fresh,
    // non-lockfile install sees every version as dependency-free.
    // Asserted on the wire for BOTH repo types plus the per-version
    // route, because the two sources read from different authorities
    // (upstream packument vs. the stored publish block).
    // -----------------------------------------------------------------

    /// Seed an `artifact_metadata` row holding the per-version publish
    /// block inline (the sub-threshold shape `do_publish` writes).
    fn insert_publish_block(
        mocks: &hort_http_core::test_support::MockPorts,
        artifact_id: Uuid,
        block: serde_json::Value,
    ) {
        mocks
            .artifact_metadata
            .insert(hort_domain::entities::artifact::ArtifactMetadata {
                artifact_id,
                format: RepositoryFormat::Npm,
                metadata: block,
                metadata_blob: None,
                properties: serde_json::Value::Null,
            });
    }

    fn express_publish_block() -> serde_json::Value {
        serde_json::json!({
            "name": "pkg",
            "version": "1.0.0",
            "dependencies": {"left-pad": "^1.3.0"},
            "engines": {"node": ">=18"},
            "deprecated": "use @scope/pkg",
            // Out of contract — must not reach the wire.
            "scripts": {"test": "mocha"},
            "devDependencies": {"mocha": "^10"},
        })
    }

    /// Assert the install-v1 contract on one emitted `versions[v]`
    /// object: whitelist keys verbatim, out-of-contract keys absent, and
    /// source-absent whitelist keys absent rather than `null`.
    fn assert_install_v1_wire_shape(v: &serde_json::Value) {
        assert_eq!(v["dependencies"], serde_json::json!({"left-pad": "^1.3.0"}));
        assert_eq!(v["engines"], serde_json::json!({"node": ">=18"}));
        assert_eq!(v["deprecated"].as_str().unwrap(), "use @scope/pkg");
        assert!(v.get("scripts").is_none(), "`scripts` is out of contract");
        assert!(
            v.get("devDependencies").is_none(),
            "`devDependencies` is out of contract"
        );
        for absent in ["os", "cpu", "bin", "optionalDependencies", "funding"] {
            assert!(
                v.get(absent).is_none(),
                "`{absent}` was absent at the source and must stay absent, not null"
            );
        }
    }

    #[tokio::test]
    async fn hosted_packument_carries_install_v1_manifest_fields_from_the_publish_block() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        let artifact = insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_publish_block(&mocks, artifact.id, express_publish_block());

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("hosted serve must succeed"));
        let versions = served_versions(res).await;
        assert_install_v1_wire_shape(&versions["1.0.0"]);
    }

    #[tokio::test]
    async fn hosted_version_route_carries_install_v1_manifest_fields() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        let artifact = insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_publish_block(&mocks, artifact.id, express_publish_block());

        let trust = trust_for_tests();
        for version_or_tag in ["1.0.0", "latest"] {
            let res =
                serve_npm_version_unified(&ctx, "npm-test", "pkg", version_or_tag, &trust, None)
                    .await
                    .unwrap_or_else(|_| panic!("per-version serve must succeed"));
            let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["version"].as_str().unwrap(), "1.0.0");
            assert_install_v1_wire_shape(&json);
        }
    }

    /// A publish block above npm's 256 KB inline threshold keeps only the
    /// handler's summary on the projection row and spills the full block
    /// to CAS. The hosted arm must follow that reference — the summary
    /// alone drops most of the whitelist.
    #[tokio::test]
    async fn hosted_packument_follows_the_cas_spill_for_an_oversize_publish_block() {
        use hort_domain::ports::format_handler::FormatHandler;

        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        let artifact = insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );

        // Pad past the 256 KB threshold with an out-of-contract key so
        // the block genuinely spills the way ingest would have spilled it.
        let mut full = express_publish_block();
        full["readme"] = serde_json::json!("x".repeat(300 * 1024));
        let blob_bytes = serde_json::to_vec(&full).unwrap();
        assert!(
            blob_bytes.len() > 256 * 1024,
            "block must exceed the threshold"
        );
        let blob_hash: ContentHash = format!("{:0>64}", "abc").parse().unwrap();
        mocks.storage.insert_content(blob_hash.clone(), blob_bytes);

        // The projection row keeps only the handler's summary — which
        // drops `deprecated`, so serving it directly would be visibly wrong.
        let summary = hort_formats::npm::NpmFormatHandler.extract_metadata_summary(&full);
        assert!(summary.get("deprecated").is_none());
        mocks
            .artifact_metadata
            .insert(hort_domain::entities::artifact::ArtifactMetadata {
                artifact_id: artifact.id,
                format: RepositoryFormat::Npm,
                metadata: summary,
                metadata_blob: Some(blob_hash),
                properties: serde_json::Value::Null,
            });

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("hosted serve must succeed"));
        let versions = served_versions(res).await;
        assert_install_v1_wire_shape(&versions["1.0.0"]);
        assert!(
            versions["1.0.0"].get("readme").is_none(),
            "the blob's out-of-contract keys must not widen the served shape"
        );
    }

    #[tokio::test]
    async fn proxy_packument_carries_install_v1_manifest_fields_from_upstream() {
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());

        let mut repo = sample_repository();
        repo.key = "npm-mirror".into();
        repo.format = RepositoryFormat::Npm;
        repo.repo_type = RepositoryType::Proxy;
        repo.upstream_url = Some("https://registry.npmjs.org".into());
        repo.index_mode = IndexMode::IncludePending;
        mocks.repositories.insert(repo.clone());

        let now = Utc::now();
        mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            path_prefix: "".into(),
            upstream_url: "https://registry.npmjs.org".into(),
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
        });

        let mut upstream_version = express_publish_block();
        upstream_version["dist"] = serde_json::json!({
            "tarball": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
            "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            "shasum": "abc123",
        });
        let upstream = serde_json::json!({
            "name": "pkg",
            "versions": {"1.0.0": upstream_version},
        });
        mocks
            .upstream_proxy
            .insert_metadata("", "/pkg", serde_json::to_vec(&upstream).unwrap());

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-mirror", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("proxy unified serve must succeed"));
        let versions = served_versions(res).await;
        assert_install_v1_wire_shape(&versions["1.0.0"]);
        // The dist rewrite is unaffected by the widening.
        assert!(versions["1.0.0"]["dist"]["tarball"]
            .as_str()
            .unwrap()
            .contains("/npm/npm-mirror/pkg/-/pkg-1.0.0.tgz"));
    }

    // -----------------------------------------------------------------
    // dist-tags pass-through (proxy / hosted / virtual).
    //
    // The contract under test, in one place:
    //   1. served map = stored map ∩ served set (drop, never rewrite);
    //   2. a surviving `latest` is verbatim, a dropped/absent one falls
    //      back to the served-set derivation;
    //   3. empty served set → no `dist-tags` block;
    //   4. the per-version route resolves ANY served tag, and an unknown
    //      tag is the standard anti-enumeration 404.
    // -----------------------------------------------------------------

    /// Insert an npm Proxy repo plus the upstream mapping
    /// `fetch_with_cache` needs to resolve it.
    fn insert_proxy_repo(
        mocks: &hort_http_core::test_support::MockPorts,
        key: &str,
        mode: IndexMode,
    ) -> Repository {
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let mut repo = sample_repository();
        repo.key = key.into();
        repo.format = RepositoryFormat::Npm;
        repo.repo_type = RepositoryType::Proxy;
        repo.upstream_url = Some("https://registry.npmjs.org".into());
        repo.index_mode = mode;
        mocks.repositories.insert(repo.clone());

        let now = Utc::now();
        mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            path_prefix: "".into(),
            upstream_url: "https://registry.npmjs.org".into(),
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
        });
        repo
    }

    /// Upstream packument fixture: three versions plus a `{latest, next,
    /// beta}` tag map. The version set is deliberately release + two
    /// prereleases so a derived `latest` (1.2.3) is distinguishable from
    /// a passed-through one.
    fn upstream_with_three_tags() -> serde_json::Value {
        let version = |v: &str| {
            serde_json::json!({
                "name": "pkg",
                "version": v,
                "dist": {
                    "tarball": format!("https://registry.npmjs.org/pkg/-/pkg-{v}.tgz"),
                    "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                    "shasum": "abc123",
                },
            })
        };
        serde_json::json!({
            "name": "pkg",
            "dist-tags": {
                "latest": "1.2.3",
                "next": "2.0.0-rc.1",
                "beta": "2.0.0-beta.4",
            },
            "versions": {
                "1.2.3": version("1.2.3"),
                "2.0.0-rc.1": version("2.0.0-rc.1"),
                "2.0.0-beta.4": version("2.0.0-beta.4"),
            },
        })
    }

    #[tokio::test]
    async fn proxy_omits_only_versions_the_pull_cannot_verify() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        let good = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        let version = |v: &str, integrity: Option<&str>, shasum: Option<&str>| {
            let mut dist = serde_json::json!({
                "tarball": format!("https://registry.npmjs.org/pkg/-/pkg-{v}.tgz"),
            });
            if let Some(integrity) = integrity {
                dist["integrity"] = integrity.into();
            }
            if let Some(shasum) = shasum {
                dist["shasum"] = shasum.into();
            }
            serde_json::json!({"name": "pkg", "version": v, "dist": dist})
        };
        let upstream = serde_json::json!({
            "name": "pkg",
            "dist-tags": {"latest": "1.0.0", "legacy": "1.2.0", "mixed": "1.5.0"},
            "versions": {
                "1.0.0": version("1.0.0", Some(good), None),
                "1.1.0": version("1.1.0", None, None),
                "1.2.0": version("1.2.0", None, Some("abc123")),
                "1.3.0": version("1.3.0", Some("sha512-!!!"), None),
                "1.4.0": version("1.4.0", Some("sha384-Zm9v sha256-YmFy"), None),
                "1.5.0": version("1.5.0", Some(&format!("sha384-Zm9v {good}")), None),
            }
        });
        mocks
            .upstream_proxy
            .insert_metadata("", "/pkg", serde_json::to_vec(&upstream).unwrap());

        let source_output = select_source(&repo)
            .fetch(&ctx, &repo, "pkg", None)
            .await
            .expect("proxy source must succeed");
        assert_eq!(source_output.unverifiable_versions, 4);

        let res = serve_packument_unified(&ctx, "npm-mirror", "pkg", &trust_for_tests(), None)
            .await
            .map_err(|_| ())
            .expect("proxy serve must succeed");
        let json = body_json(res).await;
        let versions = json["versions"].as_object().unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions.contains_key("1.0.0"));
        assert!(versions.contains_key("1.5.0"));
        assert_eq!(
            json["versions"]["1.5.0"]["dist"]["integrity"],
            upstream["versions"]["1.5.0"]["dist"]["integrity"]
        );
        assert!(
            json.get("hort").is_none(),
            "terminal checksum refusals are not holds"
        );
        assert!(json["dist-tags"].get("legacy").is_none());
        assert_eq!(json["dist-tags"]["mixed"], "1.5.0");
    }

    async fn body_json(res: Response) -> serde_json::Value {
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Seed one maintainer dist-tag row for a hosted repo. npm's ref
    /// shape: namespace = package name, ref_name = tag, target = version.
    fn insert_dist_tag(
        mocks: &hort_http_core::test_support::MockPorts,
        repo_id: Uuid,
        pkg: &str,
        tag: &str,
        version: &str,
    ) {
        use hort_domain::entities::mutable_ref::{MutableRef, RefTarget};
        let now = Utc::now();
        mocks.refs.insert(MutableRef {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            namespace: pkg.into(),
            ref_name: tag.into(),
            target: RefTarget::Version(version.into()),
            created_at: now,
            updated_at: now,
        });
    }

    #[tokio::test]
    async fn proxy_null_gate_serves_upstream_dist_tags_verbatim() {
        // The transparency row: with nothing filtered out (IncludePending,
        // no local rows, no held versions) the intersection degrades to
        // identity and hort's `dist-tags` is upstream's, byte for byte.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        let upstream = upstream_with_three_tags();
        mocks
            .upstream_proxy
            .insert_metadata("", "/pkg", serde_json::to_vec(&upstream).unwrap());

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-mirror", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("proxy serve must succeed"));
        let json = body_json(res).await;
        assert_eq!(
            serde_json::to_string(&json["dist-tags"]).unwrap(),
            serde_json::to_string(&upstream["dist-tags"]).unwrap(),
            "under a null gate hort's dist-tags must be upstream's, byte for byte"
        );
    }

    /// A failed per-version status read fails the proxy serve; it does
    /// not degrade to "no status known".
    ///
    /// The degradation this replaces looked harmless — an empty status
    /// map, plus a WARN — but an empty map is not a weaker version of
    /// the truth, it is a different claim. Under `IncludePending` the
    /// filters drop only versions hort KNOWS are non-servable, so "hort
    /// knows nothing" re-advertises every quarantined, rejected and
    /// scan-indeterminate version of the package. The one condition
    /// under which the status read is most likely to fail — a stored
    /// status the domain cannot classify — is exactly the condition
    /// under which serving the upstream catalog is least safe.
    ///
    /// The sibling PyPI and cargo proxy sources carried the identical
    /// `unwrap_or_else(… Vec::new())` and were changed with this one.
    /// Their shape is held by the structural guard
    /// `crates/hort-app/tests/status_decode_fails_closed.rs`, which
    /// plants this exact expression as a scanner self-test.
    #[tokio::test]
    async fn proxy_serve_fails_when_the_status_read_fails() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        let upstream = upstream_with_three_tags();
        mocks
            .upstream_proxy
            .insert_metadata("", "/pkg", serde_json::to_vec(&upstream).unwrap());

        // Control: with the status read working, the serve succeeds and
        // advertises upstream's catalog. Without this half, the failure
        // below could be the fixture rather than the read.
        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-mirror", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("control: the proxy serve must succeed"));
        let json = body_json(res).await;
        assert!(
            json["versions"]["1.2.3"].is_object(),
            "control: upstream's catalog must be advertised"
        );

        mocks.artifacts.fail_next_package_version_status(
            hort_domain::error::DomainError::Invariant(
                "unclassifiable quarantine_status \"unscanned\"".into(),
            ),
        );

        let err = serve_packument_unified(&ctx, "npm-mirror", "pkg", &trust, None)
            .await
            .expect_err("a failed hold-state read must not serve the upstream catalog");
        assert_eq!(
            err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "the request fails; it does not serve a catalog hort could not filter"
        );
    }

    #[tokio::test]
    async fn proxy_null_gate_tag_route_resolves_next() {
        // `npm install pkg@next` — the per-version route resolves ANY
        // served tag, not just the literal `latest`.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        mocks.upstream_proxy.insert_metadata(
            "",
            "/pkg",
            serde_json::to_vec(&upstream_with_three_tags()).unwrap(),
        );

        let trust = trust_for_tests();
        let res = serve_npm_version_unified(&ctx, "npm-mirror", "pkg", "next", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("tag route must resolve"));
        assert_eq!(res.status(), StatusCode::OK);
        let json = body_json(res).await;
        assert_eq!(json["version"].as_str().unwrap(), "2.0.0-rc.1");
    }

    #[tokio::test]
    async fn unknown_tag_is_the_standard_anti_enumeration_404() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        mocks.upstream_proxy.insert_metadata(
            "",
            "/pkg",
            serde_json::to_vec(&upstream_with_three_tags()).unwrap(),
        );

        let trust = trust_for_tests();
        let err = serve_npm_version_unified(&ctx, "npm-mirror", "pkg", "canary", &trust, None)
            .await
            .expect_err("an unknown tag must 404");
        assert_eq!(err.into_response().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn tag_targeting_a_held_version_is_dropped_and_latest_derives() {
        // 1.2.3 (upstream's `latest`) is quarantined locally and `next`'s
        // target 2.0.0-rc.1 is rejected. Both tags are DROPPED, never
        // rewritten to a served version; `latest` then falls back to the
        // served-set derivation, which can only be the one survivor.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        mocks.upstream_proxy.insert_metadata(
            "",
            "/pkg",
            serde_json::to_vec(&upstream_with_three_tags()).unwrap(),
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.2.3",
            "pkg-1.2.3.tgz",
            "aaa",
            QuarantineStatus::Quarantined,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "2.0.0-rc.1",
            "pkg-2.0.0-rc.1.tgz",
            "bbb",
            QuarantineStatus::Rejected,
        );

        let trust = trust_for_tests();
        let res = serve_packument_unified(&ctx, "npm-mirror", "pkg", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("proxy serve must succeed"));
        let json = body_json(res).await;
        let tags = json["dist-tags"].as_object().unwrap();
        assert!(
            !tags.contains_key("next"),
            "a non-latest tag whose target is held is absent — no fallback: {tags:?}"
        );
        assert_eq!(
            tags["beta"].as_str().unwrap(),
            "2.0.0-beta.4",
            "the surviving tag still passes through verbatim"
        );
        assert_eq!(
            tags["latest"].as_str().unwrap(),
            "2.0.0-beta.4",
            "a dropped latest falls back to the served-set derivation, \
             NOT to upstream's held 1.2.3"
        );
        // And the held versions really are unservable through the tag route.
        assert!(
            serve_npm_version_unified(&ctx, "npm-mirror", "pkg", "next", &trust, None)
                .await
                .is_err(),
            "a dropped tag must not resolve on the per-version route"
        );
    }

    #[tokio::test]
    async fn hosted_maintainer_tags_are_served_and_resolve_on_the_tag_route() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-host", IndexMode::ReleasedOnly);
        for v in ["1.0.0", "2.0.0-rc.1"] {
            insert_artifact(
                &mocks,
                repo.id,
                "pkg",
                v,
                &format!("pkg-{v}.tgz"),
                "aaa",
                QuarantineStatus::Released,
            );
        }
        insert_dist_tag(&mocks, repo.id, "pkg", "latest", "1.0.0");
        insert_dist_tag(&mocks, repo.id, "pkg", "next", "2.0.0-rc.1");

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-host", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;
        assert_eq!(
            json["dist-tags"],
            serde_json::json!({"latest": "1.0.0", "next": "2.0.0-rc.1"}),
            "maintainer-set tags reach the wire from mutable_refs"
        );

        let res = serve_npm_version_unified(&ctx, "npm-host", "pkg", "next", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("hosted tag route must resolve"));
        assert_eq!(
            body_json(res).await["version"].as_str().unwrap(),
            "2.0.0-rc.1"
        );
    }

    #[tokio::test]
    async fn hosted_tag_pointing_at_a_held_version_is_dropped() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-host", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "2.0.0",
            "pkg-2.0.0.tgz",
            "bbb",
            QuarantineStatus::Quarantined,
        );
        // The maintainer moved `latest` onto a version that then got held.
        insert_dist_tag(&mocks, repo.id, "pkg", "latest", "2.0.0");

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-host", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;
        assert_eq!(
            json["dist-tags"]["latest"].as_str().unwrap(),
            "1.0.0",
            "a latest pointing at a held version is dropped and re-derived over \
             the served set — never served as a pointer to something we refuse"
        );
    }

    #[tokio::test]
    async fn hosted_serve_skips_a_hash_targeted_ref_in_the_npm_namespace() {
        // npm dist-tags name versions. A `RefTarget::ContentHash` row is
        // another format's data (OCI is the other consumer of this table)
        // and has no npm wire representation — it must be skipped, not
        // rendered as a version string.
        use hort_domain::entities::mutable_ref::{MutableRef, RefTarget};

        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-host", IndexMode::ReleasedOnly);
        insert_artifact(
            &mocks,
            repo.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        let now = Utc::now();
        mocks.refs.insert(MutableRef {
            id: Uuid::new_v4(),
            repository_id: repo.id,
            namespace: "pkg".into(),
            ref_name: "oci-ish".into(),
            target: RefTarget::ContentHash("a".repeat(64).parse().unwrap()),
            created_at: now,
            updated_at: now,
        });

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-host", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;
        assert_eq!(
            json["dist-tags"],
            serde_json::json!({"latest": "1.0.0"}),
            "the hash-targeted ref is skipped; only the derived latest remains"
        );
    }

    #[tokio::test]
    async fn virtual_hosted_member_tags_win_and_proxy_tags_are_suppressed() {
        // Dependency-confusion class, tag dimension: a hosted member owns
        // the name, so the proxy member is dropped WHOLE — its versions
        // and its tags. A public `next` can never shadow the internal
        // package's tags.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let hosted = insert_hosted_repo(&mocks, "npm-host", IndexMode::ReleasedOnly);
        let proxy = insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        insert_artifact(
            &mocks,
            hosted.id,
            "pkg",
            "1.0.0",
            "pkg-1.0.0.tgz",
            "aaa",
            QuarantineStatus::Released,
        );
        insert_artifact(
            &mocks,
            hosted.id,
            "pkg",
            "1.1.0",
            "pkg-1.1.0.tgz",
            "bbb",
            QuarantineStatus::Released,
        );
        insert_dist_tag(&mocks, hosted.id, "pkg", "latest", "1.0.0");
        insert_dist_tag(&mocks, hosted.id, "pkg", "next", "1.1.0");
        // The attacker's public copy — never fetched for an owned name.
        mocks.upstream_proxy.insert_metadata(
            "",
            "/pkg",
            serde_json::to_vec(&upstream_with_three_tags()).unwrap(),
        );
        insert_virtual_repo(&mocks, "npm-virt", &[&hosted, &proxy]);

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-virt", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("virtual serve must succeed")),
        )
        .await;
        assert_eq!(
            json["dist-tags"],
            serde_json::json!({"latest": "1.0.0", "next": "1.1.0"}),
            "only the owning member's tags are served"
        );
        let tags = json["dist-tags"].as_object().unwrap();
        assert!(
            !tags.contains_key("beta"),
            "the proxy member's tags are suppressed for an owned name: {tags:?}"
        );
    }

    // -----------------------------------------------------------------
    // The `hort.held` block — the catalog says "held", not "absent".
    //
    // The first test is the one to read first: it protects the property
    // the filter pipeline exists for. Its byte-level twin (the whole
    // document differs by the added key and nothing else) lives with the
    // builder, in `hort_formats::npm::index::tests`.
    // -----------------------------------------------------------------

    /// Seed an artifact in a non-servable status, with the immutable
    /// quarantine anchor the deadline is computed from. `window_start`
    /// is what `package_version_anchors` reads; `None` models a held row
    /// whose anchor was never set.
    fn insert_anchored_artifact(
        mocks: &hort_http_core::test_support::MockPorts,
        repo_id: Uuid,
        version: &str,
        status: QuarantineStatus,
        window_start: Option<chrono::DateTime<Utc>>,
    ) -> Artifact {
        let mut artifact = insert_artifact(
            mocks,
            repo_id,
            "pkg",
            version,
            &format!("pkg-{version}.tgz"),
            "aaa",
            status,
        );
        artifact.quarantine_window_start = window_start;
        mocks.artifacts.insert(artifact.clone());
        artifact
    }

    /// The held array of a served packument, or `None` when the response
    /// carries no `hort` key at all.
    fn held_block(json: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
        json.get("hort")?.get("held")?.as_array()
    }

    #[tokio::test]
    async fn naming_held_versions_does_not_change_versions_or_dist_tags() {
        // The resolution surface is untouched: a held and a rejected
        // version stay out of `versions{}` and out of `dist-tags`, so no
        // range, bare install or `latest` can resolve to one. All the
        // block does is stop the catalog being silent about them.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, repo.id, "1.0.0", QuarantineStatus::Released, None);
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            Some(Utc::now()),
        );
        insert_anchored_artifact(&mocks, repo.id, "1.2.0", QuarantineStatus::Released, None);
        insert_anchored_artifact(&mocks, repo.id, "1.3.0", QuarantineStatus::Rejected, None);

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;

        let served: Vec<&str> = json["versions"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            served,
            vec!["1.0.0", "1.2.0"],
            "the served set is exactly the servable versions — the held block adds none of \
             the withheld ones back"
        );
        assert_eq!(
            json["dist-tags"],
            serde_json::json!({"latest": "1.2.0"}),
            "dist-tags still names only a served version"
        );
    }

    #[tokio::test]
    async fn the_packument_names_each_held_version_with_its_reason() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, repo.id, "1.0.0", QuarantineStatus::Released, None);
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            Some(Utc::now()),
        );
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.2.0",
            QuarantineStatus::ScanIndeterminate,
            None,
        );

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;

        let held = held_block(&json).expect("held versions must be reported");
        let by_version: BTreeMap<&str, &str> = held
            .iter()
            .map(|e| {
                (
                    e["version"].as_str().unwrap(),
                    e["status"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            by_version,
            [("1.1.0", "quarantined"), ("1.2.0", "scan_indeterminate")]
                .into_iter()
                .collect(),
            "every version the filter withheld is named, with the reason it was withheld"
        );
    }

    #[tokio::test]
    async fn a_rejected_version_is_not_reported_as_waiting() {
        // The lie in the other direction: a version that was rejected
        // must never be described as held-until-T, whatever deadline
        // machinery is around it.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, repo.id, "1.0.0", QuarantineStatus::Released, None);
        // An anchor on the row: a rejected artifact keeps the anchor of
        // the window it was rejected during. It must still not produce
        // an `available_after`.
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.1.0",
            QuarantineStatus::Rejected,
            Some(Utc::now()),
        );

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;

        let held = held_block(&json).expect("the rejected version must be reported");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0]["version"].as_str().unwrap(), "1.1.0");
        assert_eq!(held[0]["status"].as_str().unwrap(), "rejected");
        assert!(
            held[0].get("available_after").is_none(),
            "a rejected version is not pending release: {}",
            held[0]
        );
    }

    #[tokio::test]
    async fn no_hort_key_when_nothing_is_held() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, repo.id, "1.0.0", QuarantineStatus::Released, None);
        insert_anchored_artifact(&mocks, repo.id, "2.0.0", QuarantineStatus::Released, None);

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;
        assert!(
            json.get("hort").is_none(),
            "the common packument must not grow a key: {json}"
        );
    }

    #[tokio::test]
    async fn available_after_is_the_deadline_the_tarball_route_would_use() {
        // The two surfaces must name the same instant for the same
        // artifact. `find_visible_by_path` hydrates exactly the
        // `quarantine_deadline` the tarball route turns into its
        // `Retry-After`; the packument's `available_after` must equal it.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, repo.id, "1.0.0", QuarantineStatus::Released, None);
        let anchor = Utc::now();
        let held_artifact = insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            Some(anchor),
        );

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;

        let (_repo, hydrated) = ctx
            .artifact_use_case
            .find_visible_by_path(crate::served(&ctx), &repo.key, &held_artifact.path, None)
            .await
            .unwrap_or_else(|_| panic!("the held artifact must resolve on the content path"));
        let tarball_deadline = hydrated
            .quarantine_deadline
            .expect("the content route computes a deadline for a held artifact");

        let held = held_block(&json).expect("the held version must be reported");
        let advertised = held[0]["available_after"]
            .as_str()
            .unwrap_or_else(|| panic!("a timed hold with a known anchor advertises a deadline"));
        assert_eq!(
            advertised,
            tarball_deadline.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "the catalog's `available_after` and the tarball 503's `Retry-After` must be \
             computed from the same deadline — the wire form differs only in rendering it \
             at whole-second precision, which is noise in an hours-long window"
        );
    }

    #[tokio::test]
    async fn a_held_version_with_no_anchor_is_named_without_a_guessed_deadline() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, repo.id, "1.0.0", QuarantineStatus::Released, None);
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            None,
        );

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;

        let held = held_block(&json).expect("the held version must still be named");
        assert_eq!(held[0]["status"].as_str().unwrap(), "quarantined");
        assert!(
            held[0].get("available_after").is_none(),
            "an unknown deadline is omitted, never guessed: {}",
            held[0]
        );
    }

    #[tokio::test]
    async fn the_held_block_does_not_make_a_held_version_resolvable() {
        // The abbreviated per-version / tag route resolves through the
        // FILTERED set; the held block never reaches it. A held version
        // stays the same anti-enumeration 404 it was.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, repo.id, "1.0.0", QuarantineStatus::Released, None);
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            Some(Utc::now()),
        );
        // A maintainer tag pointing at the held version — dropped by the
        // intersection, and the held block must not resurrect it.
        insert_dist_tag(&mocks, repo.id, "pkg", "next", "1.1.0");

        let trust = trust_for_tests();
        // The packument does report it as held...
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;
        assert_eq!(held_block(&json).unwrap()[0]["version"], "1.1.0");

        // ...and every resolution route still refuses it.
        for version_or_tag in ["1.1.0", "next"] {
            let err =
                serve_npm_version_unified(&ctx, "npm-test", "pkg", version_or_tag, &trust, None)
                    .await
                    .unwrap_err();
            assert_eq!(
                err.into_response().status(),
                StatusCode::NOT_FOUND,
                "`{version_or_tag}` must stay unresolvable",
            );
        }
        let res = serve_npm_version_unified(&ctx, "npm-test", "pkg", "latest", &trust, None)
            .await
            .unwrap_or_else(|_| panic!("latest must still resolve to the served version"));
        assert_eq!(body_json(res).await["version"].as_str().unwrap(), "1.0.0");
    }

    #[tokio::test]
    async fn every_version_held_still_answers_held_rather_than_absent() {
        // The production shape that cost two days: a pinned install
        // fails with 503 and the packument has an empty `versions{}`.
        // Before the block that was indistinguishable from a package
        // upstream never published.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_hosted_repo(&mocks, "npm-test", IndexMode::ReleasedOnly);
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "7.29.7",
            QuarantineStatus::Quarantined,
            Some(Utc::now()),
        );

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-test", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("hosted serve must succeed")),
        )
        .await;
        assert!(json["versions"].as_object().unwrap().is_empty());
        assert!(json.get("dist-tags").is_none());
        assert_eq!(held_block(&json).unwrap()[0]["version"], "7.29.7");
    }

    #[tokio::test]
    async fn a_proxy_repos_never_ingested_versions_are_not_reported_as_held() {
        // `ReleasedOnly` also withholds upstream versions hort has never
        // ingested — but hort has no verdict on those and no hold over
        // them, and on a proxy they are most of the catalog. They are
        // "not fetched", not "held".
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let repo = insert_proxy_repo(&mocks, "npm-mirror", IndexMode::ReleasedOnly);
        mocks.upstream_proxy.insert_metadata(
            "",
            "/pkg",
            serde_json::to_vec(&upstream_with_three_tags()).unwrap(),
        );
        // One of upstream's three versions is locally held; the other two
        // hort has never ingested.
        insert_anchored_artifact(
            &mocks,
            repo.id,
            "1.2.3",
            QuarantineStatus::Quarantined,
            Some(Utc::now()),
        );

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-mirror", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("proxy serve must succeed")),
        )
        .await;
        assert!(
            json["versions"].as_object().unwrap().is_empty(),
            "ReleasedOnly serves none of them"
        );
        let held = held_block(&json).expect("the locally-held version is reported");
        assert_eq!(held.len(), 1, "only the held one: {held:?}");
        assert_eq!(held[0]["version"], "1.2.3");
        assert_eq!(held[0]["status"], "quarantined");
    }

    #[tokio::test]
    async fn a_virtual_repo_names_its_members_held_versions_without_a_deadline() {
        // A virtual repository holds no artifact rows of its own (ADR
        // 0031), so the per-repository deadline read resolves nothing for
        // it. The member's held version is still named — the field is
        // omitted rather than fabricated.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let member = insert_hosted_repo(&mocks, "npm-host", IndexMode::ReleasedOnly);
        insert_anchored_artifact(&mocks, member.id, "1.0.0", QuarantineStatus::Released, None);
        insert_anchored_artifact(
            &mocks,
            member.id,
            "1.1.0",
            QuarantineStatus::Quarantined,
            Some(Utc::now()),
        );
        insert_virtual_repo(&mocks, "npm-virt", &[&member]);

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-virt", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("virtual serve must succeed")),
        )
        .await;
        let held = held_block(&json).expect("the member's held version is still named");
        assert_eq!(held[0]["version"], "1.1.0");
        assert_eq!(held[0]["status"], "quarantined");
        assert!(
            held[0].get("available_after").is_none(),
            "the aggregator owns no row to compute a deadline from: {}",
            held[0]
        );
    }

    #[tokio::test]
    async fn virtual_unowned_name_serves_the_proxy_members_tags() {
        // The complement: no non-proxy member owns the name, so the proxy
        // participates normally and its tag map is served.
        let (ctx, mocks) = build_mock_ctx(handle());
        let ctx = with_trust_config(&ctx, trust_config_untrusted_peer_fallback());
        let hosted = insert_hosted_repo(&mocks, "npm-host", IndexMode::ReleasedOnly);
        let proxy = insert_proxy_repo(&mocks, "npm-mirror", IndexMode::IncludePending);
        mocks.upstream_proxy.insert_metadata(
            "",
            "/pkg",
            serde_json::to_vec(&upstream_with_three_tags()).unwrap(),
        );
        // The virtual's OWN index mode drives the filter pipeline, and a
        // proxy member's never-ingested versions carry no local status —
        // `IncludePending` is what keeps them (and therefore their tags)
        // in the served set.
        let mut virt = insert_virtual_repo(&mocks, "npm-virt", &[&hosted, &proxy]);
        virt.index_mode = IndexMode::IncludePending;
        mocks.repositories.insert(virt);

        let trust = trust_for_tests();
        let json = body_json(
            serve_packument_unified(&ctx, "npm-virt", "pkg", &trust, None)
                .await
                .unwrap_or_else(|_| panic!("virtual serve must succeed")),
        )
        .await;
        assert_eq!(
            json["dist-tags"],
            serde_json::json!({
                "latest": "1.2.3",
                "next": "2.0.0-rc.1",
                "beta": "2.0.0-beta.4",
            }),
            "an unowned name serves the proxy member's tags"
        );
    }
}
