//! OCI Referrers API — `GET /v2/<name>/referrers/<digest>`.
//!
//! Spec: OCI Distribution Spec v1.1 §referrers-api.
//! Proxy referrer fetch: ADR 0027.
//!
//! # Read path
//!
//! 1. Resolve `repo_key` via `ctx.repositories`. Missing → `NAME_UNKNOWN`.
//! 2. Parse `digest_str` into a [`ContentHash`]. Malformed → 400
//!    `DIGEST_INVALID`; well-formed-but-unsupported (e.g. `sha512:`) →
//!    400 `UNSUPPORTED`.
//! 3. Call [`ContentReferenceIndex::find_by_target`] with
//!    `kind_filter = Some("oci_subject")` so the SQL predicate excludes
//!    other reference kinds at the adapter boundary. The edge targets a
//!    content hash; the subject need not have an artifact row.
//! 4. Resolve each source artifact via
//!    [`ArtifactRepository::find_by_id`] to recover `sha256` + `size` and
//!    retain only referrers whose identity path belongs to the asked name.
//!    Tombstoned source rows (NotFound) are skipped silently — the
//!    referrers index is eventual; the artifact-DELETE path's
//!    `delete_by_source` call eventually clears them.
//! 5. Drop every row whose referrer manifest this registry would
//!    refuse to serve — see the next section.
//! 6. Build descriptors from the projection, reading legacy rows through
//!    bounded CAS once. Apply `?artifactType=` to each effective type.
//! 7. Return an OCI image-index document
//!    (`application/vnd.oci.image.index.v1+json`) with one descriptor
//!    per surviving row.
//!
//! # This document names nothing it will not serve (ADR 0062)
//!
//! The referrers index is a document **hort builds**, so the
//! enforcement shape for it is omission: a referrer manifest carrying a
//! terminal status — or binding anything that does, a shared config or
//! layer blob being the population that matters — is simply not listed.
//! Before this, the index advertised such a manifest and the client's
//! subsequent pull refused it, which spends a round trip and an
//! operator's diagnosis on an answer the registry already had.
//!
//! The question has two halves and they are answered in two places for
//! one reason — cost:
//!
//! - the **own-status** half is free. Step 5 already hydrates every row
//!   through `find_visible_by_id` to recover `sha256` + `size`, and that
//!   load carries `quarantine_status`, so the test is one match on data
//!   in hand.
//! - the **closure** half is the census,
//!   `ListDeliverabilityUseCase::non_deliverable_in`, asked **once**
//!   for every row that survived the first half. One statement per
//!   request, never one per row.
//!
//! A row whose referrer is merely **quarantined** stays listed: a hold
//! is "not yet", and the per-leaf `503` is that answer. A row whose
//! referrer is not ingested at all stays listed too — absence is the
//! ordinary state of a cold pull-through, not a verdict.
//!
//! **The omission does not move the diagnosis.** Asked for the same
//! manifest directly, `GET /v2/<name>/manifests/<digest>` still answers
//! `403 DENIED` naming the subject and its rejection axis (ADR 0055):
//! the list omits, the direct ask explains. A client that can no longer
//! see the descriptor can still ask about the digest and be told why.
//!
//! A census **failure** refuses the whole request (`500`), the same
//! posture this handler already takes when a row's artifact lookup
//! fails transiently: not knowing what the index would refuse is not
//! the same as knowing it would refuse nothing (ADR 0007), and a
//! partial list silently misrepresents "what references this digest".
//!
//! # Empty results return 200, NOT 404
//!
//! The OCI spec is explicit: an unknown subject — never pushed, or
//! filtered out by `?artifactType=` — returns 200 with `manifests: []`.
//! A 404 here would create an enumeration oracle (the subject's
//! existence becomes inferrable from the response shape). The first
//! TDD test in this module pins that behaviour against regression.
//!
//! # Metric
//!
//! Every call increments `hort_content_reference_queries_total{format =
//! "oci", repository, result}` once. `result` values:
//!
//! - `success` — the handler emitted a 200 response (whether the body
//!   listed zero or many manifests).
//! - `not_found` — repository lookup returned `DomainError::NotFound`.
//! - `digest_invalid` — `digest_str` failed to parse (malformed or
//!   well-formed-but-unsupported algorithm).
//! - `error` — any other infrastructure failure (repo-lookup transient
//!   error, content-reference port error).

use std::collections::HashSet;
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use hort_app::error::AppError;
use hort_app::use_cases::repository_access::AccessLevel;
use hort_domain::entities::artifact::Artifact;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::error::DomainError;
use hort_domain::oci::{parse_oci_artifact_path, OciArtifactRole};
use hort_domain::ports::content_reference_index::ContentReference;
use hort_domain::types::ContentHash;

use super::digest::{parse_digest, DigestParse, UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE};
use super::error::OciError;
use hort_http_core::context::AppContext;

/// OCI image-index media type used as the response `Content-Type` and
/// the `mediaType` field on the response body itself.
const IMAGE_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

/// Default `mediaType` echoed back per descriptor when the row's
/// `metadata.media_type` field is missing or null. Matches the OCI v1
/// single-image manifest type — the same fallback the manifest pull
/// path uses.
///
/// **Only a row predating the projection's `media_type` key reaches it.**
/// Every row the manifest `PUT` records carries the type the referrer's own
/// document declares, or the one its structure implies when it declares none
/// (`subject_content_reference_claim`), so a row written today always holds
/// the value and this default never decides what such a referrer is.
///
/// Where it still decides, it can only be wrong one way: it lists a
/// pre-existing *index* referrer as an image manifest, and `is_index` below
/// then applies the `config_media_type` fallback for `artifactType` to a
/// document that has no config. Repairing that is a repair of those rows
/// rather than a change of this constant — the single-image type is also what
/// the serve path answers for a manifest with no stored type at all, so both
/// surfaces say the same thing about the same absent datum.
const DEFAULT_DESCRIPTOR_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// Serve the referrers list for `(repo_key, name, digest_str)`.
///
/// Public so the dispatch in [`super::lib`]'s `dispatch` function can
/// call it with the already-split `name` / `digest_str` from
/// `TailKind::Referrers`. Per the OCI spec, the response is a 200 with
/// an empty `manifests` array even when no referring manifest exists —
/// 404 is reserved for an unknown repository.
///
/// `#[tracing::instrument]` covers the multi-step fan-out (one
/// `find_by_target` query, N `find_by_id` lookups, and one batched
/// deliverability census over the survivors). `err` is
/// deliberately omitted: the handler returns 200 + `manifests: []` for
/// the common "unknown subject" case and 4xx envelopes for client
/// errors — none of those should log at ERROR. Operator-level
/// `tracing::error!` calls inside the function still surface true
/// infrastructure failures.
#[tracing::instrument(
    skip(ctx),
    fields(repo_key = %repo_key, digest = %digest_str, artifact_type = ?artifact_type_filter)
)]
pub async fn serve(
    ctx: Arc<AppContext>,
    repo_key: &str,
    name: &str,
    digest_str: &str,
    artifact_type_filter: Option<&str>,
    actor: Option<&CallerPrincipal>,
) -> Response {
    // 1. Resolve + visibility-check the repository through the new
    //    use case. Missing OR invisible-to-actor
    //    private repo collapse to NAME_UNKNOWN (anti-enumeration);
    //    transient errors → 500 INTERNAL so an operator who collapses
    //    the DB doesn't see 404s on every request.
    let repo = match ctx
        .repository_access_use_case
        .resolve(crate::served(&ctx), repo_key, actor, AccessLevel::Read)
        .await
    {
        Ok(r) => r,
        Err(AppError::Domain(DomainError::NotFound { .. })) => {
            // The request URL's `repo_key` may be syntactically valid
            // but doesn't resolve to a visible row. Use the `unknown`
            // sentinel here (subject to the toggle) so a flood of
            // made-up or invisible-private keys can't inflate the
            // metric series cardinality.
            //
            // The metric keeps its `not_found` result label: it tracks
            // repo-*resolution* failure (`DomainError::NotFound`), not the
            // HTTP status, and that outcome is identical whether the caller
            // is anonymous (now 401 + challenge) or authenticated (404).
            // The emission stays at the caller — the shared helper is pure
            // response construction (D6: no new metric labels).
            emit_metric(&repo_label(&ctx, None), "not_found");
            let path = format!("/v2/{repo_key}/{name}/referrers/{digest_str}");
            return crate::middleware::oci_auth::read_denied_response(
                &ctx,
                actor,
                &axum::http::Method::GET,
                &path,
                repo_key,
            );
        }
        Err(e) => {
            tracing::error!(
                repo_key = %repo_key,
                error = %e,
                "repo lookup failed during OCI referrers query"
            );
            // Same treatment as `not_found`: no resolved row → use the
            // `unknown` sentinel (collapses to `_all` when the toggle
            // is off).
            emit_metric(&repo_label(&ctx, None), "error");
            return OciError::Internal.into_response();
        }
    };

    // 2. Parse the path digest. Malformed → DIGEST_INVALID; non-sha256
    //    well-formed → UNSUPPORTED. Both surface as 400 but on
    //    different OCI codes.
    let target_hash: ContentHash = match parse_digest(digest_str) {
        DigestParse::Ok(h) => h,
        DigestParse::Unsupported => {
            emit_metric(&repo_label(&ctx, Some(&repo.key)), "digest_invalid");
            return OciError::Unsupported {
                message: UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE.to_string(),
            }
            .into_response();
        }
        DigestParse::Invalid { message } => {
            emit_metric(&repo_label(&ctx, Some(&repo.key)), "digest_invalid");
            return OciError::DigestInvalid { message }.into_response();
        }
    };

    // 3. Look up every reference whose target equals this digest, with
    //    the kind filter pinned at the SQL boundary so cross-`kind`
    //    rows never leak into the OCI response.
    //
    //    Routed through `ContentReferenceUseCase` (ADR 0008). The use
    //    case re-runs the visibility check internally; the redundant
    //    resolve is by design — keeping the explicit step-1 `resolve`
    //    above preserves error-precedence (NAME_UNKNOWN before
    //    DIGEST_INVALID when both are wrong) and gives the handler a
    //    clean place to emit the `not_found` metric. The repo handle
    //    returned by `find_by_visible_target` is discarded because
    //    step-1's `repo` is already in scope.
    //
    //    The edge's target is a content hash, never a namespaced subject
    //    row, so the index cannot say which name holds that subject. A
    //    referrer may be pushed before its subject exists here; checking
    //    subject existence on this read would hide that accepted push.
    let rows = match ctx
        .content_reference_use_case
        .find_by_visible_target(
            crate::served(&ctx),
            repo_key,
            &target_hash,
            Some("oci_subject"),
            actor,
        )
        .await
    {
        Ok((_repo, r)) => r,
        Err(AppError::Domain(DomainError::NotFound { .. })) => {
            // Defensive: the step-1 resolve above already drained the
            // visibility-miss path, so this branch only fires under a
            // race where the repo was deleted between our two calls.
            // Treat the same as the step-1 read-denial mapping (challenge
            // anonymous, NAME_UNKNOWN for authenticated). The metric keeps
            // its `not_found` label (repo-resolution failure, not HTTP
            // status) and stays at the caller.
            emit_metric(&repo_label(&ctx, Some(&repo.key)), "not_found");
            let path = format!("/v2/{repo_key}/{name}/referrers/{digest_str}");
            return crate::middleware::oci_auth::read_denied_response(
                &ctx,
                actor,
                &axum::http::Method::GET,
                &path,
                repo_key,
            );
        }
        Err(e) => {
            tracing::error!(
                repo_key = %repo_key,
                error = %e,
                "content_references.find_by_target failed during OCI referrers query"
            );
            emit_metric(&repo_label(&ctx, Some(&repo.key)), "error");
            return OciError::Internal.into_response();
        }
    };

    // 4. For each row, resolve the source artifact for its
    //    sha256 + size and read its OCI identity path. Tombstoned sources
    //    (NotFound) drop silently —
    //    the index is eventual and the artifact-DELETE path's
    //    `delete_by_source` is the authoritative cleanup.  Other
    //    errors (transient DB) abort the whole request as 500 because
    //    a partial response would silently misrepresent "what
    //    references this digest".
    //
    //    The same hydration answers the own-status half of ADR 0062:
    //    the load carries `quarantine_status`, so a terminally rejected
    //    referrer is dropped here for the cost of one match — no query,
    //    no read. Its closure is asked about once, below.
    let mut candidates: Vec<(&ContentReference, Artifact)> = Vec::new();
    for row in &rows {
        // Visibility-aware row hydration (ADR 0008). Repo visibility was
        // already proved at step 1; routing through `find_visible_by_id`
        // keeps the call shape uniform across the crate. A tombstoned
        // source surfaces as `Artifact NotFound`, dropped silently.
        let (_repo, artifact) = match ctx
            .artifact_use_case
            .find_visible_by_id(crate::served(&ctx), row.source_artifact_id, actor)
            .await
        {
            Ok(t) => t,
            Err(AppError::Domain(DomainError::NotFound { .. })) => {
                tracing::debug!(
                    source_artifact_id = %row.source_artifact_id,
                    "referrers row points at a tombstoned (or invisible) artifact; skipping"
                );
                continue;
            }
            Err(e) => {
                tracing::error!(
                    source_artifact_id = %row.source_artifact_id,
                    error = %e,
                    "artifact lookup failed during referrers projection"
                );
                emit_metric(&repo_label(&ctx, Some(&repo.key)), "error");
                return OciError::Internal.into_response();
            }
        };

        // `kind` is an indexed column on the edge and was filtered by SQL.
        // The name is absent from that edge: its authority is the hydrated
        // artifact's identity path, so this filter belongs after hydration —
        // and it is the only authority, which is why the projection no longer
        // carries a copy.
        //
        // A path with no name is a row from before the name moved into the
        // identity key, which `migrations/047_oci_artifact_paths_carry_the_name.sql`
        // rewrote and left only where it could not. Its namespace is unknown,
        // and unknown is not the asked name: listing it under every name is
        // exactly the cross-name reachability the name-scoped identity closes.
        let Some(path) = parse_oci_artifact_path(&artifact.path) else {
            continue;
        };
        if path.role != OciArtifactRole::Manifest || path.name != Some(name) {
            continue;
        }

        // A terminal verdict means never, so the descriptor is not
        // minted. A hold (`Quarantined`) means "not yet" and stays
        // listed — the per-leaf `503` is that answer, and ADR 0062
        // decision 3 leaves the per-child model standing for holds.
        if artifact.quarantine_status.is_terminal() {
            tracing::debug!(
                source_artifact_id = %artifact.id,
                referrer = %artifact.sha256_checksum,
                status = %artifact.quarantine_status,
                "referrers index omitting a referrer whose own status is terminal"
            );
            continue;
        }

        candidates.push((row, artifact));
    }

    // 5. The closure half, batched: one census for the whole surviving
    //    set. The candidates' own statuses are already known
    //    non-terminal, so what this adds is "does any of this
    //    referrer's own closure carry a terminal status" — a shared
    //    config or layer blob being the population the rule is about.
    //
    //    Asked once with every surviving hash rather than once per row:
    //    the census is a single statement over the membership
    //    projection, and a per-row fan-out would put one round trip on
    //    every descriptor of every referrers request.
    let withheld: HashSet<ContentHash> = if candidates.is_empty() {
        // Nothing to ask about. Not merely an optimisation: the port
        // contract is that an empty candidate set never reaches the
        // database.
        HashSet::new()
    } else {
        let hashes: Vec<ContentHash> = candidates
            .iter()
            .map(|(_row, artifact)| artifact.sha256_checksum.clone())
            .collect();
        match ctx
            .list_deliverability_use_case
            .non_deliverable_in(repo.id, &hashes)
            .await
        {
            Ok(set) => set,
            Err(e) => {
                tracing::error!(
                    repo_key = %repo.key,
                    candidate_count = hashes.len(),
                    error = %e,
                    "referrers deliverability census failed; refusing to serve an index that \
                     may name what the pull would refuse"
                );
                emit_metric(&repo_label(&ctx, Some(&repo.key)), "error");
                return OciError::Internal.into_response();
            }
        }
    };

    // 6. Mint one descriptor per surviving row.
    let mut manifests: Vec<serde_json::Value> = Vec::new();
    for (row, artifact) in candidates {
        if withheld.contains(&artifact.sha256_checksum) {
            // The mandatory server-side line for an omission the client
            // cannot see: the hidden-descriptor cost ADR 0062 accepts is
            // paid by the client, and an operator must still be able to
            // tell a withheld referrer from one that was never pushed.
            // The census names the count, this names the referrer.
            tracing::debug!(
                source_artifact_id = %artifact.id,
                referrer = %artifact.sha256_checksum,
                "referrers index omitting a referrer whose closure carries a terminal status"
            );
            continue;
        }

        let media_type = row
            .metadata
            .get("media_type")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_DESCRIPTOR_MEDIA_TYPE)
            .to_string();

        // A versioned projection declares absent cache keys as genuinely absent.
        // An unmarked row predates that declaration, so derive both cached fields
        // from one parse of one bounded CAS read. The cap prevents a legacy row
        // from turning a list request into an unbounded allocation.
        let legacy_manifest = if row
            .metadata
            .get("projection_version")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            >= 1
        {
            None
        } else {
            let bytes = match ctx
                .artifact_use_case
                .read_content_for_projection(
                    &artifact.sha256_checksum,
                    super::manifests::MANIFEST_PROJECTION_READ_CAP_BYTES,
                )
                .await
            {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::error!(
                        referrer = %artifact.sha256_checksum,
                        error = %e,
                        "legacy referrer manifest CAS read failed"
                    );
                    emit_metric(&repo_label(&ctx, Some(&repo.key)), "error");
                    return OciError::Internal.into_response();
                }
            };
            match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(manifest) => Some(manifest),
                Err(e) => {
                    tracing::error!(
                        referrer = %artifact.sha256_checksum,
                        error = %e,
                        "legacy referrer manifest JSON parse failed"
                    );
                    emit_metric(&repo_label(&ctx, Some(&repo.key)), "error");
                    return OciError::Internal.into_response();
                }
            }
        };

        let is_index = super::manifests_write::is_index_media_type(&media_type);
        let artifact_type = row
            .metadata
            .get("artifact_type")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                if is_index {
                    None
                } else if let Some(manifest) = &legacy_manifest {
                    manifest
                        .pointer("/config/mediaType")
                        .and_then(serde_json::Value::as_str)
                } else {
                    row.metadata
                        .get("config_media_type")
                        .and_then(serde_json::Value::as_str)
                }
            });

        if artifact_type.is_none() && !is_index {
            // An intact object without a declarable fallback has an invalid data
            // shape, not a read failure. Refusing it would lose the whole list
            // to one descriptor's missing field.
            tracing::warn!(
                referrer = %artifact.sha256_checksum,
                "referrer manifest has no declared artifact type or config media type"
            );
        }

        // The query filters the spec-defined effective type, including a
        // manifest's config-media-type fallback. An index with no type has
        // nothing that can match a requested value.
        if artifact_type_filter.is_some_and(|filter| artifact_type != Some(filter)) {
            continue;
        }

        let mut descriptor = serde_json::json!({
            "mediaType": media_type,
            "digest": format!("sha256:{}", artifact.sha256_checksum.as_ref()),
            "size": artifact.size_bytes,
        });

        // Empty or missing artifactType falls back to config mediaType for a
        // manifest when available; otherwise the descriptor omits it. The
        // referring object's own mediaType determines which fallback applies.
        if let Some(at) = artifact_type {
            descriptor
                .as_object_mut()
                .expect("descriptor is a JSON object by construction")
                .insert(
                    "artifactType".to_string(),
                    serde_json::Value::String(at.to_string()),
                );
        }

        let annotations = legacy_manifest
            .as_ref()
            .unwrap_or(&row.metadata)
            .get("annotations");
        if let Some(annotations) = annotations {
            descriptor
                .as_object_mut()
                .expect("descriptor is a JSON object by construction")
                .insert("annotations".to_string(), annotations.clone());
        }

        manifests.push(descriptor);
    }

    // 7. Build the OCI image-index envelope. Empty `manifests` is the
    //    spec-mandated shape for "no referrers" — NOT 404, and that
    //    holds just as much when the list is empty because every
    //    candidate was omitted as when nothing referenced the subject.
    //    A 404 in the first case would make the omission itself an
    //    enumeration oracle.
    let body = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": IMAGE_INDEX_MEDIA_TYPE,
        "manifests": manifests,
    });
    emit_metric(&repo_label(&ctx, Some(&repo.key)), "success");

    let bytes = serde_json::to_vec(&body)
        .expect("OCI image-index envelope serialises to JSON without failure");
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(IMAGE_INDEX_MEDIA_TYPE),
    );
    if artifact_type_filter.is_some() {
        headers.insert(
            "oci-filters-applied",
            HeaderValue::from_static("artifactType"),
        );
    }
    (StatusCode::OK, headers, Body::from(bytes)).into_response()
}

/// Resolve the `repository` metric label per the workspace-wide
/// `METRICS_INCLUDE_REPOSITORY_LABEL` toggle.
///
/// Mirrors the rule documented in `docs/metrics-catalog.md`:
///
/// - Toggle off → [`hort_app::metrics::values::REPOSITORY_ALL`] (`"_all"`)
///   collapses every series into a single line, regardless of which
///   repo or whether the lookup succeeded. Same shape as
///   [`super::upload_session::resolve_repo_label`] uses; centralising
///   the toggle check here avoids drift between the two emitters.
/// - Toggle on, `key = Some(k)` → emit `k` verbatim. Cardinality is
///   bounded by the operator-controlled set of repository keys.
/// - Toggle on, `key = None` → emit
///   [`hort_app::metrics::values::REPOSITORY_UNKNOWN`] (`"unknown"`).
///   Used when the repository lookup itself failed (NotFound or
///   transient error): the request URL's `repo_key` may be valid
///   syntax but doesn't resolve to a row, and emitting an unbounded
///   set of made-up keys would defeat the cardinality bound the
///   toggle exists to enforce.
///
/// Synchronous (no DB roundtrip) because every caller already has the
/// repo resolved or knows the lookup failed; the async variant in
/// [`super::upload_session::resolve_repo_label`] exists for sites that
/// only have a `repo_id` and is intentionally distinct.
fn repo_label(ctx: &AppContext, key: Option<&str>) -> String {
    if !ctx.include_repository_label {
        return hort_app::metrics::values::REPOSITORY_ALL.to_string();
    }
    match key {
        Some(k) => k.to_string(),
        None => hort_app::metrics::values::REPOSITORY_UNKNOWN.to_string(),
    }
}

/// Emit `hort_content_reference_queries_total{format="oci", repository,
/// result}` once per call. Centralised so every exit path in [`serve`]
/// fires exactly one counter increment with the matching `result`
/// label. The `repository` value is pre-resolved by [`repo_label`] —
/// callers MUST funnel through that helper so the
/// `METRICS_INCLUDE_REPOSITORY_LABEL` toggle is honoured at every exit.
fn emit_metric(repository: &str, result: &str) {
    metrics::counter!(
        "hort_content_reference_queries_total",
        "format" => "oci",
        "repository" => repository.to_string(),
        "result" => result.to_string(),
    )
    .increment(1);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::Utc;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshot};
    use metrics_util::{CompositeKey, MetricKind};
    use uuid::Uuid;

    use hort_app::use_cases::test_support::{
        persisted_artifact_rejected, sample_artifact, sample_repository, MockArtifactRepository,
        MockContentReferenceIndex, MockEventStore, MockListDeliverabilityCensus,
        MockRepositoryRepository, MockStoragePort,
    };
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::repository::{Repository, RepositoryFormat};
    use hort_domain::events::{RejectionReason, StreamId};
    use hort_domain::ports::content_reference_index::ContentReference;

    use hort_http_core::test_support::build_mock_ctx;

    /// The OCI name these tests ask the referrers list for. Named because a
    /// referrer belongs to the list of the name on its own identity path —
    /// which is the authority, and the only one, now that the `oci_subject`
    /// projection carries no copy of it.
    const ASKED_NAME: &str = "library/nginx";

    // -------------------- Harness --------------------

    struct Harness {
        ctx: Arc<AppContext>,
        artifacts: Arc<MockArtifactRepository>,
        repositories: Arc<MockRepositoryRepository>,
        content_references: Arc<MockContentReferenceIndex>,
        /// CAS, for the paired assertions that drive the **manifest**
        /// route beside this one: the direct ask derives its closure
        /// from the manifest's own bytes (ADR 0062's refusal shape),
        /// while this surface derives it from the membership projection
        /// (its omission shape). A test that asserts both halves has to
        /// seed both inputs, and that asymmetry is the decision rather
        /// than a fixture accident.
        storage: Arc<MockStoragePort>,
        /// Artifact streams, for seeding the `ArtifactRejected` the
        /// rejection **axis** is derived from. Nothing on this surface
        /// reads it — a referrers descriptor carries no verdict — but
        /// the direct ask does, and the pairing is the point.
        events: Arc<MockEventStore>,
        /// The list-surface census the closure half runs through.
        /// Handles for its two assertions: the batching count, and the
        /// candidate set the one call carried.
        list_deliverability: Arc<MockListDeliverabilityCensus>,
    }

    fn harness() -> Harness {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (ctx, mocks) = build_mock_ctx(handle);
        Harness {
            ctx,
            artifacts: mocks.artifacts,
            repositories: mocks.repositories,
            content_references: mocks.content_references,
            storage: mocks.storage,
            events: mocks.events,
            list_deliverability: mocks.list_deliverability,
        }
    }

    fn oci_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.format = RepositoryFormat::Oci;
        r
    }

    fn run<F, T>(f: F) -> T
    where
        F: std::future::Future<Output = T>,
    {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    // A valid sha256 hex value used as the path digest in tests.
    const SUBJECT_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn subject_hash() -> ContentHash {
        SUBJECT_HEX.parse().unwrap()
    }

    fn seed_subject(artifacts: &MockArtifactRepository, repo_id: Uuid, name: &str) {
        let path = format!("manifests/{name}/sha256:{SUBJECT_HEX}");
        if artifacts
            .snapshot_all()
            .into_iter()
            .any(|a| a.repository_id == repo_id && a.path == path)
        {
            return;
        }
        let mut subject = sample_artifact(QuarantineStatus::None);
        subject.repository_id = repo_id;
        subject.name = name.to_string();
        subject.sha256_checksum = subject_hash();
        subject.path = path;
        artifacts.insert(subject);
    }

    /// Seed a referrer with a synthetic sha256 derived from `seed` and a
    /// content-reference row that points at the subject digest and carries
    /// the supplied artifact_type / media_type
    /// metadata. Async because the [`ContentReferenceIndex::insert`]
    /// port returns a future — calling it from a sync helper would
    /// require nesting tokio runtimes (which panics).
    async fn seed_referrer(
        artifacts: &MockArtifactRepository,
        content_references: &MockContentReferenceIndex,
        repo_id: Uuid,
        seed: u8,
        size: i64,
        artifact_type: Option<&str>,
        media_type: Option<&str>,
    ) -> (Uuid, ContentHash) {
        // Build a unique 64-char hex per seed by repeating the byte.
        let hex: String = format!("{seed:02x}").repeat(32);
        let hash: ContentHash = hex.parse().unwrap();

        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.sha256_checksum = hash.clone();
        a.size_bytes = size;
        a.path = format!("manifests/{ASKED_NAME}/sha256:{hex}");
        let id = a.id;
        artifacts.insert(a);

        let mut metadata = serde_json::Map::new();
        metadata.insert("projection_version".into(), serde_json::json!(1));
        metadata.insert(
            "config_media_type".into(),
            serde_json::json!("application/vnd.oci.image.config.v1+json"),
        );
        if let Some(at) = artifact_type {
            metadata.insert("artifact_type".into(), serde_json::Value::String(at.into()));
        }
        if let Some(mt) = media_type {
            metadata.insert("media_type".into(), serde_json::Value::String(mt.into()));
        }

        let row = ContentReference {
            source_artifact_id: id,
            target_content_hash: subject_hash(),
            kind: "oci_subject".into(),
            metadata: serde_json::Value::Object(metadata),
            repository_id: repo_id,
            recorded_at: Utc::now(),
        };
        // Insert directly via the port — the production write path is
        // exercised by the manifest_write tests; here we only need the
        // read-side projection to be primed.
        content_references.insert(row).await.unwrap();

        (id, hash)
    }

    async fn replace_referrer_metadata(
        content_references: &MockContentReferenceIndex,
        repo_id: Uuid,
        source_artifact_id: Uuid,
        metadata: serde_json::Value,
    ) {
        content_references
            .insert(ContentReference {
                source_artifact_id,
                target_content_hash: subject_hash(),
                kind: "oci_subject".into(),
                metadata,
                repository_id: repo_id,
                recorded_at: Utc::now(),
            })
            .await
            .unwrap();
    }

    // -------------------- Metrics helpers --------------------

    type MetricEntry = (
        CompositeKey,
        Option<metrics::Unit>,
        Option<metrics::SharedString>,
        DebugValue,
    );

    fn capture<T, F>(f: F) -> (Snapshot, T)
    where
        F: FnOnce() -> T,
    {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let out = metrics::with_local_recorder(&recorder, f);
        (snapshotter.snapshot(), out)
    }

    fn find_counter<'a>(
        entries: &'a [MetricEntry],
        name: &str,
        expected: &[(&str, &str)],
    ) -> Option<&'a DebugValue> {
        entries.iter().find_map(|(ck, _, _, dv)| {
            if ck.kind() != MetricKind::Counter || ck.key().name() != name {
                return None;
            }
            let ok = expected
                .iter()
                .all(|(k, v)| ck.key().labels().any(|l| l.key() == *k && l.value() == *v));
            ok.then_some(dv)
        })
    }

    use hort_domain::ports::content_reference_index::ContentReferenceIndex;

    // -------------------- 1. Empty result → 200 manifests:[] --------------------

    /// THE first TDD test, per the backlog ("regressions slip in as
    /// 404"). An unknown subject returns 200 + the OCI image-index
    /// content-type + an empty manifests array.
    #[test]
    fn empty_result_returns_200_with_empty_manifests_array() {
        let (snapshot, (status, content_type, body)) = capture(|| {
            run(async {
                let h = harness();
                h.repositories.insert(oci_repo("myrepo"));
                let resp = serve(
                    h.ctx,
                    "myrepo",
                    "library/nginx",
                    &format!("sha256:{SUBJECT_HEX}"),
                    None,
                    None,
                )
                .await;
                let status = resp.status();
                let content_type = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .map(|v| v.to_str().unwrap().to_string());
                let body = axum::body::to_bytes(resp.into_body(), 8 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                (status, content_type, body)
            })
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some(IMAGE_INDEX_MEDIA_TYPE));
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["schemaVersion"], 2);
        assert_eq!(parsed["mediaType"], IMAGE_INDEX_MEDIA_TYPE);
        let manifests = parsed["manifests"]
            .as_array()
            .expect("manifests must be an array, even when empty");
        assert!(
            manifests.is_empty(),
            "empty result must emit `manifests: []`, not 404"
        );

        // Metric: result=success, even on empty list — the call
        // succeeded; emptiness is a property of the data, not the
        // request.
        let entries: Vec<MetricEntry> = snapshot.into_vec();
        let counter = find_counter(
            &entries,
            "hort_content_reference_queries_total",
            &[
                ("format", "oci"),
                ("repository", "myrepo"),
                ("result", "success"),
            ],
        )
        .expect("hort_content_reference_queries_total{result=success} must fire on 200");
        assert_eq!(*counter, DebugValue::Counter(1));
    }

    // -------------------- 2. One referrer (no filter) --------------------

    #[test]
    fn one_referrer_unfiltered_returns_one_manifest_entry() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (_id, _hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0xab,
                512,
                Some("application/vnd.example.signature"),
                Some("application/vnd.oci.image.manifest.v1+json"),
            )
            .await;
            let resp = serve(
                h.ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{SUBJECT_HEX}"),
                None,
                None,
            )
            .await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::OK);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let manifests = parsed["manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(
            manifests[0]["digest"],
            format!("sha256:{}", "ab".repeat(32))
        );
        assert_eq!(manifests[0]["size"], 512);
        assert_eq!(
            manifests[0]["mediaType"],
            "application/vnd.oci.image.manifest.v1+json"
        );
        assert_eq!(
            manifests[0]["artifactType"],
            "application/vnd.example.signature"
        );
    }

    #[test]
    fn scoped_referrer_is_listed_only_under_its_path_name_and_filtered_empty_is_200() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0xa1,
                512,
                None,
                None,
            )
            .await;
            let mut referrer = h.artifacts.get(id).unwrap();
            referrer.path = format!("manifests/library/nginx/sha256:{}", hash.as_ref());
            h.artifacts.insert(referrer);
            seed_subject(&h.artifacts, repo_id, "other/thing");

            let under_own_name = referrers_manifests(h.ctx.clone()).await;
            assert_eq!(under_own_name.len(), 1);
            assert_eq!(
                under_own_name[0]["digest"],
                format!("sha256:{}", hash.as_ref())
            );
            assert!(
                referrers_manifests_for_name(h.ctx, "other/thing")
                    .await
                    .is_empty(),
                "a list emptied by name filtering remains 200 with manifests: []"
            );
        });
    }

    #[test]
    fn referrer_path_name_wins_over_artifact_name_and_projected_name() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0xa2,
                512,
                None,
                None,
            )
            .await;
            let mut referrer = h.artifacts.get(id).unwrap();
            referrer.path = format!("manifests/library/nginx/sha256:{}", hash.as_ref());
            referrer.name = "stored/name".into();
            h.artifacts.insert(referrer);
            replace_referrer_metadata(
                &h.content_references,
                repo_id,
                id,
                serde_json::json!({
                    "projection_version": 1,
                    "name": "projected/name",
                    "config_media_type": "application/vnd.oci.image.config.v1+json",
                }),
            )
            .await;
            seed_subject(&h.artifacts, repo_id, "projected/name");
            seed_subject(&h.artifacts, repo_id, "stored/name");

            let manifests = referrers_manifests(h.ctx.clone()).await;
            assert_eq!(manifests.len(), 1);
            assert_eq!(manifests[0]["digest"], format!("sha256:{}", hash.as_ref()));
            assert!(referrers_manifests_for_name(h.ctx.clone(), "stored/name")
                .await
                .is_empty());
            assert!(referrers_manifests_for_name(h.ctx, "projected/name")
                .await
                .is_empty());
        });
    }

    #[test]
    fn a_name_free_referrer_is_listed_under_no_name() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, _hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0xa3,
                512,
                None,
                None,
            )
            .await;
            // A row from before the name moved into the identity key — the
            // shape `migrations/047_oci_artifact_paths_carry_the_name.sql`
            // rewrote, and left only where it could not.
            let mut referrer = h.artifacts.get(id).unwrap();
            referrer.path = format!("manifests/sha256:{}", referrer.sha256_checksum.as_ref());
            h.artifacts.insert(referrer);
            seed_subject(&h.artifacts, repo_id, "other/thing");

            assert!(
                referrers_manifests(h.ctx.clone()).await.is_empty(),
                "unknown is not the asked name, so the list it belongs to is no name's"
            );
            assert!(
                referrers_manifests_for_name(h.ctx, "other/thing")
                    .await
                    .is_empty(),
                "and listing it under every name is the cross-name reachability the \
                 name-scoped identity closes"
            );
        });
    }

    /// A pushed referrer must be discoverable even when the subject has not
    /// been pushed. Re-adding a subject-existence gate would hide a valid
    /// referrer until its subject arrives, violating the OCI Referrers API.
    #[test]
    fn pushed_referrer_is_discoverable_without_subject_in_asked_name() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0xa4,
                512,
                None,
                None,
            )
            .await;
            let mut referrer = h.artifacts.get(id).unwrap();
            referrer.path = format!("manifests/library/nginx/sha256:{}", hash.as_ref());
            h.artifacts.insert(referrer);
            assert!(h
                .artifacts
                .snapshot_all()
                .iter()
                .all(|artifact| artifact.sha256_checksum != subject_hash()));
            let manifests = referrers_manifests(h.ctx.clone()).await;
            assert_eq!(
                manifests.len(),
                1,
                "a subject absent entirely cannot hide its referrer"
            );
            assert_eq!(manifests[0]["digest"], format!("sha256:{}", hash.as_ref()));

            seed_subject(&h.artifacts, repo_id, "other/thing");
            let manifests = referrers_manifests(h.ctx.clone()).await;
            assert_eq!(
                manifests.len(),
                1,
                "a subject under another name cannot hide its referrer"
            );
            assert_eq!(manifests[0]["digest"], format!("sha256:{}", hash.as_ref()));
            assert!(
                referrers_manifests_for_name(h.ctx, "other/thing")
                    .await
                    .is_empty(),
                "the referrer itself has no identity under other/thing"
            );
        });
    }

    // -------------------- 3. Two referrers + artifactType filter --------------------

    #[test]
    fn two_referrers_with_artifact_type_filter_returns_only_matching_subset() {
        let (status, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // Referrer A — `application/vnd.spdx+json`. Should match.
            seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x11,
                100,
                Some("application/vnd.spdx+json"),
                Some("application/vnd.oci.image.manifest.v1+json"),
            )
            .await;
            // Referrer B — `application/vnd.cyclonedx+json`. Should be
            // filtered out.
            seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x22,
                200,
                Some("application/vnd.cyclonedx+json"),
                Some("application/vnd.oci.image.manifest.v1+json"),
            )
            .await;
            let resp = serve(
                h.ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{SUBJECT_HEX}"),
                Some("application/vnd.spdx+json"),
                None,
            )
            .await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::OK);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let manifests = parsed["manifests"].as_array().unwrap();
        assert_eq!(
            manifests.len(),
            1,
            "filter must keep ONLY the matching subset"
        );
        // The only surviving entry must be the SPDX referrer (digest
        // built from byte 0x11).
        assert_eq!(
            manifests[0]["digest"],
            format!("sha256:{}", "11".repeat(32))
        );
        assert_eq!(manifests[0]["artifactType"], "application/vnd.spdx+json");
    }

    #[test]
    fn marked_descriptors_use_declared_type_or_kind_specific_fallback_without_cas_reads() {
        run(async {
            let manifest = "application/vnd.oci.image.manifest.v1+json";
            let index = "application/vnd.oci.image.index.v1+json";
            for (media_type, declared_type, expected_type, annotations) in [
                (
                    manifest,
                    Some("application/vnd.example.sbom"),
                    Some("application/vnd.example.sbom"),
                    true,
                ),
                (
                    manifest,
                    None,
                    Some("application/vnd.example.config"),
                    false,
                ),
                (
                    manifest,
                    Some(""),
                    Some("application/vnd.example.config"),
                    false,
                ),
                (
                    index,
                    Some("application/vnd.example.index"),
                    Some("application/vnd.example.index"),
                    true,
                ),
                (index, None, None, false),
                (index, Some(""), None, false),
            ] {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let (id, _) = seed_referrer(
                    &h.artifacts,
                    &h.content_references,
                    repo_id,
                    0x70,
                    512,
                    declared_type,
                    Some(media_type),
                )
                .await;
                let mut metadata = serde_json::json!({
                    "projection_version": 1,
                    "media_type": media_type,
                    "config_media_type": "application/vnd.example.config",
                    "artifact_type": declared_type,
                });
                if annotations {
                    metadata["annotations"] =
                        serde_json::json!({"org.example.note": "from-referrer"});
                }
                if media_type == index {
                    metadata
                        .as_object_mut()
                        .unwrap()
                        .remove("config_media_type");
                }
                replace_referrer_metadata(&h.content_references, repo_id, id, metadata).await;
                let resp = serve(
                    h.ctx,
                    "myrepo",
                    "library/nginx",
                    &format!("sha256:{SUBJECT_HEX}"),
                    None,
                    None,
                )
                .await;
                assert_eq!(resp.status(), StatusCode::OK);
                assert!(resp.headers().get("OCI-Filters-Applied").is_none());
                let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
                    .await
                    .unwrap();
                let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let descriptor = &parsed["manifests"][0];
                assert_eq!(descriptor["mediaType"], media_type);
                assert_eq!(
                    descriptor.get("artifactType").and_then(|v| v.as_str()),
                    expected_type
                );
                assert_eq!(descriptor.get("annotations").is_some(), annotations);
                if annotations {
                    assert_eq!(
                        descriptor["annotations"]["org.example.note"],
                        "from-referrer"
                    );
                }
                assert_eq!(
                    h.storage.get_call_count(),
                    0,
                    "marked {media_type} must trust absent cache keys"
                );
            }
        });
    }

    #[test]
    fn filter_matches_effective_manifest_type_and_discloses_application() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, _) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x71,
                512,
                Some(""),
                Some("application/vnd.oci.image.manifest.v1+json"),
            )
            .await;
            replace_referrer_metadata(
                &h.content_references,
                repo_id,
                id,
                serde_json::json!({
                    "projection_version": 1,
                    "media_type": "application/vnd.oci.image.manifest.v1+json",
                    "artifact_type": "",
                    "config_media_type": "application/vnd.example.config",
                }),
            )
            .await;
            let resp = serve(
                h.ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{SUBJECT_HEX}"),
                Some("application/vnd.example.config"),
                None,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers()["OCI-Filters-Applied"], "artifactType");
            let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["manifests"].as_array().unwrap().len(), 1);
            assert_eq!(
                parsed["manifests"][0]["artifactType"],
                "application/vnd.example.config"
            );
            assert_eq!(h.storage.get_call_count(), 0);
        });
    }

    #[test]
    fn legacy_row_reads_once_for_config_type_and_annotations() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x72,
                512,
                None,
                Some("application/vnd.oci.image.manifest.v1+json"),
            )
            .await;
            replace_referrer_metadata(
                &h.content_references,
                repo_id,
                id,
                serde_json::json!({
                    "media_type": "application/vnd.oci.image.manifest.v1+json",
                }),
            )
            .await;
            h.storage.insert_content(
                hash,
                serde_json::to_vec(&serde_json::json!({
                    "config": {"mediaType": "application/vnd.example.legacy-config"},
                    "annotations": {"org.example.note": "legacy"},
                }))
                .unwrap(),
            );
            let resp = serve(
                h.ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{SUBJECT_HEX}"),
                None,
                None,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                parsed["manifests"][0]["artifactType"],
                "application/vnd.example.legacy-config"
            );
            assert_eq!(
                parsed["manifests"][0]["annotations"]["org.example.note"],
                "legacy"
            );
            assert_eq!(h.storage.get_call_count(), 1);
        });
    }

    #[test]
    fn legacy_index_reads_once_and_omits_missing_artifact_type() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x74,
                512,
                Some(""),
                Some("application/vnd.oci.image.index.v1+json"),
            )
            .await;
            replace_referrer_metadata(
                &h.content_references,
                repo_id,
                id,
                serde_json::json!({
                    "media_type": "application/vnd.oci.image.index.v1+json",
                    "artifact_type": "",
                }),
            )
            .await;
            h.storage.insert_content(
                hash,
                serde_json::to_vec(&serde_json::json!({
                    "annotations": {"org.example.note": "index"},
                }))
                .unwrap(),
            );
            let resp = serve(
                h.ctx,
                "myrepo",
                "library/nginx",
                &format!("sha256:{SUBJECT_HEX}"),
                None,
                None,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
                .await
                .unwrap();
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(parsed["manifests"][0].get("artifactType").is_none());
            assert_eq!(
                parsed["manifests"][0]["annotations"]["org.example.note"],
                "index"
            );
            assert_eq!(h.storage.get_call_count(), 1);
        });
    }

    fn assert_undeclarable_manifest_type_is_listed(marked: bool, expected_reads: usize) {
        let (snapshot, (unfiltered, reads_after_unfiltered, filtered, total_reads)) =
            capture(|| {
                run(async {
                    let h = harness();
                    let repo = oci_repo("myrepo");
                    let repo_id = repo.id;
                    h.repositories.insert(repo);
                    let (id, hash) = seed_referrer(
                        &h.artifacts,
                        &h.content_references,
                        repo_id,
                        0x75,
                        512,
                        None,
                        Some("application/vnd.oci.image.manifest.v1+json"),
                    )
                    .await;
                    let metadata = if marked {
                        serde_json::json!({
                            "projection_version": 1,
                            "media_type": "application/vnd.oci.image.manifest.v1+json",
                        })
                    } else {
                        serde_json::json!({
                            "media_type": "application/vnd.oci.image.manifest.v1+json",
                        })
                    };
                    replace_referrer_metadata(&h.content_references, repo_id, id, metadata).await;
                    if !marked {
                        h.storage.insert_content(hash, b"{}".to_vec());
                    }

                    let response = serve(
                        h.ctx.clone(),
                        "myrepo",
                        "library/nginx",
                        &format!("sha256:{SUBJECT_HEX}"),
                        None,
                        None,
                    )
                    .await;
                    assert_eq!(response.status(), StatusCode::OK);
                    let unfiltered = axum::body::to_bytes(response.into_body(), 16 * 1024)
                        .await
                        .unwrap();
                    let reads_after_unfiltered = h.storage.get_call_count();

                    let response = serve(
                        h.ctx,
                        "myrepo",
                        "library/nginx",
                        &format!("sha256:{SUBJECT_HEX}"),
                        Some("application/vnd.example.other"),
                        None,
                    )
                    .await;
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.headers()["OCI-Filters-Applied"], "artifactType");
                    let filtered = axum::body::to_bytes(response.into_body(), 16 * 1024)
                        .await
                        .unwrap();
                    (
                        unfiltered,
                        reads_after_unfiltered,
                        filtered,
                        h.storage.get_call_count(),
                    )
                })
            });

        let unfiltered: serde_json::Value = serde_json::from_slice(&unfiltered).unwrap();
        let manifests = unfiltered["manifests"].as_array().unwrap();
        assert_eq!(manifests.len(), 1);
        assert_eq!(
            manifests[0]["digest"],
            format!("sha256:{}", "75".repeat(32))
        );
        assert!(manifests[0].get("artifactType").is_none());
        assert_eq!(reads_after_unfiltered, expected_reads);

        let filtered: serde_json::Value = serde_json::from_slice(&filtered).unwrap();
        assert!(filtered["manifests"].as_array().unwrap().is_empty());
        assert_eq!(total_reads, expected_reads * 2);

        let entries: Vec<MetricEntry> = snapshot.into_vec();
        assert_eq!(
            find_counter(
                &entries,
                "hort_content_reference_queries_total",
                &[
                    ("format", "oci"),
                    ("repository", "myrepo"),
                    ("result", "success")
                ],
            ),
            Some(&DebugValue::Counter(2)),
        );
        assert!(
            find_counter(
                &entries,
                "hort_content_reference_queries_total",
                &[
                    ("format", "oci"),
                    ("repository", "myrepo"),
                    ("result", "error")
                ],
            )
            .is_none(),
            "an intact manifest with no declarable type must not emit an error metric"
        );
    }

    #[test]
    fn marked_manifest_without_effective_type_is_listed_without_storage_read() {
        assert_undeclarable_manifest_type_is_listed(true, 0);
    }

    #[test]
    fn legacy_manifest_without_effective_type_is_listed_after_one_storage_read() {
        assert_undeclarable_manifest_type_is_listed(false, 1);
    }

    #[test]
    fn unreadable_legacy_payload_refuses_the_whole_index() {
        run(async {
            for payload in [
                None,
                Some(b"{".to_vec()),
                Some(vec![
                    b' ';
                    super::super::manifests::MANIFEST_PROJECTION_READ_CAP_BYTES
                        + 1
                ]),
            ] {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let (id, hash) = seed_referrer(
                    &h.artifacts,
                    &h.content_references,
                    repo_id,
                    0x73,
                    512,
                    None,
                    Some("application/vnd.oci.image.manifest.v1+json"),
                )
                .await;
                replace_referrer_metadata(
                    &h.content_references,
                    repo_id,
                    id,
                    serde_json::json!({
                        "media_type": "application/vnd.oci.image.manifest.v1+json",
                    }),
                )
                .await;
                if let Some(bytes) = payload {
                    h.storage.insert_content(hash, bytes);
                }
                let resp = serve(
                    h.ctx,
                    "myrepo",
                    "library/nginx",
                    &format!("sha256:{SUBJECT_HEX}"),
                    None,
                    None,
                )
                .await;
                assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(h.storage.get_call_count(), 1);
            }
        });
    }

    // ------- 3b. ADR 0062 — the index omits what the pull would refuse -------

    /// Re-stamp a seeded artifact's quarantine status.
    ///
    /// A mutator rather than a `status` parameter on
    /// [`seed_referrer`]: that helper already carries seven arguments,
    /// and the referrers fixture's shape (subject, referrer, and one
    /// `oci_subject` row) is what the existing callers want
    /// unchanged.
    fn set_status(artifacts: &MockArtifactRepository, id: Uuid, status: QuarantineStatus) {
        let mut artifact = artifacts.get(id).expect("the artifact was just seeded");
        artifact.quarantine_status = status;
        artifacts.insert(artifact);
    }

    /// Seed `rejected_by` as the artifact's `ArtifactRejected`, which is
    /// where the rejection **axis** is derived from — the `artifacts`
    /// projection carries no such column, so a fixture that set
    /// `Artifact::rejection_reason` directly would prove a behaviour
    /// production cannot show (`MockArtifactRepository` clears the field
    /// on read, exactly as the one Postgres row mapper does).
    fn seed_rejection_axis(h: &Harness, artifact_id: Uuid, rejected_by: RejectionReason) {
        h.events.set_stream(
            &StreamId::artifact(artifact_id),
            vec![persisted_artifact_rejected(artifact_id, rejected_by, 1)],
        );
    }

    /// Give `hex` a catalog row in `repo` carrying `status` — a
    /// constituent of some referrer manifest, reached through the
    /// membership projection rather than through a descriptor.
    ///
    /// Deliberately seeds **no** CAS content: the census reads no bytes
    /// at all, so a fixture that stored them would hide a dependency on
    /// them.
    fn seed_constituent(
        h: &Harness,
        repo_id: Uuid,
        hex: &str,
        status: QuarantineStatus,
        axis: Option<RejectionReason>,
    ) -> ContentHash {
        let hash: ContentHash = hex.parse().expect("valid sha256 hex");
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = format!("blobs/{ASKED_NAME}/sha256:{hex}");
        a.sha256_checksum = hash.clone();
        a.quarantine_status = status;
        if matches!(status, QuarantineStatus::Quarantined) {
            a.quarantine_window_start = Some(Utc::now());
        }
        let id = a.id;
        h.artifacts.insert(a);
        if let Some(reason) = axis {
            seed_rejection_axis(h, id, reason);
        }
        hash
    }

    /// Record a membership edge from `source` onto `target` — the
    /// projection row the census descends.
    async fn seed_closure_edge(
        h: &Harness,
        repo_id: Uuid,
        source: Uuid,
        kind: &str,
        target: &ContentHash,
    ) {
        h.content_references
            .insert(ContentReference {
                source_artifact_id: source,
                target_content_hash: target.clone(),
                kind: kind.to_string(),
                metadata: serde_json::Value::Object(serde_json::Map::new()),
                repository_id: repo_id,
                recorded_at: Utc::now(),
            })
            .await
            .expect("seed membership edge");
    }

    /// Serve the referrers index for the shared subject and return the
    /// parsed `manifests` array.
    async fn referrers_manifests_for_name(
        ctx: Arc<AppContext>,
        name: &str,
    ) -> Vec<serde_json::Value> {
        let resp = serve(
            ctx,
            "myrepo",
            name,
            &format!("sha256:{SUBJECT_HEX}"),
            None,
            None,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "an index with every candidate omitted is still a 200 with an empty array — a \
             404 would make the omission an enumeration oracle"
        );
        let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
            .await
            .expect("the index body is small")
            .to_vec();
        let parsed: serde_json::Value =
            serde_json::from_slice(&body).expect("the index body is JSON");
        parsed["manifests"]
            .as_array()
            .expect("the envelope carries a manifests array")
            .clone()
    }

    async fn referrers_manifests(ctx: Arc<AppContext>) -> Vec<serde_json::Value> {
        referrers_manifests_for_name(ctx, ASKED_NAME).await
    }

    /// Ask the **manifest** route for `hex` directly and return
    /// `(status, parsed body)`.
    ///
    /// The pairing is the assertion: ADR 0055 keeps the diagnosis on the
    /// direct request, so what the list omits the direct ask must still
    /// explain. Asserted in the same test as the omission precisely so
    /// the two cannot drift apart later — a change that concealed the
    /// direct verdict would leave the omission with nothing behind it,
    /// and a change that stopped omitting would leave the direct verdict
    /// contradicting the list.
    async fn direct_manifest_ask(
        ctx: Arc<AppContext>,
        hex: &str,
    ) -> (StatusCode, serde_json::Value) {
        let resp = crate::manifests::serve(
            ctx,
            "myrepo",
            "library/nginx",
            &format!("sha256:{hex}"),
            &HeaderMap::new(),
            /* head = */ false,
            /* anonymous */ None,
        )
        .await;
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 16 * 1024)
            .await
            .expect("the refusal body is small")
            .to_vec();
        let parsed: serde_json::Value = serde_json::from_slice(&body)
            .unwrap_or_else(|e| panic!("expected a JSON envelope, got {e}"));
        (status, parsed)
    }

    /// A referrer whose **own** status is terminal is not listed — and
    /// asked for by digest, it still answers `403 DENIED` with its axis.
    ///
    /// Both halves in one test on purpose: the list omits and the direct
    /// ask explains, and that split is what keeps ADR 0055 intact while
    /// ADR 0062's omission rule holds.
    #[test]
    fn a_terminal_referrer_is_omitted_and_403_with_the_axis_when_named() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0xab,
                512,
                Some("application/vnd.example.signature"),
                None,
            )
            .await;
            set_status(&h.artifacts, id, QuarantineStatus::Rejected);
            seed_rejection_axis(&h, id, RejectionReason::Scanner);
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);

            assert!(
                referrers_manifests(ctx.clone()).await.is_empty(),
                "a terminally rejected referrer must not be advertised"
            );

            let (status, parsed) = direct_manifest_ask(ctx, hash.as_ref()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "the direct ask keeps its verdict: {parsed}"
            );
            assert_eq!(parsed["errors"][0]["code"], "DENIED");
            assert_eq!(
                parsed["errors"][0]["detail"]["axis"], "scanner",
                "the omission must not take the axis with it: {parsed}"
            );
        });
    }

    /// The case a cheap own-status-only filter misses, and therefore the
    /// one that proves the closure half works: the referrer's own row is
    /// clean and the config blob it binds is terminal.
    ///
    /// This is the production population behind the rule — one rejected
    /// config row shared by a whole repository's signature inventory,
    /// with the referrer manifests themselves innocent.
    #[test]
    fn a_referrer_over_a_terminal_constituent_is_omitted_and_the_direct_ask_names_the_constituent()
    {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0xcd,
                512,
                Some("application/vnd.example.signature"),
                None,
            )
            .await;
            // Its own status is fine.
            set_status(&h.artifacts, id, QuarantineStatus::Released);
            let config_hex = "aa".repeat(32);
            let config = seed_constituent(
                &h,
                repo_id,
                &config_hex,
                QuarantineStatus::Rejected,
                Some(RejectionReason::Scanner),
            );
            seed_closure_edge(&h, repo_id, id, "oci_config", &config).await;
            // The direct ask derives the same closure from the bytes, so
            // the manifest's CAS body has to name the config blob.
            h.storage.insert_content(
                hash.clone(),
                serde_json::json!({
                    "schemaVersion": 2,
                    "config": { "digest": format!("sha256:{config_hex}"), "size": 2 },
                    "layers": [],
                })
                .to_string()
                .into_bytes(),
            );
            let ctx = hort_http_core::test_support::with_provenance_hold_hydration(&h.ctx);

            assert!(
                referrers_manifests(ctx.clone()).await.is_empty(),
                "a referrer whose config blob is terminal must not be advertised"
            );

            let (status, parsed) = direct_manifest_ask(ctx, hash.as_ref()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "the direct ask keeps its verdict: {parsed}"
            );
            assert_eq!(
                parsed["errors"][0]["detail"]["subject"],
                format!("sha256:{config_hex}"),
                "the direct refusal names the offending constituent, not the reference: \
                 {parsed}"
            );
            assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
        });
    }

    /// A constituent that is merely **not ingested** leaves the referrer
    /// listed. Absence is the ordinary state of a cold pull-through, not
    /// a verdict, and the inversion that treats it as terminal empties
    /// the index for every proxied repository.
    #[test]
    fn a_referrer_whose_constituent_is_not_ingested_stays_listed() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let (id, _hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x1a,
                512,
                None,
                None,
            )
            .await;
            // An edge onto a hash with no catalog row — exactly what a
            // pull-through registers by digest before the blob arrives.
            let absent: ContentHash = "bb".repeat(32).parse().expect("valid sha256 hex");
            seed_closure_edge(&h, repo_id, id, "oci_layer", &absent).await;

            let manifests = referrers_manifests(h.ctx.clone()).await;
            assert_eq!(
                manifests.len(),
                1,
                "a not-yet-ingested constituent is not a verdict: {manifests:?}"
            );
        });
    }

    /// A `Quarantined` referrer stays listed, and so does one over a
    /// `Quarantined` constituent. A hold means "not yet" — the per-leaf
    /// `503` is that answer, and ADR 0062 decision 3 leaves the
    /// per-child model standing for holds.
    #[test]
    fn a_held_referrer_and_a_held_constituent_both_stay_listed() {
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);

            let (held_id, _) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x2a,
                512,
                None,
                None,
            )
            .await;
            set_status(&h.artifacts, held_id, QuarantineStatus::Quarantined);

            let (over_held_id, _) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x2b,
                512,
                None,
                None,
            )
            .await;
            let held_layer = seed_constituent(
                &h,
                repo_id,
                &"cc".repeat(32),
                QuarantineStatus::Quarantined,
                None,
            );
            seed_closure_edge(&h, repo_id, over_held_id, "oci_layer", &held_layer).await;

            let manifests = referrers_manifests(h.ctx.clone()).await;
            assert_eq!(
                manifests.len(),
                2,
                "neither a held referrer nor a held constituent withdraws a descriptor: \
                 {manifests:?}"
            );
        });
    }

    /// The closure half costs **one** census call for the whole page,
    /// not one per descriptor — and the own-status half costs none at
    /// all, so a referrer this handler has already dropped is never
    /// asked about.
    #[test]
    fn the_census_is_asked_once_for_the_surviving_rows_only() {
        let (calls, asked) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let mut survivors = Vec::new();
            for seed in [0x3a_u8, 0x3b, 0x3c] {
                let (_id, hash) = seed_referrer(
                    &h.artifacts,
                    &h.content_references,
                    repo_id,
                    seed,
                    512,
                    None,
                    None,
                )
                .await;
                survivors.push(hash);
            }
            // A fourth row the own-status half drops for free.
            let (dropped_id, dropped_hash) = seed_referrer(
                &h.artifacts,
                &h.content_references,
                repo_id,
                0x3d,
                512,
                None,
                None,
            )
            .await;
            set_status(&h.artifacts, dropped_id, QuarantineStatus::Rejected);

            let manifests = referrers_manifests(h.ctx.clone()).await;
            assert_eq!(manifests.len(), 3, "only the rejected row is dropped");

            let asked = h.list_deliverability.last_candidates();
            assert!(
                !asked.contains(&dropped_hash),
                "a referrer already dropped on its own status must not be asked about"
            );
            (h.list_deliverability.calls(), asked)
        });
        assert_eq!(
            calls, 1,
            "one census for the whole page — a per-row fan-out would put a round trip on \
             every descriptor"
        );
        assert_eq!(
            asked.len(),
            3,
            "the ask carries exactly the surviving rows: {asked:?}"
        );
    }

    /// A census failure refuses the whole request. Not knowing what the
    /// index would refuse is not the same as knowing it would refuse
    /// nothing (ADR 0007), and a partial list silently misrepresents
    /// "what references this digest".
    #[test]
    fn a_census_failure_refuses_the_index_and_increments_the_error_metric() {
        let (snapshot, status) = capture(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                seed_referrer(
                    &h.artifacts,
                    &h.content_references,
                    repo_id,
                    0x4a,
                    512,
                    None,
                    None,
                )
                .await;
                h.list_deliverability
                    .fail_next(DomainError::Invariant("census exploded".into()));
                let resp = serve(
                    h.ctx.clone(),
                    "myrepo",
                    "library/nginx",
                    &format!("sha256:{SUBJECT_HEX}"),
                    None,
                    None,
                )
                .await;
                resp.status()
            })
        });
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let entries: Vec<MetricEntry> = snapshot.into_vec();
        let counter = find_counter(
            &entries,
            "hort_content_reference_queries_total",
            &[
                ("format", "oci"),
                ("repository", "myrepo"),
                ("result", "error"),
            ],
        )
        .expect("the error-result counter fires");
        assert_eq!(*counter, DebugValue::Counter(1));
    }

    // -------------- 4. Repo missing (anonymous, Disabled) → 404 + not_found metric --------------

    /// Missing repo, ANONYMOUS caller under `AuthContext::Disabled` (the
    /// harness default) → the `NAME_UNKNOWN` 404 anti-enum envelope, NOT the
    /// 401 challenge: Disabled mode never emits the unsatisfiable `/v2/auth`
    /// challenge (see `read_denied_response`'s Disabled carve-out, mirroring
    /// the `GET /v2/` probe). The production-mode 401 challenge is pinned by
    /// the `denied_ctx`/`denied_ctx_bearer` (`Enabled`) suites below.
    ///
    /// The `not_found` result metric still fires (emitted at the caller,
    /// before the shared helper): it tracks repo-*resolution* failure, not
    /// the HTTP status, so the label is unchanged whether the outcome is the
    /// Disabled 404, the anonymous 401, or the authenticated 404. The
    /// `repository` label stays the `unknown` sentinel to bound cardinality
    /// against made-up keys.
    #[test]
    fn missing_repo_anonymous_disabled_mode_returns_404_and_increments_not_found_metric() {
        let (snapshot, (status, www)) = capture(|| {
            run(async {
                let h = harness();
                // No repository inserted — find_by_key misses.
                let resp = serve(
                    h.ctx,
                    "missing",
                    "library/nginx",
                    &format!("sha256:{SUBJECT_HEX}"),
                    None,
                    None,
                )
                .await;
                let status = resp.status();
                let www = resp
                    .headers()
                    .get(axum::http::header::WWW_AUTHENTICATE)
                    .map(|v| v.to_str().unwrap().to_string());
                (status, www)
            })
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(www, None, "Disabled denial carries no challenge");

        let entries: Vec<MetricEntry> = snapshot.into_vec();
        let counter = find_counter(
            &entries,
            "hort_content_reference_queries_total",
            &[
                ("format", "oci"),
                ("repository", hort_app::metrics::values::REPOSITORY_UNKNOWN),
                ("result", "not_found"),
            ],
        )
        .expect("hort_content_reference_queries_total{result=not_found} must fire on missing repo");
        assert_eq!(*counter, DebugValue::Counter(1));
    }

    /// Missing repo, AUTHENTICATED-but-unauthorized caller → the unchanged
    /// `NAME_UNKNOWN` 404 anti-enumeration envelope, with the same
    /// `not_found` metric.
    #[test]
    fn missing_repo_authenticated_returns_404_name_unknown() {
        let (status, body) = run(async {
            let h = harness();
            let ctx = crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone());
            let principal = crate::test_authz::grantless_principal();
            let resp = serve(
                ctx,
                "ghost",
                "library/nginx",
                &format!("sha256:{SUBJECT_HEX}"),
                None,
                Some(&principal),
            )
            .await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 4 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "NAME_UNKNOWN");
    }

    /// Anonymous denial with the signing key WIRED → 401 + Bearer
    /// `/v2/auth` challenge (path-derived `scope=`).
    #[test]
    fn missing_repo_anonymous_challenges_bearer_when_key_wired() {
        run(async {
            let h = harness();
            let ctx = crate::test_authz::denied_ctx_bearer(&h.ctx, h.repositories.clone());
            let resp = serve(
                ctx,
                "ghost",
                "library/nginx",
                &format!("sha256:{SUBJECT_HEX}"),
                None,
                None,
            )
            .await;
            crate::test_authz::assert_bearer_challenge(
                &resp,
                r#"scope="repository:ghost/library/nginx:pull""#,
            );
        });
    }

    /// Anti-enumeration equivalence (ADR 0021): anonymous denial for a
    /// NONEXISTENT repo is byte-identical to one for an EXISTING PRIVATE
    /// repo (Basic mode → no `scope=`).
    #[test]
    fn referrers_anonymous_denial_uniform_nonexistent_vs_private() {
        run(async {
            let h = harness();
            let mut priv_repo = oci_repo("private-repo");
            priv_repo.is_public = false;
            h.repositories.insert(priv_repo);
            let ctx = crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone());
            let digest = format!("sha256:{SUBJECT_HEX}");
            let nonexistent =
                serve(ctx.clone(), "ghost", "library/nginx", &digest, None, None).await;
            let private = serve(ctx, "private-repo", "library/nginx", &digest, None, None).await;
            assert_eq!(
                crate::test_authz::denial_snapshot(nonexistent).await,
                crate::test_authz::denial_snapshot(private).await,
                "anonymous nonexistent vs existing-private must be byte-identical"
            );
        });
    }

    // -------------------- 5. Digest malformed → 400 DIGEST_INVALID --------------------

    #[test]
    fn malformed_digest_returns_400_digest_invalid_and_increments_digest_invalid_metric() {
        let (snapshot, (status, body)) = capture(|| {
            run(async {
                let h = harness();
                h.repositories.insert(oci_repo("myrepo"));
                let resp =
                    serve(h.ctx, "myrepo", "library/nginx", "not-a-digest", None, None).await;
                let status = resp.status();
                let body = axum::body::to_bytes(resp.into_body(), 4 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                (status, body)
            })
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DIGEST_INVALID");

        let entries: Vec<MetricEntry> = snapshot.into_vec();
        let counter = find_counter(
            &entries,
            "hort_content_reference_queries_total",
            &[
                ("format", "oci"),
                ("repository", "myrepo"),
                ("result", "digest_invalid"),
            ],
        )
        .expect(
            "hort_content_reference_queries_total{result=digest_invalid} must fire on bad digest",
        );
        assert_eq!(*counter, DebugValue::Counter(1));
    }

    // -------------------- 6. METRICS_INCLUDE_REPOSITORY_LABEL=false --------------------

    /// Pin the `METRICS_INCLUDE_REPOSITORY_LABEL=false` semantics
    /// claimed by the metrics catalog (`docs/metrics-catalog.md` §
    /// "Content-reference index queries"). With the toggle off, the
    /// counter MUST emit `repository="_all"` regardless of which
    /// `repo_key` the request asked for. A regression that hard-coded
    /// the raw repo_key here would inflate series cardinality on
    /// large deployments — the toggle exists exactly to bound that.
    #[test]
    fn label_toggle_off_collapses_repository_to_all_sentinel() {
        use hort_http_core::test_support::build_mock_ctx_with_label_flag;

        let (snapshot, ()) = capture(|| {
            run(async {
                let handle = PrometheusBuilder::new().build_recorder().handle();
                let (ctx, mocks) = build_mock_ctx_with_label_flag(
                    handle, /* include_repository_label = */ false,
                );
                mocks.repositories.insert(oci_repo("myrepo"));
                let resp = serve(
                    ctx,
                    "myrepo",
                    "library/nginx",
                    &format!("sha256:{SUBJECT_HEX}"),
                    None,
                    None,
                )
                .await;
                // Sanity: the success path should still 200 — the
                // toggle only affects the metric label, not the HTTP
                // shape.
                assert_eq!(resp.status(), StatusCode::OK);
            })
        });
        let entries: Vec<MetricEntry> = snapshot.into_vec();

        // POSITIVE: the `_all` sentinel series exists with the
        // success result.
        let collapsed = find_counter(
            &entries,
            "hort_content_reference_queries_total",
            &[
                ("format", "oci"),
                ("repository", hort_app::metrics::values::REPOSITORY_ALL),
                ("result", "success"),
            ],
        )
        .expect("with METRICS_INCLUDE_REPOSITORY_LABEL=false, repository must collapse to `_all`");
        assert_eq!(*collapsed, DebugValue::Counter(1));

        // NEGATIVE: the raw repo_key MUST NOT appear as a label
        // value. A regression that ignores the toggle would emit
        // `repository="myrepo"` here.
        assert!(
            find_counter(
                &entries,
                "hort_content_reference_queries_total",
                &[("format", "oci"), ("repository", "myrepo")],
            )
            .is_none(),
            "raw repo key must NOT leak into the metric when the toggle is off"
        );
    }
}
