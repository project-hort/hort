//! OCI blob pull.
//!
//! Wires `GET` + `HEAD /v2/<repo_key>/<name>/blobs/<digest>` through
//! `ArtifactRepository::find_by_path` + `ArtifactUseCase::download`.
//!
//! ## Dispatch shape
//!
//! The `/v2/:repo_key/*tail` route's wildcard captures everything
//! after `:repo_key/` as a single string. Dispatch to this module's
//! [`serve`] function is driven by [`super::tail::parse_tail`] +
//! [`super::tail::TailKind::Blob`] — this module owns only the
//! blob-serving logic; tail parsing lives in `tail.rs` so manifests
//! future handlers share the same parser.
//!
//! ## Quarantine handling
//!
//! The handler inspects `Artifact.quarantine_status` DIRECTLY (same
//! pattern as `pypi::download` — see handlers/pypi.rs around the
//! `quarantine_until` branch) rather than surfacing
//! `ArtifactUseCase::download`'s `DomainError::Forbidden`. Reasons:
//!
//! - OCI clients behind transparent proxies (Artifactory) MUST see
//!   `503 Service Unavailable` + `Retry-After` while the quarantine
//!   window is open, NOT a `403` that the proxy would treat as a hard
//!   deny and cache (ADR 0007).
//! - Quarantine short-circuits before opening the CAS stream;
//!   `hort_download_total{result="quarantined"}` is emitted by the
//!   shared [`super::quarantine::check_quarantine`] helper so operators
//!   see quarantine pressure in the same counter as regular pulls.
//!
//! A terminal verdict refuses with its own envelope rather than a `404
//! BLOB_UNKNOWN`: `Rejected` answers `403 DENIED` naming the digest and
//! the rejection axis, `ScanIndeterminate` answers `503 UNAVAILABLE`
//! with no `Retry-After`. The caller has already passed the repository
//! read gate, so they would have received the bytes; the reason they are
//! withheld reveals strictly less, and a 404 byte-identical to "no such
//! blob" removes the one fact that ends the search (ADR 0055).
//!
//! A verdict is a statement about the **bytes**, not about the row, so
//! the gate has a content-level half as well: a terminal verdict against
//! this blob's content anywhere in the repository withholds it under
//! every name that binds it. The rule is one fold in the application
//! layer (`ArtifactUseCase::content_verdict`), asked by both download
//! gates so it holds for every format; this handler asks it only on the
//! shapes that reach no download, which is `HEAD`. See
//! `crate::content_verdict` for where that leaves each answer, and
//! `crate::download_refusal` for the `GET`.
//!
//! One request shape is not a download and answers `200` instead: a
//! `HEAD` from a principal with *granted* Write authority, the pre-upload
//! existence probe. It asks whether the bytes must still be sent, not for
//! the bytes, so it reports existence across all three withholding states
//! (ADR 0055's 2026-10-21 amendment), and on a verdict against the
//! content under another name for the same reason: the bytes are here
//! either way. The content `GET` is refused on every one of them, for
//! every caller.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::io::AsyncRead;
use tokio_util::io::StreamReader;
use uuid::Uuid;

use hort_app::error::AppError;
use hort_app::pull_dedup::DedupKey;
use hort_app::use_cases::ingest_use_case::{RegisterExistingCasBlobRequest, VerifiedIngestRequest};
use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::repository::Repository;
use hort_domain::error::DomainError;
use hort_domain::events::{ApiActor, RejectionReason};
use hort_domain::types::{ByteRange, ContentHash};
use hort_formats::oci::OciFormatHandler;

use super::content_verdict;
use super::coords::oci_blob_coords;
use super::digest::{parse_digest, DigestParse, UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE};
use super::download_refusal::{self, FailedDownload};
use super::error::OciError;
use super::quarantine;
use super::refusal::{log_refused_read, ReadRoute, RefusalReason, RefusedRead};
use hort_http_core::body::{stream_blob, DEFAULT_STREAM_CAPACITY};
use hort_http_core::context::AppContext;

// ---------------------------------------------------------------------------
// Range header parsing
// ---------------------------------------------------------------------------

/// Parse failure for a `Range` header value. The handler maps every
/// variant to `416 Range Not Satisfiable` per RFC 7233 §4.4 with
/// `Content-Range: bytes */<size>`. Popular registries (Docker
/// Registry, nginx) treat unparseable Range headers as 416, not 400 —
/// we follow that convention so OCI clients see a uniform reaction
/// across mirrors.
///
/// **Multi-range explicitly unsupported.** A `Range: bytes=0-99,200-
/// 299` header parses as `Multipart`; we 416 it. `multipart/
/// byteranges` adds a parallel response codec for marginal benefit
/// (kubelet's resume pattern is single-range), and adopting it
/// without a wider design conversation would lock in a wire-format
/// commitment. Future implementers WILL try to add it — this comment
/// is the speed bump.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RangeError {
    /// Any unsatisfiable / unparseable range. Adapter writes
    /// `Content-Range: bytes */<size>` with this `size`.
    NotSatisfiable { size: u64 },
}

/// Parse a `Range` header value (e.g. `bytes=0-499`) against a known
/// content `size`. Returns the canonical [`ByteRange`] on success —
/// already clamped per RFC 7233 §2.1 / §4.4 so the caller can hand
/// the result straight to `StoragePort::get_range`.
///
/// Accepted forms (single-range only):
/// - `bytes=N-M` (`Inclusive`, with `M` clamped to `size-1` if `M >=
///   size`; `N > M` and `N >= size` → 416)
/// - `bytes=N-` (`From`; `N >= size` → 416)
/// - `bytes=-K` (`Suffix`; `K == 0` → 416; `K > size` is allowed and
///   forwarded as-is so the adapter does the whole-content clamp)
///
/// Anything else — multi-range, missing `bytes=`, non-numeric, empty
/// — maps to `RangeError::NotSatisfiable { size }`.
pub(super) fn parse_range_header(value: &str, size: u64) -> Result<ByteRange, RangeError> {
    // Reject empty, trim whitespace.
    let value = value.trim();
    let Some(rest) = value.strip_prefix("bytes=") else {
        return Err(RangeError::NotSatisfiable { size });
    };

    // Multi-range up front: any `,` means more than one byte-range-
    // spec. We don't support `multipart/byteranges`; map to 416.
    // Documented at the RangeError docstring — leaving the
    // observation here too because future implementers WILL try to
    // remove this guard.
    if rest.contains(',') {
        return Err(RangeError::NotSatisfiable { size });
    }

    // Split on the SINGLE `-` separator that distinguishes byte-range-
    // spec forms. `split_once` is the right primitive here because
    // multi-`-` inputs (e.g. `bytes=1-2-3`) are malformed and should
    // 416 rather than parse the first two segments.
    let Some((start_str, end_str)) = rest.split_once('-') else {
        return Err(RangeError::NotSatisfiable { size });
    };
    if end_str.contains('-') {
        return Err(RangeError::NotSatisfiable { size });
    }

    match (start_str, end_str) {
        // `bytes=-K` → Suffix
        ("", k) => {
            let k: u64 = k.parse().map_err(|_| RangeError::NotSatisfiable { size })?;
            if k == 0 || size == 0 {
                // RFC §2.1: a zero-length suffix range has no
                // satisfiable byte; 416. A zero-byte representation
                // has no satisfiable range either — guard the
                // empty-config-blob case (OCI's
                // `sha256:44136fa3...` is a legal 0-byte object).
                return Err(RangeError::NotSatisfiable { size });
            }
            Ok(ByteRange::Suffix { last: k })
        }
        // `bytes=N-` → From
        (n, "") => {
            let n: u64 = n.parse().map_err(|_| RangeError::NotSatisfiable { size })?;
            if n >= size {
                // RFC §4.4: first-byte-pos > complete-length → 416.
                return Err(RangeError::NotSatisfiable { size });
            }
            Ok(ByteRange::From { start: n })
        }
        // `bytes=N-M` → Inclusive (with end-clamp)
        (n, m) => {
            let n: u64 = n.parse().map_err(|_| RangeError::NotSatisfiable { size })?;
            let m: u64 = m.parse().map_err(|_| RangeError::NotSatisfiable { size })?;
            if n > m || n >= size {
                return Err(RangeError::NotSatisfiable { size });
            }
            // RFC §2.1: "if the value is greater than or equal to
            // the current length of the selected representation,
            // the byte range is interpreted as the remainder of the
            // representation" — clamp end to size - 1.
            let end = if m >= size { size - 1 } else { m };
            Ok(ByteRange::Inclusive { start: n, end })
        }
    }
}

// ---------------------------------------------------------------------------
// #65 — cold-blob first-GET release race (bounded-await)
// ---------------------------------------------------------------------------

/// If `artifact` is `Quarantined` AND its computed quarantine window has
/// already elapsed, poll for its own release for up to
/// `ctx.oci_pullthrough_release_wait_secs` before returning — giving the
/// artifact's own async scan a bounded chance to land before the caller's
/// `check_quarantine` 503 decision runs. Returns the artifact unchanged
/// (no I/O beyond the caller's own resolve) in every other case: not
/// `Quarantined`, the window has NOT elapsed (a genuine time-based hold —
/// e.g. a non-released-parent manifest's full window), the wait is
/// disabled (`oci_pullthrough_release_wait_secs == 0`), or (backlog 094)
/// release is provenance-blocked
/// (`QuarantineUseCase::release_blocked_on_provenance`) — under
/// `provenance_mode: Required` with the gate still `Pending`, the await's
/// premise ("nothing left to wait on except the artifact's own scan
/// result") is false: release additionally needs sign + verify + cascade,
/// which cannot land inside the bound, and the inline fast-path release
/// is suppressed for exactly this case. The scan-pending (provenance
/// already cleared, or provenance not gating) case is unaffected and
/// still awaits exactly as before.
///
/// # Why this is safe under ADR 0007 (fail-closed release predicate)
///
/// This function **never releases anything**. It only re-reads
/// [`ArtifactUseCase::get_by_id`] in a loop and returns whatever
/// `quarantine_status` it observes. The actual release — the ADR 0007
/// predicate requiring the artifact's OWN `ScanSucceeded` / `ScanWaived`
/// authority via [`hort_domain::entities::artifact::Artifact::release`]
/// — happens exactly where it always did: the async scan pipeline
/// (`QuarantineUseCase::record_scan_result`), completely independent of
/// this HTTP handler. If the scan never completes, or rejects the
/// artifact, this function returns the still-`Quarantined` (or now-
/// `Rejected`) artifact and the caller's existing `check_quarantine` /
/// `Rejected` handling runs exactly as it does today — a 503 (or the
/// `403 DENIED` for Rejected), never a served blob. The wait can only ever
/// turn a would-be 503 into a 200 that a client's OWN retry-after-503
/// loop would eventually have received anyway; it can never turn a
/// would-be 503 into an incorrectly-served blob.
///
/// # Why only when the window has elapsed
///
/// A `Quarantined` artifact whose window has NOT elapsed is a genuine
/// time-based hold (e.g. a default-policy manifest with a multi-minute
/// window still running) — awaiting that would block the request for
/// however long remains, which is never the intent (the client's
/// existing 503-retry loop already handles this case, unchanged). Only
/// the release-PENDING case — window already elapsed, i.e. nothing left
/// to wait on except the artifact's own scan result — is worth a bounded
/// wait, because the expected latency there is the scan's own
/// turnaround (observed ~1-5s), not an operator-configured hold.
///
/// The elapsed check is [`QuarantineUseCase::is_window_elapsed`], NOT a
/// direct read of `artifact.quarantine_deadline`. Every load path now
/// hydrates that field from the real matched-policy duration (via the
/// same `resolve_active_policy_for_repo` +
/// `effective_quarantine_deadline` computation `is_window_elapsed`
/// uses), including the `ArtifactUseCase::get_by_id` re-read in this
/// function's own poll loop below (see "Await mechanism"), so the field
/// is no longer the `None` this comment used to warn about. What it is
/// instead is an answer **as of the load**: a transient field carries
/// the deadline the policy implied when the row was read, and a policy
/// edit between that read and this decision moves the real one.
/// `is_window_elapsed` resolves the duration fresh, on every call,
/// regardless of how the artifact reached this function (the same
/// computation the `record_scan_result` inline fast-path and the
/// `release_expired` sweep use), so the wait decision is made against
/// the live window and a still-running hold correctly reads as NOT
/// elapsed — this function returns immediately without waiting.
///
/// # Await mechanism: poll, not subscribe
///
/// Polls [`hort_app::use_cases::artifact_use_case::ArtifactUseCase::get_by_id`]
/// (an authz-free read — `artifact` was already resolved through the
/// visibility-checked path above — hydrated exactly as that read was, so
/// the row this function returns carries its deadline, its ADR 0039 D5
/// hold flag and, for a rejection observed inside the wait, the axis the
/// refusal names) on a fixed short interval rather than subscribing to
/// the notification broadcast
/// (`EventStorePublisher::subscribe`). The broadcast is best-effort
/// (`HORT_NOTIFICATIONS_ENABLED`-gated, and a lagged/full-capacity
/// receiver silently drops sends) — coupling this hot read path's
/// correctness-adjacent latency behaviour to an unrelated, optional
/// feature would be fragile and would need new plumbing through
/// `AppContext` for a narrow win. A cold pull-through miss is rare (by
/// definition, only the first request for a given blob); polling at
/// [`RELEASE_WAIT_POLL_INTERVAL`] up to the bound costs at most a
/// handful of cheap reads. "Cheap" is, per poll, the row read plus the
/// hydration's own cost on a still-held row — one policy resolution, and
/// one bounded stream read when the elapsed hold sits under
/// `provenance_mode: Required`. The loop returns on the first terminal
/// status it observes, so that cost accrues only while the artifact is
/// genuinely still held, which is the case that ends in a 503 anyway.
async fn maybe_bounded_await_release(ctx: &Arc<AppContext>, artifact: Artifact) -> Artifact {
    let bound_secs = ctx.oci_pullthrough_release_wait_secs;
    if bound_secs == 0 || !matches!(artifact.quarantine_status, QuarantineStatus::Quarantined) {
        return artifact;
    }
    // Fail-safe on a resolution error (e.g. a transient policy-projection
    // read failure): treat as "not elapsed" so this degrades to the
    // pre-#65 behaviour (immediate 503) rather than risking an incorrect
    // wait decision.
    let window_elapsed = ctx
        .quarantine_use_case
        .is_window_elapsed(&artifact)
        .await
        .unwrap_or(false);
    if !window_elapsed {
        return artifact;
    }

    // backlog 094: the await's premise is "nothing left to wait on except
    // the artifact's own scan result" — false under `provenance_mode:
    // Required` while the provenance gate is still `Pending`, since
    // release additionally needs sign + verify + cascade, which cannot
    // land inside the bound (the inline fast-path release is suppressed
    // for exactly this case). Skip the wait and let the caller's existing
    // quarantine check 503 immediately instead of burning the full bound
    // first. Fail-safe on `Err` (e.g. a transient policy-projection read
    // failure): treat as NOT blocked, i.e. keep today's await — this
    // guard is an optimization and must never introduce a new hold.
    if ctx
        .quarantine_use_case
        .release_blocked_on_provenance(&artifact)
        .await
        .unwrap_or(false)
    {
        tracing::debug!(
            artifact_id = %artifact.id,
            "pull-through release bounded-await skipped; release is provenance-blocked"
        );
        return artifact;
    }

    let bound = Duration::from_secs(bound_secs);
    let started = std::time::Instant::now();
    let mut current = artifact;
    loop {
        if started.elapsed() >= bound {
            tracing::debug!(
                artifact_id = %current.id,
                bound_secs,
                "pull-through release bounded-await elapsed; falling back to quarantine check"
            );
            return current;
        }
        tokio::time::sleep(RELEASE_WAIT_POLL_INTERVAL).await;
        match ctx.artifact_use_case.get_by_id(current.id).await {
            Ok(refreshed) => {
                let released =
                    !matches!(refreshed.quarantine_status, QuarantineStatus::Quarantined);
                current = refreshed;
                if released {
                    tracing::debug!(
                        artifact_id = %current.id,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        status = %current.quarantine_status,
                        "pull-through release bounded-await observed a terminal status"
                    );
                    return current;
                }
            }
            Err(e) => {
                // A transient read failure degrades to "keep waiting on
                // the bound" — the next poll re-tries. Fail-safe, not
                // fail-closed: the worst case is falling through to the
                // existing 503 path at the bound, never a served blob.
                tracing::debug!(
                    artifact_id = %current.id,
                    error = %e,
                    "pull-through release bounded-await re-fetch failed; will retry"
                );
            }
        }
    }
}

/// Poll interval for [`maybe_bounded_await_release`]. Short enough that
/// the bounded-await feels responsive against the observed ~1-5s scan
/// latency, long enough that a full-bound wait (default 10s) costs only
/// ~50 cheap row reads.
const RELEASE_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------------------
// Main flow
// ---------------------------------------------------------------------------

/// Serve an OCI blob by `(repo_key, name, digest_str)`. Invoked from
/// the wildcard-route dispatcher in `super::get_pull`/`head_pull` after
/// [`super::tail::parse_tail`] produces `TailKind::Blob`. `head = true`
/// strips the body but keeps the header set bit-identical.
///
/// `headers` carries the request headers; specifically used to inspect
/// `Range` and emit 206 / 416 per RFC 7233 §2 / §4. Range support is
/// BYPASSED for the upstream-pull-on-miss branch — the upstream fetch
/// already returns whole content; serving a slice on first cache fill
/// would be a needless complication. Subsequent (cached-hit) GETs
/// honour `Range` normally.
pub(super) async fn serve(
    ctx: Arc<AppContext>,
    repo_key: &str,
    name: &str,
    digest_str: &str,
    headers: &HeaderMap,
    head: bool,
    actor: Option<&CallerPrincipal>,
) -> Response {
    // 1. Parse the digest. Split ordering matters for the emitted code:
    //    a well-formed `sha512:...` is UNSUPPORTED (spec recognises the
    //    shape but can't honour it), whereas a missing `:` or wrong
    //    length is DIGEST_INVALID.
    let hash: ContentHash = match parse_digest(digest_str) {
        DigestParse::Ok(h) => h,
        DigestParse::Unsupported => {
            return OciError::Unsupported {
                message: UNSUPPORTED_DIGEST_ALGORITHM_MESSAGE.to_string(),
            }
            .into_response();
        }
        DigestParse::Invalid { message } => {
            return OciError::DigestInvalid { message }.into_response();
        }
    };

    // 2 + 3. Resolve repo + artifact through the visibility-aware use
    //    case (ADR 0008). A missing repo, an invisible private repo,
    //    or a missing path all collapse to the same
    //    `DomainError::NotFound` envelope — the OCI spec uses the same
    //    404 code for both "repo unknown" and "image unknown" so the
    //    enumeration-resistance falls out for free here.
    //
    //    The use case enforces Read on the repo before the path
    //    lookup, closing anonymous reads on private repos. Cross-repo
    //    isolation is preserved: the use case scopes the path lookup
    //    to the resolved `repo.id`, so a foreign blob addressable by
    //    the same digest in another repo stays invisible.
    let coords = oci_blob_coords(name, &hash);
    let (repo, artifact) = match ctx
        .artifact_use_case
        .find_visible_by_path(repo_key, &coords.path, actor)
        .await
    {
        Ok((r, a)) => (r, a),
        // Repository missing OR invisible to actor → repo-level read
        // denial. Anonymous callers get a 401 + mode-aware challenge; an
        // authenticated caller gets the NAME_UNKNOWN 404 anti-enumeration
        // envelope. Both cases share one representation per caller class
        // (D1/D2, ADR 0021).
        Err(AppError::Domain(DomainError::NotFound {
            entity: "Repository",
            ..
        })) => {
            let method = if head {
                axum::http::Method::HEAD
            } else {
                axum::http::Method::GET
            };
            let path = format!("/v2/{repo_key}/{name}/blobs/{digest_str}");
            return crate::middleware::oci_auth::read_denied_response(
                &ctx, actor, &method, &path, repo_key,
            );
        }
        // Repo visible, artifact missing → fall through to upstream
        // pull-through. The visibility check has succeeded; we still
        // need to resolve the repo for the upstream resolver. Look it
        // up via the access use case (no extra DB round-trip beyond
        // what `find_visible_by_path` already issued's caching policy
        // — the next call returns the same row).
        Err(AppError::Domain(DomainError::NotFound {
            entity: "Artifact", ..
        })) => {
            // Resolve the repo (already proven visible) for the upstream
            // pull-through path. Use the access use case so the call
            // stays inside the visibility-checked surface.
            // Race: repo deleted between the find_visible_by_path
            // call and this re-resolve. Same repo-level read-denial
            // representation as the primary arm — challenge anonymous,
            // NAME_UNKNOWN for authenticated (D1/D2, ADR 0021).
            let Ok(repo) = ctx
                .repository_access_use_case
                .resolve(
                    repo_key,
                    actor,
                    hort_app::use_cases::repository_access::AccessLevel::Read,
                )
                .await
            else {
                let method = if head {
                    axum::http::Method::HEAD
                } else {
                    axum::http::Method::GET
                };
                let path = format!("/v2/{repo_key}/{name}/blobs/{digest_str}");
                return crate::middleware::oci_auth::read_denied_response(
                    &ctx, actor, &method, &path, repo_key,
                );
            };

            // Pull-through on miss (see docs/architecture/how-to/oci-pull-through.md).
            // If the repository has an upstream resolver hit for this
            // name, fetch the blob from upstream, ingest with declared
            // digest, then re-resolve the local lookup. Any other
            // outcome (no mapping, upstream 404/5xx, checksum mismatch)
            // falls through with the appropriate response.
            match try_upstream_blob_pull(&ctx, &repo, name, &hash).await {
                UpstreamPullOutcome::Ingested(a) => (repo, *a),
                UpstreamPullOutcome::NotConfigured
                | UpstreamPullOutcome::CurationBlocked
                | UpstreamPullOutcome::UpstreamNotFound => {
                    // `CurationBlocked` and `UpstreamNotFound` (#53 —
                    // a definitive upstream 404) both collapse into the
                    // same terminal `BLOB_UNKNOWN` (404) envelope as
                    // `NotConfigured`: client sees a clean, terminal
                    // miss — critically NOT the retryable 502
                    // `UpstreamUnavailable` maps to, which containerd
                    // would sit on forever with no `ErrImagePull`.
                    //
                    // So a curation rule produces TWO different answers
                    // in this handler, deliberately: a locally-held
                    // artifact a rule condemned answers `403 DENIED` +
                    // `curator` in the status match below, while an
                    // upstream blob a rule blocks answers this 404. The
                    // two callers are not in the same situation — the
                    // first is asking about an artifact this registry
                    // holds a verdict on, the second about one it never
                    // admitted, and there is nothing to diagnose about a
                    // blob that was never ingested. Keeping this 404 is
                    // also what keeps a cache-miss `docker pull` from
                    // dying on a cryptic mid-pull 403.
                    return OciError::BlobUnknown {
                        digest: format!("sha256:{}", hash.as_ref()),
                    }
                    .into_response();
                }
                UpstreamPullOutcome::ChecksumMismatch => {
                    return OciError::BadGateway {
                        detail: Some(serde_json::json!({
                            "reason": "upstream blob digest did not match request digest",
                        })),
                    }
                    .into_response();
                }
                UpstreamPullOutcome::UpstreamUnavailable => {
                    // Upstream returned non-success; surface as
                    // BAD_GATEWAY so callers and probes can
                    // distinguish "we don't have it" from "upstream
                    // is unreachable". The OCI spec has no specific
                    // error code for "upstream unavailable", so this
                    // is the best generic mapping.
                    return OciError::BadGateway {
                        detail: Some(serde_json::json!({
                            "reason": "upstream blob fetch failed",
                        })),
                    }
                    .into_response();
                }
                UpstreamPullOutcome::Internal => return OciError::Internal.into_response(),
            }
        }
        Err(e) => {
            tracing::error!(
                repo_key = %repo_key,
                hash = %hash,
                error = %e,
                "artifact lookup failed during OCI blob pull"
            );
            return OciError::Internal.into_response();
        }
    };
    // Defensive: avoid unused-binding warnings for `repo` on builds
    // where the upstream-pull branch isn't taken.
    let _ = &repo;

    // 4a-pre. ADR 0055 write-authorized existence-probe exemption —
    // evaluated BEFORE the bounded release-await below so a HEAD that
    // will be served via the exemption regardless does not pay the await
    // first. Keyed on the artifact's PRE-await quarantine status:
    // `maybe_bounded_await_release` only ever loops when that status is
    // `Quarantined` to begin with (every other case, the two terminal
    // verdicts included, is its own immediate-return), so the pre-await
    // read is exactly the condition the await would otherwise have
    // started from, and the flag stays correct whether or not the await
    // below actually runs.
    //
    //    Push-dedup exception: a write-granted caller's blob-EXISTENCE
    //    check (`HEAD`) must report 200 (exists) so an OCI push can dedup
    //    and complete. The pre-flight HEAD every pusher (skopeo, `docker
    //    push`) issues is a write-path precondition, NOT a download —
    //    quarantine invariant #1 gates *downloads*, not the existence
    //    probe.
    //
    //    That reason does not depend on the hold being time-bounded, so
    //    the probe answers existence across all three withholding states:
    //    a terminal verdict answers "present" to a probe exactly as a
    //    hold does. Resolution and deduplication are different questions
    //    (ADR 0055's 2026-10-21 amendment D1): a resolution document that
    //    lists a version promises it is installable, and a terminal
    //    verdict stays absent from every such document for every caller;
    //    a probe asks "must I still send these bytes?", which leads to no
    //    download and advertises nothing. Refusing it protected no
    //    invariant either: a client that does not probe uploads the bytes
    //    blind, the upload deduplicates onto the existing row, and the
    //    verdict on that row is untouched either way — so the refusal
    //    only selected against the clients that ask first.
    //
    //    The predicate keys on GRANTED write authority
    //    (`resolve_granted_write`: the grants leg alone, cap ignored),
    //    the same basis as the manifest hold-read exemption: standard
    //    OCI clients scope read transports as `pull`, so under native
    //    tokens the presented capability JWT can carry a read-only cap
    //    while the principal's grants carry Write. The read itself stays
    //    cap-gated on the normal `resolve(Read)` path; only the
    //    held-visibility decision consults identity-level authority
    //    (bounded ADR 0036 exception, recorded in ADR 0039 §10).
    //
    //    `head &&` is the first conjunct and that placement is
    //    load-bearing twice: the refusal stays in force for the content
    //    GET on every state and for every caller (a rejected blob's bytes
    //    are never served, to anyone, publisher included), and the extra
    //    `resolve_granted_write` fires solely on the narrow withheld-blob
    //    HEAD path. Pull/read HEADs — identities without the Write grant —
    //    are refused unchanged, so the transparent-proxy contract
    //    (invariant #5) is untouched. Fail closed: ONLY a definitive
    //    granted-Write authorization lifts the refusal; a denied or
    //    errored resolve keeps it.
    //
    //    The flag keys on the row's own status **or** on a terminal
    //    verdict over its bytes, because the probe's question does not
    //    distinguish them: "must I still send these bytes?" is answered
    //    by the bytes being here, and they are here either way. Keying on
    //    the row alone would refuse exactly the clients that ask first,
    //    which is the thing D2 settled.

    // The content question is resolved **only for a `HEAD`**. A content
    // `GET` reaches `ArtifactUseCase::{download, download_range}`, whose
    // own gate is the authority for every format and whose refusal
    // `crate::download_refusal` answers in the right envelope; asking
    // here as well would put a second catalog read on every served pull,
    // on the registry's hottest path. A `HEAD` reaches neither, so this
    // is where it is asked — which is also what keeps a `HEAD` from
    // advertising `200` beside a `GET` that answers `403` (see
    // `crate::content_verdict`).
    let bytes_verdict = if head {
        match content_verdict::bytes_verdict(&ctx, &artifact).await {
            Ok(verdict) => verdict,
            // A question hort could not settle is not an answer in the
            // content's favour (ADR 0007); already logged.
            Err(response) => return *response,
        }
    } else {
        None
    };
    let write_authorized_existence_probe = head
        && (matches!(
            artifact.quarantine_status,
            QuarantineStatus::Quarantined
                | QuarantineStatus::Rejected
                | QuarantineStatus::ScanIndeterminate
        ) || bytes_verdict.is_some())
        && ctx
            .repository_access_use_case
            .resolve_granted_write(repo_key, actor)
            .await
            .is_ok();

    // 4a. #65 bounded-await: a cold pull-through blob is ingested
    // `Quarantined` and its own async scan flips it to `Released` a
    // few seconds later — after this handler would already have
    // 503'd. Only waits when the artifact is `Quarantined` AND its
    // computed window has already elapsed (release-pending on its own
    // scan, e.g. the referenced-tree-descendant zero-window case);
    // never awaits a genuine, not-yet-elapsed time-quarantine. See
    // `maybe_bounded_await_release`'s doc comment for the full
    // ADR-0007-safety argument.
    //
    // Skipped entirely when the write-authorized existence-probe
    // exemption above already applies (backlog 094): a HEAD that the
    // quarantine check below is about to wave through regardless must
    // not pay the await's latency first.
    let artifact = if write_authorized_existence_probe {
        artifact
    } else {
        maybe_bounded_await_release(&ctx, artifact).await
    };

    // 5. Quarantine / rejected check. See module docs for why this is
    //    done in the handler rather than deferred to
    //    ArtifactUseCase::download: transparent-proxy compatibility +
    //    avoiding the CAS round-trip for a blob that won't be served.
    //    Rejected stays inline because the subject its refusal names
    //    is route-specific (a blob digest here, a client reference on
    //    the manifest route), so each handler builds its own envelope.
    // Which read the arms below record when they refuse. Bound once
    // rather than per arm: it is four borrows and a discriminant, every
    // field is already resolved by here, and three copies of the literal
    // would be three places for one of them to go stale.
    let refused = RefusedRead {
        route: ReadRoute::Blob,
        repo_key,
        name,
        reference: digest_str,
        digest: &hash,
    };
    // Exhaustive match (issue #92) — no wildcard arm, so a future
    // `QuarantineStatus` variant is a compile error here, not a
    // fall-through 500/200. `None` / `Released` continue to the happy
    // path below; every other arm returns.
    //
    // Every arm that refuses records the refusal before returning it (see
    // `crate::refusal`): the served read is audited as an
    // `ArtifactDownloaded` event further down, so without this the only
    // reads hort could account for were the ones it granted.
    match artifact.quarantine_status {
        QuarantineStatus::None | QuarantineStatus::Released => {}
        QuarantineStatus::Quarantined => {
            if !write_authorized_existence_probe {
                let response = quarantine::check_quarantine(
                    &artifact,
                    repo_key,
                    ctx.quarantine_retry_after_floor_secs,
                );
                log_refused_read(&response, &refused, &RefusalReason::hold(&artifact));
                return response;
            }
            // else: the write-authorized existence probe — fall
            // through, but ONLY the HEAD branch below actually serves it
            // (`write_authorized_existence_probe` requires `head`); a GET
            // still cannot reach here with the flag set.
        }
        QuarantineStatus::Rejected => {
            if !write_authorized_existence_probe {
                // A caller who got this far passed the repository read
                // gate, so the bytes themselves would have been served to
                // them if the artifact were not withheld. Telling them
                // WHY it is withheld reveals strictly less than the
                // artifact would have (ADR 0055's 2026-10-12
                // clarification), and the alternative — the
                // `BLOB_UNKNOWN` 404 that is byte-identical to "no such
                // blob" — removes the one fact that ends the search. A
                // caller the gate does NOT admit never reaches this arm:
                // the repository challenge / `NAME_UNKNOWN` of ADR 0021 /
                // 0045 fires in step 2 above, unchanged.
                //
                // The axis is a plain field here. `ArtifactUseCase`
                // derives it from the artifact's own `ArtifactRejected`
                // event during the load (the `artifacts` projection has
                // no such column), so the format crate reads a field and
                // never a stream (ADR 0008).
                let axis = artifact
                    .rejection_reason
                    .as_ref()
                    .map(RejectionReason::wire_kind);
                if axis.is_none() {
                    // The answer stays a refusal naming the subject — a
                    // caller is never handed a reason that does not
                    // exist, and never an `unknown` token, which would
                    // dress an inconsistency up as a verdict. The
                    // operator is told, because `Rejected` with no
                    // rejection on the record is an illegal state (ADR
                    // 0039 D6: the status is a projection, the stream is
                    // the record).
                    //
                    // Two causes reach here and the use-case layer tells
                    // them apart in its own log: it logs `error!` when it
                    // read the stream and found no `ArtifactRejected`,
                    // and `warn!` when the read itself failed or the port
                    // was unwired. That holds however the row arrived,
                    // including through the bounded-await poll loop's
                    // `get_by_id` re-read above, which hydrates like
                    // every other load path — so a status that flipped to
                    // `Rejected` inside the wait reaches this arm
                    // carrying its axis, and an axis-less row here always
                    // has a line upstream naming which of the two causes
                    // produced it.
                    tracing::error!(
                        artifact_id = %artifact.id,
                        digest = %format!("sha256:{}", hash.as_ref()),
                        "refusing a Rejected blob with no rejection axis to report"
                    );
                }
                let response = OciError::ArtifactRejected {
                    subject: format!("sha256:{}", hash.as_ref()),
                    axis,
                }
                .into_response();
                log_refused_read(&response, &refused, &RefusalReason::Rejected);
                return response;
            }
            // else: the write-authorized existence probe answers
            // existence on a terminal verdict too (ADR 0055's 2026-10-21
            // amendment D2) — the question a pusher asks is whether it
            // must still send these bytes, and the bytes are here. The
            // flag requires `head`, so the content GET below is
            // unreachable with it set and a rejected blob's body is still
            // served to nobody. The axis is deliberately NOT derived on
            // this path: the probe's answer is "present", and a writer
            // never learns the verdict from it.
            //
            // The exemption keys on the STATUS and on nothing else. A
            // `Rejected` row with no `ArtifactRejected` behind it is the
            // illegal state ADR 0039 D6 names, and it is exactly the
            // population a pusher collides with — the shared empty
            // descriptor every signature binds — so a predicate that
            // required a recoverable axis would miss the rows this
            // exemption exists for.
        }
        QuarantineStatus::ScanIndeterminate => {
            if !write_authorized_existence_probe {
                let response = quarantine::check_scan_indeterminate();
                log_refused_read(&response, &refused, &RefusalReason::ScanIndeterminate);
                return response;
            }
            // else: same probe, same bound as the `Rejected` arm above.
            // An indeterminate scan is a verdict already reached, so a
            // probing client dies on it identically and the bytes it
            // holds are equally already present. `head` is required, so
            // the content GET stays refused for every caller — including
            // the write-granted one — with no `Retry-After` (this hold
            // has no self-resolving deadline).
        }
    }

    // 5b. The same gate asked about the BYTES rather than about the row.
    //     Step 5 asked whether THIS row's status permits serving it; a
    //     verdict is a statement about content, so one repository's rows
    //     over one checksum answer to one verdict and the strictest wins.
    //     OCI rows are name-scoped, so the same layer bound by two image
    //     names is two rows with independent statuses — and these bytes
    //     were served under one name while a verdict stood against them
    //     under another.
    //
    //     Only reachable for `head`: `bytes_verdict` is `None` on every
    //     other shape by construction (see where it is resolved), and a
    //     content `GET` is refused by the download's own gate instead.
    //     The write-authorized existence probe answers "present" here
    //     exactly as it does on the three row-own withholding states.
    if let Some(verdict) = bytes_verdict {
        if !write_authorized_existence_probe {
            return content_verdict::refusal_for(&ctx, &artifact, &verdict, &refused).await;
        }
    }

    // 6. Range honour. Parse the Range header AFTER the quarantine /
    //    rejected check so a quarantined blob 503s regardless of
    //    `Range`. Per RFC 7233 §4.4 every unparseable / unsatisfiable
    //    Range maps to 416 with `Content-Range: bytes */<size>`.
    //    Multi-range maps to 416 too (we do not support
    //    multipart/byteranges; see `RangeError`'s docstring for the
    //    rationale).
    //
    //    `artifact.size_bytes` is i64 in the schema; the cast to u64
    //    is sound because size cannot be negative — the lifecycle
    //    invariant rejects negative sizes at ingest. A defensive
    //    `.max(0)` is unnecessary.
    if let Some(value) = headers.get(axum::http::header::RANGE) {
        let size = artifact.size_bytes.max(0) as u64;
        let Ok(raw) = value.to_str() else {
            return build_416_response(size);
        };
        match parse_range_header(raw, size) {
            Err(RangeError::NotSatisfiable { .. }) => {
                return build_416_response(size);
            }
            Ok(range) => {
                if head {
                    return build_206_response(&artifact, &hash, &range, /* body = */ None);
                }
                // A refusal from the ranged read is answered in the
                // refused status's own envelope and recorded, not
                // reported as a server fault: the row can turn terminal
                // between step 5's gate and `download_range`'s own
                // re-read. See `crate::download_refusal`.
                let (_a, stream) = match ctx
                    .artifact_use_case
                    .download_range(artifact.id, range.clone())
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        return download_refusal::response_for(
                            &ctx,
                            &FailedDownload {
                                error: &e,
                                artifact_id: artifact.id,
                                operation: "blob_download_range",
                                refused: &refused,
                            },
                        )
                        .await;
                    }
                };
                return build_206_response(
                    &artifact,
                    &hash,
                    &range,
                    Some(stream_blob(stream, DEFAULT_STREAM_CAPACITY)),
                );
            }
        }
    }

    // 7. No Range header — the existing 200 path. Same header
    //    composition as before; `Accept-Ranges: bytes` is now
    //    advertised so well-behaved clients know they may resume on
    //    subsequent calls.
    if head {
        return build_response(&artifact, &hash, /* body = */ None);
    }

    // Thread the resolved principal (this handler's `actor` fn param)
    // for opt-in download-audit attribution (ADR 0020). No per-handler
    // auth code. NOTE: this is the full-blob path; the ranged path
    // above (`download_range`) is intentionally not audited — ranged
    // resume fetches are mid-transfer bookkeeping, not new download
    // events.
    // Same mid-read flip as the ranged path above, same answer.
    let (_artifact_after_download, stream) =
        match ctx.artifact_use_case.download(artifact.id, actor).await {
            Ok(r) => r,
            Err(e) => {
                return download_refusal::response_for(
                    &ctx,
                    &FailedDownload {
                        error: &e,
                        artifact_id: artifact.id,
                        operation: "blob_download",
                        refused: &refused,
                    },
                )
                .await;
            }
        };

    build_response(
        &artifact,
        &hash,
        Some(stream_blob(stream, DEFAULT_STREAM_CAPACITY)),
    )
}

// ---------------------------------------------------------------------------
// Pull-through-on-miss
// ---------------------------------------------------------------------------

/// Outcome of [`try_upstream_blob_pull`]. Each variant maps to a
/// distinct caller response in the [`serve`] miss-arm.
///
/// `pub(crate)` so [`crate::prefetch::fire_prefetch_trigger_oci`] can
/// match on the outcome of the background blob fetch it spawns. The
/// variants stay an unstable internal contract — no callers outside the
/// OCI crate observe this enum.
#[derive(Debug)]
pub(crate) enum UpstreamPullOutcome {
    /// Upstream fetch succeeded, ingest committed, the artifact row is
    /// now in the local CAS. Boxed because `Artifact` is large
    /// (>200 bytes) and the enum's other variants are unit-sized —
    /// boxing keeps the discriminant + payload size symmetric.
    Ingested(Box<Artifact>),
    /// No upstream mapping for `(repo, name)`. The caller falls
    /// through to `BLOB_UNKNOWN`.
    NotConfigured,
    /// Pull-through ingest hit a curation rule that blocked the
    /// artifact. Surfaced to the OCI client as `BLOB_UNKNOWN` (404)
    /// so `docker pull` sees the same envelope as a genuine upstream
    /// miss; without this override the default
    /// `DomainError::CurationBlocked` → 403 mapping would surface a
    /// cryptic 403 mid-pull. The matched rule already logged
    /// `tracing::info!` inside the ingest use case.
    CurationBlocked,
    /// Upstream returned bytes whose digest disagreed with the
    /// digest in the request. `IngestUseCase::ingest` already
    /// emitted `ChecksumMismatch`. Surface as 502 + cache write
    /// suppressed.
    ChecksumMismatch,
    /// Upstream returned a definitive `404 Not Found` for the blob — the
    /// layer is genuinely absent upstream. Surfaced to the OCI client as
    /// `BLOB_UNKNOWN` (404, **terminal**), the same bucket as
    /// `NotConfigured` / `CurationBlocked`, NOT `UpstreamUnavailable`
    /// (#53). This distinction is load-bearing: containerd treats a 502
    /// as retryable and will sit in `Init`/`PodInitializing` forever with
    /// no `ErrImagePull` if a genuine upstream miss is surfaced as 502
    /// instead of a terminal 404.
    UpstreamNotFound,
    /// Upstream returned a non-success status OTHER than a definitive
    /// 404 (5xx, or a transport/TLS-level failure) — a transient
    /// condition where retrying later may succeed. Surface as 502
    /// (retryable). Prior to #53 this variant *also* absorbed 404s
    /// (an aspirational doc comment here claimed "404 collapses into
    /// `NotConfigured` semantically", but the code never actually made
    /// that distinction) — see [`Self::UpstreamNotFound`] for the now-
    /// separated terminal case.
    UpstreamUnavailable,
    /// Infrastructure failure (storage error, event-store error,
    /// repo lookup error after ingest). Surface as 500.
    Internal,
}

/// The blob row for these bytes **under the asked name**, after the
/// single-flight coalesce — one lookup at the one path that name's blob is
/// stored at. A row holding the same bytes at another path is another name's
/// row, and answering with it is what minting this name's own row (below)
/// exists to avoid.
async fn find_post_coalesce_blob(
    ctx: &Arc<AppContext>,
    repo_id: Uuid,
    name: &str,
    content_hash: &ContentHash,
) -> Result<Option<Artifact>, AppError> {
    ctx.artifact_use_case
        .find_in_repo_by_path(repo_id, &oci_blob_coords(name, content_hash).path)
        .await
}

/// On local CAS miss, attempt to fetch the blob from a configured
/// upstream and ingest it locally. Returns
/// [`UpstreamPullOutcome::NotConfigured`] when the repository has no
/// matching upstream mapping — caller treats this as `BLOB_UNKNOWN`.
///
/// The `fetch_blob + ingest_verified` pair is wrapped in
/// `PullDedup::coalesce_blob` so N parallel callers for the same
/// `(repo, digest)` produce ≤ 1 upstream HTTP fetch + ≤ 1 CAS write.
/// The dedup key coalesces on the digest — always part of the OCI blob
/// URL by spec. Cross-repo coalescing is the design (the content hash is
/// the natural dedup boundary; `format` label is `"_any"`), and a miss
/// answers only the request that produced it: the path asked for, prefix
/// and image name included, because a registry answers a blob request
/// per name.
/// `pub(crate)` so [`crate::prefetch::fire_prefetch_trigger_oci`] can
/// spawn background pull-throughs for the config + layer blobs
/// referenced by a freshly-moved tag manifest. The trigger relies on
/// [`hort_app::pull_dedup::PullDedup`] inside this function for the
/// single-flight contract against a racing client pull.
pub(crate) async fn try_upstream_blob_pull(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    hash: &ContentHash,
) -> UpstreamPullOutcome {
    // 1. Resolve the upstream. No mapping → not-configured.
    let Some((mapping, upstream_name)) = ctx.upstream_resolver.resolve(repo.id, name) else {
        return UpstreamPullOutcome::NotConfigured;
    };

    // 2. Fetch the blob from upstream. The digest header on the
    //    request maps to the upstream's blob URL directly.
    let digest_str = format!("sha256:{}", hash.as_ref());
    tracing::info!(
        repo_key = %repo.key,
        upstream_url = %mapping.upstream_url,
        upstream_name = %upstream_name,
        upstream_name_prefix = ?mapping.upstream_name_prefix,
        digest = %digest_str,
        "OCI blob cache miss — fetching from upstream"
    );

    // Wrap the `fetch_blob + ingest_verified` pair in `coalesce_blob`.
    // The dedup key uses the request's bare hex digest — `DedupKey`
    // already namespaces by the `"sha256"` algorithm string, so we
    // pass the hex without the `sha256:` URL prefix. The request is the
    // path under this repository, so it carries the path prefix that
    // selected the upstream and the image name the upstream is asked
    // under, in the shape the manifest tag leg keys on.
    //
    // Closure-boundary contract: on success the closure returns
    // `Ok(content_hash)`; on failure `Err(AppError)`. The leader sees
    // the original `AppError` discriminator (`Domain(Conflict)` for
    // checksum mismatch, `Domain(CurationBlocked)` for curation
    // rejection); followers observe the cached `Failed` outcome and
    // surface a wrapped `AppError::External` — typed-error
    // discrimination is a leader-only concern by design.
    let blob_dedup_key = DedupKey::blob_by_hash(
        "sha256",
        hash.as_ref(),
        "oci",
        repo.id,
        &format!("/v2/{name}/blobs/{digest_str}"),
    );
    let blob_proxy = ctx
        .upstream_proxy
        .for_format(&crate::UPSTREAM_PROXY_FORMAT)
        .clone();
    let blob_ingest = ctx.ingest_use_case.clone();
    let blob_mapping = mapping.clone();
    let blob_upstream_name = upstream_name.clone();
    let blob_digest_str = digest_str.clone();
    let blob_repo_id = repo.id;
    let blob_hash = hash.clone();
    let blob_coords = oci_blob_coords(name, hash);
    let blob_upstream_url = mapping.upstream_url.clone();
    // Capture the serving mapping's per-upstream opt-in
    // (`trust_upstream_publish_time`) **before** the closure consumes
    // `mapping`. Threaded into `VerifiedIngestRequest` so `ingest_inner`
    // can gate the publish-anchored quarantine resolution on it
    // (ADR 0007).
    let blob_trust_publish_time = mapping.trust_upstream_publish_time;
    let not_found_ttl = mapping.not_found_ttl();
    let coalesce_result = ctx
        .pull_dedup
        .coalesce_blob(blob_dedup_key, not_found_ttl, move || async move {
            let fetch = blob_proxy
                .fetch_blob(blob_mapping, blob_upstream_name.clone(), blob_digest_str)
                .await
                .map_err(AppError::from)?;
            // 3. Pipe the upstream stream into IngestUseCase::ingest
            //    with the request digest as `declared_sha256`. The use
            //    case rehashes while streaming and returns `Conflict`
            //    on mismatch — the upstream-verification security
            //    primitive (ADR 0006). The `ChecksumMismatch` event
            //    fires inside the use case.
            //
            // OCI uses VerifiedIngestRequest::ProtocolNative for both
            // pull-through and direct upload. The variant carries the
            // upstream digest; the use case computes SHA-256 from the
            // streamed bytes and compares — mismatch returns Conflict
            // (mapped to 502 here per the OCI Distribution Spec error
            // vocabulary).
            //
            // The blob response's `Last-Modified` header ≈ the blob's
            // push time. Each Artifact records its own blob's hint.
            // Best-effort: absent / unparseable → None. NOT for the
            // manifest (manifests.rs handles Last-Modified separately).
            let upstream_published_at = fetch.last_modified;
            let request = VerifiedIngestRequest::ProtocolNative {
                repository_id: blob_repo_id,
                coords: blob_coords,
                content_type: "application/octet-stream".to_string(),
                actor: ApiActor {
                    user_id: Uuid::nil(),
                },
                payload_metadata: serde_json::json!({
                    "oci_source": "upstream",
                    "oci_upstream_url": blob_upstream_url,
                    "oci_upstream_name": blob_upstream_name,
                }),
                upstream_digest: blob_hash,
                upstream_published_at,
                // Serving mapping's opt-in (ADR 0007 §quarantine posture).
                trust_upstream_publish_time: blob_trust_publish_time,
            };
            let reader: Box<dyn AsyncRead + Send + Unpin> =
                Box::new(StreamReader::new(fetch.stream));
            let outcome = blob_ingest
                .ingest_verified(
                    request,
                    // A pulled blob claims only its own content; the
                    // manifest that references it carries the
                    // `oci_config` / `oci_layer` claims.
                    &[],
                    reader,
                    &OciFormatHandler,
                )
                .await?;
            Ok(outcome.artifact.sha256_checksum)
        })
        .await;

    // 4. Discriminate leader-side typed errors and map to the existing
    //    outcome variants. Follower-side errors arrive as
    //    `AppError::External("pull-dedup follower: ...")` — followers
    //    do not see the leader's full error chain and route to `Internal`
    //    per the leader-only-discrimination contract; they never
    //    re-attempt.
    let content_hash = match coalesce_result {
        Ok(h) => h,
        Err(AppError::Domain(DomainError::Conflict(msg))) => {
            tracing::warn!(
                repo_key = %repo.key,
                digest = %hash,
                conflict = %msg,
                "OCI upstream blob digest disagreed with request — refusing to cache"
            );
            return UpstreamPullOutcome::ChecksumMismatch;
        }
        // Per-format pull-through override on GET /v2/{name}/blobs/{digest}.
        // Default `CurationBlocked` → 403, but on a `docker pull`
        // cache-miss path that surfaces as a cryptic 403 mid-pull.
        // Collapse to BLOB_UNKNOWN (404) so the client sees the same
        // envelope as a genuine miss. Audit attribution lives in the
        // ingest use case's `tracing::info!`.
        Err(AppError::Domain(DomainError::CurationBlocked { .. })) => {
            return UpstreamPullOutcome::CurationBlocked;
        }
        Err(err) => {
            // Pre-coalesce code distinguished `fetch_blob` transport
            // errors (→ `UpstreamUnavailable` / `UpstreamNotFound`) from
            // post-ingest infrastructure failures (→ `Internal`) by
            // returning before vs after the ingest step. After the wrap
            // both paths converge here; preserve the split by
            // string-matching the rendered error — the upstream HTTP
            // adapter prefixes its errors with "upstream:<kind>:<detail>"
            // (see `MockUpstreamProxy::fetch_blob`, the production
            // `UpstreamHttpAdapter`'s `classified_error`, and the
            // identical pattern in `manifests.rs::map_manifest_pull_error`,
            // which this mirrors).
            //
            // A definitive upstream 404 ("not_found" — the blob is
            // genuinely absent upstream) is checked FIRST and separately
            // from the broader "upstream:" match, so it routes to
            // `UpstreamNotFound` (terminal 404) rather than being
            // swallowed by the 5xx/transport `UpstreamUnavailable`
            // bucket (#53 — the bug this fixes: containerd treats a 502
            // as retryable and hangs with no `ErrImagePull`).
            let msg = err.to_string();
            if msg.contains("404") || msg.contains("not_found") {
                tracing::info!(
                    repo_key = %repo.key,
                    upstream_url = %mapping.upstream_url,
                    upstream_name = %upstream_name,
                    digest = %digest_str,
                    "OCI upstream blob fetch returned not-found — terminal, layer genuinely \
                     absent upstream"
                );
                return UpstreamPullOutcome::UpstreamNotFound;
            }
            if msg.contains("upstream:") || msg.contains("upstream ") {
                tracing::warn!(
                    repo_key = %repo.key,
                    upstream_url = %mapping.upstream_url,
                    upstream_name = %upstream_name,
                    digest = %digest_str,
                    error = %err,
                    "OCI upstream blob fetch failed"
                );
                return UpstreamPullOutcome::UpstreamUnavailable;
            }
            tracing::error!(
                repo_key = %repo.key,
                digest = %hash,
                error = %err,
                "OCI upstream blob ingest failed"
            );
            return UpstreamPullOutcome::Internal;
        }
    };

    finalise_blob_pull(ctx, repo, name, content_hash).await
}

async fn finalise_blob_pull(
    ctx: &Arc<AppContext>,
    repo: &Repository,
    name: &str,
    content_hash: ContentHash,
) -> UpstreamPullOutcome {
    // Both leader and follower re-resolve the requested name's row.
    // `find_in_repo_by_path` hydrates its quarantine deadline before
    // the handler serves it.
    match find_post_coalesce_blob(ctx, repo.id, name, &content_hash).await {
        Ok(Some(artifact)) => UpstreamPullOutcome::Ingested(Box::new(artifact)),
        Ok(None) => {
            // A follower can miss because its leader ingested into a
            // different repository, or because this repository only
            // holds the bytes under another image name. In both cases
            // CAS already holds upstream-verified bytes (ADR 0006).
            // Register this name's own row without another fetch or put.
            match ctx
                .ingest_use_case
                .register_existing_cas_blob(
                    RegisterExistingCasBlobRequest {
                        repository_id: repo.id,
                        coords: oci_blob_coords(name, &content_hash),
                        content_type: "application/octet-stream".to_string(),
                        actor: ApiActor {
                            user_id: Uuid::nil(),
                        },
                        payload_metadata: serde_json::json!({
                            "oci_source": "upstream_coalesced_follower",
                        }),
                        content_hash: content_hash.clone(),
                        // The shared registration tail resolves this row's
                        // quarantine gate; the leader's row may belong
                        // to another repository and cannot supply it.
                        seed_import_quarantine_anchor: None,
                        // A pulled-through FILE / blob claims only its own
                        // content; the mint derives that edge itself. Only a
                        // manifest-shaped follower has foreign bytes to claim.
                        claimed_edges: Vec::new(),
                    },
                    &OciFormatHandler,
                )
                .await
            {
                Ok(outcome) => UpstreamPullOutcome::Ingested(Box::new(outcome.artifact)),
                Err(err) => {
                    tracing::error!(
                        repo_key = %repo.key,
                        hash = %content_hash,
                        error = %err,
                        "OCI upstream blob: register_existing_cas_blob failed"
                    );
                    UpstreamPullOutcome::Internal
                }
            }
        }
        Err(err) => {
            tracing::error!(
                repo_key = %repo.key,
                hash = %content_hash,
                error = %err,
                "OCI upstream blob: post-coalesce artifact lookup failed"
            );
            UpstreamPullOutcome::Internal
        }
    }
}

// ---------------------------------------------------------------------------
// Response builder
// ---------------------------------------------------------------------------

/// Assemble the spec-mandated headers for a blob response. HEAD passes
/// `body = None` to produce an empty wire body; GET passes the CAS
/// stream. Header set is bit-identical across the two paths — the OCI
/// spec allows a HEAD-then-GET client to compare headers to short-
/// circuit the GET, so divergence here would be a client-visible bug.
///
/// Always advertises `Accept-Ranges: bytes` so OCI / kubelet /
/// containerd clients know they may resume interrupted layer
/// downloads with `Range: bytes=N-`.
fn build_response(artifact: &Artifact, hash: &ContentHash, body: Option<Body>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    // Always emit Content-Length — even for zero-byte blobs. OCI's
    // empty config blob
    // (`sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`)
    // is a legal 0-byte object; without `Content-Length: 0` axum
    // chunk-encodes the empty response and strict clients mis-handle.
    // `i64::from(0)` produces a valid HeaderValue.
    headers.insert(CONTENT_LENGTH, artifact.size_bytes.into());
    // `Docker-Content-Digest` is the canonical digest advertised to
    // OCI / Docker clients — it must always echo `sha256:<hex>`.
    // HeaderValue::from_str can fail only on non-ASCII / invalid
    // header bytes; `sha256:<hex>` is 7 + 64 ASCII characters and
    // never trips that path. `expect` is the right reaction: an error
    // here means `ContentHash` was constructed with invalid bytes,
    // which its `FromStr` impl already forbids.
    headers.insert(
        "Docker-Content-Digest",
        HeaderValue::from_str(&format!("sha256:{}", hash.as_ref()))
            .expect("sha256:<hex> is valid ASCII"),
    );
    headers.insert("Accept-Ranges", HeaderValue::from_static("bytes"));

    let body = body.unwrap_or_else(Body::empty);
    (StatusCode::OK, headers, body).into_response()
}

/// Resolve a parsed `ByteRange` against `size` to absolute (first,
/// last) byte positions, both inclusive. Suffix > size clamps to the
/// whole content per RFC 7233 §2.1 — same rule the storage adapter
/// applies. The handler needs the resolution too to populate
/// `Content-Range` / `Content-Length`.
fn resolve_byte_range(range: &ByteRange, size: u64) -> (u64, u64) {
    match *range {
        ByteRange::Inclusive { start, end } => (start, end),
        ByteRange::From { start } => (start, size - 1),
        ByteRange::Suffix { last } => {
            if last >= size {
                (0, size - 1)
            } else {
                (size - last, size - 1)
            }
        }
    }
}

/// Build a 206 Partial Content response per RFC 7233 §4.1.
///
/// Headers:
/// - `Content-Type: application/octet-stream` (same as 200)
/// - `Content-Length: <last - first + 1>` (the slice's length, NOT the
///   whole-blob size)
/// - `Content-Range: bytes <first>-<last>/<size>` (RFC §4.2)
/// - `Docker-Content-Digest: sha256:<hex>` — the FULL blob digest,
///   not a chunk hash. OCI clients use this to verify the assembled
///   blob after concatenating partial fetches; see the kubelet-
///   resume regression-guard test.
/// - `Accept-Ranges: bytes` — emitted on 206 too (production
///   registries do this; some clients use it to detect the server
///   supports range even on a partial response).
fn build_206_response(
    artifact: &Artifact,
    hash: &ContentHash,
    range: &ByteRange,
    body: Option<Body>,
) -> Response {
    let size = artifact.size_bytes.max(0) as u64;
    let (first, last) = resolve_byte_range(range, size);
    let len = last - first + 1;

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let len_i64 = len as i64;
    headers.insert(CONTENT_LENGTH, len_i64.into());
    headers.insert(
        "Content-Range",
        HeaderValue::from_str(&format!("bytes {first}-{last}/{size}"))
            .expect("bytes A-B/C is valid ASCII"),
    );
    headers.insert(
        "Docker-Content-Digest",
        HeaderValue::from_str(&format!("sha256:{}", hash.as_ref()))
            .expect("sha256:<hex> is valid ASCII"),
    );
    headers.insert("Accept-Ranges", HeaderValue::from_static("bytes"));

    let body = body.unwrap_or_else(Body::empty);
    (StatusCode::PARTIAL_CONTENT, headers, body).into_response()
}

/// Build a 416 Range Not Satisfiable response per RFC 7233 §4.4.
///
/// `Content-Range: bytes */<size>` — the literal `*` is RFC-mandated
/// and signals "no satisfiable range" rather than an actual byte
/// span. Body is empty; clients get the size from the header.
///
/// `Accept-Ranges: bytes` is included so the client can re-issue with
/// a satisfiable range. The OCI spec does not define a 416 error
/// envelope; we leave the body empty (matches Docker Registry V2
/// behaviour).
fn build_416_response(size: u64) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Range",
        HeaderValue::from_str(&format!("bytes */{size}")).expect("bytes */N is valid ASCII"),
    );
    headers.insert("Accept-Ranges", HeaderValue::from_static("bytes"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    (StatusCode::RANGE_NOT_SATISFIABLE, headers, Body::empty()).into_response()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::to_bytes;
    use axum::http::{Method, Request};
    use axum::Router;
    use chrono::{DateTime, Utc};
    use tower::ServiceExt;
    use uuid::Uuid;

    /// The OCI name the seeded-blob tests `GET` under. Named because a blob's
    /// identity path carries it: a row seeded under another name is another
    /// name's row, and the 404 that follows is the point of
    /// [`scoped_blob_get_does_not_cross_names`] rather than a fixture slip.
    const SERVED_NAME: &str = "nginx";

    // ---------------------------------------------------------------------
    // Range-header parser tests
    // ---------------------------------------------------------------------

    #[test]
    fn parse_range_inclusive_first_100_bytes() {
        let r = parse_range_header("bytes=0-99", 1024).unwrap();
        assert_eq!(r, ByteRange::Inclusive { start: 0, end: 99 });
    }

    #[test]
    fn parse_range_inclusive_middle_slice() {
        let r = parse_range_header("bytes=500-999", 1024).unwrap();
        assert_eq!(
            r,
            ByteRange::Inclusive {
                start: 500,
                end: 999
            }
        );
    }

    #[test]
    fn parse_range_inclusive_clamps_end_to_size_minus_one() {
        // RFC 7233 §2.1: end >= size → clamp to size-1, serve 206
        // with Content-Range bytes start-(size-1)/size.
        let r = parse_range_header("bytes=500-99999", 1024).unwrap();
        assert_eq!(
            r,
            ByteRange::Inclusive {
                start: 500,
                end: 1023
            }
        );
    }

    #[test]
    fn parse_range_inclusive_start_equals_end_is_single_byte() {
        let r = parse_range_header("bytes=42-42", 1024).unwrap();
        assert_eq!(r, ByteRange::Inclusive { start: 42, end: 42 });
    }

    #[test]
    fn parse_range_from_offset() {
        let r = parse_range_header("bytes=99-", 1024).unwrap();
        assert_eq!(r, ByteRange::From { start: 99 });
    }

    #[test]
    fn parse_range_from_zero_is_whole_content() {
        let r = parse_range_header("bytes=0-", 1024).unwrap();
        assert_eq!(r, ByteRange::From { start: 0 });
    }

    #[test]
    fn parse_range_suffix() {
        let r = parse_range_header("bytes=-50", 1024).unwrap();
        assert_eq!(r, ByteRange::Suffix { last: 50 });
    }

    #[test]
    fn parse_range_suffix_larger_than_size_is_passed_through() {
        // The adapter clamps; the parser forwards.
        let r = parse_range_header("bytes=-99999", 1024).unwrap();
        assert_eq!(r, ByteRange::Suffix { last: 99999 });
    }

    #[test]
    fn parse_range_inclusive_start_greater_than_end_is_416() {
        let err = parse_range_header("bytes=200-100", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_inclusive_start_at_size_is_416() {
        let err = parse_range_header("bytes=1024-2000", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_from_at_or_beyond_size_is_416() {
        let err = parse_range_header("bytes=10000000-", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
        let err = parse_range_header("bytes=1024-", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_suffix_zero_is_416() {
        // RFC §2.1: zero-length suffix has no satisfiable byte.
        let err = parse_range_header("bytes=-0", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_multi_range_is_416() {
        // We do not support multipart/byteranges. Future implementers
        // WILL try to add this — the rejection is intentional.
        let err = parse_range_header("bytes=0-99,200-299", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_missing_bytes_prefix_is_416() {
        let err = parse_range_header("0-99", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_other_unit_is_416() {
        // The grammar allows other units in principle; we only honour
        // `bytes`. No `bytes=` prefix → 416.
        let err = parse_range_header("seconds=0-99", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_empty_value_is_416() {
        let err = parse_range_header("", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_just_bytes_equals_is_416() {
        let err = parse_range_header("bytes=", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_just_dash_is_416() {
        // `bytes=-` has neither suffix length nor numeric start.
        let err = parse_range_header("bytes=-", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_non_numeric_is_416() {
        assert_eq!(
            parse_range_header("bytes=abc-99", 1024).unwrap_err(),
            RangeError::NotSatisfiable { size: 1024 }
        );
        assert_eq!(
            parse_range_header("bytes=0-xyz", 1024).unwrap_err(),
            RangeError::NotSatisfiable { size: 1024 }
        );
        assert_eq!(
            parse_range_header("bytes=-abc", 1024).unwrap_err(),
            RangeError::NotSatisfiable { size: 1024 }
        );
    }

    #[test]
    fn parse_range_multiple_dashes_in_spec_is_416() {
        // `bytes=1-2-3` is not a valid byte-range-spec; reject.
        let err = parse_range_header("bytes=1-2-3", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_negative_inclusive_is_416() {
        // u64 can't parse a leading `-` other than the suffix form;
        // `bytes=-5-10` should not parse as anything sensible.
        let err = parse_range_header("bytes=-5-10", 1024).unwrap_err();
        assert_eq!(err, RangeError::NotSatisfiable { size: 1024 });
    }

    #[test]
    fn parse_range_zero_size_object_any_range_is_416() {
        // size = 0 means there are no satisfiable bytes; every form
        // 416s. Empty config blob is a real OCI object — make sure
        // we never serve it as 206.
        assert_eq!(
            parse_range_header("bytes=0-0", 0).unwrap_err(),
            RangeError::NotSatisfiable { size: 0 }
        );
        assert_eq!(
            parse_range_header("bytes=0-", 0).unwrap_err(),
            RangeError::NotSatisfiable { size: 0 }
        );
        assert_eq!(
            parse_range_header("bytes=-1", 0).unwrap_err(),
            RangeError::NotSatisfiable { size: 0 }
        );
    }

    use hort_app::use_cases::test_support::{
        persisted_artifact_rejected, sample_artifact, sample_repository, MockArtifactRepository,
        MockConstituentStatusReader, MockEventStore, MockPolicyProjectionRepository,
        MockRepositoryRepository, MockStoragePort,
    };
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::repository::{Repository, RepositoryFormat};
    use metrics_exporter_prometheus::PrometheusBuilder;

    use hort_http_core::context::AppContext;
    use hort_http_core::test_support::{build_mock_ctx, with_provenance_hold_hydration};

    use crate::test_tracing::{capture_tracing, events_at, CapturedEvent};

    // -- Fixtures -----------------------------------------------------------

    fn valid_hex() -> &'static str {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }

    fn oci_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.format = RepositoryFormat::Oci;
        r
    }

    /// Concrete mocks returned alongside the `AppContext` so tests can
    /// seed artifacts / repos / CAS content directly — the `AppContext`
    /// stores them behind `Arc<dyn Trait>` which can't downcast at
    /// runtime.
    struct Harness {
        ctx: Arc<AppContext>,
        artifacts: Arc<MockArtifactRepository>,
        repositories: Arc<MockRepositoryRepository>,
        storage: Arc<MockStoragePort>,
        /// The artifact's own event stream — where a `Rejected` row's
        /// rejection axis actually lives. `MockArtifactRepository` clears
        /// `Artifact::rejection_reason` on read exactly as Postgres's one
        /// `row -> Artifact` mapper does, so an axis test seeds an
        /// `ArtifactRejected` here and the use-case hydration recovers
        /// it; setting the field on a fixture entity proves nothing.
        events: Arc<MockEventStore>,
        /// Policy projections, for the tests whose subject is WHICH hold a
        /// `Quarantined` artifact is in: the harness's global seed carries
        /// `provenance_mode: Off`, so a repo-scoped `Required` seed is what
        /// makes the read-path hydration derive
        /// `Artifact::provenance_hold_indefinite`.
        policy_projections: Arc<MockPolicyProjectionRepository>,
        /// The content-level verdict read the download gate asks — "is a
        /// terminal verdict standing against these bytes?". Answers from
        /// the same seeded `MockArtifactRepository`, so a sibling row is
        /// seeded like any other row; this handle is for the fail-closed
        /// arm, where the question itself cannot be resolved.
        constituent_status: Arc<MockConstituentStatusReader>,
    }

    fn harness() -> Harness {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (ctx, mocks) = build_mock_ctx(handle);
        Harness {
            ctx,
            artifacts: mocks.artifacts,
            repositories: mocks.repositories,
            storage: mocks.storage,
            events: mocks.events,
            policy_projections: mocks.policy_projections,
            constituent_status: mocks.constituent_status,
        }
    }

    /// Drive the full dispatcher chain (`get_pull` / `head_pull`
    /// routing through [`super::super::tail::parse_tail`] into
    /// [`super::serve`]) so the blob-serve happy path AND the route-
    /// level NAME_UNKNOWN fallback are exercised end-to-end.
    fn blob_router(ctx: Arc<AppContext>) -> Router {
        Router::new()
            .route(
                "/v2/{repo_key}/{*tail}",
                axum::routing::get(super::super::get_pull).head(super::super::head_pull),
            )
            .with_state(ctx)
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

    /// Seed an artifact at `blobs/<name>/sha256:<hex>` under
    /// [`SERVED_NAME`] — the name these tests `GET` under, because the
    /// identity path carries it — with content pre-loaded
    /// into CAS. Takes concrete mock handles from [`Harness`] so no
    /// `as_any` / downcast is required.
    fn seed_blob(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        hex: &str,
        content: &[u8],
        status: QuarantineStatus,
    ) -> Uuid {
        let hash: ContentHash = hex.parse().unwrap();
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = oci_blob_coords(SERVED_NAME, &hash).path;
        a.sha256_checksum = hash.clone();
        a.size_bytes = content.len() as i64;
        a.quarantine_status = status;
        if matches!(status, QuarantineStatus::Quarantined) {
            // Only the anchor is meaningful here: `ArtifactUseCase::
            // hydrate_quarantine_deadline` (invoked by `find_visible_by_path`
            // on every read) recomputes `quarantine_deadline` from this
            // anchor + the resolved policy duration — no active policy in
            // this harness, so it resolves to `DefaultPolicy::
            // quarantine_duration_secs` (24h). A `quarantine_deadline` set
            // directly here would be discarded before `serve()` ever sees
            // it, so this helper does not set one (see
            // `seed_blob_with_deadline`'s doc for a caller that needs a
            // specific deadline value via `is_window_elapsed` instead).
            a.quarantine_window_start = Some(Utc::now());
        }
        let id = a.id;
        artifacts.insert(a);
        storage.insert_content(hash, content.to_vec());
        id
    }

    #[test]
    fn scoped_blob_get_does_not_cross_names() {
        use hort_domain::ports::artifact_repository::ArtifactRepository;
        use sha2::Digest;
        let (same, other) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let body = b"blob-identity";
            let hex = hex::encode(sha2::Sha256::digest(body));
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                body,
                QuarantineStatus::None,
            );
            let hash: ContentHash = hex.parse().unwrap();
            let mut artifact = h
                .artifacts
                .find_by_path(repo_id, &oci_blob_coords(SERVED_NAME, &hash).path)
                .await
                .unwrap()
                .unwrap();
            artifact.path = oci_blob_coords("library/nginx", &hash).path;
            h.artifacts.insert(artifact);
            let router = blob_router(h.ctx.clone());
            let same = router
                .clone()
                .oneshot(
                    Request::get(format!("/v2/myrepo/library/nginx/blobs/sha256:{hex}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let other = router
                .oneshot(
                    Request::get(format!("/v2/myrepo/other/thing/blobs/sha256:{hex}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            (same.status(), other.status())
        });
        assert_eq!(same, StatusCode::OK);
        assert_eq!(other, StatusCode::NOT_FOUND);
    }

    /// Like [`seed_blob`], but for `Quarantined` lets the caller control
    /// the effective deadline directly instead of the fixed +120s default —
    /// used by the #65 bounded-await tests, which need to control whether
    /// the window has ELAPSED (past) or is a genuine still-running hold
    /// (future).
    ///
    /// `quarantine_window_start` — not `quarantine_deadline` — is what
    /// actually reaches the handler: `ArtifactUseCase::hydrate_quarantine_deadline`
    /// (invoked by `find_visible_by_path` on every read) recomputes and
    /// overwrites `quarantine_deadline` from `quarantine_window_start`
    /// (issue #76: `anchor + resolved-policy-duration`, no active
    /// policy in this harness → `DefaultPolicy::quarantine_duration_secs`,
    /// 24h). So `deadline` here is written to `quarantine_window_start`;
    /// any `quarantine_deadline` set directly on the fixture would be
    /// discarded before `serve()` ever sees it. Callers that need a
    /// SPECIFIC, exactly-controlled `quarantine_deadline` for a
    /// past-vs-future distinction should keep using
    /// [`QuarantineUseCase::is_window_elapsed`]'s own resolution path
    /// (unaffected by this fixture) rather than relying on this
    /// hydrated field's exact value.
    fn seed_blob_with_deadline(
        artifacts: &MockArtifactRepository,
        storage: &MockStoragePort,
        repo_id: Uuid,
        hex: &str,
        content: &[u8],
        status: QuarantineStatus,
        deadline: DateTime<Utc>,
    ) -> Uuid {
        let hash: ContentHash = hex.parse().unwrap();
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = oci_blob_coords(SERVED_NAME, &hash).path;
        a.sha256_checksum = hash.clone();
        a.size_bytes = content.len() as i64;
        a.quarantine_status = status;
        a.quarantine_window_start = Some(deadline);
        a.quarantine_deadline = Some(deadline);
        let id = a.id;
        artifacts.insert(a);
        storage.insert_content(hash, content.to_vec());
        id
    }

    // -- Handler: missing repo / blob / digest -----------------------------

    /// Missing repo, AUTHENTICATED caller → `NAME_UNKNOWN` 404 through the
    /// full router. Post-D1/D2 the anonymous path challenges with 401
    /// (covered by `blob_read_denial_challenges_anonymous_and_404s_authenticated`);
    /// this pins the authenticated anti-enum 404 end-to-end. A principal is
    /// injected directly because `blob_router` omits the bearer middleware.
    #[test]
    fn get_blob_missing_repo_authenticated_returns_404_name_unknown() {
        let (status, body) = run(async {
            let h = harness();
            // No repo insert — `find_by_key("missing-repo")` misses.
            let router = blob_router(h.ctx);
            let uri = format!("/v2/missing-repo/nginx/blobs/sha256:{}", valid_hex());
            let mut req = Request::get(&uri).body(Body::empty()).unwrap();
            hort_http_core::middleware::auth::test_support::inject_optional_principal_some(
                &mut req,
                crate::test_authz::grantless_principal(),
            );
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "NAME_UNKNOWN");
    }

    #[test]
    fn get_blob_repo_exists_but_blob_missing_returns_404_blob_unknown() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{}", valid_hex());
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "BLOB_UNKNOWN");
        assert_eq!(
            parsed["errors"][0]["detail"]["digest"],
            format!("sha256:{}", valid_hex())
        );
    }

    #[test]
    fn get_blob_unsupported_digest_algo_returns_400_unsupported() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(
                    Request::get(
                        "/v2/myrepo/nginx/blobs/sha512:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    )
                    .body(Body::empty())
                    .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNSUPPORTED");
    }

    #[test]
    fn get_blob_malformed_digest_returns_400_digest_invalid() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = blob_router(h.ctx);
            // Too short — not 64 hex chars.
            let resp = router
                .oneshot(
                    Request::get("/v2/myrepo/nginx/blobs/sha256:deadbeef")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DIGEST_INVALID");
    }

    // -- Happy path --------------------------------------------------------

    #[test]
    fn get_blob_served_with_spec_headers() {
        // Pre-compute the hash outside the async block so it can be
        // used both for seeding and URL construction. Digest of the
        // test payload — the handler does not re-verify, it just streams.
        let content = b"hello world".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, headers, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::None,
            );
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get("docker-content-digest")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("sha256:{hex}"),
        );
        assert_eq!(
            headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/octet-stream"
        );
        assert_eq!(
            headers
                .get(CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            content.len(),
        );
        assert_eq!(body, content);
    }

    // -- HEAD parity -------------------------------------------------------

    #[test]
    fn head_blob_returns_empty_body_with_identical_headers() {
        let content = b"head parity content".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, headers, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::None,
            );
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::HEAD)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"", "HEAD must return an empty body");
        // Identical header set to GET — HEAD-before-GET clients rely
        // on byte-matching Content-Length + Docker-Content-Digest.
        assert_eq!(
            headers
                .get("docker-content-digest")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("sha256:{hex}"),
        );
        assert_eq!(
            headers
                .get(CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            content.len(),
        );
    }

    // -- Quarantine --------------------------------------------------------

    #[test]
    fn get_blob_quarantined_returns_503_with_retry_after() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, retry_after, content_type, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
            );
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string());
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, retry_after, content_type, body)
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let retry_after = retry_after.expect("Retry-After header missing");
        let secs: i64 = retry_after.parse().unwrap();
        // Issue #76: the harness wires no active scan policy, so
        // `ArtifactUseCase::hydrate_quarantine_deadline` resolves
        // `anchor + DefaultPolicy::quarantine_duration_secs()` (24h) —
        // a real, multi-hour observation window, not the pre-#76 bare-
        // anchor clamp-to-1s. Allow a little slack for clock drift /
        // test execution time between seeding and the response.
        let default_secs = hort_domain::policy::DefaultPolicy::quarantine_duration_secs();
        assert!(
            (default_secs - 5..=default_secs).contains(&secs),
            "Retry-After out of expected range: {secs} (expected close to {default_secs})"
        );
        // Assert body shape so a regression to TOOMANYREQUESTS /
        // mis-aligned status+code pair would be caught.
        assert_eq!(
            content_type.as_deref(),
            Some("application/json"),
            "quarantine response must carry application/json"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        // `detail.retry_after_seconds` echoes the computed delta so
        // the client can cross-check against the header.
        assert!(
            parsed["errors"][0]["detail"]["retry_after_seconds"].is_i64(),
            "detail.retry_after_seconds must be a number"
        );
    }

    // -- #65 bounded-await release race -------------------------------------

    use std::num::NonZeroU32;

    use hort_http_core::test_support::{
        with_oci_pullthrough_release_wait_secs, with_quarantine_retry_after_floor_secs,
    };

    /// Cold pull-through blob: `Quarantined` with an ALREADY-ELAPSED window
    /// (the referenced-tree-descendant zero-window case) whose own async
    /// scan flips it to `Released` shortly after the GET arrives. With the
    /// bounded-await feature enabled, the handler must observe the release
    /// and serve 200 instead of the pre-#65 immediate 503.
    #[test]
    fn get_blob_quarantined_elapsed_window_releases_within_bound_returns_200() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, body) = run(async {
            let h = harness();
            let ctx = with_oci_pullthrough_release_wait_secs(&h.ctx, 5);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let artifact_id = seed_blob_with_deadline(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
                Utc::now() - chrono::Duration::seconds(1),
            );

            // Simulate the artifact's own async scan pipeline completing a
            // few hundred ms after the GET arrives: re-insert the same
            // artifact id as `Released` (`MockArtifactRepository::insert`
            // overwrites by id, mirroring a real row update).
            let artifacts = h.artifacts.clone();
            let spawn_hex = hex.clone();
            let spawn_size = content.len() as i64;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut released = sample_artifact(QuarantineStatus::Released);
                released.id = artifact_id;
                released.repository_id = repo_id;
                released.path = format!("blobs/sha256:{spawn_hex}");
                released.sha256_checksum = spawn_hex.parse().unwrap();
                released.size_bytes = spawn_size;
                artifacts.insert(released);
            });

            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, content);
    }

    /// A `Quarantined` blob whose window has NOT elapsed (a genuine,
    /// operator-configured time-hold still running) must 503 immediately —
    /// the bounded-await must never block on a hold that isn't
    /// release-pending. Asserted by wall-clock: with a large bound
    /// configured, a slow response here would mean the code incorrectly
    /// awaited the still-running window instead of returning immediately.
    #[test]
    fn get_blob_quarantined_unelapsed_window_returns_503_immediately() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, elapsed) = run(async {
            let h = harness();
            // Bound is large enough that a wrongly-awaited request would
            // take clearly longer than the assertion threshold below.
            let ctx = with_oci_pullthrough_release_wait_secs(&h.ctx, 30);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // A genuine still-running hold: the window is in the FUTURE,
            // unlike the elapsed-window fixtures above.
            seed_blob_with_deadline(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
                Utc::now() + chrono::Duration::seconds(120),
            );
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let started = std::time::Instant::now();
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            (status, started.elapsed())
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            elapsed < Duration::from_secs(2),
            "request took {elapsed:?}; bounded-await incorrectly waited on a \
             not-yet-elapsed genuine time-quarantine"
        );
    }

    /// Cold pull-through blob whose window has elapsed but whose scan never
    /// completes (or is still running past the bound): the bounded-await
    /// must fall back to the existing 503+Retry-After behaviour once the
    /// bound is exhausted, never hang indefinitely and never serve the
    /// still-quarantined blob.
    #[test]
    fn get_blob_quarantined_elapsed_window_scan_never_completes_falls_back_to_503() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, elapsed) = run(async {
            let h = harness();
            let ctx = with_oci_pullthrough_release_wait_secs(&h.ctx, 1);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // No background task re-inserts the artifact: the scan never
            // completes within the bound.
            seed_blob_with_deadline(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
                Utc::now() - chrono::Duration::seconds(1),
            );
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let started = std::time::Instant::now();
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            (status, started.elapsed())
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        // Must have actually waited out (approximately) the configured
        // 1s bound before falling back — not returned instantly.
        assert!(
            elapsed >= Duration::from_millis(900),
            "fell back to 503 too early ({elapsed:?}); bounded-await must \
             exhaust its bound before giving up"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "fell back to 503 too late ({elapsed:?}); bound is not being enforced"
        );
    }

    // -- the fourth load path: a rejection observed INSIDE the bound ------

    /// Drive the shape an operator actually meets: a cold pull-through
    /// blob held `Quarantined` with an ALREADY-ELAPSED window whose own
    /// scan **rejects** it a few hundred ms into the bounded await. The
    /// loop observes the terminal status through
    /// `ArtifactUseCase::get_by_id` and hands that row to the refusal
    /// gate, so this is the only blob path on which the axis a 403 names
    /// is resolved by the poll loop's re-read rather than by the
    /// visibility-checked read at the top of `serve`.
    ///
    /// Returns the response alongside every `tracing` event the request
    /// emitted — the false `error!` is half of what the probe measured,
    /// so a status-and-body assertion alone cannot settle it.
    ///
    /// `axis` is what the scan's `ArtifactRejected` carries; `None` seeds
    /// no rejection at all, which is ADR 0039 D6's illegal state. The
    /// simulated pipeline appends to the stream **before** flipping the
    /// projection, because the real one commits both in one transaction:
    /// flipping first would open a window in which a poll legitimately
    /// sees `Rejected` over an empty stream and reports D6, which is the
    /// other test's subject rather than this one's.
    fn rejected_inside_the_bound(
        axis: Option<RejectionReason>,
    ) -> ((StatusCode, Vec<u8>), Vec<CapturedEvent>) {
        let content = b"rejected mid-wait".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        capture_tracing(|| {
            run(async {
                let h = harness();
                // Both halves of the wiring matter: the bound makes the
                // poll loop reachable, and the hydration opt-in gives the
                // use case the ports it derives the axis with (see
                // `with_provenance_hold_hydration`'s own doc).
                let ctx = with_provenance_hold_hydration(&with_oci_pullthrough_release_wait_secs(
                    &h.ctx, 5,
                ));
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let artifact_id = seed_blob_with_deadline(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &hex,
                    &content,
                    QuarantineStatus::Quarantined,
                    Utc::now() - chrono::Duration::seconds(1),
                );

                let artifacts = h.artifacts.clone();
                let events = h.events.clone();
                let spawn_hex = hex.clone();
                let spawn_size = content.len() as i64;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    events.set_stream(
                        &hort_domain::events::StreamId::artifact(artifact_id),
                        axis.map(|reason| {
                            vec![persisted_artifact_rejected(artifact_id, reason, 1)]
                        })
                        .unwrap_or_default(),
                    );
                    // `MockArtifactRepository::insert` overwrites by id
                    // and clears the transient fields on the way in,
                    // mirroring a real row update: the axis can only come
                    // back off the stream above.
                    let mut rejected = sample_artifact(QuarantineStatus::Rejected);
                    rejected.id = artifact_id;
                    rejected.repository_id = repo_id;
                    rejected.path = format!("blobs/sha256:{spawn_hex}");
                    rejected.sha256_checksum = spawn_hex.parse().unwrap();
                    rejected.size_bytes = spawn_size;
                    artifacts.insert(rejected);
                });

                let router = blob_router(ctx);
                let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
                let resp = router
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = resp.status();
                let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                (status, body)
            })
        })
    }

    /// A blob rejected inside the bound answers `403 DENIED` **with** the
    /// axis its stream carries, and nothing in the request logs at
    /// `error!`.
    ///
    /// Both halves were wrong before the fourth load path hydrated: the
    /// refusal reached the client axis-less although the stream said
    /// `scanner`, and the ADR 0039 D6 `error!` fired as a false alarm on
    /// an artifact with nothing whatsoever wrong with its record — which
    /// is the failure mode that makes a D6 line worthless, since it then
    /// fires on every healthy rejection and buries the one real
    /// violation.
    ///
    /// This is the likeliest way an operator meets a rejected blob at
    /// all: `HORT_OCI_PULLTHROUGH_RELEASE_WAIT_SECS` defaults to 10, so
    /// a layer blocked mid-`docker pull` on a pull-through repository
    /// takes exactly this path with no configuration at all.
    #[test]
    fn get_blob_rejected_inside_the_bound_names_the_axis_and_raises_no_false_alarm() {
        let ((status, body), records) = rejected_inside_the_bound(Some(RejectionReason::Scanner));

        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["message"], "artifact is rejected");
        assert_eq!(
            parsed["errors"][0]["detail"]["axis"], "scanner",
            "the rejection observed inside the wait must reach the wire with its axis: {parsed}"
        );
        // Both emitters, named: the handler's own "no axis to report"
        // line and the use case's D6 line. Asserting per-target rather
        // than "no ERROR anywhere" keeps the claim about these two
        // callsites — the capture filters nothing.
        for target in [
            "hort_http_oci::blobs",
            "hort_app::use_cases::artifact_use_case",
        ] {
            assert!(
                events_at(&records, tracing::Level::ERROR, target).is_empty(),
                "a healthy rejection must not log at error! ({target}): {records:#?}"
            );
        }
    }

    /// The detector is extended, not silenced: the same path, with a
    /// `Rejected` projection and **no** `ArtifactRejected` behind it,
    /// still reports ADR 0039 D6's illegal state — at `error!`, from both
    /// the use case that looked and the handler that could not name an
    /// axis — and still refuses, naming the subject and inventing no
    /// `unknown` token.
    ///
    /// Before the fourth load path hydrated, this case and the healthy
    /// one above were indistinguishable here: neither carried an axis and
    /// both fired the handler's line.
    #[test]
    fn get_blob_rejected_inside_the_bound_with_no_rejection_on_the_stream_still_reports_d6() {
        let ((status, body), records) = rejected_inside_the_bound(None);

        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert!(
            parsed["errors"][0]["detail"]["subject"].is_string(),
            "the subject is owed regardless: {parsed}"
        );
        assert!(
            parsed["errors"][0]["detail"].get("axis").is_none(),
            "an unrecoverable axis emits no axis field: {parsed}"
        );

        let use_case_errors = events_at(
            &records,
            tracing::Level::ERROR,
            "hort_app::use_cases::artifact_use_case",
        );
        assert!(
            use_case_errors
                .iter()
                .any(|e| e.fields.contains("carries no ArtifactRejected")),
            "the use case read the stream and must report the illegal state: {records:#?}"
        );
        assert!(
            events_at(&records, tracing::Level::ERROR, "hort_http_oci::blobs")
                .iter()
                .any(|e| e.fields.contains("no rejection axis to report")),
            "the refusing handler must say it had no axis: {records:#?}"
        );
        // Not a `warn!`: the read happened. Collapsing the two would make
        // the D6 line unreadable — "could not look" and "looked, and the
        // record is not there" are different operator actions.
        assert!(
            events_at(
                &records,
                tracing::Level::WARN,
                "hort_app::use_cases::artifact_use_case"
            )
            .is_empty(),
            "a read that succeeded must not also warn: {records:#?}"
        );
    }

    /// The hold half of the same gap. A blob whose window has elapsed and
    /// whose scan does NOT land inside the bound is handed back by the
    /// loop and 503s — and that 503's `Retry-After` is now derived from
    /// the artifact's own window instead of the flat "deadline unknown"
    /// hour an unhydrated row fell through to.
    ///
    /// An elapsed window is in the past, so what the derivation yields
    /// there is the operator-configured floor
    /// (`HORT_QUARANTINE_RETRY_AFTER_FLOOR_SECS`). For this hold a number
    /// is the honest answer — what it waits on is the artifact's own scan
    /// verdict, which does arrive — and the floor is how long that
    /// typically takes; one second, which this path used to advertise,
    /// is how often a `Retry-After`-honouring client would then poll. The
    /// hold that waits on an external event instead advertises no
    /// deadline at all (ADR 0039 D5), asserted by
    /// `get_blob_required_pending_elapsed_window_returns_503_without_consuming_bound`.
    ///
    /// The floor configured here is deliberately neither the harness
    /// default nor `3600`, which is what makes this a test of the whole
    /// path rather than of the arithmetic: the number on the wire can
    /// only have come from this context, through the handler, into
    /// `check_quarantine`. A flat hour would mean the row reaching the
    /// refusal carried no deadline.
    #[test]
    fn get_blob_elapsed_window_bound_fallback_503_reports_the_hydrated_window() {
        const FLOOR: NonZeroU32 = NonZeroU32::new(37).expect("37 is non-zero");
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, retry_after) = run(async {
            let h = harness();
            let ctx = with_quarantine_retry_after_floor_secs(
                &with_provenance_hold_hydration(&with_oci_pullthrough_release_wait_secs(&h.ctx, 1)),
                FLOOR,
            );
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            // No background task: the scan never completes, so the bound
            // is exhausted and the loop returns its own last re-read.
            seed_blob_with_deadline(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
                Utc::now() - chrono::Duration::seconds(1),
            );
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string());
            (status, retry_after)
        });

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let secs: i64 = retry_after
            .expect("a timed hold keeps its Retry-After")
            .parse()
            .unwrap();
        assert_eq!(
            secs,
            i64::from(FLOOR.get()),
            "an elapsed window answers the configured floor; another value means the \
             floor this context wired did not reach `check_quarantine`"
        );
        assert_ne!(
            secs, 3600,
            "3600 is the deadline-unknown fallback — an anchored hold must never reach it"
        );
    }

    // RBAC-enabled ctx builders + the capability-token principal shape
    // are shared with the manifest suite via `crate::test_authz`.
    use crate::test_authz::{pull_scoped_cap_principal, user_grant_ctx, write_grant_ctx};

    /// A `CallerPrincipal` carrying exactly `claim`.
    fn principal_with_claim(claim: &str) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::from_u128(0xC1),
            external_id: "kc:ci".into(),
            username: "ci".into(),
            email: "ci@example.com".into(),
            claims: vec![claim.to_string()],
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    /// Drive `serve()` for `blobs/sha256:<hex>` of a freshly-seeded
    /// *quarantined* blob in a public OCI repo, returning the status. The
    /// repo is public (anonymous Read is free) so the `Write`-grant is the
    /// sole discriminator the quarantine gate sees.
    fn quarantined_blob_serve_status(head: bool, actor_claim: Option<&str>) -> StatusCode {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
            );
            // A `ci-pusher` Write grant always exists in the system; whether
            // the *caller* carries it is the variable under test.
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            let principal = actor_claim.map(principal_with_claim);
            serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                principal.as_ref(),
            )
            .await
            .status()
        })
    }

    /// Push-path regression: the OCI blob-existence check vs the quarantine gate.
    ///
    /// A write-authorized caller's `HEAD /v2/<repo>/<name>/blobs/<digest>` is the
    /// pre-flight existence/dedup probe every OCI pusher (skopeo, `docker push`)
    /// issues before uploading a blob. It MUST report that the blob EXISTS (200)
    /// so the push can dedup and complete — even when the blob's artifact is
    /// `Quarantined`. Quarantine gates the DOWNLOAD (GET), not the push-dedup
    /// existence check (quarantine invariant #1: *downloads* are blocked while
    /// held). Returning 503 here aborts the push — the production symptom on a
    /// hosted repo under a global scan-gate.
    #[test]
    fn head_blob_quarantined_by_write_authorized_caller_reports_exists_not_503() {
        let status = quarantined_blob_serve_status(/* head = */ true, Some("ci-pusher"));
        assert_eq!(
            status,
            StatusCode::OK,
            "a write-authorized pusher's blob-existence HEAD on a quarantined \
             blob must report 200 (exists) so the push can dedup and complete — \
             not 503, which aborts the push"
        );
    }

    /// Security scope guard: the push-dedup exception is gated on WRITE
    /// authorization. An anonymous (read-only) caller's HEAD on a quarantined
    /// blob still 503s, so the fix never leaks a held blob's existence to a
    /// non-writer or to the transparent-proxy pull path (invariant #5).
    #[test]
    fn head_blob_quarantined_anonymous_caller_still_returns_503() {
        let status =
            quarantined_blob_serve_status(/* head = */ true, /* anonymous */ None);
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "anonymous HEAD on a quarantined blob must stay 503 — the push-dedup \
             exception is write-authorized only, never open to pull/read callers"
        );
    }

    /// Security scope guard — the load-bearing content gate (ADR 0039). A
    /// write-authorized caller's content GET of a quarantined LAYER BLOB still
    /// 503s: the blob existence probe is HEAD-only. This is the safety boundary
    /// the widened manifest exemption relies on — `manifests.rs` now serves a
    /// held MANIFEST to a write-authorized GET (so keyed cosign can sign it),
    /// but a manifest is only metadata (config + layer digests). The runnable
    /// bytes are these layer blobs, and they stay held for every caller —
    /// including the write-authorized pusher — so no runnable content ever
    /// leaves quarantine and the image cannot be pulled or run while held.
    #[test]
    fn get_blob_quarantined_write_authorized_caller_still_returns_503() {
        let status = quarantined_blob_serve_status(/* head = */ false, Some("ci-pusher"));
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "write-authorized GET of a quarantined blob must stay 503 — only the \
             HEAD existence probe is released; content download stays held"
        );
    }

    // -- Capability-token matrix: the existence-probe exemption keys on
    //    GRANTED write authority (ADR 0039 §10) — same basis as the
    //    manifest hold-read; the content GET stays held for every
    //    caller.

    /// Drive `serve()` for the quarantined blob under a User-subject
    /// grant set attached to `principal.user_id`.
    fn quarantined_blob_cap_status(
        head: bool,
        granted: &[hort_domain::entities::rbac::Permission],
        principal: &CallerPrincipal,
    ) -> StatusCode {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
            );
            let ctx = user_grant_ctx(&h.ctx, h.repositories.clone(), principal.user_id, granted);
            serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                Some(principal),
            )
            .await
            .status()
        })
    }

    /// A pull-scoped capability principal whose identity holds Write
    /// (the push-dedup preflight under native tokens): the held-blob
    /// existence HEAD reports 200 — the read-only cap does not veto
    /// held-visibility; the grants leg decides it.
    #[test]
    fn head_blob_quarantined_pull_scoped_cap_with_write_grant_reports_exists() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xCB1);
        let p = pull_scoped_cap_principal(uid);
        assert_eq!(
            quarantined_blob_cap_status(
                /* head = */ true,
                &[Permission::Read, Permission::Write],
                &p
            ),
            StatusCode::OK,
            "held-blob HEAD by a pull-scoped cap principal with a Write grant must \
             report exists — the exemption keys on granted authority, not the cap"
        );
    }

    /// The content gate is untouched by the granted-authority basis: a
    /// write-granted pull-scoped cap principal's GET of the held blob
    /// stays 503 — only the HEAD existence probe is released.
    #[test]
    fn get_blob_quarantined_pull_scoped_cap_with_write_grant_still_returns_503() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xCB2);
        let p = pull_scoped_cap_principal(uid);
        assert_eq!(
            quarantined_blob_cap_status(
                /* head = */ false,
                &[Permission::Read, Permission::Write],
                &p
            ),
            StatusCode::SERVICE_UNAVAILABLE,
            "held-blob content GET must stay 503 for every caller — the layer bytes \
             never leave quarantine"
        );
    }

    /// Scope guard: a pull-scoped cap principal whose identity holds
    /// only Read gets no existence probe — granted WRITE authority keys
    /// the exemption.
    #[test]
    fn head_blob_quarantined_pull_scoped_cap_read_only_grantee_stays_503() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xCB3);
        let p = pull_scoped_cap_principal(uid);
        assert_eq!(
            quarantined_blob_cap_status(/* head = */ true, &[Permission::Read], &p),
            StatusCode::SERVICE_UNAVAILABLE,
            "a read-only grantee's held-blob HEAD must stay 503"
        );
    }

    // -- Rejected names its axis -------------------------------------------

    /// Drive a `GET` of a `Rejected` blob and return `(status, body)`.
    ///
    /// `axis` seeds the artifact's **stream** with an `ArtifactRejected`
    /// carrying that reason; `None` seeds an empty stream, which is the
    /// ADR 0039 D6 illegal state (a `Rejected` projection with no
    /// rejection on the record). Either way the fixture entity's
    /// `rejection_reason` is never set: `MockArtifactRepository` clears it
    /// on read exactly as `hort-adapters-postgres`'s one `row -> Artifact`
    /// mapper does, so only `ArtifactUseCase`'s hydration can put it back
    /// — which is what makes these tests about the production derivation
    /// rather than about the fixture.
    fn rejected_blob_response(axis: Option<RejectionReason>) -> (StatusCode, Vec<u8>) {
        let content = b"bad".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async move {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let artifact_id = seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Rejected,
            );
            h.events.set_stream(
                &hort_domain::events::StreamId::artifact(artifact_id),
                axis.map(|reason| vec![persisted_artifact_rejected(artifact_id, reason, 1)])
                    .unwrap_or_default(),
            );
            // Opt into the read-path hydration: without the event-store
            // handle wired the axis cannot be recovered and the handler
            // would answer the axis-less form for a harness reason rather
            // than a production one.
            let ctx = with_provenance_hold_hydration(&h.ctx);
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        })
    }

    /// Rewritten from the concealment pin
    /// (`get_blob_rejected_returns_404_blob_unknown`, which asserted the
    /// 404 `BLOB_UNKNOWN` envelope byte-identical to "no such blob").
    ///
    /// What it pins now: a caller the repository read gate admitted is
    /// told **that** the blob is withheld and **why** — `403` with the
    /// spec code `DENIED`, the digest, and the rejection axis. The 404
    /// was indistinguishable from a genuine miss, which is the signal the
    /// reporter spent days reconstructing (ADR 0055's 2026-10-12
    /// clarification). What has NOT changed is resolvability: the blob
    /// still never yields bytes.
    #[test]
    fn get_blob_rejected_is_403_denied_naming_the_axis() {
        let (status, body) = rejected_blob_response(Some(RejectionReason::Scanner));
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["message"], "artifact is rejected");
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"],
            format!("sha256:{}", {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(b"bad"))
            })
        );
    }

    /// **Every** `RejectionReason` variant reaches the wire as its own
    /// `wire_kind()` token, iterated off
    /// [`RejectionReason::ALL_KIND_SAMPLES`] rather than a hand-written
    /// list — so a variant added tomorrow is covered here the moment it
    /// joins that constant, and cannot reach a client undecided.
    #[test]
    fn every_rejection_reason_variant_reaches_the_blob_refusal_as_its_wire_kind() {
        assert_eq!(
            RejectionReason::ALL_KIND_SAMPLES.len(),
            7,
            "the corpus is the vocabulary; a drop to zero would make this loop vacuous"
        );
        for sample in RejectionReason::ALL_KIND_SAMPLES {
            let (status, body) = rejected_blob_response(Some(sample.clone()));
            assert_eq!(status, StatusCode::FORBIDDEN, "{sample:?}");
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                parsed["errors"][0]["detail"]["axis"],
                sample.wire_kind(),
                "axis for {sample:?} must be its wire_kind()"
            );
        }
    }

    /// The refusal is a diagnosis of an artifact, not a disclosure about
    /// a person, a rule, or a weakness. Asserted over every variant,
    /// which is what makes it meaningful: `Curator { curator_id }` and
    /// `CurationRetroactive { rule_id }` are the two that carry a uuid,
    /// so a body built from the payload rather than the discriminator
    /// would leak here and nowhere else.
    #[test]
    fn no_blob_refusal_body_carries_a_uuid_or_a_cve_identifier() {
        let uuid_shaped = regex::Regex::new(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        )
        .unwrap();
        for sample in RejectionReason::ALL_KIND_SAMPLES {
            let (_, body) = rejected_blob_response(Some(sample.clone()));
            let text = String::from_utf8(body).unwrap();
            assert!(
                !uuid_shaped.is_match(&text),
                "refusal body for {sample:?} carries a uuid: {text}"
            );
            assert!(
                !text.contains("CVE-"),
                "refusal body for {sample:?} carries a CVE identifier: {text}"
            );
        }
    }

    /// ADR 0039 D6's illegal state: the projection says `Rejected` and no
    /// `ArtifactRejected` stands behind it on the stream. The caller is
    /// still refused and still told which blob — but no axis field is
    /// emitted and no `unknown` token is invented, because a token would
    /// make an inconsistency read as a verdict. The operator is told
    /// instead, at `error` level.
    #[test]
    fn rejected_blob_with_no_axis_on_the_stream_is_403_with_no_axis_field() {
        let (status, body) = rejected_blob_response(None);
        assert_eq!(status, StatusCode::FORBIDDEN);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert!(
            parsed["errors"][0]["detail"]["subject"].is_string(),
            "the subject is owed regardless: {parsed}"
        );
        assert!(
            parsed["errors"][0]["detail"].get("axis").is_none(),
            "an unrecoverable axis emits no axis field: {parsed}"
        );
    }

    /// The counterpart that makes the posture change worth anything: a
    /// blob that genuinely is not here still answers `404 BLOB_UNKNOWN`.
    /// Only asserting both proves the two cases are now distinguishable —
    /// which is the whole defect, since before this they were byte-
    /// identical.
    #[test]
    fn a_genuinely_absent_blob_still_answers_404_and_is_distinguishable() {
        let (rejected_status, _) = rejected_blob_response(Some(RejectionReason::Scanner));
        let (absent_status, absent_body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            let router = blob_router(with_provenance_hold_hydration(&h.ctx));
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{}", valid_hex());
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(absent_status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&absent_body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "BLOB_UNKNOWN");
        assert_ne!(
            absent_status, rejected_status,
            "a withheld blob and an absent blob must no longer share one answer"
        );
    }

    // -- The existence probe on a terminal verdict -------------------------
    //
    // ADR 0055's 2026-10-21 amendment: a `HEAD` from a principal with
    // GRANTED Write authority reports existence for `Rejected` and
    // `ScanIndeterminate` exactly as it already does for `Quarantined`,
    // because that request asks whether the bytes must still be sent and
    // not for the bytes. The content `GET` is refused on all three
    // states for every caller, and so is a `HEAD` without the grant —
    // the arms below are that matrix, and the last one pins what the
    // exemption keys on.

    /// The content every arm in this section seeds. Fixed so the probe's
    /// advertised `Content-Length` and `Docker-Content-Digest` can be
    /// checked against known values rather than against themselves.
    const TERMINAL_BLOB_CONTENT: &[u8] = b"terminal verdict bytes";

    fn terminal_blob_hex() -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(TERMINAL_BLOB_CONTENT))
    }

    /// Drive `serve()` for a blob seeded in `status` and return the whole
    /// response, so an arm can assert on headers and body rather than on
    /// the status alone.
    ///
    /// `axis` seeds the artifact's **stream** with an `ArtifactRejected`
    /// carrying that reason; `None` seeds an empty stream — ADR 0039 D6's
    /// illegal state, and the population this exemption has to reach. The
    /// fixture entity's `rejection_reason` is never set:
    /// `MockArtifactRepository` clears it on read exactly as
    /// `hort-adapters-postgres`'s one `row -> Artifact` mapper does, so
    /// only `ArtifactUseCase`'s hydration can put it back — which is what
    /// makes an axis assertion here about the production derivation.
    ///
    /// The repo is public (anonymous Read is free) so the `Write` grant is
    /// the sole discriminator the state gate sees, matching the
    /// `Quarantined` helpers above.
    fn terminal_blob_response(
        status: QuarantineStatus,
        axis: Option<RejectionReason>,
        head: bool,
        actor_claim: Option<&str>,
    ) -> Response {
        let hex = terminal_blob_hex();
        run(async move {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            let artifact_id = seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                TERMINAL_BLOB_CONTENT,
                status,
            );
            h.events.set_stream(
                &hort_domain::events::StreamId::artifact(artifact_id),
                axis.map(|reason| vec![persisted_artifact_rejected(artifact_id, reason, 1)])
                    .unwrap_or_default(),
            );
            // A `ci-pusher` Write grant always exists in the system;
            // whether the *caller* carries it is the variable under test.
            // The hydration wrapper goes outside, so the axis is recovered
            // through the production read path.
            let ctx = with_provenance_hold_hydration(&write_grant_ctx(
                &h.ctx,
                h.repositories.clone(),
                "ci-pusher",
            ));
            let principal = actor_claim.map(principal_with_claim);
            serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                principal.as_ref(),
            )
            .await
        })
    }

    /// Common assertions for a probe that reports existence: `200`, the
    /// normal blob header set, and an empty body.
    ///
    /// The header set is the assertion rather than decoration — a pusher
    /// reads `Content-Length` and `Docker-Content-Digest` off this answer
    /// to conclude the upload is unnecessary, so a `200` that omitted
    /// them would satisfy a status-only test and still not answer the
    /// client's question.
    async fn assert_probe_reports_exists(resp: Response) {
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CONTENT_LENGTH)
                .expect("the probe advertises the size")
                .to_str()
                .unwrap(),
            TERMINAL_BLOB_CONTENT.len().to_string(),
        );
        assert_eq!(
            resp.headers()
                .get("docker-content-digest")
                .expect("the probe echoes the canonical digest")
                .to_str()
                .unwrap(),
            format!("sha256:{}", terminal_blob_hex()),
        );
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap();
        assert!(
            body.is_empty(),
            "the probe reports existence and never bytes"
        );
    }

    /// Split a refusal into `(status, parsed body)`.
    async fn refusal_parts(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    // -- The verdict over the bytes ----------------------------------------
    //
    // A scan verdict is a statement about content, so one repository's
    // rows over one checksum answer to one verdict, strictest winning.
    // OCI rows are name-scoped, so the same layer bound by two image
    // names is two rows with independent statuses — and these bytes were
    // served under one name while a verdict stood against them under
    // another. The authoritative refusal is the download gate's, one fold
    // in the application layer for every format; the arms below are what
    // this route answers once it fires.

    /// Seed a second live row over the asked blob's bytes, under another
    /// name, carrying `status`. Nothing resolves it — the asked row is
    /// still the one the handler loads — so what these arms assert is the
    /// sibling's verdict reaching the asked read.
    fn seed_sibling_over_the_same_bytes(
        artifacts: &MockArtifactRepository,
        repo_id: Uuid,
        hex: &str,
        name: &str,
        status: QuarantineStatus,
    ) -> Uuid {
        let mut a = sample_artifact(QuarantineStatus::None);
        a.repository_id = repo_id;
        a.path = oci_blob_coords(
            name,
            &hex.parse().expect("the fixture hex is a content hash"),
        )
        .path;
        a.sha256_checksum = hex.parse().unwrap();
        a.size_bytes = TERMINAL_BLOB_CONTENT.len() as i64;
        a.quarantine_status = status;
        let id = a.id;
        artifacts.insert(a);
        id
    }

    /// Drive `serve()` for a blob whose own status is `asked_status` and
    /// whose bytes carry `sibling_status` under another name.
    ///
    /// `axis` seeds the **sibling's** stream, because that is the row the
    /// verdict is on — a refusal that recovered the axis from the asked
    /// row would be reading the wrong artifact's history.
    fn sibling_verdict_response(
        asked_status: QuarantineStatus,
        sibling_status: QuarantineStatus,
        axis: Option<RejectionReason>,
        head: bool,
        actor_claim: Option<&str>,
    ) -> Response {
        let hex = terminal_blob_hex();
        run(async move {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                TERMINAL_BLOB_CONTENT,
                asked_status,
            );
            let sibling = seed_sibling_over_the_same_bytes(
                &h.artifacts,
                repo_id,
                &hex,
                "other",
                sibling_status,
            );
            h.events.set_stream(
                &hort_domain::events::StreamId::artifact(sibling),
                axis.map(|reason| vec![persisted_artifact_rejected(sibling, reason, 1)])
                    .unwrap_or_default(),
            );
            let ctx = with_provenance_hold_hydration(&write_grant_ctx(
                &h.ctx,
                h.repositories.clone(),
                "ci-pusher",
            ));
            let principal = actor_claim.map(principal_with_claim);
            serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                principal.as_ref(),
            )
            .await
        })
    }

    /// The case the unit exists for, on the `HEAD` shape: the asked row
    /// is servable, another name over the same bytes is `Rejected`, and
    /// the probe is refused `403 DENIED` naming the digest.
    ///
    /// `HEAD` matters on its own because it reaches no download: ADR
    /// 0062's rule is that hort advertises nothing it will not serve, and
    /// a `HEAD` answering `200` beside a `GET` answering `403` is that
    /// contradiction in its smallest form.
    #[test]
    fn head_blob_is_refused_when_another_name_rejected_the_bytes() {
        let resp = sibling_verdict_response(
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            /* anonymous */ None,
        );
        let (status, parsed) = run(refusal_parts(resp));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(
            parsed["errors"][0]["detail"]["subject"],
            format!("sha256:{}", terminal_blob_hex()),
            "the refusal names the content it is about"
        );
    }

    /// The content `GET` of the same blob. It is refused by the download
    /// gate — the authority for every format — and answered in the
    /// verdict's own envelope rather than as a server fault, which is
    /// what `crate::download_refusal` is extended to do.
    #[test]
    fn get_blob_over_rejected_bytes_answers_the_verdicts_envelope_not_a_500() {
        let resp = sibling_verdict_response(
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ false,
            /* anonymous */ None,
        );
        let (status, parsed) = run(refusal_parts(resp));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_ne!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a deliberately withheld read is not a broken registry"
        );
    }

    /// The other terminal verdict, which answers in the other envelope:
    /// `503 UNAVAILABLE` and no `Retry-After`, because that hold has no
    /// self-resolving deadline. Asserted on both shapes so the two cannot
    /// drift apart.
    #[test]
    fn an_indeterminate_verdict_on_the_bytes_answers_503_without_a_deadline() {
        for head in [true, false] {
            let resp = sibling_verdict_response(
                QuarantineStatus::Released,
                QuarantineStatus::ScanIndeterminate,
                /* no axis: this verdict has none */ None,
                head,
                None,
            );
            assert!(
                resp.headers().get("Retry-After").is_none(),
                "this hold has no deadline to advertise (head={head})"
            );
            let (status, parsed) = run(refusal_parts(resp));
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "head={head}");
            assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE", "head={head}");
        }
    }

    /// The positive control. A refusal that fired on every blob would
    /// pass every arm above; a servable sibling leaves the blob served,
    /// on both shapes.
    #[test]
    fn a_servable_sibling_leaves_the_blob_served() {
        for head in [true, false] {
            let resp = sibling_verdict_response(
                QuarantineStatus::Released,
                QuarantineStatus::Released,
                None,
                head,
                None,
            );
            assert_eq!(resp.status(), StatusCode::OK, "head={head}");
        }
    }

    /// A hold on a sibling is not a verdict about the bytes. Propagating
    /// it would refuse every fresh push and every pull-through whose
    /// siblings arrive later — ADR 0062's own decision on the manifest
    /// side, and it holds here for the same reason.
    #[test]
    fn a_quarantined_sibling_leaves_the_blob_served() {
        let resp = sibling_verdict_response(
            QuarantineStatus::Released,
            QuarantineStatus::Quarantined,
            None,
            /* head = */ false,
            None,
        );
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The asked row's own hold still answers in its own shape — the
    /// `503` with a `Retry-After` — even when a terminal verdict also
    /// stands against its bytes. This unit adds a refusal over content;
    /// it changes nothing about the populations already being refused.
    #[test]
    fn the_rows_own_hold_still_answers_with_its_own_deadline() {
        let resp = sibling_verdict_response(
            QuarantineStatus::Quarantined,
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ false,
            None,
        );
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers().get("Retry-After").is_some(),
            "the row's own timed hold advertises its own deadline"
        );
    }

    /// The pre-upload existence probe answers "present" on a verdict
    /// against the bytes exactly as it does on one against the row (ADR
    /// 0055's 2026-10-21 amendment D2): the pusher asks whether it must
    /// still send these bytes, and the bytes are here either way.
    /// Refusing would select against precisely the clients that ask
    /// first.
    #[test]
    fn a_write_granted_probe_over_rejected_bytes_still_reports_exists() {
        let resp = sibling_verdict_response(
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            Some("ci-pusher"),
        );
        run(assert_probe_reports_exists(resp));
    }

    /// And the probe's bound: without the Write grant the same `HEAD` is
    /// refused, so the transparent-proxy contract is untouched.
    #[test]
    fn a_probe_without_the_write_grant_is_still_refused_over_rejected_bytes() {
        let resp = sibling_verdict_response(
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            Some("some-other-claim"),
        );
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// A ranged `GET` is a read of the same bytes and answers to the same
    /// verdict — refused by `download_range`'s own gate and shaped by
    /// `crate::download_refusal`.
    #[test]
    fn a_ranged_get_over_rejected_bytes_is_refused() {
        let hex = terminal_blob_hex();
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                TERMINAL_BLOB_CONTENT,
                QuarantineStatus::Released,
            );
            seed_sibling_over_the_same_bytes(
                &h.artifacts,
                repo_id,
                &hex,
                "other",
                QuarantineStatus::Rejected,
            );
            let mut headers = HeaderMap::new();
            headers.insert(axum::http::header::RANGE, "bytes=0-3".parse().unwrap());
            serve(
                with_provenance_hold_hydration(&h.ctx),
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &headers,
                /* head = */ false,
                None,
            )
            .await
            .status()
        });
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// Fail closed (ADR 0007): a question hort could not settle is not an
    /// answer in the content's favour. Asserted on the `HEAD` shape,
    /// where this route resolves the question itself.
    #[test]
    fn a_failing_content_verdict_read_refuses_the_head_with_a_500() {
        let hex = terminal_blob_hex();
        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                TERMINAL_BLOB_CONTENT,
                QuarantineStatus::Released,
            );
            h.constituent_status
                .fail_next(DomainError::Invariant("catalog unavailable".into()));
            serve(
                with_provenance_hold_hydration(&h.ctx),
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ true,
                None,
            )
            .await
            .status()
        });
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A refused read is recorded, through the same `crate::refusal` line
    /// as every other withholding arm — the register of what hort
    /// withheld is no use if the one refusal an operator cannot
    /// reconstruct is missing from it.
    #[test]
    fn a_blob_withheld_for_its_bytes_records_a_refused_read() {
        let hex = terminal_blob_hex();
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                seed_blob(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &hex,
                    TERMINAL_BLOB_CONTENT,
                    QuarantineStatus::Released,
                );
                seed_sibling_over_the_same_bytes(
                    &h.artifacts,
                    repo_id,
                    &hex,
                    "other",
                    QuarantineStatus::Rejected,
                );
                // RBAC-enabled with the Write grant held by a claim this
                // (anonymous) caller does not carry, so the existence
                // probe is not in force and the refusal is the answer
                // under assertion.
                let ctx = with_provenance_hold_hydration(&write_grant_ctx(
                    &h.ctx,
                    h.repositories.clone(),
                    "ci-pusher",
                ));
                serve(
                    ctx,
                    "myrepo",
                    "nginx",
                    &format!("sha256:{hex}"),
                    &HeaderMap::new(),
                    /* head = */ true,
                    None,
                )
                .await
                .status()
            })
        });
        assert_eq!(status, StatusCode::FORBIDDEN);
        crate::refusal::assert_refusal_line(
            &events,
            &crate::refusal::ExpectedRefusal {
                level: tracing::Level::WARN,
                route: "blob",
                repository: "myrepo",
                name: "nginx",
                reference: &format!("sha256:{hex}"),
                digest: &hex,
                status: 403,
                reason: "terminal_constituent",
            },
        );
    }

    /// The production breakage, inverted into a pin. An OCI client issues
    /// `HEAD /v2/<name>/blobs/<digest>` before uploading, to decide
    /// whether the upload is needed; a `403` is not "absent", so the
    /// client treats it as a hard failure and the push dies. Against a
    /// registry holding a rejected row for a content hash every signature
    /// shares — the `application/vnd.oci.empty.v1+json` empty descriptor
    /// — every signing run in every repository stops.
    #[test]
    fn head_blob_rejected_by_write_authorized_caller_reports_exists() {
        let resp = terminal_blob_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            Some("ci-pusher"),
        );
        run(assert_probe_reports_exists(resp));
    }

    /// The bound on the probe: a rejected blob's bytes are served to
    /// nobody, the write-granted pusher included. `head &&` is the
    /// predicate's first conjunct for exactly this reason, and the caller
    /// is still told the axis.
    #[test]
    fn get_blob_rejected_by_write_authorized_caller_stays_403_with_the_axis() {
        let resp = terminal_blob_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ false,
            Some("ci-pusher"),
        );
        let (status, parsed) = run(refusal_parts(resp));
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "only the existence probe is released; the content GET stays refused"
        );
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
    }

    /// Fail closed. A caller whose claim carries no `Write` grant — the
    /// `resolve_granted_write` denies — gets the unchanged refusal on the
    /// probe itself: only a definitive granted-Write authorization lifts
    /// it.
    #[test]
    fn head_blob_rejected_without_the_write_grant_stays_403_with_the_axis() {
        let resp = terminal_blob_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            Some("some-reader"),
        );
        let (status, parsed) = run(refusal_parts(resp));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parsed["errors"][0]["code"], "DENIED");
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
    }

    /// Same, anonymous: the probe never leaks a rejected blob's existence
    /// to a caller with no identity at all, so the transparent-proxy pull
    /// path is untouched (quarantine invariant #5).
    #[test]
    fn head_blob_rejected_anonymous_stays_403_with_the_axis() {
        let resp = terminal_blob_response(
            QuarantineStatus::Rejected,
            Some(RejectionReason::Scanner),
            /* head = */ true,
            /* anonymous */ None,
        );
        let (status, parsed) = run(refusal_parts(resp));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(parsed["errors"][0]["detail"]["axis"], "scanner");
    }

    /// `ScanIndeterminate` is the second terminal verdict and answers the
    /// probe identically — asserted through the same helper as `Rejected`
    /// so the two cannot drift into different header sets.
    #[test]
    fn head_blob_scan_indeterminate_by_write_authorized_caller_reports_exists() {
        let resp = terminal_blob_response(
            QuarantineStatus::ScanIndeterminate,
            /* no axis: this verdict has none */ None,
            /* head = */ true,
            Some("ci-pusher"),
        );
        run(assert_probe_reports_exists(resp));
    }

    /// The gate that fires before any of this: a caller the repository
    /// read gate does not admit never reaches the arm. Now that the arm
    /// can answer `200`, that ordering is what keeps the probe from
    /// disclosing a private repository's contents — the answer stays the
    /// `NAME_UNKNOWN` 404 of ADR 0021 / 0045, neither the probe's `200`
    /// nor the axis-naming `403`.
    #[test]
    fn head_blob_rejected_in_a_repo_the_read_gate_refuses_is_name_unknown() {
        let hex = terminal_blob_hex();
        let (status, parsed) = run(async {
            let h = harness();
            let mut repo = oci_repo("private-repo");
            repo.is_public = false;
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                TERMINAL_BLOB_CONTENT,
                QuarantineStatus::Rejected,
            );
            let ctx = crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone());
            let principal = crate::test_authz::grantless_principal();
            let resp = serve(
                ctx,
                "private-repo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ true,
                Some(&principal),
            )
            .await;
            refusal_parts(resp).await
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(parsed["errors"][0]["code"], "NAME_UNKNOWN");
    }

    /// **Counter-assertion.** The exemption keys on `QuarantineStatus`
    /// and on nothing else — in particular not on a recoverable rejection
    /// axis.
    ///
    /// A `Rejected` row with no `ArtifactRejected` behind it is ADR 0039
    /// D6's illegal state, and it is not hypothetical: on an affected
    /// instance the shared empty descriptor every signature binds is
    /// exactly that row, so it is the population the exemption has to
    /// reach. An axis-keyed implementation would miss precisely those
    /// rows and still pass an axis-carrying test.
    ///
    /// The `GET` half is in the loop for the same reason, and the axis
    /// assertion on it is what keeps the loop from being vacuous: it
    /// proves the two iterations really do seed different streams, so a
    /// helper that ignored `axis` could not make this test green.
    #[test]
    fn the_blob_probe_keys_on_the_status_not_on_a_recoverable_axis() {
        for axis in [Some(RejectionReason::Scanner), None] {
            let probe = terminal_blob_response(
                QuarantineStatus::Rejected,
                axis.clone(),
                /* head = */ true,
                Some("ci-pusher"),
            );
            run(assert_probe_reports_exists(probe));

            let refused = terminal_blob_response(
                QuarantineStatus::Rejected,
                axis.clone(),
                /* head = */ false,
                Some("ci-pusher"),
            );
            let (status, parsed) = run(refusal_parts(refused));
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "the content GET stays refused whether or not the axis is recoverable"
            );
            assert_eq!(
                parsed["errors"][0]["detail"].get("axis").is_some(),
                axis.is_some(),
                "the refusal's axis must vary with the seeded stream, or this loop \
                 proves nothing: {parsed}"
            );
        }
    }

    // -- ScanIndeterminate --------------------------------------------------
    //
    // Every caller — anonymous, pull-scoped, write-granted — gets the
    // same 503 on the content GET, with NO Retry-After (no self-resolving
    // deadline). The one request shape that answers 200 is the
    // write-authorized `HEAD` existence probe, which an indeterminate
    // verdict releases exactly as `Quarantined` and `Rejected` do (ADR
    // 0055's 2026-10-21 amendment). The state × {GET, HEAD} ×
    // {anonymous, pull-scoped, write-granted} matrix below pins that
    // shape.

    /// Common assertions for every `ScanIndeterminate` response in this
    /// section — mirrors `manifests.rs`'s
    /// `assert_scan_indeterminate_response` so the two surfaces are
    /// directly comparable.
    async fn assert_scan_indeterminate_response(resp: Response) {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            resp.headers().get("retry-after").is_none(),
            "ScanIndeterminate must never carry Retry-After"
        );
        let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        assert_eq!(
            parsed["errors"][0]["message"],
            "artifact scan result is indeterminate"
        );
    }

    /// Drive `serve()` for a `ScanIndeterminate` blob in a public OCI
    /// repo. Mirrors `quarantined_blob_serve_status` exactly (same
    /// harness, same write-grant wiring), returning the full response so
    /// callers can assert on headers, not just status.
    fn scan_indeterminate_blob_response(head: bool, actor: Option<&CallerPrincipal>) -> Response {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::ScanIndeterminate,
            );
            // `ci-pusher` Write grant wired the same as the Quarantined
            // suite: the write-granted caller's HEAD is exempted here
            // too, and the GET is not.
            let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
            serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                head,
                actor,
            )
            .await
        })
    }

    #[test]
    fn scan_indeterminate_blob_get_anonymous_returns_503() {
        let resp = scan_indeterminate_blob_response(/* head = */ false, None);
        run(assert_scan_indeterminate_response(resp));
    }

    #[test]
    fn scan_indeterminate_blob_head_anonymous_returns_503() {
        // HEAD/GET parity — HEAD must not short-circuit to 200.
        let resp = scan_indeterminate_blob_response(/* head = */ true, None);
        run(assert_scan_indeterminate_response(resp));
    }

    #[test]
    fn scan_indeterminate_blob_get_write_granted_still_returns_503() {
        let principal = principal_with_claim("ci-pusher");
        let resp = scan_indeterminate_blob_response(/* head = */ false, Some(&principal));
        run(assert_scan_indeterminate_response(resp));
    }

    #[test]
    fn scan_indeterminate_blob_head_write_granted_reports_exists() {
        // The write-authorized existence probe reaches this verdict too:
        // the bytes a pusher is about to send are already here, and the
        // GET above still refuses them. Asserted on the status alone
        // because the header set is pinned by
        // `head_blob_scan_indeterminate_by_write_authorized_caller_reports_exists`,
        // which drives the fixed-content helper.
        let principal = principal_with_claim("ci-pusher");
        let resp = scan_indeterminate_blob_response(/* head = */ true, Some(&principal));
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn scan_indeterminate_blob_pull_scoped_cap_read_only_returns_503() {
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xB5CA1);
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let resp = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::ScanIndeterminate,
            );
            let ctx = user_grant_ctx(&h.ctx, h.repositories.clone(), uid, &[Permission::Read]);
            let principal = pull_scoped_cap_principal(uid);
            serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ false,
                Some(&principal),
            )
            .await
        });
        run(assert_scan_indeterminate_response(resp));
    }

    #[test]
    fn scan_indeterminate_blob_pull_scoped_cap_with_write_grant_reports_exists() {
        // The cap-token shape that exempts a Quarantined blob's HEAD
        // existence probe
        // (`head_blob_quarantined_pull_scoped_cap_with_write_grant_reports_exists`)
        // exempts this verdict's too: the exemption keys on the grants
        // leg, and a read-only cap does not veto it.
        use hort_domain::entities::rbac::Permission;
        let uid = Uuid::from_u128(0xB5CA2);
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let resp = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::ScanIndeterminate,
            );
            let ctx = user_grant_ctx(
                &h.ctx,
                h.repositories.clone(),
                uid,
                &[Permission::Read, Permission::Write],
            );
            let principal = pull_scoped_cap_principal(uid);
            serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ true,
                Some(&principal),
            )
            .await
        });
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn scan_indeterminate_blob_with_range_still_returns_503_before_range_parsing() {
        // The state gate must fire BEFORE Range parsing — 503 wins over
        // 416/206 (backlog 057 item 4, mirrors
        // `get_blob_quarantined_with_range_still_returns_503`).
        let content = b"scanning content bytes".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (status, retry_after) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::ScanIndeterminate,
            );
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header(axum::http::header::RANGE, "bytes=0-3")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp.headers().get("retry-after").is_some();
            (status, retry_after)
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            !retry_after,
            "ScanIndeterminate must never carry Retry-After"
        );
    }

    // -- Cross-repo isolation ---------------------------------------------

    #[test]
    fn cross_repo_foreign_blob_returns_404() {
        let content = b"foreign content".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, body) = run(async {
            let h = harness();
            let foreign = oci_repo("foreign-repo");
            let foreign_id = foreign.id;
            h.repositories.insert(foreign);
            h.repositories.insert(oci_repo("myrepo"));

            // Seed the blob ONLY in `foreign-repo`. A GET against
            // `myrepo` with the same digest must return BLOB_UNKNOWN —
            // the repo-scoped `find_by_path` enforces isolation.
            seed_blob(
                &h.artifacts,
                &h.storage,
                foreign_id,
                &hex,
                &content,
                QuarantineStatus::None,
            );
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "BLOB_UNKNOWN");
    }

    // -- DB-error collapse guard ------------------------------------------

    /// A non-`NotFound` DomainError (simulating pool exhaustion or a
    /// transient SQL failure) must NOT collapse to 404 NAME_UNKNOWN.
    /// Incidents need a 5xx surface so they're not masked as repo-
    /// missing 404s.
    #[test]
    fn get_blob_returns_500_on_repo_lookup_infra_error() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories
                .fail_next_find_by_key(DomainError::Invariant("simulated pool exhaustion".into()));
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{}", valid_hex());
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        // Body must not leak internals (e.g., the raw error message).
        hort_http_core::error::assert_no_internal_leakage(status, &body);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "INTERNAL");
    }

    // -- Zero-byte blob Content-Length ------------------------------------

    /// OCI's empty-config blob (sha256:44136f...) is a legal 0-byte
    /// object. Without `Content-Length: 0` axum chunk-encodes the
    /// response and strict clients mis-handle. Every blob response
    /// must carry Content-Length, even when size_bytes = 0.
    #[test]
    fn get_zero_byte_blob_returns_200_with_content_length_0() {
        let content: Vec<u8> = vec![];
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, headers, body) = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::None,
            );
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(CONTENT_LENGTH)
                .expect("Content-Length must be set even for 0-byte blobs")
                .to_str()
                .unwrap(),
            "0",
        );
        assert!(body.is_empty(), "body must be zero bytes");
    }

    // -- HEAD against a missing blob --------------------------------------

    /// HEAD for a non-existent digest must return 404 — the status
    /// must match GET so HEAD-before-GET probing works. The wire body
    /// is empty: axum's response pipeline strips HEAD bodies before
    /// they reach the client (per RFC 9110 §9.3.2). The handler's
    /// internal `OciError::BlobUnknown` envelope is still constructed
    /// but dropped in transit; asserting an empty body is the correct
    /// observable behaviour for this path.
    #[test]
    fn head_missing_blob_returns_404_with_blob_unknown_envelope() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            // No artifact seeded — the hash is valid hex but the row
            // doesn't exist.
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{}", valid_hex());
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::HEAD)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        // HEAD bodies are stripped by axum's response pipeline; the
        // observable wire body is empty. Strict OCI clients rely on
        // status-code parity with GET — the GET-path body assertion
        // lives in `get_blob_repo_exists_but_blob_missing_returns_404_blob_unknown`.
        assert!(body.is_empty(), "HEAD response body must be empty");
    }

    // -----------------------------------------------------------------
    // Pull-through-on-miss
    // -----------------------------------------------------------------

    /// Local cache miss + upstream mapping configured + upstream
    /// returns the blob → blob ingested into local CAS, served
    /// from the same response. The `upstream_proxy` mock is keyed
    /// by `(path_prefix, upstream_name, digest)`; the
    /// `upstream_resolver` mock holds the mapping that the OCI
    /// dispatcher consults on miss.
    #[test]
    fn cache_miss_with_upstream_mapping_fetches_and_serves() {
        use hort_app::use_cases::test_support::MockUpstreamProxy;
        use hort_app::use_cases::test_support::MockUpstreamResolver;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let content = b"hello-from-upstream".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, body, event_batches) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);

            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            // Seed the resolver: prefix `dockerhub/` maps to a synthetic
            // upstream URL. The mock resolver mirrors the longest-
            // prefix-match logic; here only one mapping is needed.
            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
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
            });
            // Seed the proxy: when fetched, return the synthesized blob.
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let lifecycle = mocks.lifecycle.clone();
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, body, lifecycle.committed_transitions())
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "expected upstream-pull-on-miss to serve 200"
        );
        assert_eq!(
            body, b"hello-from-upstream",
            "served body must match upstream-fetched content"
        );

        // ChecksumVerified rides in the same commit_transition batch as
        // ArtifactIngested — atomic with the mint per upstream-verification
        // design (ADR 0006).
        use hort_domain::events::StreamCategory;
        assert_eq!(event_batches.len(), 1);
        let (_, batch, _) = &event_batches[0];
        assert_eq!(batch.stream_id.category, StreamCategory::Artifact);
        let kinds: Vec<&str> = batch.events.iter().map(|e| e.event.event_type()).collect();
        assert_eq!(
            kinds,
            vec!["ArtifactIngested", "ChecksumVerified", "ScanRequested"],
            "happy-path pull-through must atomically emit ArtifactIngested + \
             ChecksumVerified + ScanRequested (DefaultPolicy fallback)"
        );

        // Reach unused imports to silence lints when only one test in
        // the module relies on these symbols.
        let _ = std::any::type_name::<MockUpstreamProxy>();
        let _ = std::any::type_name::<MockUpstreamResolver>();
    }

    /// The response that TRIGGERS the quarantine must advertise the window
    /// that is actually left, computed from the derived anchor.
    ///
    /// The anchor here is **inherited**: Hort already holds these exact
    /// bytes in another repository, first observed eight hours ago, so ADR
    /// 0054's age-evidence source anchors this repository's window eight
    /// hours in the past. Against a 48-hour policy the honest remaining
    /// window is ~40 h.
    ///
    /// The bound is what makes this test worth having. Both plausible wrong
    /// answers sit outside it and neither is visible on a freshly-seen
    /// artifact: reporting the policy duration (`now + 48 h`) would say
    /// 172800, and falling back to "deadline unknown" would say 3600. A
    /// fixture whose anchor is the mint instant cannot tell any of the
    /// three apart.
    #[test]
    fn cache_miss_quarantining_503_reports_the_remaining_inherited_window() {
        use hort_app::use_cases::test_support::MockUpstreamProxy;
        use hort_app::use_cases::test_support::MockUpstreamResolver;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        const WINDOW_SECS: i64 = 48 * 3600;
        const INHERITED_AGE_SECS: i64 = 8 * 3600;

        let content = b"already-seen-eight-hours-ago".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, retry_after, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            // Opt the read-path hydration into the real policy resolution.
            // Left unwired, `ArtifactUseCase` falls back on
            // `DefaultPolicy::quarantine_duration_secs` and the configured
            // window below would never reach the response — see
            // `with_provenance_hold_hydration`'s own doc for why the
            // harness default is opt-in.
            let ctx = with_provenance_hold_hydration(&ctx);

            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            mocks
                .policy_projections
                .insert(quarantining_policy_with_window(repo_id, WINDOW_SECS));

            // The age evidence: the same bytes, already held by SOME OTHER
            // repository, first observed eight hours ago. The adapter's
            // `first_seen_for_checksum` is unscoped by repository, which is
            // exactly why this row shortens the new repository's window.
            let mut seen_before = sample_artifact(QuarantineStatus::Released);
            seen_before.repository_id = Uuid::new_v4();
            seen_before.path = format!("blobs/sha256:{hex}");
            seen_before.sha256_checksum = hex.parse().unwrap();
            seen_before.created_at = Utc::now() - chrono::Duration::seconds(INHERITED_AGE_SECS);
            mocks.artifacts.insert(seen_before);

            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
                upstream_name_prefix: None,
                upstream_auth: UpstreamAuth::Anonymous,
                secret_ref: None,
                managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
                managed_by_digest: None,
                insecure_upstream_url: false,
                // The inherited anchor comes from Hort's OWN observation,
                // not from an upstream claim — the publish-time opt-in
                // stays off so this test cannot pass for the wrong reason.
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
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/hello-world",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/dockerhub/library/hello-world/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string());
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, retry_after, body)
        });

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "a quarantining pull-through answers 503"
        );
        let secs: i64 = retry_after
            .expect("the quarantining response must carry Retry-After")
            .parse()
            .unwrap();
        let expected = WINDOW_SECS - INHERITED_AGE_SECS;
        assert!(
            (expected - 10..=expected).contains(&secs),
            "Retry-After {secs} must be the window left from the inherited anchor \
             (~{expected}s), not the full policy duration ({WINDOW_SECS}s) and not the \
             deadline-unknown fallback (3600s)"
        );
        // The body's echo is computed from the same value, so a regression
        // that fixed only the header would still be caught.
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        assert_eq!(
            parsed["errors"][0]["detail"]["retry_after_seconds"].as_i64(),
            Some(secs),
            "detail.retry_after_seconds must echo the header"
        );

        let _ = std::any::type_name::<MockUpstreamProxy>();
        let _ = std::any::type_name::<MockUpstreamResolver>();
    }

    // -----------------------------------------------------------------
    // OCI config + layer blob `Last-Modified` capture (ADR 0007).
    // Each blob fetch carries its own `Last-Modified` response header
    // (≈ blob push time on the upstream registry). The per-Artifact
    // OCI ingest model records each blob's own value; the conceptual
    // image-aggregate max(Last-Modified) is assembled by the caller,
    // not here.
    // -----------------------------------------------------------------

    /// Per-blob: `Some(Last-Modified)` on the blob fetch threads onto
    /// the minted `Artifact.upstream_published_at`.
    #[test]
    fn cache_miss_threads_blob_last_modified_into_artifact() {
        use hort_app::use_cases::test_support::MockUpstreamProxy;
        use hort_app::use_cases::test_support::MockUpstreamResolver;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let content = b"layer-with-publish-time".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let last_modified: DateTime<Utc> = DateTime::parse_from_rfc3339("2024-03-15T08:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let recorded_published_at = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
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
            });
            // Seed the proxy with a Last-Modified hint on the blob.
            mocks.upstream_proxy.insert_blob_with_last_modified(
                "dockerhub/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
                Some(last_modified),
            );

            let lifecycle = mocks.lifecycle.clone();
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "expected 200 on success");
            let transitions = lifecycle.committed_transitions();
            assert_eq!(
                transitions.len(),
                1,
                "expected exactly one Artifact transition (the ingest)"
            );
            transitions[0].0.upstream_published_at
        });

        assert_eq!(
            recorded_published_at,
            Some(last_modified),
            "OCI blob Last-Modified must thread onto \
             Artifact.upstream_published_at via VerifiedIngestRequest"
        );

        let _ = std::any::type_name::<MockUpstreamProxy>();
        let _ = std::any::type_name::<MockUpstreamResolver>();
    }

    /// Per-blob: `None` Last-Modified on the blob fetch → no hint
    /// recorded on the artifact (absent header is the common case;
    /// the ingest must succeed).
    #[test]
    fn cache_miss_no_last_modified_records_none_publish_time() {
        use hort_app::use_cases::test_support::MockUpstreamProxy;
        use hort_app::use_cases::test_support::MockUpstreamResolver;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let content = b"layer-without-publish-time".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let recorded_published_at = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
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
            });
            // `insert_blob` (without `_with_last_modified`) → None hint.
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let lifecycle = mocks.lifecycle.clone();
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), 1);
            transitions[0].0.upstream_published_at
        });

        assert_eq!(
            recorded_published_at, None,
            "absent Last-Modified must yield None, not an ingest failure"
        );

        let _ = std::any::type_name::<MockUpstreamProxy>();
        let _ = std::any::type_name::<MockUpstreamResolver>();
    }

    /// Image-aggregate (max across config + layers) — when N blobs
    /// from the same image are ingested sequentially, each Artifact
    /// carries its own blob's `Last-Modified`, and `max(over all
    /// `Some` values)` ≈ image push time as the design specifies
    /// ("config + layer blobs"). The aggregate is not assembled into
    /// a single record by the pull path; this test pins that each
    /// blob's value is recorded individually so a downstream consumer
    /// can compute max across them.
    #[test]
    fn blob_max_selection_recorded_per_artifact_across_image() {
        use hort_app::use_cases::test_support::MockUpstreamProxy;
        use hort_app::use_cases::test_support::MockUpstreamResolver;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        // Three blobs simulating config + 2 layers, with varied timestamps.
        // `max` is the newest — max is the design intent (never min),
        // because shared base layers can be very old.
        let blobs: Vec<(Vec<u8>, DateTime<Utc>)> = vec![
            (
                b"config-blob".to_vec(),
                DateTime::parse_from_rfc3339("2020-01-01T00:00:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
            (
                b"shared-base-layer".to_vec(),
                DateTime::parse_from_rfc3339("2018-06-15T12:30:00Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
            (
                b"app-layer".to_vec(),
                DateTime::parse_from_rfc3339("2024-09-20T18:45:30Z")
                    .unwrap()
                    .with_timezone(&Utc),
            ),
        ];
        let expected_max = blobs.iter().map(|(_, t)| *t).max().unwrap();

        let recorded = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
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
            });

            // Compute hex for each blob and seed them; ingest each.
            let mut hexes = Vec::new();
            for (content, lm) in &blobs {
                use sha2::Digest;
                let hex = hex::encode(sha2::Sha256::digest(content));
                mocks.upstream_proxy.insert_blob_with_last_modified(
                    "dockerhub/",
                    "library/nginx",
                    &format!("sha256:{hex}"),
                    content.clone(),
                    Some(format!("sha256:{hex}")),
                    Some(*lm),
                );
                hexes.push(hex);
            }

            let lifecycle = mocks.lifecycle.clone();
            let router = blob_router(ctx);
            for hex in &hexes {
                let uri = format!("/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{hex}");
                let resp = router
                    .clone()
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }

            let transitions = lifecycle.committed_transitions();
            assert_eq!(transitions.len(), blobs.len());
            transitions
                .into_iter()
                .filter_map(|(art, _, _)| art.upstream_published_at)
                .collect::<Vec<_>>()
        });

        // Each blob's own Last-Modified was recorded; the conceptual
        // image-aggregate max is `expected_max` (newest of the three).
        assert_eq!(recorded.len(), 3, "expected three blobs ingested");
        for (_, ts) in &blobs {
            assert!(
                recorded.contains(ts),
                "each blob's Last-Modified must round-trip to its Artifact"
            );
        }
        let actual_max = recorded.iter().copied().max().unwrap();
        assert_eq!(
            actual_max, expected_max,
            "max over recorded upstream_published_at values ≈ image push time \
             (max, never min, never first)"
        );

        let _ = std::any::type_name::<MockUpstreamProxy>();
        let _ = std::any::type_name::<MockUpstreamResolver>();
    }

    /// Mixed Some/None blobs across the image → max over the
    /// successfully-parsed (Some) timestamps; None blobs are simply
    /// ignored in the aggregate. Best-effort by contract — a single
    /// missing header on one layer does not poison the others.
    #[test]
    fn blob_max_selection_skips_none_entries_across_image() {
        use hort_app::use_cases::test_support::MockUpstreamProxy;
        use hort_app::use_cases::test_support::MockUpstreamResolver;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let early: DateTime<Utc> = DateTime::parse_from_rfc3339("2019-02-02T02:02:02Z")
            .unwrap()
            .with_timezone(&Utc);
        let late: DateTime<Utc> = DateTime::parse_from_rfc3339("2025-04-04T04:04:04Z")
            .unwrap()
            .with_timezone(&Utc);
        // Three blobs: Some(early), None, Some(late).
        let bodies: Vec<(Vec<u8>, Option<DateTime<Utc>>)> = vec![
            (b"older-layer".to_vec(), Some(early)),
            (b"no-hint-layer".to_vec(), None),
            (b"newer-layer".to_vec(), Some(late)),
        ];

        let recorded = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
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
            });

            let mut hexes = Vec::new();
            for (content, lm) in &bodies {
                use sha2::Digest;
                let hex = hex::encode(sha2::Sha256::digest(content));
                mocks.upstream_proxy.insert_blob_with_last_modified(
                    "dockerhub/",
                    "library/nginx",
                    &format!("sha256:{hex}"),
                    content.clone(),
                    Some(format!("sha256:{hex}")),
                    *lm,
                );
                hexes.push(hex);
            }

            let lifecycle = mocks.lifecycle.clone();
            let router = blob_router(ctx);
            for hex in &hexes {
                let uri = format!("/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{hex}");
                let resp = router
                    .clone()
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }

            let transitions = lifecycle.committed_transitions();
            transitions
                .into_iter()
                .map(|(art, _, _)| art.upstream_published_at)
                .collect::<Vec<_>>()
        });

        // One entry should be None (the no-hint layer); the other two
        // carry the seeded timestamps.
        let some_values: Vec<DateTime<Utc>> = recorded.iter().filter_map(|&v| v).collect();
        assert_eq!(some_values.len(), 2);
        assert!(recorded.iter().any(Option::is_none));
        let actual_max = some_values.iter().copied().max().unwrap();
        assert_eq!(
            actual_max, late,
            "max over Some values must be the newest — None entries are \
             ignored in the aggregate (best-effort)"
        );

        let _ = std::any::type_name::<MockUpstreamProxy>();
        let _ = std::any::type_name::<MockUpstreamResolver>();
    }

    /// Pull-through fetch hits a curation `Block` rule. The default
    /// `DomainError::CurationBlocked` → 403 mapping must be overridden
    /// at the OCI layer to return `BLOB_UNKNOWN` (404) so the OCI
    /// client sees the same envelope
    /// as a genuine cache miss + upstream-not-found, instead of a
    /// cryptic 403 mid-pull. The test seeds a curation rule with a
    /// pattern that matches the blob's coords and asserts the wire
    /// shape.
    #[test]
    fn cache_miss_with_curation_block_returns_404_blob_unknown() {
        use hort_domain::entities::curation_rule::{CurationRule, CurationRuleAction};
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        let content = b"upstream-bytes-blocked".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);

            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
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
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/blocked-image",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            // Seed a curation rule that matches the OCI blob coords'
            // name (`oci_blob_coords` produces a name shaped like the
            // image path; the `*` pattern matches anything).
            let rule = CurationRule {
                id: Uuid::new_v4(),
                name: "block-everything".into(),
                format: None,
                package_pattern: "*".into(),
                action: CurationRuleAction::Block,
                reason: "policy ban".into(),
                managed_by: ManagedBy::GitOps,
                managed_by_digest: Some([0xab; 32]),
            };
            mocks.curation_rules.set_rules_for_repo(repo_id, vec![rule]);

            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/dockerhub/library/blocked-image/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });

        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "CurationBlocked must be overridden to 404 on OCI pull-through (not the default 403)"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed["errors"][0]["code"], "BLOB_UNKNOWN",
            "404 envelope must be the OCI BLOB_UNKNOWN spec error, not a generic 403 body"
        );
    }

    // ---------------------------------------------------------------------
    // Range-honouring GET / HEAD (RFC 7233)
    // ---------------------------------------------------------------------

    /// Build a 1024-byte content fixture with a per-byte distinct
    /// pattern so a mis-aligned slice would fail the byte-exact
    /// assertions below. Same shape as the storage-port contract
    /// fixture; redefined here to keep the OCI test self-contained.
    fn range_fixture_content() -> Vec<u8> {
        (0..1024u32).map(|i| (i % 256) as u8).collect()
    }

    /// Helper: seed an OCI repo + blob with the 1024-byte fixture
    /// and return the harness + URI. Used by every Range test below.
    fn seed_range_fixture() -> (Harness, String, String, Vec<u8>) {
        let h = harness();
        let repo = oci_repo("myrepo");
        let repo_id = repo.id;
        h.repositories.insert(repo);
        let content = range_fixture_content();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        seed_blob(
            &h.artifacts,
            &h.storage,
            repo_id,
            &hex,
            &content,
            QuarantineStatus::None,
        );
        let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
        (h, uri, hex, content)
    }

    /// `Range: bytes=0-99` against a 1024-byte blob → 206 with the
    /// first 100 bytes and the spec-mandated `Content-Range` /
    /// `Content-Length` / `Docker-Content-Digest` / `Accept-Ranges`
    /// headers.
    #[test]
    fn get_blob_range_first_100_bytes_returns_206() {
        let (status, headers, body) = run(async {
            let (h, uri, _hex, _content) = seed_range_fixture();
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header("Range", "bytes=0-99")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            headers.get("content-range").unwrap().to_str().unwrap(),
            "bytes 0-99/1024"
        );
        assert_eq!(
            headers
                .get(CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            100
        );
        assert_eq!(
            headers.get("accept-ranges").unwrap().to_str().unwrap(),
            "bytes"
        );
        assert_eq!(body.len(), 100);
        assert_eq!(body, &range_fixture_content()[0..100]);
    }

    /// `Range: bytes=99-` → 206 with the tail (size - 99 = 925
    /// bytes). Content-Range names the inclusive last byte index.
    #[test]
    fn get_blob_range_from_offset_returns_206_tail() {
        let (status, headers, body) = run(async {
            let (h, uri, _hex, _content) = seed_range_fixture();
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header("Range", "bytes=99-")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            headers.get("content-range").unwrap().to_str().unwrap(),
            "bytes 99-1023/1024"
        );
        assert_eq!(body.len(), 1024 - 99);
        assert_eq!(body, &range_fixture_content()[99..]);
    }

    /// `Range: bytes=-50` → 206 with the last 50 bytes.
    #[test]
    fn get_blob_range_suffix_returns_206_last_n_bytes() {
        let (status, headers, body) = run(async {
            let (h, uri, _hex, _content) = seed_range_fixture();
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header("Range", "bytes=-50")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            headers.get("content-range").unwrap().to_str().unwrap(),
            "bytes 974-1023/1024"
        );
        assert_eq!(body.len(), 50);
        assert_eq!(body, &range_fixture_content()[974..]);
    }

    /// `Range: bytes=10000000-` against a 1024-byte blob → 416 with
    /// `Content-Range: bytes */1024`. RFC 7233 §4.4.
    #[test]
    fn get_blob_range_first_byte_pos_beyond_size_returns_416() {
        let (status, headers, body) = run(async {
            let (h, uri, _hex, _content) = seed_range_fixture();
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header("Range", "bytes=10000000-")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            headers.get("content-range").unwrap().to_str().unwrap(),
            "bytes */1024"
        );
        assert!(body.is_empty(), "416 body must be empty");
    }

    /// Multi-range `bytes=0-99,200-299` is unsupported → 416. We do
    /// NOT support multipart/byteranges (see `RangeError` docstring
    /// for the rationale).
    #[test]
    fn get_blob_multi_range_returns_416() {
        let (status, _headers, body) = run(async {
            let (h, uri, _hex, _content) = seed_range_fixture();
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header("Range", "bytes=0-99,200-299")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert!(body.is_empty());
    }

    /// HEAD with Range returns the same status + headers as GET, body
    /// is empty (axum strips HEAD bodies). Kubelet's HEAD-then-GET
    /// probe must round-trip cleanly.
    #[test]
    fn head_blob_with_range_returns_206_headers_empty_body() {
        let (status, headers, body) = run(async {
            let (h, uri, _hex, _content) = seed_range_fixture();
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::HEAD)
                        .uri(uri)
                        .header("Range", "bytes=0-99")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, headers, body)
        });
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            headers.get("content-range").unwrap().to_str().unwrap(),
            "bytes 0-99/1024"
        );
        assert_eq!(
            headers.get(CONTENT_LENGTH).unwrap().to_str().unwrap(),
            "100"
        );
        assert_eq!(
            headers
                .get("docker-content-digest")
                .unwrap()
                .to_str()
                .unwrap()
                .len(),
            7 + 64,
            "Docker-Content-Digest must echo full sha256:<hex>"
        );
        assert!(body.is_empty(), "HEAD body must be empty");
    }

    /// No Range header → 200, regression guard for the pre-15a
    /// baseline. Also: the 200 response now advertises
    /// `Accept-Ranges: bytes` (new in this item).
    #[test]
    fn get_blob_no_range_returns_200_with_accept_ranges() {
        let (status, headers, body_len) = run(async {
            let (h, uri, _hex, content) = seed_range_fixture();
            let router = blob_router(h.ctx);
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec();
            (
                status,
                headers,
                content.len() == body.len() && body == content,
            )
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("accept-ranges").unwrap().to_str().unwrap(),
            "bytes"
        );
        assert!(body_len, "no-Range body must equal the full content");
    }

    /// Quarantine takes precedence over Range — a quarantined blob
    /// 503s with `Retry-After` regardless of the Range header. No
    /// partial bytes from a quarantined artifact may leak.
    #[test]
    fn get_blob_quarantined_with_range_still_returns_503() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let status = run(async {
            let h = harness();
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            h.repositories.insert(repo);
            seed_blob(
                &h.artifacts,
                &h.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
            );
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(
                    Request::get(&uri)
                        .header("Range", "bytes=0-3")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            resp.status()
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Kubelet-pattern regression guard: GET → read first half, then
    /// resume with `Range: bytes=N-`. The concatenated bytes must
    /// equal the full blob and the Docker-Content-Digest header on
    /// the 206 response must echo the FULL blob digest (not a chunk
    /// hash) so a client can verify the assembled blob.
    ///
    /// kubelet/containerd's resume implementation aborts the first
    /// GET after partial read, then re-issues with `Range: bytes=N-`
    /// where `N` is the byte count it had buffered. The two ranges
    /// must compose into the full blob without gaps or overlaps.
    #[test]
    fn kubelet_resume_pattern_concatenates_to_full_blob() {
        let (full_status, partial_status, full_digest_header, expected_hex, composed) =
            run(async {
                let (h, uri, hex, _content) = seed_range_fixture();
                let router = blob_router(h.ctx.clone());

                // First GET — full 200 response. Simulate a read-and-
                // abort by truncating the response body to half-size at
                // the test layer; kubelet would close the socket here.
                let resp = router
                    .clone()
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let full_status = resp.status();
                let full_body = to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                let half = full_body.len() / 2;
                let buffered = full_body[..half].to_vec();

                // Second GET — resume from `half` with `Range:
                // bytes=N-`. Server returns 206 + tail bytes + the FULL
                // blob digest in `Docker-Content-Digest`.
                let resume_n = half as u64;
                let resp = router
                    .oneshot(
                        Request::get(&uri)
                            .header("Range", format!("bytes={resume_n}-"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let partial_status = resp.status();
                let full_digest_header = resp
                    .headers()
                    .get("docker-content-digest")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string();
                let partial_body = to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap()
                    .to_vec();

                // Compose what kubelet would after concatenation.
                let mut composed = buffered;
                composed.extend_from_slice(&partial_body);
                (
                    full_status,
                    partial_status,
                    full_digest_header,
                    hex,
                    composed,
                )
            });

        assert_eq!(full_status, StatusCode::OK);
        assert_eq!(partial_status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            full_digest_header,
            format!("sha256:{expected_hex}"),
            "Docker-Content-Digest on 206 must echo the FULL blob digest"
        );

        let expected = range_fixture_content();
        assert_eq!(
            composed, expected,
            "concatenated half + tail must equal full blob"
        );

        // SHA-256 of the composed bytes must agree with the digest
        // the server advertised on the 206 response — what kubelet
        // verifies after assembling chunks.
        use sha2::Digest;
        let composed_hex = hex::encode(sha2::Sha256::digest(&composed));
        assert_eq!(
            composed_hex, expected_hex,
            "sha256(composed) must equal full-blob digest"
        );
    }

    /// Repo-level read denial (D1/D2, ADR 0021): an anonymous blob pull
    /// on a denied repo (missing OR invisible-private, indistinguishable)
    /// is challenged with 401 + the mode-aware `WWW-Authenticate` in BOTH
    /// signing-key states; an authenticated-but-unauthorized caller keeps
    /// the `NAME_UNKNOWN` 404 anti-enumeration envelope. Supersedes the
    /// pre-challenge anonymous-private-repo → 404 guard (anonymous private
    /// now 401, alongside anonymous nonexistent — see the uniformity test).
    #[test]
    fn blob_read_denial_challenges_anonymous_and_404s_authenticated() {
        let digest = format!("sha256:{}", valid_hex());
        run(async {
            let h = harness();
            let hm = HeaderMap::new();
            // (1) anonymous, signing key UNWIRED → 401 Basic.
            crate::test_authz::assert_basic_challenge(
                &serve(
                    crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone()),
                    "ghost",
                    "library/nginx",
                    &digest,
                    &hm,
                    false,
                    None,
                )
                .await,
            );
            // (2) anonymous, signing key WIRED → 401 Bearer /v2/auth.
            crate::test_authz::assert_bearer_challenge(
                &serve(
                    crate::test_authz::denied_ctx_bearer(&h.ctx, h.repositories.clone()),
                    "ghost",
                    "library/nginx",
                    &digest,
                    &hm,
                    false,
                    None,
                )
                .await,
                r#"scope="repository:ghost/library/nginx:pull""#,
            );
            // (3) authenticated but unauthorized → 404 NAME_UNKNOWN.
            let principal = crate::test_authz::grantless_principal();
            crate::test_authz::assert_name_unknown_404(
                serve(
                    crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone()),
                    "ghost",
                    "library/nginx",
                    &digest,
                    &hm,
                    false,
                    Some(&principal),
                )
                .await,
            )
            .await;
        });
    }

    /// Anti-enumeration equivalence (ADR 0021): an anonymous denial for a
    /// NONEXISTENT repo is byte-identical to one for an EXISTING PRIVATE
    /// repo (Basic mode carries no `scope=` echo, so the whole response
    /// matches). This is exactly what an enumeration probe would diff.
    #[test]
    fn blob_anonymous_denial_uniform_nonexistent_vs_private() {
        let digest = format!("sha256:{}", valid_hex());
        run(async {
            let h = harness();
            let mut priv_repo = oci_repo("private-repo");
            priv_repo.is_public = false;
            h.repositories.insert(priv_repo);
            let ctx = crate::test_authz::denied_ctx(&h.ctx, h.repositories.clone());
            let hm = HeaderMap::new();
            let nonexistent = serve(
                ctx.clone(),
                "ghost",
                "library/nginx",
                &digest,
                &hm,
                false,
                None,
            )
            .await;
            let private = serve(
                ctx,
                "private-repo",
                "library/nginx",
                &digest,
                &hm,
                false,
                None,
            )
            .await;
            assert_eq!(
                crate::test_authz::denial_snapshot(nonexistent).await,
                crate::test_authz::denial_snapshot(private).await,
                "anonymous nonexistent vs existing-private must be byte-identical"
            );
        });
    }

    /// Local miss + NO upstream mapping → BLOB_UNKNOWN. Regression-guard
    /// so a future change can't silently make the resolver mandatory.
    #[test]
    fn cache_miss_without_upstream_mapping_still_returns_blob_unknown() {
        let (status, body) = run(async {
            let h = harness();
            h.repositories.insert(oci_repo("myrepo"));
            // No upstream mapping seeded.
            let router = blob_router(h.ctx);
            let uri = format!("/v2/myrepo/foo/bar/blobs/sha256:{}", valid_hex());
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::NOT_FOUND);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "BLOB_UNKNOWN");
    }

    // ---------------------------------------------------------------------
    // #53 — a definitive upstream 404 must be a terminal BLOB_UNKNOWN 404,
    // not a 502 (which containerd treats as retryable and hangs on with
    // no ErrImagePull). Root cause: `try_upstream_blob_pull`'s error match
    // collapsed EVERY `fetch_blob` failure — including a genuine upstream
    // 404 — into `UpstreamUnavailable` via a broad `.contains("upstream:")`
    // match, before any 404-vs-5xx distinction was made. These two tests
    // pin the fix: a definitive not-found is terminal (404); a genuine
    // upstream outage (5xx/transport) stays retryable (502).
    // ---------------------------------------------------------------------

    /// Reproduction test (#53): a pull-through GET for a blob whose
    /// upstream `fetch_blob` returns a definitive 404 must serve a
    /// terminal `BLOB_UNKNOWN` 404 — not `BadGateway` 502. Before the
    /// fix, this asserted 502 (matching the bug); the assertion below is
    /// the POST-fix expectation.
    #[test]
    fn pull_through_upstream_blob_404_is_terminal_blob_unknown_get() {
        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            seed_dockerhub_mapping(&mocks, repo_id);
            // Deliberately NOT seeding an `insert_blob` fixture for this
            // digest — `MockUpstreamProxy::fetch_blob` returns
            // `upstream:not_found:…` for an unseeded key, exactly
            // mirroring a genuine upstream 404 (the adapter's
            // `classified_error(UpstreamErrorKind::NotFound, …)` sentinel
            // shape for a real `404 Not Found` response).

            let router = blob_router(ctx);
            let uri = format!(
                "/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{}",
                valid_hex()
            );
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a definitive upstream 404 must be terminal (404), not retryable (502) — \
             #53: containerd treats 502 as retryable and hangs with no ErrImagePull"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "BLOB_UNKNOWN");
    }

    /// HEAD counterpart of the reproduction test above — Tom's repro
    /// showed HEAD 502s too, and HEAD shares `blobs::serve`'s miss-arm
    /// with GET (same `try_upstream_blob_pull` call, same outcome match),
    /// so this pins that the fix covers both verbs, not just GET.
    #[test]
    fn pull_through_upstream_blob_404_is_terminal_blob_unknown_head() {
        let status = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            seed_dockerhub_mapping(&mocks, repo_id);
            // Same as the GET test — no fixture seeded for this digest.

            let router = blob_router(ctx);
            let uri = format!(
                "/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{}",
                valid_hex()
            );
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::HEAD)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            resp.status()
        });
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "HEAD must also surface the definitive upstream 404 as terminal 404, not 502 \
             (#53's repro specifically showed HEAD 502ing too)"
        );
    }

    /// The other half of the split: a genuine upstream outage (5xx /
    /// transport-level failure, NOT a definitive not-found) must still
    /// surface as retryable `BadGateway` 502 — pins that the 404 fix
    /// doesn't turn transient upstream outages into terminal 404s.
    #[test]
    fn pull_through_upstream_blob_5xx_still_returns_bad_gateway() {
        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            seed_dockerhub_mapping(&mocks, repo_id);
            // Inject a genuine upstream-5xx failure, distinct from the
            // default unseeded-fixture 404 — same sentinel shape the real
            // adapter's `classified_error(UpstreamErrorKind::Upstream5xx, …)`
            // produces for a real `503 Service Unavailable` response.
            mocks
                .upstream_proxy
                .fail_next_blob_with(DomainError::Invariant(
                    "upstream:upstream_5xx:blob fetch returned 503 Service Unavailable".into(),
                ));

            let router = blob_router(ctx);
            let uri = format!(
                "/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{}",
                valid_hex()
            );
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "a genuine upstream outage (5xx/transport) must stay retryable (502), \
             not collapse into the terminal 404 the not-found fix introduces"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // `OciError::BadGateway`'s spec code is `MANIFEST_INVALID` (no
        // spec-mandated code exists for "upstream unavailable"; the
        // BAD_GATEWAY HTTP status is what actually disambiguates it —
        // see `OciError::code`'s doc comment). Unchanged by this
        // directive; asserted here only to pin that this specific error
        // path still routes through `BadGateway`, not some other variant.
        assert_eq!(parsed["errors"][0]["code"], "MANIFEST_INVALID");
    }

    // ---------------------------------------------------------------------
    // Tampered-upstream end-to-end test (ADR 0006)
    //
    // # Test location
    //
    // These tests live as `#[cfg(test)]` unit tests rather than under
    // `crates/hort-http-oci/tests/` integration tests or as Playwright
    // `@smoke`-tagged specs because the assertions they make require
    // **mock-port observation**: a `ChecksumMismatch` event landing on
    // the repository stream, the absence of `commit_transition` calls,
    // and the lifecycle/event-store batch contents. None of those are
    // visible black-box from a deployed instance — by the time the
    // bytes leave the boundary, the audit trail has already been
    // committed to the event store and `MockArtifactLifecycle::committed_transitions()`
    // is the only way to assert "the use case did NOT mint a row".
    //
    // The `@smoke` tag in `scripts/run-e2e-tests.sh --tag` is a
    // Playwright filter for UI/HTTP black-box tests against a running
    // backend; `--profile smoke` runs Playwright + bash-based native
    // client tests. Neither picks up cargo unit tests, but Tier 1 CI
    // (`cargo test --workspace --lib`, every push/PR) does — these
    // tests run on every commit. Black-box smoke coverage of the
    // tampered-upstream flow is a separate concern that needs a
    // controllable mock upstream registry; if/when that fixture
    // lands it becomes a sibling test, not a replacement.
    // ---------------------------------------------------------------------

    /// Tampered upstream: the upstream serves bytes whose hash does NOT
    /// match the digest in the request URL. Asserts the four outcomes:
    /// 1. HTTP response is 502 (pull-through mismatch wire mapping).
    /// 2. ChecksumMismatch event is appended to the REPOSITORY stream
    ///    (`StreamId::repository(repo_id)`) — never the artifact stream.
    /// 3. No artifact row is minted (`commit_transition` was never
    ///    called — verified via the lifecycle mock's recorded calls).
    /// 4. The CAS does not contain a blob for the actually-served
    ///    bytes' hash (rollback fired).
    #[test]
    fn pull_through_tampered_upstream_emits_repository_checksum_mismatch() {
        use hort_app::use_cases::test_support::MockUpstreamProxy;
        use hort_app::use_cases::test_support::MockUpstreamResolver;
        use hort_domain::events::{DomainEvent, StreamCategory};
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };

        // The URL declares this digest; we'll serve bytes that hash to
        // something else. The use case rehashes while streaming and
        // returns Conflict.
        let declared_hex = "0".repeat(64);
        let actual_content = b"not-the-claimed-content".to_vec();

        let (status, lifecycle_calls, event_batches, storage_state) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);

            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);

            let now = Utc::now();
            mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
                id: Uuid::new_v4(),
                repository_id: repo_id,
                path_prefix: "dockerhub/".into(),
                upstream_url: "https://registry.example.com".into(),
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
            });
            // The mock keys on (prefix, name, digest); we insert with
            // declared digest but body that does NOT hash to it.
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/nginx",
                &format!("sha256:{declared_hex}"),
                actual_content.clone(),
                Some(format!("sha256:{declared_hex}")),
            );

            let lifecycle = mocks.lifecycle.clone();
            let events = mocks.events.clone();
            let storage = mocks.storage.clone();

            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/dockerhub/library/nginx/blobs/sha256:{declared_hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            (
                status,
                lifecycle.committed_transitions(),
                events.appended_batches(),
                storage.put_call_count(),
            )
        });

        // Wire response: 502 Bad Gateway per the OCI pull-through
        // mismatch mapping.
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "tampered upstream must surface as 502"
        );

        // No commit_transition fired — no Artifact row minted under
        // mint-after-verify.
        assert!(
            lifecycle_calls.is_empty(),
            "no artifact row should be minted on the mismatch path; got {} commits",
            lifecycle_calls.len()
        );

        // Storage put ran (to compute the hash); rollback would have
        // run too (we don't assert delete_call_count here because the
        // mock storage's count includes the put-and-immediately-delete
        // sequence — the load-bearing assertion is "no commit_transition").
        assert_eq!(
            storage_state, 1,
            "exactly one put call (the rehash) on the mismatch path"
        );

        // ChecksumMismatch on the REPOSITORY stream — never the
        // artifact stream.
        let mismatch_count = event_batches
            .iter()
            .filter(|b| b.stream_id.category == StreamCategory::Repository)
            .flat_map(|b| b.events.iter())
            .filter(|e| matches!(e.event, DomainEvent::ChecksumMismatch(_)))
            .count();
        assert_eq!(
            mismatch_count, 1,
            "exactly one ChecksumMismatch must land on the repository stream"
        );

        // ChecksumVerified must NOT have fired anywhere.
        let verified_count = event_batches
            .iter()
            .flat_map(|b| b.events.iter())
            .filter(|e| matches!(e.event, DomainEvent::ChecksumVerified(_)))
            .count();
        assert_eq!(
            verified_count, 0,
            "ChecksumVerified must NOT fire on the mismatch path"
        );

        let _ = std::any::type_name::<MockUpstreamProxy>();
        let _ = std::any::type_name::<MockUpstreamResolver>();
    }

    // ---- PullDedup wrap-coverage tests --------------------
    //
    // These tests assert that the wrapped `try_upstream_blob_pull` call
    // site (the `fetch_blob + ingest_verified` pair) actually emits
    // `hort_pull_dedup_total` metrics.
    //
    // The harness installs a `DebuggingRecorder` via
    // `metrics::with_local_recorder` around a `block_on` driving the
    // async test body. Counter labels are read back via
    // `Snapshotter::snapshot` and matched on `outcome`.

    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
    use metrics_util::CompositeKey;

    type SnapshotRow = (
        CompositeKey,
        Option<metrics::Unit>,
        Option<metrics::SharedString>,
        DebugValue,
    );

    /// Capture metrics emitted by the async block. Mirrors the
    /// `pull_dedup.rs::tests::capture` pattern (own current-thread
    /// runtime inside `with_local_recorder` so the recorder is the
    /// thread-local for every spawned task the orchestrator drives).
    fn capture_metrics<F, Fut>(f: F) -> Vec<SnapshotRow>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let recorder = DebuggingRecorder::new();
        let snapshotter: Snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(f());
        });
        snapshotter.snapshot().into_vec()
    }

    /// Sum a counter across all label combinations for the given
    /// `outcome`. The new tests want "did the metric fire ≥ N
    /// times for this outcome regardless of layer/format" assertions
    /// — `layer` differs (in_process vs cluster) depending on
    /// scheduler interleaving and `format` is the literal
    /// `"_any"` for blob-by-hash keys (cross-repo coalescing design).
    fn sum_counter_for_outcome(rows: &[SnapshotRow], outcome: &str) -> u64 {
        let mut total = 0u64;
        for (ckey, _u, _d, value) in rows {
            let k = ckey.key();
            if k.name() != "hort_pull_dedup_total" {
                continue;
            }
            let mut hit = false;
            for label in k.labels() {
                if label.key() == "outcome" && label.value() == outcome {
                    hit = true;
                }
            }
            if hit {
                if let DebugValue::Counter(n) = value {
                    total = total.saturating_add(*n);
                }
            }
        }
        total
    }

    fn handle() -> metrics_exporter_prometheus::PrometheusHandle {
        PrometheusBuilder::new().build_recorder().handle()
    }

    /// A repo-scoped, quarantining, scanning `ScanPolicy` for `repo_id`
    /// with a one-hour observation window — repo-scoped wins over
    /// `build_mock_ctx`'s pre-seeded permissive-global default
    /// (`resolve_active_policy_for_repo`'s `repo_scoped.or(global)`), so
    /// seeding one per repo below does not interact with the other repo in
    /// the same test.
    fn quarantining_policy(
        repo_id: Uuid,
    ) -> hort_domain::entities::scan_policy::ScanPolicyProjection {
        quarantining_policy_with_window(repo_id, 3600)
    }

    /// [`quarantining_policy`] with the observation window as a parameter,
    /// for a test whose assertion is about the window's length rather than
    /// about the hold existing. One definition, shared with the manifest
    /// read suite through `crate::test_authz` — the two suites assert about
    /// the same advertised window and must not drift into seeding
    /// materially different policies while claiming the same state.
    fn quarantining_policy_with_window(
        repo_id: Uuid,
        window_secs: i64,
    ) -> hort_domain::entities::scan_policy::ScanPolicyProjection {
        crate::test_authz::quarantining_policy_with_window(repo_id, window_secs)
    }

    /// Issue #107 Item 3 pin (c) — the OCI cross-repo pull-dedup
    /// FOLLOWER trigger. Unlike
    /// `concurrent_blob_callers_coalesce_into_one_leader_started` above
    /// (same repo for both racers — that test only exercises the
    /// upstream-FETCH coalescing, not the cross-repo follower
    /// registration), this races the SAME content hash across TWO
    /// DIFFERENT target repos: `blob_dedup_key = DedupKey::blob_by_hash`
    /// is keyed purely by hash, not by repo (ADR 0026), so whichever
    /// caller loses the coalesce race lands in
    /// `try_upstream_blob_pull`'s `Ok(None)` post-coalesce arm — the
    /// cross-repo follower branch that calls
    /// `register_existing_cas_blob` (this file, ~line 928-957) instead
    /// of `ingest_verified`.
    ///
    /// Before issue #107 Item 1, only the LEADER's row (via
    /// `ingest_verified`, already correctly gated pre-#107) would
    /// quarantine; the FOLLOWER's row (via `register_by_hash_inner`)
    /// minted `None`/immediately-downloadable with no gate at all. This
    /// test asserts BOTH repos' rows end up `Quarantined` under an
    /// active policy — a leader/follower-agnostic assertion (true
    /// regardless of which repo wins the race), which is exactly what
    /// distinguishes post-#107 (both quarantined) from pre-#107 (only
    /// one quarantined) behaviour.
    #[test]
    fn cross_repo_follower_quarantines_target_row_under_active_policy() {
        let (r1, r2) = run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo_a = oci_repo("repo-a");
            let repo_b = oci_repo("repo-b");
            mocks.repositories.insert(repo_a.clone());
            mocks.repositories.insert(repo_b.clone());
            mocks
                .policy_projections
                .insert(quarantining_policy(repo_a.id));
            mocks
                .policy_projections
                .insert(quarantining_policy(repo_b.id));

            let content = b"cross-repo follower content for item3 regression".to_vec();
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let hash: ContentHash = hex.parse().unwrap();
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );
            seed_dockerhub_mapping(&mocks, repo_a.id);
            seed_dockerhub_mapping(&mocks, repo_b.id);

            let ctx_a = ctx.clone();
            let repo_a2 = repo_a.clone();
            let hash_a = hash.clone();
            let h1 = tokio::spawn(async move {
                try_upstream_blob_pull(&ctx_a, &repo_a2, "dockerhub/library/nginx", &hash_a).await
            });
            let ctx_b = ctx.clone();
            let repo_b2 = repo_b.clone();
            let hash_b = hash.clone();
            let h2 = tokio::spawn(async move {
                try_upstream_blob_pull(&ctx_b, &repo_b2, "dockerhub/library/nginx", &hash_b).await
            });

            (h1.await.unwrap(), h2.await.unwrap())
        });

        for (label, outcome) in [("repo-a", r1), ("repo-b", r2)] {
            match outcome {
                UpstreamPullOutcome::Ingested(artifact) => {
                    assert_eq!(
                        artifact.quarantine_status,
                        QuarantineStatus::Quarantined,
                        "issue #107 Item 1: {label}'s row must be Quarantined under its \
                         active policy regardless of whether {label} won the coalesce race \
                         (leader, via ingest_verified) or lost it (follower, via \
                         register_by_hash_inner) — pre-#107 only the leader's row quarantined"
                    );
                }
                other => panic!(
                    "{label} must succeed with Ingested; got variant {}",
                    outcome_variant_name(&other)
                ),
            }
        }
    }

    /// A `404` from one repository's upstream does not answer another
    /// repository asking for the same digest from an upstream that has it —
    /// inside the first repository's declared hour, over the wire, bytes and
    /// all. The digest-keyed leg shares one coalescing window across
    /// repositories; a miss in it is recorded for the repository whose
    /// upstream produced it.
    #[test]
    fn a_digest_one_upstream_lacks_is_served_from_another_repositorys_upstream() {
        let content = b"a layer only the second upstream carries".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (missed, served, body, fetches) = run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo_a = oci_repo("repo-a");
            let repo_b = oci_repo("repo-b");
            mocks.repositories.insert(repo_a.clone());
            mocks.repositories.insert(repo_b.clone());
            seed_mapping(
                &mocks,
                repo_a.id,
                "mirror-a/",
                "https://registry-a.example.com",
                Some(3600),
            );
            seed_mapping(
                &mocks,
                repo_b.id,
                "mirror-b/",
                "https://registry-b.example.com",
                None,
            );
            mocks.upstream_proxy.insert_blob(
                "mirror-b/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let router = blob_router(ctx);
            let get = |uri: String| Request::get(uri).body(Body::empty()).unwrap();
            let missed = router
                .clone()
                .oneshot(get(format!(
                    "/v2/repo-a/mirror-a/library/nginx/blobs/sha256:{hex}"
                )))
                .await
                .unwrap()
                .status();
            let resp = router
                .oneshot(get(format!(
                    "/v2/repo-b/mirror-b/library/nginx/blobs/sha256:{hex}"
                )))
                .await
                .unwrap();
            let served = resp.status();
            let body = to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec();
            (
                missed,
                served,
                body,
                mocks.upstream_proxy.blob_fetches().len(),
            )
        });
        assert_eq!(
            missed,
            StatusCode::NOT_FOUND,
            "repo-a's upstream lacks the digest"
        );
        assert_eq!(
            served,
            StatusCode::OK,
            "repo-b is not handed repo-a's 404 for the hour repo-a's mapping declared"
        );
        assert_eq!(
            body, content,
            "repo-b gets the bytes its own upstream serves"
        );
        assert_eq!(fetches, 2, "each repository asked its own upstream once");
    }

    /// The same defect inside ONE repository: an OCI repository routes each
    /// `pathPrefix` to its own upstream, so a `404` from the upstream behind
    /// `a/` is a statement about that upstream only. The same digest asked
    /// for through `b/`, inside the hour `a/`'s mapping declared, is fetched
    /// from `b/`'s upstream and served — bytes and all.
    #[test]
    fn a_digest_one_prefixs_upstream_lacks_is_served_through_another_prefix_of_the_repository() {
        let content = b"a layer only the upstream behind b/ carries".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (missed, served, body, fetches) = run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = oci_repo("mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(
                &mocks,
                repo.id,
                "a/",
                "https://registry-a.example.com",
                Some(3600),
            );
            seed_mapping(
                &mocks,
                repo.id,
                "b/",
                "https://registry-b.example.com",
                None,
            );
            mocks.upstream_proxy.insert_blob(
                "b/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let router = blob_router(ctx);
            let get = |uri: String| Request::get(uri).body(Body::empty()).unwrap();
            let missed = router
                .clone()
                .oneshot(get(format!(
                    "/v2/mirror/a/library/nginx/blobs/sha256:{hex}"
                )))
                .await
                .unwrap()
                .status();
            let resp = router
                .oneshot(get(format!(
                    "/v2/mirror/b/library/nginx/blobs/sha256:{hex}"
                )))
                .await
                .unwrap();
            let served = resp.status();
            let body = to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec();
            (
                missed,
                served,
                body,
                mocks.upstream_proxy.blob_fetches().len(),
            )
        });
        assert_eq!(
            missed,
            StatusCode::NOT_FOUND,
            "the upstream behind a/ lacks the digest"
        );
        assert_eq!(
            served,
            StatusCode::OK,
            "b/ is not handed a/'s 404 for the hour a/'s mapping declared"
        );
        assert_eq!(body, content, "b/ gets the bytes its own upstream serves");
        assert_eq!(fetches, 2, "each prefix asked its own upstream once");
    }

    /// The same defect inside ONE mapping: an OCI upstream answers a blob
    /// request per image name — a registry serves a digest only under the
    /// names it is linked into — so a `404` for the digest under
    /// `library/other` says nothing about `library/nginx`. Asked for under
    /// `library/nginx` behind the same prefix, inside the hour the mapping
    /// declared, the digest is fetched from the upstream and served.
    #[test]
    fn a_digest_one_image_name_lacks_is_served_under_another_name_behind_the_same_prefix() {
        let content = b"a layer the upstream links into library/nginx only".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (missed, served, body, fetches) = run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = oci_repo("mirror");
            mocks.repositories.insert(repo.clone());
            seed_mapping(
                &mocks,
                repo.id,
                "a/",
                "https://registry-a.example.com",
                Some(3600),
            );
            mocks.upstream_proxy.insert_blob(
                "a/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let router = blob_router(ctx);
            let get = |uri: String| Request::get(uri).body(Body::empty()).unwrap();
            let missed = router
                .clone()
                .oneshot(get(format!(
                    "/v2/mirror/a/library/other/blobs/sha256:{hex}"
                )))
                .await
                .unwrap()
                .status();
            let resp = router
                .oneshot(get(format!(
                    "/v2/mirror/a/library/nginx/blobs/sha256:{hex}"
                )))
                .await
                .unwrap();
            let served = resp.status();
            let body = to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec();
            (
                missed,
                served,
                body,
                mocks.upstream_proxy.blob_fetches().len(),
            )
        });
        assert_eq!(
            missed,
            StatusCode::NOT_FOUND,
            "the upstream does not serve the digest under library/other"
        );
        assert_eq!(
            served,
            StatusCode::OK,
            "library/nginx is not handed library/other's 404 for the hour the mapping declared"
        );
        assert_eq!(
            body, content,
            "library/nginx gets the bytes the upstream serves under that name"
        );
        assert_eq!(fetches, 2, "the upstream was asked under each name");
    }

    /// What the scoping deliberately keeps: two repositories proxying one
    /// upstream that serves the digest still cost ONE upstream fetch, and
    /// both serve the bytes.
    #[test]
    fn two_repositories_on_one_upstream_share_one_blob_fetch() {
        let content = b"a layer both repositories ask for".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (responses, fetches) = run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo_a = oci_repo("repo-a");
            let repo_b = oci_repo("repo-b");
            mocks.repositories.insert(repo_a.clone());
            mocks.repositories.insert(repo_b.clone());
            seed_dockerhub_mapping(&mocks, repo_a.id);
            seed_dockerhub_mapping(&mocks, repo_b.id);
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let router = blob_router(ctx);
            let mut responses = Vec::new();
            for repo in ["repo-a", "repo-b"] {
                let uri = format!("/v2/{repo}/dockerhub/library/nginx/blobs/sha256:{hex}");
                let resp = router
                    .clone()
                    .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = resp.status();
                let body = to_bytes(resp.into_body(), 64 * 1024)
                    .await
                    .unwrap()
                    .to_vec();
                responses.push((status, body));
            }
            (responses, mocks.upstream_proxy.blob_fetches().len())
        });
        for (status, body) in responses {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, content);
        }
        assert_eq!(fetches, 1, "one upstream fetch served both repositories");
    }

    /// Render `UpstreamPullOutcome`'s variant discriminator without
    /// depending on `Debug` (the variants carry an `Artifact` row that
    /// the production type intentionally does not derive `Debug` on).
    fn outcome_variant_name(o: &UpstreamPullOutcome) -> &'static str {
        match o {
            UpstreamPullOutcome::Ingested(_) => "Ingested",
            UpstreamPullOutcome::NotConfigured => "NotConfigured",
            UpstreamPullOutcome::CurationBlocked => "CurationBlocked",
            UpstreamPullOutcome::ChecksumMismatch => "ChecksumMismatch",
            UpstreamPullOutcome::UpstreamNotFound => "UpstreamNotFound",
            UpstreamPullOutcome::UpstreamUnavailable => "UpstreamUnavailable",
            UpstreamPullOutcome::Internal => "Internal",
        }
    }

    fn seed_dockerhub_mapping(mocks: &hort_http_core::test_support::MockPorts, repo_id: Uuid) {
        seed_dockerhub_mapping_with_not_found_ttl(mocks, repo_id, None);
    }

    fn seed_dockerhub_mapping_with_not_found_ttl(
        mocks: &hort_http_core::test_support::MockPorts,
        repo_id: Uuid,
        not_found_cache_seconds: Option<u32>,
    ) {
        seed_mapping(
            mocks,
            repo_id,
            "dockerhub/",
            "https://registry.example.com",
            not_found_cache_seconds,
        );
    }

    /// A mapping for `repo_id` routing `path_prefix` to `upstream_url`. The
    /// upstream mock keys its fixtures by the mapping's path prefix, so two
    /// prefixes are two upstreams to it: a blob seeded under one is absent
    /// from the other.
    fn seed_mapping(
        mocks: &hort_http_core::test_support::MockPorts,
        repo_id: Uuid,
        path_prefix: &str,
        upstream_url: &str,
        not_found_cache_seconds: Option<u32>,
    ) {
        use hort_domain::entities::managed_by::ManagedBy;
        use hort_domain::ports::repository_upstream_mapping_repository::{
            RepositoryUpstreamMapping, UpstreamAuth,
        };
        let now = Utc::now();
        mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: path_prefix.into(),
            upstream_url: upstream_url.into(),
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
            not_found_cache_seconds,
            created_at: now,
            updated_at: now,
        });
    }

    /// An OCI mapping's `notFoundCacheSeconds` reaches the blob leg's
    /// negative-cache window, kept under the request the leg made. Nothing
    /// is seeded upstream, so the fetch 404s; the window is read back out of
    /// the store, so a leg that dropped the override reports the 30 s
    /// deployment default here instead.
    #[test]
    fn per_upstream_not_found_ttl_reaches_the_blob_leg() {
        let hex = "b".repeat(64);
        let hash: ContentHash = hex.parse().unwrap();
        run(async {
            for (declared, expected_secs, label) in [
                (Some(3600u32), 3600u64, "per-upstream hour"),
                (None, 30u64, "deployment default"),
            ] {
                let (ctx, mocks) = build_mock_ctx(handle());
                let repo = oci_repo("oci-mirror");
                mocks.repositories.insert(repo.clone());
                seed_dockerhub_mapping_with_not_found_ttl(&mocks, repo.id, declared);

                let outcome =
                    try_upstream_blob_pull(&ctx, &repo, "dockerhub/library/nginx", &hash).await;
                assert!(
                    matches!(outcome, UpstreamPullOutcome::UpstreamNotFound),
                    "{label}: an absent blob is a miss, got {}",
                    outcome_variant_name(&outcome)
                );
                let key = DedupKey::blob_by_hash(
                    "sha256",
                    &hex,
                    "oci",
                    repo.id,
                    &format!("/v2/dockerhub/library/nginx/blobs/sha256:{hex}"),
                );
                let window =
                    hort_http_core::test_support::not_found_window_secs(&mocks, &key).await;
                assert!(
                    window.abs_diff(expected_secs) <= 5,
                    "{label}: the blob leg's window must be ~{expected_secs}s, got {window}s"
                );
            }
        });
    }

    #[test]
    fn pull_through_blob_mints_requested_name_beside_same_hash_row_and_sticks() {
        use hort_domain::ports::artifact_repository::ArtifactRepository;
        use sha2::Digest;

        run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = oci_repo("myrepo");
            mocks.repositories.insert(repo.clone());
            seed_dockerhub_mapping(&mocks, repo.id);

            let content = b"shared-blob-under-two-image-names".to_vec();
            let hex = hex::encode(sha2::Sha256::digest(&content));
            let hash: ContentHash = hex.parse().unwrap();
            let digest = format!("sha256:{hex}");
            let other_path = format!("blobs/dockerhub/library/other/sha256:{hex}");
            let asked_path = format!("blobs/dockerhub/library/nginx/sha256:{hex}");
            let mut other = sample_artifact(QuarantineStatus::None);
            other.repository_id = repo.id;
            other.path = other_path.clone();
            other.sha256_checksum = hash.clone();
            other.size_bytes = content.len() as i64;
            let other_id = other.id;
            mocks.artifacts.insert(other.clone());
            mocks.storage.insert_content(hash.clone(), content.clone());
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/other",
                &digest,
                content.clone(),
                Some(digest.clone()),
            );

            // The other name owns the just-completed coalesce window.
            let leader =
                try_upstream_blob_pull(&ctx, &repo, "dockerhub/library/other", &hash).await;
            assert!(matches!(leader, UpstreamPullOutcome::Ingested(_)));
            let follower = finalise_blob_pull(&ctx, &repo, "dockerhub/library/nginx", hash).await;
            assert!(matches!(
                follower,
                UpstreamPullOutcome::Ingested(artifact) if artifact.path == asked_path
            ));

            let other_after = mocks
                .artifacts
                .find_by_path(repo.id, &other_path)
                .await
                .unwrap()
                .expect("other image row remains at its literal path");
            let asked_after = mocks
                .artifacts
                .find_by_path(repo.id, &asked_path)
                .await
                .unwrap()
                .expect("asked image gets its own row at its literal path");
            assert_eq!(other_after.id, other_id);
            assert_eq!(other_after, other);
            assert_ne!(asked_after.id, other_id);
            assert_eq!(other_after.path, other_path);
            assert_eq!(asked_after.path, asked_path);

            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/dockerhub/library/nginx/blobs/{digest}");
            for _ in 0..2 {
                let response = router
                    .clone()
                    .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(to_bytes(response.into_body(), 1024).await.unwrap(), content);
            }

            assert_eq!(mocks.upstream_proxy.blob_fetches(), vec![digest]);
        });
    }

    /// A row from before the name moved into the identity key does not
    /// satisfy the post-coalesce read: it is reachable at the path it carries
    /// and at no other, so the pull mints this name's own row instead of
    /// serving a row whose namespace is unknown.
    ///
    /// `migrations/047_oci_artifact_paths_carry_the_name.sql` is what gives
    /// such a row its name, and the second half here is the rewritten
    /// state — the same bytes at the name-carrying path do satisfy the read,
    /// so the first half cannot be passing because nothing ever resolves.
    #[test]
    fn a_name_free_blob_row_does_not_satisfy_the_post_coalesce_read() {
        use sha2::Digest;

        run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = oci_repo("myrepo");
            mocks.repositories.insert(repo.clone());
            let name = "dockerhub/library/nginx";
            let hex = hex::encode(sha2::Sha256::digest(b"name-free-blob"));
            let hash: ContentHash = hex.parse().unwrap();
            let mut name_free = sample_artifact(QuarantineStatus::None);
            name_free.repository_id = repo.id;
            name_free.path = format!("blobs/sha256:{hex}");
            name_free.sha256_checksum = hash.clone();
            mocks.artifacts.insert(name_free);

            assert!(
                find_post_coalesce_blob(&ctx, repo.id, name, &hash)
                    .await
                    .unwrap()
                    .is_none(),
                "a path with no name is not this name's row"
            );

            let mut rewritten = sample_artifact(QuarantineStatus::None);
            rewritten.repository_id = repo.id;
            rewritten.path = oci_blob_coords(name, &hash).path;
            rewritten.sha256_checksum = hash.clone();
            let rewritten_id = rewritten.id;
            mocks.artifacts.insert(rewritten);

            let found = find_post_coalesce_blob(&ctx, repo.id, name, &hash)
                .await
                .unwrap()
                .expect("the name-carrying path is the one that answers");
            assert_eq!(found.id, rewritten_id);
        });
    }

    #[test]
    fn post_coalesce_blob_registration_refuses_missing_cas_bytes() {
        use sha2::Digest;

        run(async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = oci_repo("myrepo");
            mocks.repositories.insert(repo.clone());
            let hex = hex::encode(sha2::Sha256::digest(b"missing-cas-blob"));
            let hash: ContentHash = hex.parse().unwrap();
            let outcome = finalise_blob_pull(&ctx, &repo, "dockerhub/library/nginx", hash).await;
            assert!(matches!(outcome, UpstreamPullOutcome::Internal));
        });
    }

    /// Concurrent-coalesce test: spawn two `tokio::spawn` requests
    /// against the same OCI blob (the
    /// `try_upstream_blob_pull` `fetch_blob + ingest_verified` pair).
    /// The wrapped `coalesce_blob` call site at the blob-fetch leg
    /// must route both into a single coalescing window — exactly one
    /// `leader_started` increment, ≥ 1 `follower_waited_hit`
    /// increment.
    ///
    /// Determinism note: on a current-thread runtime the second
    /// `tokio::spawn` cannot run before the first awaits something
    /// inside its closure. The first task's `ingest_verified` path
    /// crosses many await points (CAS write, event-store append,
    /// lifecycle commit) before completing; the second task's
    /// `put_if_absent` therefore lands AFTER the first's, puts it
    /// onto the Layer-A broadcast (or the Layer-B poll loop), and
    /// observes the leader's terminal outcome. `await`ing both join
    /// handles before the metric-snapshot read pins the assertion.
    #[test]
    fn concurrent_blob_callers_coalesce_into_one_leader_started() {
        let snap = capture_metrics(|| async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = oci_repo("oci-mirror");
            mocks.repositories.insert(repo.clone());
            seed_dockerhub_mapping(&mocks, repo.id);

            let content = b"some-oci-blob-bytes-for-coalesce-test".to_vec();
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let hash: ContentHash = hex.parse().unwrap();
            mocks.upstream_proxy.insert_blob(
                "dockerhub/",
                "library/nginx",
                &format!("sha256:{hex}"),
                content.clone(),
                Some(format!("sha256:{hex}")),
            );

            let ctx_a = ctx.clone();
            let repo_a = repo.clone();
            let hash_a = hash.clone();
            let h1 = tokio::spawn(async move {
                try_upstream_blob_pull(&ctx_a, &repo_a, "dockerhub/library/nginx", &hash_a).await
            });
            let ctx_b = ctx.clone();
            let repo_b = repo.clone();
            let hash_b = hash.clone();
            let h2 = tokio::spawn(async move {
                try_upstream_blob_pull(&ctx_b, &repo_b, "dockerhub/library/nginx", &hash_b).await
            });

            let r1 = h1.await.unwrap();
            let r2 = h2.await.unwrap();
            // Both callers must see a successful Ingested outcome
            // regardless of which one was elected leader vs follower
            // — the post-coalesce path lookup resolves the
            // row the leader's ingest wrote. `UpstreamPullOutcome`
            // intentionally does not derive `Debug` (the variants
            // hold sensitive `Artifact` rows); render the failure
            // hint via the variant discriminator string.
            assert!(
                matches!(r1, UpstreamPullOutcome::Ingested(_)),
                "task 1 must succeed (leader OR follower) with Ingested; got variant {}",
                outcome_variant_name(&r1)
            );
            assert!(
                matches!(r2, UpstreamPullOutcome::Ingested(_)),
                "task 2 must succeed (leader OR follower) with Ingested; got variant {}",
                outcome_variant_name(&r2)
            );
        });

        // The blob fetch is the load-bearing wrap for this test. The
        // `try_upstream_blob_pull` site is the only wrapped call in
        // the blob path; we expect exactly one blob `leader_started`
        // (the Layer-B election may also fire alongside the Layer-A
        // election, so `leader_started` may be 1 OR 2 depending on
        // the layer mix). The lower bound `>= 1` is the load-bearing
        // condition; the follower assertion is the load-bearing
        // proof of coalescing.
        let leader_started = sum_counter_for_outcome(&snap, "leader_started");
        let follower_waited_hit = sum_counter_for_outcome(&snap, "follower_waited_hit");
        assert!(
            leader_started >= 1,
            "expected ≥1 leader_started across the wrapped blob call site; \
             got {leader_started}, snap: {snap:?}"
        );
        assert!(
            follower_waited_hit >= 1,
            "expected ≥1 follower_waited_hit (concurrent coalesce); \
             got {follower_waited_hit}, snap: {snap:?}"
        );
    }

    /// Negative-cache test: the wrapped `fetch_blob` fails because
    /// `MockUpstreamProxy::fetch_blob` returns `upstream:not_found:mock
    /// blob ...` when no fixture is seeded — the absent-fixture path
    /// doubles as a genuine-upstream-404 simulation (#53). The leader
    /// records the failure under the blob's `blob_by_hash` dedup key
    /// with the configured negative-cache TTL (default 30 s for
    /// `NotFound`). A second call within the TTL window must
    /// short-circuit on `negative_cache_hit` without firing a second
    /// `leader_started`.
    #[test]
    fn negative_cache_short_circuits_repeated_failures_within_ttl() {
        let snap = capture_metrics(|| async {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = oci_repo("oci-mirror");
            mocks.repositories.insert(repo.clone());
            seed_dockerhub_mapping(&mocks, repo.id);

            // Build a content hash that has NO matching upstream blob
            // fixture. The mock returns
            // `upstream:not_found:mock blob ...` for the first call;
            // the leader records `Failed` under the dedup key.
            let content = b"absent-from-upstream".to_vec();
            let hex = {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(&content))
            };
            let hash: ContentHash = hex.parse().unwrap();

            // First call: upstream returns not_found → leader records
            // `Failed(NotFound)` under the blob's dedup key with the
            // 30 s `ttl_not_found` TTL. Post-#53, a definitive not-found
            // surfaces as the terminal `UpstreamNotFound` variant, NOT
            // `UpstreamUnavailable` (that bucket is now 5xx/transport
            // only) — this assertion was updated alongside the #53 fix.
            let r1 = try_upstream_blob_pull(&ctx, &repo, "dockerhub/library/nginx", &hash).await;
            assert!(
                matches!(r1, UpstreamPullOutcome::UpstreamNotFound),
                "first call must surface the upstream not_found as UpstreamNotFound; \
                 got variant {}",
                outcome_variant_name(&r1)
            );

            // Second call within the negative-cache TTL window: the
            // mock would still return `upstream:not_found` — but the
            // negative-cache short-circuit prevents that re-fetch.
            // The second call must observe the cached `Failed`
            // outcome before any election.
            let r2 = try_upstream_blob_pull(&ctx, &repo, "dockerhub/library/nginx", &hash).await;
            assert!(
                !matches!(r2, UpstreamPullOutcome::Ingested(_)),
                "second call must surface the cached failure (NOT a fresh ingest); \
                 got variant {}",
                outcome_variant_name(&r2)
            );
        });

        // Assertion: `negative_cache_hit` increments by ≥ 1 (the
        // second call short-circuited). `leader_started` for the
        // blob's dedup key stays at 1 (only the FIRST call elected;
        // the second was a cache hit). The metric snapshot is
        // aggregated across all wrapped call sites; only the blob
        // site is reached on this code path, so `leader_started`
        // should be exactly 1 across the entire snapshot.
        let negative_cache_hit = sum_counter_for_outcome(&snap, "negative_cache_hit");
        let leader_started = sum_counter_for_outcome(&snap, "leader_started");
        assert!(
            negative_cache_hit >= 1,
            "expected ≥1 negative_cache_hit (second call hits cached \
             failure); got {negative_cache_hit}, snap: {snap:?}"
        );
        assert_eq!(
            leader_started, 1,
            "expected exactly 1 leader_started (only the first call \
             elected; the second short-circuited via negative cache); \
             got {leader_started}, snap: {snap:?}"
        );
    }

    /// Download-audit opt-in (ADR 0020): when the served repo opted in,
    /// an anonymous OCI **blob** pull (no principal) emits exactly one
    /// `ArtifactDownloaded` on the per-(repo, UTC-date) DownloadAudit
    /// stream with `DownloadActor::Anonymous` (no audit gap), never on
    /// the artifact aggregate stream. Ranged blob pulls go through
    /// `download_range` and are not audited — only full-blob pulls
    /// are new download events.
    #[test]
    fn download_audit_emits_anonymous_when_repo_opted_in() {
        use hort_domain::events::{DomainEvent, DownloadActor, StreamCategory};

        let content = b"oci blob layer bytes".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, batches, repo_id) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (ctx, mocks) = build_mock_ctx(handle);
            let mut repo = oci_repo("oci-audit");
            repo.download_audit_enabled = true;
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            seed_blob(
                &mocks.artifacts,
                &mocks.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::None,
            );
            let events = mocks.events.clone();
            let router = blob_router(ctx);
            let uri = format!("/v2/oci-audit/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            (status, events.appended_batches(), repo_id)
        });
        assert_eq!(status, StatusCode::OK);

        let dl: Vec<_> = batches
            .iter()
            .flat_map(|b| b.events.iter().map(move |e| (b, &e.event)))
            .filter(|(_, e)| matches!(e, DomainEvent::ArtifactDownloaded(_)))
            .collect();
        assert_eq!(dl.len(), 1, "exactly one ArtifactDownloaded emitted");
        let (batch, ev) = dl[0];
        assert_eq!(batch.stream_id.category, StreamCategory::DownloadAudit);
        assert_ne!(
            batch.stream_id,
            hort_domain::events::StreamId::artifact(repo_id),
            "never the artifact aggregate stream"
        );
        match ev {
            DomainEvent::ArtifactDownloaded(e) => {
                assert_eq!(e.repository_id, repo_id);
                assert!(
                    matches!(e.actor, DownloadActor::Anonymous),
                    "anonymous oci blob pull → DownloadActor::Anonymous"
                );
            }
            _ => unreachable!(),
        }
    }

    // -- backlog 094: bounded-await provenance guard ------------------------

    /// A repo-scoped `Required`-provenance policy with a zero quarantine
    /// duration, so a `quarantine_window_start` in the past reads as
    /// elapsed via [`QuarantineUseCase::is_window_elapsed`] regardless of
    /// the exact anchor value — mirrors [`quarantining_policy`] but with
    /// `provenance_mode: Required`, the variable under test here.
    fn required_provenance_policy(
        repo_id: Uuid,
    ) -> hort_domain::entities::scan_policy::ScanPolicyProjection {
        use hort_domain::entities::scan_policy::{
            NegligibleAction, ProvenanceMode, ScanEnforcement, ScanPolicyProjection,
            SeverityThreshold,
        };
        use hort_domain::events::PolicyScope;
        let now = Utc::now();
        ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: format!("backlog094-required-provenance-{repo_id}"),
            scope: PolicyScope::Repository(repo_id),
            severity_threshold: SeverityThreshold::Critical,
            quarantine_duration_secs: 0,
            require_approval: false,
            provenance_mode: ProvenanceMode::Required,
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
            created_at: now,
            updated_at: now,
        }
    }

    /// Seed a single `ProvenanceVerified` event on `artifact_id`'s stream
    /// — the shape [`QuarantineUseCase::release_blocked_on_provenance`]'s
    /// underlying resolution (`read_path_provenance_clearance`) reads to
    /// compute `Cleared` under `Required` mode. Mirrors the `hort-app`
    /// suite's `seed_stream_scanned_and_provenance_verified` fixture; only
    /// the provenance leg matters to the guard, so no `ScanCompleted` is
    /// needed here.
    fn seed_provenance_verified(events: &Arc<MockEventStore>, artifact_id: Uuid) {
        use hort_domain::events::{DomainEvent, PersistedEvent, ProvenanceVerified, StreamId};
        use hort_domain::ports::provenance::SignerIdentity;

        let stream_id = StreamId::artifact(artifact_id);
        let verified = PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: stream_id.clone(),
            stream_position: 0,
            global_position: 1,
            event: DomainEvent::ProvenanceVerified(ProvenanceVerified {
                artifact_id,
                content_hash: valid_hex().parse().unwrap(),
                backend: "cosign".into(),
                signer: SignerIdentity {
                    issuer: "https://token.actions.githubusercontent.com".into(),
                    san:
                        "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main"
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
        };
        events.set_stream(&stream_id, vec![verified]);
    }

    /// (a) `Required` + `Pending` (no `ProvenanceVerified` on the stream),
    /// `Quarantined`, window already elapsed: the bounded-await guard must
    /// skip the wait entirely and 503 immediately — burning the bound
    /// would only ever end in the same 503, since the fast-path release is
    /// suppressed for exactly this case. Asserted by wall-clock against a
    /// deliberately large bound: a wrongly-awaited request would take
    /// clearly longer than the assertion threshold.
    ///
    /// The response also carries **no** `Retry-After` (ADR 0039 D5): what
    /// this hold waits on is a signature, not the clock, so any header
    /// would tell a well-behaved client to come back forever. That half
    /// needs the hydration opt-in — the flag is a hydrated field — which
    /// is why the context below wires it.
    ///
    /// Which read hydrated the row is worth being precise about: this
    /// population is routed *around* the poll loop by the guard above, so
    /// the row answered from is `find_visible_by_path`'s. The loop's own
    /// re-read resolves the same flag since `ArtifactUseCase::get_by_id`
    /// hydrates (pinned in `hort-app` by
    /// `get_by_id_marks_an_unsigned_required_hold_past_its_window_as_indefinite`),
    /// which is what keeps the answer D5-shaped on the fail-safe path
    /// where the guard's own clearance read failed and the wait ran
    /// anyway.
    #[test]
    fn get_blob_required_pending_elapsed_window_returns_503_without_consuming_bound() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, elapsed, retry_after) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (base_ctx, mocks) = build_mock_ctx(handle);
            let ctx = with_provenance_hold_hydration(&with_oci_pullthrough_release_wait_secs(
                &base_ctx, 30,
            ));
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            mocks
                .policy_projections
                .insert(required_provenance_policy(repo_id));
            // No `ProvenanceVerified` event seeded — the artifact stream
            // reads empty, so `read_path_provenance_clearance` computes
            // `Pending` under `Required` mode.
            seed_blob_with_deadline(
                &mocks.artifacts,
                &mocks.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
                Utc::now() - chrono::Duration::seconds(1),
            );
            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let started = std::time::Instant::now();
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .map(|v| v.to_str().unwrap().to_string());
            (status, started.elapsed(), retry_after)
        });
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            elapsed < Duration::from_secs(2),
            "request took {elapsed:?} against a 30s bound; the provenance guard \
             must skip the await entirely, not burn (any part of) the bound"
        );
        assert_eq!(
            retry_after, None,
            "an unsigned hold past its window has no self-resolving deadline — \
             no Retry-After (ADR 0039 D5)"
        );
    }

    /// (b) `Required` + `Cleared` (a `ProvenanceVerified` event already on
    /// the stream) but the artifact's own scan is still pending: the
    /// provenance guard must NOT block this case — it still awaits and
    /// serves 200 once the mock's async scan flips the row to `Released`.
    /// This is the pre-existing #65 late-joiner case (issue #135) and must
    /// keep working: the guard only ever short-circuits the
    /// provenance-blocked case, never the ordinary scan-pending one.
    #[test]
    fn get_blob_required_cleared_scan_pending_still_awaits_and_serves_on_release() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, body) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (base_ctx, mocks) = build_mock_ctx(handle);
            let ctx = with_oci_pullthrough_release_wait_secs(&base_ctx, 5);
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            mocks
                .policy_projections
                .insert(required_provenance_policy(repo_id));
            let artifact_id = seed_blob_with_deadline(
                &mocks.artifacts,
                &mocks.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
                Utc::now() - chrono::Duration::seconds(1),
            );
            seed_provenance_verified(&mocks.events, artifact_id);

            // Simulate the artifact's own async scan pipeline completing a
            // few hundred ms after the GET arrives — same shape as the
            // #65 suite's release-race fixture.
            let artifacts = mocks.artifacts.clone();
            let spawn_hex = hex.clone();
            let spawn_size = content.len() as i64;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut released = sample_artifact(QuarantineStatus::Released);
                released.id = artifact_id;
                released.repository_id = repo_id;
                released.path = format!("blobs/sha256:{spawn_hex}");
                released.sha256_checksum = spawn_hex.parse().unwrap();
                released.size_bytes = spawn_size;
                artifacts.insert(released);
            });

            let router = blob_router(ctx);
            let uri = format!("/v2/myrepo/nginx/blobs/sha256:{hex}");
            let resp = router
                .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
            (status, body)
        });
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, content);
    }

    /// (c) A write-authorized caller's existence-probe HEAD on a
    /// `Required`+`Pending`, `Quarantined`, window-elapsed blob is served
    /// (200) without awaiting — the ADR 0039 §10 exemption is now
    /// evaluated BEFORE the bounded-await, so a HEAD the quarantine check
    /// is about to wave through regardless never pays the wait first.
    /// Asserted by wall-clock against a deliberately large bound.
    #[test]
    fn head_blob_write_authorized_required_pending_elapsed_window_returns_200_without_awaiting() {
        let content = b"scanning".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };

        let (status, elapsed) = run(async {
            let handle = PrometheusBuilder::new().build_recorder().handle();
            let (base_ctx, mocks) = build_mock_ctx(handle);
            let ctx = with_oci_pullthrough_release_wait_secs(&base_ctx, 30);
            let ctx = write_grant_ctx(&ctx, mocks.repositories.clone(), "ci-pusher");
            let repo = oci_repo("myrepo");
            let repo_id = repo.id;
            mocks.repositories.insert(repo);
            mocks
                .policy_projections
                .insert(required_provenance_policy(repo_id));
            seed_blob_with_deadline(
                &mocks.artifacts,
                &mocks.storage,
                repo_id,
                &hex,
                &content,
                QuarantineStatus::Quarantined,
                Utc::now() - chrono::Duration::seconds(1),
            );
            let principal = principal_with_claim("ci-pusher");
            let started = std::time::Instant::now();
            let resp = serve(
                ctx,
                "myrepo",
                "nginx",
                &format!("sha256:{hex}"),
                &HeaderMap::new(),
                /* head = */ true,
                Some(&principal),
            )
            .await;
            (resp.status(), started.elapsed())
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "a write-authorized existence-probe HEAD must be served regardless of \
             the provenance-blocked quarantine hold"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "request took {elapsed:?} against a 30s bound; the write-authorized \
             existence-probe exemption must be evaluated BEFORE the bounded-await, \
             never after"
        );
    }

    // -- The record a refused read leaves ----------------------------------
    //
    // A served blob read is audited as an `ArtifactDownloaded` event (the
    // `oci blob pull emits exactly one ArtifactDownloaded` test above);
    // these pin the other half, where the withholding gate returns before
    // the download and the log line is the only record there is.

    /// The bytes every refusal test below withholds, with their digest —
    /// which is both the `reference` the client sends and the `digest` the
    /// line must carry.
    fn withheld_blob() -> (Vec<u8>, String) {
        let content = b"withheld".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        (content, hex)
    }

    /// Drive one anonymous blob `GET` of a withheld artifact and return the
    /// response status beside every `tracing` event the request emitted.
    ///
    /// `indefinite` seeds the `Required`-provenance policy with a
    /// zero-length window and leaves the artifact's stream without a
    /// `ProvenanceVerified`, which is the shape the read-path hydration
    /// derives `Artifact::provenance_hold_indefinite` from. Deriving it is
    /// the point: a flag set on the fixture entity would be cleared on read
    /// (`MockArtifactRepository` mirrors the Postgres `row -> Artifact`
    /// mapper) and would prove nothing about which hold production sees.
    fn refused_blob_read(
        status: QuarantineStatus,
        indefinite: bool,
    ) -> (StatusCode, Vec<CapturedEvent>) {
        let (content, hex) = withheld_blob();
        capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                if indefinite {
                    h.policy_projections
                        .insert(required_provenance_policy(repo_id));
                }
                let artifact_id =
                    seed_blob(&h.artifacts, &h.storage, repo_id, &hex, &content, status);
                if matches!(status, QuarantineStatus::Rejected) {
                    h.events.set_stream(
                        &hort_domain::events::StreamId::artifact(artifact_id),
                        vec![persisted_artifact_rejected(
                            artifact_id,
                            RejectionReason::Scanner,
                            1,
                        )],
                    );
                }
                // The hydration opt-in: without it the policy resolution
                // and the artifact's own stream are unreachable, so the
                // hold would read as time-bounded and the rejection axis
                // would come back empty for a harness reason.
                let ctx = with_provenance_hold_hydration(&h.ctx);
                serve(
                    ctx,
                    "myrepo",
                    "nginx",
                    &format!("sha256:{hex}"),
                    &HeaderMap::new(),
                    /* head = */ false,
                    /* actor = */ None,
                )
                .await
                .status()
            })
        })
    }

    /// Assert the one refusal line for a refused read of
    /// [`withheld_blob`]: every field is fixed by the request except the
    /// level, the status and the reason, which are what each class differs
    /// in. On this route the client's `reference` IS the digest, so both
    /// are checked against the same seeded hash.
    fn assert_blob_refusal(
        events: &[CapturedEvent],
        level: tracing::Level,
        status: u16,
        reason: &str,
        hex: &str,
    ) {
        crate::refusal::assert_refusal_line(
            events,
            &crate::refusal::ExpectedRefusal {
                level,
                route: "blob",
                repository: "myrepo",
                name: "nginx",
                reference: &format!("sha256:{hex}"),
                digest: hex,
                status,
                reason,
            },
        );
    }

    /// A hold with a deadline is the registry working as designed: the
    /// client is told to come back, and coming back succeeds. `info!`, so
    /// that every cold pull in the fleet does not land in the warn stream.
    #[test]
    fn a_refused_quarantined_blob_read_records_the_hold_at_info() {
        let (_, hex) = withheld_blob();
        let (status, events) =
            refused_blob_read(QuarantineStatus::Quarantined, /* indefinite = */ false);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_blob_refusal(&events, tracing::Level::INFO, 503, "quarantined", &hex);
    }

    /// Same status and the same opaque body, different answer: a hold
    /// waiting on a signature advertises no deadline, so no retry ends it
    /// and the line says which hold it is.
    #[test]
    fn a_refused_provenance_held_blob_read_records_the_indefinite_hold_at_warn() {
        let (_, hex) = withheld_blob();
        let (status, events) =
            refused_blob_read(QuarantineStatus::Quarantined, /* indefinite = */ true);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_blob_refusal(&events, tracing::Level::WARN, 503, "provenance_hold", &hex);
    }

    #[test]
    fn a_refused_rejected_blob_read_records_the_verdict_at_warn() {
        let (_, hex) = withheld_blob();
        let (status, events) =
            refused_blob_read(QuarantineStatus::Rejected, /* indefinite = */ false);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_blob_refusal(&events, tracing::Level::WARN, 403, "rejected", &hex);
    }

    #[test]
    fn a_refused_scan_indeterminate_blob_read_records_the_verdict_at_warn() {
        let (_, hex) = withheld_blob();
        let (status, events) = refused_blob_read(
            QuarantineStatus::ScanIndeterminate,
            /* indefinite = */ false,
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_blob_refusal(
            &events,
            tracing::Level::WARN,
            503,
            "scan_indeterminate",
            &hex,
        );
    }

    /// The converse, and the reason the four above mean anything: a served
    /// read is not a refusal and records none. Without this a line emitted
    /// unconditionally would satisfy every assertion above.
    #[test]
    fn a_served_blob_read_records_no_refusal() {
        let (status, events) =
            refused_blob_read(QuarantineStatus::Released, /* indefinite = */ false);
        assert_eq!(status, StatusCode::OK);
        crate::refusal::assert_no_refusal_line(&events);
    }

    /// The write-authorized existence probe LIFTS the refusal, so it must
    /// not record one — a line here would read as the negation of the
    /// exemption's own `info!` and would tell an operator a pusher was
    /// refused on the request that served it.
    #[test]
    fn a_write_authorized_existence_probe_records_no_refusal() {
        let (content, hex) = withheld_blob();
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                seed_blob(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &hex,
                    &content,
                    QuarantineStatus::Quarantined,
                );
                let ctx = write_grant_ctx(&h.ctx, h.repositories.clone(), "ci-pusher");
                let principal = principal_with_claim("ci-pusher");
                serve(
                    ctx,
                    "myrepo",
                    "nginx",
                    &format!("sha256:{hex}"),
                    &HeaderMap::new(),
                    /* head = */ true,
                    Some(&principal),
                )
                .await
                .status()
            })
        });
        assert_eq!(
            status,
            StatusCode::OK,
            "the premise of this test is an exempted probe, not a refusal"
        );
        crate::refusal::assert_no_refusal_line(&events);
    }

    // -- the status flip inside the read ----------------------------------

    /// Drive one anonymous blob `GET` of a `Released` blob whose row
    /// flips to `flip_to` **between** the handler's own status gate and
    /// `ArtifactUseCase::download`'s re-read of the same row — the
    /// window a concurrent rescan lands in during normal operation.
    ///
    /// `ranged` selects which download call the request reaches, because
    /// the ranged path is a second call site with its own error arm and a
    /// fix applied to one of them is not a fix.
    ///
    /// Returns the status, the `Retry-After`, the body and every
    /// `tracing` event: before this, every error from those calls mapped
    /// to `500` and recorded nothing, so a status assertion alone cannot
    /// settle it.
    #[allow(clippy::type_complexity)]
    fn blob_read_with_status_flip(
        flip_to: QuarantineStatus,
        axis: Option<RejectionReason>,
        ranged: bool,
    ) -> ((StatusCode, Option<String>, Vec<u8>), Vec<CapturedEvent>) {
        let content = b"flipped mid-read".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        capture_tracing(|| {
            run(async {
                let h = harness();
                let ctx = with_provenance_hold_hydration(&h.ctx);
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                let artifact_id = seed_blob(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &hex,
                    &content,
                    QuarantineStatus::Released,
                );
                if flip_to == QuarantineStatus::Rejected {
                    h.events.set_stream(
                        &hort_domain::events::StreamId::artifact(artifact_id),
                        axis.map(|reason| {
                            vec![persisted_artifact_rejected(artifact_id, reason, 1)]
                        })
                        .unwrap_or_default(),
                    );
                }
                // The flip lands on the handler's own read: it is served
                // the `Released` row and admits the read, and every later
                // read of that row — the download's gate, and the refusal
                // mapping's re-read — sees the new status.
                h.artifacts
                    .set_status_after_next_find_by_path(artifact_id, flip_to);

                let mut request = Request::get(format!("/v2/myrepo/nginx/blobs/sha256:{hex}"));
                if ranged {
                    request = request.header(axum::http::header::RANGE, "bytes=0-3");
                }
                let resp = blob_router(ctx)
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = resp.status();
                let retry_after = resp
                    .headers()
                    .get("Retry-After")
                    .map(|v| v.to_str().unwrap().to_string());
                let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                (status, retry_after, body)
            })
        })
    }

    /// **Acceptance, blob route.** The flip to `Rejected` answers that
    /// status's own `403 DENIED` naming the digest and the axis — not the
    /// `500` that told the caller the server broke — and leaves a
    /// `rejected` refusal line, which this path used to leave nothing of.
    ///
    /// Asserted on **both** download call sites: the full-blob `GET` and
    /// the ranged one.
    #[test]
    fn a_blob_read_whose_row_turns_rejected_mid_read_answers_403_and_records_it() {
        for ranged in [false, true] {
            let ((status, _, body), events) = blob_read_with_status_flip(
                QuarantineStatus::Rejected,
                Some(RejectionReason::Scanner),
                ranged,
            );
            let rendered = String::from_utf8_lossy(&body);
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "ranged={ranged}: a withheld read is not a server fault: {rendered}"
            );
            let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["errors"][0]["code"], "DENIED", "ranged={ranged}");
            assert_eq!(
                parsed["errors"][0]["detail"]["axis"], "scanner",
                "ranged={ranged}"
            );
            crate::refusal::assert_refusal_line(
                &events,
                &crate::refusal::ExpectedRefusal {
                    level: tracing::Level::WARN,
                    route: "blob",
                    repository: "myrepo",
                    name: "nginx",
                    reference: &format!(
                        "sha256:{}",
                        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"flipped mid-read"))
                    ),
                    digest: &hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
                        b"flipped mid-read",
                    )),
                    status: 403,
                    reason: "rejected",
                },
            );
        }
    }

    /// The other terminal state on the same window: `503` with no
    /// `Retry-After`, recorded as `scan_indeterminate`.
    #[test]
    fn a_blob_read_whose_row_turns_indeterminate_mid_read_answers_503_without_a_deadline() {
        let ((status, retry_after, body), events) =
            blob_read_with_status_flip(QuarantineStatus::ScanIndeterminate, None, false);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(retry_after, None, "no self-resolving deadline");
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["errors"][0]["code"], "UNAVAILABLE");
        assert!(events
            .iter()
            .any(|e| e.fields.contains("reason=scan_indeterminate ")));
    }

    /// **Acceptance: a genuine infrastructure failure is untouched.** The
    /// row is `Released` and stays `Released`; the CAS read behind it
    /// fails. The caller gets the `500` it always got, the failure is
    /// still an `error!`, and **nothing** is recorded as a refused read —
    /// hort did not withhold this blob, it failed to read it.
    #[test]
    fn a_blob_read_whose_cas_read_fails_still_answers_500_and_records_no_refusal() {
        let content = b"unreadable".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let ((status, body), events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                seed_blob(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &hex,
                    &content,
                    QuarantineStatus::Released,
                );
                // Every `get` for these bytes fails from here on, which is
                // what a storage backend being unreachable looks like to
                // the download.
                h.storage.fail_get_persistent(hex.parse().unwrap());
                let resp = blob_router(h.ctx.clone())
                    .oneshot(
                        Request::get(format!("/v2/myrepo/nginx/blobs/sha256:{hex}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let body = to_bytes(resp.into_body(), 4 * 1024).await.unwrap().to_vec();
                (status, body)
            })
        });
        // Hoisted: an argument to a panic message is only evaluated when
        // the assertion fails, so inside the `assert_eq!` this line reads
        // as uncovered in a green run.
        let rendered = String::from_utf8_lossy(&body).to_string();
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "a failed CAS read is a server fault and must keep saying so: {rendered}"
        );
        assert!(
            events.iter().any(|e| e
                .fields
                .contains("the CAS download failed after the artifact was")),
            "and it is still logged as an error: {events:?}"
        );
        crate::refusal::assert_no_refusal_line(&events);
    }

    /// The converse of all three: a read that is neither withheld nor
    /// broken records nothing and serves the bytes. Without it, a
    /// regression that refused every blob would still satisfy the
    /// assertions above.
    #[test]
    fn a_blob_read_with_no_flip_and_no_fault_still_serves() {
        let content = b"plain bytes".to_vec();
        let hex = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&content))
        };
        let (status, events) = capture_tracing(|| {
            run(async {
                let h = harness();
                let repo = oci_repo("myrepo");
                let repo_id = repo.id;
                h.repositories.insert(repo);
                seed_blob(
                    &h.artifacts,
                    &h.storage,
                    repo_id,
                    &hex,
                    &content,
                    QuarantineStatus::Released,
                );
                blob_router(h.ctx.clone())
                    .oneshot(
                        Request::get(format!("/v2/myrepo/nginx/blobs/sha256:{hex}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status()
            })
        });
        assert_eq!(status, StatusCode::OK);
        crate::refusal::assert_no_refusal_line(&events);
    }
}
