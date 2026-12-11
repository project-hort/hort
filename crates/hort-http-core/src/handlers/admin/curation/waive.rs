//! `POST /api/v1/admin/curation/quarantine/:artifact_id/waive`.
//!
//! Curator-driven manual release of a held artifact — **the** manual
//! release, and the only route that performs one (ADR 0007, "One
//! authority owns the manual release"). Emits the curator-attributed
//! [`ArtifactReleased`](hort_domain::events::ArtifactReleased)
//! (`authority = CuratorWaiver`, `reason = Curator`). Source states are
//! `Quarantined`, `ScanIndeterminate` and `Rejected`; `None` answers
//! 409 while `Released` is an idempotent success (ADR 0025).
//!
//! A `Rejected` artifact is reachable only on the axes the curator's
//! instrument reaches — scan, curation and provenance, never the
//! corruption tombstone (ADR 0007, "The axis boundary for a `Rejected`
//! artifact"). A refused axis is also a 409, and the body carries the
//! axis name so the operator learns *why* rather than *that*. The route
//! itself is unchanged: this is the same one manual release, decided
//! entirely in `Artifact::release`.
//!
//! Status-code mapping:
//! - `200 OK` — `released` or `already_released` outcome
//! - `400 Bad Request` — justification empty / oversize (handler enforces
//!   BEFORE the use-case call as defence-in-depth; use case re-checks),
//!   OR domain-rule input validation propagated via
//!   `AppError::Domain(DomainError::Validation(_))`
//! - `403 Forbidden` — principal lacks both `Permission::Curate` AND
//!   `Permission::Admin` (the [`CurateOrAdminPrincipal`] extractor
//!   short-circuits before the handler body runs)
//! - `404 Not Found` — `artifact_id` does not resolve (the use case's
//!   `find_by_id` returns `DomainError::NotFound`)
//! - `409 Conflict` — event-store optimistic-concurrency conflict
//!   (`DomainError::Conflict`) or source-state refusal
//!   (`DomainError::InvalidState`)
//! - `500 Internal Server Error` — infrastructure failure (Repository,
//!   Storage, EventStore, etc.)

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use hort_app::error::AppError;
use hort_app::use_cases::CallerPrivileges;
use hort_domain::error::DomainError;
use hort_domain::events::ApiActor;

use crate::authz::CurateOrAdminPrincipal;
use crate::context::AppContext;
use crate::error::ApiError;

use super::MAX_JUSTIFICATION_BYTES;

/// Request DTO for `POST /api/v1/admin/curation/quarantine/:artifact_id/waive`.
///
/// `justification` is operator-supplied free text recorded in the emitted
/// `ArtifactReleased` event so audit consumers can reconstruct the
/// decision. MUST be non-empty and ≤ 512 bytes — enforced at the boundary
/// so the use case never sees invalid input. The handler-side gate is
/// defence-in-depth; the use-case-side `validate_justification` is the
/// canonical truth (mirror of the domain event validator).
///
/// Domain types (`ApiActor`, `ReleaseAuthorization`, etc.) are NEVER in
/// the request DTO — that's an architect anti-pattern. Only primitive
/// types serde can deserialise from request input.
#[derive(Debug, Deserialize)]
pub struct WaiveRequestDto {
    justification: String,
}

#[derive(Debug, Serialize)]
struct WaiveResponseDto {
    outcome: &'static str,
}

/// `POST /api/v1/admin/curation/quarantine/:artifact_id/waive`.
///
/// See module docs for the full status-code map. The handler validates
/// the justification at the boundary, builds the
/// [`CallerPrivileges`] from the [`CurateOrAdminPrincipal`] payload
/// (`is_curator = true` is sufficient — the extractor already proved
/// the caller carries Curate OR Admin), and delegates to
/// `CurationUseCase::waive`.
///
/// **`#[tracing::instrument]` deliberately WITHOUT `err`** — denial /
/// validation outcomes are info-level events (architect rule); promoting
/// them to `err` would surface every 4xx as ERROR in operator logs.
#[tracing::instrument(skip(ctx, principal, body))]
pub async fn post_waive(
    principal: CurateOrAdminPrincipal,
    State(ctx): State<Arc<AppContext>>,
    Path(artifact_id): Path<Uuid>,
    Json(body): Json<WaiveRequestDto>,
) -> Result<Response, ApiError> {
    // Defence-in-depth boundary check. The use case also enforces the
    // same cap via `CurationUseCase::validate_justification`; the handler
    // fires first so an oversize body never reaches the application
    // layer. Trim is intentional — whitespace-only input is the same UX
    // failure as empty (an operator copy-pasting a stray newline), and
    // an auditor reading "    " as a justification is the same negative
    // outcome as a missing one.
    let trimmed = body.justification.trim();
    if trimmed.is_empty() {
        return Err(ApiError(AppError::Domain(DomainError::Validation(
            "justification must not be empty".into(),
        ))));
    }
    if body.justification.len() > MAX_JUSTIFICATION_BYTES {
        return Err(ApiError(AppError::Domain(DomainError::Validation(
            format!(
                "justification exceeds {MAX_JUSTIFICATION_BYTES} bytes (got {})",
                body.justification.len()
            ),
        ))));
    }

    // `CurateOrAdminPrincipal` already proved either Curate or Admin
    // satisfies the gate. Set `is_curator = true` so the use-case-side
    // `require_curate_or_admin()` is a no-op (defence in depth — the
    // use case is the canonical info-log + metric emission site, so
    // we keep its gate engaged for non-HTTP callers).
    let actor = ApiActor {
        user_id: principal.0.user_id,
    };
    let privileges = CallerPrivileges {
        is_admin: false,
        is_reviewer: false,
        is_curator: true,
        writable_repository_ids: Vec::new(),
    };

    let outcome = ctx
        .curation_use_case
        .waive(artifact_id, actor, privileges, body.justification)
        .await?;

    Ok((
        StatusCode::OK,
        Json(WaiveResponseDto {
            outcome: outcome.wire_kind(),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    //! Handler-layer assertions for each status code.
    //! Tests use [`build_mock_ctx`] (mock harness from `test_support`) —
    //! the architect anti-pattern forbids hand-rolling `AppContext` here.
    //!
    //! All tests run under `AuthContext::Enabled` and inject the
    //! principal via the existing `inject_principal` helper (same shape
    //! as `handlers::admin::tests`).

    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use axum::routing::post;
    use axum::Router;
    use chrono::Utc;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;

    use hort_app::rbac::RbacEvaluator;
    use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
    use hort_app::use_cases::test_support::{
        sample_artifact, sample_repository, MockIdentityProvider,
    };
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::caller::CallerPrincipal;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
    use hort_domain::ports::identity_provider::IdentityProvider;
    use hort_domain::ports::user_repository::UserRepository;

    use crate::context::AuthContext;
    use crate::test_support::{build_mock_ctx, with_auth, MockPorts};

    /// Build a `PermissionGrant` that binds the `"curate"` claim to
    /// `Permission::Curate` globally (no repo scope). The tests use a
    /// caller carrying `claims = ["curate"]`; the evaluator's
    /// subset-match (claims ⊇ required) admits the caller for any
    /// `Permission::Curate` query.
    fn curate_claim_grant() -> PermissionGrant {
        PermissionGrant {
            id: Uuid::new_v4(),
            subject: GrantSubject::Claims(vec!["curate".into()]),
            repository_id: None,
            permission: Permission::Curate,
            managed_by: ManagedBy::Local,
            managed_by_digest: None,
            created_at: Utc::now(),
        }
    }

    fn principal_with_claims(claims: &[&str]) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:sub".into(),
            username: "curator".into(),
            email: "curator@example.com".into(),
            claims: claims.iter().map(|s| (*s).to_string()).collect(),
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    fn harness() -> (Router, MockPorts) {
        let metrics = PrometheusBuilder::new().build_recorder().handle();
        let (base, mocks) = build_mock_ctx(metrics);
        let idp = Arc::new(MockIdentityProvider::new());
        let authenticate = Arc::new(AuthenticateUseCase::new(
            idp as Arc<dyn IdentityProvider>,
            mocks.users.clone() as Arc<dyn UserRepository>,
            Vec::new(),
        ));
        let rbac = Arc::new(arc_swap::ArcSwap::from_pointee(RbacEvaluator::new(vec![
            curate_claim_grant(),
        ])));
        let ctx = with_auth(
            &base,
            AuthContext::Enabled {
                authenticate,
                rbac,
                issuer_url: None,
            },
        );
        let router = Router::new()
            .route(
                "/api/v1/admin/curation/quarantine/{artifact_id}/waive",
                post(post_waive),
            )
            .with_state(ctx);
        (router, mocks)
    }

    fn waive_post(artifact_id: Uuid, body: &str, p: Option<CallerPrincipal>) -> Request<Body> {
        let mut req = Request::post(format!(
            "/api/v1/admin/curation/quarantine/{artifact_id}/waive"
        ))
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
        if let Some(p) = p {
            crate::middleware::auth::test_support::inject_principal(&mut req, p);
        }
        req
    }

    fn seed_quarantined(mocks: &MockPorts) -> Uuid {
        let artifact = sample_artifact(QuarantineStatus::Quarantined);
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        let id = artifact.id;
        mocks.artifacts.insert(artifact);
        mocks.repositories.insert(repo);
        id
    }

    /// Happy path: curator caller + valid body + quarantined artifact
    /// → 200 OK and the lifecycle mock records a single
    /// `ArtifactReleased(CuratorWaiver)` transition with the curator
    /// attribution.
    #[tokio::test]
    async fn waive_happy_path_returns_200() {
        let (router, mocks) = harness();
        let artifact_id = seed_quarantined(&mocks);
        let principal = principal_with_claims(&["curate"]);
        let curator_user_id = principal.user_id;
        let body = r#"{"justification":"upstream cleared the CVE"}"#;

        let resp = router
            .oneshot(waive_post(artifact_id, body, Some(principal)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let transitions = mocks.lifecycle.committed_transitions();
        assert_eq!(transitions.len(), 1, "exactly one transition committed");
        let (_saved, batch, _meta) = &transitions[0];
        match &batch.events[0].event {
            hort_domain::events::DomainEvent::ArtifactReleased(e) => {
                assert_eq!(e.released_by, hort_domain::events::ReleaseReason::Curator);
                assert_eq!(e.released_by_user_id, Some(curator_user_id));
                assert_eq!(e.justification.as_deref(), Some("upstream cleared the CVE"));
            }
            other => panic!("expected ArtifactReleased, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn already_released_response_reports_no_new_release() {
        let (router, mocks) = harness();
        let artifact = sample_artifact(QuarantineStatus::Released);
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        let id = artifact.id;
        mocks.artifacts.insert(artifact);
        mocks.repositories.insert(repo);
        let resp = router
            .oneshot(waive_post(
                id,
                r#"{"justification":"already reviewed"}"#,
                Some(principal_with_claims(&["curate"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["outcome"], "already_released");
        assert!(mocks.lifecycle.committed_transitions().is_empty());
    }

    /// Admin caller (no explicit Curate grant) is ALSO accepted by the
    /// curator-or-admin gate. Pins the "either-OR" semantics.
    #[tokio::test]
    async fn waive_admin_caller_also_returns_200() {
        let (router, mocks) = harness();
        let artifact_id = seed_quarantined(&mocks);
        let body = r#"{"justification":"admin override"}"#;

        let resp = router
            .oneshot(waive_post(
                artifact_id,
                body,
                Some(principal_with_claims(&["admin"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Empty justification → 400 BAD REQUEST at the handler boundary;
    /// the use case is never reached (the lifecycle mock records no
    /// commit).
    #[tokio::test]
    async fn waive_empty_justification_returns_400() {
        let (router, mocks) = harness();
        let artifact_id = seed_quarantined(&mocks);
        let body = r#"{"justification":""}"#;
        let resp = router
            .oneshot(waive_post(
                artifact_id,
                body,
                Some(principal_with_claims(&["curate"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(mocks.lifecycle.committed_transitions().is_empty());
    }

    /// Whitespace-only justification → 400 (same UX as empty).
    #[tokio::test]
    async fn waive_whitespace_justification_returns_400() {
        let (router, mocks) = harness();
        let artifact_id = seed_quarantined(&mocks);
        let body = r#"{"justification":"   \n  "}"#;
        let resp = router
            .oneshot(waive_post(
                artifact_id,
                body,
                Some(principal_with_claims(&["curate"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(mocks.lifecycle.committed_transitions().is_empty());
    }

    /// 513-byte justification → 400 (one over the 512 cap).
    #[tokio::test]
    async fn waive_oversize_justification_returns_400() {
        let (router, mocks) = harness();
        let artifact_id = seed_quarantined(&mocks);
        let oversized = "x".repeat(513);
        let body = format!(r#"{{"justification":"{oversized}"}}"#);
        let resp = router
            .oneshot(waive_post(
                artifact_id,
                &body,
                Some(principal_with_claims(&["curate"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(mocks.lifecycle.committed_transitions().is_empty());
    }

    /// Caller carrying neither `curate` nor `admin` claim → 403 via the
    /// `CurateOrAdminPrincipal` extractor short-circuit. Use case is
    /// never reached.
    #[tokio::test]
    async fn waive_unauthorized_returns_403() {
        let (router, mocks) = harness();
        let artifact_id = seed_quarantined(&mocks);
        let body = r#"{"justification":"valid"}"#;
        let resp = router
            .oneshot(waive_post(
                artifact_id,
                body,
                Some(principal_with_claims(&["reader"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&bytes[..], br#"{"error":"insufficient permissions"}"#);
        assert!(mocks.lifecycle.committed_transitions().is_empty());
    }

    /// Bogus artifact_id (no seeded artifact) → 404 NOT FOUND surfaced
    /// from the use case's `find_by_id` miss.
    #[tokio::test]
    async fn waive_unknown_artifact_returns_404() {
        let (router, _mocks) = harness();
        let body = r#"{"justification":"valid"}"#;
        let resp = router
            .oneshot(waive_post(
                Uuid::new_v4(),
                body,
                Some(principal_with_claims(&["curate"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// ADR 0025 — waiving an artifact in a state the authority does not
    /// reach (the source-state guard inside `Artifact::release`, which
    /// admits `Quarantined`, `ScanIndeterminate` and `Rejected`, leaving
    /// `None` and `Released` with nothing to release) is a
    /// caller-reachable state precondition → **409 Conflict** carrying the
    /// real message, NOT an opaque 500. `DomainError::InvalidState` → 409
    /// (see `error.rs`);
    /// the use case classifies it `conflict` for the metric label via
    /// `classify_append_error`. (Plain `Conflict`/409 still also covers
    /// event-store optimistic-concurrency version conflicts; the two are
    /// disambiguated by the response body, not the status code.)
    #[tokio::test]
    async fn waive_non_quarantined_artifact_returns_409_invalid_state() {
        let (router, mocks) = harness();
        // Seed an artifact in `None` — never held, so there is nothing
        // to release and the source-state guard refuses it.
        let artifact = sample_artifact(QuarantineStatus::None);
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        let id = artifact.id;
        mocks.artifacts.insert(artifact);
        mocks.repositories.insert(repo);

        let body = r#"{"justification":"valid"}"#;
        let resp = router
            .oneshot(waive_post(
                id,
                body,
                Some(principal_with_claims(&["curate"])),
            ))
            .await
            .unwrap();
        // ADR 0025: wrong-state → 409 with an actionable message, not 500.
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        let body_str = String::from_utf8_lossy(&bytes);
        assert!(
            body_str.contains("cannot release artifact in state"),
            "409 body should carry the state-precondition message, got: {body_str}"
        );
    }

    /// A waive refused on the rejection axis is a 409 whose body a curator
    /// reads — and so does every other caller holding the waive privilege.
    /// The body names the unwaivable axis in force **and nothing else**:
    /// not the curator id a `Curator` rejection carries, not the rule id a
    /// `CurationRetroactive` one carries, not any rejection's free text,
    /// not the caller's own id or justification. What is pinned is the
    /// absence; the axis being named is the use case's own test.
    #[tokio::test]
    async fn waive_refused_on_an_unwaivable_axis_is_409_carrying_no_payload() {
        use hort_app::use_cases::test_support::{
            dummy_persisted_event, persisted_artifact_rejected,
        };
        use hort_domain::events::{RejectionReason, StreamId};

        let (router, mocks) = harness();
        let artifact = sample_artifact(QuarantineStatus::Rejected);
        let mut repo = sample_repository();
        repo.id = artifact.repository_id;
        let id = artifact.id;
        mocks.artifacts.insert(artifact);
        mocks.repositories.insert(repo);
        let curator_id = Uuid::from_u128(0x0B10_C0FF_EE00);
        let rule_id = Uuid::from_u128(0x0000_0000_00AB_CDEF);
        let stream_id = StreamId::artifact(id);
        mocks.events.set_stream(
            &stream_id,
            vec![
                dummy_persisted_event(&stream_id, id, 0),
                persisted_artifact_rejected(id, RejectionReason::Corruption, 1),
                persisted_artifact_rejected(id, RejectionReason::Curator { curator_id }, 2),
                persisted_artifact_rejected(
                    id,
                    RejectionReason::CurationRetroactive { rule_id },
                    3,
                ),
            ],
        );
        let principal = principal_with_claims(&["curate"]);
        let caller_id = principal.user_id;
        let justification = "compared the digest against the release page";

        let resp = router
            .oneshot(waive_post(
                id,
                &format!(r#"{{"justification":"{justification}"}}"#),
                Some(principal),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains("corruption rejection"),
            "the refusal is the rejection axis's, not some other 409: {body}"
        );
        let mut leaks = vec![justification.to_string(), "seeded rejection".to_string()];
        for payload in [curator_id, rule_id, caller_id] {
            leaks.push(payload.to_string());
            leaks.push(payload.simple().to_string());
        }
        for leaked in &leaks {
            assert!(
                !body.contains(leaked.as_str()),
                "the 409 body carries {leaked:?}: {body}"
            );
        }
        assert!(mocks.lifecycle.committed_transitions().is_empty());
    }

    /// A held artifact whose stream is already past the event cap cannot
    /// be waived — the rejections in force cannot be read off a truncated
    /// prefix — and the curator is told so: **409 naming the cap**, the
    /// answer the bulk route gives the same row as `stream_full`, not an
    /// opaque 500 `internal error` with the reason only in the server log.
    #[tokio::test]
    async fn waive_of_a_stream_past_the_cap_is_409_naming_the_cap() {
        use hort_app::use_cases::test_support::dummy_persisted_event;
        use hort_domain::events::StreamId;

        let (router, mocks) = harness();
        let artifact_id = seed_quarantined(&mocks);
        let stream_id = StreamId::artifact(artifact_id);
        // The event cap, which `hort-app` keeps private.
        let cap: u64 = 1000;
        mocks.events.set_stream(
            &stream_id,
            (0..=cap)
                .map(|p| dummy_persisted_event(&stream_id, artifact_id, p))
                .collect(),
        );

        let resp = router
            .oneshot(waive_post(
                artifact_id,
                r#"{"justification":"reviewed"}"#,
                Some(principal_with_claims(&["curate"])),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(
            body.contains(&format!("{cap}-event cap")),
            "the body names the refusal, not `internal error`: {body}"
        );
        assert!(mocks.lifecycle.committed_transitions().is_empty());
    }

    /// Event-store optimistic-concurrency conflict → 409 CONFLICT.
    /// The mock event store has no real conflict mechanism, so we
    /// drive an `EventStore` error via the lifecycle mock to assert
    /// the wire shape.
    ///
    /// The default `MockArtifactLifecycle::commit_transition_with_score`
    /// returns `Ok(())`; to drive a 5xx path here would require a
    /// custom failing port. This test pins the wire-shape mapping for
    /// `DomainError::Conflict` directly via the `ApiError` path — the
    /// inline route handler can't synthesise the conflict otherwise.
    ///
    /// We rely on the `error.rs::tests::conflict_is_409` unit test as
    /// the canonical wire-shape pin for `DomainError::Conflict` → 409;
    /// reproducing it here would duplicate that coverage without
    /// adding handler-specific value. Re-route this assertion to the
    /// `ApiError::into_response` boundary, not the handler body.
    #[tokio::test]
    async fn waive_conflict_wire_shape_is_pinned_by_apierror_unit_tests() {
        // Pin: when a use case surfaces `Err(AppError::Domain(
        // DomainError::Conflict(_)))` from inside the handler, the
        // `ApiError::into_response` map yields 409. The handler body
        // does not transform the error shape (it propagates `?`).
        let api_err = ApiError(AppError::Domain(DomainError::Conflict(
            "stream version mismatch".into(),
        )));
        let resp = api_err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    /// Repository (infrastructure) failure surfaces as 500.
    #[tokio::test]
    async fn waive_repository_error_wire_shape_is_500() {
        let api_err = ApiError(AppError::Repository("db down".into()));
        let resp = api_err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
