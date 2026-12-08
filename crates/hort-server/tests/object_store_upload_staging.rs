//! A single-server OCI upload exercises the object-store staging adapter.
//! This does not prove a replica handoff; the two requests use one router.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use hort_adapters_storage::ObjectStoreStatefulUploadStaging;
use hort_app::use_cases::test_support::sample_repository;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::error::DomainError;
use hort_domain::ports::stateful_upload_staging::StatefulUploadStagingPort;
use hort_http_core::test_support::build_mock_ctx;
use hort_http_oci::staging_owner::OCI_STAGING_OWNER;
use hort_http_oci::upload_session::session_key;
use metrics_exporter_prometheus::PrometheusBuilder;
use object_store::memory::InMemory;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

fn principal() -> CallerPrincipal {
    CallerPrincipal {
        user_id: Uuid::from_u128(0xC0FFEE),
        external_id: "test:sub".into(),
        username: "alice".into(),
        email: "alice@example.com".into(),
        claims: Vec::new(),
        token_kind: None,
        issued_at: Utc::now(),
        token_cap: None,
    }
}

fn authenticated(mut request: Request<Body>) -> Request<Body> {
    hort_http_core::middleware::auth::test_support::inject_principal(&mut request, principal());
    request
}

fn digest_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn setup() -> (Arc<hort_http_core::context::AppContext>, Uuid) {
    let handle = PrometheusBuilder::new().build_recorder().handle();
    let (mut ctx, mocks) = build_mock_ctx(handle);
    let staging: Arc<dyn StatefulUploadStagingPort> = Arc::new(
        ObjectStoreStatefulUploadStaging::new(Arc::new(InMemory::new())),
    );
    Arc::get_mut(&mut ctx)
        .expect("unshared context")
        .stateful_upload_staging = staging;
    let mut repo = sample_repository();
    repo.key = "myrepo".into();
    repo.format = RepositoryFormat::Oci;
    let repo_id = repo.id;
    mocks.repositories.insert(repo);
    (ctx, repo_id)
}

async fn start_upload(router: &axum::Router) -> Uuid {
    let response = router
        .clone()
        .oneshot(authenticated(
            Request::post("/v2/myrepo/library/nginx/blobs/uploads/")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    response.headers()["Docker-Upload-UUID"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn single_server_post_patch_put_uses_object_store_staging() {
    let (ctx, _) = setup();
    let router = hort_http_oci::uploads::router().with_state(ctx.clone());
    let id = start_upload(&router).await;
    let bytes = b"chunk-bytes";
    let patch = router
        .clone()
        .oneshot(authenticated(
            Request::patch(format!("/v2/myrepo/library/nginx/blobs/uploads/{id}"))
                .header("Content-Range", "bytes 0-10")
                .header("Content-Length", bytes.len().to_string())
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(patch.status(), StatusCode::ACCEPTED);

    let digest = digest_hex(bytes);
    let put = router
        .oneshot(authenticated(
            Request::put(format!(
                "/v2/myrepo/library/nginx/blobs/uploads/{id}?digest=sha256:{digest}"
            ))
            .body(Body::empty())
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(put.status(), StatusCode::CREATED);
    assert!(matches!(
        ctx.stateful_upload_staging
            .stream_read(OCI_STAGING_OWNER, id)
            .await,
        Err(DomainError::NotFound { .. })
    ));
}

#[tokio::test]
async fn late_first_write_cannot_finalize_without_session_record() {
    let (ctx, _) = setup();
    let router = hort_http_oci::uploads::router().with_state(ctx.clone());
    let id = start_upload(&router).await;
    ctx.ephemeral_durable
        .delete(&session_key("oci", id))
        .await
        .unwrap();
    ctx.stateful_upload_staging
        .append_at(
            OCI_STAGING_OWNER,
            id,
            0,
            1,
            Box::new(std::io::Cursor::new(b"x".to_vec())),
        )
        .await
        .unwrap();

    let digest = digest_hex(b"x");
    let response = router
        .oneshot(authenticated(
            Request::put(format!(
                "/v2/myrepo/library/nginx/blobs/uploads/{id}?digest=sha256:{digest}"
            ))
            .body(Body::empty())
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(ctx
        .stateful_upload_staging
        .stream_read(OCI_STAGING_OWNER, id)
        .await
        .is_ok());
}
