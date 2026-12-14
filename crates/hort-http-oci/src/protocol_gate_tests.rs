//! An OCI route answers for a repository of another registered protocol
//! exactly as it answers for a repository that does not exist
//! (`hort_http_core::test_support::protocol_gate`).
//!
//! The foreign repository is not empty: it holds a released blob at the
//! exact path OCI's blob pull computes. A route that resolved the
//! repository and did not refuse it answers with those bytes, or with the
//! blob's length and digest on `HEAD`, rather than a miss, which an empty
//! repository could not show.

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use axum::Router;
use sha2::Digest;

use hort_app::use_cases::test_support::sample_artifact;
use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::serving::ServedFormats;
use hort_domain::types::ContentHash;
use hort_http_core::context::AppContext;
use hort_http_core::test_support::protocol_gate::{
    assert_indistinguishable, assert_route_indistinguishable, observe, observe_own, world, Caller,
    Probe, World, PROBE_KEY,
};

use crate::coords::oci_blob_path;
use crate::oci_routes;

const NAME: &str = "library/leftpad";
const BYTES: &[u8] = b"another protocol's bytes";

fn digest() -> ContentHash {
    hex::encode(sha2::Sha256::digest(BYTES))
        .parse()
        .expect("a sha256 hex digest")
}

/// Every registered format OCI's handler does not speak: each other
/// protocol's own key and one alias of another protocol.
fn foreign() -> [RepositoryFormat; 5] {
    [
        RepositoryFormat::Pypi,
        RepositoryFormat::Npm,
        RepositoryFormat::Cargo,
        RepositoryFormat::Maven,
        RepositoryFormat::Pnpm,
    ]
}

/// The production route tree, bearer middleware included, under the
/// production auth mode: authentication enabled, so an anonymous caller is
/// challenged where a token would be required.
///
/// Takes the context by value because the harness hands every route
/// builder the world's context that way; this one derives its own from it.
#[allow(clippy::needless_pass_by_value)]
fn router(ctx: Arc<AppContext>) -> Router {
    use hort_app::use_cases::authenticate_use_case::AuthenticateUseCase;
    use hort_app::use_cases::test_support::{MockIdentityProvider, MockUserRepository};

    let authenticate = Arc::new(AuthenticateUseCase::new(
        Arc::new(MockIdentityProvider::new()),
        Arc::new(MockUserRepository::new()),
        Vec::new(),
    ));
    let rbac = Arc::new(arc_swap::ArcSwap::from_pointee(
        hort_app::rbac::RbacEvaluator::new(Vec::new()),
    ));
    let ctx = hort_http_core::test_support::with_auth(
        &ctx,
        hort_http_core::context::AuthContext::Enabled {
            authenticate,
            rbac,
            issuer_url: None,
        },
    );
    Router::new().merge(oci_routes(ctx.clone())).with_state(ctx)
}

/// Seed a released blob at the path OCI's blob pull computes.
fn seed_hit(world: &World) {
    let repo = world
        .repo
        .as_ref()
        .expect("the wrong-protocol world has a repository");
    let hash = digest();
    let mut artifact = sample_artifact(QuarantineStatus::Released);
    artifact.repository_id = repo.id;
    artifact.path = oci_blob_path(NAME, &hash);
    artifact.sha256_checksum = hash.clone();
    artifact.size_bytes = BYTES.len() as i64;
    world.mocks.artifacts.insert(artifact);
    world.mocks.storage.insert_content(hash, BYTES.to_vec());
}

fn blob_uri() -> String {
    format!("/v2/{PROBE_KEY}/{NAME}/blobs/sha256:{}", digest())
}

fn own() -> Probe {
    Probe {
        format: RepositoryFormat::Oci,
        public: true,
    }
}

/// **Red before green.** The blob `GET` over a repository of another
/// protocol served the released blob stored at the path OCI computes.
#[tokio::test]
async fn the_blob_get_serves_no_bytes_from_another_protocols_repository() {
    let get = || Request::get(blob_uri()).body(Body::empty()).unwrap();
    let hit = observe_own(own(), Caller::Anonymous, seed_hit, router, get).await;
    assert_eq!(
        hit.body, "another protocol's bytes",
        "the seed is a hit: {hit:?}"
    );
    for format in foreign() {
        let probe = Probe {
            format,
            public: true,
        };
        let seen =
            assert_indistinguishable("GET blob", probe, Caller::Anonymous, seed_hit, router, get)
                .await;
        assert!(
            !seen.wrong.body.contains("another protocol"),
            "{:?}",
            seen.wrong
        );
    }
}

/// **Red before green.** The blob `HEAD` over a repository of another
/// protocol answered `200` with the stored blob's length and digest.
#[tokio::test]
async fn the_blob_head_describes_no_blob_of_another_protocols_repository() {
    let head = || Request::head(blob_uri()).body(Body::empty()).unwrap();
    let hit = observe_own(own(), Caller::Anonymous, seed_hit, router, head).await;
    assert_eq!(
        hit.status,
        axum::http::StatusCode::OK,
        "the seed is a hit: {hit:?}"
    );
    for format in foreign() {
        let probe = Probe {
            format,
            public: true,
        };
        let seen = assert_indistinguishable(
            "HEAD blob",
            probe,
            Caller::Anonymous,
            seed_hit,
            router,
            head,
        )
        .await;
        assert_ne!(
            seen.wrong.status,
            axum::http::StatusCode::OK,
            "{:?}",
            seen.wrong
        );
    }
}

/// The mock context serves this protocol exactly what the handler registry
/// derives, so every comparison in this module runs against the production
/// set.
#[tokio::test]
async fn the_harness_serves_what_the_registry_derives() {
    let protocol = RepositoryFormat::Oci;
    let derived = ServedFormats::derive(&hort_formats::compiled_in_format_handlers(), &protocol);
    assert_eq!(
        world(None).ctx.served_formats.for_protocol(&protocol),
        &derived
    );
}

/// The dispatchers the production tree mounts, without the bearer
/// middleware. That middleware derives the principal from the request's
/// own token and overwrites one a test injects, so a granted caller is
/// observed here, where the dispatchers read the principal the harness
/// injects exactly as they read the one the middleware would.
fn dispatch_router(ctx: Arc<AppContext>) -> Router {
    use axum::routing::get;
    Router::new()
        .route(
            "/v2/{repo_key}/_catalog",
            get(crate::catalog::get_repo_catalog),
        )
        .route(
            "/v2/{repo_key}/{*tail}",
            get(crate::get_pull)
                .head(crate::head_pull)
                .delete(crate::delete_dispatch)
                .post(crate::uploads::post_upload_dispatch)
                .patch(crate::uploads::patch_upload_dispatch)
                .put(crate::put_dispatch),
        )
        .layer(axum::Extension(crate::config::OciHttpConfig::default()))
        .with_state(ctx)
}

fn manifest() -> Vec<u8> {
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{}", digest()),
            "size": BYTES.len(),
        },
        "layers": [],
    })
    .to_string()
    .into_bytes()
}

/// Every OCI route, in every case its answer can turn on: an anonymous and
/// a granted caller, a public and a private repository, with and without
/// the released blob the reads look for — and every write and delete.
#[tokio::test]
async fn every_route_answers_another_protocols_repository_as_a_missing_one() {
    let base = format!("/v2/{PROBE_KEY}/{NAME}");
    let hex = digest();
    let routes: [(&str, &dyn Fn() -> Request<Body>); 13] = [
        ("GET blob", &|| get(blob_uri())),
        ("HEAD blob", &|| {
            Request::head(blob_uri()).body(Body::empty()).unwrap()
        }),
        ("GET manifest", &|| get(format!("{base}/manifests/latest"))),
        ("GET tags", &|| get(format!("{base}/tags/list"))),
        ("GET referrers", &|| {
            get(format!("{base}/referrers/sha256:{hex}"))
        }),
        ("GET catalog", &|| get(format!("/v2/{PROBE_KEY}/_catalog"))),
        ("PUT manifest", &|| {
            Request::put(format!("{base}/manifests/latest"))
                .header("content-type", "application/vnd.oci.image.manifest.v1+json")
                .body(Body::from(manifest()))
                .unwrap()
        }),
        ("DELETE manifest", &|| {
            Request::delete(format!("{base}/manifests/sha256:{hex}"))
                .body(Body::empty())
                .unwrap()
        }),
        ("DELETE blob", &|| {
            Request::delete(blob_uri()).body(Body::empty()).unwrap()
        }),
        ("POST upload", &|| {
            Request::post(format!("{base}/blobs/uploads/"))
                .body(Body::empty())
                .unwrap()
        }),
        ("POST monolithic upload", &|| {
            Request::post(format!("{base}/blobs/uploads/?digest=sha256:{hex}"))
                .header("content-type", "application/octet-stream")
                .body(Body::from(BYTES))
                .unwrap()
        }),
        ("PATCH upload", &|| {
            Request::patch(format!(
                "{base}/blobs/uploads/00000000-0000-0000-0000-000000000000"
            ))
            .body(Body::from(BYTES))
            .unwrap()
        }),
        ("DELETE upload", &|| {
            Request::delete(format!(
                "{base}/blobs/uploads/00000000-0000-0000-0000-000000000000"
            ))
            .body(Body::empty())
            .unwrap()
        }),
    ];
    let mut compared = 0;
    for (label, req) in routes {
        compared += assert_route_indistinguishable(
            label,
            RepositoryFormat::Oci,
            &foreign(),
            &[Caller::Anonymous],
            &seed_hit,
            &router,
            req,
        )
        .await;
        compared += assert_route_indistinguishable(
            label,
            RepositoryFormat::Oci,
            &foreign(),
            &[Caller::Granted],
            &seed_hit,
            &dispatch_router,
            req,
        )
        .await;
    }
    assert_eq!(compared, routes.len() * 2 * 2 * 2 * foreign().len());
}

/// The missing-key answer the comparisons above match is the protocol's
/// own: an anonymous read is challenged for credentials, and an
/// authenticated one is told the name is unknown.
#[tokio::test]
async fn a_missing_key_answers_as_the_distribution_spec_requires() {
    let anonymous = observe(router(world(None).ctx), get(blob_uri()), Caller::Anonymous).await;
    assert_eq!(
        anonymous.status,
        axum::http::StatusCode::UNAUTHORIZED,
        "{anonymous:?}"
    );
    assert!(
        anonymous
            .headers
            .iter()
            .any(|(name, _)| name == "www-authenticate"),
        "{anonymous:?}"
    );
    let granted = observe(
        dispatch_router(world(None).ctx),
        get(blob_uri()),
        Caller::Granted,
    )
    .await;
    assert_eq!(
        granted.status,
        axum::http::StatusCode::NOT_FOUND,
        "{granted:?}"
    );
    assert!(granted.body.contains("NAME_UNKNOWN"), "{granted:?}");
}

fn get(uri: String) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}
