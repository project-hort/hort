//! What the discovery and self-service prefetch endpoints answer for every
//! key of the compiled-in handler registry, end to end.
//!
//! Each request runs through the real `DiscoveryUseCase` /
//! `SelfServicePrefetchUseCase` and the real `UpstreamMetadataAdapter`, all
//! three built over the one compiled-in handler registry exactly as the
//! composition root builds them, against the in-memory upstream proxy.
//! Nothing is sampled: every registry key is stated with its answer, and a
//! guard asserts the statement covers exactly the registry, so a handler
//! added or an alias declared fails here until its answer is written down.
//!
//! A format takes part when its handler declares version discovery. One
//! that does not is refused with `400` before either half of the listing is
//! read — the upstream half because there is no version list to fetch, the
//! held half because such a format's artifacts are not stored under a
//! version — and the refusal names the request its own protocol answers.

use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use metrics_exporter_prometheus::PrometheusBuilder;
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

use hort_app::ports::upstream_metadata::UpstreamMetadataPort;
use hort_app::rbac::RbacEvaluator;
use hort_app::use_cases::discovery_use_case::DiscoveryUseCase;
use hort_app::use_cases::self_service_prefetch_use_case::SelfServicePrefetchUseCase;
use hort_domain::entities::api_token::TokenKind;
use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::managed_by::ManagedBy;
use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
use hort_domain::entities::repository::{Repository, RepositoryFormat};
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMapping, RepositoryUpstreamMappingRepository, UpstreamAuth,
};
use hort_formats_upstream::UpstreamMetadataAdapter;
use hort_http_core::context::AppContext;
use hort_http_core::middleware::auth::test_support as auth_test;
use hort_http_core::test_support::{build_mock_ctx, with_discovery_use_cases, MockPorts};

/// Which upstream document a participating format's versions are read
/// from — the protocol whose wire shape the seeded document has.
#[derive(Debug, Clone, Copy)]
enum Document {
    Packument,
    SimpleIndex,
    SparseIndex,
    MavenMetadata,
}

/// What a registry key is answered with.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// Lists its versions, read from this document.
    Lists(Document),
    /// Refused; the message points at its own protocol's listing.
    Refused,
}

/// Every key of the compiled-in registry, the format it parses as, and the
/// answer both endpoints give. Aliases are stated, not inferred.
const ANSWERS: [(&str, RepositoryFormat, Answer); 9] = [
    (
        "npm",
        RepositoryFormat::Npm,
        Answer::Lists(Document::Packument),
    ),
    (
        "yarn",
        RepositoryFormat::Yarn,
        Answer::Lists(Document::Packument),
    ),
    (
        "pnpm",
        RepositoryFormat::Pnpm,
        Answer::Lists(Document::Packument),
    ),
    (
        "pypi",
        RepositoryFormat::Pypi,
        Answer::Lists(Document::SimpleIndex),
    ),
    (
        "poetry",
        RepositoryFormat::Poetry,
        Answer::Lists(Document::SimpleIndex),
    ),
    (
        "cargo",
        RepositoryFormat::Cargo,
        Answer::Lists(Document::SparseIndex),
    ),
    (
        "maven",
        RepositoryFormat::Maven,
        Answer::Lists(Document::MavenMetadata),
    ),
    (
        "gradle",
        RepositoryFormat::Gradle,
        Answer::Lists(Document::MavenMetadata),
    ),
    ("oci", RepositoryFormat::Oci, Answer::Refused),
];

/// The version the repository already holds, released.
const HELD: &str = "0.9.0";
/// The version only the upstream lists.
const UPSTREAM_ONLY: &str = "1.0.0";

#[test]
fn the_stated_answers_cover_exactly_the_compiled_in_registry() {
    let mut registry: Vec<String> = hort_formats::compiled_in_format_handlers()
        .into_keys()
        .collect();
    registry.sort();
    let mut stated: Vec<String> = ANSWERS
        .iter()
        .map(|(key, format, _)| {
            assert_eq!(
                format.to_string(),
                *key,
                "a stated key parses as its own format"
            );
            (*key).to_string()
        })
        .collect();
    stated.sort();
    assert_eq!(registry, stated);
}

fn package_for(answer: Answer) -> &'static str {
    match answer {
        Answer::Lists(Document::Packument) => "left-pad",
        Answer::Lists(Document::SimpleIndex) => "requests",
        Answer::Lists(Document::SparseIndex) => "serde",
        Answer::Lists(Document::MavenMetadata) => "com.example:lib",
        Answer::Refused => "library/alpine",
    }
}

/// Seed the upstream with the document `document` reads, listing both
/// versions, at the path its protocol fetches it from.
fn seed_upstream(mocks: &MockPorts, document: Document, package: &str) {
    let (path, body) = match document {
        Document::Packument => (
            format!("/{package}"),
            serde_json::json!({ "name": package, "versions": { HELD: {}, UPSTREAM_ONLY: {} } })
                .to_string(),
        ),
        Document::SimpleIndex => (
            format!("/simple/{package}/"),
            [HELD, UPSTREAM_ONLY]
                .iter()
                .map(|v| {
                    let file = format!("{package}-{v}.tar.gz");
                    format!(r#"<a href="https://files.example/{file}#sha256=aa">{file}</a>"#)
                })
                .collect(),
        ),
        Document::SparseIndex => (
            format!("/{}", hort_formats::cargo::index_path_for(package)),
            format!("{{\"vers\":\"{HELD}\"}}\n{{\"vers\":\"{UPSTREAM_ONLY}\"}}\n"),
        ),
        Document::MavenMetadata => (
            hort_formats::maven::MavenFormatHandler
                .version_discovery()
                .expect("maven declares version discovery")
                .upstream_metadata_path(package)
                .expect("a well-formed groupId:artifactId"),
            format!(
                "<metadata><versioning><versions><version>{HELD}</version>\
                 <version>{UPSTREAM_ONLY}</version></versions></versioning></metadata>"
            ),
        ),
    };
    mocks
        .upstream_proxy
        .insert_metadata("", &path, body.into_bytes());
}

fn mapping(repository_id: Uuid) -> RepositoryUpstreamMapping {
    let now = Utc::now();
    RepositoryUpstreamMapping {
        id: Uuid::new_v4(),
        repository_id,
        path_prefix: String::new(),
        upstream_url: "https://upstream.example".into(),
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
    }
}

fn caller() -> CallerPrincipal {
    CallerPrincipal {
        user_id: Uuid::new_v4(),
        external_id: "test:sub".into(),
        username: "alice".into(),
        email: "alice@example.com".into(),
        claims: vec!["dev".into()],
        token_kind: Some(TokenKind::CliSession),
        issued_at: Utc::now(),
        token_cap: None,
    }
}

fn grants(repository_id: Uuid) -> RbacEvaluator {
    let grant = |permission| PermissionGrant {
        id: Uuid::new_v4(),
        subject: GrantSubject::Claims(vec!["dev".into()]),
        repository_id: Some(repository_id),
        permission,
        created_at: Utc::now(),
        managed_by: ManagedBy::Local,
        managed_by_digest: None,
    };
    RbacEvaluator::new(vec![grant(Permission::Read), grant(Permission::Prefetch)])
}

/// A repository of `format`, holding `HELD` released, optionally proxying
/// the upstream; and a router over the discovery routes whose use cases
/// and upstream-metadata adapter share one compiled-in registry.
async fn harness(format: RepositoryFormat, proxied: bool) -> (axum::Router, MockPorts, String) {
    let (base, mocks) = build_mock_ctx(PrometheusBuilder::new().build_recorder().handle());
    let mut repository: Repository = hort_app::use_cases::test_support::sample_repository();
    repository.format = format.clone();
    repository.is_public = false;
    repository.prefetch_policy.enabled = true;
    let key = repository.key.clone();
    let id = repository.id;
    mocks.repositories.insert(repository);
    let package = package_for(answer_of(&format));
    mocks.artifacts.seed_package_version_status(
        id,
        package,
        vec![(HELD.into(), QuarantineStatus::Released)],
    );
    if proxied {
        let mapping = mapping(id);
        mocks.upstream_resolver.insert(mapping.clone());
        mocks
            .repository_upstream_mappings
            .upsert(mapping)
            .await
            .unwrap();
    }

    let handlers = hort_formats::compiled_in_format_handlers();
    let upstream_metadata: Arc<dyn UpstreamMetadataPort> = Arc::new(UpstreamMetadataAdapter::new(
        base.upstream_resolver.clone(),
        base.ephemeral_evictable.clone(),
        base.upstream_proxy.clone(),
        base.pull_dedup.clone(),
        handlers.clone(),
    ));
    let rbac = Arc::new(ArcSwap::from_pointee(grants(id)));
    let discovery = Arc::new(DiscoveryUseCase::new(
        mocks.repositories.clone(),
        mocks.artifacts.clone(),
        mocks.repository_upstream_mappings.clone(),
        upstream_metadata.clone(),
        rbac.clone(),
        mocks.policy_projections.clone(),
        handlers.clone(),
    ));
    let self_service = Arc::new(SelfServicePrefetchUseCase::new(
        mocks.repositories.clone(),
        mocks.artifacts.clone(),
        mocks.repository_upstream_mappings.clone(),
        upstream_metadata,
        mocks.jobs.clone(),
        rbac,
        base.virtual_resolution_use_case.clone(),
        handlers,
    ));
    let ctx: Arc<AppContext> = with_discovery_use_cases(&base, discovery, self_service);
    let router = axum::Router::new()
        .nest("/api/v1", hort_http_discovery::routes())
        .with_state(ctx);
    (router, mocks, key)
}

fn answer_of(format: &RepositoryFormat) -> Answer {
    ANSWERS
        .iter()
        .find(|(_, stated, _)| stated == format)
        .map(|(_, _, answer)| *answer)
        .expect("every format under test is stated")
}

async fn list_versions(router: axum::Router, key: &str, package: &str) -> (StatusCode, Value) {
    let encoded = package.replace('/', "%2F");
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v1/repositories/{key}/discovery/versions/{encoded}"
        ))
        .body(Body::empty())
        .unwrap();
    auth_test::inject_optional_principal_some(&mut request, caller());
    read(router.oneshot(request).await.unwrap()).await
}

async fn prefetch_latest(router: axum::Router, key: &str, package: &str) -> (StatusCode, Value) {
    let body = serde_json::json!({ "items": [ { "package": package } ] });
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/repositories/{key}/prefetch"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    auth_test::inject_principal(&mut request, caller());
    read(router.oneshot(request).await.unwrap()).await
}

async fn read(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// The refusal names the repository and its format, and the request its
/// own protocol answers.
fn assert_refused(status: StatusCode, body: &Value, key: &str, package: &str, mocks: &MockPorts) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["error"],
        format!(
            "validation: repository {key} is format oci, which does not list versions through \
             discovery or self-service prefetch; ask its own protocol instead: \
             GET /v2/{key}/{package}/tags/list"
        )
        .as_str(),
        "{body}"
    );
    assert_eq!(
        mocks.upstream_proxy.metadata_calls(),
        0,
        "no upstream document was read"
    );
}

#[tokio::test]
async fn discovery_answers_every_registry_key_as_stated() {
    for (key_format, format, answer) in ANSWERS {
        let package = package_for(answer);
        let (router, mocks, key) = harness(format, true).await;
        if let Answer::Lists(document) = answer {
            seed_upstream(&mocks, document, package);
        }
        let (status, body) = list_versions(router, &key, package).await;
        match answer {
            Answer::Lists(_) => {
                assert_eq!(status, StatusCode::OK, "{key_format}: {body}");
                assert_eq!(body["format"], key_format, "{key_format}: {body}");
                let mut listed: Vec<(String, String)> = body["versions"]
                    .as_array()
                    .expect("a versions array")
                    .iter()
                    .map(|v| {
                        let version = v["version"].as_str().unwrap().to_owned();
                        let kind = v["status"]["kind"].as_str().unwrap().to_owned();
                        (version, kind)
                    })
                    .collect();
                listed.sort();
                assert_eq!(
                    listed,
                    [
                        (HELD.into(), "released".into()),
                        (UPSTREAM_ONLY.into(), "unknown".into())
                    ],
                    "{key_format}: the held version and the upstream-only one"
                );
            }
            Answer::Refused => assert_refused(status, &body, &key, package, &mocks),
        }
    }
}

/// A repository that proxies nothing used to answer an empty `200` for a
/// format without version discovery: there was no upstream half to read,
/// and the held half is empty for it. It is refused like a proxied one.
#[tokio::test]
async fn discovery_refuses_a_format_without_version_discovery_whether_or_not_it_proxies() {
    for (_, format, answer) in ANSWERS {
        let Answer::Refused = answer else { continue };
        let package = package_for(answer);
        let (router, mocks, key) = harness(format, false).await;
        let (status, body) = list_versions(router, &key, package).await;
        assert_refused(status, &body, &key, package, &mocks);
    }
}

#[tokio::test]
async fn self_service_prefetch_answers_every_registry_key_as_stated() {
    for (key_format, format, answer) in ANSWERS {
        let package = package_for(answer);
        let (router, mocks, key) = harness(format, true).await;
        if let Answer::Lists(document) = answer {
            seed_upstream(&mocks, document, package);
        }
        let (status, body) = prefetch_latest(router, &key, package).await;
        match answer {
            Answer::Lists(_) => {
                assert_eq!(status, StatusCode::OK, "{key_format}: {body}");
                assert_eq!(
                    body["enqueued_job_ids"].as_array().map(Vec::len),
                    Some(1),
                    "{key_format}: the latest upstream version is enqueued: {body}"
                );
                assert_eq!(
                    body["failed"].as_array().map(Vec::len),
                    Some(0),
                    "{key_format}"
                );
                let enqueued = mocks.jobs.enqueue_calls();
                assert_eq!(
                    enqueued[0].1["version"].as_str(),
                    Some(UPSTREAM_ONLY),
                    "{key_format}: ordered by its handler's comparator"
                );
            }
            Answer::Refused => {
                assert_refused(status, &body, &key, "<name>", &mocks);
                assert!(mocks.jobs.enqueue_calls().is_empty(), "nothing is enqueued");
            }
        }
    }
}
