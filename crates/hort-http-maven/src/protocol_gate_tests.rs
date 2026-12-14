//! A Maven route answers for a repository of another registered protocol
//! exactly as it answers for a repository that does not exist
//! (`hort_http_core::test_support::protocol_gate`).
//!
//! The foreign repository is not empty: it holds a released artifact at
//! the exact path a Maven download computes. A route that resolved the
//! repository and did not refuse it answers with those bytes rather than
//! a miss, which an empty repository could not show.

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use axum::Router;

use hort_app::use_cases::test_support::sample_artifact;
use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::serving::ServedFormats;
use hort_http_core::context::AppContext;
use hort_http_core::test_support::protocol_gate::{
    assert_route_indistinguishable, observe_own, world, Caller, Probe, World, PROBE_KEY,
};

use crate::{maven_routes, UPSTREAM_PROXY_FORMAT};

const JAR: &str = "com/acme/leftpad/1.0.0/leftpad-1.0.0.jar";
const BYTES: &[u8] = b"another protocol's bytes";

/// Every registered format Maven's handler does not speak: each other
/// protocol's own key and one alias of another protocol.
fn foreign() -> [RepositoryFormat; 5] {
    [
        RepositoryFormat::Pypi,
        RepositoryFormat::Npm,
        RepositoryFormat::Cargo,
        RepositoryFormat::Oci,
        RepositoryFormat::Poetry,
    ]
}

fn router(ctx: Arc<AppContext>) -> Router {
    Router::new()
        .nest(
            "/maven",
            maven_routes(&ctx.upstream_proxy, &ctx.served_formats),
        )
        .with_state(ctx)
}

/// Seed a released artifact at the path a Maven download computes.
fn seed_hit(world: &World) {
    let repo = world
        .repo
        .as_ref()
        .expect("the wrong-protocol world has a repository");
    let mut artifact = sample_artifact(QuarantineStatus::Released);
    artifact.repository_id = repo.id;
    artifact.name = "com.acme:leftpad".into();
    artifact.name_as_published = "com.acme:leftpad".into();
    artifact.version = Some("1.0.0".into());
    artifact.path = JAR.into();
    world.mocks.artifacts.insert(artifact.clone());
    world
        .mocks
        .storage
        .insert_content(artifact.sha256_checksum, BYTES.to_vec());
}

fn get(uri: String) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// The download over a repository of Maven's own format serves the seed,
/// so the comparisons below are made against a route that reads it.
#[tokio::test]
async fn the_seed_is_a_hit_where_maven_serves_the_repository() {
    for format in [RepositoryFormat::Maven, RepositoryFormat::Gradle] {
        let own = Probe {
            format,
            public: true,
        };
        let file = || get(format!("/maven/{PROBE_KEY}/{JAR}"));
        let hit = observe_own(own, Caller::Anonymous, seed_hit, router, file).await;
        assert_eq!(hit.body, "another protocol's bytes", "{hit:?}");
    }
}

/// Every Maven route, in every case its answer can turn on: an anonymous
/// and a granted caller, a public and a private repository, with and
/// without the released artifact the reads look for — and the deploy.
#[tokio::test]
async fn every_route_answers_another_protocols_repository_as_a_missing_one() {
    let routes: [(&str, &dyn Fn() -> Request<Body>); 4] = [
        ("GET file", &|| get(format!("/maven/{PROBE_KEY}/{JAR}"))),
        ("HEAD file", &|| {
            Request::head(format!("/maven/{PROBE_KEY}/{JAR}"))
                .body(Body::empty())
                .unwrap()
        }),
        ("GET metadata", &|| {
            get(format!(
                "/maven/{PROBE_KEY}/com/acme/leftpad/maven-metadata.xml"
            ))
        }),
        ("PUT deploy", &|| {
            Request::put(format!(
                "/maven/{PROBE_KEY}/com/acme/leftpad/1.0.1/leftpad-1.0.1.jar"
            ))
            .body(Body::from(BYTES))
            .unwrap()
        }),
    ];
    let callers = [Caller::Anonymous, Caller::Granted];
    let mut compared = 0;
    for (label, req) in routes {
        compared += assert_route_indistinguishable(
            label,
            RepositoryFormat::Maven,
            &foreign(),
            &callers,
            &seed_hit,
            &router,
            req,
        )
        .await;
    }
    assert_eq!(
        compared,
        routes.len() * callers.len() * 2 * 2 * foreign().len()
    );
}

/// The served set Maven's routes resolve through, as the handler registry
/// derives it.
fn derived() -> ServedFormats {
    ServedFormats::derive(
        &hort_formats::compiled_in_format_handlers(),
        &UPSTREAM_PROXY_FORMAT,
    )
}

/// The mock context serves Maven exactly what the registry derives, so the
/// comparisons above run against the production set.
#[tokio::test]
async fn the_harness_serves_what_the_registry_derives() {
    let world = world(None);
    assert_eq!(
        world
            .ctx
            .served_formats
            .for_protocol(&UPSTREAM_PROXY_FORMAT),
        &derived()
    );
}
