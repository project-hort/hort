//! A cargo route answers for a repository of another registered protocol
//! exactly as it answers for a repository that does not exist
//! (`hort_http_core::test_support::protocol_gate`).
//!
//! The foreign repository is not empty: it holds a released artifact at
//! the exact path cargo's download computes, under a name cargo's sparse
//! index lists. A route that resolved the repository and did not refuse it
//! answers with bytes, an index line or a `config.json` rather than a miss,
//! which an empty repository could not show.

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use axum::Router;

use hort_app::use_cases::test_support::sample_artifact;
use hort_domain::entities::artifact::QuarantineStatus;
use hort_domain::entities::repository::RepositoryFormat;
use hort_domain::ports::format_handler::FormatHandler;
use hort_domain::serving::ServedFormats;
use hort_formats::cargo::CargoFormatHandler;
use hort_http_core::context::AppContext;
use hort_http_core::test_support::protocol_gate::{
    assert_indistinguishable, assert_route_indistinguishable, observe_own, world, Caller, Probe,
    World, PROBE_KEY,
};

use crate::cargo_routes;

/// The crate the foreign repository holds, under the path cargo computes.
const CRATE: &str = "leftpad";
const VERSION: &str = "1.0.0";
const BYTES: &[u8] = b"another protocol's bytes";

/// Every registered format cargo's handler does not speak: each other
/// protocol's own key and one alias of another protocol.
fn foreign() -> [RepositoryFormat; 5] {
    [
        RepositoryFormat::Pypi,
        RepositoryFormat::Npm,
        RepositoryFormat::Oci,
        RepositoryFormat::Maven,
        RepositoryFormat::Poetry,
    ]
}

/// The production wiring: `config.json` reads the public URL from the
/// request-trust layer.
fn router(ctx: Arc<AppContext>) -> Router {
    let trust = ctx.trust_config.clone();
    Router::new()
        .nest(
            "/cargo",
            cargo_routes(&ctx.upstream_proxy, &ctx.served_formats),
        )
        .layer(hort_http_core::middleware::trust::request_trust_layer(
            trust,
        ))
        .with_state(ctx)
}

/// Seed a released artifact at the path cargo's download computes.
fn seed_hit(world: &World) {
    let repo = world
        .repo
        .as_ref()
        .expect("the wrong-protocol world has a repository");
    let mut artifact = sample_artifact(QuarantineStatus::Released);
    artifact.repository_id = repo.id;
    artifact.name = CRATE.into();
    artifact.name_as_published = CRATE.into();
    artifact.version = Some(VERSION.into());
    artifact.path = CargoFormatHandler
        .build_artifact_logical_path(CRATE, VERSION, None)
        .expect("a valid crate path");
    world.mocks.artifacts.insert(artifact.clone());
    world
        .mocks
        .storage
        .insert_content(artifact.sha256_checksum, BYTES.to_vec());
}

fn own() -> Probe {
    Probe {
        format: RepositoryFormat::Cargo,
        public: true,
    }
}

fn get(uri: String) -> Request<Body> {
    Request::get(uri)
        .header("host", "registry.example.com")
        .body(Body::empty())
        .unwrap()
}

/// **Red before green.** The crate download over a repository of another
/// protocol served the released artifact stored at the path cargo
/// computes.
#[tokio::test]
async fn the_download_serves_no_bytes_from_another_protocols_repository() {
    let download = || {
        get(format!(
            "/cargo/{PROBE_KEY}/api/v1/crates/{CRATE}/{VERSION}/download"
        ))
    };
    let hit = observe_own(own(), Caller::Anonymous, seed_hit, router, download).await;
    assert_eq!(
        hit.body, "another protocol's bytes",
        "the seed is a hit: {hit:?}"
    );
    for format in foreign() {
        let probe = Probe {
            format,
            public: true,
        };
        let seen = assert_indistinguishable(
            "GET download",
            probe,
            Caller::Anonymous,
            seed_hit,
            router,
            download,
        )
        .await;
        assert!(
            !seen.wrong.body.contains("another protocol"),
            "{:?}",
            seen.wrong
        );
    }
}

/// **Red before green.** `config.json` over a repository of another
/// protocol answered `200` with that repository's download and API URLs.
#[tokio::test]
async fn config_json_describes_no_repository_of_another_protocol() {
    let config = || get(format!("/cargo/{PROBE_KEY}/config.json"));
    let hit = observe_own(own(), Caller::Anonymous, seed_hit, router, config).await;
    assert!(
        hit.body.contains("\"dl\""),
        "the route answers its own repository: {hit:?}"
    );
    for format in foreign() {
        let probe = Probe {
            format,
            public: true,
        };
        let seen = assert_indistinguishable(
            "GET config.json",
            probe,
            Caller::Anonymous,
            seed_hit,
            router,
            config,
        )
        .await;
        assert!(!seen.wrong.body.contains("\"dl\""), "{:?}", seen.wrong);
    }
}

/// A `cargo publish` body: the length-prefixed metadata document and the
/// length-prefixed `.crate` archive.
fn publish() -> Request<Body> {
    let metadata = format!(r#"{{"name":"{CRATE}","vers":"{VERSION}","deps":[]}}"#);
    let archive = b"not a crate";
    let mut body = Vec::new();
    body.extend_from_slice(&u32::try_from(metadata.len()).unwrap().to_le_bytes());
    body.extend_from_slice(metadata.as_bytes());
    body.extend_from_slice(&u32::try_from(archive.len()).unwrap().to_le_bytes());
    body.extend_from_slice(archive);
    Request::put(format!("/cargo/{PROBE_KEY}/api/v1/crates/new"))
        .header("host", "registry.example.com")
        .body(Body::from(body))
        .unwrap()
}

/// Every cargo route, in every case its answer can turn on: an anonymous
/// and a granted caller, a public and a private repository, with and
/// without the released crate the reads look for — and the publish.
#[tokio::test]
async fn every_route_answers_another_protocols_repository_as_a_missing_one() {
    let routes: [(&str, &dyn Fn() -> Request<Body>); 4] = [
        ("GET config.json", &|| {
            get(format!("/cargo/{PROBE_KEY}/config.json"))
        }),
        ("GET index", &|| {
            get(format!("/cargo/{PROBE_KEY}/le/ft/{CRATE}"))
        }),
        ("GET download", &|| {
            get(format!(
                "/cargo/{PROBE_KEY}/api/v1/crates/{CRATE}/{VERSION}/download"
            ))
        }),
        ("PUT publish", &publish),
    ];
    let callers = [Caller::Anonymous, Caller::Granted];
    let mut compared = 0;
    for (label, req) in routes {
        compared += assert_route_indistinguishable(
            label,
            RepositoryFormat::Cargo,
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

/// The mock context serves this protocol exactly what the handler registry
/// derives, so every comparison in this module runs against the production
/// set.
#[tokio::test]
async fn the_harness_serves_what_the_registry_derives() {
    let protocol = RepositoryFormat::Cargo;
    let derived = ServedFormats::derive(&hort_formats::compiled_in_format_handlers(), &protocol);
    assert_eq!(
        world(None).ctx.served_formats.for_protocol(&protocol),
        &derived
    );
}
