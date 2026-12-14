//! An npm route answers for a repository of another registered protocol
//! exactly as it answers for a repository that does not exist
//! (`hort_http_core::test_support::protocol_gate`).
//!
//! The foreign repository is not empty: it holds released tarballs at the
//! exact paths npm's download computes, unscoped and scoped. A route that
//! resolved the repository and did not refuse it answers with those bytes
//! rather than a miss, which an empty repository could not show.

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
    assert_indistinguishable, assert_route_indistinguishable, observe_own, world, Caller, Probe,
    World, PROBE_KEY,
};

use crate::npm_routes;

const UNSCOPED: (&str, &str) = ("leftpad", "leftpad-1.0.0.tgz");
const SCOPED: (&str, &str) = ("@acme/leftpad", "leftpad-1.0.0.tgz");
const BYTES: &[u8] = b"another protocol's bytes";

/// Every registered format npm's handler does not speak: each other
/// protocol's own key and one alias of another protocol.
fn foreign() -> [RepositoryFormat; 5] {
    [
        RepositoryFormat::Pypi,
        RepositoryFormat::Cargo,
        RepositoryFormat::Oci,
        RepositoryFormat::Maven,
        RepositoryFormat::Gradle,
    ]
}

/// The production wiring: the packument reads the public URL from the
/// request-trust layer.
fn router(ctx: Arc<AppContext>) -> Router {
    let trust = ctx.trust_config.clone();
    Router::new()
        .nest("/npm", npm_routes(&ctx.upstream_proxy, &ctx.served_formats))
        .layer(hort_http_core::middleware::trust::request_trust_layer(
            trust,
        ))
        .with_state(ctx)
}

/// Seed released tarballs at the paths npm's download computes.
fn seed_hit(world: &World) {
    let repo = world
        .repo
        .as_ref()
        .expect("the wrong-protocol world has a repository");
    for (index, (name, filename)) in [UNSCOPED, SCOPED].into_iter().enumerate() {
        let mut artifact = sample_artifact(QuarantineStatus::Released);
        artifact.id = uuid::Uuid::from_u128(0x7A_0000 + index as u128);
        artifact.repository_id = repo.id;
        artifact.name = name.into();
        artifact.name_as_published = name.into();
        artifact.version = Some("1.0.0".into());
        artifact.path = format!("{name}/-/{filename}");
        world.mocks.artifacts.insert(artifact.clone());
        world
            .mocks
            .storage
            .insert_content(artifact.sha256_checksum, BYTES.to_vec());
    }
}

fn get(uri: String) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// **Red before green.** The unscoped and the scoped tarball download over
/// a repository of another protocol served the released artifact stored
/// at the path npm computes.
#[tokio::test]
async fn the_tarball_download_serves_no_bytes_from_another_protocols_repository() {
    for (name, filename) in [UNSCOPED, SCOPED] {
        let own = Probe {
            format: RepositoryFormat::Npm,
            public: true,
        };
        let tarball = || get(format!("/npm/{PROBE_KEY}/{name}/-/{filename}"));
        let hit = observe_own(own, Caller::Anonymous, seed_hit, router, tarball).await;
        assert_eq!(
            hit.body, "another protocol's bytes",
            "the seed is a hit: {hit:?}"
        );
    }
    for format in foreign() {
        for (name, filename) in [UNSCOPED, SCOPED] {
            let probe = Probe {
                format: format.clone(),
                public: true,
            };
            let seen = assert_indistinguishable(
                "GET tarball",
                probe,
                Caller::Anonymous,
                seed_hit,
                router,
                || get(format!("/npm/{PROBE_KEY}/{name}/-/{filename}")),
            )
            .await;
            assert!(
                !seen.wrong.body.contains("another protocol"),
                "{:?}",
                seen.wrong
            );
        }
    }
}

fn with_json(builder: axum::http::request::Builder, body: &str) -> Request<Body> {
    builder
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// Every npm route, in every case its answer can turn on: an anonymous and
/// a granted caller, a public and a private repository, with and without
/// the released tarballs the reads look for — and the three writes.
#[tokio::test]
async fn every_route_answers_another_protocols_repository_as_a_missing_one() {
    let (name, filename) = UNSCOPED;
    let (scoped, scoped_file) = SCOPED;
    let publish = format!(r#"{{"name":"{name}","versions":{{}},"_attachments":{{}}}}"#);
    let dist_tag = format!("/npm/{PROBE_KEY}/-/package/{name}/dist-tags/next");
    let routes: [(&str, &dyn Fn() -> Request<Body>); 8] = [
        ("GET packument", &|| get(format!("/npm/{PROBE_KEY}/{name}"))),
        ("GET scoped packument", &|| {
            get(format!("/npm/{PROBE_KEY}/{scoped}"))
        }),
        ("GET version", &|| {
            get(format!("/npm/{PROBE_KEY}/{name}/1.0.0"))
        }),
        ("GET tarball", &|| {
            get(format!("/npm/{PROBE_KEY}/{name}/-/{filename}"))
        }),
        ("GET scoped tarball", &|| {
            get(format!("/npm/{PROBE_KEY}/{scoped}/-/{scoped_file}"))
        }),
        ("PUT publish", &|| {
            with_json(Request::put(format!("/npm/{PROBE_KEY}/{name}")), &publish)
        }),
        ("PUT dist-tag", &|| {
            with_json(Request::put(dist_tag.as_str()), r#""1.0.0""#)
        }),
        ("DELETE dist-tag", &|| {
            Request::delete(dist_tag.as_str())
                .body(Body::empty())
                .unwrap()
        }),
    ];
    let callers = [Caller::Anonymous, Caller::Granted];
    let mut compared = 0;
    for (label, req) in routes {
        compared += assert_route_indistinguishable(
            label,
            RepositoryFormat::Npm,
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
    let protocol = RepositoryFormat::Npm;
    let derived = ServedFormats::derive(&hort_formats::compiled_in_format_handlers(), &protocol);
    assert_eq!(
        world(None).ctx.served_formats.for_protocol(&protocol),
        &derived
    );
}

/// A repository of an alias the handler declares is served like one of the
/// protocol's own key: the gate admits the registry's keys, not one name.
#[tokio::test]
async fn an_alias_repository_is_served() {
    for format in [RepositoryFormat::Yarn, RepositoryFormat::Pnpm] {
        let own = Probe {
            format,
            public: true,
        };
        let file = || get(format!("/npm/{PROBE_KEY}/{}/-/{}", UNSCOPED.0, UNSCOPED.1));
        let hit = observe_own(own, Caller::Anonymous, seed_hit, router, file).await;
        assert_eq!(hit.body, "another protocol's bytes", "{hit:?}");
    }
}
