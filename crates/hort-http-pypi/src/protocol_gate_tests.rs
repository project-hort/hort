//! A PyPI route answers for a repository of another registered protocol
//! exactly as it answers for a repository that does not exist
//! (`hort_http_core::test_support::protocol_gate`).
//!
//! The foreign repository is not empty: it holds a released artifact at
//! the exact path PyPI's file download computes, under a name PyPI's root
//! and project indexes list. A route that resolved the repository and did
//! not refuse it answers with bytes or a package name rather than a miss,
//! which an empty repository could not show.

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

use crate::pypi_routes;

/// The project the foreign repository holds, under the path PyPI computes.
const PROJECT: &str = "leftpad";
const FILENAME: &str = "leftpad-1.0.0.tar.gz";
const BYTES: &[u8] = b"another protocol's bytes";

/// Every registered format PyPI's handler does not speak: each other
/// protocol's own key and one alias of another protocol.
fn foreign() -> [RepositoryFormat; 5] {
    [
        RepositoryFormat::Npm,
        RepositoryFormat::Cargo,
        RepositoryFormat::Oci,
        RepositoryFormat::Maven,
        RepositoryFormat::Yarn,
    ]
}

fn router(ctx: Arc<AppContext>) -> Router {
    Router::new()
        .nest(
            "/pypi",
            pypi_routes(&ctx.upstream_proxy, &ctx.served_formats),
        )
        .with_state(ctx)
}

/// Seed a released artifact at the path PyPI's download computes.
fn seed_hit(world: &World) {
    let repo = world
        .repo
        .as_ref()
        .expect("the wrong-protocol world has a repository");
    let mut artifact = sample_artifact(QuarantineStatus::Released);
    artifact.repository_id = repo.id;
    artifact.name = PROJECT.into();
    artifact.name_as_published = PROJECT.into();
    artifact.path = format!("simple/{PROJECT}/{FILENAME}");
    world.mocks.artifacts.insert(artifact.clone());
    world
        .mocks
        .storage
        .insert_content(artifact.sha256_checksum, BYTES.to_vec());
}

fn own() -> Probe {
    Probe {
        format: RepositoryFormat::Pypi,
        public: true,
    }
}

fn get(uri: String) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// **Red before green.** The root index over a repository of another
/// protocol listed that repository's package names.
#[tokio::test]
async fn the_root_index_lists_nothing_from_another_protocols_repository() {
    let root = || get(format!("/pypi/{PROBE_KEY}/simple/"));
    let hit = observe_own(own(), Caller::Anonymous, seed_hit, router, root).await;
    assert!(hit.body.contains(PROJECT), "the seed is a hit: {hit:?}");
    for format in foreign() {
        let probe = Probe {
            format,
            public: true,
        };
        let seen = assert_indistinguishable(
            "GET /simple/",
            probe,
            Caller::Anonymous,
            seed_hit,
            router,
            root,
        )
        .await;
        assert!(!seen.wrong.body.contains(PROJECT), "{:?}", seen.wrong);
    }
}

/// **Red before green.** The file download over a repository of another
/// protocol served the released artifact stored at the path PyPI computes.
#[tokio::test]
async fn the_file_download_serves_no_bytes_from_another_protocols_repository() {
    let file = || get(format!("/pypi/{PROBE_KEY}/simple/{PROJECT}/{FILENAME}"));
    let hit = observe_own(own(), Caller::Anonymous, seed_hit, router, file).await;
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
            assert_indistinguishable("GET file", probe, Caller::Anonymous, seed_hit, router, file)
                .await;
        assert!(
            !seen.wrong.body.contains("another protocol"),
            "{:?}",
            seen.wrong
        );
    }
}

/// A twine upload of a file under the project the seed holds.
fn upload() -> Request<Body> {
    let boundary = "protocol-gate";
    let field = |name: &str, value: &str| {
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        )
    };
    let body = format!(
        "{}{}{}--{boundary}\r\nContent-Disposition: form-data; name=\"content\"; \
         filename=\"{FILENAME}\"\r\nContent-Type: application/octet-stream\r\n\r\n\
         payload\r\n--{boundary}--\r\n",
        field(":action", "file_upload"),
        field("name", PROJECT),
        field("version", "1.0.0"),
    );
    Request::post(format!("/pypi/{PROBE_KEY}/"))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .unwrap()
}

/// Every PyPI route, in every case its answer can turn on: an anonymous
/// and a granted caller, a public and a private repository, with and
/// without the released artifact the reads look for — and the upload.
#[tokio::test]
async fn every_route_answers_another_protocols_repository_as_a_missing_one() {
    let routes: [(&str, &dyn Fn() -> Request<Body>); 4] = [
        ("GET /simple/", &|| {
            get(format!("/pypi/{PROBE_KEY}/simple/"))
        }),
        ("GET /simple/{project}/", &|| {
            get(format!("/pypi/{PROBE_KEY}/simple/{PROJECT}/"))
        }),
        ("GET file", &|| {
            get(format!("/pypi/{PROBE_KEY}/simple/{PROJECT}/{FILENAME}"))
        }),
        ("POST upload", &upload),
    ];
    let callers = [Caller::Anonymous, Caller::Granted];
    let mut compared = 0;
    for (label, req) in routes {
        compared += assert_route_indistinguishable(
            label,
            RepositoryFormat::Pypi,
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
    let protocol = RepositoryFormat::Pypi;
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
    for format in [RepositoryFormat::Poetry] {
        let own = Probe {
            format,
            public: true,
        };
        let file = || get(format!("/pypi/{PROBE_KEY}/simple/{PROJECT}/{FILENAME}"));
        let hit = observe_own(own, Caller::Anonymous, seed_hit, router, file).await;
        assert_eq!(hit.body, "another protocol's bytes", "{hit:?}");
    }
}
