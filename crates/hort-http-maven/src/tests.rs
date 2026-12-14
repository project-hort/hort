//! Inline handler tests for the hosted Maven path (Item 6).
//!
//! Drives [`maven_routes`] through `tower::ServiceExt::oneshot` against an
//! adapter-free [`build_mock_ctx`] context. Covers: publish→download
//! roundtrip (any PUT order; group membership; `ArtifactIngested`),
//! server-generated A-level `maven-metadata.xml` (ordering, latest/release,
//! quarantined version excluded), the quarantine / rejected / sidecar /
//! metadata-PUT response shapes (design §17), and the anonymous-on-private
//! anti-enumeration 404.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use tower::ServiceExt;
use uuid::Uuid;

use hort_app::rbac::RbacEvaluator;
use hort_app::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};
use hort_app::use_cases::test_support::{sample_artifact, sample_repository};
use hort_domain::entities::artifact::{Artifact, QuarantineStatus};
use hort_domain::entities::repository::{Repository, RepositoryFormat, RepositoryType};
use hort_domain::events::DomainEvent;
use hort_domain::ports::artifact_group_repository::ArtifactGroupRepository;
use hort_domain::ports::ephemeral_store::EphemeralStore;
use hort_http_core::test_support::{
    assert_axis_is_the_wire_kind_for_every_variant, assert_axis_less_refusal_emits_no_axis_field,
    assert_refusal_leaks_no_uuid_or_cve, build_mock_ctx, seed_indefinite_hold_policy,
    seed_timed_hold_policy, with_provenance_hold_hydration, with_repository_access, MockPorts,
};

use super::*;

fn handle() -> metrics_exporter_prometheus::PrometheusHandle {
    metrics_exporter_prometheus::PrometheusBuilder::new()
        .build_recorder()
        .handle()
}

fn router(ctx: Arc<AppContext>) -> Router {
    Router::new()
        .nest(
            "/maven",
            maven_routes(&ctx.upstream_proxy, &ctx.served_formats),
        )
        .with_state(ctx)
}

fn insert_repo(mocks: &MockPorts, key: &str, format: RepositoryFormat) -> Repository {
    let mut repo = sample_repository();
    repo.key = key.to_string();
    repo.format = format;
    repo.repo_type = RepositoryType::Hosted;
    mocks.repositories.insert(repo.clone());
    repo
}

/// Seed an already-stored Maven artifact row + its CAS bytes directly (for
/// GET-only tests that don't exercise the PUT path).
fn insert_file(
    mocks: &MockPorts,
    repo_id: Uuid,
    name: &str,
    version: &str,
    path: &str,
    content: &[u8],
    status: QuarantineStatus,
) -> Artifact {
    use sha2::{Digest, Sha256};
    let sha256 = hex::encode(Sha256::digest(content)).parse().unwrap();
    let mut artifact = sample_artifact(status);
    artifact.repository_id = repo_id;
    artifact.name = name.to_string();
    artifact.name_as_published = name.to_string();
    artifact.version = Some(version.to_string());
    artifact.path = path.to_string();
    artifact.sha256_checksum = sha256;
    artifact.size_bytes = content.len() as i64;
    mocks.artifacts.insert(artifact.clone());
    mocks
        .storage
        .insert_content(artifact.sha256_checksum.clone(), content.to_vec());
    artifact
}

async fn put(router: &Router, path: &str, body: &[u8]) -> StatusCode {
    let res = router
        .clone()
        .oneshot(Request::put(path).body(Body::from(body.to_vec())).unwrap())
        .await
        .unwrap();
    res.status()
}

async fn get(router: &Router, path: &str) -> (StatusCode, Vec<u8>) {
    let res = router
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

// ---------------------------------------------------------------------------
// publish → download roundtrip + group membership + events
// ---------------------------------------------------------------------------

/// PUT a `.pom` BEFORE its `.jar` (PUT order is not spec-guaranteed —
/// design §5). Both are retrievable by exact path, both emit
/// `ArtifactIngested`, and a single jar+pom group forms with the jar as
/// the primary member.
#[tokio::test]
async fn publish_download_roundtrip_pom_before_jar_forms_group() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let pom_path = "/maven/mvn/com/example/foo/1.0/foo-1.0.pom";
    let jar_path = "/maven/mvn/com/example/foo/1.0/foo-1.0.jar";

    // .pom first, .jar second.
    assert_eq!(
        put(&router, pom_path, b"<project/>").await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(&router, jar_path, b"JARBYTES").await,
        StatusCode::CREATED
    );

    // Both retrievable by exact path with the right bytes.
    let (st, body) = get(&router, jar_path).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"JARBYTES");
    let (st, body) = get(&router, pom_path).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"<project/>");

    // Two ArtifactIngested events — ingest rides on the lifecycle port's
    // `commit_transition` (the artifact-stream batch), not the event
    // publisher, so assert via `committed_transitions()` (same as pypi).
    let ingested = mocks
        .lifecycle
        .committed_transitions()
        .iter()
        .flat_map(|(_a, batch, _m)| batch.events.iter())
        .filter(|e| matches!(e.event, DomainEvent::ArtifactIngested(_)))
        .count();
    assert_eq!(ingested, 2, "one ArtifactIngested per file");

    // A jar+pom group formed (the post-commit classify_group_member hook).
    let jar = hort_domain::ports::artifact_repository::ArtifactRepository::find_by_path(
        mocks.artifacts.as_ref(),
        repo.id,
        "com/example/foo/1.0/foo-1.0.jar",
    )
    .await
    .unwrap()
    .expect("jar row stored");
    let group = mocks
        .artifact_groups
        .find_by_member(jar.id)
        .await
        .unwrap()
        .expect("jar belongs to a group");
    assert_eq!(group.coords.name, "com.example:foo");
    assert_eq!(group.coords.version.as_deref(), Some("1.0"));
    assert_eq!(group.members.len(), 2, "jar + pom are both members");
    assert_eq!(group.primary_role, "jar", "jar is the primary role");
    let roles: std::collections::BTreeSet<&str> =
        group.members.iter().map(|m| m.role.as_str()).collect();
    assert!(roles.contains("jar"));
    assert!(roles.contains("pom"));
}

/// HEAD on a stored file returns 200 + headers and an empty body.
#[tokio::test]
async fn head_file_returns_headers_no_body() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"JARBYTES",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    let res = router
        .oneshot(
            Request::head("/maven/mvn/com/example/foo/1.0/foo-1.0.jar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(CONTENT_LENGTH).unwrap(), "8");
    let body = to_bytes(res.into_body(), 1024).await.unwrap();
    assert!(body.is_empty(), "HEAD body must be empty");
}

/// A Gradle-format repo is served by the same handler (Maven alias).
#[tokio::test]
async fn gradle_format_repo_is_served() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "gradle-repo", RepositoryFormat::Gradle);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"GRADLE",
        QuarantineStatus::Released,
    );
    let router = router(ctx);
    let (st, body) = get(
        &router,
        "/maven/gradle-repo/com/example/foo/1.0/foo-1.0.jar",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"GRADLE");
}

/// Gradle Module Metadata (`.module`) publish→download roundtrip (design §9):
/// the `.module` JSON is stored opaquely, served byte-for-byte, joins the
/// jar+pom group as a `module`-role member, and its on-demand `.sha256`
/// sidecar (Item 7) matches the stored bytes. No GMM variant parsing — the
/// body is opaque CAS pass-through.
#[tokio::test]
async fn gmm_module_roundtrip_is_group_member_with_matching_sidecar() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "gradle-repo", RepositoryFormat::Gradle);
    let router = router(ctx);

    // A realistic-but-opaque GMM body — Hort never parses these variants.
    let module_body = br#"{"formatVersion":"1.1","component":{"group":"com.example","module":"foo","version":"1.0"},"variants":[]}"#;
    let jar_path = "/maven/gradle-repo/com/example/foo/1.0/foo-1.0.jar";
    let module_path = "/maven/gradle-repo/com/example/foo/1.0/foo-1.0.module";

    assert_eq!(
        put(&router, jar_path, b"JARBYTES").await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(&router, module_path, module_body).await,
        StatusCode::CREATED
    );

    // The `.module` is served back byte-for-byte (opaque pass-through).
    let (st, body) = get(&router, module_path).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, module_body, ".module is stored and served verbatim");

    // It joins the artifact group as a `module`-role member alongside the jar.
    let module = hort_domain::ports::artifact_repository::ArtifactRepository::find_by_path(
        mocks.artifacts.as_ref(),
        repo.id,
        "com/example/foo/1.0/foo-1.0.module",
    )
    .await
    .unwrap()
    .expect("module row stored");
    let group = mocks
        .artifact_groups
        .find_by_member(module.id)
        .await
        .unwrap()
        .expect("module belongs to a group");
    let roles: std::collections::BTreeSet<&str> =
        group.members.iter().map(|m| m.role.as_str()).collect();
    assert!(
        roles.contains("module"),
        "the .module joins the group with role `module`: {roles:?}"
    );
    assert!(roles.contains("jar"), "the jar is also a member");

    // The server-generated `.sha256` sidecar (Item 7) is the digest of the
    // stored `.module` bytes.
    let (st, body) = get(&router, &format!("{module_path}.sha256")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        expected_sha256(module_body),
        ".module .sha256 sidecar matches the stored bytes"
    );
}

/// The POM Gradle-metadata marker comment is client-authored and round-trips
/// verbatim (design §9): Hort stores the POM as opaque CAS bytes and neither
/// synthesises nor strips the `published-with-gradle-metadata` marker — GET
/// returns the exact bytes that were PUT.
#[tokio::test]
async fn pom_gradle_marker_comment_round_trips_verbatim() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "gradle-repo", RepositoryFormat::Gradle);
    let router = router(ctx);

    // A POM carrying the Gradle marker comment exactly as Gradle authors it.
    let pom_bytes = br#"<?xml version="1.0" encoding="UTF-8"?>
<!-- do_not_remove: published-with-gradle-metadata -->
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>foo</artifactId>
  <version>1.0</version>
</project>
"#;
    let pom_path = "/maven/gradle-repo/com/example/foo/1.0/foo-1.0.pom";

    assert_eq!(put(&router, pom_path, pom_bytes).await, StatusCode::CREATED);

    let (st, body) = get(&router, pom_path).await;
    assert_eq!(st, StatusCode::OK);
    // Exact-bytes equality: the marker is neither stripped nor synthesised.
    assert_eq!(
        body, pom_bytes,
        "the POM (incl. the Gradle marker comment) is stored and served verbatim"
    );
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("<!-- do_not_remove: published-with-gradle-metadata -->"),
        "the marker comment survives the roundtrip"
    );
}

// ---------------------------------------------------------------------------
// the identity the deployed file declares
// ---------------------------------------------------------------------------
//
// Maven's coordinates come wholly from the request URL and the body goes on
// with `payload_metadata: Null`. A `.pom` carries its own GAV and can be
// compared; a `.jar` carries one only in an OPTIONAL
// `META-INF/maven/{g}/{a}/pom.properties`.

/// Body helper: the PUT response plus its body, so a refusal's text can be
/// asserted (the shared `put` helper returns the status alone).
async fn put_with_body(router: &Router, path: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
    let res = router
        .clone()
        .oneshot(Request::put(path).body(Body::from(body.to_vec())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), 64 * 1024).await.unwrap().to_vec();
    (status, body)
}

#[tokio::test]
async fn pom_put_refuses_a_document_declaring_another_group_id() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let pom = hort_formats::test_support::build_maven_pom("org.evil", "foo", "1.0");
    let (status, body) =
        put_with_body(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.pom", &pom).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Maven deploys over plain HTTP PUT; `maven-resolver-transport-http`
    // reports the status line and (for a short 4xx body) the body text.
    // There is no JSON error convention in the repository layout.
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("org.evil") && text.contains("com.example"),
        "the refusal must name BOTH identities: {text}"
    );
}

#[tokio::test]
async fn pom_put_refuses_a_document_declaring_another_version() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let pom = hort_formats::test_support::build_maven_pom("com.example", "foo", "9.9.9");
    let (status, body) =
        put_with_body(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.pom", &pom).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("9.9.9") && text.contains("1.0"), "{text}");
}

/// The counter-test: an agreeing POM still deploys.
#[tokio::test]
async fn pom_put_of_an_agreeing_document_still_succeeds() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let pom = hort_formats::test_support::build_maven_pom("com.example", "foo", "1.0");
    assert_eq!(
        put(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.pom", &pom).await,
        StatusCode::CREATED
    );
}

/// A SNAPSHOT deploy uploads a TIMESTAMPED filename under the
/// `-SNAPSHOT` version directory, and the POM inside still says
/// `-SNAPSHOT`. The comparison reads the version DIRECTORY segment for
/// exactly this reason — against the filename's timestamped form it would
/// refuse every correct snapshot deploy.
#[tokio::test]
async fn pom_put_of_a_timestamped_snapshot_still_succeeds() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let pom = hort_formats::test_support::build_maven_pom("com.example", "foo", "1.0-SNAPSHOT");
    assert_eq!(
        put(
            &router,
            "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-20260101.120000-1.pom",
            &pom
        )
        .await,
        StatusCode::CREATED
    );
}

/// A POM whose `<version>` is an unresolved `${...}` placeholder (Maven's
/// CI-friendly versions, unflattened) declares nothing this reader can
/// compare, so the deploy proceeds rather than being refused over a fact
/// the bytes do not settle.
#[tokio::test]
async fn pom_put_with_an_unresolved_version_property_still_succeeds() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let pom = br#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>foo</artifactId>
  <version>${revision}</version>
</project>"#;
    assert_eq!(
        put(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.pom", pom).await,
        StatusCode::CREATED
    );
}

/// A `.pom` that is not a parseable `<project>` document is refused. The
/// stored bytes are what the metadata generator and the dependency reader
/// go on to read as a POM, so a `.pom` that is not one cannot show it
/// declares the coordinate it is deployed under — and an identity that
/// could not be read is not an identity that agreed.
#[tokio::test]
async fn pom_put_of_a_document_that_is_not_a_pom_is_refused() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    for body in [b"JARBYTES".as_slice(), b"<settings/>".as_slice()] {
        let (status, text) =
            put_with_body(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.pom", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
        assert!(
            String::from_utf8_lossy(&text).contains("maven.pom"),
            "{text:?}"
        );
    }
}

#[tokio::test]
async fn jar_put_refuses_a_descriptor_declaring_another_coordinate() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let jar = hort_formats::test_support::build_maven_jar("org.evil", "foo", "1.0");
    let (status, body) =
        put_with_body(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar", &jar).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("org.evil") && text.contains("com.example"),
        "{text}"
    );
}

/// The counter-test the decision turns on: a jar with NO
/// `META-INF/maven/**/pom.properties` still deploys. The descriptor is a
/// Maven convention (`maven-archiver`'s `addMavenDescriptor`, routinely
/// switched off, and absent from every Gradle / Bazel / sbt build), not a
/// requirement of the repository layout — refusing one would reject
/// correct artifacts over a fact Maven does not require them to carry.
#[tokio::test]
async fn jar_put_without_a_maven_descriptor_still_succeeds() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let jar = hort_formats::test_support::build_maven_jar_without_descriptor();
    assert_eq!(
        put(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar", &jar).await,
        StatusCode::CREATED
    );
}

/// A shaded / uber jar carries its own descriptor PLUS one per bundled
/// dependency, and nothing in the archive says which is which. With more
/// than one present the descriptor set does not identify the archive, so
/// there is no single declaration to disagree with.
#[tokio::test]
async fn jar_put_with_several_descriptors_is_not_refused() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let jar = hort_formats::test_support::build_wheel_zip(&[
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
        (
            "META-INF/maven/com.example/foo/pom.properties",
            b"groupId=com.example\nartifactId=foo\nversion=1.0\n",
        ),
        (
            "META-INF/maven/org.third/party/pom.properties",
            b"groupId=org.third\nartifactId=party\nversion=4.2\n",
        ),
    ]);
    assert_eq!(
        put(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar", &jar).await,
        StatusCode::CREATED
    );
}

/// An agreeing descriptor still deploys.
#[tokio::test]
async fn jar_put_of_an_agreeing_descriptor_still_succeeds() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let jar = hort_formats::test_support::build_maven_jar("com.example", "foo", "1.0");
    assert_eq!(
        put(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar", &jar).await,
        StatusCode::CREATED
    );
}

// ---------------------------------------------------------------------------
// A-level maven-metadata.xml (server-generated)
// ---------------------------------------------------------------------------

/// Extract the text of every `<{tag}>…</{tag}>` occurrence, in order.
fn extract_all<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else { break };
        out.push(&after[..end]);
        rest = &after[end + close.len()..];
    }
    out
}

fn extract_one<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    extract_all(xml, tag).into_iter().next()
}

/// A-level GET reflects the published versions ordered by
/// MavenVersionOrdering with correct `<latest>`/`<release>`, and a
/// quarantined version is excluded from `<versions>`.
#[tokio::test]
async fn a_level_metadata_reflects_versions_and_excludes_quarantined() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    // Released: 1.0, 1.10, 2.0-SNAPSHOT. Quarantined: 1.2 (must be absent).
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"a",
        QuarantineStatus::Released,
    );
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.10",
        "com/example/foo/1.10/foo-1.10.jar",
        b"bb",
        QuarantineStatus::Released,
    );
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "2.0-SNAPSHOT",
        "com/example/foo/2.0-SNAPSHOT/foo-2.0-SNAPSHOT.jar",
        b"ccc",
        QuarantineStatus::Released,
    );
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.2",
        "com/example/foo/1.2/foo-1.2.jar",
        b"dddd",
        QuarantineStatus::Quarantined,
    );
    let router = router(ctx);

    let (st, body) = get(&router, "/maven/mvn/com/example/foo/maven-metadata.xml").await;
    assert_eq!(st, StatusCode::OK);
    let xml = std::str::from_utf8(&body).unwrap();

    let versions = extract_all(xml, "version");
    // Quarantined 1.2 is filtered; survivors in Maven order:
    // 1.0 < 1.10 < 2.0-SNAPSHOT.
    assert_eq!(
        versions,
        vec!["1.0", "1.10", "2.0-SNAPSHOT"],
        "quarantined 1.2 excluded; survivors in MavenVersionOrdering order: {xml}"
    );
    // latest = highest overall (the snapshot); release = highest non-snapshot.
    assert_eq!(extract_one(xml, "latest"), Some("2.0-SNAPSHOT"));
    assert_eq!(extract_one(xml, "release"), Some("1.10"));
    assert_eq!(extract_one(xml, "groupId"), Some("com.example"));
    assert_eq!(extract_one(xml, "artifactId"), Some("foo"));
}

/// A-level GET for an unknown artifact → 404.
#[tokio::test]
async fn a_level_metadata_unknown_artifact_is_404() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let (st, _) = get(&router, "/maven/mvn/com/example/nope/maven-metadata.xml").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

/// Content-Type of the generated metadata is text/xml.
#[tokio::test]
async fn a_level_metadata_content_type_is_text_xml() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"a",
        QuarantineStatus::Released,
    );
    let router = router(ctx);
    let res = router
        .oneshot(
            Request::get("/maven/mvn/com/example/foo/maven-metadata.xml")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "text/xml");
}

// ---------------------------------------------------------------------------
// quarantine gate + rejected (design §11/§17)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn quarantined_file_get_returns_503_with_retry_after() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"x",
        QuarantineStatus::Quarantined,
    );
    let router = router(ctx);
    let res = router
        .oneshot(
            Request::get("/maven/mvn/com/example/foo/1.0/foo-1.0.jar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(res.headers().get("Retry-After").is_some());
}

#[tokio::test]
async fn rejected_file_get_returns_403() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"x",
        QuarantineStatus::Rejected,
    );
    let router = router(ctx);
    let (st, _) = get(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

// -- the status gate: the axis, and the hold with no deadline ------------
//
// These drive the real file route, not the gate function, which is the
// point: the axis and the indefinite-hold flag are hydrated by the
// use-case layer during the load, so a test that hands the gate a
// hand-built artifact proves only that the gate reads two fields. The
// question here is whether Maven's own download path arrives at the gate
// carrying them.

/// Seed a `Rejected` jar whose stream carries `axis` (or, for `None`,
/// carries nothing at all — the ADR 0039 D6 illegal state), pull it, and
/// return the refusal.
///
/// The fixture entity's `rejection_reason` is deliberately never set:
/// `MockArtifactRepository` clears it on read exactly as the one
/// `row -> Artifact` mapper in `hort-adapters-postgres` does, so only
/// `ArtifactUseCase`'s hydration can put it back — which is what makes
/// this about the production derivation and not about the fixture.
///
/// `sidecar` chooses which of the two routes design §11 ties together is
/// driven: the file itself, or its `.sha1` checksum sidecar.
async fn rejected_jar_response(
    axis: Option<hort_domain::events::RejectionReason>,
    sidecar: bool,
) -> (StatusCode, serde_json::Value) {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let artifact = insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"x",
        QuarantineStatus::Rejected,
    );
    mocks.events.set_stream(
        &hort_domain::events::StreamId::artifact(artifact.id),
        axis.map(|reason| {
            vec![
                hort_app::use_cases::test_support::persisted_artifact_rejected(
                    artifact.id,
                    reason,
                    1,
                ),
            ]
        })
        .unwrap_or_default(),
    );
    // Opt into the read-path hydration: without the event-store handle
    // wired the axis cannot be recovered and the route would answer the
    // axis-less form for a harness reason rather than a production one.
    let router = router(with_provenance_hold_hydration(&ctx));
    let path = if sidecar {
        "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1"
    } else {
        "/maven/mvn/com/example/foo/1.0/foo-1.0.jar"
    };
    let (status, body) = get(&router, path).await;
    (status, serde_json::from_slice(&body).unwrap())
}

/// The file route's refusal, for the shared contract assertions.
async fn rejected_jar_file(
    axis: Option<hort_domain::events::RejectionReason>,
) -> (StatusCode, serde_json::Value) {
    rejected_jar_response(axis, false).await
}

/// **Every** `RejectionReason` variant reaches a Maven client as its own
/// `wire_kind()` token, iterated off `ALL_KIND_SAMPLES` rather than a
/// hand-written list — so a variant added tomorrow is covered the moment
/// it joins that constant, and cannot reach a client undecided.
#[tokio::test]
async fn rejected_file_get_403_names_the_axis_for_every_variant() {
    assert_axis_is_the_wire_kind_for_every_variant(rejected_jar_file).await;
}

/// The refusal is a diagnosis of an artifact, not a disclosure about a
/// person, a rule, or a weakness. Asserted over every variant, which is
/// what makes it meaningful: `Curator { curator_id }` and
/// `CurationRetroactive { rule_id }` are the two that carry a uuid, so a
/// body built from the payload rather than the discriminator would leak
/// here and nowhere else.
#[tokio::test]
async fn rejected_file_get_403_leaks_no_uuid_and_no_cve_identifier() {
    assert_refusal_leaks_no_uuid_or_cve(rejected_jar_file).await;
}

/// ADR 0039 D6's illegal state: the projection says `Rejected` and no
/// `ArtifactRejected` stands behind it on the stream. The caller is still
/// refused — but no axis field is emitted and no `unknown` token is
/// invented, because a token would make an inconsistency read as a
/// verdict.
#[tokio::test]
async fn rejected_file_get_without_an_axis_on_the_stream_names_none() {
    assert_axis_less_refusal_emits_no_axis_field(rejected_jar_file).await;
}

/// Design §11's inheritance, now that the refusal carries a reason: a
/// checksum sidecar's answer must still be its target file's, **body
/// included**. An axis the file named and the sidecar did not would be
/// the first place the two routes diverged, and the one a build tool
/// chasing a failed dependency would see.
#[tokio::test]
async fn sidecar_of_rejected_file_inherits_the_axis_the_file_names() {
    use hort_domain::events::RejectionReason;
    for sample in RejectionReason::ALL_KIND_SAMPLES {
        let file = rejected_jar_response(Some(sample.clone()), false).await;
        let sidecar = rejected_jar_response(Some(sample.clone()), true).await;
        assert_eq!(
            sidecar, file,
            "sidecar must inherit the file's answer for {sample:?}"
        );
        assert_eq!(file.1["axis"], sample.wire_kind());
    }
}

/// ADR 0039 D5 — a quarantined jar still waiting on a signature after its
/// observation window elapsed has no deadline to advertise: what it waits
/// for is an external event, not the clock. Before this, Maven answered
/// a `Retry-After` on every pull of such a jar, forever — a number no
/// value of which could be right.
#[tokio::test]
async fn indefinite_hold_file_get_is_503_with_no_retry_after() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    seed_indefinite_hold_policy(&mocks.policy_projections, repo.id);
    // No `ProvenanceVerified` seeded on the artifact's stream, so the
    // read-path clearance stays `Pending` under `Required`.
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"x",
        QuarantineStatus::Quarantined,
    );
    let router = router(with_provenance_hold_hydration(&ctx));

    let res = router
        .oneshot(
            Request::get("/maven/mvn/com/example/foo/1.0/foo-1.0.jar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        res.headers().get("Retry-After").is_none(),
        "an unsigned hold past its window has no self-resolving deadline"
    );
    let body = to_bytes(res.into_body(), 4096).await.unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // Same body as the time-bounded hold: which hold this is stays opaque
    // to the client.
    assert_eq!(parsed["error"], "artifact is quarantined");
}

/// The converse, on the same wiring: a hold still inside its window has a
/// real deadline, so its `Retry-After` is correct and useful and must
/// survive.
#[tokio::test]
async fn hold_inside_its_window_file_get_keeps_its_retry_after() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    seed_timed_hold_policy(&mocks.policy_projections, repo.id);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"x",
        QuarantineStatus::Quarantined,
    );
    let router = router(with_provenance_hold_hydration(&ctx));

    let res = router
        .oneshot(
            Request::get("/maven/mvn/com/example/foo/1.0/foo-1.0.jar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let secs: i64 = res
        .headers()
        .get("Retry-After")
        .expect("an in-window hold keeps its computed Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (1..=3600).contains(&secs),
        "retry-after out of range: {secs}"
    );
}

#[tokio::test]
async fn missing_file_get_returns_404() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let (st, _) = get(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// anonymous read of a private repo → 404 (anti-enumeration)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn anonymous_read_private_repo_is_404_not_403() {
    let (ctx, mocks) = build_mock_ctx(handle());
    // Empty RBAC evaluator (no claims grant any access), auth enabled.
    let access = Arc::new(RepositoryAccessUseCase::new(
        mocks.repositories.clone(),
        RbacAccess::Enabled(Arc::new(arc_swap::ArcSwap::from_pointee(
            RbacEvaluator::new(Vec::new()),
        ))),
        true,
    ));
    let ctx = with_repository_access(&ctx, access);

    let mut repo = sample_repository();
    repo.key = "private-mvn".into();
    repo.format = RepositoryFormat::Maven;
    repo.repo_type = RepositoryType::Hosted;
    repo.is_public = false;
    mocks.repositories.insert(repo.clone());
    insert_file(
        &mocks,
        repo.id,
        "com.example:secret",
        "1.0",
        "com/example/secret/1.0/secret-1.0.jar",
        b"top-secret",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    // Both the file and the metadata path must 404 (never 403).
    let (st, _) = get(
        &router,
        "/maven/private-mvn/com/example/secret/1.0/secret-1.0.jar",
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "private file → 404, never 403");
    let (st, _) = get(
        &router,
        "/maven/private-mvn/com/example/secret/maven-metadata.xml",
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "private metadata → 404, never 403"
    );
}

/// A request to a non-Maven/Gradle repo key under /maven → 404 (no
/// format oracle).
#[tokio::test]
async fn wrong_format_repo_is_404() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "py", RepositoryFormat::Pypi);
    let router = router(ctx);
    let (st, _) = get(&router, "/maven/py/com/example/foo/1.0/foo-1.0.jar").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// metadata / sidecar PUT accepted-and-discarded; sidecar GET 404
// ---------------------------------------------------------------------------

/// A client maven-metadata.xml PUT is accepted (200) and NOT stored — a
/// subsequent metadata GET is the server-generated copy (reflecting actual
/// published versions), not the client's bytes.
#[tokio::test]
async fn metadata_put_accepted_and_discarded() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    // One real published version, so the generated metadata is non-empty.
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"a",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    // A bogus client metadata advertising a version that does not exist.
    let bogus = b"<metadata><versioning><versions><version>9.9.9</version></versions></versioning></metadata>";
    assert_eq!(
        put(
            &router,
            "/maven/mvn/com/example/foo/maven-metadata.xml",
            bogus
        )
        .await,
        StatusCode::OK,
        "client metadata PUT accepted"
    );

    // No ArtifactIngested fired (metadata is discarded, not stored).
    let ingested = mocks
        .lifecycle
        .committed_transitions()
        .iter()
        .flat_map(|(_a, batch, _m)| batch.events.iter())
        .filter(|e| matches!(e.event, DomainEvent::ArtifactIngested(_)))
        .count();
    assert_eq!(ingested, 0, "metadata PUT must not ingest an artifact");

    // The served metadata is the GENERATED copy — it lists 1.0, NOT 9.9.9.
    let (st, body) = get(&router, "/maven/mvn/com/example/foo/maven-metadata.xml").await;
    assert_eq!(st, StatusCode::OK);
    let xml = std::str::from_utf8(&body).unwrap();
    let versions = extract_all(xml, "version");
    assert_eq!(
        versions,
        vec!["1.0"],
        "served metadata is generated, not the client's: {xml}"
    );
    assert!(
        !xml.contains("9.9.9"),
        "client-advertised version must not appear"
    );
}

/// A checksum-sidecar PUT is accepted (200) and discarded; a sidecar GET of
/// a NON-existent target file is 404 (a sidecar of nothing), independent of
/// any client-PUT bytes.
#[tokio::test]
async fn sidecar_put_accepted_and_sidecar_get_of_missing_file_is_404() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    assert_eq!(
        put(
            &router,
            "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1",
            b"abc123",
        )
        .await,
        StatusCode::OK,
        "sidecar PUT accepted"
    );
    // No artifact ingested for the sidecar.
    let ingested = mocks
        .lifecycle
        .committed_transitions()
        .iter()
        .flat_map(|(_a, batch, _m)| batch.events.iter())
        .filter(|e| matches!(e.event, DomainEvent::ArtifactIngested(_)))
        .count();
    assert_eq!(ingested, 0, "sidecar PUT must not ingest an artifact");

    // The target `.jar` does not exist → its sidecar is a 404 (the client
    // PUT was discarded; nothing is stored under the sidecar path).
    let (st, _) = get(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1").await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "sidecar GET of a missing target file → 404"
    );
}

// ---------------------------------------------------------------------------
// on-demand checksum sidecars (Item 7, design §6 / §11)
// ---------------------------------------------------------------------------

/// Independently compute the expected lowercase hex digest of `content`
/// under each algorithm — the test's own oracle, not the handler's code.
fn expected_sha1(content: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    hex::encode(Sha1::digest(content))
}
fn expected_sha256(content: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(content))
}
fn expected_sha512(content: &[u8]) -> String {
    use sha2::{Digest, Sha512};
    hex::encode(Sha512::digest(content))
}
fn expected_md5(content: &[u8]) -> String {
    use md5::{Digest, Md5};
    hex::encode(Md5::digest(content))
}

/// Each algorithm's sidecar GET returns the correct digest of the stored
/// file's bytes, as bare lowercase hex with `text/plain`.
#[tokio::test]
async fn sidecar_get_returns_correct_digest_for_each_algorithm() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let content = b"JARBYTES-payload-1234567890";
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        content,
        QuarantineStatus::Released,
    );
    let router = router(ctx);
    let base = "/maven/mvn/com/example/foo/1.0/foo-1.0.jar";

    for (ext, expected) in [
        ("sha1", expected_sha1(content)),
        ("sha256", expected_sha256(content)),
        ("sha512", expected_sha512(content)),
        ("md5", expected_md5(content)),
    ] {
        let res = router
            .clone()
            .oneshot(
                Request::get(format!("{base}.{ext}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{ext} sidecar → 200");
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain",
            "{ext} sidecar is text/plain"
        );
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            expected,
            "{ext} sidecar is the bare lowercase hex of the stored bytes"
        );
    }
}

/// `.sha256` short-circuits to the artifact's CAS ContentHash (no stream,
/// no cache entry written).
#[tokio::test]
async fn sha256_sidecar_is_cas_content_hash_and_not_cached() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let content = b"cas-hash-source";
    let artifact = insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        content,
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    let (st, body) = get(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha256").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        artifact.sha256_checksum.as_ref(),
        ".sha256 sidecar is exactly the CAS ContentHash"
    );
    // No `mavensum:...:sha256` cache entry — sha256 is served free.
    let key = format!("mavensum:{}:sha256", artifact.sha256_checksum.as_ref());
    assert!(
        mocks.ephemeral_evictable.get(&key).await.unwrap().is_none(),
        ".sha256 must NOT write a mavensum cache entry"
    );
}

/// A `.sha1` sidecar GET memoises the digest in the `mavensum:` keyspace,
/// and a second GET is served from cache (the cache entry pre-exists; the
/// served value matches what was memoised).
#[tokio::test]
async fn sha1_sidecar_is_memoised_and_second_get_hits_cache() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let content = b"memoise-me";
    let artifact = insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        content,
        QuarantineStatus::Released,
    );
    let router = router(ctx);
    let path = "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1";
    let cache_key = format!("mavensum:{}:sha1", artifact.sha256_checksum.as_ref());

    // Before any GET: no cache entry.
    assert!(
        mocks
            .ephemeral_evictable
            .get(&cache_key)
            .await
            .unwrap()
            .is_none(),
        "no mavensum entry before the first sidecar GET"
    );

    // First GET computes + memoises.
    let (st, body1) = get(&router, path).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(std::str::from_utf8(&body1).unwrap(), expected_sha1(content));

    // The cache now holds the digest.
    let cached = mocks
        .ephemeral_evictable
        .get(&cache_key)
        .await
        .unwrap()
        .expect("mavensum entry memoised after first GET");
    assert_eq!(
        std::str::from_utf8(&cached).unwrap(),
        expected_sha1(content),
        "memoised hex matches the computed digest"
    );

    // Cache-hit proof: overwrite the cache with a SENTINEL value; the
    // second GET must serve the SENTINEL (proving it read the cache and did
    // NOT re-hash the blob). The digest of immutable content can never
    // legitimately differ, so a divergent served value can only come from
    // the cache path.
    let sentinel = "cccccccccccccccccccccccccccccccccccccccc";
    mocks
        .ephemeral_evictable
        .put(
            &cache_key,
            Bytes::from_static(sentinel.as_bytes()),
            std::time::Duration::from_secs(3600),
        )
        .await
        .unwrap();

    let (st, body2) = get(&router, path).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        std::str::from_utf8(&body2).unwrap(),
        sentinel,
        "second GET is served from the mavensum cache (not a re-hash)"
    );
}

/// A sidecar GET of a QUARANTINED target inherits the file's 503 +
/// Retry-After and never leaks the digest.
#[tokio::test]
async fn sidecar_of_quarantined_file_is_503_no_digest_leak() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let content = b"held-bytes";
    let artifact = insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        content,
        QuarantineStatus::Quarantined,
    );
    let router = router(ctx);

    let res = router
        .clone()
        .oneshot(
            Request::get("/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE, "503");
    assert!(
        res.headers().get("Retry-After").is_some(),
        "Retry-After present"
    );
    let body = to_bytes(res.into_body(), 4096).await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(
        !text.contains(&expected_sha1(content)),
        "the held file's digest must NOT appear in the 503 body"
    );
    // The digest of a held version is never computed → no cache entry.
    let key = format!("mavensum:{}:sha1", artifact.sha256_checksum.as_ref());
    assert!(
        mocks.ephemeral_evictable.get(&key).await.unwrap().is_none(),
        "a held sidecar GET must not compute or memoise the digest"
    );
}

/// A sidecar GET of a REJECTED target inherits the file's 403.
#[tokio::test]
async fn sidecar_of_rejected_file_is_403() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"rejected-bytes",
        QuarantineStatus::Rejected,
    );
    let router = router(ctx);
    let (st, _) = get(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1").await;
    assert_eq!(st, StatusCode::FORBIDDEN, "rejected target → 403");
}

/// A HEAD on a sidecar returns 200 + text/plain headers and an empty body.
#[tokio::test]
async fn sidecar_head_returns_headers_no_body() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"head-bytes",
        QuarantineStatus::Released,
    );
    let router = router(ctx);
    let res = router
        .oneshot(
            Request::head("/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(CONTENT_TYPE).unwrap(), "text/plain");
    let body = to_bytes(res.into_body(), 4096).await.unwrap();
    assert!(body.is_empty(), "HEAD sidecar body is empty");
}

/// A client `.sha1` PUT is accepted and discarded: the subsequent sidecar
/// GET returns the SERVER-computed digest of the stored file, independent
/// of the (wrong) bytes the client PUT.
#[tokio::test]
async fn client_sidecar_put_discarded_get_returns_server_digest() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let jar = "/maven/mvn/com/example/foo/1.0/foo-1.0.jar";
    let content = b"server-authoritative";

    // Publish the real jar.
    assert_eq!(put(&router, jar, content).await, StatusCode::CREATED);
    // Client PUTs a WRONG sidecar digest — accepted and discarded.
    assert_eq!(
        put(
            &router,
            &format!("{jar}.sha1"),
            b"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        )
        .await,
        StatusCode::OK,
        "client sidecar PUT accepted"
    );

    // The GET returns the SERVER digest, not the client's wrong value.
    let (st, body) = get(&router, &format!("{jar}.sha1")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        expected_sha1(content),
        "served sidecar is the server-computed digest, not the client PUT"
    );
}

/// An A-level `maven-metadata.xml.sha1` GET returns the SHA-1 of the
/// server-generated A-level XML bytes (the same bytes the metadata GET
/// serves).
#[tokio::test]
async fn metadata_sidecar_matches_sha1_of_generated_a_level_xml() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"a",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    // Fetch the generated XML the metadata GET would serve.
    let (st, xml) = get(&router, "/maven/mvn/com/example/foo/maven-metadata.xml").await;
    assert_eq!(st, StatusCode::OK);

    // The sidecar GET must equal SHA-1 of exactly those bytes.
    let (st, body) = get(
        &router,
        "/maven/mvn/com/example/foo/maven-metadata.xml.sha1",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        expected_sha1(&xml),
        "metadata sidecar is SHA-1 over the generated A-level XML"
    );
}

/// Every metadata-sidecar algorithm (sha1, sha256, sha512, md5) returns the
/// digest of exactly the server-generated A-level XML bytes the metadata GET
/// serves. The plain sha1 case is pinned above; this exercises the other
/// three `serve_metadata_sidecar` → `digest_bytes` arms (notably `.sha256`,
/// which the stored-file path short-circuits but the generated-document path
/// must hash over the produced bytes).
#[tokio::test]
async fn metadata_sidecar_matches_every_algorithm_of_generated_a_level_xml() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        b"a",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    // The exact bytes the metadata GET serves are the hash oracle.
    let (st, xml) = get(&router, "/maven/mvn/com/example/foo/maven-metadata.xml").await;
    assert_eq!(st, StatusCode::OK);

    for (ext, expected) in [
        ("sha1", expected_sha1(&xml)),
        ("sha256", expected_sha256(&xml)),
        ("sha512", expected_sha512(&xml)),
        ("md5", expected_md5(&xml)),
    ] {
        let (st, body) = get(
            &router,
            &format!("/maven/mvn/com/example/foo/maven-metadata.xml.{ext}"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ext} metadata sidecar → 200");
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            expected,
            "{ext} metadata sidecar is the digest of the generated A-level XML"
        );
    }
}

/// A corrupt (non-utf8) cached sidecar value falls through and is recomputed:
/// the GET still serves the CORRECT digest, never the corrupt cache bytes.
/// Pins the `compute_or_cache_digest` non-utf8 cache-corruption fall-through.
#[tokio::test]
async fn sidecar_non_utf8_cache_value_falls_through_and_recomputes() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let content = b"recompute-after-corruption";
    let artifact = insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        content,
        QuarantineStatus::Released,
    );
    let router = router(ctx);
    let path = "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1";
    let cache_key = format!("mavensum:{}:sha1", artifact.sha256_checksum.as_ref());

    // Pre-seed the cache with a NON-utf8 (corrupt) value at the sidecar key.
    mocks
        .ephemeral_evictable
        .put(
            &cache_key,
            Bytes::from_static(&[0xff, 0xfe, 0x00, 0x80]),
            std::time::Duration::from_secs(3600),
        )
        .await
        .unwrap();

    // The GET must fall through the corrupt entry and recompute the digest.
    let (st, body) = get(&router, path).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        expected_sha1(content),
        "a non-utf8 cache value is treated as corruption and recomputed"
    );

    // The recompute also re-memoised a now-valid (utf8) digest.
    let cached = mocks
        .ephemeral_evictable
        .get(&cache_key)
        .await
        .unwrap()
        .expect("recompute re-memoises the digest");
    assert_eq!(
        std::str::from_utf8(&cached).unwrap(),
        expected_sha1(content),
        "the corrupt entry is overwritten with the correct hex"
    );
}

/// A metadata-sidecar GET for an unknown artifact is 404 (same as the plain
/// metadata GET) — the sidecar reuses the metadata producer's
/// unknown-artifact 404.
#[tokio::test]
async fn metadata_sidecar_unknown_artifact_is_404() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let (st, _) = get(
        &router,
        "/maven/mvn/com/example/nope/maven-metadata.xml.sha1",
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// coordinate validation reject → 400 maven.coordinate:
// ---------------------------------------------------------------------------

#[tokio::test]
async fn resolver_prefixes_probe_is_404_for_visible_and_missing_repos() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);

    let (visible_status, visible_body) = get(&router, "/maven/mvn/.meta/prefixes.txt").await;
    let (missing_status, missing_body) = get(&router, "/maven/missing/.meta/prefixes.txt").await;
    assert_eq!(visible_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(visible_body, missing_body);
    let body: serde_json::Value = serde_json::from_slice(&visible_body).unwrap();
    assert!(body["error"].as_str().unwrap().contains("Artifact"));

    let (other_status, other_body) = get(&router, "/maven/mvn/.meta/other.txt").await;
    assert_eq!(other_status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&other_body).contains("maven.coordinate"));
}

#[tokio::test]
async fn traversal_coordinate_get_is_400_maven_coordinate() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    // A `..` traversal segment in the artifactId position. The parser runs
    // validate_maven_coordinate, which rejects it before any lookup.
    let res = router
        .oneshot(
            Request::get("/maven/mvn/com/example/../1.0/foo-1.0.jar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), 4096).await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::BAD_REQUEST, "traversal → 400");
    assert!(
        text.contains("maven.coordinate"),
        "error body carries the maven.coordinate: prefix: {text}"
    );
}

#[tokio::test]
async fn traversal_coordinate_put_is_400_maven_coordinate() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let res = router
        .oneshot(
            Request::put("/maven/mvn/com/example/../1.0/foo-1.0.jar")
                .body(Body::from("x"))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), 4096).await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::BAD_REQUEST, "traversal PUT → 400");
    assert!(
        text.contains("maven.coordinate"),
        "maven.coordinate prefix: {text}"
    );
}

/// Re-PUT of an existing path with the same bytes (the idempotent
/// redeploy the ingest layer supports as same-path-same-hash dedup)
/// returns 200, not 201 (design §17). A real Maven SNAPSHOT redeploy
/// uploads NEW timestamped filenames (unique paths → 201 each); the
/// same-path-different-bytes case is a genuine `409 Conflict` at the
/// ingest layer, which is correct (immutable CAS path content).
#[tokio::test]
async fn idempotent_redeploy_same_path_same_bytes_returns_200() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let path = "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar";
    assert_eq!(
        put(&router, path, b"snap").await,
        StatusCode::CREATED,
        "first PUT → 201"
    );
    assert_eq!(
        put(&router, path, b"snap").await,
        StatusCode::OK,
        "idempotent re-PUT same path+bytes → 200"
    );
}

/// Same path with DIFFERENT bytes is a 409 Conflict at the ingest layer
/// (immutable CAS content) — pins the design §17 / §11 invariant.
#[tokio::test]
async fn redeploy_same_path_different_bytes_is_409_conflict() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let path = "/maven/mvn/com/example/foo/1.0/foo-1.0.jar";
    assert_eq!(put(&router, path, b"v1").await, StatusCode::CREATED);
    assert_eq!(
        put(&router, path, b"v2").await,
        StatusCode::CONFLICT,
        "same path, different bytes → 409 (immutable CAS content)"
    );
}

// ---------------------------------------------------------------------------
// SNAPSHOT serving (Item 8, design §7)
// ---------------------------------------------------------------------------
//
// Snapshot deploys store ONLY timestamped files under the base
// `X-SNAPSHOT` group (`foo-1.0-{yyyyMMdd.HHmmss}-{N}[-classifier].ext`); the
// V-level `maven-metadata.xml` and the unresolved `foo-1.0-SNAPSHOT.jar`
// form are both server-side derived from those stored rows.

/// Seed one stored timestamped snapshot build under the base `-SNAPSHOT`
/// group, the way Item 6 ingest stores them: group version = base
/// `X-SNAPSHOT`; the file `path` keeps the timestamped filename.
#[allow(clippy::too_many_arguments)]
fn insert_snapshot_build(
    mocks: &MockPorts,
    repo_id: Uuid,
    name: &str,                 // GA, e.g. "com.example:foo"
    base_version: &str,         // "1.0-SNAPSHOT"
    timestamped_filename: &str, // "foo-1.0-20231201.120000-3.jar"
    content: &[u8],
    status: QuarantineStatus,
) -> Artifact {
    // The stored directory is `{group-slashes}/{artifactId}/{base}/`.
    let (group, artifact_id) = name.split_once(':').unwrap();
    let group_path = group.replace('.', "/");
    let path = format!("{group_path}/{artifact_id}/{base_version}/{timestamped_filename}");
    insert_file(mocks, repo_id, name, base_version, &path, content, status)
}

/// Deploying two timestamped builds of the main jar (different
/// `(timestamp, buildNumber)`) plus a `-sources` build → the V-level
/// `maven-metadata.xml` GET: `<snapshot>` reflects the LATEST build's dotted
/// timestamp + buildNumber; `<snapshotVersions>` carries one entry per
/// `(classifier, extension)` pointing at the most-recent `value`; the two
/// timestamp formats (dotted vs non-dotted) are correct.
#[tokio::test]
async fn v_level_metadata_reflects_latest_build_per_classifier_extension() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    // Two main-jar builds (build 1 then build 3 — keep 3) + one sources jar.
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231201.120000-1.jar",
        b"jar-build-1",
        QuarantineStatus::Released,
    );
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231205.080000-3.jar",
        b"jar-build-3",
        QuarantineStatus::Released,
    );
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231202.090000-2-sources.jar",
        b"sources-build-2",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    let (st, body) = get(
        &router,
        "/maven/mvn/com/example/foo/1.0-SNAPSHOT/maven-metadata.xml",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let xml = std::str::from_utf8(&body).unwrap();

    // Header carries the base version.
    assert_eq!(extract_one(xml, "groupId"), Some("com.example"));
    assert_eq!(extract_one(xml, "artifactId"), Some("foo"));
    assert_eq!(extract_one(xml, "version"), Some("1.0-SNAPSHOT"));

    // <snapshot> block = the HIGHEST build overall (the main jar build 3 at
    // 20231205.080000). The timestamp is the DOTTED form.
    assert_eq!(
        extract_one(xml, "timestamp"),
        Some("20231205.080000"),
        "snapshot/timestamp = highest build, dotted: {xml}"
    );
    assert_eq!(extract_one(xml, "buildNumber"), Some("3"));

    // Exactly two <snapshotVersion> blocks (main jar + sources jar).
    let extensions = extract_all(xml, "extension");
    assert_eq!(extensions.len(), 2, "one snapshotVersion per key: {xml}");

    // The main jar resolves to its MOST-RECENT build (build 3), the older
    // build 1 must be dropped.
    let values = extract_all(xml, "value");
    assert!(
        values.contains(&"1.0-20231205.080000-3"),
        "main-jar value = most-recent build: {values:?}"
    );
    assert!(
        !values.contains(&"1.0-20231201.120000-1"),
        "older main-jar build dropped: {values:?}"
    );
    assert!(
        values.contains(&"1.0-20231202.090000-2"),
        "sources value present: {values:?}"
    );

    // The sources classifier is present (exactly once).
    assert_eq!(extract_all(xml, "classifier"), vec!["sources"]);

    // Two distinct timestamp formats: <snapshot><timestamp> dotted;
    // every <updated>/<lastUpdated> non-dotted.
    let updated = extract_all(xml, "updated");
    assert!(
        updated.iter().all(|u| !u.contains('.')),
        "<updated> must be NON-dotted: {updated:?}"
    );
    assert!(
        updated.contains(&"20231205080000"),
        "main jar updated is the non-dotted form: {updated:?}"
    );
    let last_updated = extract_one(xml, "lastUpdated").unwrap();
    assert!(
        !last_updated.contains('.'),
        "lastUpdated non-dotted: {last_updated}"
    );
    // lastUpdated = max updated across builds (build 3 at 20231205).
    assert_eq!(last_updated, "20231205080000");
}

/// Multi-classifier divergent-timestamp: the main jar and the `-sources`
/// jar carry DIFFERENT latest timestamps; each resolves to its own
/// most-recent build independently.
#[tokio::test]
async fn v_level_multi_classifier_divergent_timestamps_resolve_independently() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    // Main jar's latest is build 3 (earlier day); sources' latest is build 5
    // (later day) — divergent timestamps.
    for (fname, body) in [
        ("foo-1.0-20231201.120000-3.jar", &b"main3"[..]),
        ("foo-1.0-20231201.120000-3-sources.jar", &b"src3"[..]),
        ("foo-1.0-20231210.090000-5-sources.jar", &b"src5"[..]),
    ] {
        insert_snapshot_build(
            &mocks,
            repo.id,
            "com.example:foo",
            "1.0-SNAPSHOT",
            fname,
            body,
            QuarantineStatus::Released,
        );
    }
    let router = router(ctx);

    let (st, body) = get(
        &router,
        "/maven/mvn/com/example/foo/1.0-SNAPSHOT/maven-metadata.xml",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let xml = std::str::from_utf8(&body).unwrap();

    let values = extract_all(xml, "value");
    // Main jar = build 3 (20231201); sources = build 5 (20231210).
    assert!(
        values.contains(&"1.0-20231201.120000-3"),
        "main jar resolves to its own latest (build 3): {values:?}"
    );
    assert!(
        values.contains(&"1.0-20231210.090000-5"),
        "sources resolves to its own (later) latest (build 5): {values:?}"
    );
    // Document <snapshot> block = the SINGLE highest build overall = sources
    // build 5 at 20231210.
    assert_eq!(extract_one(xml, "timestamp"), Some("20231210.090000"));
    assert_eq!(extract_one(xml, "buildNumber"), Some("5"));
}

/// A V-level metadata GET for an UNKNOWN base-snapshot artifact (no stored
/// rows for that version) → 404.
#[tokio::test]
async fn v_level_metadata_unknown_snapshot_is_404() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let (st, _) = get(
        &router,
        "/maven/mvn/com/example/nope/9.9-SNAPSHOT/maven-metadata.xml",
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

/// Unresolved GET `foo-1.0-SNAPSHOT.jar` resolves to the highest timestamped
/// build and streams ITS bytes; `foo-1.0-SNAPSHOT-sources.jar` resolves to
/// the sources build.
#[tokio::test]
async fn unresolved_snapshot_get_resolves_to_latest_build_and_streams_bytes() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231201.120000-1.jar",
        b"main-old",
        QuarantineStatus::Released,
    );
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231205.080000-3.jar",
        b"main-latest",
        QuarantineStatus::Released,
    );
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231202.090000-2-sources.jar",
        b"sources-bytes",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    // The unresolved main jar resolves to the LATEST build (build 3).
    let (st, body) = get(
        &router,
        "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body, b"main-latest",
        "unresolved jar serves the highest timestamped build's bytes"
    );

    // The unresolved sources jar resolves to the sources build.
    let (st, body) = get(
        &router,
        "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT-sources.jar",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body, b"sources-bytes",
        "unresolved sources jar serves the sources build's bytes"
    );
}

/// An unresolved SNAPSHOT GET against an UNKNOWN base (no builds stored) →
/// 404.
#[tokio::test]
async fn unresolved_snapshot_get_unknown_base_is_404() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let (st, _) = get(
        &router,
        "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar",
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "unknown snapshot base → 404");
}

/// An unresolved SNAPSHOT GET that resolves to a QUARANTINED build inherits
/// the build's status gate: 503 + Retry-After (the gate applies
/// post-resolution).
#[tokio::test]
async fn unresolved_snapshot_get_resolved_build_quarantined_is_503() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    // The single (latest) build is quarantined.
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231205.080000-3.jar",
        b"held",
        QuarantineStatus::Quarantined,
    );
    let router = router(ctx);

    let res = router
        .oneshot(
            Request::get("/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "resolved-but-quarantined build → 503 (status gate post-resolution)"
    );
    assert!(res.headers().get("Retry-After").is_some());
}

/// The base `X-SNAPSHOT` appears in the A-level `<versions>` alongside
/// release versions — the stored rows' `version` is the base, so the A-level
/// source lists it (deduped to a single entry across the timestamped
/// builds).
#[tokio::test]
async fn a_level_versions_includes_snapshot_base() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    // A release version + multiple timestamped builds of one base SNAPSHOT.
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "0.9",
        "com/example/foo/0.9/foo-0.9.jar",
        b"rel",
        QuarantineStatus::Released,
    );
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231201.120000-1.jar",
        b"snap1",
        QuarantineStatus::Released,
    );
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231205.080000-3.jar",
        b"snap3",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    let (st, body) = get(&router, "/maven/mvn/com/example/foo/maven-metadata.xml").await;
    assert_eq!(st, StatusCode::OK);
    let xml = std::str::from_utf8(&body).unwrap();

    let versions = extract_all(xml, "version");
    // The base -SNAPSHOT appears EXACTLY ONCE (deduped across builds), in
    // Maven order after the release (0.9 < 1.0-SNAPSHOT).
    assert_eq!(
        versions,
        vec!["0.9", "1.0-SNAPSHOT"],
        "A-level lists the base -SNAPSHOT once, alongside the release: {xml}"
    );
    // latest = highest overall (the snapshot); release = highest non-snapshot.
    assert_eq!(extract_one(xml, "latest"), Some("1.0-SNAPSHOT"));
    assert_eq!(extract_one(xml, "release"), Some("0.9"));
}

/// End-to-end via the PUT path: `mvn deploy`-shaped uploads of timestamped
/// builds (any order, with sidecars + V-level metadata accepted-discarded)
/// produce a correct server-generated V-level document and a resolvable
/// unresolved GET — proving Item 6 ingest + Item 8 serve compose.
#[tokio::test]
async fn snapshot_deploy_put_then_v_level_and_unresolved_get() {
    let (ctx, mocks) = build_mock_ctx(handle());
    insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let router = router(ctx);
    let dir = "/maven/mvn/com/example/foo/1.0-SNAPSHOT";

    // A mvn-deploy-shaped sequence: two timestamped jar builds + a pom build,
    // their sidecars, and the V-level metadata (accepted-discarded).
    assert_eq!(
        put(
            &router,
            &format!("{dir}/foo-1.0-20231201.120000-1.jar"),
            b"build1"
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(
            &router,
            &format!("{dir}/foo-1.0-20231201.120000-1.jar.sha1"),
            b"clientsha"
        )
        .await,
        StatusCode::OK,
        "sidecar PUT accepted-discarded"
    );
    assert_eq!(
        put(
            &router,
            &format!("{dir}/foo-1.0-20231205.080000-2.jar"),
            b"build2"
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(
            &router,
            &format!("{dir}/foo-1.0-20231205.080000-2.pom"),
            b"<project/>"
        )
        .await,
        StatusCode::CREATED
    );
    // V-level client metadata PUT accepted-discarded.
    assert_eq!(
        put(
            &router,
            &format!("{dir}/maven-metadata.xml"),
            b"<metadata/>"
        )
        .await,
        StatusCode::OK,
        "V-level metadata PUT accepted-discarded"
    );

    // Server-generated V-level metadata reflects the LATEST jar build (build
    // 2 at 20231205) + the pom build.
    let (st, body) = get(&router, &format!("{dir}/maven-metadata.xml")).await;
    assert_eq!(st, StatusCode::OK);
    let xml = std::str::from_utf8(&body).unwrap();
    assert_eq!(extract_one(xml, "version"), Some("1.0-SNAPSHOT"));
    // Highest build overall = build 2 (20231205) — both the jar and pom share
    // that timestamp/build, so the <snapshot> block points there.
    assert_eq!(extract_one(xml, "timestamp"), Some("20231205.080000"));
    assert_eq!(extract_one(xml, "buildNumber"), Some("2"));
    let values = extract_all(xml, "value");
    assert!(
        values.contains(&"1.0-20231205.080000-2"),
        "latest jar build value present: {values:?}"
    );
    assert!(
        !values.contains(&"1.0-20231201.120000-1"),
        "older jar build dropped from snapshotVersions: {values:?}"
    );
    // jar + pom keys → two snapshotVersion blocks.
    let extensions = extract_all(xml, "extension");
    let ext_set: std::collections::BTreeSet<&str> = extensions.iter().copied().collect();
    assert!(ext_set.contains("jar"), "jar key present: {ext_set:?}");
    assert!(ext_set.contains("pom"), "pom key present: {ext_set:?}");

    // The unresolved GET serves the LATEST jar build's bytes.
    let (st, body) = get(&router, &format!("{dir}/foo-1.0-SNAPSHOT.jar")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"build2", "unresolved jar = latest timestamped build");
}

// ---------------------------------------------------------------------------
// sidecar × unresolved SNAPSHOT — both branches inherit ONE resolution
// ---------------------------------------------------------------------------
//
// `serve_file` resolves the mutable version ONCE, on the path that names the
// content file, and hands the result to whichever branch runs. These tests
// hold the invariant `non_servable_response`'s doc states: the file GET and
// the checksum-sidecar GET resolve the same target artifact and reach the
// same answer (design §11). The agreement is asserted BETWEEN the two
// responses — a sidecar that resolved a different build (or none) fails here.

/// A `foo-1.0-SNAPSHOT.jar.{algo}` GET against a repo holding only
/// TIMESTAMPED builds serves the digest of exactly the build the
/// `foo-1.0-SNAPSHOT.jar` GET serves — for all four algorithms.
///
/// Two builds with different bytes are stored, so "the sidecar resolved the
/// other build" is a divergence this test sees. Before the single-resolution
/// dispatch the sidecar branch returned ahead of the resolver and this GET
/// 404'd: the jar served and its checksum did not.
#[tokio::test]
async fn unresolved_snapshot_sidecar_agrees_with_the_file_get_for_every_algorithm() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231201.120000-1.jar",
        b"main-old",
        QuarantineStatus::Released,
    );
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231205.080000-3.jar",
        b"main-latest",
        QuarantineStatus::Released,
    );
    let router = router(ctx);
    let unresolved = "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar";

    // The file GET is the oracle's input: whatever build it resolved, the
    // sidecar must digest THOSE bytes.
    let (st, served) = get(&router, unresolved).await;
    assert_eq!(st, StatusCode::OK, "the unresolved file GET resolves");
    assert_eq!(
        served, b"main-latest",
        "the file GET resolves the highest (timestamp, buildNumber) build"
    );

    // Every algorithm, paired with the digest of the bytes the FILE GET
    // served — so the expectation is "the digest of what the file GET
    // answered", never a literal.
    for (algo, expected) in [
        ("sha1", expected_sha1(&served)),
        ("sha256", expected_sha256(&served)),
        ("sha512", expected_sha512(&served)),
        ("md5", expected_md5(&served)),
    ] {
        let res = router
            .clone()
            .oneshot(
                Request::get(format!("{unresolved}.{algo}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "{algo} sidecar of an unresolved SNAPSHOT must resolve like the file GET"
        );
        assert_eq!(
            res.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain",
            "{algo} sidecar is text/plain"
        );
        let body = to_bytes(res.into_body(), 4096).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            expected,
            "{algo} sidecar must be the digest of the bytes the file GET served"
        );
    }
}

/// A held resolved build: the sidecar answers exactly what the file GET
/// answers — same status, same `Retry-After` — and the digest is never
/// computed (no `mavensum:` entry).
///
/// The window anchor is backdated past the default observation window so the
/// advertised `Retry-After` is the configured floor, a fixed number both
/// responses must carry identically (an in-window hold would derive its
/// seconds from `Utc::now()` at each call).
#[tokio::test]
async fn unresolved_snapshot_sidecar_inherits_the_file_gets_answer_for_a_held_build() {
    for status in [QuarantineStatus::Quarantined, QuarantineStatus::Rejected] {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
        let content = b"held-build-bytes";
        let mut build = insert_snapshot_build(
            &mocks,
            repo.id,
            "com.example:foo",
            "1.0-SNAPSHOT",
            "foo-1.0-20231205.080000-3.jar",
            content,
            status,
        );
        // Anchor the observation window in the past so the hold's remaining
        // seconds are below the floor and the floor is what is advertised.
        build.quarantine_window_start = Some(chrono::Utc::now() - chrono::Duration::days(2));
        mocks.artifacts.insert(build.clone());
        let floor = ctx.quarantine_retry_after_floor_secs.get();
        let router = router(ctx);
        let unresolved = "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar";

        let file_res = router
            .clone()
            .oneshot(Request::get(unresolved).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let file_status = file_res.status();
        let file_retry_after = file_res
            .headers()
            .get("Retry-After")
            .map(|v| v.to_str().unwrap().to_string());
        assert_ne!(
            file_status,
            StatusCode::OK,
            "{status:?}: the resolved build is not servable"
        );

        let side_res = router
            .clone()
            .oneshot(
                Request::get(format!("{unresolved}.sha1"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let side_retry_after = side_res
            .headers()
            .get("Retry-After")
            .map(|v| v.to_str().unwrap().to_string());
        assert_eq!(
            side_res.status(),
            file_status,
            "{status:?}: the sidecar must answer the file GET's status, not a 404 \
             from an unresolved path"
        );
        assert_eq!(
            side_retry_after, file_retry_after,
            "{status:?}: the sidecar must carry the file GET's Retry-After"
        );
        if status == QuarantineStatus::Quarantined {
            assert_eq!(
                file_retry_after.as_deref(),
                Some(floor.to_string().as_str()),
                "an elapsed-window hold advertises the configured floor"
            );
        }

        // The digest of a held build is never computed, so nothing is
        // memoised and nothing leaks into the refusal body.
        let body = to_bytes(side_res.into_body(), 4096).await.unwrap();
        assert!(
            !String::from_utf8_lossy(&body).contains(&expected_sha1(content)),
            "{status:?}: the held build's digest must not appear in the refusal"
        );
        let key = format!("mavensum:{}:sha1", build.sha256_checksum.as_ref());
        assert!(
            mocks.ephemeral_evictable.get(&key).await.unwrap().is_none(),
            "{status:?}: a held sidecar GET must not compute or memoise the digest"
        );
    }
}

/// No stored build matches the requested `(classifier, extension)` → the
/// sidecar 404s exactly as the file GET falls through. Covered twice: a base
/// with builds of a DIFFERENT extension (the resolver runs and matches
/// nothing) and a base with no builds at all.
#[tokio::test]
async fn unresolved_snapshot_sidecar_with_no_matching_build_is_404_like_the_file_get() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    // Only `.jar` builds are stored.
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0-SNAPSHOT",
        "foo-1.0-20231205.080000-3.jar",
        b"jar-only",
        QuarantineStatus::Released,
    );
    let router = router(ctx);

    for unresolved in [
        // A build exists for this base — but for another extension.
        "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.pom",
        // A classifier nothing was deployed under.
        "/maven/mvn/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT-sources.jar",
        // No builds at all under this base.
        "/maven/mvn/com/example/bar/2.0-SNAPSHOT/bar-2.0-SNAPSHOT.jar",
    ] {
        let (file_st, _) = get(&router, unresolved).await;
        let (side_st, _) = get(&router, &format!("{unresolved}.sha1")).await;
        assert_eq!(
            file_st,
            StatusCode::NOT_FOUND,
            "{unresolved}: no matching build → the file GET 404s"
        );
        assert_eq!(
            side_st, file_st,
            "{unresolved}: the sidecar must answer the file GET's status"
        );
    }
}

/// The resolver's pre-filters cost a release / already-timestamped sidecar
/// NOTHING: neither takes the extra `find_by_name_in_repo` group read.
///
/// The probe is an armed one-shot failure on that read. A release sidecar and
/// a timestamped sidecar must both serve while it is armed (the read never
/// happened); the unresolved sidecar afterwards consumes it, which is what
/// proves the probe was live rather than mis-wired.
#[tokio::test]
async fn release_and_timestamped_sidecars_take_no_group_read() {
    let (ctx, mocks) = build_mock_ctx(handle());
    let repo = insert_repo(&mocks, "mvn", RepositoryFormat::Maven);
    let release = b"release-bytes";
    insert_file(
        &mocks,
        repo.id,
        "com.example:foo",
        "1.0",
        "com/example/foo/1.0/foo-1.0.jar",
        release,
        QuarantineStatus::Released,
    );
    let timestamped = b"timestamped-bytes";
    insert_snapshot_build(
        &mocks,
        repo.id,
        "com.example:foo",
        "2.0-SNAPSHOT",
        "foo-2.0-20231205.080000-3.jar",
        timestamped,
        QuarantineStatus::Released,
    );
    // One armed failure on the group read, consumed by the FIRST caller that
    // reaches it.
    mocks
        .artifacts
        .fail_next_find_by_name_in_repo(hort_domain::error::DomainError::Conflict(
            "group read must not happen for a concrete path".into(),
        ));
    let router = router(ctx);

    let (st, body) = get(&router, "/maven/mvn/com/example/foo/1.0/foo-1.0.jar.sha1").await;
    assert_eq!(
        st,
        StatusCode::OK,
        "a release sidecar must not reach the group read"
    );
    assert_eq!(std::str::from_utf8(&body).unwrap(), expected_sha1(release));

    let (st, body) = get(
        &router,
        "/maven/mvn/com/example/foo/2.0-SNAPSHOT/foo-2.0-20231205.080000-3.jar.sha1",
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "an already-timestamped sidecar must not reach the group read"
    );
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        expected_sha1(timestamped)
    );

    // The armed failure is still queued — the unresolved sidecar is the one
    // request that does take the group read, and it consumes it.
    let (st, _) = get(
        &router,
        "/maven/mvn/com/example/foo/2.0-SNAPSHOT/foo-2.0-SNAPSHOT.jar.sha1",
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "the armed group-read failure was still waiting: the two sidecars above \
         took zero group reads"
    );
}

// ---------------------------------------------------------------------------
// Proxy-repo pull-through wiring (Item 9, design §8, ADR 0033)
// ---------------------------------------------------------------------------
//
// Regression coverage for the cache-miss + Proxy branch in `serve_file`. The
// fixture loop mirrors `upstream_pull::tests`: seed a Maven Proxy repo +
// upstream mapping, preload the strongest sidecar + the artifact body on the
// mock upstream proxy, then exercise the GET route end-to-end. A Proxy cache
// miss routes through `try_upstream_maven_pull`, verifies + ingests the
// fetched bytes, and serves them through the existing quarantine + streaming
// path (200 on the happy path). Hosted repos must NOT enter the Proxy branch.

mod proxy_pull_through {
    use chrono::Utc;
    use hort_domain::entities::managed_by::ManagedBy;
    use hort_domain::ports::repository_upstream_mapping_repository::{
        RepositoryUpstreamMapping, UpstreamAuth,
    };

    use super::*;

    fn proxy_repo(mocks: &MockPorts, key: &str) -> Repository {
        proxy_repo_with_format(mocks, key, RepositoryFormat::Maven)
    }

    /// A proxy repository declared under `format` — the Maven key itself or
    /// one of the keys the Maven handler registers as an alias.
    fn proxy_repo_with_format(
        mocks: &MockPorts,
        key: &str,
        format: RepositoryFormat,
    ) -> Repository {
        let mut repo = sample_repository();
        repo.key = key.to_string();
        repo.format = format;
        repo.repo_type = RepositoryType::Proxy;
        repo.upstream_url = Some("https://repo1.maven.org/maven2".into());
        mocks.repositories.insert(repo.clone());
        repo
    }

    fn seed_mapping(mocks: &MockPorts, repo_id: Uuid) {
        seed_mapping_with_not_found_ttl(mocks, repo_id, None);
    }

    fn seed_mapping_with_not_found_ttl(
        mocks: &MockPorts,
        repo_id: Uuid,
        not_found_cache_seconds: Option<u32>,
    ) {
        let now = Utc::now();
        mocks.upstream_resolver.insert(RepositoryUpstreamMapping {
            id: Uuid::new_v4(),
            repository_id: repo_id,
            path_prefix: "".into(),
            upstream_url: "https://repo1.maven.org/maven2".into(),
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

    fn sha256_hex(content: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(content))
    }

    const REL: &str = "com/example/foo/1.0/foo-1.0.jar";

    /// A Proxy repo's unresolved-SNAPSHOT **sidecar** is answered from the
    /// locally-cached timestamped builds exactly as a hosted repo's is — the
    /// single resolution runs for every non-virtual repo type. A local miss
    /// stays a 404 and makes NO upstream request: the sidecar branch returns
    /// ahead of the pull-through dispatch, which applies to artifact FILES
    /// only (design §8).
    #[tokio::test]
    async fn proxy_unresolved_snapshot_sidecar_serves_the_cached_build_and_never_pulls() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo(&mocks, "mvn-proxy");
        seed_mapping(&mocks, repo.id);
        insert_snapshot_build(
            &mocks,
            repo.id,
            "com.example:foo",
            "1.0-SNAPSHOT",
            "foo-1.0-20231205.080000-3.jar",
            b"cached-timestamped-build",
            QuarantineStatus::Released,
        );
        let router = router(ctx);
        let unresolved = "/maven/mvn-proxy/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar";

        let (st, served) = get(&router, unresolved).await;
        assert_eq!(st, StatusCode::OK, "the cached build serves on a proxy");
        let (st, body) = get(&router, &format!("{unresolved}.sha1")).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "a cached build's sidecar resolves on a proxy too"
        );
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            expected_sha1(&served),
            "the proxy sidecar is the digest of the bytes the file GET served"
        );

        // A base with nothing cached locally: 404, and no upstream leg.
        let (st, _) = get(
            &router,
            "/maven/mvn-proxy/com/example/bar/2.0-SNAPSHOT/bar-2.0-SNAPSHOT.jar.sha1",
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "nothing cached → 404");
        assert_eq!(
            mocks.upstream_proxy.metadata_calls(),
            0,
            "a sidecar GET must never enter the pull-through path"
        );
    }

    /// Proxy cache miss + happy upstream → 200 with the verified bytes.
    #[tokio::test]
    async fn proxy_cache_miss_success_returns_200() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo(&mocks, "mvn-mirror");
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{REL}.sha256"),
            sha256_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.insert_artifact("", REL, body.clone());

        let router = router(ctx);
        let (st, got) = get(&router, &format!("/maven/mvn-mirror/{REL}")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(got, body, "pulled + verified bytes are served");
    }

    /// A pull-through into a `gradle` proxy — a key the Maven handler
    /// registers as an alias — verifies, ingests and serves exactly as a
    /// `maven` proxy does, and the row and its group are stored under the
    /// proxy's own format. The download route's coordinates come from
    /// `MavenFormatHandler::parse_download_path`, which names the Maven
    /// protocol because a path names no repository; ingest refuses
    /// coordinates whose format is not the target repository's, so passing
    /// them on unchanged answered 500.
    #[tokio::test]
    async fn alias_proxy_cache_miss_pulls_through_under_the_repositorys_format() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo_with_format(&mocks, "gradle-mirror", RepositoryFormat::Gradle);
        seed_mapping(&mocks, repo.id);

        let body = b"the actual jar body".to_vec();
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{REL}.sha256"),
            sha256_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.insert_artifact("", REL, body.clone());

        let router = router(ctx);
        let (st, got) = get(&router, &format!("/maven/gradle-mirror/{REL}")).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "pull-through into a gradle proxy answered {st} {}",
            String::from_utf8_lossy(&got)
        );
        assert_eq!(got, body, "pulled + verified bytes are served");

        let stored = mocks.lifecycle.committed_transitions();
        assert_eq!(stored.len(), 1, "exactly one artifact was committed");
        let metadata = stored[0]
            .2
            .as_ref()
            .expect("ingest commits the metadata row");
        assert_eq!(metadata.format, RepositoryFormat::Gradle);
        let group = mocks
            .artifact_groups
            .find_by_member(stored[0].0.id)
            .await
            .unwrap()
            .expect("the pulled jar belongs to a group");
        assert_eq!(
            group.coords.format,
            RepositoryFormat::Gradle,
            "the jar's group is keyed under the proxy's format"
        );
    }

    /// The same pull reached through a `gradle` virtual: the walk resolves
    /// the `gradle` proxy member and pulls into it, so the row is stored
    /// under the member's format.
    #[tokio::test]
    async fn alias_virtual_pulls_through_its_alias_proxy_member() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let member = proxy_repo_with_format(&mocks, "gradle-mirror", RepositoryFormat::Gradle);
        seed_mapping(&mocks, member.id);
        let mut virt = sample_repository();
        virt.key = "gradle-virt".to_string();
        virt.format = RepositoryFormat::Gradle;
        virt.repo_type = RepositoryType::Virtual;
        mocks.repositories.insert(virt.clone());
        mocks.repositories.seed_virtual_member(virt.id, member.id);

        let body = b"the actual jar body".to_vec();
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{REL}.sha256"),
            sha256_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.insert_artifact("", REL, body.clone());

        let router = router(ctx);
        let (st, got) = get(&router, &format!("/maven/gradle-virt/{REL}")).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "pull-through via a gradle virtual answered {st} {}",
            String::from_utf8_lossy(&got)
        );
        assert_eq!(got, body);

        let stored = mocks.lifecycle.committed_transitions();
        assert_eq!(stored.len(), 1, "exactly one artifact was committed");
        assert_eq!(
            stored[0].0.repository_id, member.id,
            "pulled into the member"
        );
        let metadata = stored[0]
            .2
            .as_ref()
            .expect("ingest commits the metadata row");
        assert_eq!(metadata.format, RepositoryFormat::Gradle);
    }

    /// A virtual of every derived format reads from a hosted **and** a
    /// pull-through proxy member of its own format, on both paths: the jar
    /// download, and the A-level `maven-metadata.xml` the virtual
    /// aggregates. The hosted member owns `foo` and the proxy serves `bar`,
    /// so neither name is pinned away from the member that holds it. The
    /// proxy pull lands in the member under the member's format.
    #[tokio::test]
    async fn every_derived_virtual_format_reads_hosted_and_proxy_members_on_both_paths() {
        for format in &virtual_repo::derived_virtual_formats() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let hosted = insert_repo(&mocks, "hosted", format.clone());
            insert_file(
                &mocks,
                hosted.id,
                "com.example:foo",
                "1.0",
                REL,
                b"from-hosted",
                QuarantineStatus::Released,
            );
            let proxy = proxy_repo_with_format(&mocks, "proxy", format.clone());
            seed_mapping(&mocks, proxy.id);
            let bar = "com/example/bar/2.0/bar-2.0.jar";
            let body = b"BAR-FROM-UPSTREAM".to_vec();
            mocks.upstream_proxy.insert_metadata(
                "",
                &format!("{bar}.sha256"),
                sha256_hex(&body).into_bytes(),
            );
            mocks.upstream_proxy.insert_artifact("", bar, body.clone());
            let mut virt = insert_virtual_over(&mocks, "virt", &[&hosted, &proxy]);
            virt.format = format.clone();
            mocks.repositories.insert(virt);
            let router = router(ctx);

            let (st, got) = get(&router, &format!("/maven/virt/{REL}")).await;
            assert_eq!(st, StatusCode::OK, "{format}: hosted download");
            assert_eq!(got, b"from-hosted", "{format}");

            let (st, got) = get(&router, &format!("/maven/virt/{bar}")).await;
            assert_eq!(
                st,
                StatusCode::OK,
                "{format}: proxy download {}",
                String::from_utf8_lossy(&got)
            );
            assert_eq!(got, body, "{format}: the upstream's bytes");
            let stored = mocks.lifecycle.committed_transitions();
            assert_eq!(stored.len(), 1, "{format}: one pulled row");
            assert_eq!(
                stored[0].0.repository_id, proxy.id,
                "{format}: into the member"
            );
            let metadata = stored[0]
                .2
                .as_ref()
                .expect("ingest commits the metadata row");
            assert_eq!(
                &metadata.format, format,
                "{format}: under the member's format"
            );

            for (artifact, version, from) in [("foo", "1.0", "hosted"), ("bar", "2.0", "proxy")] {
                let (st, xml) = get(
                    &router,
                    &format!("/maven/virt/com/example/{artifact}/maven-metadata.xml"),
                )
                .await;
                let xml = String::from_utf8_lossy(&xml);
                assert_eq!(st, StatusCode::OK, "{format}: {from} metadata {xml}");
                assert!(
                    xml.contains(&format!("<version>{version}</version>")),
                    "{format}: the {from} member's {artifact} {version} is listed: {xml}"
                );
            }
        }
    }

    /// Proxy cache miss with NO sidecar upstream → 502 (unproxiable, ADR 0006).
    #[tokio::test]
    async fn proxy_cache_miss_no_sidecar_returns_502() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo(&mocks, "mvn-mirror");
        seed_mapping(&mocks, repo.id);

        // Body present but no sidecar → unproxiable.
        mocks
            .upstream_proxy
            .insert_artifact("", REL, b"unverifiable".to_vec());

        let router = router(ctx);
        let (st, _) = get(&router, &format!("/maven/mvn-mirror/{REL}")).await;
        assert_eq!(st, StatusCode::BAD_GATEWAY);
    }

    /// Proxy cache miss with a tampered body (sidecar ≠ bytes) → 502, nothing
    /// served.
    #[tokio::test]
    async fn proxy_cache_miss_checksum_mismatch_returns_502() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo(&mocks, "mvn-mirror");
        seed_mapping(&mocks, repo.id);

        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{REL}.sha256"),
            sha256_hex(b"different bytes").into_bytes(),
        );
        mocks
            .upstream_proxy
            .insert_artifact("", REL, b"actual bytes".to_vec());

        let router = router(ctx);
        let (st, _) = get(&router, &format!("/maven/mvn-mirror/{REL}")).await;
        assert_eq!(st, StatusCode::BAD_GATEWAY);
    }

    /// Proxy cache miss where the upstream artifact body is absent (404) → 404.
    #[tokio::test]
    async fn proxy_cache_miss_upstream_artifact_404_returns_404() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo(&mocks, "mvn-mirror");
        seed_mapping(&mocks, repo.id);

        // Sidecar resolves but the artifact body is not seeded.
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{REL}.sha256"),
            sha256_hex(b"whatever").into_bytes(),
        );

        let router = router(ctx);
        let (st, _) = get(&router, &format!("/maven/mvn-mirror/{REL}")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    /// Proxy cache miss where the upstream has NEITHER a sidecar NOR the
    /// artifact → 404, the same answer the metadata path gives for a
    /// coordinate this upstream does not carry. The sidecar leg runs first,
    /// so before the exhaustion was classified this miss reached the client
    /// as the `upstream publishes no usable checksum` 502.
    #[tokio::test]
    async fn proxy_cache_miss_no_sidecar_and_no_artifact_returns_404() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo(&mocks, "mvn-mirror");
        seed_mapping(&mocks, repo.id);

        // Nothing seeded upstream at all.
        let router = router(ctx);
        let (st, _) = get(&router, &format!("/maven/mvn-mirror/{REL}")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    /// The per-upstream negative-cache TTL, **measured end to end**
    /// through the serve route for both shapes of mapping.
    ///
    /// The route is driven for a coordinate the upstream carries
    /// neither a sidecar nor a body for — the plain miss — and the
    /// window the pull actually wrote is then read back out of the same
    /// `EphemeralStore` the `PullDedup` instance uses. Nothing here is
    /// asserted from the configured value: the expiry comes from the
    /// stored record, so a mapping declaring an hour has to really
    /// produce an hour and a mapping declaring nothing has to really
    /// produce the deployment default.
    ///
    /// The window read is the `.sha512` sidecar leg's — the first fetch
    /// a Maven pull issues, and the one a miss 404s on — which is also
    /// what demonstrates the field reaches the *metadata* entry point
    /// and not only the blob one.
    #[tokio::test]
    async fn per_upstream_not_found_ttl_is_measured_on_the_served_window() {
        for (declared, expected_secs, label) in [
            (Some(3600u32), 3600u64, "per-upstream hour"),
            (None, 30u64, "deployment default"),
        ] {
            let (ctx, mocks) = build_mock_ctx(handle());
            let repo = proxy_repo(&mocks, "mvn-mirror");
            seed_mapping_with_not_found_ttl(&mocks, repo.id, declared);

            // Nothing seeded upstream: every sidecar 404s and so does
            // the artifact probe, which is the plain-miss shape.
            let router = router(ctx.clone());
            let (st, _) = get(&router, &format!("/maven/mvn-mirror/{REL}")).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{label}: a plain miss is a 404");

            let dedup_key = hort_app::pull_dedup::DedupKey::metadata(
                "maven",
                repo.id,
                &format!("{REL}.sha512"),
            );
            let window =
                hort_http_core::test_support::not_found_window_secs(&mocks, &dedup_key).await;
            assert!(
                window.abs_diff(expected_secs) <= 5,
                "{label}: the served window must be ~{expected_secs}s, got {window}s"
            );
        }
    }

    /// Insert a `type: virtual` Maven repo over `members` in priority order
    /// (index 0 = highest). Local to this module because the virtual walk is
    /// what consumes the pull-through classification.
    fn insert_virtual_over(mocks: &MockPorts, key: &str, members: &[&Repository]) -> Repository {
        let mut repo = sample_repository();
        repo.key = key.to_string();
        repo.format = RepositoryFormat::Maven;
        repo.repo_type = RepositoryType::Virtual;
        mocks.repositories.insert(repo.clone());
        for m in members {
            mocks.repositories.seed_virtual_member(repo.id, m.id);
        }
        repo
    }

    /// The reported defect, end to end: a virtual whose first proxy member's
    /// upstream does not carry the coordinate must serve it from a later
    /// member. The walk continues on a 404 from a member and aborts on
    /// anything else, so the first member's pull answering 502 for a plain
    /// miss made the coordinate unreachable under every member ordering.
    ///
    /// Both members are proxies so that name-level pinning does not apply (a
    /// non-proxy owner of the name would exclude every proxy from the walk
    /// before any pull ran). The later member holds the artifact as an
    /// already-cached row rather than pulling it, because `MockUpstreamProxy`
    /// keys its upstream fixtures by `(path_prefix, path)` and Maven resolves
    /// every mapping at the empty prefix — so two proxy members cannot be
    /// given different upstream content for one coordinate in this harness.
    #[tokio::test]
    async fn virtual_first_member_upstream_miss_falls_through_to_a_later_member() {
        let (ctx, mocks) = build_mock_ctx(handle());

        // Member 1: a proxy whose upstream has neither a sidecar nor the file.
        let first = proxy_repo(&mocks, "mvn-releases-only");
        seed_mapping(&mocks, first.id);

        // Member 2: a proxy that already holds the coordinate.
        let second = proxy_repo(&mocks, "mvn-snapshots");
        insert_file(
            &mocks,
            second.id,
            "com.example:foo",
            "1.0",
            REL,
            b"SNAPSHOTBYTES",
            QuarantineStatus::Released,
        );

        let _virt = insert_virtual_over(&mocks, "mvn-virt", &[&first, &second]);

        let router = router(ctx);
        let (st, body) = get(&router, &format!("/maven/mvn-virt/{REL}")).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "a member whose upstream lacks the coordinate must not abort the walk"
        );
        assert_eq!(
            body, b"SNAPSHOTBYTES",
            "the later member's bytes are served"
        );
    }

    /// A virtual whose non-proxy owner of `com.example:foo` declares a format
    /// the Maven protocol does not speak, over a proxy member whose upstream
    /// carries a new version of the same name and which already holds one
    /// cached row of it. A member the protocol cannot read is not a member
    /// that lacks the name: reading it as absent would hand the owner's name
    /// to the proxy, which is the substitution the pinning rule closes. The
    /// virtual refuses instead, before any member is read.
    fn unserved_owner_fixture() -> (Arc<AppContext>, MockPorts) {
        let (ctx, mocks) = build_mock_ctx(handle());
        let owner = insert_repo(&mocks, "mvn-private", RepositoryFormat::Npm);
        insert_file(
            &mocks,
            owner.id,
            "com.example:foo",
            "1.0",
            REL,
            b"legit",
            QuarantineStatus::Released,
        );
        let proxy = proxy_repo(&mocks, "mvn-proxy");
        seed_mapping(&mocks, proxy.id);
        insert_file(
            &mocks,
            proxy.id,
            "com.example:foo",
            "8.8.8",
            "com/example/foo/8.8.8/foo-8.8.8.jar",
            b"CACHED-ATTACKER-PAYLOAD",
            QuarantineStatus::Released,
        );
        let body = b"ATTACKER-PAYLOAD".to_vec();
        let attacker = "com/example/foo/9.9.9/foo-9.9.9.jar";
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{attacker}.sha256"),
            sha256_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.insert_artifact("", attacker, body);
        insert_virtual_over(&mocks, "mvn-virt", &[&owner, &proxy]);
        (ctx, mocks)
    }

    /// The opaque server error, naming neither the member nor its format.
    fn assert_refused(status: StatusCode, body: &[u8]) {
        let body = String::from_utf8_lossy(body);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!body.contains("ATTACKER-PAYLOAD"), "{body}");
        assert!(!body.contains("8.8.8") && !body.contains("9.9.9"), "{body}");
        assert!(!body.contains("npm"), "the member's format leaks: {body}");
        assert!(!body.contains("mvn-private"), "the member leaks: {body}");
    }

    #[tokio::test]
    async fn virtual_download_an_unserved_owner_does_not_unpin_its_name() {
        let (ctx, mocks) = unserved_owner_fixture();
        let (st, body) = get(
            &router(ctx),
            "/maven/mvn-virt/com/example/foo/9.9.9/foo-9.9.9.jar",
        )
        .await;
        assert_refused(st, &body);
        assert_eq!(mocks.upstream_proxy.metadata_calls(), 0);
        assert_eq!(mocks.upstream_proxy.artifact_calls(), 0);
    }

    #[tokio::test]
    async fn virtual_metadata_an_unserved_owner_does_not_unpin_its_name() {
        let (ctx, _mocks) = unserved_owner_fixture();
        let (st, body) = get(
            &router(ctx),
            "/maven/mvn-virt/com/example/foo/maven-metadata.xml",
        )
        .await;
        assert_refused(st, &body);
    }

    /// A HOSTED-repo cache miss stays 404 — it must NOT enter the Proxy
    /// pull-through branch even with upstream fixtures + a mapping seeded.
    #[tokio::test]
    async fn hosted_cache_miss_stays_404() {
        let (ctx, mocks) = build_mock_ctx(handle());
        // Hosted (default in `insert_repo`), not Proxy.
        let repo = insert_repo(&mocks, "mvn-hosted", RepositoryFormat::Maven);
        // Even if a mapping + upstream fixtures exist, a Hosted repo never
        // pulls.
        seed_mapping(&mocks, repo.id);
        let body = b"would-be-pulled".to_vec();
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{REL}.sha256"),
            sha256_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.insert_artifact("", REL, body);

        let router = router(ctx);
        let (st, _) = get(&router, &format!("/maven/mvn-hosted/{REL}")).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "hosted miss never pulls");
    }

    /// A pulled-but-quarantined artifact → 503 + Retry-After. A repo-scoped
    /// `ScanPolicy` with a non-zero `quarantine_duration_secs` (which beats
    /// the permissive global seed) makes `ingest_verified` land the
    /// freshly-pulled artifact in `Quarantined`, so the shared
    /// `render_file_response` gate fires on the pulled row.
    #[tokio::test]
    async fn proxy_cache_miss_pulled_artifact_quarantined_returns_503() {
        use hort_domain::entities::scan_policy::{
            NegligibleAction, ProvenanceMode, ScanEnforcement, ScanPolicyProjection,
            SeverityThreshold,
        };
        use hort_domain::events::PolicyScope;

        let (ctx, mocks) = build_mock_ctx(handle());
        let repo = proxy_repo(&mocks, "mvn-mirror");
        seed_mapping(&mocks, repo.id);

        // Repo-scoped quarantining policy — `resolve_active_policy_for_repo`
        // prefers a repo-scoped match over the permissive global seed.
        let now = Utc::now();
        mocks.policy_projections.insert(ScanPolicyProjection {
            policy_id: Uuid::new_v4(),
            name: "quarantine-mvn-mirror".to_string(),
            scope: PolicyScope::Repository(repo.id),
            severity_threshold: SeverityThreshold::Critical,
            quarantine_duration_secs: 3600, // 1h hold → Quarantined on ingest
            require_approval: false,
            provenance_mode: ProvenanceMode::VerifyIfPresent,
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
        });

        let body = b"the actual jar body".to_vec();
        mocks.upstream_proxy.insert_metadata(
            "",
            &format!("{REL}.sha256"),
            sha256_hex(&body).into_bytes(),
        );
        mocks.upstream_proxy.insert_artifact("", REL, body);

        let router = router(ctx);
        let res = router
            .clone()
            .oneshot(
                Request::get(format!("/maven/mvn-mirror/{REL}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            res.headers().get("Retry-After").is_some(),
            "quarantined pull must carry Retry-After"
        );
    }
}

// ---------------------------------------------------------------------------
// Virtual (aggregating) repository — ADR 0031
// ---------------------------------------------------------------------------
mod virtual_repo {
    use super::*;

    /// Insert a `type: virtual` Maven repo aggregating `members` in priority
    /// order (index 0 = highest).
    fn insert_virtual_repo(mocks: &MockPorts, key: &str, members: &[&Repository]) -> Repository {
        let mut repo = sample_repository();
        repo.key = key.to_string();
        repo.format = RepositoryFormat::Maven;
        repo.repo_type = RepositoryType::Virtual;
        mocks.repositories.insert(repo.clone());
        for m in members {
            mocks.repositories.seed_virtual_member(repo.id, m.id);
        }
        repo
    }

    /// A-level `maven-metadata.xml` through a virtual unions the members'
    /// version lists (the `aggregate_virtual_index` merge).
    #[tokio::test]
    async fn virtual_a_level_metadata_merges_member_versions() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let a = insert_repo(&mocks, "mvn-a", RepositoryFormat::Maven);
        let b = insert_repo(&mocks, "mvn-b", RepositoryFormat::Maven);
        insert_file(
            &mocks,
            a.id,
            "com.example:foo",
            "1.0",
            "com/example/foo/1.0/foo-1.0.jar",
            b"A",
            QuarantineStatus::Released,
        );
        insert_file(
            &mocks,
            b.id,
            "com.example:foo",
            "2.0",
            "com/example/foo/2.0/foo-2.0.jar",
            b"B",
            QuarantineStatus::Released,
        );
        let _virt = insert_virtual_repo(&mocks, "mvn-virt", &[&a, &b]);
        let router = router(ctx);

        let (st, body) = get(
            &router,
            "/maven/mvn-virt/com/example/foo/maven-metadata.xml",
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let xml = String::from_utf8(body).unwrap();
        assert!(
            xml.contains("<version>1.0</version>"),
            "member a version: {xml}"
        );
        assert!(
            xml.contains("<version>2.0</version>"),
            "member b version: {xml}"
        );
    }

    /// Dependency-confusion pinning (same-version): the higher-priority member
    /// holds 1.0 Quarantined; a lower-priority member has the SAME version
    /// Released. The held copy wins the authoritative merge and is then
    /// filtered out — it is NOT replaced by the secondary's released copy, so
    /// 1.0 is absent from the served document. Mirrors the pypi/npm regression.
    #[tokio::test]
    async fn virtual_a_level_held_primary_not_replaced_by_secondary() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let primary = insert_repo(&mocks, "mvn-primary", RepositoryFormat::Maven);
        let secondary = insert_repo(&mocks, "mvn-secondary", RepositoryFormat::Maven);
        insert_file(
            &mocks,
            primary.id,
            "com.example:foo",
            "1.0",
            "com/example/foo/1.0/foo-1.0.jar",
            b"held",
            QuarantineStatus::Quarantined,
        );
        insert_file(
            &mocks,
            secondary.id,
            "com.example:foo",
            "1.0",
            "com/example/foo/1.0/foo-1.0.jar",
            b"released",
            QuarantineStatus::Released,
        );
        let _virt = insert_virtual_repo(&mocks, "mvn-virt", &[&primary, &secondary]);
        let router = router(ctx);

        let (st, body) = get(
            &router,
            "/maven/mvn-virt/com/example/foo/maven-metadata.xml",
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let xml = String::from_utf8(body).unwrap();
        assert!(
            !xml.contains("<version>1.0</version>"),
            "held primary copy filtered out, NOT replaced by the secondary's released copy: {xml}"
        );
    }

    /// V-level (snapshot) `maven-metadata.xml` through a virtual resolves to
    /// the authoritative member that owns the `-SNAPSHOT` version and serves
    /// ITS build list (no cross-member interleaving).
    #[tokio::test]
    async fn virtual_v_level_routes_to_authoritative_member() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let a = insert_repo(&mocks, "mvn-a", RepositoryFormat::Maven);
        let b = insert_repo(&mocks, "mvn-b", RepositoryFormat::Maven);
        // Only member a owns the snapshot.
        insert_snapshot_build(
            &mocks,
            a.id,
            "com.example:foo",
            "1.0-SNAPSHOT",
            "foo-1.0-20231201.120000-1.jar",
            b"build1",
            QuarantineStatus::Released,
        );
        let _virt = insert_virtual_repo(&mocks, "mvn-virt", &[&a, &b]);
        let router = router(ctx);

        let (st, body) = get(
            &router,
            "/maven/mvn-virt/com/example/foo/1.0-SNAPSHOT/maven-metadata.xml",
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let xml = String::from_utf8(body).unwrap();
        assert!(
            xml.contains("20231201.120000"),
            "authoritative member's snapshot build timestamp must be served: {xml}"
        );
    }

    /// No member holds a build of the `-SNAPSHOT` version: the walk passes
    /// every member and the virtual serves no build list rather than one
    /// assembled from nothing.
    #[tokio::test]
    async fn virtual_v_level_with_no_owning_member_serves_no_builds() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let a = insert_repo(&mocks, "mvn-a", RepositoryFormat::Maven);
        let b = insert_repo(&mocks, "mvn-b", RepositoryFormat::Maven);
        let _virt = insert_virtual_repo(&mocks, "mvn-virt", &[&a, &b]);
        let router = router(ctx);

        let (st, body) = get(
            &router,
            "/maven/mvn-virt/com/example/foo/1.0-SNAPSHOT/maven-metadata.xml",
        )
        .await;
        let xml = String::from_utf8_lossy(&body);
        assert!(!xml.contains("<snapshotVersion>"), "{st}: {xml}");
        assert_eq!(st, StatusCode::NOT_FOUND, "{xml}");
    }

    /// The formats apply admits a Maven virtual for: every key the
    /// compiled-in registry files under this protocol. Guarded against an
    /// empty or protocol-only loop without restating which aliases the
    /// handler declares — that is the handler's to say.
    pub(super) fn derived_virtual_formats() -> Vec<RepositoryFormat> {
        let formats =
            hort_formats::test_support::compiled_in_formats_speaking(&UPSTREAM_PROXY_FORMAT);
        assert!(formats.len() > 1, "no alias reaches the loop: {formats:?}");
        assert!(formats.contains(&UPSTREAM_PROXY_FORMAT), "{formats:?}");
        formats
    }

    /// Every format a `type: virtual` repository of this protocol may be
    /// declared with is served through one. Apply admits a virtual for each
    /// key the handler registry files under a protocol whose crate states
    /// `SERVES_VIRTUAL`, so the loop runs over that derived set and not a
    /// list of its own: an alias the handler gains becomes a case here, and
    /// is either served or fails here. `gradle` is the case no other test
    /// here reaches.
    #[tokio::test]
    async fn every_derived_virtual_format_is_served_through_a_virtual() {
        const { assert!(<MavenProtocol as ServingProtocol>::SERVES_VIRTUAL) };
        for format in &derived_virtual_formats() {
            let (ctx, mocks) = build_mock_ctx(handle());
            let member = insert_repo(&mocks, "member", format.clone());
            insert_file(
                &mocks,
                member.id,
                "com.example:foo",
                "1.0",
                "com/example/foo/1.0/foo-1.0.jar",
                b"JARBYTES",
                QuarantineStatus::Released,
            );
            let mut virt = insert_virtual_repo(&mocks, "virt", &[&member]);
            virt.format = format.clone();
            mocks.repositories.insert(virt);
            let router = router(ctx);

            let (st, body) = get(&router, "/maven/virt/com/example/foo/1.0/foo-1.0.jar").await;
            assert_eq!(st, StatusCode::OK, "{format}");
            assert_eq!(body, b"JARBYTES", "{format}");
        }
    }

    /// A virtual file download routes through the owning member's full
    /// per-member serve path (CAS bytes returned).
    #[tokio::test]
    async fn virtual_file_download_routes_to_member() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let a = insert_repo(&mocks, "mvn-a", RepositoryFormat::Maven);
        insert_file(
            &mocks,
            a.id,
            "com.example:foo",
            "1.0",
            "com/example/foo/1.0/foo-1.0.jar",
            b"JARBYTES",
            QuarantineStatus::Released,
        );
        let _virt = insert_virtual_repo(&mocks, "mvn-virt", &[&a]);
        let router = router(ctx);

        let (st, body) = get(&router, "/maven/mvn-virt/com/example/foo/1.0/foo-1.0.jar").await;
        assert_eq!(
            st,
            StatusCode::OK,
            "virtual file download must route to the member"
        );
        assert_eq!(body, b"JARBYTES");
    }

    /// An unresolved-SNAPSHOT **sidecar** through a virtual resolves inside the
    /// member hop: the virtual recursion hands the per-member `serve_file` the
    /// whole request tail, so the member's own single resolution serves both
    /// branches (ADR 0031 — the virtual hop adds nothing and takes nothing
    /// away). Asserted as the agreement between the two virtual responses.
    #[tokio::test]
    async fn virtual_unresolved_snapshot_sidecar_agrees_with_the_virtual_file_get() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let a = insert_repo(&mocks, "mvn-a", RepositoryFormat::Maven);
        insert_snapshot_build(
            &mocks,
            a.id,
            "com.example:foo",
            "1.0-SNAPSHOT",
            "foo-1.0-20231205.080000-3.jar",
            b"member-build-bytes",
            QuarantineStatus::Released,
        );
        let _virt = insert_virtual_repo(&mocks, "mvn-virt", &[&a]);
        let router = router(ctx);
        let unresolved = "/maven/mvn-virt/com/example/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar";

        let (st, served) = get(&router, unresolved).await;
        assert_eq!(st, StatusCode::OK, "the virtual file GET resolves");
        assert_eq!(served, b"member-build-bytes");

        let (st, body) = get(&router, &format!("{unresolved}.sha1")).await;
        assert_eq!(
            st,
            StatusCode::OK,
            "the virtual sidecar must resolve through the member like the file GET"
        );
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            expected_sha1(&served),
            "the virtual sidecar is the digest of the bytes the virtual file GET served"
        );
    }

    /// A virtual file download for a coordinate no member has → 404 (the owner
    /// of the name lacks this version; no proxy fall-through).
    #[tokio::test]
    async fn virtual_file_download_absent_coordinate_returns_404() {
        let (ctx, mocks) = build_mock_ctx(handle());
        let a = insert_repo(&mocks, "mvn-a", RepositoryFormat::Maven);
        insert_file(
            &mocks,
            a.id,
            "com.example:foo",
            "1.0",
            "com/example/foo/1.0/foo-1.0.jar",
            b"JARBYTES",
            QuarantineStatus::Released,
        );
        let _virt = insert_virtual_repo(&mocks, "mvn-virt", &[&a]);
        let router = router(ctx);

        // Member a owns `com.example:foo` but has no 3.0 → 404.
        let (st, _body) = get(&router, "/maven/mvn-virt/com/example/foo/3.0/foo-3.0.jar").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}

/// Tripwire: the crate-level `UPSTREAM_PROXY_FORMAT` decides which
/// per-format upstream-proxy instance every on-miss fetch from this
/// crate goes through, and therefore the `format` label on
/// `hort_upstream_fetch_*` and `hort_upstream_insecure_total`. The mock
/// context maps every format it serves to one proxy, so a wrong constant
/// here is invisible to the handler tests — this assertion is what
/// catches it.
#[test]
fn upstream_proxy_format_is_this_crates_served_format() {
    assert_eq!(UPSTREAM_PROXY_FORMAT, RepositoryFormat::Maven);
    assert_eq!(UPSTREAM_PROXY_FORMAT.to_string(), "maven");
}

/// The route tree refuses to be built over a registry that has no
/// instance for maven, and says which format is missing. Through the
/// default-limit builder, so both public constructors are shown to reach
/// the assertion.
#[test]
#[should_panic(expected = "read path for format maven built with no upstream proxy wired")]
fn routes_refuse_to_mount_without_this_crates_upstream_proxy() {
    let _ = maven_routes(
        &UpstreamProxyByFormat::new(std::iter::empty()),
        &ServedFormatsByProtocol::derive(&hort_formats::compiled_in_format_handlers()),
    );
}

/// The route tree refuses to be built over a served-format map that has
/// no set for maven, and says which protocol is missing: every
/// repository its routes resolve is scoped by that set, so a mount
/// without it fails at boot rather than on its first request.
#[tokio::test]
#[should_panic(expected = "routes for protocol maven built with no served-format set")]
async fn routes_refuse_to_mount_without_this_crates_served_formats() {
    let handle = metrics_exporter_prometheus::PrometheusBuilder::new()
        .build_recorder()
        .handle();
    let (ctx, _mocks) = build_mock_ctx(handle);
    let _ = maven_routes(
        &ctx.upstream_proxy,
        &ServedFormatsByProtocol::declared(std::iter::empty()),
    );
}
