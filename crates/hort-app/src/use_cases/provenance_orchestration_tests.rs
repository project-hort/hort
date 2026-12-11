//! Unit tests for `ProvenanceOrchestrationUseCase`.
//!
//! Acceptance cases:
//! - `VerifyIfPresent` + forged sig → `ProvenanceRejected` (`rejected`);
//!   a verified sig under `VerifyIfPresent` → no status change.
//! - `VerifyIfPresent` + fetch-failure / verifier error → allowed
//!   through under `allowed_indeterminate` (no event, status unchanged;
//!   never fail-closed on a fault of ours).
//! - `Required` + fetch-exhausted / verifier error → HELD under the
//!   indeterminate label (reason event, status stays `quarantined`). Still
//!   fail-closed — with no `ProvenanceVerified` the release gate reads
//!   `Pending` — but never terminal: nothing about the artifact was
//!   established (ADR 0039 D4).
//! - `Off` policy → no verifier runs (skip).
//! - No applicable verifier (non-OCI) → skip.
//! - `Required` + verified → `ProvenanceVerified`, status unchanged.
//! - `Required` + unsigned (NoAttestation from verifier) → HELD (reason
//!   event, status stays `quarantined` — ADR 0039's 2026-09-12
//!   amendment, D1).
//! - `Required` + indeterminate (the check could not be carried out) →
//!   HELD under the third hold label (reason event, status stays
//!   `quarantined` — ADR 0039 D4).
//! - Multi-verifier fold (`fold_two`).

use std::sync::{Arc, Mutex};

use uuid::Uuid;

use hort_domain::entities::artifact::{Artifact, QuarantineStatus, ReleaseOrigin};
use hort_domain::entities::repository::{Repository, RepositoryFormat};
use hort_domain::entities::scan_policy::{
    NegligibleAction, ProvenanceMode, ScanEnforcement, ScanPolicyProjection, SignerIdentityPattern,
};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::{DomainEvent, PolicyScope, ScanAssessment};
use hort_domain::ports::content_reference_index::ContentReference;
use hort_domain::ports::provenance::ProvenanceHoldReason;
use hort_domain::ports::provenance::{
    AttestationBundle, IndeterminateReason, ProvenanceOutcome, ProvenancePort,
    ProvenanceRejectReason, ProvenanceRequirements, ProvenanceSubject, ProvenanceVerdict,
    SignerIdentity,
};
use hort_domain::ports::repository_upstream_mapping_repository::{
    RepositoryUpstreamMapping, UpstreamAuth,
};
use hort_domain::ports::upstream_proxy::{ManifestFetch, ReferrerDescriptor};
use hort_domain::ports::BoxFuture;
use hort_domain::types::ContentHash;
use sha2::Digest;

use super::*;
use crate::use_cases::quarantine_anchor_assembly::QuarantineAnchorResolver;
use crate::use_cases::quarantine_use_case::QuarantineUseCase;
use crate::use_cases::test_support::*;

fn held_events(f: &Fixture) -> Vec<PersistedEvent> {
    let stream_id = StreamId::artifact(f.artifact_id);
    f.events
        .stream_snapshot(&stream_id)
        .into_iter()
        .filter(|stored| matches!(stored.event, DomainEvent::ProvenanceHeld(_)))
        .collect()
}

fn artifact_stream_len(f: &Fixture) -> usize {
    f.events
        .stream_snapshot(&StreamId::artifact(f.artifact_id))
        .len()
}

fn assert_held_on_own_stream(f: &Fixture, reason: ProvenanceHoldReason) {
    let held = held_events(f);
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].stream_id, StreamId::artifact(f.artifact_id));
    let DomainEvent::ProvenanceHeld(payload) = &held[0].event else {
        panic!("expected provenance hold on artifact stream");
    };
    assert_eq!(payload.artifact_id, f.artifact_id);
    assert_eq!(payload.content_hash, f.content_hash);
    assert_eq!(payload.backend, "cosign");
    assert_eq!(payload.reason, reason);
}

#[tokio::test]
async fn pending_signature_is_recorded_on_artifact_stream() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![],
        vec![port],
    );
    f.uc.verify_artifact(f.artifact_id).await.unwrap();
    assert_held_on_own_stream(&f, ProvenanceHoldReason::PendingSignature);
}

#[tokio::test]
async fn pending_subject_is_recorded_on_artifact_stream() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build_constituent(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![port],
    );
    f.uc.verify_artifact(f.artifact_id).await.unwrap();
    assert_held_on_own_stream(&f, ProvenanceHoldReason::PendingSubject);
}

#[tokio::test]
async fn indeterminate_is_recorded_on_artifact_stream() {
    let port = Arc::new(MockProvenancePort::cosign_erroring());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![],
        vec![port],
    );
    f.uc.verify_artifact(f.artifact_id).await.unwrap();
    assert_held_on_own_stream(&f, ProvenanceHoldReason::Indeterminate);
}

#[tokio::test]
async fn hold_is_appended_once_per_reason_change() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![],
        vec![port.clone()],
    );
    f.uc.verify_artifact(f.artifact_id).await.unwrap();
    assert_eq!(artifact_stream_len(&f), 1);
    let again = f.uc.verify_artifact(f.artifact_id).await.unwrap();
    assert!(matches!(
        again,
        ProvenanceRunOutcome::Applied {
            event_appended: false,
            ..
        }
    ));
    assert_eq!(artifact_stream_len(&f), 1);

    *port.verdict.lock().unwrap() = Some(ProvenanceVerdict::indeterminate(
        IndeterminateReason::VerifierUnavailable,
    ));
    f.uc.verify_artifact(f.artifact_id).await.unwrap();
    let held = held_events(&f);
    assert_eq!(held.len(), 2);
    assert_eq!(artifact_stream_len(&f), 2);
    let DomainEvent::ProvenanceHeld(last) = &held[1].event else {
        unreachable!()
    };
    assert_eq!(last.reason, ProvenanceHoldReason::Indeterminate);
    f.uc.verify_artifact(f.artifact_id).await.unwrap();
    assert_eq!(artifact_stream_len(&f), 2);

    *port.verdict.lock().unwrap() = Some(ProvenanceVerdict::no_attestation());
    f.uc.verify_artifact(f.artifact_id).await.unwrap();
    assert_eq!(artifact_stream_len(&f), 3);
    let held = held_events(&f);
    let DomainEvent::ProvenanceHeld(last) = &held[2].event else {
        unreachable!()
    };
    assert_eq!(last.reason, ProvenanceHoldReason::PendingSignature);
}

// ---------------------------------------------------------------------------
// Mock ProvenancePort
// ---------------------------------------------------------------------------

/// A verifier mock whose verdict is pre-programmed. Records the
/// `(bundle_count, payload_len)` it was handed so tests can assert the
/// orchestrator fetched bundles + supplied the CAS preimage.
struct MockProvenancePort {
    name: &'static str,
    applies_format: &'static str,
    /// Pre-programmed verdict to return. `None` → return an `Err`
    /// (verifier infra fault).
    verdict: Mutex<Option<ProvenanceVerdict>>,
    /// `(bundle_count, payload_len)` of the last `verify` call.
    last_inputs: Mutex<Option<(usize, usize)>>,
}

impl MockProvenancePort {
    fn cosign_returning(verdict: ProvenanceVerdict) -> Self {
        Self {
            name: "cosign",
            applies_format: "oci",
            verdict: Mutex::new(Some(verdict)),
            last_inputs: Mutex::new(None),
        }
    }

    /// A mock under an arbitrary backend name — the keyed `cosign-key`
    /// verifier, for the two-backend folds where WHICH verifier answered
    /// is the point.
    fn named_returning(name: &'static str, verdict: ProvenanceVerdict) -> Self {
        Self {
            name,
            applies_format: "oci",
            verdict: Mutex::new(Some(verdict)),
            last_inputs: Mutex::new(None),
        }
    }

    fn cosign_erroring() -> Self {
        Self {
            name: "cosign",
            applies_format: "oci",
            verdict: Mutex::new(None),
            last_inputs: Mutex::new(None),
        }
    }

    fn last_inputs(&self) -> Option<(usize, usize)> {
        *self.last_inputs.lock().unwrap()
    }
}

impl ProvenancePort for MockProvenancePort {
    fn name(&self) -> &str {
        self.name
    }

    fn applies_to(&self, format: &str) -> bool {
        format == self.applies_format
    }

    fn verify<'a>(
        &'a self,
        artifact: &'a ProvenanceSubject<'a>,
        bundles: &'a [AttestationBundle],
        _policy: &'a ProvenanceRequirements<'a>,
    ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
        *self.last_inputs.lock().unwrap() = Some((bundles.len(), artifact.payload.len()));
        let verdict = self.verdict.lock().unwrap().clone();
        Box::pin(async move {
            match verdict {
                Some(v) => Ok(v),
                None => Err(DomainError::Invariant("mock verifier infra fault".into())),
            }
        })
    }

    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

const ARTIFACT_PAYLOAD: &[u8] = b"{\"schemaVersion\":2,\"manifest\":true}";

fn sample_identity() -> SignerIdentity {
    SignerIdentity {
        issuer: "https://token.actions.githubusercontent.com".into(),
        san: "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main".into(),
    }
}

fn sample_pattern() -> SignerIdentityPattern {
    SignerIdentityPattern::new(
        "https://token.actions.githubusercontent.com",
        "https://github.com/acme/repo/.github/workflows/release.yml@refs/heads/main",
    )
    .expect("valid pattern")
}

struct Fixture {
    uc: ProvenanceOrchestrationUseCase,
    artifacts: Arc<MockArtifactRepository>,
    repositories: Arc<MockRepositoryRepository>,
    projections: Arc<MockPolicyProjectionRepository>,
    content_references: Arc<MockContentReferenceIndex>,
    storage: Arc<MockStoragePort>,
    lifecycle: Arc<MockArtifactLifecycle>,
    /// The proxy + resolver the orchestrator uses for the
    /// upstream referrer-fetch arm. `build()` leaves both unseeded (a hosted
    /// repo: `resolve → None`, no referrers); the proxy-arm tests seed them
    /// via [`make_proxy`] / [`MockUpstreamProxy::insert_referrers`].
    upstream_proxy: Arc<MockUpstreamProxy>,
    upstream_resolver: Arc<MockUpstreamResolver>,
    /// The mock event store behind the publisher — the cascade tests seed
    /// artifact streams here (an existing `ProvenanceVerified` drives the
    /// already-cleared verify skip and the cascade idempotency check).
    events: Arc<MockEventStore>,
    artifact_id: Uuid,
    repository_id: Uuid,
    content_hash: ContentHash,
}

/// Build the fixture: one OCI repo, one quarantined artifact whose CAS
/// content is `ARTIFACT_PAYLOAD`, and a use case wired with `ports`.
fn build(
    format: RepositoryFormat,
    mode: Option<ProvenanceMode>,
    identities: Vec<SignerIdentityPattern>,
    ports: Vec<Arc<dyn ProvenancePort>>,
) -> Fixture {
    build_with_payload(format, mode, identities, ports, ARTIFACT_PAYLOAD)
}

/// [`build`] with the repo's registered `FormatHandler` classifying the
/// subject artifact as a **provenance constituent** — the OCI blob-row
/// shape, which can never carry an attestation of its own. Every other
/// fixture registers a handler that answers `false` (the trait default),
/// so the constituent hold engages only where a test asks for it.
fn build_constituent(
    format: RepositoryFormat,
    mode: Option<ProvenanceMode>,
    ports: Vec<Arc<dyn ProvenancePort>>,
) -> Fixture {
    build_inner(format, mode, Vec::new(), ports, ARTIFACT_PAYLOAD, true)
}

/// [`build`] with the subject artifact's CAS bytes parameterized. The
/// subject's `content_hash` is pinned to `sha256(payload)` and the
/// `oci_subject` referrer written by [`seed_manifest_and_bundle`] targets
/// that hash — so supplying an image-index body makes the SIGNED subject
/// an index, and the whole provenance path (fetch bundles → verify →
/// clearance) runs against the index digest unchanged. This is the
/// mechanized proof of design §2 D4's push-then-sign payoff: cosign signs
/// the index digest and the existing `oci_subject` + provenance-verify
/// path targets it by hash, shape-agnostically.
fn build_with_payload(
    format: RepositoryFormat,
    mode: Option<ProvenanceMode>,
    identities: Vec<SignerIdentityPattern>,
    ports: Vec<Arc<dyn ProvenancePort>>,
    payload: &[u8],
) -> Fixture {
    build_inner(format, mode, identities, ports, payload, false)
}

fn build_inner(
    format: RepositoryFormat,
    mode: Option<ProvenanceMode>,
    identities: Vec<SignerIdentityPattern>,
    ports: Vec<Arc<dyn ProvenancePort>>,
    payload: &[u8],
    is_constituent: bool,
) -> Fixture {
    let artifacts = Arc::new(MockArtifactRepository::new());
    let repositories = Arc::new(MockRepositoryRepository::new());
    let projections = Arc::new(MockPolicyProjectionRepository::new());
    let content_references = Arc::new(MockContentReferenceIndex::new());
    let storage = Arc::new(MockStoragePort::new());
    let events = Arc::new(MockEventStore::new());
    // Wired to the reference index so the edges a referrer-manifest landing
    // commits with its transition actually reach it — the mock's stand-in for
    // the Postgres adapter writing them in the same transaction.
    let lifecycle = Arc::new(
        MockArtifactLifecycle::new(artifacts.clone(), events.clone())
            .with_content_references(content_references.clone())
            .with_optimistic_concurrency(),
    );
    let upstream_proxy = Arc::new(MockUpstreamProxy::new());
    let upstream_resolver = Arc::new(MockUpstreamResolver::new());

    let format_key = format.to_string();
    let mut repo: Repository = sample_repository();
    repo.format = format;
    let repository_id = repo.id;
    repositories.insert(repo);

    let mut artifact: Artifact = sample_artifact(QuarantineStatus::Quarantined);
    artifact.repository_id = repository_id;
    // Pin the CAS hash to the digest of `payload` so the stored bytes
    // round-trip (sha256(payload) == content_hash).
    let hash_hex = hex::encode(sha2::Sha256::digest(payload));
    let content_hash: ContentHash = hash_hex.parse().expect("valid sha256");
    artifact.sha256_checksum = content_hash.clone();
    let artifact_id = artifact.id;
    artifacts.insert(artifact);
    storage.insert_content(content_hash.clone(), payload.to_vec());

    if let Some(m) = mode {
        let mut p = projection(PolicyScope::Repository(repository_id), m, identities);
        p.scan_backends = vec!["trivy".to_string()];
        projections.insert(p);
    }

    let uc = ProvenanceOrchestrationUseCase::new(
        artifacts.clone(),
        repositories.clone(),
        projections.clone(),
        content_references.clone(),
        storage.clone(),
        lifecycle.clone(),
        crate::event_store_publisher::wrap_for_test(events.clone()),
        ports,
        upstream_proxy.clone(),
        upstream_resolver.clone(),
        // One handler, registered under the repo's own format key so the
        // orchestrator's lookup resolves. `is_provenance_constituent` is
        // the only method it is asked for.
        {
            let stub = StubFormatHandler::new("stub");
            let stub = if is_constituent {
                stub.as_provenance_constituent()
            } else {
                stub
            };
            let mut m: HashMap<String, Arc<dyn FormatHandler>> = HashMap::new();
            m.insert(format_key, Arc::new(stub));
            m
        },
    );

    Fixture {
        uc,
        artifacts,
        repositories,
        projections,
        content_references,
        storage,
        lifecycle,
        upstream_proxy,
        upstream_resolver,
        events,
        artifact_id,
        repository_id,
        content_hash,
    }
}

fn projection(
    scope: PolicyScope,
    mode: ProvenanceMode,
    identities: Vec<SignerIdentityPattern>,
) -> ScanPolicyProjection {
    use chrono::Utc;
    use hort_domain::entities::scan_policy::SeverityThreshold;
    ScanPolicyProjection {
        policy_id: Uuid::new_v4(),
        name: format!("test-policy-{}", Uuid::new_v4()),
        scope,
        severity_threshold: SeverityThreshold::Critical,
        quarantine_duration_secs: 0,
        require_approval: false,
        provenance_mode: mode,
        provenance_backends: vec!["cosign".to_string()],
        provenance_identities: identities,
        max_artifact_age_secs: None,
        license_policy: serde_json::Value::Null,
        archived: false,
        scan_backends: vec!["trivy".to_string()],
        rescan_interval_hours: 24,
        negligible_action: NegligibleAction::Ignore,
        enforcement: ScanEnforcement::Reject,
        stream_version: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// Seed a cosign signature bundle (manifest + blob contract): the
/// `oci_subject` source artifact's CAS bytes are a referrer **manifest**
/// whose single Sigstore-bundle layer references `bundle_bytes` (stored as
/// its own CAS blob), plus an `oci_subject` content-reference pointing at the
/// signed artifact's content hash. The orchestrator must resolve the manifest
/// → bundle-layer-blob and hand the verifier the **blob**, not the manifest.
fn seed_bundle(f: &Fixture, bundle_bytes: &[u8]) {
    let _ = seed_manifest_and_bundle(f, bundle_bytes);
}

// ===========================================================================
// (Off) — provenance inert; no verifier runs.
// ===========================================================================

#[tokio::test]
async fn off_mode_skips_without_running_a_verifier() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Off),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(outcome, ProvenanceRunOutcome::SkippedOff);
    assert!(port.last_inputs().is_none(), "Off must not call verify");
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "Off appends no event"
    );
}

// ===========================================================================
// No applicable verifier (non-OCI format under VerifyIfPresent) — skip.
// ===========================================================================

#[tokio::test]
async fn no_applicable_verifier_skips() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    // npm format — cosign applies only to "oci".
    let f = build(
        RepositoryFormat::Npm,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(outcome, ProvenanceRunOutcome::SkippedNoVerifier);
    assert!(
        port.last_inputs().is_none(),
        "no-apply must not call verify"
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
}

// ===========================================================================
// VerifyIfPresent + forged/untrusted sig → rejected.
// ===========================================================================

#[tokio::test]
async fn verify_if_present_forged_signature_rejects() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"forged-bundle-bytes");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::UntrustedIdentity),
        }
    );

    // The verifier was handed exactly one bundle + the CAS preimage.
    assert_eq!(
        port.last_inputs(),
        Some((1, ARTIFACT_PAYLOAD.len())),
        "verifier must receive the fetched bundle and the CAS preimage payload"
    );

    // Status → rejected + a ProvenanceRejected event.
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    let DomainEvent::ProvenanceRejected(ev) = &transitions[0].1.events[0].event else {
        panic!("expected ProvenanceRejected");
    };
    assert_eq!(ev.reason, ProvenanceRejectReason::UntrustedIdentity);
}

// ===========================================================================
// VerifyIfPresent + verified sig → ProvenanceVerified, status
// UNCHANGED (a Verified must NOT release early).
// ===========================================================================

#[tokio::test]
async fn verify_if_present_verified_signature_records_but_does_not_change_status() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(
            sample_identity(),
            Some("https://slsa.dev/provenance/v1".into()),
        ),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"valid-bundle-bytes");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        }
    );

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "a Verified attestation is a success record — it must NOT release early"
    );
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    assert!(matches!(
        &transitions[0].1.events[0].event,
        DomainEvent::ProvenanceVerified(_)
    ));
}

/// The verdict append refuses the event that would cross the cap, and the
/// run surfaces that rather than freezing the artifact.
///
/// A `provenance-verify` is re-enqueued every time a signature referrer
/// arrives for this subject and again by the window-expiry backstop, so
/// an artifact held under `Required` accrues one verdict event per run for
/// as long as it stays unsigned — the plainest repeatable writer on the
/// provenance axis. The fixture is the one above, which commits exactly
/// one `ProvenanceVerified`, with the stream filled to the cap.
#[tokio::test]
async fn a_verdict_is_refused_before_it_crosses_the_event_cap() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(
            sample_identity(),
            Some("https://slsa.dev/provenance/v1".into()),
        ),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"valid-bundle-bytes");

    let stream_id = StreamId::artifact(f.artifact_id);
    let full: Vec<_> = (0..crate::use_cases::STREAM_EVENT_CAP)
        .map(|position| dummy_persisted_event(&stream_id, f.artifact_id, position))
        .collect();
    f.events.set_stream(&stream_id, full);

    let err =
        f.uc.verify_artifact(f.artifact_id)
            .await
            .expect_err("the verdict has nowhere to land");
    assert!(
        err.to_string()
            .contains(&format!("{}-event cap", crate::use_cases::STREAM_EVENT_CAP)),
        "the refusal must name the cap it is enforcing; got {err}"
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "no verdict is committed once the refusal fires"
    );
    assert_eq!(
        f.events.stream_snapshot(&stream_id).len() as u64,
        crate::use_cases::STREAM_EVENT_CAP,
        "and the stream is left exactly on the cap"
    );
}

// ===========================================================================
// A bundle-fetch failure, once per mode.
//
// The verdict is the same in all three — `Indeterminate`, "we could not
// look" — and the mode decides the consequence. These are three separate
// tests rather than one loop because the thing each has to prove is
// different: the `Required` one proves the hold is not a rejection, and the
// two permissive ones prove the hold does not leak into them, which is the
// half that fails silently (an artifact that stalls forever instead of
// releasing errors nowhere; it just never appears).
// ===========================================================================

/// Force the bundle fetch to exhaust: a content-reference pointing at a
/// source artifact that does not exist → `find_by_id` NotFound on every
/// retry. Shared by the per-mode tests below, which differ in what they
/// assert and not in how the fetch is broken.
async fn seed_dangling_bundle_referrer(f: &Fixture) {
    f.content_references
        .insert(ContentReference {
            source_artifact_id: Uuid::new_v4(), // dangling — no such artifact
            target_content_hash: f.content_hash.clone(),
            kind: "oci_subject".to_string(),
            metadata: serde_json::Value::Null,
            repository_id: f.repository_id,
            recorded_at: chrono::Utc::now(),
        })
        .await
        .expect("seed dangling oci_subject referrer");
}

/// **`VerifyIfPresent`.** A fetch that never landed must not hold here:
/// the artifact runs its normal quarantine window and RELEASES, exactly as
/// it does when nothing signed it. If the hold leaked into this mode every
/// artifact in a permissive repository with an unreachable upstream would
/// stall indefinitely, and nothing would error — which is why this test
/// drives the real release gate rather than stopping at "not held".
///
/// The reported bucket is `allowed_indeterminate`, NOT the allowed-unsigned
/// `no_attestation`: the artifact's signature is not what failed here, ours
/// is, and an operator told "allowed unsigned" goes to look at the
/// publisher's signing pipeline.
#[tokio::test]
async fn verify_if_present_fetch_failure_allows_and_the_artifact_releases() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_dangling_bundle_referrer(&f).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::AllowedIndeterminate,
        },
        "a VerifyIfPresent fetch failure is allowed through with no event — and reports \
         that the check could not be carried out, not that the artifact is unsigned"
    );

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "VerifyIfPresent must NEVER fail-closed on infra flakiness"
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "no event appended on the VerifyIfPresent allow path"
    );
    assert!(
        port.last_inputs().is_none(),
        "fetch failed before the verifier ran"
    );
    // The half that matters: the artifact's EVENTUAL state. No
    // `ProvenanceVerified` exists and none is needed — `VerifyIfPresent`
    // resolves the provenance leg as `NotRequired` — so a clean scan plus
    // an elapsed window releases it.
    assert!(
        timer_release_is_granted(&f, false).await,
        "the artifact must still release on its normal window: a fetch we could not \
         complete is not a reason to strand a permissive repository's artifacts"
    );
}

/// **`Off`.** Unchanged, and for a reason worth pinning: `verify_artifact`
/// resolves `Off` to `SkippedOff` *before* the bundle fetch, so a broken
/// fetch is never even attempted. The artifact releases on its window.
///
/// This is why `apply_fetch_failure` is not reachable under `Off` in
/// production even though it accepts the mode — the arm exists so the
/// function stays total, not because a caller can get there.
#[tokio::test]
async fn off_mode_fetch_failure_never_runs_and_the_artifact_releases() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Off),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_dangling_bundle_referrer(&f).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::SkippedOff,
        "Off short-circuits ahead of the fetch — the failure is never reached",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(saved.rejection_reason, None);
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "Off appends no event"
    );
    assert!(port.last_inputs().is_none(), "Off must not call verify");
    assert!(
        timer_release_is_granted(&f, false).await,
        "an Off scope's artifact releases on its normal window regardless of the \
         attestation surface"
    );
}

/// **`Required`.** A fetch that never landed HOLDS. No `ProvenanceRejected`,
/// no `ArtifactRejected`, status unchanged — terminality follows only from a
/// positive disproof about readable material, and this proved nothing at
/// all (ADR 0039 D4). The hold is still fail-closed: with no
/// `ProvenanceVerified` on the stream the release gate reads `Pending`, so
/// the artifact does not timer-release.
///
/// It carries the indeterminate hold reason rather than
/// `held_pending_signature`, because the thing to fix is our fetch and not
/// the publisher's signer.
#[tokio::test]
async fn required_fetch_failure_holds_indeterminate_and_never_releases() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_dangling_bundle_referrer(&f).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldIndeterminate,
        },
        "a Required fetch failure holds under the indeterminate reason — it must not \
         mint a disproof out of a state that proved nothing",
    );

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "held, never terminal: a network error is nobody's material being at fault",
    );
    assert_eq!(
        saved.rejection_reason, None,
        "no rejection attribution is written for a check that never ran",
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
    assert!(
        port.last_inputs().is_none(),
        "Required fetch failed before the verifier ran"
    );
    // Fail-closed is intact: the hold is not a pass. With no
    // `ProvenanceVerified` on the stream, `Required` resolves `Pending` and
    // the sweep refuses to release.
    assert!(
        !timer_release_is_granted(&f, false).await,
        "a never-verified Required artifact must not timer-release — the hold IS the \
         fail-closed reading",
    );
}

// ===========================================================================
// Required + verified → ProvenanceVerified, status unchanged.
// ===========================================================================

#[tokio::test]
async fn required_verified_records_clearance_event_status_unchanged() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"valid-bundle-bytes");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        }
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    assert!(matches!(
        &transitions[0].1.events[0].event,
        DomainEvent::ProvenanceVerified(_)
    ));
}

// ===========================================================================
// Required + no bundles (verifier returns NoAttestation) →
// a hold-reason event, status stays `Quarantined` (Pending at the release gate).
// ===========================================================================

#[tokio::test]
async fn required_unsigned_holds_and_never_terminalises() {
    // No bundle seeded → fetch returns an empty Vec → the verifier
    // returns NoAttestation → under `Required` that is a HOLD, not a
    // terminal `Rejected{Unsigned}` (ADR 0039's 2026-09-12 amendment, D1).
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        }
    );
    // The verifier ran with zero bundles (the empty/unsigned case).
    assert_eq!(port.last_inputs(), Some((0, ARTIFACT_PAYLOAD.len())));

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

// ===========================================================================
// window_open computation + threading (issue #13, Item 2 / design §2 S1/S4).
//
// `verify_artifact` computes
//   window_open = effective_quarantine_deadline(quarantine_window_start,
//                   resolved ScanPolicy.quarantineDuration) > now
// and threads it into `complete_provenance`. The default fixture policy
// (`quarantine_duration_secs: 0`) yields `window_open = false` (deadline ==
// anchor == now, and `now > now` is false), which is why every existing
// `Required + unsigned` test above still terminally rejects. These tests
// seed a POSITIVE duration so the window is open, and cover the
// missing-anchor + fetch-failure-stays-closed edges.
// ===========================================================================

/// Seed a `Required` policy for the fixture's repo whose quarantine window
/// is `duration_secs` wide (repo-scoped). Build the fixture with `mode:
/// None` so this is the ONLY active policy (no duplicate repo-scoped rows).
fn seed_required_policy_with_duration(f: &Fixture, duration_secs: i64) {
    let mut p = projection(
        PolicyScope::Repository(f.repository_id),
        ProvenanceMode::Required,
        vec![sample_pattern()],
    );
    p.quarantine_duration_secs = duration_secs;
    f.projections.insert(p);
}

// ---------------------------------------------------------------------------
// Required + unsigned + observation window STILL OPEN → HELD.
// `complete_provenance` returns an empty domain batch; the hold reason is recorded; the artifact
// stays `Quarantined` (the release gate reads it as Pending / held). This is
// the push-then-sign round-trip's core: an unsigned image is not rejected at
// the first verify while it may yet be signed.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_unsigned_window_open_records_pending_signature() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None, // no default policy — seed the positive-duration one below
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // A wide window (24h) with the fixture's fresh `quarantine_window_start`
    // (= now) ⇒ deadline is far in the future ⇒ window_open = true.
    seed_required_policy_with_duration(&f, 24 * 3600);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "Required + unsigned mid-window must HOLD as HeldPendingSignature, not reject \
         and not conflated with the allowed-unsigned NoAttestation no-op",
    );
    // The verifier ran (with zero bundles — genuinely unsigned).
    assert_eq!(port.last_inputs(), Some((0, ARTIFACT_PAYLOAD.len())));
    // Status is UNCHANGED — held Quarantined, not Rejected.
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "an unsigned Required artifact holds Quarantined while the window is open",
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

// ---------------------------------------------------------------------------
// Required + unsigned + observation window CLOSED → STILL HELD.
//
// A zero-width window (anchor == deadline == now, `now > now` is false) is
// the shape that used to terminalise. Under ADR 0039's 2026-09-12 amendment
// (D1/D4) the window stops being consulted on the provenance axis
// altogether: an expired window is not evidence that the artifact will
// never be signed, and there is no deadline after which "unsigned" becomes
// a verdict about the artifact.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_unsigned_window_closed_still_holds() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // A zero-width window: deadline == anchor == now ⇒ `now > now` == false.
    seed_required_policy_with_duration(&f, 0);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "an expired observation window is not a signing deadline — the artifact holds",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

// ===========================================================================
// ADR 0039's 2026-09-12 amendment — the production ordering, end to end.
//
// The field evidence: six artifacts on one instance, all in `Required`
// repositories running `quarantine_duration_secs = 1`, each rejected
// `Unsigned` 1.01–2.78 s after its quarantine anchor and VERIFIED ~5.1 s
// after that rejection. With cosign the signature necessarily follows the
// subject it signs — the signer must resolve the subject manifest before it
// can attach a signature to it — so the verify running first is the normal
// ordering, and the 18878 healthy artifacts on the same instance are that
// same ordering winning the race rather than a different mechanism.
//
// These tests reproduce the ordering and pin the outcome: the first verdict
// HOLDS, the later signature clears, and the artifact ends up releasable.
// ===========================================================================

/// A verifier with the shape a real one has: `Verified` when the
/// orchestrator handed it a bundle, `NoAttestation` when it did not. One
/// port can then serve both legs of a push-then-sign ordering.
struct BundlePresencePort;

impl ProvenancePort for BundlePresencePort {
    fn name(&self) -> &str {
        "cosign"
    }
    fn applies_to(&self, format: &str) -> bool {
        format == "oci"
    }
    fn verify<'a>(
        &'a self,
        _subject: &'a ProvenanceSubject<'a>,
        bundles: &'a [AttestationBundle],
        _policy: &'a ProvenanceRequirements<'a>,
    ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
        let signed = !bundles.is_empty();
        Box::pin(async move {
            Ok(if signed {
                ProvenanceVerdict::verified(sample_identity(), None)
            } else {
                ProvenanceVerdict::no_attestation()
            })
        })
    }
    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Put the fixture artifact in the measured production shape: a `Required`
/// repository with a **1-second** observation window whose anchor is
/// already `elapsed_secs` in the past, so this verify lands after the
/// window closed — the 1.01–2.78 s anchor→verdict interval of the field
/// evidence.
fn age_artifact_past_a_one_second_window(f: &Fixture, elapsed_secs: i64) {
    seed_required_policy_with_duration(f, 1);
    let mut artifact = f.artifacts.get(f.artifact_id).unwrap();
    let anchor = chrono::Utc::now() - chrono::Duration::seconds(elapsed_secs);
    artifact.quarantine_window_start = Some(anchor);
    artifact.quarantine_deadline = Some(anchor + chrono::Duration::seconds(1));
    f.artifacts.insert(artifact);
}

/// Drive the real release gate over a temporary stream with a clean scan
/// and, when requested, a verified provenance verdict. Restore the
/// fixture's committed stream afterwards so a later verify sees its own
/// earlier hold reason.
async fn timer_release_is_granted(f: &Fixture, provenance_verified: bool) -> bool {
    let stream_id = StreamId::artifact(f.artifact_id);
    let committed = f.events.stream_snapshot(&stream_id);
    let mut stream = vec![persisted_scan_completed(f.artifact_id, 0, 0)];
    if provenance_verified {
        stream.push(persisted_verified(f.artifact_id, None));
    }
    let granted = timer_release_is_granted_over(f, stream).await;
    f.events.set_stream(&stream_id, committed);
    granted
}

/// [`timer_release_is_granted`] over a caller-supplied stream, so a test
/// can put the `ProvenanceVerified` the run ACTUALLY committed in front of
/// the gate instead of a hand-built stand-in.
async fn timer_release_is_granted_over(f: &Fixture, stream: Vec<PersistedEvent>) -> bool {
    let stream_id = StreamId::artifact(f.artifact_id);
    f.events.set_stream(&stream_id, stream);

    let quarantine_uc = QuarantineUseCase::new(
        f.artifacts.clone(),
        crate::event_store_publisher::wrap_for_test(f.events.clone()),
        Arc::new(MockArtifactLifecycle::new(
            f.artifacts.clone(),
            f.events.clone(),
        )),
        f.repositories.clone(),
        f.projections.clone(),
        f.content_references.clone(),
        f.storage.clone(),
        Arc::new(MockJobsRepository::new()),
        Arc::new(QuarantineAnchorResolver::new(
            f.artifacts.clone(),
            f.content_references.clone(),
            f.projections.clone(),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        )),
    );
    !quarantine_uc
        .release_expired(vec![f.artifact_id])
        .await
        .expect("release_expired must not itself error")
        .released
        .is_empty()
}

/// **The regression test for the whole amendment.** A signed push under
/// `Required` with a 1-second window, in the order production actually
/// produces: the verdict runs first and finds nothing, the signature lands
/// afterwards. The first verdict must not terminalise, and the artifact
/// must end up releasable.
#[tokio::test]
async fn push_then_sign_under_a_one_second_window_holds_then_clears_and_releases() {
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![Arc::new(BundlePresencePort) as Arc<dyn ProvenancePort>],
    );
    age_artifact_past_a_one_second_window(&f, 2); // verdict at t+2 s

    // Leg 1 — the verdict runs before the signature exists.
    let held = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        held,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "the artifact is unsigned only because nothing has signed it YET — that is a \
         statement about this instant, not about the artifact",
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined,
    );
    assert!(
        !timer_release_is_granted(&f, false).await,
        "while held the artifact is NOT releasable — holding is fail-closed, it is \
         only not terminal",
    );

    // Leg 2 — the signature lands ~5 s later and the next verify clears it.
    seed_bundle(&f, b"the-signature-that-arrived-late");
    let cleared = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        cleared,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        },
        "the late signature must still be able to clear the artifact — which a \
         terminal rejection would have made impossible",
    );

    assert!(
        timer_release_is_granted(&f, true).await,
        "the artifact must end up RELEASABLE: this is the property the six \
         production artifacts lost by one verify tick",
    );
}

/// The same ordering for a **constituent** (an OCI config/layer blob, which
/// can never carry an attestation of its own). It held before via
/// `is_constituent`; it must still hold now via the reason — which is what
/// proves that predicate was redundant rather than load-bearing.
#[tokio::test]
async fn constituent_under_a_one_second_window_still_holds() {
    let f = build_constituent(
        RepositoryFormat::Oci,
        None,
        vec![Arc::new(BundlePresencePort) as Arc<dyn ProvenancePort>],
    );
    age_artifact_past_a_one_second_window(&f, 2);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSubject,
        },
        "a constituent holds on the reason now, and reports the label that says what \
         it is waiting for: its subject, not its own signature",
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined,
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

/// The same ordering for a **referenced descendant** — an artifact that is
/// already some other artifact's `content_references` target. It held
/// before via `is_referenced_descendant`, a predicate this change deletes
/// along with its per-verify `content_references` lookup; it must still
/// hold, and its later clearance must still land.
#[tokio::test]
async fn referenced_descendant_under_a_one_second_window_still_holds_then_clears() {
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![Arc::new(BundlePresencePort) as Arc<dyn ProvenancePort>],
    );
    age_artifact_past_a_one_second_window(&f, 2);
    seed_descendant_edge(&f);

    let held = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        held,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "a referenced-tree descendant holds without anyone looking up its edges",
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined,
    );

    seed_bundle(&f, b"the-signature-that-arrived-late");
    let cleared = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        cleared,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        },
    );
}

/// **A never-signed artifact under `Required` is never released.** The hold
/// is indefinite (D4: no deadline, no timer, the artifact leaves it only by
/// being verified or by an existing operator authority), and indefinite
/// must mean held — not quietly releasable once the window elapses. Driving
/// the verify repeatedly stands in for the expiry backstop re-running.
#[tokio::test]
async fn never_signed_required_artifact_is_never_released() {
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![Arc::new(BundlePresencePort) as Arc<dyn ProvenancePort>],
    );
    age_artifact_past_a_one_second_window(&f, 60 * 60); // an hour past expiry

    for attempt in 1..=3 {
        let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        assert_eq!(
            outcome,
            ProvenanceRunOutcome::Applied {
                unreadable_skipped: 0,
                event_appended: attempt == 1,
                verdict: ProvenanceVerdictSummary::HeldPendingSignature,
            },
            "attempt {attempt}: the hold is indefinite, and never converts to a verdict",
        );
        assert_eq!(
            f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Quarantined,
        );
        assert!(
            !timer_release_is_granted(&f, false).await,
            "attempt {attempt}: a never-signed Required artifact must never release — \
             its clearance stays Pending, which denies the timer arm",
        );
    }
    assert_eq!(held_events(&f).len(), 1);
}

/// **The other half of D6.** A positive disproof stays terminal, and its
/// stream must carry BOTH the axis event and the terminal-status event: a
/// `Rejected` projection with only a `ProvenanceRejected` behind it is the
/// illegal state the amendment outlaws — it cannot be audited or
/// re-derived, and (as the field evidence showed) it is invisible to anyone
/// reading the stream to find out what happened.
///
/// **Committed as one batch, the companion immediately after the disproof
/// — and a reader depends on that.** The provenance-misrejection repair
/// recognises a disproof's companion by observation: the next event on the
/// stream, an `ArtifactRejected{Provenance}` sharing the disproof's
/// correlation id, which is what one committed batch becomes in the store.
/// Split the pair across two commits, or put an event between the two, and
/// every disproof this path writes reads as unpaired to that repair.
#[tokio::test]
async fn positive_disproof_is_terminal_and_commits_its_companion_adjacent_in_one_batch() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"a-signature-by-an-untrusted-key");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::UntrustedIdentity),
        },
        "a signature that is PRESENT and invalid is a statement about the artifact, \
         equally wrong at every later moment — it stays terminal",
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Rejected,
    );

    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(
        transitions.len(),
        1,
        "one batch, committed atomically — one append, one correlation id, which is \
         half of what the misrejection repair reads as the disproof's companion"
    );
    let events: Vec<&DomainEvent> = transitions[0].1.events.iter().map(|e| &e.event).collect();
    assert_eq!(
        events.len(),
        2,
        "the terminal status needs a terminal event — and nothing between the two, \
         because the misrejection repair reads the event after a disproof as its \
         companion"
    );
    let DomainEvent::ProvenanceRejected(axis) = events[0] else {
        panic!("expected ProvenanceRejected first, got {:?}", events[0]);
    };
    assert_eq!(axis.reason, ProvenanceRejectReason::UntrustedIdentity);
    let DomainEvent::ArtifactRejected(companion) = events[1] else {
        panic!(
            "expected the ArtifactRejected companion, got {:?}",
            events[1]
        );
    };
    assert_eq!(
        companion.rejected_by,
        hort_domain::events::RejectionReason::Provenance,
        "the companion is attributed to the provenance axis — `Scanner` would make it \
         eligible for a scan re-judgement",
    );
}

/// **The regression to treat as the important one.** A `Rejected`
/// artifact — rejected by a SCAN policy — must never lift itself back to
/// `Quarantined` on the provenance axis. Before the amendment the unsigned
/// arm wrote `Rejected` (equal to the loaded status, so
/// `commit_provenance_verdict`'s skip-unchanged contract suppressed the
/// write); now it writes nothing at all, which must not become an
/// opportunity to write `Quarantined` instead.
#[tokio::test]
async fn unsigned_hold_never_lifts_a_scan_rejected_artifact_back_to_quarantined() {
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![Arc::new(BundlePresencePort) as Arc<dyn ProvenancePort>],
    );
    age_artifact_past_a_one_second_window(&f, 2);
    // The scan axis already condemned this artifact.
    let mut artifact = f.artifacts.get(f.artifact_id).unwrap();
    artifact.quarantine_status = QuarantineStatus::Rejected;
    f.artifacts.insert(artifact);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Rejected,
        "the provenance hold must leave a scan rejection exactly where it found it — \
         re-opening this is how the whole defect stayed concealed",
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

// ===========================================================================
// Issue #115 defect (b) — referenced-tree descendants HOLD on
// NoAttestation × Required, even with the window closed.
//
// The defect: OCI pull-through writes `oci_config`/`oci_layer` edges before
// the blobs are pulled, so each layer ingests as a ZERO-WINDOW descendant
// (#46: anchor = ingested_at − duration ⇒ window_open == false immediately).
// Under `Required`, the ingest-enqueued verify found no bundle for the layer
// digest (cosign signs only the top-level digest) and terminally rejected it
// as `Unsigned` — BEFORE the subject's cascade could clear it. The cascade
// then refuses the rejected constituent ("terminal is terminal"), so a
// correctly-signed image became permanently unpullable.
//
// The descendant carve-out that closed it is gone: the hold is now
// unconditional (ADR 0039's 2026-09-12 amendment, D3), so these tests pin
// that the SHAPE still holds — through the reason, with no edge lookup.
// ===========================================================================

/// Seed an `oci_layer` content-reference edge making the fixture's subject
/// artifact a referenced-tree descendant of some other artifact — the exact
/// shape the OCI pull-through edge writer produces for a manifest's layer
/// blob before the blob itself is pulled.
fn seed_descendant_edge(f: &Fixture) {
    futures::executor::block_on(async {
        f.content_references
            .insert(ContentReference {
                source_artifact_id: Uuid::new_v4(), // the parent manifest
                target_content_hash: f.content_hash.clone(),
                kind: "oci_layer".to_string(),
                metadata: serde_json::Value::Null,
                repository_id: f.repository_id,
                recorded_at: chrono::Utc::now(),
            })
            .await
            .expect("seed descendant content-reference edge");
    });
}

/// **The regression test for #115 defect (b).** Identical setup to
/// `required_unsigned_window_closed_rejects_unsigned` above (zero-width
/// window ⇒ `window_open == false`) except the artifact carries an
/// `oci_layer` edge making it a referenced-tree descendant. It must HOLD as
/// `HeldPendingSignature` instead of terminally rejecting, so the parent's
/// later cascade can still clear it.
#[tokio::test]
async fn required_unsigned_window_closed_descendant_holds_instead_of_rejecting() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0); // window CLOSED
    seed_descendant_edge(&f); // …but it IS a descendant

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "a zero-window referenced-tree descendant must HOLD — and must report the \
         HeldPendingSignature summary, not the allowed-unsigned NoAttestation no-op",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "held descendant stays Quarantined so the parent's cascade can clear it",
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

/// The carve-out is scoped to the unsigned arm: a descendant whose
/// signature is genuinely BAD still rejects terminally. A blanket
/// "descendants are never rejected" would let a tampered layer through.
#[tokio::test]
async fn required_descendant_with_bad_signature_still_rejects() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 24 * 3600); // even mid-window
    seed_descendant_edge(&f);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::UntrustedIdentity),
        },
        "a BAD signature on a descendant is position-independent and still terminal",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
}

// ===========================================================================
// Constituents HOLD on NoAttestation × Required — with the window closed AND
// with no inbound edge at all.
//
// The gap the descendant hold above leaves open: an inbound
// `content_references` edge records what has been ingested SO FAR, not what
// the artifact IS. An OCI client pushes an image's blobs BEFORE the manifest
// that references them, so on a push (not pull-through) the blob has no
// inbound edge during exactly the interval where a `Required` scope with a
// window shorter than the push resolves `window_open == false`. Both
// disjuncts were then false and the blob terminally rejected itself as
// `Unsigned` — unreachable by `reevaluate` (scan-clearable only), by the
// cascade (which forbids `Rejected`) and, at the time, by the manual
// release too. The manual release has since gained the provenance axis
// (ADR 0007, "The axis boundary for a `Rejected` artifact"), but that is a
// curator's attended override and not a path the push-order race can take
// by itself: servability of a correctly signed image would still depend on
// client push order plus a human noticing. The hold is what makes it
// depend on neither.
//
// `is_constituent` survives as the hold's LABEL, not its gate: the hold is
// unconditional now, and the classification only says what the artifact is
// waiting for (its subject, rather than its own signature).
// ===========================================================================

/// The core regression: window CLOSED, NO edges, unsigned, `Required`, and
/// the repo's format handler classifies the artifact as a constituent. It
/// must HOLD as `HeldPendingSubject` — a label distinct from the
/// window-open `HeldPendingSignature`, because nothing is waiting for THIS
/// row to be signed.
#[tokio::test]
async fn required_unsigned_window_closed_constituent_holds_instead_of_rejecting() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build_constituent(
        RepositoryFormat::Oci,
        None,
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0); // window CLOSED
                                               // …and deliberately NO descendant edge: this is the push-order case.

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSubject,
        },
        "an unsigned constituent with a closed window and no edges must HOLD, \
         reported as HeldPendingSubject",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "the held constituent stays Quarantined so its subject can clear it",
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

/// The same scope with the format handler answering `false` — a SUBJECT.
/// It holds too (the outcome is shape-independent), but under the other
/// label: a subject is waiting for its own signature, a constituent for its
/// subject's cascade. Pins that `is_constituent` still drives the reporting
/// distinction now that it no longer drives the outcome.
#[tokio::test]
async fn required_unsigned_window_closed_non_constituent_holds_pending_signature() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "a subject holds pending its OWN signature — same hold as the constituent, \
         different thing to wait for",
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined,
    );
}

/// A format whose handler is registered but answers `false`
/// (`is_provenance_constituent`'s trait default — every format except OCI)
/// reports the subject label. Uses a non-OCI repo format with a verifier
/// that nonetheless applies, so the only variable is the classification.
#[tokio::test]
async fn required_unsigned_window_closed_non_oci_format_holds_pending_signature() {
    struct AnyFormatPort;
    impl ProvenancePort for AnyFormatPort {
        fn name(&self) -> &str {
            "cosign"
        }
        fn applies_to(&self, _format: &str) -> bool {
            true
        }
        fn verify<'a>(
            &'a self,
            _artifact: &'a ProvenanceSubject<'a>,
            _bundles: &'a [AttestationBundle],
            _policy: &'a ProvenanceRequirements<'a>,
        ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
            Box::pin(async { Ok(ProvenanceVerdict::no_attestation()) })
        }
        fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    let f = build(
        RepositoryFormat::Npm,
        None,
        vec![],
        vec![Arc::new(AnyFormatPort) as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "a non-OCI format's handler answers `false`, so its unsigned artifacts \
         hold as subjects",
    );
}

/// The constituent hold is scoped to a MISSING attestation. A forged /
/// untrusted signature on a constituent is already wrong and still rejects
/// terminally — otherwise the hold would degenerate into "blobs are never
/// rejected" and let a tampered layer through.
#[tokio::test]
async fn required_constituent_with_bad_signature_still_rejects() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity),
    ));
    let f = build_constituent(
        RepositoryFormat::Oci,
        None,
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::UntrustedIdentity),
        },
        "a BAD signature on a constituent is position-independent and still terminal",
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Rejected,
    );
}

/// A fetch failure on a **constituent** holds under the indeterminate
/// reason — NOT `held_pending_subject`. The hold label answers "what is
/// the operator waiting for", and for a check that could not be carried
/// out the answer is the same whatever shape the artifact has: our fetch.
/// A constituent reported as `held_pending_subject` here would send
/// somebody looking for a parent manifest that may already be present.
///
/// Fail-closed is unweakened — the artifact stays `Quarantined` with no
/// `ProvenanceVerified`, so the release gate still reads `Pending`.
#[tokio::test]
async fn required_constituent_fetch_failure_holds_indeterminate_not_pending_subject() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build_constituent(
        RepositoryFormat::Oci,
        None,
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0);
    seed_dangling_bundle_referrer(&f).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldIndeterminate,
        },
        "a fetch exhaustion under Required holds, and the indeterminate hold is not \
         split by the artifact's shape",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(saved.rejection_reason, None);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

/// **The S4 window-expiry backstop must not terminalize a held
/// constituent.** The backstop re-enqueues a `provenance-verify` for a
/// still-`Pending` artifact once its deadline passes; that re-run re-enters
/// the same arm with `window_open == false`. Driving the verify three times
/// proves the hold is idempotent rather than a one-shot reprieve that a
/// later sweep converts into the terminal rejection.
#[tokio::test]
async fn constituent_stays_held_across_repeated_expired_verifies() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build_constituent(
        RepositoryFormat::Oci,
        None,
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0);

    for attempt in 1..=3 {
        let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        assert_eq!(
            outcome,
            ProvenanceRunOutcome::Applied {
                unreadable_skipped: 0,
                event_appended: attempt == 1,
                verdict: ProvenanceVerdictSummary::HeldPendingSubject,
            },
            "attempt {attempt}: the expiry backstop must re-hold, never terminalize",
        );
        assert_eq!(
            f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
            QuarantineStatus::Quarantined,
        );
        assert_eq!(held_events(&f).len(), 1);
    }
}

/// **The acceptance scenario, at unit level.** A `Required` scope whose
/// observation window (1 s) is shorter than the client's push takes:
///
/// 1. The image's config blob is pushed first and verified — no manifest
///    exists yet, so it has no inbound edge, its window has already closed,
///    and it carries no attestation of its own. It HOLDS.
/// 2. The manifest is pushed and signed, and its verify succeeds. The
///    verify-time cascade clears the blob that has been sitting held.
///
/// The blob ends up cleared, so the image is servable — and the outcome does
/// not depend on which of the two was pushed first. Before the constituent
/// hold, step 1 terminalized the blob and step 2's cascade refused it
/// ("terminal is terminal"), permanently bricking the image.
#[tokio::test]
async fn constituent_held_under_short_window_is_cleared_by_its_subject_cascade() {
    /// Verified when the orchestrator found an attestation bundle,
    /// unsigned when it did not — the shape a real verifier has, and the
    /// only way one port can serve both legs of this scenario.
    struct BundleAwarePort;
    impl ProvenancePort for BundleAwarePort {
        fn name(&self) -> &str {
            "cosign"
        }
        fn applies_to(&self, format: &str) -> bool {
            format == "oci"
        }
        fn verify<'a>(
            &'a self,
            _artifact: &'a ProvenanceSubject<'a>,
            bundles: &'a [AttestationBundle],
            _policy: &'a ProvenanceRequirements<'a>,
        ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
            let verdict = if bundles.is_empty() {
                ProvenanceVerdict::no_attestation()
            } else {
                ProvenanceVerdict::verified(sample_identity(), None)
            };
            Box::pin(async move { Ok(verdict) })
        }
        fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    let config = hexhash('a');
    let payload = image_manifest_body(&config, &[]);
    // The subject is the signed manifest; the stub handler answers
    // "constituent" for every row, which is inert on the manifest's own
    // Verified verdict and load-bearing on the blob's unsigned one.
    let f = build_inner(
        RepositoryFormat::Oci,
        None,
        vec![sample_pattern()],
        vec![Arc::new(BundleAwarePort) as Arc<dyn ProvenancePort>],
        &payload,
        true,
    );
    // A one-second window — shorter than a real multi-second push.
    seed_required_policy_with_duration(&f, 1);
    seed_bundle(&f, b"valid-manifest-signature-bundle");

    // Leg 1: the config blob is pushed first. Its own quarantine anchor is
    // already outside the 1 s window and no manifest references it yet.
    let blob_id = seed_held_artifact(&f, f.repository_id, &config);
    let mut blob = f.artifacts.get(blob_id).unwrap();
    blob.quarantine_window_start = Some(chrono::Utc::now() - chrono::Duration::seconds(60));
    f.artifacts.insert(blob);
    f.storage.insert_content(config.clone(), b"config".to_vec());

    let blob_outcome = f.uc.verify_artifact(blob_id).await.expect("Ok");
    assert_eq!(
        blob_outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSubject,
        },
        "the blob's window has closed and its manifest does not exist yet — it must HOLD",
    );
    assert_eq!(
        f.artifacts.get(blob_id).unwrap().quarantine_status,
        QuarantineStatus::Quarantined,
    );

    // Leg 2: the manifest lands, is signed, and verifies. Its cascade
    // clears the blob its signed bytes bind.
    let subject_outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert!(matches!(
        subject_outcome,
        ProvenanceRunOutcome::Applied {
            verdict: ProvenanceVerdictSummary::Verified,
            ..
        }
    ));

    let cascaded = cascaded_events(&f);
    assert!(
        cascaded.iter().any(|(id, e)| *id == blob_id
            && e.content_hash == config
            && e.cascaded_from.as_ref() == Some(&f.content_hash)),
        "the previously-HELD constituent must be cleared by the subject's cascade, \
         carrying the root-digest attribution; got {cascaded:?}",
    );
}

// ---------------------------------------------------------------------------
// Required + unsigned + MISSING quarantine_window_start on an ALREADY
// `Quarantined` artifact. `Quarantined` status with a `None` anchor is an
// anomalous/corrupted shape — `Artifact::quarantine` always sets both
// together — not the issue #90 TOCTOU symptom (which shows `None` status;
// see `required_unsigned_none_status_*` below, the bounded-requeue
// defense-in-depth). It used to resolve "window closed" and terminalise;
// it now holds like any other unsigned artifact, which is the safe
// direction for an anomalous shape (fail-closed, and correctable).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_unsigned_missing_window_start_holds_like_any_other_unsigned() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 24 * 3600);
    // Overwrite the fixture artifact with a NULL quarantine anchor — an
    // anchor-less `Quarantined` artifact used to resolve "window closed"
    // and terminalise. It is now simply unsigned, like any other.
    let mut artifact = f.artifacts.get(f.artifact_id).unwrap();
    artifact.quarantine_window_start = None;
    f.artifacts.insert(artifact);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "the quarantine anchor is not an input to the provenance verdict any more",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

// ---------------------------------------------------------------------------
// Bounded requeue defense-in-depth. Required + unsigned + a `None`-status,
// RECENTLY-INGESTED artifact must NOT resolve terminally: this is the exact
// shape a job racing the (now-atomic) ingest+quarantine commit would have
// observed before that commit became atomic. Past the grace window the SAME
// shape (permissive `quarantine_duration_secs == 0`, which never
// quarantines — a legitimate permanent `None`-status steady state) still
// resolves to the pre-existing terminal behavior.
//
// The `None` status is the whole of the state question; the predicate does
// not also read `quarantine_window_start`, and
// `requeue_does_not_consult_the_quarantine_anchor` below is what holds that.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_unsigned_none_status_young_artifact_requeues_instead_of_rejecting() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 24 * 3600);
    // None status, no anchor, created just now — exactly the TOCTOU shape.
    let mut artifact = f.artifacts.get(f.artifact_id).unwrap();
    artifact.quarantine_status = QuarantineStatus::None;
    artifact.quarantine_window_start = None;
    artifact.created_at = chrono::Utc::now();
    f.artifacts.insert(artifact);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::RequeuedNoAnchor,
        "a None-status, anchor-less, recently-ingested artifact must requeue, not terminally \
         reject — it may be mid-transition to Quarantined",
    );

    // No verdict was applied: no event committed, no state transition.
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "the bounded-requeue guard must short-circuit before any commit"
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::None,
        "status must be untouched by the requeue"
    );
}

/// **The predicate reads the status, not the anchor.** A `None`-status
/// artifact carrying a window is a state no production path produces — no
/// transition writes a window without moving the status, and none returns
/// an artifact to `None` (pinned in `hort-domain` by
/// `quarantine_transitions::tests::no_transition_returns_an_artifact_to_the_none_status`
/// and `artifact::tests::every_anchor_write_leaves_the_artifact_quarantined`).
/// So the requeue must not depend on the difference: the conjunct that did
/// said nothing the status does not, and it made
/// `quarantine_window_start` carry a second meaning ("this artifact was
/// never quarantined") beside its real one ("a window is in force since").
///
/// Constructing the impossible state is the point — it is the only way to
/// observe whether the conjunct is still there. Put the conjunct back and
/// this test fails while
/// `required_unsigned_none_status_young_artifact_requeues_instead_of_rejecting`
/// stays green, which is why both are here.
#[tokio::test]
async fn requeue_does_not_consult_the_quarantine_anchor() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 24 * 3600);
    let mut artifact = f.artifacts.get(f.artifact_id).unwrap();
    artifact.quarantine_status = QuarantineStatus::None;
    artifact.created_at = chrono::Utc::now();
    // The column set on a `None`-status row — the shape the removed
    // conjunct was the only reader of.
    artifact.quarantine_window_start = Some(artifact.created_at);
    f.artifacts.insert(artifact);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::RequeuedNoAnchor,
        "the bounded requeue is gated on the `None` status and the artifact's age; a \
         stamped window must not change the verdict, or `quarantine_window_start` is \
         back to meaning two things at once",
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "the bounded-requeue guard must short-circuit before any commit"
    );
}

#[tokio::test]
async fn required_unsigned_none_status_old_artifact_past_grace_holds() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 24 * 3600);
    // Same None-status/no-anchor shape, but ingested well outside the grace
    // window — the steady-state permissive-policy case, not a transient
    // race. Must fall through to the pre-existing terminal resolution.
    let mut artifact = f.artifacts.get(f.artifact_id).unwrap();
    artifact.quarantine_status = QuarantineStatus::None;
    artifact.quarantine_window_start = None;
    artifact.created_at = chrono::Utc::now() - chrono::Duration::hours(1);
    f.artifacts.insert(artifact);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "past the grace window the requeue stops, and what it falls through to is the \
         ordinary unsigned hold — never a terminal rejection",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::None,
        "a permissive (never-quarantined) artifact's status is untouched by the hold",
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

// The bounded-requeue guard is scoped to `NoAttestation` ONLY — a forged
// signature on a young, `None`-status artifact must still reject
// IMMEDIATELY, not get a free pass via requeue. Proves the guard cannot be
// used to stall out a genuine bad-signature rejection.
#[tokio::test]
async fn required_young_none_status_forged_signature_still_rejects_immediately() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 24 * 3600);
    seed_bundle(&f, b"forged-bundle-bytes");
    // Same young/None-status/no-anchor shape as the requeue test above —
    // the only difference is the verifier's verdict.
    let mut artifact = f.artifacts.get(f.artifact_id).unwrap();
    artifact.quarantine_status = QuarantineStatus::None;
    artifact.quarantine_window_start = None;
    artifact.created_at = chrono::Utc::now();
    f.artifacts.insert(artifact);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::UntrustedIdentity),
        },
        "a forged/untrusted signature must reject immediately — the requeue guard only ever \
         applies to NoAttestation, never to a Rejected verdict",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
}

// ---------------------------------------------------------------------------
// issue #90 facet 2, AMENDED BY issue #108 (H2b) — a provenance-verdict
// commit built from a stale in-memory `Artifact` snapshot must not clobber
// EITHER the anchor a concurrently-committed transition wrote (#90) NOR the
// `quarantine_status` that transition wrote (#108).
//
// **This test previously asserted the opposite of what it asserts now, and
// the flip is the point.** As written for #90 it ended with "the verdict's
// own status change must land" — i.e. it CODIFIED the status clobber as the
// contract, protecting only `quarantine_window_start`. #90 scoped the write
// to the status column, which hardened every OTHER column against the stale
// snapshot but left the security-load-bearing one written unconditionally
// from it. The scenario is now oriented the way the real defect runs: the
// CONCURRENT writer commits `Rejected` (a scan verdict), and the stale
// provenance verdict resolves `Verified` — which leaves the status
// `Quarantined`, exactly equal to what it loaded. Under the skip-unchanged
// rule that is no status write at all, so the concurrent `Rejected`
// survives. Pre-#108 the same commit wrote `Quarantined` back over
// `Rejected`, resurrecting a rejected artifact into a timer-releasable
// state. The #90 anchor-survival assertion is kept verbatim alongside it.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn provenance_verdict_commit_does_not_clobber_concurrently_written_status_or_anchor() {
    let f = build(RepositoryFormat::Oci, None, vec![], vec![]);

    // A STALE in-memory snapshot — as if `verify_artifact` loaded the
    // artifact BEFORE the concurrent scan verdict below landed:
    // `Quarantined`, no anchor yet.
    let mut stale = f.artifacts.get(f.artifact_id).unwrap();
    stale.quarantine_status = QuarantineStatus::Quarantined;
    stale.quarantine_window_start = None;
    // What the verify path loaded — the guard the conditional write keys on.
    let prior_status = stale.quarantine_status;

    // The concurrent scan verdict commits `Rejected` AND sets the anchor —
    // AFTER the stale snapshot above was captured.
    let anchor = chrono::Utc::now();
    let mut current = f.artifacts.get(f.artifact_id).unwrap();
    current.quarantine_status = QuarantineStatus::Rejected;
    current.quarantine_window_start = Some(anchor);
    f.artifacts.insert(current);

    // The (stale) provenance verdict now commits `Verified`. Per
    // `Artifact::complete_provenance`'s `Verified` arm the status is left
    // untouched — still `Quarantined` on the stale snapshot, i.e. EQUAL to
    // `prior_status`.
    let event = DomainEvent::ProvenanceVerified(hort_domain::events::ProvenanceVerified {
        artifact_id: f.artifact_id,
        content_hash: f.content_hash.clone(),
        backend: "cosign".to_string(),
        signer: sample_identity(),
        predicate_type: None,
        cascaded_from: None,
    });
    f.lifecycle
        .commit_provenance_verdict(
            &stale,
            AppendEvents {
                stream_id: StreamId::artifact(f.artifact_id),
                expected_version: ExpectedVersion::Any,
                events: vec![EventToAppend::new(event)],
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: system_actor(),
            },
            prior_status,
        )
        .await
        .expect("commit_provenance_verdict");

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Rejected,
        "issue #108: the concurrently-committed Rejected must SURVIVE — a Verified verdict \
         leaves the status unchanged from what it loaded, so it must write no status at all. \
         Reverting it to Quarantined here is the resurrect-then-timer-release defect."
    );
    assert_eq!(
        saved.quarantine_window_start,
        Some(anchor),
        "the concurrently-committed anchor must survive — a column-scoped verdict commit must \
         not clobber it with the stale snapshot's None"
    );
}

// ---------------------------------------------------------------------------
// issue #108 H2b, the OTHER arm — when the verdict DOES change the status
// (a genuine `Rejected` decision, not the skip-unchanged `Verified` case)
// and the persisted row has meanwhile moved off the loaded status, the
// conditional write must fail `Conflict` rather than overwrite. This is the
// defense-in-depth backstop behind the event-store OCC: it fires even on a
// path whose append did not conflict (here, `ExpectedVersion::Any`).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn provenance_verdict_commit_conflicts_when_status_moved_under_it() {
    let f = build(RepositoryFormat::Oci, None, vec![], vec![]);

    let mut stale = f.artifacts.get(f.artifact_id).unwrap();
    stale.quarantine_status = QuarantineStatus::Quarantined;
    let prior_status = stale.quarantine_status;

    // Concurrent writer moves the row off `prior_status`.
    let mut current = f.artifacts.get(f.artifact_id).unwrap();
    current.quarantine_status = QuarantineStatus::Released;
    f.artifacts.insert(current);

    // The stale verdict decides `Rejected` — a real status CHANGE, so
    // skip-unchanged does not apply and the conditional write is reached.
    stale.quarantine_status = QuarantineStatus::Rejected;
    let event = DomainEvent::ProvenanceRejected(hort_domain::events::ProvenanceRejected {
        artifact_id: f.artifact_id,
        content_hash: f.content_hash.clone(),
        backend: "(policy)".to_string(),
        reason: ProvenanceRejectReason::Unsigned,
    });
    let err = f
        .lifecycle
        .commit_provenance_verdict(
            &stale,
            AppendEvents {
                stream_id: StreamId::artifact(f.artifact_id),
                expected_version: ExpectedVersion::Any,
                events: vec![EventToAppend::new(event)],
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: system_actor(),
            },
            prior_status,
        )
        .await
        .expect_err("a status that moved under the verdict must Conflict, not be overwritten");
    assert!(
        matches!(err, DomainError::Conflict(_)),
        "expected Conflict (distinct from NotFound, which stays reserved for an absent id); \
         got {err:?}"
    );
    assert_eq!(
        f.artifacts.get(f.artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Released,
        "the concurrent writer's status must be left exactly as it was"
    );
}

// ---------------------------------------------------------------------------
// issue #108 Item 4 — true-concurrency interleave regression pin.
//
// The two #90-lineage tests above (flipped by Item 1) call
// `commit_provenance_verdict` DIRECTLY with a hand-built "stale" `Artifact`
// and `ExpectedVersion::Any` — they never drive `verify_artifact`'s own
// early-version-read code, and `ExpectedVersion::Any` means no OCC check is
// even attempted. This test is the composed end-to-end proof: it drives the
// REAL `verify_artifact` entry point (issue #108's actual production code
// path, including Item 1's early `read_unpaired_append_version` call and #115
// Item 3's descendant resolution — nothing here is hand-rolled), and injects
// a concurrent scan-verdict commit exactly inside the H2a race window: after
// `verify_artifact`'s own artifact load + early version read (both happen
// at the very top of the function, before any bundle-fetch/verify round
// trip), but before its own `commit_provenance_verdict` call at the end.
//
// The injection point is the `ProvenancePort::verify()` call itself —
// `verify_artifact` awaits it well inside the H2a window (after the load +
// early read, before the commit), so a verifier stub that performs the
// "concurrent write" as a side effect of answering the verify request lands
// it at exactly the right point in the REAL control flow, with no manual
// pausing/resuming of `verify_artifact` and no direct call to any of its
// private helper methods.
//
// **Documented mock limitation (per the directive's explicit fallback
// clause):** `MockArtifactLifecycle::commit_provenance_verdict` does not
// consult `self.event_store` for `expected_version` validation at all —
// unlike `commit_scan_result_with_score`, which CAN be wired to a shared
// `MockEventStore` via `with_scan_result_paired_mocks` and genuinely
// `append`s through it, `commit_provenance_verdict`'s test double only ever
// records into `self.transitions` / `self.artifacts`, so it can never
// observe an event-store version conflict regardless of what
// `expected_version` the real early-read computed. Item 1's event-store OCC
// (layer 1) therefore cannot be exercised end-to-end through this mock; the
// event-store-backed Postgres adapter tests already added in Item 1
// (`save_verdict_status_in_tx_conflicts_when_prior_status_changed` and
// siblings, run live against a real Postgres in that item's report) are
// what actually proves layer 1 works. This test instead pins the STRONGEST
// property reachable through `verify_artifact`'s real control flow: layer 2
// (skip-unchanged). The interleaved verdict here is `Verified` — per
// `Artifact::complete_provenance`'s `Verified` arm (ADR 0007: "a Verified
// outcome does not release the artifact early"), the domain transition
// leaves `quarantine_status` unchanged from what `verify_artifact` loaded,
// so `prior_status == artifact.quarantine_status` always holds and the
// status-column write is skipped ENTIRELY — not merely refused via a
// conditional-write Conflict (layer 3). This is precisely the ORIGINAL H2
// defect shape from the design doc's own Context section ("a signed image
// that also trips a scan policy resurrects Rejected -> Quarantined") — the
// composed proof the directive asks for.
/// Test-only `ProvenancePort` whose `verify()` call injects the concurrent
/// scan-rejection commit as a side effect of answering the verify request —
/// see the regression pin below for why this lands the write genuinely
/// inside `verify_artifact`'s real H2a race window (after its load + early
/// version read, before its own commit), with no manual pausing of the
/// function under test and no direct call to any of its private helpers.
struct InterleavingProvenancePort {
    artifacts: Arc<MockArtifactRepository>,
    events: Arc<MockEventStore>,
    artifact_id: Uuid,
}

impl ProvenancePort for InterleavingProvenancePort {
    fn name(&self) -> &str {
        "cosign"
    }

    fn applies_to(&self, format: &str) -> bool {
        format == "oci"
    }

    fn verify<'a>(
        &'a self,
        _subject: &'a ProvenanceSubject<'a>,
        _bundles: &'a [AttestationBundle],
        _requirements: &'a ProvenanceRequirements<'a>,
    ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
        Box::pin(async move {
            // The concurrent writer's own load-modify-commit, via the SAME
            // real domain transition `record_scan_result`'s reject branch
            // uses — landing here, squarely inside `verify_artifact`'s
            // window between its early version read (already executed by
            // the time this runs) and its eventual `commit_provenance_verdict`
            // call (not yet run).
            let mut concurrent = self
                .artifacts
                .get(self.artifact_id)
                .expect("artifact seeded before verify_artifact was called");
            concurrent
                .reject_from_scan(
                    "critical severity finding".into(),
                    ReleaseOrigin::NeverReleased,
                )
                .expect("Quarantined -> Rejected is a valid domain transition");
            self.artifacts.insert(concurrent);

            // The matching stream tail a real `record_scan_result` reject
            // commit appends: ScanCompleted (dirty, first in the batch)
            // then ArtifactRejected — the exact shape issue #108 H3 (Item
            // 3) reads to deny release authority.
            let stream_id = StreamId::artifact(self.artifact_id);
            let quarantined = dummy_persisted_event(&stream_id, self.artifact_id, 0);
            let scan_completed = PersistedEvent {
                event_id: Uuid::new_v4(),
                stream_id: stream_id.clone(),
                stream_position: 1,
                global_position: 2,
                event: DomainEvent::ScanCompleted(hort_domain::events::ScanCompleted {
                    artifact_id: self.artifact_id,
                    scanner: "trivy".into(),
                    finding_count: 1,
                    severity_summary: hort_domain::events::SeveritySummary {
                        critical: 1,
                        high: 0,
                        medium: 0,
                        low: 0,
                        negligible: 0,
                    },
                    findings_blob: Some("f".repeat(64).parse().unwrap()),
                    findings_blob_retained: None,
                    assessment: ScanAssessment::Analysed,
                }),
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: system_actor(),
                event_version: 1,
                stored_at: chrono::Utc::now(),
            };
            let rejected = PersistedEvent {
                event_id: Uuid::new_v4(),
                stream_id: stream_id.clone(),
                stream_position: 2,
                global_position: 3,
                event: DomainEvent::ArtifactRejected(hort_domain::events::ArtifactRejected {
                    artifact_id: self.artifact_id,
                    rejected_by: hort_domain::events::RejectionReason::Scanner,
                    reason: "critical severity finding".into(),
                }),
                correlation_id: Uuid::new_v4(),
                causation_id: None,
                actor: system_actor(),
                event_version: 1,
                stored_at: chrono::Utc::now(),
            };
            self.events
                .set_stream(&stream_id, vec![quarantined, scan_completed, rejected]);

            Ok(ProvenanceVerdict::verified(sample_identity(), None))
        })
    }

    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn verify_artifact_interleaved_with_concurrent_reject_does_not_resurrect_and_stays_unreleasable(
) {
    // Hand-built fixture (not `build()`/`build_with_payload()`): the
    // interleaving port needs `Arc` handles to `artifacts` + `events`
    // BEFORE the use case exists, and `build()` constructs both internally.
    let artifacts = Arc::new(MockArtifactRepository::new());
    let repositories = Arc::new(MockRepositoryRepository::new());
    let projections = Arc::new(MockPolicyProjectionRepository::new());
    let content_references = Arc::new(MockContentReferenceIndex::new());
    let storage = Arc::new(MockStoragePort::new());
    let events = Arc::new(MockEventStore::new());
    // Wired to the reference index so the edges a referrer-manifest landing
    // commits with its transition actually reach it — the mock's stand-in for
    // the Postgres adapter writing them in the same transaction.
    let lifecycle = Arc::new(
        MockArtifactLifecycle::new(artifacts.clone(), events.clone())
            .with_content_references(content_references.clone()),
    );
    let upstream_proxy = Arc::new(MockUpstreamProxy::new());
    let upstream_resolver = Arc::new(MockUpstreamResolver::new());

    let mut repo: Repository = sample_repository();
    repo.format = RepositoryFormat::Oci;
    let repository_id = repo.id;
    repositories.insert(repo);

    let payload = b"{\"schemaVersion\":2,\"manifest\":true}".to_vec();
    let content_hash: ContentHash = hex::encode(sha2::Sha256::digest(&payload))
        .parse()
        .expect("valid sha256");
    let mut artifact: Artifact = sample_artifact(QuarantineStatus::Quarantined);
    artifact.repository_id = repository_id;
    artifact.sha256_checksum = content_hash.clone();
    let artifact_id = artifact.id;
    artifacts.insert(artifact);
    storage.insert_content(content_hash, payload);

    // `VerifyIfPresent`, deliberately NOT `Required`: verification is
    // still ATTEMPTED either way (`dispatch_and_fold` calls every
    // applicable port regardless of mode — only `complete_provenance`'s
    // INTERPRETATION of the verdict is mode-dependent), so this does not
    // weaken assertion (a) at all. It matters for assertion (b): under
    // `Required`, `read_path_provenance_clearance` independently resolves
    // `Pending` whenever no REAL `ProvenanceVerified` event exists on the
    // stream (ADR 0027) — and the mock `commit_provenance_verdict` never
    // actually appends one to `events` (documented above), so a `Required`
    // policy would deny release via the UNRELATED provenance gate
    // regardless of whether Item 3's scan-authority fix works at all,
    // confounding assertion (b). `VerifyIfPresent` resolves provenance
    // clearance to `NotRequired` (never gates release), isolating (b) to
    // exactly the scan-authority derivation issue #108 Item 3 fixed.
    let mut policy = projection(
        PolicyScope::Repository(repository_id),
        ProvenanceMode::VerifyIfPresent,
        vec![sample_pattern()],
    );
    policy.scan_backends = vec!["trivy".to_string()];
    projections.insert(policy);

    // The artifact's OWN stream, as if freshly ingested — the state
    // `verify_artifact`'s early version read observes BEFORE the
    // interleave. `dummy_persisted_event` also seeds `f.artifacts`-style
    // realism: a real ingest always has SOME event at position 0.
    let stream_id = StreamId::artifact(artifact_id);
    events.set_stream(
        &stream_id,
        vec![dummy_persisted_event(&stream_id, artifact_id, 0)],
    );

    let interleaving_port: Arc<dyn ProvenancePort> = Arc::new(InterleavingProvenancePort {
        artifacts: artifacts.clone(),
        events: events.clone(),
        artifact_id,
    });

    let uc = ProvenanceOrchestrationUseCase::new(
        artifacts.clone(),
        repositories,
        projections.clone(),
        content_references,
        storage,
        lifecycle,
        crate::event_store_publisher::wrap_for_test(events.clone()),
        vec![interleaving_port],
        upstream_proxy,
        upstream_resolver,
        // The subject under test is a signed manifest, not a constituent —
        // an empty registry resolves the same `false` the trait default
        // would.
        HashMap::new(),
    );

    let outcome = uc
        .verify_artifact(artifact_id)
        .await
        .expect("verify_artifact must not itself error");
    assert!(
        matches!(
            outcome,
            ProvenanceRunOutcome::Applied {
                verdict: ProvenanceVerdictSummary::Verified,
                ..
            }
        ),
        "the (stale) verdict is Verified — the interleave targets the commit's status \
         write, not the verify dispatch itself; got {outcome:?}"
    );

    // (a) The final persisted status is the concurrently-committed
    // Rejected — the provenance commit's stale Verified-from-Quarantined
    // snapshot did NOT resurrect it.
    assert_eq!(
        artifacts.get(artifact_id).unwrap().quarantine_status,
        QuarantineStatus::Rejected,
        "issue #108: a signed subject's provenance commit, racing a concurrent scan \
         rejection, must never resurrect Rejected back to Quarantined"
    );

    // (b) Not timer-releasable afterward — drives the REAL
    // `QuarantineUseCase::release_expired`, sharing the SAME `artifacts` +
    // `events` state this test just produced.
    //
    // **Verified by deliberately breaking each layer in isolation** (not
    // left in the committed test — done by hand while writing this pin):
    // reverting Item 1 alone makes assertion (a) fail (the status
    // resurrects to `Quarantined`, exactly the pre-#108 defect). Reverting
    // Item 3 alone (presence-only `resolve_release_authority`) does NOT
    // make assertion (b) fail here — `released` stays empty regardless,
    // because by the time `release_expired` runs, Item 1 has already left
    // the persisted status at `Rejected`, and `Artifact::release`'s OWN
    // pre-existing domain guard (`crates/hort-domain/src/entities/
    // artifact.rs`, `source_state_ok`) refuses release from any status
    // other than `Quarantined`/`ScanIndeterminate` — a SEPARATE,
    // pre-#108 protection that also happens to cover this exact scenario.
    // This is expected, not a gap: Item 3 was scoped as defense-in-depth
    // for exactly the case "H2 is somehow still broken" (its own
    // directive's framing) — in the scenario where H2 (Item 1) DOES hold,
    // as it does here, Item 3's own independent contribution is
    // legitimately redundant with the domain guard. Item 3's
    // INDEPENDENTLY-isolated proof (the authority predicate denying while
    // the candidate's PROJECTED status is still `Quarantined`, matching
    // its own threat model) already lives in
    // `quarantine_use_case.rs`'s `release_expired_denies_release_when_latest_scan_is_dirty`
    // / `_when_clean_scan_followed_by_later_reject` — not duplicated
    // here. This test's assertion (b) is the honest composed-stack
    // property: after a real interleave, NOTHING in the stack (Item 1,
    // Item 3, or the domain guard, whichever ends up load-bearing) lets
    // the artifact through.
    let quarantine_repositories = Arc::new(MockRepositoryRepository::new());
    let mut quarantine_repo = sample_repository();
    quarantine_repo.id = repository_id;
    quarantine_repositories.insert(quarantine_repo);
    let quarantine_uc = QuarantineUseCase::new(
        artifacts.clone(),
        crate::event_store_publisher::wrap_for_test(events.clone()),
        Arc::new(MockArtifactLifecycle::new(
            artifacts.clone(),
            events.clone(),
        )),
        quarantine_repositories,
        projections,
        Arc::new(MockContentReferenceIndex::new()),
        Arc::new(MockStoragePort::new()),
        Arc::new(MockJobsRepository::new()),
        Arc::new(QuarantineAnchorResolver::new(
            artifacts.clone(),
            Arc::new(MockContentReferenceIndex::new()),
            Arc::new(MockPolicyProjectionRepository::new()),
            Arc::new(MockRepositoryUpstreamMappingRepository::new()),
        )),
    );
    let released = quarantine_uc
        .release_expired(vec![artifact_id])
        .await
        .expect("release_expired must not itself error")
        .released;
    assert!(
        released.is_empty(),
        "issue #108 Item 3: the artifact must NOT be timer-releasable — its latest \
         ScanCompleted is dirty, so resolve_release_authority must deny; got {released:?}"
    );
}

// ---------------------------------------------------------------------------
// Required + bundle-fetch EXHAUSTED + window STILL OPEN → the SAME
// indeterminate hold. The hold does not consult the window at all: it is
// indefinite (ADR 0039 D4), so an open window neither grants a reprieve nor
// expires into a rejection. This pins the window's irrelevance from the
// other side from `constituent_stays_held_across_repeated_expired_verifies`,
// which drives the closed-window case repeatedly.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_fetch_failure_holds_the_same_with_the_window_open() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // A WIDE OPEN window (24h) — the fetch-failure path must reach the same
    // verdict it reaches with the window closed.
    seed_required_policy_with_duration(&f, 24 * 3600);
    seed_dangling_bundle_referrer(&f).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldIndeterminate,
        },
        "a Required fetch failure holds mid-window exactly as it does past it — the \
         indeterminate hold is indefinite and the window is not an input to it",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "an open window cannot make the hold terminal, and does not lift it either",
    );
    assert_eq!(saved.rejection_reason, None);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
    assert!(
        port.last_inputs().is_none(),
        "the fetch failed before the verifier ran",
    );
}

// ===========================================================================
// No policy at all → mode defaults to VerifyIfPresent; an empty bundle set
// → NoAttestation (allow), no event.
// ===========================================================================

#[tokio::test]
async fn absent_policy_defaults_to_verify_if_present_allows_unsigned() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None, // no policy seeded
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        }
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert!(f.lifecycle.committed_transitions().is_empty());
}

// ===========================================================================
// A verifier that returns `Err`, once per enforcing mode.
//
// The verdict is the same in both — `Indeterminate{VerifierUnavailable}`,
// "our verifier gave no answer" — and the mode decides the consequence,
// the shape the fetch-failure trio above established. Each asserts the
// artifact's EVENTUAL state, because that is where the two halves fail
// differently: a `Required` hold that leaked a release would be a
// fail-closed promise broken, and a `VerifyIfPresent` hold that never
// lifted would strand every artifact in a permissive repository without
// erroring anywhere.
// ===========================================================================

/// **`VerifyIfPresent`.** An adapter that errored must not hold here: the
/// artifact runs its normal quarantine window and RELEASES.
///
/// **Changed verdict.** This test was
/// `verify_if_present_verifier_error_degrades_to_allow` and asserted
/// `no_attestation` — the allowed-**unsigned** value. The artifact's
/// signature is not what failed; ours is, and an operator told "allowed
/// unsigned" goes to look at the publisher's signing pipeline. It reports
/// `allowed_indeterminate` now — the value `NoEventReport` carries for
/// exactly this reading — and the release it already performed is now
/// actually driven rather than inferred from "not held".
#[tokio::test]
async fn verify_if_present_verifier_error_allows_and_the_artifact_releases() {
    let port = Arc::new(MockProvenancePort::cosign_erroring());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"some-bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::AllowedIndeterminate,
        },
        "a VerifyIfPresent verifier error is allowed through with no event — and reports \
         that the check could not be carried out, not that the artifact is unsigned"
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "VerifyIfPresent must NEVER fail-closed on a fault of ours"
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "no event appended on the VerifyIfPresent allow path"
    );
    assert!(
        port.last_inputs().is_some(),
        "the verifier DID run — it is the answer that is missing, not the material",
    );
    // The half that matters: the artifact's EVENTUAL state.
    assert!(
        timer_release_is_granted(&f, false).await,
        "the artifact must still release on its normal window: our verifier failing is \
         not a reason to strand a permissive repository's artifacts"
    );
}

/// **`Required`.** An adapter that errored HOLDS. No `ProvenanceRejected`,
/// no `ArtifactRejected`, status unchanged — and still fail-closed,
/// because with no `ProvenanceVerified` on the stream the release gate
/// reads `Pending` and the sweep refuses to release.
///
/// **Changed verdict.** This test was
/// `required_verifier_error_fails_closed` and asserted
/// `Rejected{RekorNotFound}` — terminality minted from an adapter error,
/// on the one reason whose rustdoc says it is established
/// *"cryptographically and fully offline"*. Nothing cryptographic had
/// happened: the verifier returned no verdict at all. It was reachable by
/// any adapter `Err`, a trust root that cannot build a verifier and a
/// subject-payload/content-hash mismatch included — none of which is a
/// finding about the publisher's material.
///
/// The variant it moves to is the new one rather than
/// `TrustRootUnusable`, which would have asserted one cause out of
/// several, or `AttestationFetchFailed`, which would have claimed the
/// material was never obtained when the fetch in this very test
/// succeeded.
#[tokio::test]
async fn required_verifier_error_holds_indeterminate_and_never_releases() {
    let port = Arc::new(MockProvenancePort::cosign_erroring());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"some-bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldIndeterminate,
        },
        "a Required verifier error holds under the indeterminate reason — it must not \
         mint a disproof out of an adapter that answered nothing",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "held, never terminal: an adapter fault is nobody's material being at fault",
    );
    assert_eq!(
        saved.rejection_reason, None,
        "no rejection attribution is written for a check that produced no answer",
    );
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
    assert!(
        port.last_inputs().is_some(),
        "the bundle reached the verifier — this is not the fetch-failure path",
    );
    // Fail-closed is intact: the hold is not a pass.
    assert!(
        !timer_release_is_granted(&f, false).await,
        "a never-verified Required artifact must not timer-release — the hold IS the \
         fail-closed reading",
    );
}

// ===========================================================================
// Global policy applies when no repo-scoped policy is active.
// ===========================================================================

#[tokio::test]
async fn global_policy_applies_when_no_repo_scoped() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // Seed a GLOBAL Required policy. Required + no bundle → held, which is
    // the observable proof the GLOBAL policy resolved (an absent policy
    // would default to `VerifyIfPresent` and report the allowed-unsigned
    // `NoAttestation` no-op instead).
    f.projections.insert(projection(
        PolicyScope::Global,
        ProvenanceMode::Required,
        vec![sample_pattern()],
    ));

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        }
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
}

// ===========================================================================
// fold_two — the multi-verifier fold rule.
// ===========================================================================

#[test]
fn fold_two_rejected_dominates_verified() {
    let rej = ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity);
    let ver = ProvenanceVerdict::verified(sample_identity(), None);
    assert!(matches!(
        fold_two(rej.clone(), ver.clone()).outcome,
        ProvenanceOutcome::Rejected(_)
    ));
    assert!(matches!(
        fold_two(ver, rej).outcome,
        ProvenanceOutcome::Rejected(_)
    ));
}

#[test]
fn fold_two_verified_dominates_no_attestation() {
    let ver = ProvenanceVerdict::verified(sample_identity(), None);
    let none = ProvenanceVerdict::no_attestation();
    assert!(matches!(
        fold_two(ver.clone(), none.clone()).outcome,
        ProvenanceOutcome::Verified { .. }
    ));
    assert!(matches!(
        fold_two(none, ver).outcome,
        ProvenanceOutcome::Verified { .. }
    ));
}

#[test]
fn fold_two_no_attestation_both() {
    let a = ProvenanceVerdict::no_attestation();
    let b = ProvenanceVerdict::no_attestation();
    assert!(matches!(
        fold_two(a, b).outcome,
        ProvenanceOutcome::NoAttestation
    ));
}

#[test]
fn fold_two_verified_dominates_indeterminate() {
    // A real signature is NOT overridden because the other verifier had
    // no usable trust-root key or never fetched its material: our
    // provisioning fault cannot invalidate a signature we did verify.
    let ver = ProvenanceVerdict::verified(sample_identity(), None);
    let ind = ProvenanceVerdict::indeterminate(IndeterminateReason::TrustRootUnusable);
    assert!(matches!(
        fold_two(ver.clone(), ind.clone()).outcome,
        ProvenanceOutcome::Verified { .. }
    ));
    assert!(matches!(
        fold_two(ind, ver).outcome,
        ProvenanceOutcome::Verified { .. }
    ));
}

#[test]
fn fold_two_indeterminate_dominates_no_attestation() {
    // Both hold, so no verdict changes — but "we could not check" names
    // an operator action that "nothing was signed" does not, and folding
    // the other way would lose it.
    let ind = ProvenanceVerdict::indeterminate(IndeterminateReason::AttestationFetchFailed);
    let none = ProvenanceVerdict::no_attestation();
    assert!(matches!(
        fold_two(ind.clone(), none.clone()).outcome,
        ProvenanceOutcome::Indeterminate(IndeterminateReason::AttestationFetchFailed)
    ));
    assert!(matches!(
        fold_two(none, ind).outcome,
        ProvenanceOutcome::Indeterminate(IndeterminateReason::AttestationFetchFailed)
    ));
}

#[test]
fn fold_two_indeterminate_both() {
    let a = ProvenanceVerdict::indeterminate(IndeterminateReason::TrustRootUnusable);
    let b = ProvenanceVerdict::indeterminate(IndeterminateReason::AttestationFetchFailed);
    // Left-biased, like the `NoAttestation` pair: the two are the same
    // rung, so the fold has no reason to prefer the later verifier.
    assert!(matches!(
        fold_two(a.clone(), b.clone()).outcome,
        ProvenanceOutcome::Indeterminate(IndeterminateReason::TrustRootUnusable)
    ));
    assert!(matches!(
        fold_two(b, a).outcome,
        ProvenanceOutcome::Indeterminate(IndeterminateReason::AttestationFetchFailed)
    ));
}

/// **The whole ladder in one place**: `Rejected` ⊳ `Verified` ⊳
/// `Indeterminate` ⊳ `NoAttestation`, every pair in both orders.
///
/// `Rejected` ⊳ `Verified` is the standing decision and this unit does
/// **not** change it: a finding about pushed material still dominates a
/// second verifier's acceptance. Asserting the full matrix here is what
/// makes that visible — inserting a rung is exactly the kind of edit that
/// could quietly reorder the two above it.
#[test]
fn fold_two_pins_the_full_precedence_ladder() {
    // Most authoritative first.
    let ladder = [
        ProvenanceVerdict::rejected(ProvenanceRejectReason::DigestMismatch),
        ProvenanceVerdict::verified(sample_identity(), None),
        ProvenanceVerdict::indeterminate(IndeterminateReason::TrustRootUnusable),
        ProvenanceVerdict::no_attestation(),
    ];
    for (i, winner) in ladder.iter().enumerate() {
        for loser in &ladder[i + 1..] {
            assert_eq!(
                &fold_two(winner.clone(), loser.clone()),
                winner,
                "{:?} must dominate {:?} (left)",
                winner.outcome,
                loser.outcome
            );
            assert_eq!(
                &fold_two(loser.clone(), winner.clone()),
                winner,
                "{:?} must dominate {:?} (right)",
                winner.outcome,
                loser.outcome
            );
        }
    }
}

/// `fold_two_backend` follows the new rung too: the backend attributed is
/// the one whose verdict won, so an `Indeterminate` that beats a sibling's
/// `NoAttestation` labels the metric with the verifier that could not
/// check — not with the one that simply found nothing.
#[test]
fn fold_two_backend_attributes_the_indeterminate_winner() {
    let ind = || ProvenanceVerdict::indeterminate(IndeterminateReason::TrustRootUnusable);
    let none = ProvenanceVerdict::no_attestation;

    let (v, b) = fold_two_backend((none(), "cosign".into()), (ind(), "cosign-key".into()));
    assert!(matches!(v.outcome, ProvenanceOutcome::Indeterminate(_)));
    assert_eq!(b, "cosign-key");

    let (v, b) = fold_two_backend((ind(), "cosign-key".into()), (none(), "cosign".into()));
    assert!(matches!(v.outcome, ProvenanceOutcome::Indeterminate(_)));
    assert_eq!(b, "cosign-key");
}

#[test]
fn fold_two_backend_attributes_the_deciding_verifier() {
    let verified = || ProvenanceVerdict::verified(sample_identity(), None);
    let none = ProvenanceVerdict::no_attestation;
    let rejected = || ProvenanceVerdict::rejected(ProvenanceRejectReason::CertChainInvalid);

    // Verified ⊳ NoAttestation — the keyed verifier that Verified is attributed
    // (so the metric labels `cosign-key`, not the first-listed `cosign`).
    let (v, b) = fold_two_backend((none(), "cosign".into()), (verified(), "cosign-key".into()));
    assert!(matches!(v.outcome, ProvenanceOutcome::Verified { .. }));
    assert_eq!(b, "cosign-key");

    // Rejected ⊳ Verified — the rejecting backend is attributed.
    let (v, b) = fold_two_backend(
        (rejected(), "cosign".into()),
        (verified(), "cosign-key".into()),
    );
    assert!(matches!(v.outcome, ProvenanceOutcome::Rejected(_)));
    assert_eq!(b, "cosign");

    // Order-independence: Verified on the left still wins over NoAttestation.
    let (v, b) = fold_two_backend((verified(), "cosign-key".into()), (none(), "cosign".into()));
    assert!(matches!(v.outcome, ProvenanceOutcome::Verified { .. }));
    assert_eq!(b, "cosign-key");
}

// ===========================================================================
// Multiple applicable verifiers — both run, verdicts fold.
// ===========================================================================

#[tokio::test]
async fn two_applicable_verifiers_fold_rejected_wins() {
    let verifier_ok = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let verifier_bad = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::CertChainInvalid),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![
            verifier_ok.clone() as Arc<dyn ProvenancePort>,
            verifier_bad.clone() as Arc<dyn ProvenancePort>,
        ],
    );
    seed_bundle(&f, b"bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::CertChainInvalid),
        }
    );
    // Both verifiers ran.
    assert!(verifier_ok.last_inputs().is_some());
    assert!(verifier_bad.last_inputs().is_some());
    // Rejected dominates.
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
}

// ===========================================================================
// Identities are threaded into the verifier requirements.
// ===========================================================================

#[tokio::test]
async fn allowed_identities_threaded_into_requirements() {
    // A verifier that asserts it received a non-empty identity slice.
    struct AssertingPort {
        observed_identity_count: Mutex<Option<usize>>,
    }
    impl ProvenancePort for AssertingPort {
        fn name(&self) -> &str {
            "cosign"
        }
        fn applies_to(&self, format: &str) -> bool {
            format == "oci"
        }
        fn verify<'a>(
            &'a self,
            _artifact: &'a ProvenanceSubject<'a>,
            _bundles: &'a [AttestationBundle],
            policy: &'a ProvenanceRequirements<'a>,
        ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
            *self.observed_identity_count.lock().unwrap() = Some(policy.allowed_identities.len());
            Box::pin(async { Ok(ProvenanceVerdict::no_attestation()) })
        }
        fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
            Box::pin(async { Ok(()) })
        }
    }

    let port = Arc::new(AssertingPort {
        observed_identity_count: Mutex::new(None),
    });
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        *port.observed_identity_count.lock().unwrap(),
        Some(1),
        "the policy's provenance_identities slice must reach the verifier"
    );
}

// ===========================================================================
// Artifact-not-found surfaces as an error (not a silent skip).
// ===========================================================================

#[tokio::test]
async fn unknown_artifact_surfaces_error() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    let _ = &f.repositories;
    let _ = &f.storage;
    let err = f.uc.verify_artifact(Uuid::new_v4()).await.unwrap_err();
    assert!(matches!(err, crate::error::AppError::Domain(_)));
}

// ===========================================================================
// Metrics emission.
//
// `hort_provenance_verify_total{backend, mode, result}` fires once per
// applied verdict; `hort_provenance_reject_total{backend, reason}` fires
// alongside on a rejection. Asserted with `with_local_recorder` +
// `DebuggingRecorder` (the catalog-same-PR rule binds the emission to its
// catalog entry + this test). `mode` carries the resolved
// `ProvenanceMode` wire-form; NO high-cardinality labels.
// ===========================================================================

/// Snapshot the counter increments emitted while running `f` (which
/// builds + drives a fixture). `capture_metrics` takes a sync closure, so
/// the async body runs on a nested current-thread runtime.
fn capture_provenance_metrics<F>(
    f: F,
) -> Vec<(
    metrics_util::CompositeKey,
    metrics_util::debugging::DebugValue,
)>
where
    F: FnOnce() -> futures::future::BoxFuture<'static, ()>,
{
    crate::metrics::capture_metrics(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(f());
    })
    .into_vec()
    .into_iter()
    .map(|(k, _u, _d, v)| (k, v))
    .collect()
}

/// Find the single counter row for `name` whose labels are a superset of
/// `expect`, returning its value. Asserts every expected label is present
/// with the expected value.
fn counter_with_labels(
    snap: &[(
        metrics_util::CompositeKey,
        metrics_util::debugging::DebugValue,
    )],
    name: &str,
    expect: &[(&str, &str)],
) -> Option<u64> {
    use std::collections::HashMap;
    for (key, value) in snap {
        if key.key().name() != name {
            continue;
        }
        let labels: HashMap<&str, &str> =
            key.key().labels().map(|l| (l.key(), l.value())).collect();
        if expect.iter().all(|(k, v)| labels.get(k) == Some(v)) {
            if let metrics_util::debugging::DebugValue::Counter(v) = value {
                return Some(*v);
            }
        }
    }
    None
}

#[test]
fn metric_verified_fires_with_backend_mode_result_labels() {
    let snap = capture_provenance_metrics(|| {
        Box::pin(async {
            let port = Arc::new(MockProvenancePort::cosign_returning(
                ProvenanceVerdict::verified(sample_identity(), None),
            ));
            let f = build(
                RepositoryFormat::Oci,
                Some(ProvenanceMode::VerifyIfPresent),
                vec![sample_pattern()],
                vec![port as Arc<dyn ProvenancePort>],
            );
            seed_bundle(&f, b"valid-bundle-bytes");
            f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        })
    });
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[("backend", "cosign"), ("mode", "verify_if_present"), ("result", "verified")],
        ),
        Some(1),
        "verified verdict must tick hort_provenance_verify_total{{backend=cosign,mode=verify_if_present,result=verified}}",
    );
    // A verified verdict must NOT tick the reject counter.
    assert!(
        snap.iter()
            .all(|(k, _)| k.key().name() != "hort_provenance_reject_total"),
        "a verified verdict must not emit hort_provenance_reject_total",
    );
}

#[test]
fn metric_rejected_fires_verify_and_reject_with_reason() {
    let snap = capture_provenance_metrics(|| {
        Box::pin(async {
            let port = Arc::new(MockProvenancePort::cosign_returning(
                ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity),
            ));
            let f = build(
                RepositoryFormat::Oci,
                Some(ProvenanceMode::Required),
                vec![sample_pattern()],
                vec![port as Arc<dyn ProvenancePort>],
            );
            seed_bundle(&f, b"forged-bundle-bytes");
            f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        })
    });
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[
                ("backend", "cosign"),
                ("mode", "required"),
                ("result", "rejected")
            ],
        ),
        Some(1),
        "rejected verdict must tick hort_provenance_verify_total{{...,result=rejected}}",
    );
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_reject_total",
            &[("backend", "cosign"), ("reason", "untrusted_identity")],
        ),
        Some(1),
        "rejected verdict must tick hort_provenance_reject_total{{backend=cosign,reason=untrusted_identity}}",
    );
}

#[test]
fn metric_no_attestation_fires_verify_only() {
    let snap = capture_provenance_metrics(|| {
        Box::pin(async {
            let port = Arc::new(MockProvenancePort::cosign_returning(
                ProvenanceVerdict::no_attestation(),
            ));
            let f = build(
                RepositoryFormat::Oci,
                Some(ProvenanceMode::VerifyIfPresent),
                vec![sample_pattern()],
                vec![port as Arc<dyn ProvenancePort>],
            );
            // No bundle seeded → the verifier returns NoAttestation; under
            // VerifyIfPresent this is the allowed-unsigned no-op.
            f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        })
    });
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[("backend", "cosign"), ("mode", "verify_if_present"), ("result", "no_attestation")],
        ),
        Some(1),
        "no-attestation (allowed) must tick hort_provenance_verify_total{{...,result=no_attestation}}",
    );
    assert!(
        snap.iter()
            .all(|(k, _)| k.key().name() != "hort_provenance_reject_total"),
        "the allowed-unsigned case must not emit hort_provenance_reject_total",
    );
}

/// Issue #13 / Item 5: the S1 hold path — Required + unsigned + observation
/// window OPEN — ticks the DISTINCT `held_pending_signature` result value
/// (an image *waiting to be signed*), NOT `no_attestation` (which is strictly
/// the allowed-unsigned no-op) and NOT `rejected`. No reject-counter tick (no
/// verdict event is appended on a hold).
#[test]
fn metric_held_pending_signature_fires_on_required_window_open_hold() {
    let snap = capture_provenance_metrics(|| {
        Box::pin(async {
            let port = Arc::new(MockProvenancePort::cosign_returning(
                ProvenanceVerdict::no_attestation(),
            ));
            let f = build(
                RepositoryFormat::Oci,
                None, // seed the positive-duration Required policy below
                vec![],
                vec![port as Arc<dyn ProvenancePort>],
            );
            // Wide window (24h) + the fixture's fresh quarantine anchor (= now)
            // ⇒ window_open = true ⇒ an unsigned Required artifact is HELD.
            seed_required_policy_with_duration(&f, 24 * 3600);
            f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        })
    });
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[("backend", "cosign"), ("mode", "required"), ("result", "held_pending_signature")],
        ),
        Some(1),
        "Required + unsigned mid-window must tick hort_provenance_verify_total{{...,result=held_pending_signature}}",
    );
    // The hold path must NOT tick `no_attestation` (that is the allowed-unsigned
    // no-op) nor `rejected` (no verdict is decided while held).
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[
                ("backend", "cosign"),
                ("mode", "required"),
                ("result", "no_attestation")
            ],
        ),
        None,
        "a Required hold must NOT be conflated with the allowed-unsigned no_attestation count",
    );
    assert!(
        snap.iter()
            .all(|(k, _)| k.key().name() != "hort_provenance_reject_total"),
        "a held (no-verdict) artifact must not emit hort_provenance_reject_total",
    );
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[
                ("backend", "cosign"),
                ("mode", "required"),
                ("result", "rejected")
            ],
        ),
        None,
        "a held artifact is not rejected — no rejected tick",
    );
}

/// The constituent hold ticks its OWN `held_pending_subject` result value.
/// This population previously resolved to a silent terminal `rejected`, so
/// folding it into `held_pending_signature` would hide exactly the change
/// the label exists to make measurable — and `held_pending_signature`
/// would also be a lie: nothing is waiting for this row to be signed.
#[test]
fn metric_held_pending_subject_fires_on_constituent_hold() {
    let snap = capture_provenance_metrics(|| {
        Box::pin(async {
            let port = Arc::new(MockProvenancePort::cosign_returning(
                ProvenanceVerdict::no_attestation(),
            ));
            let f = build_constituent(
                RepositoryFormat::Oci,
                None,
                vec![port as Arc<dyn ProvenancePort>],
            );
            // Window CLOSED and no inbound edge — the shape that used to
            // terminally reject.
            seed_required_policy_with_duration(&f, 0);
            f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        })
    });
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[("backend", "cosign"), ("mode", "required"), ("result", "held_pending_subject")],
        ),
        Some(1),
        "a held constituent must tick hort_provenance_verify_total{{...,result=held_pending_subject}}",
    );
    for other in ["held_pending_signature", "no_attestation", "rejected"] {
        assert_eq!(
            counter_with_labels(
                &snap,
                "hort_provenance_verify_total",
                &[
                    ("backend", "cosign"),
                    ("mode", "required"),
                    ("result", other)
                ],
            ),
            None,
            "a constituent hold must not tick result={other}",
        );
    }
    assert!(
        snap.iter()
            .all(|(k, _)| k.key().name() != "hort_provenance_reject_total"),
        "a held (no-verdict) constituent must not emit hort_provenance_reject_total",
    );
}

/// The two indeterminate verdicts tick **different** labels, and the mode
/// is the only thing that differs between the two runs.
///
/// `held_indeterminate` is a stalled artifact and `allowed_indeterminate`
/// is a released one; an operator watching a dashboard has to be able to
/// tell those apart, and neither may be reported as the allowed-unsigned
/// `no_attestation`, which would point at the publisher's signer.
#[test]
fn metric_indeterminate_splits_held_from_allowed_by_mode() {
    for (mode, mode_label, expected, forbidden) in [
        (
            ProvenanceMode::Required,
            "required",
            "held_indeterminate",
            "allowed_indeterminate",
        ),
        (
            ProvenanceMode::VerifyIfPresent,
            "verify_if_present",
            "allowed_indeterminate",
            "held_indeterminate",
        ),
    ] {
        let snap = capture_provenance_metrics(move || {
            Box::pin(async move {
                let port = Arc::new(MockProvenancePort::cosign_returning(
                    ProvenanceVerdict::indeterminate(IndeterminateReason::AttestationFetchFailed),
                ));
                let f = build(
                    RepositoryFormat::Oci,
                    Some(mode),
                    vec![sample_pattern()],
                    vec![port as Arc<dyn ProvenancePort>],
                );
                seed_bundle(&f, b"bundle-we-could-not-check");
                f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
            })
        });
        assert_eq!(
            counter_with_labels(
                &snap,
                "hort_provenance_verify_total",
                &[
                    ("backend", "cosign"),
                    ("mode", mode_label),
                    ("result", expected)
                ],
            ),
            Some(1),
            "{mode_label}: must tick result={expected}",
        );
        for other in [forbidden, "no_attestation", "rejected"] {
            assert_eq!(
                counter_with_labels(
                    &snap,
                    "hort_provenance_verify_total",
                    &[
                        ("backend", "cosign"),
                        ("mode", mode_label),
                        ("result", other)
                    ],
                ),
                None,
                "{mode_label}: must not tick result={other}",
            );
        }
        assert!(
            snap.iter()
                .all(|(k, _)| k.key().name() != "hort_provenance_reject_total"),
            "{mode_label}: a check that could not be carried out is not a rejection",
        );
    }
}

// ===========================================================================
// Bundle-blob resolution (the manifest-vs-blob root fix).
//
// `fetch_bundles_once` must hand the verifier the Sigstore **bundle JSON
// blob** the referrer manifest references — NOT the referrer manifest bytes.
// Before this fix the orchestrator read the `oci_subject` source artifact's
// CAS bytes (= the manifest) and pushed those as the `AttestationBundle`, so
// the verifier saw a manifest, not a bundle — material it cannot read, which
// now contributes nothing at all, and never a verdict against the parsed
// bundle.
// ===========================================================================

/// The real committed cosign v0.3 bundle the sigstore verifier parses
/// (`hort-adapters-provenance-sigstore/tests/fixtures/`). A genuine
/// `application/vnd.dev.sigstore.bundle.v0.3+json` document — top-level
/// `mediaType`, `verificationMaterial`, `dsseEnvelope`.
const COSIGN_BUNDLE_V03_FIXTURE: &[u8] = include_bytes!(
    "../../../hort-adapters-provenance-sigstore/tests/fixtures/cosign_bundle_v03_kubewarden.json"
);

/// The real committed cosign **v3 KEYED** Sigstore v0.3 bundle
/// (`hort-adapters-provenance-cosign-key/tests/fixtures/`) — produced by
/// `cosign v3 sign --key --registry-referrers-mode=oci-1-1`. A DSSE envelope
/// over an in-toto Statement, `verificationMaterial.publicKey` (no Fulcio
/// cert), so the keyed carriage routes it SIGNED to the keyed verifier
/// (ADR 0039 §8, issue #14).
const KEYED_V03_BUNDLE_FIXTURE: &str = include_str!(
    "../../../hort-adapters-provenance-cosign-key/tests/fixtures/keyed_v03_bundle.json"
);

/// A capturing `ProvenancePort` that records the **raw bytes** of every
/// bundle it is handed, and maps its verdict the way the *real*
/// sigstore verifier does (`verifier.rs`):
/// - bytes that parse as a Sigstore bundle (top-level `mediaType ==
///   SIGSTORE_BUNDLE_MEDIA_TYPE`) but do not chain to the trust root →
///   `Rejected(CertChainInvalid)` — a chain the verifier validated and
///   found untrustworthy, which is a finding about material it read and
///   stays terminal. (It is deliberately NOT the real verifier's verdict
///   for the committed fixture against the *empty* fixture trust root:
///   that root cannot build a verifier at all, so the chain is never
///   examined and the real verifier holds on its own trust root instead.
///   This double stands in for a usable root, which is what the
///   orchestration tests below need — a readable bundle reaching a
///   terminal verdict.)
/// - any other bytes (a referrer *manifest*, junk) → **skipped**:
///   `NoAttestation` carrying one unreadable skip. The verifier cannot read
///   non-bundle input, so it establishes nothing and contributes nothing;
///   it does **not** reject. (This arm previously answered
///   `Rejected(BundleMalformed)`, which is the behaviour the
///   unreadable-material rule reverses — mirroring it here keeps the
///   double honest: a double that accepts what production refuses lets a
///   test stand on a verdict production cannot produce.)
///
/// This reproduces the verifier's mapping without `hort-app` depending on
/// the adapter crate (a layering inversion), so the end-to-end test proves
/// the bundle reached the port **parsed as a Bundle**: the manifest-bytes
/// path yields a skip and no verdict; the bundle-blob path yields a
/// terminal reason.
struct CapturingBundleAwarePort {
    /// The raw bytes of every bundle handed to the most recent `verify`
    /// call, in order.
    captured: Mutex<Vec<Vec<u8>>>,
}

impl CapturingBundleAwarePort {
    fn new() -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
        }
    }

    fn captured_bundles(&self) -> Vec<Vec<u8>> {
        self.captured.lock().unwrap().clone()
    }
}

/// `true` iff `bytes` parse as JSON whose top-level `mediaType` is the
/// Sigstore bundle media type — the same discriminator the real verifier's
/// parse step keys on.
fn parses_as_sigstore_bundle(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| {
            v.get("mediaType")
                .and_then(|m| m.as_str())
                .map(|m| m == hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE)
        })
        .unwrap_or(false)
}

impl ProvenancePort for CapturingBundleAwarePort {
    fn name(&self) -> &str {
        "cosign"
    }

    fn applies_to(&self, format: &str) -> bool {
        format == "oci"
    }

    fn verify<'a>(
        &'a self,
        _artifact: &'a ProvenanceSubject<'a>,
        bundles: &'a [AttestationBundle],
        _policy: &'a ProvenanceRequirements<'a>,
    ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
        *self.captured.lock().unwrap() = bundles.iter().map(|b| b.bytes.clone()).collect();
        // Mirror the verifier's reason mapping over the FIRST bundle.
        let verdict = match bundles.first() {
            None => ProvenanceVerdict::no_attestation(),
            Some(b) if parses_as_sigstore_bundle(&b.bytes) => {
                ProvenanceVerdict::rejected(ProvenanceRejectReason::CertChainInvalid)
            }
            Some(_) => ProvenanceVerdict::no_attestation().with_unreadable_skipped(1),
        };
        Box::pin(async move { Ok(verdict) })
    }

    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Build a minimal OCI referrer manifest JSON whose single layer is a
/// Sigstore bundle pointing at `blob_hash` (digest `sha256:<blob_hash>`).
fn referrer_manifest_for(blob_hash: &ContentHash) -> Vec<u8> {
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "size": 2
        },
        "layers": [
            {
                "mediaType": hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE,
                "digest": format!("sha256:{blob_hash}"),
                "size": COSIGN_BUNDLE_V03_FIXTURE.len()
            }
        ]
    })
    .to_string()
    .into_bytes()
}

#[test]
fn proxy_subject_metadata_keeps_declared_fields_and_absence() {
    let declared = serde_json::json!({
        "artifactType": "application/vnd.example.declared",
        "config": { "mediaType": "application/vnd.example.config" },
        "annotations": { "org.example.key": "value" },
    });
    let projected = proxy_subject_metadata("local/image", declared.to_string().as_bytes())
        .expect("valid manifest JSON");
    assert_eq!(projected["name"], "local/image");
    assert_eq!(
        projected["artifact_type"],
        "application/vnd.example.declared"
    );
    assert_eq!(
        projected["config_media_type"],
        "application/vnd.example.config"
    );
    assert_eq!(projected["annotations"], declared["annotations"]);

    let absent = proxy_subject_metadata("local/image", b"{}").expect("valid manifest JSON");
    assert!(absent.get("config_media_type").is_none());
    assert!(absent.get("annotations").is_none());
    assert!(absent["artifact_type"].is_null());

    let index = serde_json::json!({
        "mediaType": hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
        "config": { "mediaType": "application/vnd.example.must-not-fallback" },
        "annotations": {},
    });
    let projected_index = proxy_subject_metadata("local/image", index.to_string().as_bytes())
        .expect("valid index JSON");
    assert!(projected_index.get("config_media_type").is_none());
    assert_eq!(projected_index["annotations"], serde_json::json!({}));
    assert!(proxy_subject_metadata("local/image", b"not-json").is_err());
}

/// Seed a referrer manifest + its bundle blob into CAS (the manifest+blob
/// shape): the `oci_subject` source artifact's CAS bytes are the **manifest**,
/// and the bundle JSON blob lives at the hash the manifest's layer declares.
/// Returns the bundle-blob content hash.
fn seed_manifest_and_bundle(f: &Fixture, bundle_bytes: &[u8]) -> ContentHash {
    // The bundle blob lives at its own content hash (= the layer digest).
    let blob_hash_hex = hex::encode(sha2::Sha256::digest(bundle_bytes));
    let blob_hash: ContentHash = blob_hash_hex.parse().expect("valid sha256");
    f.storage
        .insert_content(blob_hash.clone(), bundle_bytes.to_vec());

    // The referrer manifest references that blob as its (single) layer.
    let manifest_bytes = referrer_manifest_for(&blob_hash);
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_hash: ContentHash = manifest_hash_hex.parse().expect("valid sha256");

    let mut sig_artifact: Artifact = sample_artifact(QuarantineStatus::Released);
    sig_artifact.repository_id = f.repository_id;
    sig_artifact.sha256_checksum = manifest_hash.clone();
    let sig_id = sig_artifact.id;
    f.artifacts.insert(sig_artifact);
    f.storage.insert_content(manifest_hash, manifest_bytes);

    futures::executor::block_on(async {
        f.content_references
            .insert(ContentReference {
                source_artifact_id: sig_id,
                target_content_hash: f.content_hash.clone(),
                kind: "oci_subject".to_string(),
                metadata: serde_json::Value::Null,
                repository_id: f.repository_id,
                recorded_at: chrono::Utc::now(),
            })
            .await
            .expect("seed content-reference");
    });
    blob_hash
}

// ---------------------------------------------------------------------------
// Keyed simplesigning carriage (ADR 0039 §8) — fetch_bundles collects the
// legacy `.sig` as a SIGNED AttestationBundle (payload blob + decoded sig).
// ---------------------------------------------------------------------------

/// A referrer manifest carrying ONE cosign `simplesigning` layer — the payload
/// blob digest + the base64 signature on the `dev.cosignproject.cosign/signature`
/// annotation (ADR 0039 §8).
fn referrer_manifest_for_simplesigning(
    payload_blob_hash: &ContentHash,
    signature_b64: &str,
    payload_len: usize,
) -> Vec<u8> {
    serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "size": 2
        },
        "layers": [
            {
                "mediaType": hort_domain::oci::COSIGN_SIMPLESIGNING_MEDIA_TYPE,
                "digest": format!("sha256:{payload_blob_hash}"),
                "size": payload_len,
                "annotations": { "dev.cosignproject.cosign/signature": signature_b64 }
            }
        ]
    })
    .to_string()
    .into_bytes()
}

/// Seed a keyed simplesigning `.sig` referrer: the payload-layer blob in CAS,
/// the referrer manifest (the `oci_subject` source) pointing at it with the
/// signature annotation, and the `oci_subject` row pointing at the signed
/// artifact's content hash.
fn seed_simplesigning(f: &Fixture, payload_bytes: &[u8], signature_b64: &str) {
    let payload_hash_hex = hex::encode(sha2::Sha256::digest(payload_bytes));
    let payload_hash: ContentHash = payload_hash_hex.parse().expect("valid sha256");
    f.storage
        .insert_content(payload_hash.clone(), payload_bytes.to_vec());

    let manifest_bytes =
        referrer_manifest_for_simplesigning(&payload_hash, signature_b64, payload_bytes.len());
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_hash: ContentHash = manifest_hash_hex.parse().expect("valid sha256");

    let mut sig_artifact: Artifact = sample_artifact(QuarantineStatus::Released);
    sig_artifact.repository_id = f.repository_id;
    sig_artifact.sha256_checksum = manifest_hash.clone();
    let sig_id = sig_artifact.id;
    f.artifacts.insert(sig_artifact);
    f.storage.insert_content(manifest_hash, manifest_bytes);

    futures::executor::block_on(async {
        f.content_references
            .insert(ContentReference {
                source_artifact_id: sig_id,
                target_content_hash: f.content_hash.clone(),
                kind: "oci_subject".to_string(),
                metadata: serde_json::Value::Null,
                repository_id: f.repository_id,
                recorded_at: chrono::Utc::now(),
            })
            .await
            .expect("seed content-reference");
    });
}

/// Captures the `(bytes, signature)` of each bundle handed to `verify` so a
/// test can assert the keyed carriage produced a SIGNED bundle. Returns
/// `NoAttestation` (the carriage, not the verdict, is under test).
/// `(payload bytes, optional detached signature)` of a captured bundle.
type CapturedBundle = (Vec<u8>, Option<Vec<u8>>);

struct CapturingSignaturePort {
    captured: Mutex<Vec<CapturedBundle>>,
}
impl CapturingSignaturePort {
    fn new() -> Self {
        Self {
            captured: Mutex::new(Vec::new()),
        }
    }
    fn captured(&self) -> Vec<CapturedBundle> {
        self.captured.lock().unwrap().clone()
    }
}
impl ProvenancePort for CapturingSignaturePort {
    fn name(&self) -> &str {
        "cosign-key"
    }
    fn applies_to(&self, format: &str) -> bool {
        format == "oci"
    }
    fn verify<'a>(
        &'a self,
        _artifact: &'a ProvenanceSubject<'a>,
        bundles: &'a [AttestationBundle],
        _policy: &'a ProvenanceRequirements<'a>,
    ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
        *self.captured.lock().unwrap() = bundles
            .iter()
            .map(|b| (b.bytes.clone(), b.signature.clone()))
            .collect();
        Box::pin(async { Ok(ProvenanceVerdict::no_attestation()) })
    }
    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn fetch_bundles_collects_simplesigning_as_signed_bundle() {
    use base64::Engine as _;
    let port = Arc::new(CapturingSignaturePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    let payload: &[u8] = br#"{"critical":{"image":{"docker-manifest-digest":"sha256:abc"}}}"#;
    let raw_sig: &[u8] = b"\x30\x44the-detached-signature-bytes";
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(raw_sig);
    seed_simplesigning(&f, payload, &sig_b64);

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    let captured = port.captured();
    assert_eq!(
        captured.len(),
        1,
        "the legacy simplesigning .sig is collected (not dropped) as one bundle"
    );
    let (bytes, signature) = &captured[0];
    assert_eq!(
        bytes.as_slice(),
        payload,
        "bundle.bytes is the simplesigning PAYLOAD blob, not the referrer manifest"
    );
    assert_eq!(
        signature.as_deref(),
        Some(raw_sig),
        "the base64 annotation is decoded into bundle.signature (ADR 0039 §8)"
    );
}

/// The cosign v3 keyed carriage (ADR 0039 §8, issue #14): a keyed Sigstore
/// v0.3 bundle referrer (bundle blob, `verificationMaterial.publicKey`, DSSE
/// envelope) reaches the keyed verifier as a **SIGNED** bundle carrying the raw
/// DSSE signature — NOT dropped as an unsigned bundle. This is the exact defect:
/// pre-fix the carriage wrapped it `new` (signature None) so the keyed verifier
/// skipped it → NoAttestation → the artifact held unsigned forever despite
/// carrying a valid keyed signature.
#[tokio::test]
async fn fetch_bundles_routes_keyed_v03_bundle_to_the_keyed_verifier_signed() {
    let port = Arc::new(CapturingSignaturePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // The real cosign v3 keyed v0.3 bundle (committed fixture).
    let bundle_bytes = KEYED_V03_BUNDLE_FIXTURE.as_bytes();
    seed_manifest_and_bundle(&f, bundle_bytes);

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    let captured = port.captured();
    assert_eq!(
        captured.len(),
        1,
        "the keyed v0.3 bundle is collected as one bundle"
    );
    let (bytes, signature) = &captured[0];
    assert_eq!(
        bytes.as_slice(),
        bundle_bytes,
        "bundle.bytes is the v0.3 bundle blob (the keyed verifier re-derives the DSSE PAE from it)"
    );
    // The signature carried is the raw DSSE signature extracted from the bundle.
    let expected_sig = hort_domain::provenance_bundle::extract_keyed_dsse_signature(bundle_bytes)
        .expect("fixture parses")
        .expect("fixture is keyed")
        .signature;
    assert_eq!(
        signature.as_deref(),
        Some(expected_sig.as_slice()),
        "a keyed v0.3 bundle reaches the keyed verifier SIGNED (was dropped as unsigned before issue #14)"
    );
}

#[tokio::test]
async fn fetch_resolves_bundle_blob_not_manifest_real_fixture() {
    // Seed the real cosign v0.3 bundle as the BLOB, with a referrer manifest
    // (the `oci_subject` source) pointing at it.
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    let blob_hash = seed_manifest_and_bundle(&f, COSIGN_BUNDLE_V03_FIXTURE);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::CertChainInvalid),
        }
    );

    // (1) The verdict is the double's mapping for a well-formed bundle
    // whose chain does not validate → Rejected{CertChainInvalid}, which
    // is a verdict only a candidate the verifier READ can reach. The
    // pre-fix path would have handed the verifier the MANIFEST bytes,
    // which it cannot read — a skip and no verdict at all. So this
    // asserts the bundle reached the port parsed as a Bundle: a readable
    // bundle produces a finding, and an unreadable one produces nothing.
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    let DomainEvent::ProvenanceRejected(ev) = &transitions[0].1.events[0].event else {
        panic!("expected ProvenanceRejected");
    };
    assert_eq!(
        ev.reason,
        ProvenanceRejectReason::CertChainInvalid,
        "the bundle must reach the verifier parsed as a Bundle (CertChainInvalid); \
         handed the manifest instead it would have been unreadable and produced no \
         verdict at all"
    );

    // (2) The bytes handed to the port equal the bundle BLOB, byte-for-byte,
    // and are NOT the referrer manifest bytes.
    let captured = port.captured_bundles();
    assert_eq!(captured.len(), 1, "exactly one bundle resolved");
    assert_eq!(
        captured[0], COSIGN_BUNDLE_V03_FIXTURE,
        "the port must receive the bundle blob bytes, not the manifest bytes"
    );
    // Sanity: the blob hash is the sha256 of what the port received.
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&captured[0])),
        blob_hash.as_ref(),
        "captured bytes hash to the bundle-blob content hash",
    );
    // And the bytes are emphatically NOT a referrer manifest.
    let manifest_bytes = referrer_manifest_for(&blob_hash);
    assert_ne!(
        captured[0], manifest_bytes,
        "the port must NOT receive the referrer manifest bytes",
    );
}

#[tokio::test]
async fn referrer_manifest_with_no_bundle_layer_contributes_nothing() {
    // The `oci_subject` source artifact's CAS bytes are a manifest carrying
    // only a non-Sigstore (tar+gzip) layer → `sigstore_bundle_layers` yields
    // nothing → the referrer contributes no bundle → the verifier runs with
    // zero bundles. Under VerifyIfPresent that is the allowed-unsigned no-op.
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );

    // A manifest with a single NON-bundle layer.
    let manifest_bytes = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "size": 10
            }
        ]
    })
    .to_string()
    .into_bytes();
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_hash: ContentHash = manifest_hash_hex.parse().unwrap();
    let mut sig_artifact: Artifact = sample_artifact(QuarantineStatus::Released);
    sig_artifact.repository_id = f.repository_id;
    sig_artifact.sha256_checksum = manifest_hash.clone();
    let sig_id = sig_artifact.id;
    f.artifacts.insert(sig_artifact);
    f.storage.insert_content(manifest_hash, manifest_bytes);
    futures::executor::block_on(async {
        f.content_references
            .insert(ContentReference {
                source_artifact_id: sig_id,
                target_content_hash: f.content_hash.clone(),
                kind: "oci_subject".to_string(),
                metadata: serde_json::Value::Null,
                repository_id: f.repository_id,
                recorded_at: chrono::Utc::now(),
            })
            .await
            .unwrap();
    });

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
        "a referrer with no bundle layer contributes no bundle → NoAttestation (allow)",
    );
    assert_eq!(
        port.captured_bundles(),
        Vec::<Vec<u8>>::new(),
        "the verifier must be handed zero bundles when no bundle layer is present",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert!(f.lifecycle.committed_transitions().is_empty());
}

#[tokio::test]
async fn bundle_blob_absent_from_cas_surfaces_fetch_failure_not_panic() {
    // The referrer manifest references a bundle-layer digest, but that blob
    // is NOT in CAS. The blob read fails on every retry → the fetch-failure
    // path. Under Required that is the indeterminate HOLD — the bundle may
    // be present and perfectly valid, we simply never saw it — and it must
    // NEVER panic.
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );

    // A manifest whose declared bundle-layer blob is absent from CAS.
    let absent_blob: ContentHash =
        "2222222222222222222222222222222222222222222222222222222222222222"
            .parse()
            .unwrap();
    let manifest_bytes = referrer_manifest_for(&absent_blob);
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_hash: ContentHash = manifest_hash_hex.parse().unwrap();
    let mut sig_artifact: Artifact = sample_artifact(QuarantineStatus::Released);
    sig_artifact.repository_id = f.repository_id;
    sig_artifact.sha256_checksum = manifest_hash.clone();
    let sig_id = sig_artifact.id;
    f.artifacts.insert(sig_artifact);
    f.storage.insert_content(manifest_hash, manifest_bytes);
    // NOTE: the bundle blob at `absent_blob` is deliberately NOT inserted.
    futures::executor::block_on(async {
        f.content_references
            .insert(ContentReference {
                source_artifact_id: sig_id,
                target_content_hash: f.content_hash.clone(),
                kind: "oci_subject".to_string(),
                metadata: serde_json::Value::Null,
                repository_id: f.repository_id,
                recorded_at: chrono::Utc::now(),
            })
            .await
            .unwrap();
    });

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldIndeterminate,
        }
    );
    // Required + an absent bundle blob is a fetch failure → the hold.
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "an absent bundle blob under Required holds (fail-closed, not terminal), never panics",
    );
    assert_eq!(saved.rejection_reason, None);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
    assert!(
        port.captured_bundles().is_empty(),
        "the verifier never ran — the blob fetch failed first",
    );
}

// ===========================================================================
// The proxy referrer-fetch arm.
//
// On a PROXY/pull-through OCI scope with provenance enabled, when no
// signature bundle exists locally, the orchestrator fetches the image's
// Sigstore referrer(s) from upstream, ingests the referrer manifest + its
// bundle blob into local CAS via a NARROW CREATE (held ports — no
// `IngestUseCase`, no scan/provenance enqueue), writes the `oci_subject`
// row, re-reads local bundles, then verifies. A hosted repo (`resolve →
// None`) with no local bundle stays `NoAttestation` (nothing to fetch).
// ===========================================================================

/// The `path_prefix` the proxy mapping is keyed on. Empty ⇒ catch-all, so
/// `resolve(repo.id, "my-pkg")` matches and strips to `"my-pkg"` (no Docker
/// Hub `library/` rewrite under `Anonymous`).
const PROXY_PATH_PREFIX: &str = "";

/// Build a `RepositoryUpstreamMapping` for `repo_id` that the
/// `MockUpstreamResolver` will match as a catch-all proxy (empty prefix,
/// Anonymous auth → name passes through unchanged).
fn proxy_mapping(repo_id: Uuid) -> RepositoryUpstreamMapping {
    let now = chrono::Utc::now();
    RepositoryUpstreamMapping {
        id: Uuid::new_v4(),
        repository_id: repo_id,
        path_prefix: PROXY_PATH_PREFIX.into(),
        upstream_url: "https://registry.example".into(),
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
    }
}

/// The `sha256:<hex>` digest string the orchestrator passes to
/// `fetch_referrers` / keys the upstream fixtures on — the proxied image's
/// content hash.
fn image_digest_str(content_hash: &ContentHash) -> String {
    format!("sha256:{content_hash}")
}

/// Seed the proxy + resolver so the fixture's repo is a proxy whose upstream
/// publishes ONE Sigstore-bundle referrer for the image. Returns the
/// `(referrer_manifest_digest, bundle_blob_hash)` so callers can assert the
/// `oci_subject` row + the verdict.
///
/// The wiring mirrors the production arm exactly: a referrer descriptor
/// (`artifact_type = SIGSTORE_BUNDLE_MEDIA_TYPE`) → `fetch_manifest` returns
/// the referrer manifest → `sigstore_bundle_layers` extracts the bundle
/// layer digest → `fetch_blob` returns the bundle blob bytes.
fn seed_upstream_referrer(f: &Fixture, bundle_bytes: &[u8]) -> (String, ContentHash) {
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));

    // The bundle blob lives at its own content hash (= the manifest's layer
    // digest). `fetch_blob` is keyed on (path_prefix, upstream_name, digest).
    let blob_hash_hex = hex::encode(sha2::Sha256::digest(bundle_bytes));
    let blob_hash: ContentHash = blob_hash_hex.parse().expect("valid sha256");
    let blob_digest = format!("sha256:{blob_hash}");

    // The referrer manifest references that blob as its single bundle layer.
    let manifest_bytes = referrer_manifest_for(&blob_hash);
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_digest = format!("sha256:{manifest_hash_hex}");

    let image_digest = image_digest_str(&f.content_hash);
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;

    // 1. The Referrers API returns one Sigstore-bundle descriptor for the image.
    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest,
        vec![ReferrerDescriptor {
            digest: manifest_digest.clone(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some(hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
        }],
    );

    // 2. `fetch_manifest(referrer digest)` returns the referrer manifest bytes.
    f.upstream_proxy.insert_manifest(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &manifest_digest,
        ManifestFetch {
            bytes: manifest_bytes,
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            declared_digest: Some(manifest_digest.clone()),
            last_modified: None,
        },
    );

    // 3. `fetch_blob(bundle layer digest)` returns the bundle blob bytes.
    f.upstream_proxy.insert_blob(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &blob_digest,
        bundle_bytes.to_vec(),
        Some(blob_digest.clone()),
    );

    (manifest_digest, blob_hash)
}

/// Mirror of [`seed_upstream_referrer`] for a keyed simplesigning `.sig`
/// (ADR 0039 §8): a well-typed simplesigning referrer descriptor + its manifest
/// (carrying the signature annotation) + the payload-layer blob, on a PROXY scope.
fn seed_upstream_simplesigning_referrer(f: &Fixture, payload_bytes: &[u8], signature_b64: &str) {
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));

    let payload_hash_hex = hex::encode(sha2::Sha256::digest(payload_bytes));
    let payload_hash: ContentHash = payload_hash_hex.parse().expect("valid sha256");
    let blob_digest = format!("sha256:{payload_hash}");

    let manifest_bytes =
        referrer_manifest_for_simplesigning(&payload_hash, signature_b64, payload_bytes.len());
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_digest = format!("sha256:{manifest_hash_hex}");

    let image_digest = image_digest_str(&f.content_hash);
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;

    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest,
        vec![ReferrerDescriptor {
            digest: manifest_digest.clone(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some(hort_domain::oci::COSIGN_SIMPLESIGNING_MEDIA_TYPE.into()),
        }],
    );
    f.upstream_proxy.insert_manifest(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &manifest_digest,
        ManifestFetch {
            bytes: manifest_bytes,
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            declared_digest: Some(manifest_digest.clone()),
            last_modified: None,
        },
    );
    f.upstream_proxy.insert_blob(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &blob_digest,
        payload_bytes.to_vec(),
        Some(blob_digest.clone()),
    );
}

#[tokio::test]
async fn proxy_lands_upstream_simplesigning_referrer_as_signed_bundle() {
    use base64::Engine as _;
    let port = Arc::new(CapturingSignaturePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // No LOCAL bundle — the orchestrator fetches the simplesigning referrer from
    // upstream, lands the payload blob + manifest, then re-reads it (ADR 0039 §8).
    let payload: &[u8] = br#"{"critical":{"image":{"docker-manifest-digest":"sha256:abc"}}}"#;
    let raw_sig: &[u8] = b"\x30\x44proxied-detached-signature";
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(raw_sig);
    seed_upstream_simplesigning_referrer(&f, payload, &sig_b64);

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    let captured = port.captured();
    assert_eq!(
        captured.len(),
        1,
        "the proxied simplesigning .sig is landed from upstream + read as one bundle"
    );
    let (bytes, signature) = &captured[0];
    assert_eq!(
        bytes.as_slice(),
        payload,
        "the landed simplesigning payload blob reaches the verifier"
    );
    assert_eq!(
        signature.as_deref(),
        Some(raw_sig),
        "the annotation signature is carried through the proxy landing"
    );
}

// ---------------------------------------------------------------------------
// Proxy repo + empty local bundles + upstream Sigstore referrer →
// oci_subject row written, NO scan/provenance job enqueued, verdict
// reached (the capturing port receives the bundle blob).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_fetches_upstream_referrer_writes_oci_subject_and_reaches_verdict() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // No LOCAL bundle seeded — the orchestrator must go upstream.
    let (_manifest_digest, blob_hash) = seed_upstream_referrer(&f, COSIGN_BUNDLE_V03_FIXTURE);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::CertChainInvalid),
        }
    );

    // (1) The capturing port received the bundle BLOB bytes (byte-for-byte),
    //     proving the upstream-fetched bundle flowed all the way to the
    //     verifier through the narrow-create + the local re-read.
    let captured = port.captured_bundles();
    assert_eq!(
        captured.len(),
        1,
        "exactly one bundle resolved from upstream"
    );
    assert_eq!(
        captured[0], COSIGN_BUNDLE_V03_FIXTURE,
        "the verifier must receive the upstream bundle blob, not the manifest"
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&captured[0])),
        blob_hash.as_ref(),
    );
    // The verdict is the double's mapping for a parsed Bundle whose chain
    // does not validate (→ CertChainInvalid) — a verdict only a candidate
    // the verifier READ can reach, which is the point being made.
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
    let rejected_ev = f
        .lifecycle
        .committed_transitions()
        .into_iter()
        .find_map(|(_, ev, _)| match &ev.events[0].event {
            DomainEvent::ProvenanceRejected(e) => Some(e.reason),
            _ => None,
        })
        .expect("a ProvenanceRejected verdict was committed");
    assert_eq!(rejected_ev, ProvenanceRejectReason::CertChainInvalid);

    // (2) The `oci_subject` content-reference row was written, pointing AT the
    //     image content hash. `find_by_target` returns it under the
    //     "oci_subject" kind.
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .expect("find_by_target");
    assert_eq!(
        rows.len(),
        1,
        "the proxy narrow-create must write exactly one oci_subject row"
    );
    assert_eq!(rows[0].kind, "oci_subject");
    assert_eq!(rows[0].target_content_hash, f.content_hash);
    assert_eq!(
        rows[0].metadata["name"],
        f.artifacts.get(f.artifact_id).unwrap().name
    );
    assert_eq!(
        rows[0].metadata["artifact_type"],
        hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE
    );
    assert_eq!(
        rows[0].metadata["config_media_type"],
        "application/vnd.oci.empty.v1+json"
    );
    assert!(rows[0].metadata.get("annotations").is_none());

    // (3) The referrer manifest was landed via `commit_transition` as a
    //     status-`None` artifact (the narrow create) — NOT quarantined.
    let referrer_artifact = f.artifacts.get(rows[0].source_artifact_id).unwrap();
    assert_eq!(
        referrer_artifact.quarantine_status,
        QuarantineStatus::None,
        "the referrer manifest is an internal bookkeeping artifact — status None"
    );

    // (4) An `ArtifactIngested` transition was committed for the referrer
    //     manifest (the narrow create), in addition to the verdict event.
    let ingested = f
        .lifecycle
        .committed_transitions()
        .into_iter()
        .filter(|(_, ev, _)| matches!(ev.events[0].event, DomainEvent::ArtifactIngested(_)))
        .count();
    assert_eq!(
        ingested, 1,
        "the proxy narrow-create commits exactly one ArtifactIngested"
    );
}

// ---------------------------------------------------------------------------
// The landed referrer manifest's edges commit with it.
// ---------------------------------------------------------------------------

/// **The acceptance.** The proxy narrow-create commits the referrer manifest,
/// its own `primary_content` edge and the `oci_subject` claim on the image in
/// ONE lifecycle call.
///
/// The `oci_subject` row claims the **image's** bytes, not the referrer's, so
/// an insert that followed the commit left a live referrer over an image with
/// one fewer claim against the storage GC — and no sweep re-derives a tree
/// edge, because no relational row records what a manifest references. The
/// referrer's own `primary_content` edge is the one this inlined narrow create
/// never wrote at all: it commits at `quarantine_status = None`, outside the
/// scan/quarantine lifecycle and so outside the GC's protected-evidence rule,
/// which left its bytes counting zero against themselves.
#[tokio::test]
async fn proxy_narrow_create_commits_both_edges_with_the_referrer_transition() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    let (manifest_digest, _blob_hash) = seed_upstream_referrer(&f, COSIGN_BUNDLE_V03_FIXTURE);
    // The manifest's own content hash — `seed_upstream_referrer` hands back
    // the `sha256:<hex>` reference form.
    let manifest_hex = manifest_digest.trim_start_matches("sha256:").to_string();

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .expect("find_by_target");
    assert_eq!(rows.len(), 1, "one oci_subject row");
    let referrer_id = rows[0].source_artifact_id;

    // One call, carrying the referrer's claim on its own bytes and its claim
    // on the image's.
    let carried: Vec<(String, String)> = f
        .lifecycle
        .ingest_edge_kinds()
        .into_iter()
        .filter(|(id, _, _)| *id == referrer_id)
        .map(|(_, kind, target)| (kind, target))
        .collect();
    assert_eq!(
        carried,
        vec![
            ("primary_content".to_string(), manifest_hex),
            (
                "oci_subject".to_string(),
                f.content_hash.as_ref().to_owned()
            ),
        ],
        "the referrer manifest's own content claim and its subject claim"
    );
    assert_eq!(
        f.lifecycle
            .ingest_edges()
            .into_iter()
            .filter(|(id, _)| *id == referrer_id)
            .count(),
        1,
        "one transition carries the whole set"
    );
}

/// The rollback half: a failed `oci_subject` edge aborts the landing, so no
/// referrer manifest artifact is left behind claiming nothing.
///
/// The landing's error does not surface as an `Err` — it takes the same
/// `apply_fetch_failure` path an upstream fetch error does, which answers
/// `Indeterminate`: allowed through under `VerifyIfPresent`, a hold under
/// `Required`. Either way no attestation is manufactured, which is the
/// pre-existing posture for a failed referrer landing; what this test is
/// about is the state it answers *from*: nothing committed.
#[tokio::test]
async fn proxy_narrow_create_failing_edge_lands_no_referrer_manifest() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_upstream_referrer(&f, COSIGN_BUNDLE_V03_FIXTURE);
    f.content_references.fail_next_insert_for_kind(
        "oci_subject",
        DomainError::Invariant("synthetic failure: oci_subject insert".into()),
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::AllowedIndeterminate,
        },
        "a failed landing is a fetch we could not complete; it never yields an \
         attestation"
    );

    assert_eq!(
        f.content_references
            .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
            .await
            .expect("find_by_target")
            .len(),
        0,
        "no oci_subject row landed",
    );
    assert_eq!(
        f.content_references.entry_count(),
        0,
        "the referrer's own primary_content edge, applied first, rolls back too"
    );
    assert!(
        f.lifecycle
            .committed_transitions()
            .into_iter()
            .all(|(_, ev, _)| !matches!(ev.events[0].event, DomainEvent::ArtifactIngested(_))),
        "no referrer-manifest ArtifactIngested may commit"
    );
}

// ---------------------------------------------------------------------------
// Hosted repo (resolver → None) + empty local bundle → no upstream
// fetch, NoAttestation.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hosted_repo_with_no_local_bundle_does_not_fetch_upstream() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // Seed the upstream proxy with a referrer + bundle, but DO NOT seed the
    // resolver → the repo is hosted → `resolve` returns None → the
    // orchestrator must NOT consult the proxy.
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;
    let blob = COSIGN_BUNDLE_V03_FIXTURE;
    let blob_hash: ContentHash = hex::encode(sha2::Sha256::digest(blob)).parse().unwrap();
    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest_str(&f.content_hash),
        vec![ReferrerDescriptor {
            digest: format!("sha256:{}", "0".repeat(64)),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some(hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
        }],
    );
    let _ = blob_hash; // referrer seeded but must never be consulted.

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
        "a hosted repo with no local bundle stays NoAttestation (allow) — no fetch",
    );
    assert!(
        port.captured_bundles().is_empty(),
        "the verifier ran with zero bundles — no upstream fetch happened",
    );
    // No `oci_subject` row was written (the narrow-create never ran).
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(rows.is_empty(), "hosted path writes no oci_subject row");
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert!(f.lifecycle.committed_transitions().is_empty());
}

// ---------------------------------------------------------------------------
// Required on a proxy whose upstream returns NO Sigstore bundle (empty
// referrers) → held, not rejected. A proxied image whose upstream has not
// published a signature yet is the same "the evidence has not arrived"
// case as a local push-then-sign.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_on_proxy_with_no_upstream_bundle_holds() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // Proxy repo (resolver seeded) but the upstream publishes NO referrers
    // (the unseeded key returns the empty "no referrers" default).
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        }
    );
    // The verifier ran with ZERO bundles (the upstream has none) → under
    // Required the artifact is held, unreleasable and unpullable (503).
    assert_eq!(port.last_inputs(), Some((0, ARTIFACT_PAYLOAD.len())));
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
    // No `oci_subject` row — there was nothing to land.
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(rows.is_empty());
}

// ---------------------------------------------------------------------------
// VerifyIfPresent + an upstream fetch error → allowed through as
// `allowed_indeterminate` (the `apply_fetch_failure` path; never
// fail-closed on a proxy). The upstream referrer fetch is the second of the
// three stages that reach it, and it reaches the same verdict as the first.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_if_present_upstream_fetch_error_is_allowed_indeterminate() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // Proxy repo: resolver seeded so the arm fires, and the upstream returns a
    // Sigstore-bundle descriptor — but `fetch_manifest` is armed to error, so
    // the upstream fetch fails mid-flight.
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));
    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest_str(&f.content_hash),
        vec![ReferrerDescriptor {
            digest: format!("sha256:{}", "a".repeat(64)),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some(hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
        }],
    );
    f.upstream_proxy
        .fail_next_manifest_with(DomainError::Invariant("upstream:unavailable:boom".into()));

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::AllowedIndeterminate,
        },
        "a VerifyIfPresent proxy fetch error is allowed through, never fail-closed — and \
         reports that we could not check rather than that the image is unsigned",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "VerifyIfPresent must NEVER fail-closed on upstream flakiness",
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
    assert!(
        port.captured_bundles().is_empty(),
        "the verifier never ran — the upstream fetch failed first",
    );
}

// ---------------------------------------------------------------------------
// Blob integrity: the put-returned hash != the manifest-declared
// digest → that referrer is SKIPPED (read blobs back by DECLARED digest).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn put_returned_hash_mismatch_skips_referrer_blob_integrity() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;

    // The referrer manifest DECLARES a bundle-layer digest, but the bytes the
    // upstream serves for that blob hash to a DIFFERENT value — so the
    // `put`-returned hash (sha256 of the served bytes) != the declared digest.
    // The declared-digest integrity check requires the referrer be SKIPPED on mismatch.
    let declared_blob_hash: ContentHash = hex::encode(sha2::Sha256::digest(b"DECLARED-bytes"))
        .parse()
        .unwrap();
    let declared_blob_digest = format!("sha256:{declared_blob_hash}");
    let manifest_bytes = referrer_manifest_for(&declared_blob_hash);
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_digest = format!("sha256:{manifest_hash_hex}");

    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest_str(&f.content_hash),
        vec![ReferrerDescriptor {
            digest: manifest_digest.clone(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some(hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
        }],
    );
    f.upstream_proxy.insert_manifest(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &manifest_digest,
        ManifestFetch {
            bytes: manifest_bytes,
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            declared_digest: Some(manifest_digest.clone()),
            last_modified: None,
        },
    );
    // The blob is keyed on the DECLARED digest, but its BYTES differ — so the
    // put-returned hash will not equal the declared digest.
    f.upstream_proxy.insert_blob(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &declared_blob_digest,
        b"TAMPERED-bytes-that-do-not-match-the-declared-digest".to_vec(),
        Some(declared_blob_digest.clone()),
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
        "a blob whose put-returned hash != declared digest is skipped → no bundle → NoAttestation",
    );
    assert!(
        port.captured_bundles().is_empty(),
        "the integrity-failing referrer contributes no bundle",
    );
    // No `oci_subject` row was written for the skipped referrer.
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(
        rows.is_empty(),
        "a referrer skipped on the declared-digest integrity check writes no oci_subject row",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
}

// ---------------------------------------------------------------------------
// A referrer descriptor whose digest is NOT a sha256 CAS digest →
// skipped (the `parse_sha256_digest` None arm — the manifest is
// content-addressed; a non-sha256 reference is not landable).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_sha256_referrer_digest_is_skipped() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;
    // A Sigstore-bundle descriptor whose digest uses a NON-sha256 algorithm.
    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest_str(&f.content_hash),
        vec![ReferrerDescriptor {
            digest: format!("sha512:{}", "a".repeat(128)),
            media_type: hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into(),
            artifact_type: Some(hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
        }],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
        "a non-sha256 referrer digest is skipped → no bundle → NoAttestation",
    );
    assert!(port.captured_bundles().is_empty());
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(
        rows.is_empty(),
        "a skipped referrer writes no oci_subject row"
    );
}

// ---------------------------------------------------------------------------
// A Sigstore descriptor (matched via `media_type`, NOT `artifact_type`)
// whose fetched manifest carries NO bundle layer → contributes nothing
// (the `blob_hashes.is_empty()` skip arm). Also covers the `media_type`
// leg of the is-Sigstore filter.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn referrer_manifest_with_no_bundle_layer_is_skipped() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;

    // A manifest with ONLY a non-bundle (tar+gzip) layer → no bundle digest.
    let manifest_bytes = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{}", "1".repeat(64)),
                "size": 10
            }
        ]
    })
    .to_string()
    .into_bytes();
    let manifest_hash_hex = hex::encode(sha2::Sha256::digest(&manifest_bytes));
    let manifest_digest = format!("sha256:{manifest_hash_hex}");

    // Descriptor matched by `media_type` (the artifact_type leg is None).
    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest_str(&f.content_hash),
        vec![ReferrerDescriptor {
            digest: manifest_digest.clone(),
            media_type: hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into(),
            artifact_type: None,
        }],
    );
    f.upstream_proxy.insert_manifest(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &manifest_digest,
        ManifestFetch {
            bytes: manifest_bytes,
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            declared_digest: Some(manifest_digest.clone()),
            last_modified: None,
        },
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
    );
    assert!(port.captured_bundles().is_empty());
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(rows.is_empty());
}

// ---------------------------------------------------------------------------
// The REFERRER MANIFEST's put-returned hash != the descriptor's declared
// digest → skipped (the manifest-mismatch arm). The upstream lies about
// the referrer manifest's own digest: a valid bundle blob is served
// (step c passes) but the manifest bytes do not hash to the descriptor
// digest.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn referrer_manifest_digest_mismatch_is_skipped() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;

    // A genuine bundle blob (step c will pass — its put-hash matches the
    // layer digest the manifest declares).
    let bundle = COSIGN_BUNDLE_V03_FIXTURE;
    let blob_hash: ContentHash = hex::encode(sha2::Sha256::digest(bundle)).parse().unwrap();
    let blob_digest = format!("sha256:{blob_hash}");
    let manifest_bytes = referrer_manifest_for(&blob_hash);

    // The descriptor LIES about the manifest's digest — it advertises a
    // digest that the manifest bytes do not hash to.
    let lying_manifest_digest = format!("sha256:{}", "e".repeat(64));

    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest_str(&f.content_hash),
        vec![ReferrerDescriptor {
            digest: lying_manifest_digest.clone(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some(hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
        }],
    );
    // `fetch_manifest(lying_digest)` returns the real manifest bytes (whose
    // actual hash != lying_digest).
    f.upstream_proxy.insert_manifest(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &lying_manifest_digest,
        ManifestFetch {
            bytes: manifest_bytes,
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            declared_digest: Some(lying_manifest_digest.clone()),
            last_modified: None,
        },
    );
    // The bundle blob is valid (so step c passes; only the manifest digest
    // mismatch in step d fires).
    f.upstream_proxy.insert_blob(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &blob_digest,
        bundle.to_vec(),
        Some(blob_digest.clone()),
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
        "a referrer-manifest digest mismatch skips the referrer → NoAttestation",
    );
    // The referrer was skipped at step d (after the blob put) — so no
    // oci_subject row was written and no verdict reached.
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(
        rows.is_empty(),
        "a manifest-digest-mismatched referrer writes no oci_subject row",
    );
    let saved2 = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved2.quarantine_status, QuarantineStatus::Quarantined);
}

// ---------------------------------------------------------------------------
// (i) the upstream REFERRER DISCOVERY itself errors (`fetch_referrers` →
//     Err). The arm logs a `warn!` and propagates the error to the caller's
//     `apply_fetch_failure` ("upstream referrer fetch"). Under
//     VerifyIfPresent that is allowed through as `allowed_indeterminate` —
//     never fail-closed on a proxy. Drives the `fetch_referrers` error path
//     (provenance_orchestration.rs `fetch_and_land_upstream_referrers`
//     `.map_err(..)?`) + the upstream-referrer-fetch `apply_fetch_failure`
//     arm in `verify_artifact`.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_if_present_upstream_referrer_discovery_error_is_allowed_indeterminate() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // Proxy repo (resolver seeded so the arm fires) but the referrer
    // DISCOVERY call is armed to error — `fetch_referrers` returns Err
    // before any descriptor is examined.
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));
    f.upstream_proxy
        .fail_next_referrers_with(DomainError::Invariant(
            "upstream:unavailable:referrers".into(),
        ));

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::AllowedIndeterminate,
        },
        "a VerifyIfPresent referrer-discovery error is allowed through, never \
         fail-closed",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "VerifyIfPresent must NEVER fail-closed on upstream referrer-discovery flakiness",
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "no event appended on the VerifyIfPresent degrade path; nothing was landed",
    );
    assert!(
        port.captured_bundles().is_empty(),
        "the verifier never ran — referrer discovery failed first",
    );
    // No `oci_subject` row was written (the narrow-create never started).
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(
        rows.is_empty(),
        "a failed referrer discovery lands nothing → no oci_subject row",
    );
}

// ---------------------------------------------------------------------------
// The post-proxy bundle RE-READ errors. The upstream referrer is landed
// successfully (oci_subject row written, referrer manifest committed),
// but the immediately-following local `fetch_bundles` re-read fails on
// EVERY retry attempt (the landed referrer manifest's CAS bytes are
// unreadable) → the caller's "post-proxy bundle re-read"
// `apply_fetch_failure` arm fires. Under VerifyIfPresent that degrades
// to NoAttestation (allow). Drives the `Err(e)` re-read arm inside
// `verify_artifact`'s proxy block (the second `fetch_bundles` match).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn post_proxy_bundle_reread_error_is_allowed_indeterminate() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    // Full upstream referrer wired so the LANDING succeeds (oci_subject row +
    // referrer manifest committed). No local bundle → the proxy arm fires.
    let (_manifest_digest, blob_hash) = seed_upstream_referrer(&f, COSIGN_BUNDLE_V03_FIXTURE);

    // The landed referrer manifest's CAS hash is deterministic — it is the
    // sha256 of `referrer_manifest_for(blob_hash)` (the same bytes the proxy
    // stores via `storage.put` during landing). Arm a PERSISTENT get failure
    // on it so the post-proxy re-read's `read_bounded` fails on every one of
    // the 3 `fetch_bundles` attempts (a one-shot failure would recover on the
    // second). The landing itself only `put`s — never `get`s — so it is
    // unaffected, as is the image-preimage read (a different hash).
    let landed_manifest_bytes = referrer_manifest_for(&blob_hash);
    let landed_manifest_hash: ContentHash =
        hex::encode(sha2::Sha256::digest(&landed_manifest_bytes))
            .parse()
            .expect("valid sha256");
    f.storage.fail_get_persistent(landed_manifest_hash);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::AllowedIndeterminate,
        },
        "a VerifyIfPresent post-proxy re-read failure is allowed through — the third of \
         the three stages that reach `apply_fetch_failure`",
    );

    // Proof we reached the RE-READ arm (not an earlier failure): the landing
    // ran to completion — the oci_subject row was written and the referrer
    // manifest was committed via the narrow create.
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert_eq!(
        rows.len(),
        1,
        "the landing completed before the re-read failed — oci_subject row present",
    );
    let ingested = f
        .lifecycle
        .committed_transitions()
        .into_iter()
        .filter(|(_, ev, _)| matches!(ev.events[0].event, DomainEvent::ArtifactIngested(_)))
        .count();
    assert_eq!(
        ingested, 1,
        "the narrow create committed the referrer manifest before the re-read failed",
    );
    // No provenance verdict event — the re-read failed under VerifyIfPresent,
    // so the degrade-to-allow path appends nothing.
    let provenance_events = f
        .lifecycle
        .committed_transitions()
        .into_iter()
        .filter(|(_, ev, _)| {
            matches!(
                ev.events[0].event,
                DomainEvent::ProvenanceVerified(_) | DomainEvent::ProvenanceRejected(_)
            )
        })
        .count();
    assert_eq!(
        provenance_events, 0,
        "the VerifyIfPresent re-read failure appends no provenance verdict event",
    );
    // The IMAGE artifact's status is unchanged (VerifyIfPresent never
    // fail-closes on infra flakiness).
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert!(
        port.captured_bundles().is_empty(),
        "the verifier never ran — the re-read failed before dispatch",
    );
}

// ---------------------------------------------------------------------------
// (k) a Sigstore referrer whose upstream `fetch_manifest` yields NO cached
//     body (`cache_handle: None`) → `land_one_referrer` skips it (returns
//     Ok(false)) → nothing landed → the re-read finds no bundle →
//     NoAttestation. Drives the `let Some(handle) = outcome.cache_handle
//     else { return Ok(false) }` skip arm in `land_one_referrer`.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn referrer_manifest_with_no_cache_handle_is_skipped() {
    let port = Arc::new(CapturingBundleAwarePort::new());
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    f.upstream_resolver.insert(proxy_mapping(f.repository_id));
    let upstream_name = f.artifacts.get(f.artifact_id).unwrap().name;

    // A well-formed Sigstore-bundle referrer descriptor whose digest IS a
    // valid sha256 (so `parse_sha256_digest` passes and the arm calls
    // `fetch_manifest`) — but `fetch_manifest` is armed to return an outcome
    // with `cache_handle: None`, so `land_one_referrer` short-circuits to
    // Ok(false) before reading any manifest body.
    let referrer_digest = format!("sha256:{}", "c".repeat(64));
    f.upstream_proxy.insert_referrers(
        PROXY_PATH_PREFIX,
        &upstream_name,
        &image_digest_str(&f.content_hash),
        vec![ReferrerDescriptor {
            digest: referrer_digest,
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            artifact_type: Some(hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE.into()),
        }],
    );
    f.upstream_proxy.next_manifest_yields_no_cache_handle();

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
        "a referrer whose manifest fetch yields no cached body is skipped → \
         no bundle → NoAttestation (allow)",
    );
    assert!(
        port.captured_bundles().is_empty(),
        "the skipped referrer contributes no bundle — the verifier ran with zero bundles",
    );
    // Nothing was landed — no oci_subject row, no committed transition.
    let rows = f
        .content_references
        .find_by_target(f.repository_id, &f.content_hash, Some("oci_subject"))
        .await
        .unwrap();
    assert!(
        rows.is_empty(),
        "a referrer skipped on the no-cache-handle arm writes no oci_subject row",
    );
    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "nothing landed → no narrow-create transition, no verdict event",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
}

// ===========================================================================
// Item 4 (issue #15) — an image-INDEX subject rides the generic provenance
// path. Design §2 D4: the index carries no runnable bytes, so it rides the
// issue-#13 provenance hold + re-verify-on-signature unchanged. cosign signs
// the INDEX digest → the `oci_subject.subject.digest` = index digest → the
// existing verify path targets the index artifact by hash, shape-agnostically.
//
// These reuse the provenance-orchestration harness verbatim; the only change
// is that the SIGNED subject's CAS bytes are an image-index body (so its
// content hash — the `oci_subject` target — is the index digest).
// ===========================================================================

/// A minimal OCI image-index body carrying one child platform descriptor.
/// `is_image_index` (Item 1) is `true` for it; the provenance path never
/// parses `manifests[]`, so any well-formed index body exercises the same
/// generic verify-by-hash path.
fn index_subject_payload() -> Vec<u8> {
    let body = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "size": 528,
                "platform": { "architecture": "amd64", "os": "linux" }
            }
        ]
    })
    .to_string()
    .into_bytes();
    // Guard: a fixture that degenerated into a single-image manifest would
    // make "the index rides the generic path" vacuous.
    assert!(
        hort_domain::oci::is_image_index(&body),
        "the Item-4 provenance subject fixture must be an image index"
    );
    body
}

/// (c) Required + verified signature TARGETING THE INDEX DIGEST → the index
/// is CLEARED (a `ProvenanceVerified` clearance event is recorded). This is
/// the push-then-sign payoff: cosign signed the index digest, the
/// `oci_subject` referrer targets the index's content hash, and the verifier
/// was handed the INDEX CAS preimage. Status stays `Quarantined` here — a
/// `Verified` under `Required` records clearance and the generic timer/scan
/// release path (quarantine_use_case `release_expired`, exercised separately)
/// then reads the recorded clearance and releases; the provenance use case
/// itself never releases early (mirrors the single-image
/// `required_verified_records_clearance_event_status_unchanged`).
#[tokio::test]
async fn item4_required_verified_index_records_clearance_targeting_index_digest() {
    let payload = index_subject_payload();
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
        &payload,
    );
    // The `oci_subject` referrer targets `f.content_hash` = sha256(index).
    seed_bundle(&f, b"valid-index-signature-bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        },
        "a verified signature on the index digest must record a clearance"
    );

    // The verifier ran against the INDEX CAS preimage (one bundle + the
    // index body), proving the subject that was verified is the index.
    assert_eq!(
        port.last_inputs(),
        Some((1, payload.len())),
        "the verifier must receive the fetched bundle and the INDEX CAS preimage"
    );

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "clearance is recorded — the generic release path releases later, not the verifier"
    );
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    assert!(
        matches!(
            &transitions[0].1.events[0].event,
            DomainEvent::ProvenanceVerified(_)
        ),
        "a ProvenanceVerified clearance event must be appended for the signed index"
    );
}

/// (c) Companion / negative: Required + UNSIGNED index (no bundle) is HELD,
/// exactly like a single-image manifest under `Required`. Proves the index
/// rides the same fail-closed `Required` gate — held is fail-closed (503,
/// `Pending` at the release gate); it is not silently exempted from
/// provenance because of its shape.
#[tokio::test]
async fn item4_required_unsigned_index_holds() {
    let payload = index_subject_payload();
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
        &payload,
    );
    // No bundle seeded → the verifier is handed zero bundles.

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
    );
    assert_eq!(
        port.last_inputs(),
        Some((0, payload.len())),
        "the verifier ran against the INDEX preimage with zero bundles"
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "an unsigned Required index holds — no shape-based exemption from the provenance gate"
    );
}

// ===========================================================================
// Provenance-clearance cascade (ADR 0039 cascade, issue #14).
//
// A `Verified` verdict under `Required` cascades the subject's clearance to
// the constituents the verified CAS bytes bind: an index's `manifests[]`
// children (each digest is inside the signed index bytes) and, per manifest,
// its `config`/`layers` digests (inside the manifest's bytes) — a Merkle-like
// chain, so the signature over the root digest covers exactly this set. The
// cascade is repo-scoped, held-(`Quarantined`)-only, idempotent, best-effort
// (never blocks the subject's own committed clearance), and clears ONLY the
// provenance authority — scan + window gates stay per-artifact.
// ===========================================================================

use hort_domain::events::{system_actor as cascade_system_actor, PersistedEvent, StreamId};

/// A distinct, valid sha256 built from a repeating hex char. The mock repos
/// never verify bytes↔hash for seeded rows, so any 64-hex string works.
fn hexhash(c: char) -> ContentHash {
    std::iter::repeat_n(c, 64)
        .collect::<String>()
        .parse()
        .expect("valid sha256")
}

/// Seed a `Quarantined` artifact with `hash` in `repo`; returns its id.
fn seed_held_artifact(f: &Fixture, repo: Uuid, hash: &ContentHash) -> Uuid {
    let mut a: Artifact = sample_artifact(QuarantineStatus::Quarantined);
    a.repository_id = repo;
    a.sha256_checksum = hash.clone();
    let id = a.id;
    f.artifacts.insert(a);
    id
}

/// A single-image manifest body referencing `config` + `layers`.
fn image_manifest_body(config: &ContentHash, layers: &[&ContentHash]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{config}"),
            "size": 7,
        },
        "layers": layers
            .iter()
            .map(|l| serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{l}"),
                "size": 42,
            }))
            .collect::<Vec<_>>(),
    }))
    .expect("manifest json")
}

/// An image-index body whose `manifests[]` children are `children`.
fn image_index_body(children: &[&ContentHash]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
        "manifests": children
            .iter()
            .map(|c| serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{c}"),
                "size": 528,
                "platform": { "architecture": "amd64", "os": "linux" },
            }))
            .collect::<Vec<_>>(),
    }))
    .expect("index json")
}

/// A persisted `ProvenanceVerified` for seeding a constituent's stream
/// (`cascaded_from` parameterized: `Some` models an earlier cascade, `None`
/// a direct verification — the skip logic treats both as cleared).
fn persisted_verified(artifact_id: Uuid, cascaded_from: Option<ContentHash>) -> PersistedEvent {
    PersistedEvent {
        event_id: Uuid::new_v4(),
        stream_id: StreamId::artifact(artifact_id),
        stream_position: 0,
        global_position: 0,
        event: DomainEvent::ProvenanceVerified(hort_domain::events::ProvenanceVerified {
            artifact_id,
            content_hash: hexhash('9'),
            backend: "cosign".into(),
            signer: sample_identity(),
            predicate_type: None,
            cascaded_from,
        }),
        correlation_id: Uuid::new_v4(),
        causation_id: None,
        actor: cascade_system_actor(),
        event_version: 1,
        stored_at: chrono::Utc::now(),
    }
}

/// A persisted non-provenance event (`ArtifactIngested`) for seeding a
/// constituent's stream — exercises the clearance read's "other event"
/// arm (not a `ProvenanceVerified` ⇒ not cleared) and gives the cascade
/// append a real `Exact` position to race against.
fn persisted_ingested(artifact_id: Uuid, hash: &ContentHash) -> PersistedEvent {
    PersistedEvent {
        event_id: Uuid::new_v4(),
        stream_id: StreamId::artifact(artifact_id),
        stream_position: 0,
        global_position: 0,
        event: DomainEvent::ArtifactIngested(ArtifactIngested {
            artifact_id,
            repository_id: Uuid::new_v4(),
            name: "pkg".into(),
            version: None,
            sha256: hash.clone(),
            size_bytes: 1,
            source: IngestSource::Proxied,
            metadata: serde_json::Value::Null,
            metadata_blob: None,
            upstream_published_at: None,
        }),
        correlation_id: Uuid::new_v4(),
        causation_id: None,
        actor: cascade_system_actor(),
        event_version: 1,
        stored_at: chrono::Utc::now(),
    }
}

/// Collect `(artifact_id, event)` for every cascaded `ProvenanceVerified`
/// (`cascaded_from: Some(_)`) the lifecycle committed.
fn cascaded_events(f: &Fixture) -> Vec<(Uuid, hort_domain::events::ProvenanceVerified)> {
    f.lifecycle
        .committed_transitions()
        .iter()
        .filter_map(|(artifact, batch, _)| match &batch.events[0].event {
            DomainEvent::ProvenanceVerified(e) if e.cascaded_from.is_some() => {
                Some((artifact.id, e.clone()))
            }
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Verified INDEX → children + their config/layer blobs cascade, attributed;
// a digest with no artifact row is skipped; an artifact outside the signed
// tree (same repo, different digest) is untouched; a blob shared across
// children is cleared exactly once (dedupe).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_verified_index_clears_children_and_their_blobs_with_attribution() {
    let (config_a, layer_a) = (hexhash('a'), hexhash('b'));
    let config_b = hexhash('c');
    let shared_layer = hexhash('d'); // referenced by BOTH children
    let ghost = hexhash('e'); // in child2's manifest, NO artifact row
    let child1 = hexhash('1');
    let child2 = hexhash('2');

    let payload = image_index_body(&[&child1, &child2]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-index-signature-bundle");

    // The child manifests' CAS bytes — the source of the blob digests.
    f.storage.insert_content(
        child1.clone(),
        image_manifest_body(&config_a, &[&layer_a, &shared_layer]),
    );
    f.storage.insert_content(
        child2.clone(),
        image_manifest_body(&config_b, &[&shared_layer, &ghost]),
    );

    // Held constituents in the SUBJECT's repo.
    let expected: Vec<(&ContentHash, Uuid)> = vec![
        (&child1, seed_held_artifact(&f, f.repository_id, &child1)),
        (
            &config_a,
            seed_held_artifact(&f, f.repository_id, &config_a),
        ),
        (&layer_a, seed_held_artifact(&f, f.repository_id, &layer_a)),
        (
            &shared_layer,
            seed_held_artifact(&f, f.repository_id, &shared_layer),
        ),
        (&child2, seed_held_artifact(&f, f.repository_id, &child2)),
        (
            &config_b,
            seed_held_artifact(&f, f.repository_id, &config_b),
        ),
    ];
    // Same repo + same name, but a digest NOT bound by the signed bytes —
    // must never be cleared (the name-keyed group model is NOT the source).
    let outside_tree = hexhash('f');
    seed_held_artifact(&f, f.repository_id, &outside_tree);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        },
    );

    let transitions = f.lifecycle.committed_transitions();
    // 1 subject clearance + 6 cascaded constituents (ghost skipped — no
    // artifact row; outside_tree untouched; shared_layer once).
    assert_eq!(
        transitions.len(),
        7,
        "expected the subject + exactly the 6 signed-tree constituents"
    );
    // The subject's own event is a DIRECT verification (no attribution).
    let DomainEvent::ProvenanceVerified(subject_ev) = &transitions[0].1.events[0].event else {
        panic!("first transition must be the subject's ProvenanceVerified");
    };
    assert_eq!(subject_ev.cascaded_from, None);

    let cascaded = cascaded_events(&f);
    assert_eq!(cascaded.len(), 6);
    for (hash, id) in &expected {
        let (_, ev) = cascaded
            .iter()
            .find(|(aid, _)| aid == id)
            .unwrap_or_else(|| panic!("constituent {hash} was not cascaded"));
        assert_eq!(ev.artifact_id, *id);
        assert_eq!(
            &ev.content_hash, *hash,
            "event records the constituent's own hash"
        );
        assert_eq!(
            ev.cascaded_from.as_ref(),
            Some(&f.content_hash),
            "attribution: cleared via the signature over the ROOT (index) digest"
        );
        assert_eq!(
            ev.signer,
            sample_identity(),
            "the subject's verified signer rides along"
        );
        assert_eq!(ev.backend, "cosign");
        // Only the provenance authority cascades — the constituent stays
        // HELD (its own scan + window gates release it later).
        let saved = f.artifacts.get(*id).unwrap();
        assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    }
    // The shared blob was cleared exactly once (dedupe across children).
    assert_eq!(
        cascaded
            .iter()
            .filter(|(_, e)| e.content_hash == shared_layer)
            .count(),
        1,
    );
    // Nothing outside the signed tree was touched.
    assert!(
        !cascaded.iter().any(|(_, e)| e.content_hash == outside_tree),
        "an artifact whose digest is not bound by the signed bytes must not be cleared"
    );
    assert!(
        !cascaded.iter().any(|(_, e)| e.content_hash == ghost),
        "a digest with no artifact row cascades nothing"
    );
}

// ---------------------------------------------------------------------------
// Verified SINGLE-IMAGE manifest → its own config + layers cascade.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_verified_single_image_manifest_clears_config_and_layers() {
    let (config, layer_a, layer_b) = (hexhash('a'), hexhash('b'), hexhash('c'));
    let payload = image_manifest_body(&config, &[&layer_a, &layer_b]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-manifest-signature-bundle");
    for h in [&config, &layer_a, &layer_b] {
        seed_held_artifact(&f, f.repository_id, h);
    }

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert!(matches!(
        outcome,
        ProvenanceRunOutcome::Applied {
            verdict: ProvenanceVerdictSummary::Verified,
            ..
        }
    ));
    let cascaded = cascaded_events(&f);
    assert_eq!(
        cascaded.len(),
        3,
        "config + both layers of the signed manifest are cleared"
    );
    for h in [&config, &layer_a, &layer_b] {
        assert!(
            cascaded
                .iter()
                .any(|(_, e)| &e.content_hash == h
                    && e.cascaded_from.as_ref() == Some(&f.content_hash)),
            "constituent {h} must carry the root-digest attribution"
        );
    }
}

// ---------------------------------------------------------------------------
// issue #108 H2c — `commit_cascade_event` must not clobber a concurrently-
// written column on the constituent's stream, the same class of defect
// Item 1 closed on the two primary verdict paths. The cascade's
// `ProvenanceVerified` always leaves `quarantine_status` unchanged
// (`Artifact::cascade_provenance_clearance` takes `&self`), so
// skip-unchanged means the routed-through `commit_provenance_verdict` call
// makes NO status-column write at all — proven here by calling
// `commit_cascade_event` directly (mirrors
// `provenance_verdict_commit_does_not_clobber_concurrently_written_status_or_anchor`'s
// stale-vs-concurrent construction) with a STALE constituent snapshot while
// a "concurrently committed" DIFFERENT snapshot sits in the mock's queryable
// projection. Pre-#108 (full-row `commit_transition`) the stale snapshot's
// columns would have overwritten the concurrent write; post-#108 the
// cascaded event still appends but the concurrent write survives untouched.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_commit_does_not_clobber_concurrently_written_anchor() {
    let f = build(RepositoryFormat::Oci, None, vec![], vec![]);
    let subject_hash = f.content_hash.clone();
    let config = hexhash('a');

    // A STALE constituent snapshot — as if `cascade_one` had loaded it
    // BEFORE a concurrent transition (e.g. the constituent's own ingest
    // finishing its quarantine stamp) landed: no anchor yet.
    let mut stale = sample_artifact(QuarantineStatus::Quarantined);
    stale.repository_id = f.repository_id;
    stale.sha256_checksum = config.clone();
    stale.quarantine_window_start = None;
    let constituent_id = stale.id;

    // The event `cascade_provenance_clearance` would produce for this
    // constituent — built from the SAME stale snapshot (its identity/hash
    // never changes), matching what `cascade_one` passes to
    // `commit_cascade_event`.
    let event = stale
        .cascade_provenance_clearance(subject_hash.clone(), sample_identity(), None, "cosign-key")
        .expect("Quarantined constituent takes the cascaded clearance");

    // The concurrent transition commits, setting the anchor — AFTER the
    // stale snapshot above was captured.
    let anchor = chrono::Utc::now();
    let mut current = stale.clone();
    current.quarantine_window_start = Some(anchor);
    f.artifacts.insert(current);

    f.uc.cascade
        .commit_cascade_event(&stale, event, ExpectedVersion::Any)
        .await
        .expect("commit_cascade_event");

    let cascaded = cascaded_events(&f);
    assert_eq!(
        cascaded.len(),
        1,
        "the cascaded ProvenanceVerified must still append"
    );
    assert_eq!(cascaded[0].0, constituent_id);

    let saved = f.artifacts.get(constituent_id).unwrap();
    assert_eq!(
        saved.quarantine_window_start,
        Some(anchor),
        "issue #108 H2c: the concurrently-committed anchor must survive — commit_cascade_event \
         must not clobber it with the stale snapshot's None. Routing through the full-row \
         commit_transition (the pre-fix shape) is exactly the regression this pins."
    );
}

// ---------------------------------------------------------------------------
// Terminal is terminal: an already-rejected constituent is NOT resurrected.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_never_resurrects_a_terminally_rejected_constituent() {
    let child = hexhash('1');
    let payload = image_index_body(&[&child]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-bundle");

    let mut rejected: Artifact = sample_artifact(QuarantineStatus::Rejected);
    rejected.repository_id = f.repository_id;
    rejected.sha256_checksum = child.clone();
    let rejected_id = rejected.id;
    f.artifacts.insert(rejected);
    // No child-manifest bytes needed: the status guard skips before blobs
    // matter (and a CAS miss is warn-and-continue anyway).

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    assert!(
        cascaded_events(&f).is_empty(),
        "a terminally rejected constituent takes no cascaded clearance"
    );
    let saved = f.artifacts.get(rejected_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Rejected,
        "the operator re-pushes; the cascade never resurrects"
    );
}

// ---------------------------------------------------------------------------
// Repo scoping: the same digest held in ANOTHER repo is never touched.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_is_repo_scoped_same_digest_in_another_repo_untouched() {
    let child = hexhash('1');
    let payload = image_index_body(&[&child]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-bundle");

    // Same digest, DIFFERENT repository — outside the cascade's authority.
    let other_repo = Uuid::new_v4();
    let foreign_id = seed_held_artifact(&f, other_repo, &child);

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    assert!(
        cascaded_events(&f).is_empty(),
        "the cascade must never cross repositories"
    );
    let saved = f.artifacts.get(foreign_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
}

// ---------------------------------------------------------------------------
// Unparseable subject bytes: cascade to NOTHING; the subject's own committed
// clearance stands (warn + continue, never an error path).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_unparseable_subject_bytes_skips_cascade_subject_still_clears() {
    let payload = b"not an oci manifest at all";
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        payload,
    );
    seed_bundle(&f, b"valid-bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        },
        "an unparseable subject must still clear — the cascade is best-effort"
    );
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1, "subject clearance only; no cascade");
    assert!(cascaded_events(&f).is_empty());
}

// ---------------------------------------------------------------------------
// A child manifest whose CAS bytes are missing / unparseable: the CHILD
// itself still cascades (its digest is bound into the signed index bytes);
// only its config/layer blobs are skipped.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_child_manifest_cas_read_failure_still_clears_the_child() {
    let child = hexhash('1');
    let payload = image_index_body(&[&child]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-bundle");
    let child_id = seed_held_artifact(&f, f.repository_id, &child);
    // Deliberately NO storage content for `child` — the CAS read fails.

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    let cascaded = cascaded_events(&f);
    assert_eq!(
        cascaded.len(),
        1,
        "the child itself is still in the signed tree"
    );
    assert_eq!(cascaded[0].0, child_id);
}

#[tokio::test]
async fn cascade_child_manifest_unparseable_still_clears_the_child() {
    let child = hexhash('1');
    let payload = image_index_body(&[&child]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-bundle");
    let child_id = seed_held_artifact(&f, f.repository_id, &child);
    f.storage
        .insert_content(child.clone(), b"garbage, not a manifest".to_vec());

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    let cascaded = cascaded_events(&f);
    assert_eq!(cascaded.len(), 1);
    assert_eq!(cascaded[0].0, child_id);
}

// ---------------------------------------------------------------------------
// Idempotency: a constituent already carrying a ProvenanceVerified (its own
// verification or an earlier cascade) is not double-cleared.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_skips_already_cleared_constituent() {
    let child = hexhash('1');
    let payload = image_index_body(&[&child]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-bundle");
    let child_id = seed_held_artifact(&f, f.repository_id, &child);
    f.events.set_stream(
        &StreamId::artifact(child_id),
        vec![persisted_verified(child_id, Some(hexhash('8')))],
    );

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    assert!(
        cascaded_events(&f).is_empty(),
        "an already-cleared constituent takes no duplicate clearance event"
    );
}

// ---------------------------------------------------------------------------
// Mode scoping: under VerifyIfPresent nothing has a pending provenance gate,
// so a Verified subject cascades nothing.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_under_verify_if_present_does_not_fire() {
    let (config, layer) = (hexhash('a'), hexhash('b'));
    let payload = image_manifest_body(&config, &[&layer]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-bundle");
    for h in [&config, &layer] {
        seed_held_artifact(&f, f.repository_id, h);
    }

    f.uc.verify_artifact(f.artifact_id).await.expect("Ok");

    assert_eq!(
        f.lifecycle.committed_transitions().len(),
        1,
        "VerifyIfPresent records the subject's success only — no cascade"
    );
    assert!(cascaded_events(&f).is_empty());
}

// ---------------------------------------------------------------------------
// Already-cleared verify skip. A cleared artifact — most importantly a
// cascade-cleared constituent whose S4 expiry backstop verify was enqueued
// while it was still Pending — is a no-op: without the skip, the re-verify
// would find no bundle (a constituent has no referrer surface of its own)
// and report a hold for an artifact that is already cleared, re-running the
// whole fetch/verify pipeline for no outcome.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn already_cleared_required_subject_skips_verify_entirely() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    f.events.set_stream(
        &StreamId::artifact(f.artifact_id),
        vec![persisted_verified(f.artifact_id, None)],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(outcome, ProvenanceRunOutcome::SkippedAlreadyCleared);
    assert!(
        port.last_inputs().is_none(),
        "no verifier runs for an already-cleared artifact"
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
}

#[tokio::test]
async fn cascade_cleared_constituent_expiry_verify_is_noop_not_rereject() {
    // The acceptance pin: a cascade-cleared constituent (stream carries an
    // attributed ProvenanceVerified) whose FINAL verify runs after its
    // window closed must be skipped outright rather than re-judged — the
    // exact mirror of `required_unsigned_window_closed_still_holds`,
    // flipped by the pre-existing clearance.
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation(),
    ));
    let f = build(
        RepositoryFormat::Oci,
        None,
        vec![],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_required_policy_with_duration(&f, 0); // window CLOSED
    f.events.set_stream(
        &StreamId::artifact(f.artifact_id),
        vec![persisted_verified(f.artifact_id, Some(hexhash('7')))],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::SkippedAlreadyCleared,
        "a cleared constituent's expiry-time verify is a no-op, never a re-reject"
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "still held for the release sweep (which reads the clearance), not Rejected"
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
}

// ---------------------------------------------------------------------------
// Best-effort continuation: a per-constituent commit failure is warn+skip;
// the remaining constituents still cascade. (Direct call — the failure is
// injected on the FIRST post-subject commit.)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_commit_failure_warns_and_continues_with_remaining() {
    let (config, layer) = (hexhash('a'), hexhash('b'));
    let payload = image_manifest_body(&config, &[&layer]);
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![],
    );
    seed_held_artifact(&f, f.repository_id, &config);
    let layer_id = seed_held_artifact(&f, f.repository_id, &layer);

    // The first constituent's commit fails; the loop must continue.
    f.lifecycle
        .fail_next_commit(DomainError::Invariant("injected commit failure".into()));

    f.uc.cascade
        .cascade_clearance(
            f.repository_id,
            &f.content_hash,
            &payload,
            &sample_identity(),
            None,
            "cosign-key",
        )
        .await;

    let cascaded = cascaded_events(&f);
    assert_eq!(
        cascaded.len(),
        1,
        "the failed constituent is skipped; the next still cascades"
    );
    assert_eq!(cascaded[0].0, layer_id);
    assert_eq!(cascaded[0].1.backend, "cosign-key");
}

// ---------------------------------------------------------------------------
// Cascade liveness: a version conflict on the constituent append (its own
// ScanCompleted landing between the read and the append — scan and sign both
// land seconds after push) is retried ONCE with a fresh read; a second
// conflict falls back to warn+skip; a ProvenanceVerified that appeared
// between the reads makes the retry a no-op (idempotency re-check).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_version_conflict_retries_once_and_lands() {
    let (config, layer) = (hexhash('a'), hexhash('b'));
    let payload = image_manifest_body(&config, &[&layer]);
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![],
    );
    let config_id = seed_held_artifact(&f, f.repository_id, &config);
    let layer_id = seed_held_artifact(&f, f.repository_id, &layer);
    // A non-provenance event on the constituent's stream: not cleared
    // (the clearance read skips it), and the append races against a real
    // `Exact` position.
    f.events.set_stream(
        &StreamId::artifact(config_id),
        vec![persisted_ingested(config_id, &config)],
    );

    // The first constituent's first append loses a version race.
    f.lifecycle
        .fail_next_commit(DomainError::Conflict("stream moved".into()));

    f.uc.cascade
        .cascade_clearance(
            f.repository_id,
            &f.content_hash,
            &payload,
            &sample_identity(),
            None,
            "cosign-key",
        )
        .await;

    let cascaded = cascaded_events(&f);
    assert_eq!(
        cascaded.len(),
        2,
        "the conflicted append retries once with a fresh read and lands"
    );
    assert!(cascaded.iter().any(|(id, _)| *id == config_id));
    assert!(cascaded.iter().any(|(id, _)| *id == layer_id));
}

#[tokio::test]
async fn cascade_version_conflict_twice_warns_and_skips_remaining_still_cascade() {
    let (config, layer) = (hexhash('a'), hexhash('b'));
    let payload = image_manifest_body(&config, &[&layer]);
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![],
    );
    seed_held_artifact(&f, f.repository_id, &config);
    let layer_id = seed_held_artifact(&f, f.repository_id, &layer);

    // The first constituent conflicts on BOTH the append and the retry —
    // one retry only, then the existing warn+skip; the next constituent
    // still cascades.
    f.lifecycle
        .fail_next_commit(DomainError::Conflict("stream moved".into()));
    f.lifecycle
        .fail_next_commit(DomainError::Conflict("stream moved again".into()));

    f.uc.cascade
        .cascade_clearance(
            f.repository_id,
            &f.content_hash,
            &payload,
            &sample_identity(),
            None,
            "cosign-key",
        )
        .await;

    let cascaded = cascaded_events(&f);
    assert_eq!(
        cascaded.len(),
        1,
        "a second conflict is warn+skip — never a third attempt"
    );
    assert_eq!(cascaded[0].0, layer_id);
}

#[tokio::test]
async fn cascade_version_conflict_retry_observes_clearance_appeared_and_skips() {
    let (config, layer) = (hexhash('a'), hexhash('b'));
    let payload = image_manifest_body(&config, &[&layer]);
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![],
    );
    let config_id = seed_held_artifact(&f, f.repository_id, &config);
    // NO artifact row for `layer` — the only constituent in play is config.

    // The append conflicts, and the concurrent event that won the race WAS
    // a ProvenanceVerified (another cascade / its own verification): the
    // retry's fresh read observes it and skips — no duplicate append.
    f.lifecycle
        .fail_next_commit(DomainError::Conflict("stream moved".into()));
    f.events.set_stream_after_next_read(
        &StreamId::artifact(config_id),
        vec![persisted_verified(config_id, Some(hexhash('8')))],
    );

    f.uc.cascade
        .cascade_clearance(
            f.repository_id,
            &f.content_hash,
            &payload,
            &sample_identity(),
            None,
            "cosign-key",
        )
        .await;

    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "the retry re-checks idempotency — a clearance that appeared \
         between the reads takes no duplicate append"
    );
}

// ---------------------------------------------------------------------------
// Cascade re-drive on the already-cleared skip (ADR 0039 §11): a re-verify of
// a DIRECTLY cleared subject (cascaded_from: None — a re-sign's S3 enqueue,
// a duplicate verify) re-runs the idempotent cascade before skipping, healing
// a constituent whose cascaded append lost the version race. Gated: a
// CASCADED clearance never re-walks bytes (no CAS read); best-effort — a
// re-drive failure never changes the skip outcome.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn already_cleared_direct_subject_redrives_cascade_to_missed_constituents() {
    let (config, layer) = (hexhash('a'), hexhash('b'));
    let payload = image_manifest_body(&config, &[&layer]);
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
        &payload,
    );
    // The subject's stream carries a DIRECT clearance (its own earlier
    // verification); its constituents were missed (the original cascade
    // lost the race / crashed mid-loop) and are still held.
    f.events.set_stream(
        &StreamId::artifact(f.artifact_id),
        vec![persisted_verified(f.artifact_id, None)],
    );
    let config_id = seed_held_artifact(&f, f.repository_id, &config);
    let layer_id = seed_held_artifact(&f, f.repository_id, &layer);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::SkippedAlreadyCleared,
        "the re-drive rides the skip path — the outcome is unchanged"
    );
    assert!(
        port.last_inputs().is_none(),
        "no verifier re-runs on the skip path"
    );

    let cascaded = cascaded_events(&f);
    assert_eq!(
        cascaded.len(),
        2,
        "the previously-missed constituents are cleared by the re-drive"
    );
    for (hash, id) in [(&config, config_id), (&layer, layer_id)] {
        let (_, ev) = cascaded
            .iter()
            .find(|(aid, _)| *aid == id)
            .unwrap_or_else(|| panic!("constituent {hash} was not re-driven"));
        assert_eq!(&ev.content_hash, hash);
        assert_eq!(
            ev.cascaded_from.as_ref(),
            Some(&f.content_hash),
            "attribution: cleared via the signature over the ROOT digest"
        );
        assert_eq!(
            ev.signer,
            sample_identity(),
            "the signer is recovered from the STORED ProvenanceVerified"
        );
        assert_eq!(ev.backend, "cosign");
    }
}

#[tokio::test]
async fn already_cleared_cascaded_constituent_never_redrives_no_cas_read() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
    );
    // A CASCADED clearance (cascaded_from: Some) — the artifact is a
    // constituent, not a signed subject.
    f.events.set_stream(
        &StreamId::artifact(f.artifact_id),
        vec![persisted_verified(f.artifact_id, Some(hexhash('8')))],
    );

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(outcome, ProvenanceRunOutcome::SkippedAlreadyCleared);
    assert_eq!(
        f.storage.get_call_count(),
        0,
        "a cascaded clearance's skip-verify must not re-walk CAS bytes — \
         constituent bytes cannot cascade and a child index must not recurse"
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
}

#[tokio::test]
async fn already_cleared_redrive_cas_read_failure_keeps_skip_outcome() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
    );
    f.events.set_stream(
        &StreamId::artifact(f.artifact_id),
        vec![persisted_verified(f.artifact_id, None)],
    );
    // The subject's CAS bytes are unreadable — the re-drive is
    // best-effort and must not disturb the skip.
    f.storage.fail_get_persistent(f.content_hash.clone());

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::SkippedAlreadyCleared,
        "a re-drive CAS failure never changes the already-cleared outcome"
    );
    assert!(f.lifecycle.committed_transitions().is_empty());
}

// ---------------------------------------------------------------------------
// Defensive self-reference guard: a constituent digest equal to the subject
// hash is never re-appended to the subject's stream.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_skips_a_self_referencing_digest() {
    let selfhash = hexhash('a');
    // A manifest whose config AND layer both claim the subject's own hash
    // (impossible in real content — a self-referential digest — but the
    // guard must hold for any bytes).
    let payload = image_manifest_body(&selfhash, &[&selfhash]);
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![],
    );
    seed_held_artifact(&f, f.repository_id, &selfhash);

    f.uc.cascade
        .cascade_clearance(
            f.repository_id,
            &selfhash, // subject == the referenced digest
            &payload,
            &sample_identity(),
            None,
            "cosign",
        )
        .await;

    assert!(
        f.lifecycle.committed_transitions().is_empty(),
        "the subject's own hash is never cascaded onto itself"
    );
}

// ---------------------------------------------------------------------------
// Bounded: an index declaring more children than the domain cap
// (MAX_INDEX_CHILDREN) parses as an index but its child extraction is
// REJECTED — the cascade degrades to nothing and the subject's clearance
// stands (same warn-and-continue arm as unparseable bytes).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cascade_over_cap_index_cascades_nothing_subject_still_clears() {
    // 1025 children — one over the domain's MAX_INDEX_CHILDREN (1024).
    let children: Vec<serde_json::Value> = (0..1025)
        .map(|i| serde_json::json!({ "digest": format!("sha256:{i:064x}") }))
        .collect();
    let payload = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": hort_domain::oci::OCI_IMAGE_INDEX_MEDIA_TYPE,
        "manifests": children,
    }))
    .expect("index json");
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
        &payload,
    );
    seed_bundle(&f, b"valid-bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
        },
    );
    assert_eq!(
        f.lifecycle.committed_transitions().len(),
        1,
        "an over-cap index is refused by the parser — cascade to nothing, never truncation"
    );
    assert!(cascaded_events(&f).is_empty());
}

// ===========================================================================
// ADR 0039 D8 — signature material is cleared by the signature that verified
// its subject, END TO END through `verify_artifact` and then through the
// release sweep's own gate.
//
// Field evidence this reproduces: across the six production repositories
// running `provenance_mode: required`, not one signature payload was
// released — the Referrers API answered 200, the signature manifest
// answered 200, and its payload answered 503 with every byte present in
// CAS. The payload's own verify finds no bundle (nothing signs a
// signature), so under `Required` D1 held it and D4 held it indefinitely.
// ===========================================================================

/// A verifier that accepts a bundle only over ONE registered subject
/// digest — the shape that separates a real signature manifest from a
/// manifest merely *shaped* like one. Both are handed to this same port
/// with a bundle in hand; only the subject it actually holds a signature
/// for is accepted.
struct SubjectKeyedPort {
    accepts: ContentHash,
}

impl SubjectKeyedPort {
    fn accepting(accepts: ContentHash) -> Vec<Arc<dyn ProvenancePort>> {
        vec![Arc::new(Self { accepts }) as Arc<dyn ProvenancePort>]
    }
}

impl ProvenancePort for SubjectKeyedPort {
    fn name(&self) -> &str {
        "cosign"
    }
    fn applies_to(&self, format: &str) -> bool {
        format == "oci"
    }
    fn verify<'a>(
        &'a self,
        subject: &'a ProvenanceSubject<'a>,
        bundles: &'a [AttestationBundle],
        _policy: &'a ProvenanceRequirements<'a>,
    ) -> BoxFuture<'a, DomainResult<ProvenanceVerdict>> {
        let accepted = !bundles.is_empty() && subject.content_hash == &self.accepts;
        Box::pin(async move {
            Ok(if accepted {
                ProvenanceVerdict::verified(sample_identity(), None)
            } else {
                ProvenanceVerdict::no_attestation()
            })
        })
    }
    fn health_check(&self) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// The signed image's CAS bytes — a fixed constant so a test can compute
/// the subject digest its verifier must be keyed on BEFORE the fixture
/// (and therefore the port set) is built.
const SUBJECT_IMAGE_BYTES: &[u8] =
    br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}"#;

fn subject_image_hash() -> ContentHash {
    hex::encode(sha2::Sha256::digest(SUBJECT_IMAGE_BYTES))
        .parse()
        .expect("valid sha256")
}

/// Seed one held artifact with `hash` as its CAS identity, plus its bytes.
fn seed_held_blob(
    f: &Fixture,
    hash: &ContentHash,
    bytes: Vec<u8>,
    status: QuarantineStatus,
) -> Uuid {
    let mut artifact: Artifact = sample_artifact(status);
    artifact.repository_id = f.repository_id;
    artifact.sha256_checksum = hash.clone();
    let id = artifact.id;
    f.artifacts.insert(artifact);
    f.storage.insert_content(hash.clone(), bytes);
    id
}

/// What a seeded cosign-signature scene is made of, by CAS hash.
struct SignatureScene {
    /// The signature manifest itself (status `None`, never
    /// provenance-verified — ADR 0039 §8's narrow signature ingest, which
    /// is exactly why neither existing cascade end can reach its own
    /// constituents).
    manifest: ContentHash,
    /// The `{}` config blob row, held.
    config: ContentHash,
}

/// Seed a cosign signature scene around the FIXTURE ARTIFACT, which plays
/// the signature manifest's **payload layer** — the row production holds.
///
/// Deliberately NOT an `oci_subject` row on the fixture artifact: a
/// signature payload is nobody's subject, so its own bundle fetch finds
/// nothing and the folded verdict is `NoAttestation`. The only edges are
/// the `oci_config` / `oci_layer` membership claims the manifest PUT
/// commits.
async fn seed_signature_manifest_over(f: &Fixture, declares_subject: bool) -> SignatureScene {
    let subject = subject_image_hash();
    seed_held_blob(
        f,
        &subject,
        SUBJECT_IMAGE_BYTES.to_vec(),
        QuarantineStatus::Quarantined,
    );

    // The `{}` config blob — the second held row per signature, and the
    // row every cosign signature in the repository shares.
    let config_bytes = b"{}".to_vec();
    let config: ContentHash = hex::encode(sha2::Sha256::digest(&config_bytes))
        .parse()
        .expect("valid sha256");
    seed_held_blob(f, &config, config_bytes, QuarantineStatus::Quarantined);

    let mut body = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": format!("sha256:{config}"),
            "size": 2,
        },
        "layers": [{
            "mediaType": hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE,
            "digest": format!("sha256:{}", f.content_hash),
            "size": 512,
        }],
    });
    if declares_subject {
        body["subject"] = serde_json::json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{subject}"),
            "size": 528,
        });
    }
    let manifest_bytes = serde_json::to_vec(&body).expect("signature manifest json");
    let manifest: ContentHash = hex::encode(sha2::Sha256::digest(&manifest_bytes))
        .parse()
        .expect("valid sha256");
    let manifest_id = seed_held_blob(f, &manifest, manifest_bytes, QuarantineStatus::None);

    for (target, kind) in [
        (f.content_hash.clone(), "oci_layer"),
        (config.clone(), "oci_config"),
    ] {
        f.content_references
            .insert(ContentReference {
                source_artifact_id: manifest_id,
                target_content_hash: target,
                kind: kind.to_string(),
                metadata: serde_json::Value::Null,
                repository_id: f.repository_id,
                recorded_at: chrono::Utc::now(),
            })
            .await
            .expect("seed membership edge");
    }

    SignatureScene { manifest, config }
}

/// A `Required` fixture whose artifact carries `payload` as its CAS bytes
/// and whose single verifier accepts `accepts` as a subject, aged past a
/// closed one-second observation window (the measured production shape).
fn signature_material_fixture(payload: &[u8], accepts: ContentHash) -> Fixture {
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        SubjectKeyedPort::accepting(accepts),
        payload,
    );
    age_artifact_past_a_one_second_window(&f, 2);
    f
}

/// The `PersistedEvent` the run ACTUALLY committed, so the release gate is
/// asked about that event rather than a hand-built stand-in.
fn as_persisted(
    artifact_id: Uuid,
    event: hort_domain::events::ProvenanceVerified,
) -> PersistedEvent {
    PersistedEvent {
        event_id: Uuid::new_v4(),
        stream_id: StreamId::artifact(artifact_id),
        stream_position: 1,
        global_position: 1,
        event: DomainEvent::ProvenanceVerified(event),
        correlation_id: Uuid::new_v4(),
        causation_id: None,
        actor: cascade_system_actor(),
        event_version: 1,
        stored_at: chrono::Utc::now(),
    }
}

/// **The acceptance.** The signature payload layer of a manifest whose
/// bundle verifies its subject clears at verify time, and the artifact
/// then releases through the release sweep's own gate — on the scan axis
/// alone, with no change to `release_clearance.rs`.
#[tokio::test]
async fn a_signature_payload_clears_and_then_releases_through_the_sweep() {
    let f = signature_material_fixture(b"the-sigstore-bundle-json-blob", subject_image_hash());
    let scene = seed_signature_manifest_over(&f, true).await;

    // Before the rule fires: held, and the sweep refuses it. This is the
    // measured production state — every byte present, 503 to a pull.
    assert!(!timer_release_is_granted(&f, false).await);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::ClearedAsSignatureMaterial {
            unreadable_skipped: 0
        },
        "no hold was applied: the signature that verified the subject cleared \
         its own bytes",
    );

    // The clearance is legible: a real `ProvenanceVerified` naming the
    // signature manifest, not the subject and not the nominating edge.
    let cascaded = cascaded_events(&f);
    assert_eq!(cascaded.len(), 1);
    assert_eq!(cascaded[0].0, f.artifact_id);
    assert_eq!(cascaded[0].1.cascaded_from.as_ref(), Some(&scene.manifest));
    assert_eq!(cascaded[0].1.backend, "cosign");

    // THE REAL GATE, over the event the run actually committed.
    assert!(
        timer_release_is_granted_over(
            &f,
            vec![
                persisted_scan_completed(f.artifact_id, 0, 0),
                as_persisted(f.artifact_id, cascaded[0].1.clone()),
            ],
        )
        .await,
        "the cascaded clearance releases the payload through the single place \
         the provenance leg of the release gate is computed",
    );
}

/// The `{}` config blob clears on the same authority — the second of the
/// two rows every cosign signature leaves held, and the one shared by
/// every signature in the repository.
#[tokio::test]
async fn the_empty_config_blob_of_a_signature_manifest_clears_too() {
    // The fixture artifact IS the `{}` config blob; the manifest's config
    // descriptor names it and its layer is a separate bundle blob.
    let f = signature_material_fixture(b"{}", subject_image_hash());
    let subject = subject_image_hash();
    seed_held_blob(
        &f,
        &subject,
        SUBJECT_IMAGE_BYTES.to_vec(),
        QuarantineStatus::Quarantined,
    );
    let bundle_bytes = b"the-sigstore-bundle".to_vec();
    let bundle_hash: ContentHash = hex::encode(sha2::Sha256::digest(&bundle_bytes))
        .parse()
        .expect("valid sha256");
    f.storage.insert_content(bundle_hash.clone(), bundle_bytes);

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE,
        "subject": { "digest": format!("sha256:{subject}"), "size": 528 },
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": format!("sha256:{}", f.content_hash),
            "size": 2,
        },
        "layers": [{
            "mediaType": hort_domain::oci::SIGSTORE_BUNDLE_MEDIA_TYPE,
            "digest": format!("sha256:{bundle_hash}"),
            "size": 512,
        }],
    }))
    .expect("json");
    let manifest: ContentHash = hex::encode(sha2::Sha256::digest(&manifest_bytes))
        .parse()
        .expect("valid sha256");
    let manifest_id = seed_held_blob(&f, &manifest, manifest_bytes, QuarantineStatus::None);
    f.content_references
        .insert(ContentReference {
            source_artifact_id: manifest_id,
            target_content_hash: f.content_hash.clone(),
            kind: "oci_config".to_string(),
            metadata: serde_json::Value::Null,
            repository_id: f.repository_id,
            recorded_at: chrono::Utc::now(),
        })
        .await
        .expect("seed config edge");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::ClearedAsSignatureMaterial {
            unreadable_skipped: 0
        }
    );
    let cascaded = cascaded_events(&f);
    assert_eq!(cascaded.len(), 1);
    assert_eq!(cascaded[0].1.cascaded_from.as_ref(), Some(&manifest));
}

/// **The decoy — this rule's security proof, end to end.** A manifest that
/// passes §8's purity classifiers and declares a subject, naming the
/// artifact under verification as its "bundle" layer, but whose bundle
/// does not verify that subject. The artifact keeps exactly the hold it
/// would have had, and so does the `{}` config blob the decoy also names.
///
/// A blob has one artifact row and one quarantine status per hort
/// repository (`blobs/sha256:<hex>`, unique on `(repository_id, path)`,
/// no OCI name component), so a clearance resolved from the pusher's
/// declaration would serve this layer to every consumer of the
/// repository.
#[tokio::test]
async fn a_decoy_signature_manifest_leaves_its_named_layer_held() {
    // The verifier holds a signature for SOMETHING ELSE — the only honest
    // answer for a bundle that does not bind the declared subject.
    let f = signature_material_fixture(b"malware.tar.gz", hexhash('e'));
    let scene = seed_signature_manifest_over(&f, true).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
        "a manifest SHAPED like a signature clears nothing — the hold stands",
    );
    assert!(
        cascaded_events(&f).is_empty(),
        "nothing was cleared, so nothing can be served"
    );
    assert!(
        !timer_release_is_granted(&f, false).await,
        "and the sweep still refuses it"
    );
    let config_row = f
        .artifacts
        .find_by_repo_and_checksum(f.repository_id, &scene.config)
        .await
        .expect("lookup")
        .expect("the config row");
    assert_eq!(config_row.quarantine_status, QuarantineStatus::Quarantined);
}

/// The negative case: an ordinary image layer under `Required` with no
/// signature anywhere still holds. The D8 window must not widen the
/// `NoAttestation` × `Required` arm for artifacts nothing signed.
#[tokio::test]
async fn an_ordinary_layer_with_no_signature_anywhere_still_holds() {
    let f = build_constituent(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        SubjectKeyedPort::accepting(hexhash('e')),
    );
    age_artifact_past_a_one_second_window(&f, 2);

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSubject,
        },
    );
    assert!(cascaded_events(&f).is_empty());
    assert!(!timer_release_is_granted(&f, false).await);
}

/// A legacy cosign tag-scheme `.sig` declares no `subject` descriptor —
/// the binding lives in the `sha256-<hex>.sig` tag name, not in the bytes.
/// There is nothing in the manifest to verify against, so the hold stands:
/// fail-closed, and a stated limit of resolving the subject from bytes.
#[tokio::test]
async fn a_signature_manifest_declaring_no_subject_leaves_its_payload_held() {
    let f = signature_material_fixture(b"the-sigstore-bundle-json-blob", subject_image_hash());
    let _scene = seed_signature_manifest_over(&f, false).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
        },
    );
    assert!(cascaded_events(&f).is_empty());
}

/// `VerifyIfPresent` never reaches the D8 window: with no provenance gate
/// on a constituent there is nothing to clear, so the allowed-unsigned
/// no-op stands and no event is committed.
#[tokio::test]
async fn verify_if_present_does_not_resolve_signature_material() {
    let f = build_with_payload(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::VerifyIfPresent),
        vec![sample_pattern()],
        SubjectKeyedPort::accepting(subject_image_hash()),
        b"the-sigstore-bundle-json-blob",
    );
    let _scene = seed_signature_manifest_over(&f, true).await;

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
        },
    );
    assert!(cascaded_events(&f).is_empty());
}

/// The run outcome ticks its own metric value, once, labelled with the
/// verifier that accepted the signature manifest's bundle — so the
/// population this rule releases is countable and separable from both
/// `verified` and `held_pending_subject`.
#[test]
fn a_signature_material_clearance_ticks_its_own_metric() {
    let snap = crate::metrics::capture_metrics(|| {
        tokio::runtime::Runtime::new()
            .expect("runtime")
            .block_on(async {
                let f = signature_material_fixture(
                    b"the-sigstore-bundle-json-blob",
                    subject_image_hash(),
                );
                let _scene = seed_signature_manifest_over(&f, true).await;
                let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
                assert_eq!(
                    outcome,
                    ProvenanceRunOutcome::ClearedAsSignatureMaterial {
                        unreadable_skipped: 0
                    }
                );
            });
    });

    let ticks: Vec<String> = snap
        .into_vec()
        .into_iter()
        .map(|(key, _, _, _)| format!("{key:?}"))
        .filter(|k| k.contains("hort_provenance_verify_total"))
        .collect();
    assert_eq!(ticks.len(), 1, "exactly one verify tick: {ticks:?}");
    assert!(
        ticks[0].contains("cleared_signature_material") && ticks[0].contains("cosign"),
        "the tick names the new result value and the accepting backend: {ticks:?}",
    );
}

// ===========================================================================
// Required + a verdict that could not be reached (the verifier returns
// Indeterminate) → reason event, status stays `Quarantined`, reported under the
// third hold label.
//
// All three producers exist now: the keyless verifier answers
// `TrustRootUnusable` when the trust root holds no key for an entry's log
// (or cannot build a verifier at all), and the orchestration answers
// `AttestationFetchFailed` on fetch exhaustion and `VerifierUnavailable`
// on a verifier that returned no verdict. These tests pin the consumer
// side — that the verdict is a hold under `Required` and an allow under
// the permissive modes — independently of which producer reached it, and
// they loop over the whole vocabulary so a fourth reason has to be given
// a consumer-side answer rather than inheriting one silently.
// ===========================================================================

#[tokio::test]
async fn required_indeterminate_holds_under_its_own_label() {
    for reason in [
        IndeterminateReason::AttestationFetchFailed,
        IndeterminateReason::TrustRootUnusable,
        IndeterminateReason::VerifierUnavailable,
    ] {
        let port = Arc::new(MockProvenancePort::cosign_returning(
            ProvenanceVerdict::indeterminate(reason),
        ));
        let f = build(
            RepositoryFormat::Oci,
            Some(ProvenanceMode::Required),
            vec![sample_pattern()],
            vec![port.clone() as Arc<dyn ProvenancePort>],
        );
        seed_bundle(&f, b"bundle-we-could-not-check");

        let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        assert_eq!(
            outcome,
            ProvenanceRunOutcome::Applied {
                unreadable_skipped: 0,
                event_appended: true,
                verdict: ProvenanceVerdictSummary::HeldIndeterminate,
            },
            "{reason:?}: a check that could not run is a hold, under its own label — \
             not `held_pending_signature` (which would send an operator to their signer)"
        );

        let saved = f.artifacts.get(f.artifact_id).unwrap();
        assert_eq!(
            saved.quarantine_status,
            QuarantineStatus::Quarantined,
            "{reason:?}: held, never terminal — nothing about the artifact was established"
        );
        assert_eq!(saved.rejection_reason, None, "{reason:?}");
        assert_eq!(f.lifecycle.committed_transitions().len(), 1);
    }
}

/// **The counter-assertion.** `RekorNotFound` is not dead, and the
/// orchestration has not stopped honouring it — it has stopped *minting*
/// it. The variant's remaining producers are in the keyless verifier,
/// where it means what its rustdoc says: a present, readable inclusion
/// proof or checkpoint signature that did not verify offline. That is a
/// positive disproof about material the verifier could read, and it is
/// still terminal on arrival here.
///
/// Without this assertion the fetch-path change could be mistaken for
/// "fetch failures no longer reject" *and* "Rekor findings no longer
/// reject", which are not the same claim: the first is this unit, the
/// second would be a hole in the pipeline. The pair of assertions — no
/// fetch path mints it, a verifier's finding still lands it — is what
/// pins the line in the right place.
#[tokio::test]
async fn a_verifiers_rekor_not_found_is_still_terminal() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::RekorNotFound),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"a-bundle-whose-inclusion-proof-does-not-verify");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            unreadable_skipped: 0,
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::RekorNotFound),
        },
        "a readable proof that did not verify is a disproof and stays terminal",
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    let DomainEvent::ProvenanceRejected(ev) = &transitions[0].1.events[0].event else {
        panic!("expected ProvenanceRejected");
    };
    assert_eq!(ev.reason, ProvenanceRejectReason::RekorNotFound);
    assert!(
        !timer_release_is_granted(&f, false).await,
        "a terminally rejected artifact does not release",
    );
}

/// **The claim this file could not make while any orchestration path
/// still minted a rejection.** `apply_fetch_failure` stopped minting
/// `RekorNotFound` before `dispatch_and_fold` did, and while the second
/// one remained "the orchestration mints it nowhere" was simply false.
/// Both are gone, so it is true, and this pins it: **no**
/// orchestration-side failure produces a rejection of any kind, which
/// leaves the keyless verifier's offline inclusion check as the
/// variant's only producer in the workspace.
///
/// A counter-assertion rather than a grep, for two reasons. A grep over
/// `provenance_orchestration.rs` would say nothing about behaviour — it
/// would pass against a construction spelled through a helper, an alias
/// or a `From`, and it would fail against a doc comment that merely
/// *names* the variant (this file and that one both do, legitimately, in
/// the prose explaining why it is not minted). And the property worth
/// holding is not "the token is absent" but "no orchestration-side
/// failure reaches a terminal verdict", which only driving the paths can
/// state.
///
/// The two orchestration-minted verdicts are driven in every mode that
/// can reach them: the fetch family (`apply_fetch_failure` — one verdict
/// for bundle fetch, post-proxy re-read, upstream referrer fetch and the
/// CAS preimage read alike) and a verifier that returns `Err`
/// (`dispatch_and_fold`). `Off` is excluded because `verify_artifact`
/// resolves it to `SkippedOff` ahead of both, which
/// `off_mode_fetch_failure_never_runs_and_the_artifact_releases` pins
/// separately.
///
/// Non-vacuous by construction: the `RekorNotFound` a *verifier* states
/// still lands terminally in the same fixture (the assertion above, and
/// the tail of this one), so the absence proved here is about where the
/// reason is minted and not about the reason being inert.
#[tokio::test]
async fn the_orchestration_mints_no_reject_reason_at_all() {
    /// The orchestration-side failures that reach a verdict of the
    /// orchestration's own making, with the mode left to the caller.
    enum OrchestrationFailure {
        /// A content-reference pointing at a source artifact that does not
        /// exist — `apply_fetch_failure`, the whole family.
        FetchExhausted,
        /// An adapter that returns `Err` — `dispatch_and_fold`.
        VerifierErrored,
    }

    for mode in [ProvenanceMode::Required, ProvenanceMode::VerifyIfPresent] {
        for failure in [
            OrchestrationFailure::FetchExhausted,
            OrchestrationFailure::VerifierErrored,
        ] {
            // The erroring port is used for both rows: on the fetch row it
            // is never called, which is itself part of the claim.
            let port = Arc::new(MockProvenancePort::cosign_erroring());
            let f = build(
                RepositoryFormat::Oci,
                Some(mode),
                vec![sample_pattern()],
                vec![port.clone() as Arc<dyn ProvenancePort>],
            );
            match failure {
                OrchestrationFailure::FetchExhausted => {
                    seed_dangling_bundle_referrer(&f).await;
                }
                OrchestrationFailure::VerifierErrored => {
                    seed_bundle(&f, b"a-bundle-the-verifier-cannot-answer-about");
                }
            }

            let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
            let ProvenanceRunOutcome::Applied { verdict, .. } = outcome else {
                panic!("{mode:?}: expected an applied verdict, got {outcome:?}");
            };
            // The orchestration states no reject reason — not
            // `RekorNotFound`, and not some other one substituted for it.
            // A terminal verdict here would be terminality with no
            // disproof behind it, whatever reason it named.
            assert!(
                !matches!(verdict, ProvenanceVerdictSummary::Rejected(_)),
                "{mode:?}: an orchestration-side failure proved nothing about the \
                 artifact and must not reach a rejection: {verdict:?}",
            );
            assert_eq!(
                held_events(&f).len(),
                usize::from(mode == ProvenanceMode::Required),
                "only a required-mode hold records its reason",
            );
            assert_eq!(
                f.artifacts.get(f.artifact_id).unwrap().rejection_reason,
                None
            );
        }
    }

    // The counter-half, in this test's own fixture so the absence above
    // cannot be read as "the reason no longer lands": a verifier that
    // states `RekorNotFound` — a present, readable inclusion proof that
    // did not verify offline — is still terminal on arrival.
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::rejected(ProvenanceRejectReason::RekorNotFound),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"a-bundle-whose-inclusion-proof-does-not-verify");
    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert!(
        matches!(
            outcome,
            ProvenanceRunOutcome::Applied {
                verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::RekorNotFound),
                ..
            }
        ),
        "the variant is honoured, only no longer minted here: {outcome:?}",
    );
}

/// Under `VerifyIfPresent` the same verdict is not a hold: the domain
/// emits nothing either way, so the artifact runs its normal quarantine
/// window and releases — exactly what an unsigned artifact does in this
/// mode.
///
/// It reports **its own** non-held value, `allowed_indeterminate`, rather
/// than the allowed-unsigned `no_attestation` that the single non-held
/// empty-batch branch used to record for everything. A misprovisioned
/// trust root or an unreachable upstream reported as "allowed unsigned"
/// names the artifact's state where the truth is about ours, and sends an
/// operator to the publisher's signer. Every reason is driven, because
/// the reporting value is deliberately not split by them — the operator
/// answer is "we could not check" in each case, and the specific reason
/// rides the log line.
#[tokio::test]
async fn verify_if_present_indeterminate_allows_under_its_own_value() {
    for reason in [
        IndeterminateReason::AttestationFetchFailed,
        IndeterminateReason::TrustRootUnusable,
        IndeterminateReason::VerifierUnavailable,
    ] {
        let port = Arc::new(MockProvenancePort::cosign_returning(
            ProvenanceVerdict::indeterminate(reason),
        ));
        let f = build(
            RepositoryFormat::Oci,
            Some(ProvenanceMode::VerifyIfPresent),
            vec![sample_pattern()],
            vec![port.clone() as Arc<dyn ProvenancePort>],
        );
        seed_bundle(&f, b"bundle-we-could-not-check");

        let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        assert_eq!(
            outcome,
            ProvenanceRunOutcome::Applied {
                unreadable_skipped: 0,
                event_appended: false,
                verdict: ProvenanceVerdictSummary::AllowedIndeterminate,
            },
            "{reason:?}: not held, and not reported as an unsigned artifact either"
        );
        let saved = f.artifacts.get(f.artifact_id).unwrap();
        assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
        assert_eq!(saved.rejection_reason, None);
        assert!(f.lifecycle.committed_transitions().is_empty());
        assert!(
            timer_release_is_granted(&f, false).await,
            "{reason:?}: the artifact still releases on its normal window"
        );
    }
}

// ===========================================================================
// HoldReason — the three mappings the type deliberately keeps together.
// ===========================================================================

/// The log line, the metric label and the job's `result_summary` agree for
/// every hold, which is the whole reason the three mappings live on one
/// type. A new hold that reached only two of them would show up in a
/// dashboard and not in the forensic trail, or the reverse.
#[test]
fn every_hold_reason_maps_all_three_reportings() {
    let expected = [
        (
            HoldReason::PendingSignature,
            crate::metrics::ProvenanceVerifyResult::HeldPendingSignature,
            ProvenanceVerdictSummary::HeldPendingSignature,
            "pending signature",
        ),
        (
            HoldReason::PendingSubject,
            crate::metrics::ProvenanceVerifyResult::HeldPendingSubject,
            ProvenanceVerdictSummary::HeldPendingSubject,
            "pending subject",
        ),
        (
            HoldReason::Indeterminate,
            crate::metrics::ProvenanceVerifyResult::HeldIndeterminate,
            ProvenanceVerdictSummary::HeldIndeterminate,
            "could not be carried out",
        ),
    ];
    for (reason, metric, summary, phrase) in expected {
        assert_eq!(reason.metric_result(), metric, "{reason:?}");
        assert_eq!(reason.verdict_summary(), summary, "{reason:?}");
        let message = reason.log_message();
        assert!(
            message.contains(phrase),
            "{reason:?}: the log line must say what the operator is waiting for, got {message:?}"
        );
        // Every hold's log line says it is a hold, in those words.
        assert!(message.contains("held"), "{reason:?}: {message:?}");
    }
}

/// The empty-batch reading maps both reportings for every one of its
/// values, for the same reason `HoldReason` keeps three on one type: a
/// reading that reached the metric and not the job row (or the reverse)
/// would appear in a dashboard and not in the forensic trail.
///
/// The two allowed values deliberately carry **no** log line — see
/// `NoEventReport::log_message` — and that is asserted rather than left
/// implicit, because the firehose it avoids is the reason it is `None`.
#[test]
fn every_no_event_report_maps_its_reportings() {
    let expected = [
        (
            NoEventReport::Held(HoldReason::PendingSignature),
            crate::metrics::ProvenanceVerifyResult::HeldPendingSignature,
            ProvenanceVerdictSummary::HeldPendingSignature,
            true,
        ),
        (
            NoEventReport::Held(HoldReason::PendingSubject),
            crate::metrics::ProvenanceVerifyResult::HeldPendingSubject,
            ProvenanceVerdictSummary::HeldPendingSubject,
            true,
        ),
        (
            NoEventReport::Held(HoldReason::Indeterminate),
            crate::metrics::ProvenanceVerifyResult::HeldIndeterminate,
            ProvenanceVerdictSummary::HeldIndeterminate,
            true,
        ),
        (
            NoEventReport::AllowedUnsigned,
            crate::metrics::ProvenanceVerifyResult::NoAttestation,
            ProvenanceVerdictSummary::NoAttestation,
            false,
        ),
        (
            NoEventReport::AllowedIndeterminate,
            crate::metrics::ProvenanceVerifyResult::AllowedIndeterminate,
            ProvenanceVerdictSummary::AllowedIndeterminate,
            false,
        ),
    ];
    for (report, metric, summary, logs) in expected {
        assert_eq!(report.metric_result(), metric, "{report:?}");
        assert_eq!(report.verdict_summary(), summary, "{report:?}");
        assert_eq!(
            report.log_message().is_some(),
            logs,
            "{report:?}: only a hold is an operator audit signal; the allowed paths run \
             on every unsigned pull-through and must stay silent",
        );
    }
    // The two indeterminate readings must not collapse into one value: the
    // whole point of the non-held one is that it is distinguishable from
    // both the hold and the allowed-unsigned no-op.
    assert_ne!(
        NoEventReport::AllowedIndeterminate.metric_result(),
        NoEventReport::Held(HoldReason::Indeterminate).metric_result(),
    );
    assert_ne!(
        NoEventReport::AllowedIndeterminate.metric_result(),
        NoEventReport::AllowedUnsigned.metric_result(),
    );
    assert_ne!(
        NoEventReport::AllowedIndeterminate.verdict_summary(),
        NoEventReport::AllowedUnsigned.verdict_summary(),
    );
}

// ===========================================================================
// Unreadable material is not considered — and not unnoticed.
//
// A candidate a verifier could not read proves nothing about the artifact,
// so it contributes nothing to the verdict: not a rejection, not a hold,
// not evidence of any kind. The adapters do the skipping (and own the tests
// that the four keyless read gates and the keyed undecodable outcomes
// skip); what belongs here is the orchestration's half — that the fold
// carries the skip out of whichever verifier saw it, that the count
// survives a verdict from a *different* verifier winning the fold, and that
// the three reporting surfaces name it.
// ===========================================================================

/// **The headline attack.** A caller with write access to the referrer
/// surface attaches bytes declared as a keyless Sigstore bundle that cannot
/// be parsed. On a worker running both backends the keyless verifier skips
/// them and answers `NoAttestation` (carrying the skip); the keyed verifier
/// verifies the publisher's real signature. The fold must answer
/// `Verified`, the artifact must **not** be rejected, and the garbage must
/// still be reported.
///
/// This is the one case the whole unit exists for, so it asserts all three
/// halves: the verdict, the untouched artifact, and the surfaced skip.
#[tokio::test]
async fn a_valid_keyed_signature_survives_unreadable_keyless_garbage() {
    let keyless = Arc::new(MockProvenancePort::named_returning(
        "cosign",
        ProvenanceVerdict::no_attestation().with_unreadable_skipped(1),
    ));
    let keyed = Arc::new(MockProvenancePort::named_returning(
        "cosign-key",
        ProvenanceVerdict::verified(sample_identity(), None),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![
            keyless.clone() as Arc<dyn ProvenancePort>,
            keyed.clone() as Arc<dyn ProvenancePort>,
        ],
    );
    seed_bundle(&f, b"bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Verified,
            // The winning verdict came from the verifier that skipped
            // NOTHING, and the count still arrives: the fold sums it
            // rather than inheriting the winner's.
            unreadable_skipped: 1,
        },
        "unparseable bytes attached beside a real signature must not deny the artifact",
    );

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_ne!(
        saved.quarantine_status,
        QuarantineStatus::Rejected,
        "the artifact must NOT be rejected",
    );
    assert_eq!(saved.quarantine_status, QuarantineStatus::Quarantined);
    assert_eq!(saved.rejection_reason, None);

    // And the clearance was recorded, so the release gate reads `Cleared`.
    let transitions = f.lifecycle.committed_transitions();
    assert_eq!(transitions.len(), 1);
    assert!(matches!(
        &transitions[0].1.events[0].event,
        DomainEvent::ProvenanceVerified(_)
    ));
    // Both verifiers were asked.
    assert!(keyless.last_inputs().is_some());
    assert!(keyed.last_inputs().is_some());
}

/// Unreadable material **alone**, under `Required`, is the indefinite
/// unsigned hold: no rejection and no release. The verifier had nothing
/// readable to work from, so its answer is `NoAttestation`, which D1/D4
/// already define as a hold — no new state, no new branch.
#[tokio::test]
async fn required_unreadable_material_alone_holds_indefinitely() {
    let port = Arc::new(MockProvenancePort::cosign_returning(
        ProvenanceVerdict::no_attestation().with_unreadable_skipped(2),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![port.clone() as Arc<dyn ProvenancePort>],
    );
    seed_bundle(&f, b"two-candidates-worth-of-garbage");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            event_appended: true,
            verdict: ProvenanceVerdictSummary::HeldPendingSignature,
            unreadable_skipped: 2,
        },
        "nothing readable was found, so nothing was proved: a hold, not a rejection",
    );

    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(
        saved.quarantine_status,
        QuarantineStatus::Quarantined,
        "held — neither rejected nor released",
    );
    assert_eq!(saved.rejection_reason, None);
    assert_eq!(f.lifecycle.committed_transitions().len(), 1);
}

/// Under `VerifyIfPresent`, unreadable material alone behaves **exactly**
/// as an unsigned artifact does: the same outcome, the same reported
/// bucket, the same (absent) transition. Asserted by running both and
/// comparing, so the two cannot drift apart — the only permitted
/// difference is the skip count, which is a record rather than a decision.
#[tokio::test]
async fn verify_if_present_unreadable_material_behaves_exactly_as_unsigned() {
    async fn run_with(
        verdict: ProvenanceVerdict,
    ) -> (ProvenanceRunOutcome, QuarantineStatus, bool) {
        let port = Arc::new(MockProvenancePort::cosign_returning(verdict));
        let f = build(
            RepositoryFormat::Oci,
            Some(ProvenanceMode::VerifyIfPresent),
            vec![sample_pattern()],
            vec![port as Arc<dyn ProvenancePort>],
        );
        seed_bundle(&f, b"bundle");
        let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        let saved = f.artifacts.get(f.artifact_id).unwrap();
        (
            outcome,
            saved.quarantine_status,
            f.lifecycle.committed_transitions().is_empty(),
        )
    }

    let (unsigned, unsigned_status, unsigned_no_events) =
        run_with(ProvenanceVerdict::no_attestation()).await;
    let (unreadable, unreadable_status, unreadable_no_events) =
        run_with(ProvenanceVerdict::no_attestation().with_unreadable_skipped(1)).await;

    assert_eq!(unsigned_status, unreadable_status);
    assert!(unsigned_no_events && unreadable_no_events);
    assert_eq!(
        unsigned,
        ProvenanceRunOutcome::Applied {
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
            unreadable_skipped: 0,
        }
    );
    assert_eq!(
        unreadable,
        ProvenanceRunOutcome::Applied {
            event_appended: false,
            verdict: ProvenanceVerdictSummary::NoAttestation,
            // The ONLY difference between the two runs.
            unreadable_skipped: 1,
        },
        "under VerifyIfPresent, unreadable material is exactly as inert as no material",
    );
}

/// An unreadable sibling does not stop a *readable* finding from being
/// terminal. The keyless verifier skips garbage, the keyed verifier
/// reports a digest mismatch over material it read, and the artifact is
/// rejected — with the skip still recorded. The opposite of this unit
/// would be a skip that softened a real finding.
#[tokio::test]
async fn an_unreadable_candidate_does_not_soften_a_readable_rejection() {
    let keyless = Arc::new(MockProvenancePort::named_returning(
        "cosign",
        ProvenanceVerdict::no_attestation().with_unreadable_skipped(1),
    ));
    let keyed = Arc::new(MockProvenancePort::named_returning(
        "cosign-key",
        ProvenanceVerdict::rejected(ProvenanceRejectReason::DigestMismatch),
    ));
    let f = build(
        RepositoryFormat::Oci,
        Some(ProvenanceMode::Required),
        vec![sample_pattern()],
        vec![
            keyless as Arc<dyn ProvenancePort>,
            keyed as Arc<dyn ProvenancePort>,
        ],
    );
    seed_bundle(&f, b"bundle");

    let outcome = f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
    assert_eq!(
        outcome,
        ProvenanceRunOutcome::Applied {
            event_appended: true,
            verdict: ProvenanceVerdictSummary::Rejected(ProvenanceRejectReason::DigestMismatch),
            unreadable_skipped: 1,
        }
    );
    let saved = f.artifacts.get(f.artifact_id).unwrap();
    assert_eq!(saved.quarantine_status, QuarantineStatus::Rejected);
}

/// `fold_two_backend` **sums** the skip counts instead of inheriting the
/// winner's. The two verifiers partition the candidate set by shape, so
/// each one's count is a report on candidates the other never saw;
/// inheriting the winner's is exactly how the headline case above would
/// lose its record (the winner is the verifier that skipped nothing).
#[test]
fn fold_two_backend_sums_the_unreadable_counts() {
    let verified = || ProvenanceVerdict::verified(sample_identity(), None);
    let none = ProvenanceVerdict::no_attestation;

    // The winner skipped nothing; the loser skipped one. The count must
    // survive, and the backend attribution must not move.
    let (v, b) = fold_two_backend(
        (none().with_unreadable_skipped(1), "cosign".into()),
        (verified(), "cosign-key".into()),
    );
    assert!(matches!(v.outcome, ProvenanceOutcome::Verified { .. }));
    assert_eq!(v.unreadable_skipped, 1);
    assert_eq!(b, "cosign-key");

    // Order-independent.
    let (v, b) = fold_two_backend(
        (verified(), "cosign-key".into()),
        (none().with_unreadable_skipped(1), "cosign".into()),
    );
    assert!(matches!(v.outcome, ProvenanceOutcome::Verified { .. }));
    assert_eq!(v.unreadable_skipped, 1);
    assert_eq!(b, "cosign-key");

    // Both sides skipped → both are counted.
    let (v, _) = fold_two_backend(
        (none().with_unreadable_skipped(2), "cosign".into()),
        (
            ProvenanceVerdict::rejected(ProvenanceRejectReason::UntrustedIdentity)
                .with_unreadable_skipped(3),
            "cosign-key".into(),
        ),
    );
    assert!(matches!(v.outcome, ProvenanceOutcome::Rejected(_)));
    assert_eq!(v.unreadable_skipped, 5);

    // Saturating, not panicking, at the top of the range — a count is a
    // report, and a report must never be the thing that takes a worker
    // down.
    let (v, _) = fold_two_backend(
        (none().with_unreadable_skipped(u32::MAX), "cosign".into()),
        (none().with_unreadable_skipped(7), "cosign-key".into()),
    );
    assert_eq!(v.unreadable_skipped, u32::MAX);

    // A fold over three candidates accumulates all three (the running
    // intermediate carries the total).
    let step = fold_two_backend(
        (none().with_unreadable_skipped(1), "a".into()),
        (none().with_unreadable_skipped(1), "b".into()),
    );
    let (v, _) = fold_two_backend(step, (none().with_unreadable_skipped(1), "c".into()));
    assert_eq!(v.unreadable_skipped, 3);
}

/// `fold_two` itself is unchanged — the ladder decides the outcome and
/// nothing else. Pinned so a future edit that tries to rank verdicts by
/// how much they skipped has to change this test to do it.
#[test]
fn fold_two_ignores_the_unreadable_count_when_ranking() {
    let skipping_none = ProvenanceVerdict::no_attestation().with_unreadable_skipped(9);
    let clean_verified = ProvenanceVerdict::verified(sample_identity(), None);
    assert!(matches!(
        fold_two(skipping_none.clone(), clean_verified.clone()).outcome,
        ProvenanceOutcome::Verified { .. }
    ));
    assert!(matches!(
        fold_two(clean_verified, skipping_none).outcome,
        ProvenanceOutcome::Verified { .. }
    ));
}

/// The skip is reported on `hort_provenance_unreadable_skipped_total`,
/// labelled with the deciding backend, **incremented by the count** (not
/// once per run) — and it is emitted on a `Verified` fold, which is the
/// case where a `result`-value-shaped metric could not have carried it.
#[test]
fn metric_unreadable_skipped_fires_with_the_count_on_a_verified_fold() {
    let snap = capture_provenance_metrics(|| {
        Box::pin(async {
            let keyless = Arc::new(MockProvenancePort::named_returning(
                "cosign",
                ProvenanceVerdict::no_attestation().with_unreadable_skipped(3),
            ));
            let keyed = Arc::new(MockProvenancePort::named_returning(
                "cosign-key",
                ProvenanceVerdict::verified(sample_identity(), None),
            ));
            let f = build(
                RepositoryFormat::Oci,
                Some(ProvenanceMode::VerifyIfPresent),
                vec![sample_pattern()],
                vec![
                    keyless as Arc<dyn ProvenancePort>,
                    keyed as Arc<dyn ProvenancePort>,
                ],
            );
            seed_bundle(&f, b"bundle");
            f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        })
    });
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_unreadable_skipped_total",
            &[("backend", "cosign-key")],
        ),
        Some(3),
        "the counter must advance by the number of candidates skipped, labelled with the \
         backend that decided the folded verdict",
    );
    // The verdict's own counter is untouched by the skip: a skip is not a
    // verdict, and `verified` is still what happened here.
    assert_eq!(
        counter_with_labels(
            &snap,
            "hort_provenance_verify_total",
            &[("result", "verified")],
        ),
        Some(1),
    );
    assert!(
        snap.iter()
            .all(|(k, _)| k.key().name() != "hort_provenance_reject_total"),
        "a skip is not a rejection",
    );
}

/// Nothing skipped → no series at all, so an absent
/// `hort_provenance_unreadable_skipped_total` means "nothing was ever
/// skipped" rather than "nothing was ever verified".
#[test]
fn metric_unreadable_skipped_is_absent_when_nothing_was_skipped() {
    let snap = capture_provenance_metrics(|| {
        Box::pin(async {
            let port = Arc::new(MockProvenancePort::cosign_returning(
                ProvenanceVerdict::verified(sample_identity(), None),
            ));
            let f = build(
                RepositoryFormat::Oci,
                Some(ProvenanceMode::VerifyIfPresent),
                vec![sample_pattern()],
                vec![port as Arc<dyn ProvenancePort>],
            );
            seed_bundle(&f, b"bundle");
            f.uc.verify_artifact(f.artifact_id).await.expect("Ok");
        })
    });
    assert!(
        snap.iter()
            .all(|(k, _)| k.key().name() != "hort_provenance_unreadable_skipped_total"),
        "the ordinary path must emit no skip series",
    );
}
