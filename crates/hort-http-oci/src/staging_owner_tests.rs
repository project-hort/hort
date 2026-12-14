//! The owner is tested against what the upload handlers actually write:
//! sessions are opened, written, cancelled and finalized through
//! `upload_session`, never seeded under a key the test spells itself.
//! A change that moves the handlers' key, store or staging owner without
//! moving the owner's answer turns these red.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncRead;
use uuid::Uuid;

use hort_app::use_cases::staging_sweep::StagingSweepUseCase;
use hort_app::use_cases::test_support::sample_repository;
use hort_domain::entities::repository::{Repository, RepositoryFormat};
use hort_domain::error::{DomainError, DomainResult};
use hort_domain::events::ApiActor;
use hort_domain::ports::ephemeral_store::EphemeralStore;
use hort_domain::ports::jobs_repository::InProcessRunOutcome;
use hort_domain::ports::stateful_upload_staging::{SessionLiveness, StagingOwnerLiveness};
use hort_domain::ports::BoxFuture;
use hort_domain::types::ContentHash;
use hort_http_core::context::AppContext;
use hort_http_core::test_support::{build_mock_ctx, MockPorts};
use metrics_exporter_prometheus::PrometheusBuilder;

use super::{OciStagingOwner, OCI_STAGING_OWNER};
use crate::upload_session::{
    self, session_key, ContentRange, InitiateResult, OCI_SESSION_MAX_AGE_SECS,
};

const MAX_AGE: Duration = Duration::from_secs(OCI_SESSION_MAX_AGE_SECS);
const NAME: &str = "library/nginx";
const MAX_BYTES: u64 = 10 * 1024 * 1024;

fn run<F: std::future::Future<Output = T>, T>(f: F) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

struct Harness {
    ctx: Arc<AppContext>,
    mocks: MockPorts,
    repo: Repository,
    repo_id: Uuid,
    actor: ApiActor,
}

impl Harness {
    fn new() -> Self {
        let handle = PrometheusBuilder::new().build_recorder().handle();
        let (ctx, mocks) = build_mock_ctx(handle);
        let mut repo = sample_repository();
        repo.format = RepositoryFormat::Oci;
        repo.key = "myrepo".into();
        let repo_id = repo.id;
        mocks.repositories.insert(repo.clone());
        Self {
            ctx,
            mocks,
            repo,
            repo_id,
            actor: ApiActor {
                user_id: Uuid::new_v4(),
            },
        }
    }

    /// The owner exactly as the composition root builds it: over the
    /// store the context hands the upload handlers.
    fn owner(&self) -> OciStagingOwner {
        OciStagingOwner::new(Arc::clone(&self.ctx.ephemeral_durable), MAX_AGE)
    }

    /// Open a session and stage `payload` into it through the handlers.
    async fn open_and_write(&self, payload: &[u8]) -> Uuid {
        let sid = match upload_session::initiate(
            &self.ctx,
            self.repo_id,
            NAME,
            self.actor.clone(),
            32,
            MAX_AGE,
        )
        .await
        .unwrap()
        {
            InitiateResult::Created(o) => o.session_id,
            other => panic!("expected a created session, got {other:?}"),
        };
        let body: Box<dyn AsyncRead + Send + Unpin> =
            Box::new(std::io::Cursor::new(payload.to_vec()));
        upload_session::append_chunk(
            &self.ctx,
            sid,
            Some(ContentRange {
                start: 0,
                end: payload.len() as u64 - 1,
            }),
            body,
            payload.len() as u64,
            MAX_BYTES,
            self.repo_id,
            MAX_AGE,
            self.actor.clone(),
            NAME,
        )
        .await
        .unwrap();
        sid
    }
}

fn sha256(content: &[u8]) -> ContentHash {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(content)).parse().unwrap()
}

#[test]
fn the_handlers_stage_under_the_owner_that_answers_for_them() {
    run(async {
        let h = Harness::new();
        let sid = h.open_and_write(b"layer").await;

        assert_eq!(
            h.mocks.stateful_upload_staging.owners_of(sid),
            vec![h.owner().owner()],
            "the handlers' staging writes must name the owner the liveness answers for"
        );
        assert_eq!(OCI_STAGING_OWNER.as_str(), "oci");
        assert_eq!(h.owner().session_lifetime(), MAX_AGE);
    });
}

#[test]
fn an_open_session_is_live_and_a_cancelled_or_finalized_one_is_ended() {
    run(async {
        let h = Harness::new();
        let owner = h.owner();

        let cancelled = h.open_and_write(b"a").await;
        let finalized = h.open_and_write(b"b").await;
        assert_eq!(
            owner.session_liveness(cancelled).await.unwrap(),
            SessionLiveness::Live
        );
        assert_eq!(
            owner.session_liveness(finalized).await.unwrap(),
            SessionLiveness::Live
        );

        upload_session::cancel(&h.ctx, cancelled, h.repo_id, MAX_AGE, h.actor.clone(), NAME)
            .await
            .unwrap();
        upload_session::finalize(
            &h.ctx,
            finalized,
            sha256(b"b"),
            None,
            h.actor.clone(),
            &h.repo,
            NAME,
            MAX_BYTES,
            MAX_AGE,
        )
        .await
        .unwrap();

        assert_eq!(
            owner.session_liveness(cancelled).await.unwrap(),
            SessionLiveness::Ended
        );
        assert_eq!(
            owner.session_liveness(finalized).await.unwrap(),
            SessionLiveness::Ended
        );
        assert_eq!(
            owner.session_liveness(Uuid::new_v4()).await.unwrap(),
            SessionLiveness::Ended,
            "a session nobody opened is not live"
        );
    });
}

/// What the owner reads, distorted: with no store behind it every read
/// fails; with one, every record that exists reads back as bytes no
/// build can decode. The owner only reads, so the write side is never
/// reached.
struct DistortedReads {
    inner: Option<Arc<dyn EphemeralStore>>,
}

impl EphemeralStore for DistortedReads {
    fn get(&self, key: &str) -> BoxFuture<'_, DomainResult<Option<Bytes>>> {
        let key = key.to_owned();
        Box::pin(async move {
            let Some(inner) = &self.inner else {
                return Err(DomainError::Invariant("store down".into()));
            };
            Ok(inner
                .get(&key)
                .await?
                .map(|_| Bytes::from_static(b"\xff\xff")))
        })
    }
    fn put(&self, _key: &str, _value: Bytes, _ttl: Duration) -> BoxFuture<'_, DomainResult<()>> {
        unreachable!("the owner only reads")
    }
    fn put_if_absent(
        &self,
        _key: &str,
        _value: Bytes,
        _ttl: Duration,
    ) -> BoxFuture<'_, DomainResult<bool>> {
        unreachable!("the owner only reads")
    }
    fn compare_and_swap(
        &self,
        _key: &str,
        _expected_version: u64,
        _value: Bytes,
        _ttl: Duration,
    ) -> BoxFuture<'_, DomainResult<Option<u64>>> {
        unreachable!("the owner only reads")
    }
    fn delete(&self, _key: &str) -> BoxFuture<'_, DomainResult<()>> {
        unreachable!("the owner only reads")
    }
    fn extend_ttl(&self, _key: &str, _ttl: Duration) -> BoxFuture<'_, DomainResult<()>> {
        unreachable!("the owner only reads")
    }
}

/// A record this build cannot decode has not expired, so its session
/// is not known to have ended. The record is the one the handlers wrote;
/// only the owner's view of its bytes is distorted.
#[test]
fn an_undecodable_record_is_live() {
    run(async {
        let h = Harness::new();
        let sid = h.open_and_write(b"x").await;
        let owner = OciStagingOwner::new(
            Arc::new(DistortedReads {
                inner: Some(Arc::clone(&h.ctx.ephemeral_durable)),
            }),
            MAX_AGE,
        );
        assert_eq!(
            owner.session_liveness(sid).await.unwrap(),
            SessionLiveness::Live
        );
        assert_eq!(
            owner.session_liveness(Uuid::new_v4()).await.unwrap(),
            SessionLiveness::Ended
        );
    });
}

#[test]
fn a_store_failure_is_an_error_not_an_ended_session() {
    run(async {
        let owner = OciStagingOwner::new(Arc::new(DistortedReads { inner: None }), MAX_AGE);
        let err = owner
            .session_liveness(Uuid::new_v4())
            .await
            .expect_err("a failed read cannot answer");
        assert!(matches!(err, DomainError::Invariant(_)), "{err:?}");
    });
}

/// End to end, sweep and owner together: of two sessions whose staged
/// bytes are both past the window, the one whose record still exists
/// keeps its bytes and the one whose record expired loses them.
#[test]
fn the_sweep_keeps_a_live_sessions_bytes_and_reclaims_an_ended_ones() {
    run(async {
        let h = Harness::new();
        let live = h.open_and_write(b"live").await;
        let expired = h.open_and_write(b"gone").await;
        // The record's TTL lapsing, leaving staging behind: the crash
        // window between dropping the record and dropping the bytes.
        h.ctx
            .ephemeral_durable
            .delete(&session_key("oci", expired))
            .await
            .unwrap();

        // Both sessions' bytes are now well past the window.
        h.mocks
            .stateful_upload_staging
            .backdate_all(chrono::Duration::from_std(MAX_AGE * 2).unwrap());
        let sweep = StagingSweepUseCase::new(
            Arc::clone(&h.mocks.stateful_upload_staging) as _,
            vec![Arc::new(h.owner())],
            None,
        )
        .unwrap();
        assert_eq!(sweep.window(), MAX_AGE);

        let InProcessRunOutcome::Completed { result_summary } = sweep.sweep_once().await else {
            panic!("the sweep must complete");
        };
        assert_eq!(result_summary["live_count"], 1, "{result_summary}");
        assert_eq!(result_summary["orphan_count"], 1, "{result_summary}");
        assert_eq!(result_summary["unknown_owner_count"], 0, "{result_summary}");

        assert_eq!(
            h.mocks.stateful_upload_staging.bytes_for(live).as_deref(),
            Some(&b"live"[..]),
            "a live session's bytes must survive the sweep"
        );
        assert!(h.mocks.stateful_upload_staging.bytes_for(expired).is_none());

        // The live session still finalizes from the bytes the sweep left.
        upload_session::finalize(
            &h.ctx,
            live,
            sha256(b"live"),
            None,
            h.actor.clone(),
            &h.repo,
            NAME,
            MAX_BYTES,
            MAX_AGE,
        )
        .await
        .unwrap();
    });
}
