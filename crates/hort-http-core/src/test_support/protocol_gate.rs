//! The two-world comparison behind every serving crate's protocol-gate
//! tests: a route answers for a repository of another registered protocol
//! exactly as it answers for a repository that does not exist.
//!
//! Each comparison builds two worlds that differ in one fact — in one, the
//! key [`PROBE_KEY`] names a repository of a format the route's protocol
//! does not speak; in the other, it names nothing — and sends the same
//! request from the same [`Caller`] to the same route in both. Any
//! difference in status, headers or body is something the route disclosed
//! about a repository it does not serve. Comparing against the missing
//! world, rather than asserting one status code, is what keeps the
//! comparison honest for a protocol whose missing-key answer depends on
//! the caller (OCI challenges an anonymous read with `401` and answers an
//! authenticated one `NAME_UNKNOWN` `404`).
//!
//! The crate under test owns its router and what it seeds into the
//! repository: the foreign repository has to hold what that route reads —
//! a released artifact at the path the route computes, a package name its
//! index lists — or the comparison could not tell a refusal from a miss.

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use chrono::Utc;
use tower::ServiceExt;
use uuid::Uuid;

use hort_app::rbac::RbacEvaluator;
use hort_app::use_cases::repository_access::{RbacAccess, RepositoryAccessUseCase};
use hort_app::use_cases::test_support::sample_repository;
use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::managed_by::ManagedBy;
use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
use hort_domain::entities::repository::{Repository, RepositoryFormat};

use crate::context::AppContext;
use crate::middleware::auth::test_support::{inject_optional_principal_some, inject_principal};
use crate::test_support::{build_mock_ctx, with_repository_access, MockPorts};

/// The repository key both worlds probe.
pub const PROBE_KEY: &str = "probe";

/// The claim the [`Caller::Granted`] principal carries and every grant in
/// a world names.
const PROBER_CLAIM: &str = "prober";

/// Who sends the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    /// No principal at all.
    Anonymous,
    /// An authenticated principal holding global `Read`, `Write` and
    /// `Delete` — so a refusal it receives is the route's, never RBAC's.
    Granted,
}

/// The repository [`PROBE_KEY`] names in a world.
#[derive(Clone, Debug)]
pub struct Probe {
    /// Its declared format.
    pub format: RepositoryFormat,
    /// Whether anonymous callers may read it.
    pub public: bool,
}

/// One world: a mock context with RBAC enabled and the prober granted
/// everything, plus the repository [`PROBE_KEY`] names in it, if any.
pub struct World {
    pub ctx: Arc<AppContext>,
    pub mocks: MockPorts,
    pub repo: Option<Repository>,
}

/// The principal [`Caller::Granted`] sends as.
#[must_use]
pub fn prober() -> CallerPrincipal {
    CallerPrincipal {
        user_id: Uuid::from_u128(0x5EED),
        external_id: "kc:prober".into(),
        username: "prober".into(),
        email: "prober@example.com".into(),
        claims: vec![PROBER_CLAIM.into()],
        token_kind: None,
        issued_at: Utc::now(),
        token_cap: None,
    }
}

fn global_grant(permission: Permission) -> PermissionGrant {
    PermissionGrant {
        id: Uuid::new_v4(),
        subject: GrantSubject::Claims(vec![PROBER_CLAIM.into()]),
        repository_id: None,
        permission,
        created_at: Utc::now(),
        managed_by: ManagedBy::Local,
        managed_by_digest: None,
    }
}

/// Build a world in which [`PROBE_KEY`] names `probe`'s repository, or
/// nothing when `probe` is `None`.
#[must_use]
pub fn world(probe: Option<Probe>) -> World {
    let handle = metrics_exporter_prometheus::PrometheusBuilder::new()
        .build_recorder()
        .handle();
    let (base, mocks) = build_mock_ctx(handle);
    let repo = probe.map(|probe| {
        let mut repo = sample_repository();
        repo.key = PROBE_KEY.into();
        repo.format = probe.format;
        repo.is_public = probe.public;
        mocks.repositories.insert(repo.clone());
        repo
    });
    let grants = [Permission::Read, Permission::Write, Permission::Delete]
        .into_iter()
        .map(global_grant)
        .collect();
    let access = Arc::new(RepositoryAccessUseCase::new(
        mocks.repositories.clone(),
        RbacAccess::Enabled(Arc::new(arc_swap::ArcSwap::from_pointee(
            RbacEvaluator::new(grants),
        ))),
        true,
    ));
    World {
        ctx: with_repository_access(&base, access),
        mocks,
        repo,
    }
}

/// What a caller can observe of a response: status, every header, body.
#[derive(Debug, PartialEq, Eq)]
pub struct Observed {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Send `req` from `caller` through `router` and record the answer.
///
/// A granted caller is injected the way each route reads it: the optional
/// slot a `GET`/`HEAD` reads and the required slot a write's extractor
/// reads.
pub async fn observe(router: Router, mut req: Request<Body>, caller: Caller) -> Observed {
    if caller == Caller::Granted {
        if req.method() == Method::GET || req.method() == Method::HEAD {
            inject_optional_principal_some(&mut req, prober());
        }
        inject_principal(&mut req, prober());
    }
    let resp = router.oneshot(req).await.expect("router is infallible");
    let status = resp.status();
    let headers = sorted_headers(resp.headers());
    let body = to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("bounded test body");
    Observed {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

/// Send `req()` from `caller` to the router `route` builds in the world
/// `own` (a repository of a format the route's protocol speaks, prepared
/// by `seed`) and return the answer.
///
/// The positive control for every comparison: a seed the route cannot
/// reach makes the wrong-protocol world answer like the missing one for
/// the wrong reason, so each test first shows its seed is a hit where the
/// protocol does serve the repository.
pub async fn observe_own(
    own: Probe,
    caller: Caller,
    seed: impl Fn(&World),
    route: impl Fn(Arc<AppContext>) -> Router,
    req: impl Fn() -> Request<Body>,
) -> Observed {
    let own_world = world(Some(own));
    seed(&own_world);
    observe(route(own_world.ctx.clone()), req(), caller).await
}

/// Every header of a response as sorted `(name, value)` pairs — the form
/// two responses are compared in.
#[must_use]
pub fn sorted_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("<binary>").to_string()))
        .collect();
    pairs.sort();
    pairs
}

/// The observation a wrong-protocol world produced, beside the one the
/// missing world produced for the same request.
pub struct Comparison {
    pub wrong: Observed,
    pub missing: Observed,
    /// The wrong-protocol world, for the caller's "nothing committed,
    /// nothing stored" assertions.
    pub wrong_world: World,
}

/// Send `req()` from `caller` to the router `route` builds in the world
/// `wrong` (prepared by `seed` with what the route reads) and in the
/// missing world, and require the two answers to be identical and the
/// wrong-protocol world to be left untouched.
///
/// `label` names the route and case in the failure message.
pub async fn assert_indistinguishable(
    label: &str,
    wrong: Probe,
    caller: Caller,
    seed: impl Fn(&World),
    route: impl Fn(Arc<AppContext>) -> Router,
    req: impl Fn() -> Request<Body>,
) -> Comparison {
    let format = wrong.format.to_string();
    let wrong_world = world(Some(wrong));
    seed(&wrong_world);
    let missing_world = world(None);
    let wrong = observe(route(wrong_world.ctx.clone()), req(), caller).await;
    let missing = observe(route(missing_world.ctx.clone()), req(), caller).await;
    assert_eq!(
        wrong, missing,
        "{label} [{caller:?}, a `{format}` repository] answered differently from a missing \
         repository"
    );
    assert_eq!(
        wrong_world.mocks.lifecycle.committed_transitions().len(),
        0,
        "{label} [{caller:?}, a `{format}` repository] committed a row"
    );
    assert_eq!(
        wrong_world.mocks.storage.put_call_count(),
        0,
        "{label} [{caller:?}, a `{format}` repository] stored bytes"
    );
    Comparison {
        wrong,
        missing,
        wrong_world,
    }
}

/// Every case a route's answer can turn on, compared: each of `callers`,
/// against a public and a private repository of each `foreign` format, with
/// and without what the route reads (`seed`). Each answer must equal the
/// missing world's and must not name the repository's format. Returns the
/// number of comparisons made.
///
/// The positive control runs first when [`Caller::Granted`] is among
/// `callers`: in a private repository of the route's own format `own`,
/// seeded, the granted caller's answer must differ from the missing
/// world's — so the request reaches a repository the protocol serves, and
/// an equal answer below is the gate's and not a request that never
/// resolved anything. An anonymous caller is not a control: a write
/// refuses it before resolving, and a private read answers it as missing
/// by design.
pub async fn assert_route_indistinguishable(
    label: &str,
    own: RepositoryFormat,
    foreign: &[RepositoryFormat],
    callers: &[Caller],
    seed: &dyn Fn(&World),
    route: &dyn Fn(Arc<AppContext>) -> Router,
    req: &dyn Fn() -> Request<Body>,
) -> usize {
    if callers.contains(&Caller::Granted) {
        let own_probe = Probe {
            format: own,
            public: false,
        };
        let reached = observe_own(own_probe, Caller::Granted, seed, route, req).await;
        let missing = observe(route(world(None).ctx), req(), Caller::Granted).await;
        assert_ne!(
            reached, missing,
            "{label}: the control answered as a missing repository, so this request never \
             reaches a repository and the comparison below would prove nothing"
        );
    }

    let unseeded = |_: &World| {};
    let mut compared = 0;
    for &caller in callers {
        for public in [true, false] {
            for seeded in [true, false] {
                for format in foreign {
                    let probe = Probe {
                        format: format.clone(),
                        public,
                    };
                    let seen = if seeded {
                        assert_indistinguishable(label, probe, caller, seed, route, req).await
                    } else {
                        assert_indistinguishable(label, probe, caller, unseeded, route, req).await
                    };
                    let key = format.to_string();
                    let exposed = seen.wrong.body.contains(&key)
                        || seen.wrong.headers.iter().any(|(_, v)| v.contains(&key));
                    assert!(
                        !exposed,
                        "{label} [{caller:?}, public={public}, seeded={seeded}] names the \
                         repository's format `{key}`: {:?}",
                        seen.wrong
                    );
                    compared += 1;
                }
            }
        }
    }
    compared
}
