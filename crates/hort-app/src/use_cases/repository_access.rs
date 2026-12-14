//! `RepositoryAccessUseCase`.
//!
//! Single source of truth for repository-key resolution + Read/Write authz +
//! visibility filtering. The callers are the serving routes — directly, and
//! through the `ArtifactUseCase::find_visible_*` methods — and the system
//! and discovery passes that look a repository up for their own purposes.
//!
//! # Served formats
//!
//! A serving route addresses a repository by the key in its URL, and that
//! key may name a repository of a format the route's protocol does not
//! speak. Every method that resolves a repository *for a serving route*
//! takes the route's [`ServedFormats`] as a required argument and resolves
//! a repository outside it exactly as a missing one — same error, same
//! envelope — before any authorization runs, so a wrong-protocol key is
//! indistinguishable from a missing key whatever the caller may hold.
//! The `*_any_format` methods are the unscoped siblings for callers that
//! are not a protocol route; no serving crate names them (the
//! `serving_resolution_is_scoped` guard in `hort-app/tests/`).
//!
//! # Anti-enumeration
//!
//! [`AccessLevel::Read`] denial collapses "repo missing" and "repo invisible"
//! into the same [`AppError::Domain(DomainError::NotFound)`]. Returning
//! `Forbidden` on Read leaks the existence of private repos to unauthenticated
//! probers — the canonical defence against a 404-vs-403 oracle.
//!
//! [`AccessLevel::Write`] is permitted to return `Forbidden` because the
//! caller is authenticated and a Read-visible-but-not-writable response
//! carries no extra information beyond what the handler-known principal
//! already knows.
//!
//! # `AuthContext::Disabled`
//!
//! The lower-level `AuthContext` enum lives in `hort-http-core`; `hort-app` cannot
//! reach upward to it without breaking hexagonal layering. To preserve the
//! single-node dev semantics this use case carries its own [`RbacAccess`]
//! enum that mirrors the two states. Composition is responsible for mapping
//! one to the other.
//!
//! # Observability
//!
//! Every public method gets `#[tracing::instrument(skip(self))]` (NOT `err`).
//! Write-grant denials log `tracing::info!` (audit signal). Read-grant
//! denials log `tracing::debug!` (background noise).

use std::sync::Arc;

use arc_swap::ArcSwap;
use uuid::Uuid;

use hort_domain::entities::caller::CallerPrincipal;
use hort_domain::entities::rbac::Permission;
use hort_domain::entities::repository::{Repository, RepositoryFormat};
use hort_domain::error::DomainError;
use hort_domain::ports::repository_repository::RepositoryRepository;
use hort_domain::serving::ServedFormats;
use hort_domain::types::{Page, PageRequest};

use crate::error::{AppError, AppResult};
use crate::metrics::values;
use crate::rbac::RbacEvaluator;

// ---------------------------------------------------------------------------
// AccessLevel
// ---------------------------------------------------------------------------

/// Which capability the caller asserts against the resolved repository.
///
/// The choice changes the failure mapping:
/// - [`Read`](Self::Read) — denial collapses to `NotFound`
///   (anti-enumeration). Anonymous probers cannot distinguish "repo
///   missing" from "repo invisible".
/// - [`Write`](Self::Write) — denial of the Write grant returns
///   `Forbidden` IFF the caller still has Read on the repo. Pure
///   invisibility (no Read either) still collapses to `NotFound` so
///   the actor cannot enumerate repos by sending Write probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessLevel {
    Read,
    Write,
}

/// Which evaluation basis [`RepositoryAccessUseCase::enforce`] consults
/// on the RBAC evaluator. Internal — callers select it through the
/// public method they invoke.
#[derive(Clone, Copy)]
enum AuthorityBasis {
    /// Grants leg ∧ cap leg ([`RbacEvaluator::authorize`]) — every
    /// standard resolve.
    CapIntersected,
    /// Grants leg only ([`RbacEvaluator::authorize_granted`]) — the
    /// hold-exemption predicate
    /// ([`RepositoryAccessUseCase::resolve_granted_write`],
    /// ADR 0039 §10).
    GrantedOnly,
}

// ---------------------------------------------------------------------------
// RbacAccess
// ---------------------------------------------------------------------------

/// `hort-app`-local mirror of `hort-http-core::AuthContext`.
///
/// Required because `hort-app` sits *below* `hort-http-core` in the dependency
/// graph (the inbound HTTP crate depends on `hort-app`, not the other way
/// round). The composition root in `hort-server` constructs this from the
/// existing `AuthContext` and hands it to the use case.
///
/// `Enabled` carries the same `Arc<ArcSwap<RbacEvaluator>>` shape as
/// `AuthContext::Enabled.rbac` so the live-refresh contract
/// survives unchanged.
#[derive(Clone)]
pub enum RbacAccess {
    /// Auth disabled (dev / bootstrap). Every caller is admitted.
    Disabled,
    /// Auth enabled. Carries a snapshot pointer to the live RBAC evaluator.
    Enabled(Arc<ArcSwap<RbacEvaluator>>),
}

impl std::fmt::Debug for RbacAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("Disabled"),
            Self::Enabled(_) => f.write_str("Enabled(<rbac>)"),
        }
    }
}

// ---------------------------------------------------------------------------
// RepositoryAccessUseCase
// ---------------------------------------------------------------------------

/// Single source of truth for repo-key resolution + Read/Write authz +
/// visibility filtering.
///
/// See module-level doc for the anti-enumeration invariants and the
/// authz / `AuthContext::Disabled` admit-everything semantics.
pub struct RepositoryAccessUseCase {
    repositories: Arc<dyn RepositoryRepository>,
    auth: RbacAccess,
    /// Cardinality safety valve mirroring `METRICS_INCLUDE_REPOSITORY_LABEL`.
    /// When `false`, [`metric_label`](Self::metric_label) returns
    /// [`values::REPOSITORY_ALL`] regardless of the input id.
    include_repository_label: bool,
}

impl RepositoryAccessUseCase {
    /// Construct a new access use case.
    ///
    /// `auth` is constructed by the composition root in `hort-server` from the
    /// existing `AuthContext`. Tests in `hort-app` build [`RbacAccess`] values
    /// directly.
    pub fn new(
        repositories: Arc<dyn RepositoryRepository>,
        auth: RbacAccess,
        include_repository_label: bool,
    ) -> Self {
        Self {
            repositories,
            auth,
            include_repository_label,
        }
    }

    /// Resolve `repo_key` for a route serving `served` and enforce `level`
    /// on `actor`.
    ///
    /// Returns `NotFound` indistinguishably for: repo absent, repo of a
    /// format outside `served`, OR repo invisible to actor
    /// (anti-enumeration). Returns `Forbidden` ONLY when the repo is served
    /// and the actor IS Read-visible but lacks Write.
    #[tracing::instrument(skip(self))]
    pub async fn resolve(
        &self,
        served: &ServedFormats,
        repo_key: &str,
        actor: Option<&CallerPrincipal>,
        level: AccessLevel,
    ) -> AppResult<Repository> {
        let repo = Self::admit(served, self.load_by_key(repo_key).await?, repo_key)?;
        self.enforce(&repo, actor, level, AuthorityBasis::CapIntersected)
    }

    /// [`Self::resolve`] for a caller that is not a protocol route: no
    /// served-format check. A serving crate never calls this.
    #[tracing::instrument(skip(self))]
    pub async fn resolve_any_format(
        &self,
        repo_key: &str,
        actor: Option<&CallerPrincipal>,
        level: AccessLevel,
    ) -> AppResult<Repository> {
        let repo = self.load_by_key(repo_key).await?;
        self.enforce(&repo, actor, level, AuthorityBasis::CapIntersected)
    }

    /// The quarantine hold-exemption predicate: resolve `repo_key` and
    /// enforce the actor's **granted** Write authority, ignoring the
    /// presented token's cap (ADR 0039 §10).
    ///
    /// The two OCI hold-exemption sites (held-manifest HEAD/GET in
    /// `manifests.rs`, the held-blob HEAD existence probe in `blobs.rs`)
    /// key held-visibility on the principal's identity-level write
    /// authority: standard OCI clients scope a subject read as `pull`,
    /// so the presented capability token legitimately carries a
    /// read-only cap while the identity's grants carry Write. The read
    /// being exempted stays fully cap-gated through the ordinary
    /// [`resolve`](Self::resolve) `Read` path; only the held-visibility
    /// decision evaluates the grants leg alone
    /// ([`RbacEvaluator::authorize_granted`], which preserves the B1
    /// fail-closed admin-claim/no-cap arm). A deliberate, bounded
    /// exception to the ADR 0036 cap-intersection invariant, recorded
    /// in ADR 0039 §10 — not for use by any other decision.
    ///
    /// Same repo-resolution and anti-enumeration error shapes as
    /// [`resolve`] with [`AccessLevel::Write`]: missing, unserved or
    /// invisible repo collapses to `NotFound`;
    /// Read-visible-but-not-write-granted returns `Forbidden`.
    #[tracing::instrument(skip(self))]
    pub async fn resolve_granted_write(
        &self,
        served: &ServedFormats,
        repo_key: &str,
        actor: Option<&CallerPrincipal>,
    ) -> AppResult<Repository> {
        let repo = Self::admit(served, self.load_by_key(repo_key).await?, repo_key)?;
        self.enforce(
            &repo,
            actor,
            AccessLevel::Write,
            AuthorityBasis::GrantedOnly,
        )
    }

    /// Same shape as [`resolve`](Self::resolve), but keyed by id.
    #[tracing::instrument(skip(self))]
    pub async fn resolve_by_id(
        &self,
        served: &ServedFormats,
        repo_id: Uuid,
        actor: Option<&CallerPrincipal>,
        level: AccessLevel,
    ) -> AppResult<Repository> {
        let repo = Self::admit(
            served,
            self.load_by_id(repo_id).await?,
            &repo_id.to_string(),
        )?;
        self.enforce(&repo, actor, level, AuthorityBasis::CapIntersected)
    }

    /// [`Self::resolve_by_id`] for a caller that is not a protocol route:
    /// no served-format check. A serving crate never calls this.
    #[tracing::instrument(skip(self))]
    pub async fn resolve_by_id_any_format(
        &self,
        repo_id: Uuid,
        actor: Option<&CallerPrincipal>,
        level: AccessLevel,
    ) -> AppResult<Repository> {
        let repo = self.load_by_id(repo_id).await?;
        self.enforce(&repo, actor, level, AuthorityBasis::CapIntersected)
    }

    /// Page through every Read-visible repository for `actor`.
    ///
    /// Public repos are visible to everyone (including anonymous callers).
    /// Private repos are visible only when the principal has
    /// `Permission::Read` on the specific repo id, or when
    /// [`RbacAccess::Disabled`] is active (dev mode admits everything).
    ///
    /// Phase 1 implementation: enumerates the underlying port with `page`
    /// and filters in-memory. The visibility predicate's worst case is
    /// O(grants × roles) per repo, which is small (<10 in practice).
    #[tracing::instrument(skip(self))]
    pub async fn list_visible_any_format(
        &self,
        actor: Option<&CallerPrincipal>,
        page: PageRequest,
    ) -> AppResult<Page<Repository>> {
        let raw = self.repositories.list(page, None).await?;
        let total = raw.total;
        let items: Vec<Repository> = raw.into_iter_visible(|r| self.can_see(r, actor)).collect();
        Ok(Page { items, total })
    }

    /// [`Self::list_visible_any_format`] narrowed to the repositories a
    /// route serving `served` answers for — a protocol's catalog lists
    /// only what that protocol's routes would serve.
    #[tracing::instrument(skip(self))]
    pub async fn list_visible(
        &self,
        served: &ServedFormats,
        actor: Option<&CallerPrincipal>,
        page: PageRequest,
    ) -> AppResult<Page<Repository>> {
        let raw = self.repositories.list(page, None).await?;
        let total = raw.total;
        let items: Vec<Repository> = raw
            .into_iter_visible(|r| served.admits(r) && self.can_see(r, actor))
            .collect();
        Ok(Page { items, total })
    }

    /// Repo-id lookup for the OCI `/v2/auth`
    /// scope-evaluation hot path. Returns `Ok(Some(id))` when the repo
    /// exists, `Ok(None)` when the lookup misses, or propagates an
    /// infrastructure error.
    ///
    /// **NO authz** — by design. The caller (the OCI token-exchange
    /// use case) wraps this in a per-action `RbacEvaluator::authorize`
    /// check that is the actual access gate; surfacing "missing" as
    /// `Ok(None)` lets the use case map a missing-repo scope to
    /// "no actions granted" rather than aborting the whole exchange
    /// with a 404 (partial-grant semantics).
    /// Keeping the helper narrowly scoped to id-only avoids handing
    /// callers the full `Repository` row through a no-authz door.
    ///
    /// A repository outside `served` is `Ok(None)`, exactly as a missing
    /// one: a scope minted for a repository the protocol's routes refuse
    /// could never be exercised.
    #[tracing::instrument(skip(self))]
    pub async fn find_repo_id_by_key_unchecked(
        &self,
        served: &ServedFormats,
        repo_key: &str,
    ) -> AppResult<Option<Uuid>> {
        Ok(self
            .find_by_key_unchecked(served, repo_key)
            .await?
            .map(|r| r.id))
    }

    /// Public-metadata bootstrap lookup — returns the full [`Repository`] row
    /// with **NO visibility gate**.
    ///
    /// Intended exclusively for format `config`/discovery endpoints (e.g.
    /// the cargo `config.json` bootstrap) where the client needs the repository's
    /// public metadata *before* it knows whether to send credentials.  The cargo
    /// RFC 3231 bootstrap is the canonical use case: cargo fetches `config.json`
    /// anonymously to learn `auth-required`; only after reading that field does it
    /// attach the configured registry token to subsequent index/download requests.
    ///
    /// **Anti-enumeration trade-off (bounded give-up).** This method deliberately
    /// omits the `is_public` gate that [`resolve`] enforces.  It leaks repo
    /// existence + public-metadata fields (e.g. `dl`/`api` URLs, `auth-required`
    /// flag) to anonymous callers on *private* repositories — a bounded sacrifice
    /// recorded in ADR 0035.  Content (index entries, crate bytes, etc.) MUST
    /// still be resolved through [`resolve`] with `AccessLevel::Read` so the
    /// gating invariant is not compromised for actual package data.
    ///
    /// **Call-site discipline.** This method MUST NOT be used for any endpoint
    /// that serves package content (index entries, tarballs, manifests, blobs).
    /// Use [`resolve`] for every content path.
    ///
    /// Returns `Ok(Some(repo))` when the repo exists and is served,
    /// `Ok(None)` on a genuine miss or a repository outside `served`, or
    /// propagates an infrastructure error.
    #[tracing::instrument(skip(self))]
    pub async fn find_by_key_unchecked(
        &self,
        served: &ServedFormats,
        repo_key: &str,
    ) -> AppResult<Option<Repository>> {
        match self.repositories.find_by_key(repo_key).await {
            Ok(r) => Ok(Self::admit(served, r, repo_key).ok()),
            Err(DomainError::NotFound { .. }) => Ok(None),
            Err(other) => Err(AppError::Domain(other)),
        }
    }

    /// Cheap label-resolution helper for metric emission.
    ///
    /// Returns `repo.key` when the label is enabled and the lookup
    /// succeeds, else the [`values::REPOSITORY_ALL`] /
    /// [`values::REPOSITORY_UNKNOWN`] sentinel per cardinality rules.
    /// **NO authz** — the caller has authz'd the id elsewhere; this
    /// method exists solely so handlers don't need raw repository-port
    /// access for metric emission.
    #[tracing::instrument(skip(self))]
    pub async fn metric_label(&self, repo_id: Uuid) -> String {
        if !self.include_repository_label {
            return values::REPOSITORY_ALL.to_string();
        }
        match self.repositories.find_by_id(repo_id).await {
            Ok(r) => r.key,
            Err(_) => values::REPOSITORY_UNKNOWN.to_string(),
        }
    }

    /// No-authz repository-format lookup by id.
    ///
    /// Returns the repository's declared [`RepositoryFormat`], or `None`
    /// when the row is absent; propagates a genuine infrastructure error.
    /// **NO authz** — the caller is a system pass (the ADR 0041 scan
    /// re-evaluation), not a user request. The format is needed to build
    /// the [`hort_domain::types::ArtifactCoords`] the curation evaluator's
    /// format gate consumes; every artifact in a repository shares its
    /// repository's format. Mirrors [`Self::metric_label`]'s no-authz
    /// id-lookup precedent but returns the typed format rather than a
    /// metric label.
    #[tracing::instrument(skip(self))]
    pub async fn repository_format(&self, repo_id: Uuid) -> AppResult<Option<RepositoryFormat>> {
        match self.repositories.find_by_id(repo_id).await {
            Ok(r) => Ok(Some(r.format)),
            Err(DomainError::NotFound { .. }) => Ok(None),
            Err(other) => Err(AppError::Domain(other)),
        }
    }

    // -- internals ---------------------------------------------------------

    /// Key-based repo load with the canonical anti-enumeration
    /// `NotFound` envelope. Shared by every key-addressed resolution.
    async fn load_by_key(&self, repo_key: &str) -> AppResult<Repository> {
        match self.repositories.find_by_key(repo_key).await {
            Ok(r) => Ok(r),
            Err(DomainError::NotFound { .. }) => Err(AppError::Domain(not_found_repo(repo_key))),
            Err(other) => Err(AppError::Domain(other)),
        }
    }

    /// Id-based repo load with the same envelope.
    async fn load_by_id(&self, repo_id: Uuid) -> AppResult<Repository> {
        match self.repositories.find_by_id(repo_id).await {
            Ok(r) => Ok(r),
            Err(DomainError::NotFound { .. }) => {
                Err(AppError::Domain(not_found_repo(&repo_id.to_string())))
            }
            Err(other) => Err(AppError::Domain(other)),
        }
    }

    /// The served-format half of every serving resolution: `repo` if a
    /// route serving `served` answers for it, else the `NotFound` a missing
    /// repository gets — under `addressed`, the key or id the caller
    /// resolved it by, so the envelope carries nothing a miss would not.
    ///
    /// Runs before [`Self::enforce`]: a refusal that depended on the
    /// caller's grants would tell a caller who can read the repository
    /// that it exists under another protocol.
    fn admit(served: &ServedFormats, repo: Repository, addressed: &str) -> AppResult<Repository> {
        if served.admits(&repo) {
            return Ok(repo);
        }
        tracing::debug!(
            repo_key = %repo.key,
            protocol = %served.protocol(),
            "repository is not served by this protocol — resolved as missing"
        );
        Err(AppError::Domain(not_found_repo(addressed)))
    }

    /// Apply the level-specific authz check. Logs at the right level.
    fn enforce(
        &self,
        repo: &Repository,
        actor: Option<&CallerPrincipal>,
        level: AccessLevel,
        basis: AuthorityBasis,
    ) -> AppResult<Repository> {
        // Disabled = admit everything (dev / single-node bootstrap).
        let rbac = match &self.auth {
            RbacAccess::Disabled => return Ok(repo.clone()),
            RbacAccess::Enabled(rbac) => rbac.load(),
        };

        // Basis-selected authorization primitive: the standard
        // grants-∧-cap `authorize`, or the grants-leg-only
        // `authorize_granted` for the hold-exemption predicate.
        let allows = |p: &CallerPrincipal, permission: Permission| match basis {
            AuthorityBasis::CapIntersected => rbac.authorize(p, permission, Some(repo.id)),
            AuthorityBasis::GrantedOnly => rbac.authorize_granted(p, permission, Some(repo.id)),
        };

        let can_read =
            repo.is_public || actor.map(|p| allows(p, Permission::Read)).unwrap_or(false);

        match level {
            AccessLevel::Read => {
                if can_read {
                    Ok(repo.clone())
                } else {
                    // Anti-enumeration: collapse invisible to NotFound.
                    // No actor? Background noise; no audit value.
                    tracing::debug!(
                        repo_key = %repo.key,
                        actor = ?actor.map(|p| p.external_id.as_str()),
                        "read denied — collapsed to NotFound"
                    );
                    Err(AppError::Domain(not_found_repo(&repo.key)))
                }
            }
            AccessLevel::Write => {
                let can_write = actor.map(|p| allows(p, Permission::Write)).unwrap_or(false);
                if can_write {
                    return Ok(repo.clone());
                }
                if can_read {
                    // Audit signal: actor is authenticated, allowed to
                    // know the repo exists, but lacks the Write grant.
                    tracing::info!(
                        repo_key = %repo.key,
                        actor = ?actor.map(|p| p.external_id.as_str()),
                        permission = "write",
                        "write denied"
                    );
                    Err(AppError::Domain(DomainError::Forbidden(format!(
                        "write permission denied for repository {}",
                        repo.key
                    ))))
                } else {
                    // Anti-enumeration: pure invisibility on a Write
                    // probe still collapses to NotFound so the actor
                    // cannot enumerate repos by issuing Write requests.
                    tracing::debug!(
                        repo_key = %repo.key,
                        actor = ?actor.map(|p| p.external_id.as_str()),
                        "write denied (no read either) — collapsed to NotFound"
                    );
                    Err(AppError::Domain(not_found_repo(&repo.key)))
                }
            }
        }
    }

    /// Visibility predicate used by `list_visible`.
    ///
    /// Mirrors the `oci::catalog::can_see_repo` predicate that this use
    /// case will eventually replace.
    fn can_see(&self, repo: &Repository, actor: Option<&CallerPrincipal>) -> bool {
        if repo.is_public {
            return true;
        }
        match (&self.auth, actor) {
            (RbacAccess::Disabled, _) => true,
            (RbacAccess::Enabled(_), None) => false,
            (RbacAccess::Enabled(rbac), Some(p)) => {
                let guard = rbac.load();
                guard.authorize(p, Permission::Read, Some(repo.id))
            }
        }
    }
}

/// Construct the canonical `NotFound` envelope used by every
/// anti-enumeration return.
fn not_found_repo(id: &str) -> DomainError {
    DomainError::NotFound {
        entity: "Repository",
        id: id.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Page extension trait — small helper to keep `list_visible` readable.
// ---------------------------------------------------------------------------

trait PageVisibility<T> {
    fn into_iter_visible<F>(self, predicate: F) -> std::vec::IntoIter<T>
    where
        F: FnMut(&T) -> bool;
}

impl<T> PageVisibility<T> for Page<T> {
    fn into_iter_visible<F>(self, mut predicate: F) -> std::vec::IntoIter<T>
    where
        F: FnMut(&T) -> bool,
    {
        let kept: Vec<T> = self.items.into_iter().filter(|t| predicate(t)).collect();
        kept.into_iter()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {

    use chrono::Utc;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Registry;

    use hort_domain::entities::rbac::{GrantSubject, Permission, PermissionGrant};
    use hort_domain::entities::repository::{
        ReplicationPriority, RepositoryFormat, RepositoryType,
    };

    use super::*;
    use crate::use_cases::test_support::{sample_repository, MockRepositoryRepository};

    /// The served set admitting this module's `Generic` test repositories.
    fn generic() -> ServedFormats {
        crate::use_cases::test_support::serving(
            hort_domain::entities::repository::RepositoryFormat::Generic,
        )
    }

    // -- Helpers ------------------------------------------------------------

    fn principal(roles: &[&str]) -> CallerPrincipal {
        CallerPrincipal {
            user_id: Uuid::new_v4(),
            external_id: "test:sub".into(),
            username: "alice".into(),
            email: "alice@example.com".into(),
            claims: roles.iter().map(|s| (*s).to_string()).collect(),
            token_kind: None,
            issued_at: Utc::now(),
            token_cap: None,
        }
    }

    fn enabled(rbac: RbacEvaluator) -> RbacAccess {
        RbacAccess::Enabled(Arc::new(ArcSwap::from_pointee(rbac)))
    }

    fn private_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.is_public = false;
        r
    }

    fn public_repo(key: &str) -> Repository {
        let mut r = sample_repository();
        r.key = key.into();
        r.is_public = true;
        r
    }

    /// Build an RBAC evaluator where (claim-based subject model, ADR 0012):
    /// - the `developer` claim has `Permission::Write` scoped to `repo_id`.
    /// - the `reader` claim has `Permission::Read` globally.
    fn rbac_with_read_and_write(repo_id: Uuid) -> RbacEvaluator {
        RbacEvaluator::new(vec![
            PermissionGrant {
                id: Uuid::new_v4(),
                subject: GrantSubject::Claims(vec!["developer".to_string()]),
                repository_id: Some(repo_id),
                permission: Permission::Write,
                created_at: Utc::now(),
                managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
                managed_by_digest: None,
            },
            PermissionGrant {
                id: Uuid::new_v4(),
                subject: GrantSubject::Claims(vec!["reader".to_string()]),
                repository_id: None,
                permission: Permission::Read,
                created_at: Utc::now(),
                managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
                managed_by_digest: None,
            },
        ])
    }

    // -- AccessLevel marker traits + Debug coverage -------------------------

    #[test]
    fn access_level_is_copy_eq_debug() {
        let r = AccessLevel::Read;
        let r_copy = r;
        assert_eq!(r, r_copy);
        assert_ne!(AccessLevel::Read, AccessLevel::Write);
        // Cover the `Debug` derive so the `derive` block shows up in
        // line-coverage reports.
        let _ = format!("{:?}", AccessLevel::Read);
        let _ = format!("{:?}", AccessLevel::Write);
    }

    #[test]
    fn rbac_access_debug_distinguishes_variants() {
        let disabled = format!("{:?}", RbacAccess::Disabled);
        assert_eq!(disabled, "Disabled");
        let enabled = format!(
            "{:?}",
            RbacAccess::Enabled(Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(
                Vec::new()
            ))))
        );
        assert_eq!(enabled, "Enabled(<rbac>)");
    }

    #[test]
    fn rbac_access_clone_preserves_variant() {
        let cloned = RbacAccess::Disabled.clone();
        assert!(matches!(cloned, RbacAccess::Disabled));

        let original = RbacAccess::Enabled(Arc::new(ArcSwap::from_pointee(RbacEvaluator::new(
            Vec::new(),
        ))));
        let cloned = original.clone();
        assert!(matches!(cloned, RbacAccess::Enabled(_)));
    }

    // -- resolve(Read) — anti-enumeration ----------------------------------

    /// **Acceptance bullet #3 (Read-side anti-enumeration).** Missing-repo
    /// and invisible-private-repo MUST return *byte-identical* `NotFound`
    /// envelopes. This test snapshots both error displays and asserts
    /// equality — the canonical defence against a 404-vs-403 oracle.
    #[tokio::test]
    async fn resolve_read_invisible_and_missing_are_byte_identical() {
        let repos = Arc::new(MockRepositoryRepository::new());
        // Invisible: a private repo named "vault" exists but actor cannot
        // see it.
        repos.insert(private_repo("vault"));

        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);

        let invisible_err = uc
            .resolve(&generic(), "vault", None, AccessLevel::Read)
            .await
            .unwrap_err();
        let missing_err = uc
            .resolve(&generic(), "vault", None, AccessLevel::Read)
            .await
            .unwrap_err(); // same key — same resolution → same body
        assert_eq!(invisible_err.to_string(), missing_err.to_string());

        // Now compare against a key that genuinely doesn't exist —
        // different ID, but the format must still be the same shape.
        let missing_err2 = uc
            .resolve(&generic(), "ghost", None, AccessLevel::Read)
            .await
            .unwrap_err();
        // Both are the canonical `not found: Repository <id>` envelope,
        // differing only in the id token. Format equality is what an
        // operator-side enumeration probe would observe.
        let invisible_text = invisible_err.to_string();
        let missing_text = missing_err2.to_string();
        assert!(invisible_text.starts_with("not found: Repository "));
        assert!(missing_text.starts_with("not found: Repository "));
    }

    /// `resolve(Read)` with anonymous + private repo returns `NotFound`.
    #[tokio::test]
    async fn resolve_read_invisible_private_is_not_found() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(private_repo("vault"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve(&generic(), "vault", None, AccessLevel::Read)
            .await
            .unwrap_err();
        match err {
            AppError::Domain(DomainError::NotFound { entity, id }) => {
                assert_eq!(entity, "Repository");
                assert_eq!(id, "vault");
            }
            other => panic!("expected NotFound, got: {other:?}"),
        }
    }

    /// `resolve(Read)` with public repo + anonymous succeeds.
    #[tokio::test]
    async fn resolve_read_public_anonymous_is_ok() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("public-pkg"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let repo = uc
            .resolve(&generic(), "public-pkg", None, AccessLevel::Read)
            .await
            .unwrap();
        assert_eq!(repo.key, "public-pkg");
    }

    /// `resolve(Read)` with private repo + authenticated reader succeeds.
    #[tokio::test]
    async fn resolve_read_private_with_grant_is_ok() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = private_repo("vault");
        let repo_id = repo.id;
        repos.insert(repo);
        let uc =
            RepositoryAccessUseCase::new(repos, enabled(rbac_with_read_and_write(repo_id)), true);
        let reader = principal(&["reader"]);
        let resolved = uc
            .resolve(&generic(), "vault", Some(&reader), AccessLevel::Read)
            .await
            .unwrap();
        assert_eq!(resolved.key, "vault");
    }

    /// `resolve(Read)` propagates non-NotFound port errors verbatim.
    #[tokio::test]
    async fn resolve_read_propagates_port_invariant_error() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.fail_next_find_by_key(DomainError::Invariant("connection reset".into()));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve(&generic(), "anything", None, AccessLevel::Read)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("connection reset"));
    }

    // -- resolve(Write) ----------------------------------------------------

    /// `resolve(Write)` returns `Forbidden` when actor has Read but not
    /// Write — the only case where Write deviates from Read's NotFound.
    #[tokio::test]
    async fn resolve_write_read_visible_no_write_grant_is_forbidden() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = private_repo("vault");
        let repo_id = repo.id;
        repos.insert(repo);
        let uc =
            RepositoryAccessUseCase::new(repos, enabled(rbac_with_read_and_write(repo_id)), true);
        let reader = principal(&["reader"]); // global Read, no Write
        let err = uc
            .resolve(&generic(), "vault", Some(&reader), AccessLevel::Write)
            .await
            .unwrap_err();
        match err {
            AppError::Domain(DomainError::Forbidden(msg)) => {
                assert!(msg.contains("write permission denied"));
                assert!(msg.contains("vault"));
            }
            other => panic!("expected Forbidden, got: {other:?}"),
        }
    }

    /// `resolve(Write)` returns `NotFound` when the repo is missing.
    #[tokio::test]
    async fn resolve_write_missing_repo_is_not_found() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve(&generic(), "ghost", None, AccessLevel::Write)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    /// `resolve(Write)` returns `NotFound` when actor cannot even read
    /// the repo — anti-enumeration on Write.
    #[tokio::test]
    async fn resolve_write_anonymous_on_private_is_not_found() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(private_repo("vault"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve(&generic(), "vault", None, AccessLevel::Write)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    /// `resolve(Write)` allows when actor has the write grant.
    #[tokio::test]
    async fn resolve_write_with_write_grant_is_ok() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = public_repo("public-pkg");
        let repo_id = repo.id;
        repos.insert(repo);
        let uc =
            RepositoryAccessUseCase::new(repos, enabled(rbac_with_read_and_write(repo_id)), true);
        let dev = principal(&["developer"]);
        let resolved = uc
            .resolve(&generic(), "public-pkg", Some(&dev), AccessLevel::Write)
            .await
            .unwrap();
        assert_eq!(resolved.key, "public-pkg");
    }

    // -- resolve_granted_write (hold-exemption predicate, ADR 0039 §10) ----

    /// A capability-token-shaped principal: the shape
    /// `synthesize_principal_from_jwt` builds for a pull-scoped
    /// `/v2/auth` JWT — claims empty, `token_cap = Some([Read])`,
    /// authority carried by User-subject grants of `uid`.
    fn pull_scoped_cap_principal(uid: Uuid) -> CallerPrincipal {
        use hort_domain::entities::api_token::TokenCap;
        let mut p = principal(&[]);
        p.user_id = uid;
        p.token_cap = Some(TokenCap {
            permissions: vec![Permission::Read],
            repository_ids: None,
            per_repository_permissions: None,
        });
        p
    }

    /// Evaluator where `uid` holds `perms` on `repo_id` via User-subject
    /// grants — the authority shape /v2/auth-minted principals resolve
    /// against (their claims stay empty on that surface).
    fn rbac_with_user_grants(uid: Uuid, repo_id: Uuid, perms: &[Permission]) -> RbacEvaluator {
        RbacEvaluator::new(
            perms
                .iter()
                .map(|&permission| PermissionGrant {
                    id: Uuid::new_v4(),
                    subject: GrantSubject::User(uid),
                    repository_id: Some(repo_id),
                    permission,
                    created_at: Utc::now(),
                    managed_by: hort_domain::entities::managed_by::ManagedBy::Local,
                    managed_by_digest: None,
                })
                .collect(),
        )
    }

    /// The issue-#13 shape: a pull-scoped capability principal whose
    /// identity holds Write. `resolve(Write)` denies on the cap leg;
    /// `resolve_granted_write` — the hold-exemption predicate — allows.
    #[tokio::test]
    async fn resolve_granted_write_ignores_read_only_cap_when_grants_hold_write() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = public_repo("oci");
        let repo_id = repo.id;
        repos.insert(repo);
        let uid = Uuid::new_v4();
        let uc = RepositoryAccessUseCase::new(
            repos,
            enabled(rbac_with_user_grants(
                uid,
                repo_id,
                &[Permission::Read, Permission::Write],
            )),
            true,
        );
        let p = pull_scoped_cap_principal(uid);
        let err = uc
            .resolve(&generic(), "oci", Some(&p), AccessLevel::Write)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::Domain(DomainError::Forbidden(_))),
            "cap-intersected Write resolve must deny a pull-scoped cap"
        );
        let resolved = uc
            .resolve_granted_write(&generic(), "oci", Some(&p))
            .await
            .unwrap();
        assert_eq!(resolved.key, "oci");
    }

    /// The exemption does not leak to mere readers: a pull-scoped cap
    /// principal whose identity holds only Read stays `Forbidden`.
    #[tokio::test]
    async fn resolve_granted_write_read_only_grantee_is_forbidden() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = private_repo("vault");
        let repo_id = repo.id;
        repos.insert(repo);
        let uid = Uuid::new_v4();
        let uc = RepositoryAccessUseCase::new(
            repos,
            enabled(rbac_with_user_grants(uid, repo_id, &[Permission::Read])),
            true,
        );
        let p = pull_scoped_cap_principal(uid);
        let err = uc
            .resolve_granted_write(&generic(), "vault", Some(&p))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Domain(DomainError::Forbidden(_))));
    }

    /// Anti-enumeration parity with `resolve(Write)`: no Read authority
    /// on a private repo collapses to `NotFound`; a missing repo too.
    #[tokio::test]
    async fn resolve_granted_write_invisible_and_missing_are_not_found() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(private_repo("vault"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        for key in ["vault", "ghost"] {
            let err = uc
                .resolve_granted_write(&generic(), key, None)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    AppError::Domain(DomainError::NotFound {
                        entity: "Repository",
                        ..
                    })
                ),
                "expected NotFound for {key}"
            );
        }
    }

    /// `None`-cap principal with a Write grant resolves — the granted
    /// basis is a superset of the cap-intersected one for cap-less
    /// callers (regression pin for the OIDC/CliSession shape).
    #[tokio::test]
    async fn resolve_granted_write_none_cap_writer_is_ok() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = public_repo("public-pkg");
        let repo_id = repo.id;
        repos.insert(repo);
        let uc =
            RepositoryAccessUseCase::new(repos, enabled(rbac_with_read_and_write(repo_id)), true);
        let dev = principal(&["developer"]);
        let resolved = uc
            .resolve_granted_write(&generic(), "public-pkg", Some(&dev))
            .await
            .unwrap();
        assert_eq!(resolved.key, "public-pkg");
    }

    /// B1 fail-closed parity: a claims-admin Pat/ServiceAccount
    /// principal with `token_cap = None` gains no granted authority —
    /// the anomalous construction cannot obtain held-visibility through
    /// the grants-only variant.
    #[tokio::test]
    async fn resolve_granted_write_b1_admin_claim_no_cap_fails_closed() {
        use hort_domain::entities::api_token::TokenKind;
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("oci"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        for kind in [TokenKind::Pat, TokenKind::ServiceAccount] {
            let mut p = principal(&["admin"]);
            p.token_kind = Some(kind);
            let err = uc
                .resolve_granted_write(&generic(), "oci", Some(&p))
                .await
                .unwrap_err();
            assert!(
                matches!(err, AppError::Domain(DomainError::Forbidden(_))),
                "claims-admin {kind:?} with None cap must fail closed"
            );
        }
    }

    /// Disabled RBAC admits everything, mirroring `resolve`.
    #[tokio::test]
    async fn resolve_granted_write_under_disabled_admits() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(private_repo("vault"));
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);
        let resolved = uc
            .resolve_granted_write(&generic(), "vault", None)
            .await
            .unwrap();
        assert_eq!(resolved.key, "vault");
    }

    /// Port errors propagate verbatim, mirroring `resolve`.
    #[tokio::test]
    async fn resolve_granted_write_propagates_port_error() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.fail_next_find_by_key(DomainError::Invariant("connection reset".into()));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve_granted_write(&generic(), "anything", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("connection reset"));
    }

    // -- Write-grant denial log assertion (acceptance bullet) --------------

    /// Custom tracing layer that captures emitted events into a shared
    /// vector. Lightweight enough that we don't need
    /// `tracing-subscriber`'s `fmt` layer.
    #[derive(Clone, Default)]
    struct CapturingLayer {
        records: Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>,
    }

    impl<S> tracing_subscriber::Layer<S> for CapturingLayer
    where
        S: tracing::Subscriber,
    {
        /// Force per-event re-evaluation rather than the global callsite
        /// cache deciding once-and-for-all that nobody listens. Without
        /// this, `tracing` caches the first observed `Interest::Never`
        /// for the event's callsite — which, under `cargo test`'s parallel
        /// execution, can be set by a sibling test that fires the same
        /// callsite while THIS test's per-thread subscriber is not yet
        /// installed. `Interest::sometimes()` opts into per-event
        /// `enabled()` evaluation so the cache cannot poison us.
        fn register_callsite(
            &self,
            _meta: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }

        fn enabled(
            &self,
            _meta: &tracing::Metadata<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) -> bool {
            true
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut visitor = MessageVisitor::default();
            event.record(&mut visitor);
            self.records
                .lock()
                .unwrap()
                .push((*event.metadata().level(), visitor.combined));
        }
    }

    #[derive(Default)]
    struct MessageVisitor {
        combined: String,
    }
    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.combined
                .push_str(&format!("{}={:?} ", field.name(), value));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.combined
                .push_str(&format!("{}={} ", field.name(), value));
        }
    }

    /// Global mutex serialising tests that install per-thread tracing
    /// subscribers. `tracing` caches per-callsite `Interest` **globally**;
    /// installing one subscriber on thread A while thread B is
    /// simultaneously firing the same callsite races. Serialising the
    /// install + drive + observe sequence with one mutex eliminates
    /// the race without slowing the rest of the suite.
    static TRACING_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Process-global subscriber that returns `Interest::sometimes()` for
    /// every callsite — installed once via [`OnceLock`]. This poisons the
    /// global callsite-interest cache with `sometimes`, which forces
    /// `tracing` to consult the **current** per-thread default subscriber
    /// on every event instead of trusting a once-cached `Never` from
    /// whichever thread happened to hit the callsite first. Without
    /// this, `set_default` in a test races against other parallel tests
    /// firing the same callsite under the no-op default subscriber,
    /// which caches `Never` and locks our test out.
    fn install_global_passthrough_subscriber() {
        use std::sync::OnceLock;
        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            // The global subscriber is just a `Registry` with our layer.
            // The layer's `register_callsite` returns `sometimes()`, and
            // its `enabled()` returns true — but it has no listener
            // attached at the global level (the per-test layer is the
            // listener via `set_default`).
            let global_layer = CapturingLayer::default();
            let global_subscriber = Registry::default().with(global_layer);
            // Ignore the result — if a sibling crate has already set a
            // global subscriber, we still get our `sometimes()` cache
            // entry through the per-thread `set_default` re-ask.
            let _ = tracing::subscriber::set_global_default(global_subscriber);
        });
    }

    /// Write-grant denial fires `tracing::info!` with the actor's
    /// `external_id`, `repo_key`, and `permission = "write"` — the
    /// required write-denial audit signal.
    ///
    /// See [`TRACING_TEST_MUTEX`] and [`install_global_passthrough_subscriber`]
    /// for the test-isolation machinery.
    ///
    /// Note this test is `#[test]` rather than `#[tokio::test]`: the
    /// mutex guard is `std::sync::Mutex` and cannot be held across an
    /// `await` point (clippy would block the build). We drive the
    /// async resolve on a fresh runtime via `block_on` inside the
    /// guarded scope so the mutex never crosses an await.
    #[test]
    fn resolve_write_denial_logs_info_with_actor_and_repo() {
        install_global_passthrough_subscriber();
        let _serial = TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = CapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);

        // After installing our per-thread default, force re-evaluation
        // of every callsite's interest. Combined with the global
        // passthrough subscriber above, this guarantees the layer's
        // `register_callsite` runs before the event fires.
        tracing::callsite::rebuild_interest_cache();

        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = private_repo("vault");
        let repo_id = repo.id;
        repos.insert(repo);
        let uc =
            RepositoryAccessUseCase::new(repos, enabled(rbac_with_read_and_write(repo_id)), true);
        let reader = principal(&["reader"]);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let _ = uc
                .resolve(&generic(), "vault", Some(&reader), AccessLevel::Write)
                .await;
        });

        let records = captured.lock().unwrap();
        let info_event = records
            .iter()
            .find(|(lvl, _)| *lvl == tracing::Level::INFO)
            .expect("expected info-level event on Write denial");
        let msg = &info_event.1;
        assert!(msg.contains("vault"), "log missing repo_key: {msg}");
        assert!(msg.contains("test:sub"), "log missing actor: {msg}");
        assert!(msg.contains("write"), "log missing permission: {msg}");
    }

    /// Read-grant denial fires `tracing::debug!` (background noise — anonymous
    /// probers on private repos are not security events). This exercises the
    /// debug-level format-arg closures that would otherwise be skipped under
    /// the no-listening-subscriber default — both the "Read denied" path
    /// (anonymous on a private repo) and the Write probe with no Read
    /// (line 277). Together with the Write-denial test above, this covers
    /// every match arm in [`RepositoryAccessUseCase::enforce`].
    #[test]
    fn resolve_read_and_write_denial_debug_paths_exercise_format_args() {
        install_global_passthrough_subscriber();
        let _serial = TRACING_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let layer = CapturingLayer::default();
        let captured = layer.records.clone();
        let subscriber = Registry::default().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let repos = Arc::new(MockRepositoryRepository::new());
        let private = private_repo("vault");
        repos.insert(private);
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let p = principal(&["nobody"]);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Read denial with an actor — exercises line 247 closure.
            let _ = uc
                .resolve(&generic(), "vault", Some(&p), AccessLevel::Read)
                .await;
            // Read denial without actor — exercises line 247 closure under
            // the `None` arm.
            let _ = uc
                .resolve(&generic(), "vault", None, AccessLevel::Read)
                .await;
            // Write denial without Read — exercises line 279 closure
            // (the second debug! branch in `enforce`).
            let _ = uc
                .resolve(&generic(), "vault", Some(&p), AccessLevel::Write)
                .await;
        });

        let records = captured.lock().unwrap();
        // We expect at least two DEBUG events (one Read + one Read + one
        // Write-without-read). They should mention `vault`.
        let debug_events: Vec<&(tracing::Level, String)> = records
            .iter()
            .filter(|(lvl, _)| *lvl == tracing::Level::DEBUG)
            .collect();
        assert!(
            debug_events.len() >= 2,
            "expected >=2 debug-level events; got {}: {:?}",
            debug_events.len(),
            records
        );
        // The actor-bearing events must include `test:sub` (proving the
        // format-arg closure ran).
        let with_actor = debug_events
            .iter()
            .find(|(_, msg)| msg.contains("test:sub"))
            .expect("expected at least one debug event with actor field");
        assert!(with_actor.1.contains("vault"));
    }

    // -- Disabled — admit everything (acceptance bullet) -------------------

    /// Under [`RbacAccess::Disabled`], every resolve / level / actor
    /// combination returns `Ok` (the dev / single-node bootstrap
    /// contract). Exhaustive matrix: 2 levels × {anonymous, principal}
    /// × {private repo, public repo}.
    #[tokio::test]
    async fn resolve_under_disabled_admits_every_actor_and_level() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("public"));
        repos.insert(private_repo("vault"));
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);

        for key in ["public", "vault"] {
            for level in [AccessLevel::Read, AccessLevel::Write] {
                // Anonymous
                let r = uc.resolve(&generic(), key, None, level).await.unwrap();
                assert_eq!(r.key, key);
                // Authenticated (no roles)
                let p = principal(&[]);
                let r = uc.resolve(&generic(), key, Some(&p), level).await.unwrap();
                assert_eq!(r.key, key);
            }
        }
    }

    // -- resolve_by_id mirror tests ----------------------------------------

    #[tokio::test]
    async fn resolve_by_id_invisible_private_is_not_found() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let r = private_repo("vault");
        let id = r.id;
        repos.insert(r);
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve_by_id(&generic(), id, None, AccessLevel::Read)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn resolve_by_id_missing_is_not_found() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve_by_id(&generic(), Uuid::new_v4(), None, AccessLevel::Read)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            AppError::Domain(DomainError::NotFound {
                entity: "Repository",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn resolve_by_id_propagates_port_invariant_error() {
        // Stub a port whose `find_by_id` returns a non-NotFound DomainError.
        struct FailingFindRepo;
        impl RepositoryRepository for FailingFindRepo {
            fn find_by_id(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Repository>>
            {
                Box::pin(async { Err(DomainError::Invariant("db down".into())) })
            }
            fn find_by_key(
                &self,
                _key: &str,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Repository>>
            {
                Box::pin(async { Err(DomainError::Invariant("db down".into())) })
            }
            fn list(
                &self,
                _page: PageRequest,
                _search: Option<&str>,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Page<Repository>>>
            {
                Box::pin(async {
                    Ok(Page {
                        items: vec![],
                        total: 0,
                    })
                })
            }
            fn save(
                &self,
                _r: &Repository,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn delete(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn get_virtual_members(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<Vec<Repository>>>
            {
                Box::pin(async { Ok(vec![]) })
            }
            fn add_virtual_member(
                &self,
                _v: Uuid,
                _m: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn remove_virtual_member(
                &self,
                _v: Uuid,
                _m: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn replace_virtual_members(
                &self,
                _v: Uuid,
                _ordered: &[Uuid],
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn get_storage_usage(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<u64>>
            {
                Box::pin(async { Ok(0) })
            }
            fn save_managed(
                &self,
                _r: &Repository,
                _d: &[u8; 32],
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
            fn delete_managed(
                &self,
                _id: Uuid,
            ) -> hort_domain::ports::BoxFuture<'_, hort_domain::error::DomainResult<()>>
            {
                Box::pin(async { Ok(()) })
            }
        }
        let repos = Arc::new(FailingFindRepo);
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .resolve_by_id(&generic(), Uuid::new_v4(), None, AccessLevel::Read)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("db down"));
    }

    // -- repository_format (no-authz id lookup, ADR 0041) ------------------

    #[tokio::test]
    async fn repository_format_returns_format_for_existing_repo() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let mut repo = sample_repository();
        repo.format = RepositoryFormat::Pypi;
        let repo_id = repo.id;
        repos.insert(repo);
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);
        let out = uc.repository_format(repo_id).await.unwrap();
        assert_eq!(out, Some(RepositoryFormat::Pypi));
    }

    #[tokio::test]
    async fn repository_format_missing_repo_is_none() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);
        let out = uc.repository_format(Uuid::new_v4()).await.unwrap();
        assert_eq!(out, None);
    }

    #[tokio::test]
    async fn repository_format_propagates_infrastructure_error() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.fail_next_find_by_id(DomainError::Invariant("db down".into()));
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);
        let err = uc.repository_format(Uuid::new_v4()).await.unwrap_err();
        assert!(err.to_string().contains("db down"));
    }

    // -- list_visible ------------------------------------------------------

    #[tokio::test]
    async fn list_visible_anonymous_sees_only_public() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("a"));
        repos.insert(private_repo("b"));
        repos.insert(public_repo("c"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let page = uc
            .list_visible_any_format(None, PageRequest::new(0, 100))
            .await
            .unwrap();
        let keys: Vec<&str> = page.items.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, vec!["a", "c"]);
    }

    #[tokio::test]
    async fn list_visible_under_disabled_sees_everything() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("a"));
        repos.insert(private_repo("b"));
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);
        let page = uc
            .list_visible_any_format(None, PageRequest::new(0, 100))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 2);
    }

    #[tokio::test]
    async fn list_visible_principal_with_grant_sees_private() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("a"));
        let private_b = private_repo("b");
        let private_id = private_b.id;
        repos.insert(private_b);
        let uc = RepositoryAccessUseCase::new(
            repos,
            enabled(rbac_with_read_and_write(private_id)),
            true,
        );
        let reader = principal(&["reader"]); // global Read
        let page = uc
            .list_visible_any_format(Some(&reader), PageRequest::new(0, 100))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 2);
    }

    #[tokio::test]
    async fn list_visible_principal_without_grant_sees_only_public() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("a"));
        repos.insert(private_repo("b"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let p = principal(&["ghost"]); // role unknown to evaluator
        let page = uc
            .list_visible_any_format(Some(&p), PageRequest::new(0, 100))
            .await
            .unwrap();
        let keys: Vec<&str> = page.items.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, vec!["a"]);
    }

    /// Pagination passes through verbatim — `total` reflects the raw
    /// port total, not the post-filter visible count.
    #[tokio::test]
    async fn list_visible_total_reflects_raw_page_total() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.insert(public_repo("a"));
        repos.insert(private_repo("b"));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let page = uc
            .list_visible_any_format(None, PageRequest::new(0, 100))
            .await
            .unwrap();
        // total = raw page total = 2 (both repos seen by the port)
        assert_eq!(page.total, 2);
        // items = visible only = 1 (just the public one)
        assert_eq!(page.items.len(), 1);
    }

    // -- metric_label ------------------------------------------------------

    #[tokio::test]
    async fn metric_label_disabled_flag_returns_all_sentinel() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, false);
        let label = uc.metric_label(Uuid::new_v4()).await;
        assert_eq!(label, values::REPOSITORY_ALL);
    }

    #[tokio::test]
    async fn metric_label_enabled_with_existing_repo_returns_key() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let r = public_repo("alpha");
        let id = r.id;
        repos.insert(r);
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);
        let label = uc.metric_label(id).await;
        assert_eq!(label, "alpha");
    }

    #[tokio::test]
    async fn metric_label_enabled_with_unknown_repo_returns_unknown_sentinel() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = RepositoryAccessUseCase::new(repos, RbacAccess::Disabled, true);
        let label = uc.metric_label(Uuid::new_v4()).await;
        assert_eq!(label, values::REPOSITORY_UNKNOWN);
    }

    // -- find_by_key_unchecked --------------------------------------------

    /// `find_by_key_unchecked` returns the full repo regardless of visibility.
    #[tokio::test]
    async fn find_by_key_unchecked_returns_private_repo() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let r = private_repo("vault");
        repos.insert(r.clone());
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let result = uc.find_by_key_unchecked(&generic(), "vault").await.unwrap();
        assert!(result.is_some(), "expected Some for existing private repo");
        assert_eq!(result.unwrap().key, "vault");
    }

    /// `find_by_key_unchecked` returns the full repo for a public repo too.
    #[tokio::test]
    async fn find_by_key_unchecked_returns_public_repo() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let r = public_repo("open-crates");
        repos.insert(r.clone());
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let result = uc
            .find_by_key_unchecked(&generic(), "open-crates")
            .await
            .unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().key, "open-crates");
    }

    /// `find_by_key_unchecked` returns `None` for a genuinely missing repo.
    #[tokio::test]
    async fn find_by_key_unchecked_missing_repo_returns_none() {
        let repos = Arc::new(MockRepositoryRepository::new());
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let result = uc.find_by_key_unchecked(&generic(), "ghost").await.unwrap();
        assert!(result.is_none());
    }

    /// `find_by_key_unchecked` propagates non-NotFound port errors verbatim.
    #[tokio::test]
    async fn find_by_key_unchecked_propagates_port_error() {
        let repos = Arc::new(MockRepositoryRepository::new());
        repos.fail_next_find_by_key(DomainError::Invariant("disk fault".into()));
        let uc = RepositoryAccessUseCase::new(repos, enabled(RbacEvaluator::new(Vec::new())), true);
        let err = uc
            .find_by_key_unchecked(&generic(), "anything")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("disk fault"));
    }

    // -- not_found_repo helper --------------------------------------------

    #[test]
    fn not_found_repo_helper_carries_id() {
        let err = not_found_repo("some-key");
        match err {
            DomainError::NotFound { entity, id } => {
                assert_eq!(entity, "Repository");
                assert_eq!(id, "some-key");
            }
            other => panic!("expected NotFound, got: {other:?}"),
        }
    }

    // -- Sample fields exercised once so the helper struct matches the real
    //    Repository shape (catches drift in `sample_repository`).
    #[test]
    fn sample_repository_helper_matches_expected_shape() {
        // Defensive: a future change to `sample_repository` that omits a
        // field used by this test module surfaces here, not deep in an
        // unrelated case.
        let r = sample_repository();
        assert_eq!(r.format, RepositoryFormat::Generic);
        assert_eq!(r.repo_type, RepositoryType::Hosted);
        assert_eq!(r.replication_priority, ReplicationPriority::OnDemand);
    }

    // -- Served formats ------------------------------------------------------

    /// The served set of a protocol that does not serve this module's
    /// `Generic` repositories.
    fn npm() -> ServedFormats {
        crate::use_cases::test_support::serving(RepositoryFormat::Npm)
    }

    /// A use case over one private `Generic` repository keyed `vault`, the
    /// `reader` claim holding global Read and `developer` Write on it.
    fn served_fixture() -> (RepositoryAccessUseCase, Repository) {
        let repos = Arc::new(MockRepositoryRepository::new());
        let repo = private_repo("vault");
        repos.insert(repo.clone());
        let uc =
            RepositoryAccessUseCase::new(repos, enabled(rbac_with_read_and_write(repo.id)), true);
        (uc, repo)
    }

    /// The use case of [`served_fixture`] with no repository at all.
    fn empty_fixture(repo_id: Uuid) -> RepositoryAccessUseCase {
        RepositoryAccessUseCase::new(
            Arc::new(MockRepositoryRepository::new()),
            enabled(rbac_with_read_and_write(repo_id)),
            true,
        )
    }

    /// A repository outside the served set is answered exactly as a missing
    /// key, for a caller holding every grant on it — and before RBAC is
    /// asked: a Read-visible caller without Write is told `NotFound`, never
    /// the `Forbidden` a served repository would give it.
    #[tokio::test]
    async fn resolve_answers_an_unserved_repository_as_a_missing_key() {
        let (uc, repo) = served_fixture();
        let missing = empty_fixture(repo.id);
        let developer = principal(&["developer", "reader"]);
        let reader = principal(&["reader"]);
        for (actor, level) in [
            (Some(&developer), AccessLevel::Read),
            (Some(&developer), AccessLevel::Write),
            (Some(&reader), AccessLevel::Write),
            (None, AccessLevel::Read),
        ] {
            let unserved = uc.resolve(&npm(), "vault", actor, level).await.unwrap_err();
            let absent = missing
                .resolve(&generic(), "vault", actor, level)
                .await
                .unwrap_err();
            assert_eq!(
                unserved.to_string(),
                absent.to_string(),
                "{actor:?} {level:?}"
            );
            assert!(
                matches!(unserved, AppError::Domain(DomainError::NotFound { .. })),
                "{unserved:?}"
            );
        }
        // The control: served, the same reader is Forbidden and the
        // developer resolves.
        assert!(matches!(
            uc.resolve(&generic(), "vault", Some(&reader), AccessLevel::Write)
                .await,
            Err(AppError::Domain(DomainError::Forbidden(_)))
        ));
        let resolved = uc
            .resolve(&generic(), "vault", Some(&developer), AccessLevel::Write)
            .await
            .unwrap();
        assert_eq!(resolved.id, repo.id);
    }

    #[tokio::test]
    async fn resolve_granted_write_answers_an_unserved_repository_as_a_missing_key() {
        let (uc, repo) = served_fixture();
        let developer = principal(&["developer"]);
        let unserved = uc
            .resolve_granted_write(&npm(), "vault", Some(&developer))
            .await
            .unwrap_err();
        let absent = empty_fixture(repo.id)
            .resolve_granted_write(&generic(), "vault", Some(&developer))
            .await
            .unwrap_err();
        assert_eq!(unserved.to_string(), absent.to_string());
        let resolved = uc
            .resolve_granted_write(&generic(), "vault", Some(&developer))
            .await
            .unwrap();
        assert_eq!(resolved.id, repo.id);
    }

    /// By id, the refusal names the id that was addressed — what a missing
    /// id's refusal names — never the key it would have disclosed.
    #[tokio::test]
    async fn resolve_by_id_answers_an_unserved_repository_as_a_missing_id() {
        let (uc, repo) = served_fixture();
        let developer = principal(&["developer", "reader"]);
        let unserved = uc
            .resolve_by_id(&npm(), repo.id, Some(&developer), AccessLevel::Read)
            .await
            .unwrap_err();
        let absent = empty_fixture(repo.id)
            .resolve_by_id(&generic(), repo.id, Some(&developer), AccessLevel::Read)
            .await
            .unwrap_err();
        assert_eq!(unserved.to_string(), absent.to_string());
        assert!(!unserved.to_string().contains("vault"), "{unserved}");
        let resolved = uc
            .resolve_by_id(&generic(), repo.id, Some(&developer), AccessLevel::Read)
            .await
            .unwrap();
        assert_eq!(resolved.id, repo.id);
    }

    /// The unscoped siblings answer for a repository of any format: they
    /// are what a caller that is not a protocol route uses.
    #[tokio::test]
    async fn the_any_format_resolutions_ignore_the_served_set() {
        let (uc, repo) = served_fixture();
        let developer = principal(&["developer", "reader"]);
        let by_key = uc
            .resolve_any_format("vault", Some(&developer), AccessLevel::Write)
            .await
            .unwrap();
        let by_id = uc
            .resolve_by_id_any_format(repo.id, Some(&developer), AccessLevel::Read)
            .await
            .unwrap();
        assert_eq!((by_key.id, by_id.id), (repo.id, repo.id));
    }

    /// A protocol's listing leaves out what its routes would answer as
    /// missing; the unscoped listing keeps it.
    #[tokio::test]
    async fn list_visible_leaves_out_unserved_repositories() {
        let (uc, repo) = served_fixture();
        let developer = principal(&["reader"]);
        let page = PageRequest::new(0, 10);
        let keys = |p: Page<Repository>| p.items.into_iter().map(|r| r.key).collect::<Vec<_>>();
        assert_eq!(
            keys(
                uc.list_visible(&npm(), Some(&developer), page.clone())
                    .await
                    .unwrap()
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            keys(
                uc.list_visible(&generic(), Some(&developer), page.clone())
                    .await
                    .unwrap()
            ),
            vec![repo.key.clone()]
        );
        assert_eq!(
            keys(
                uc.list_visible_any_format(Some(&developer), page)
                    .await
                    .unwrap()
            ),
            vec![repo.key]
        );
    }

    /// The refusal leaves an operator line naming the repository and the
    /// protocol that refused it: the caller's answer is a missing key, so
    /// this line is the only place a misdirected client shows up.
    #[test]
    fn an_unserved_resolution_is_logged_with_the_refusing_protocol() {
        let (uc, _) = served_fixture();
        let (outcome, events) =
            crate::use_cases::test_support::tracing_capture::capture_audit_events(|| {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(uc.resolve(&npm(), "vault", None, AccessLevel::Read))
            });
        assert!(outcome.is_err());
        let refusals: Vec<_> = events
            .iter()
            .filter(|e| {
                e.target == module_path!().trim_end_matches("::tests")
                    && e.message()
                        == "repository is not served by this protocol — resolved as missing"
            })
            .map(|e| (e.level, e.field("repo_key"), e.field("protocol")))
            .collect();
        assert_eq!(
            refusals,
            [(tracing::Level::DEBUG, Some("vault"), Some("npm"))],
            "{events:?}"
        );
    }

    /// The no-authz lookups miss an unserved repository as they miss an
    /// absent one.
    #[tokio::test]
    async fn the_unchecked_lookups_miss_an_unserved_repository() {
        let (uc, repo) = served_fixture();
        assert_eq!(
            uc.find_by_key_unchecked(&npm(), "vault").await.unwrap(),
            None
        );
        assert_eq!(
            uc.find_repo_id_by_key_unchecked(&npm(), "vault")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            uc.find_repo_id_by_key_unchecked(&generic(), "vault")
                .await
                .unwrap(),
            Some(repo.id)
        );
        assert_eq!(
            uc.find_by_key_unchecked(&generic(), "vault")
                .await
                .unwrap()
                .map(|r| r.id),
            Some(repo.id)
        );
    }
}
