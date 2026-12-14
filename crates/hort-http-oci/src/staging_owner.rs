//! The OCI blob upload as the owner of its staged bytes.
//!
//! An OCI upload session writes its bytes to the stateful-upload staging
//! area under [`OCI_STAGING_OWNER`] and keeps its session record in the
//! durable ephemeral store under [`session_key`]. Whether those bytes
//! are still in use is a question about the record, so this crate — the
//! one that writes and removes the record — is the one that answers it
//! ([`OciStagingOwner`]). The staging sweep asks; it never spells the key
//! or picks the store itself.

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use hort_domain::error::DomainResult;
use hort_domain::ports::ephemeral_store::EphemeralStore;
use hort_domain::ports::stateful_upload_staging::{
    SessionLiveness, StagingOwner, StagingOwnerLiveness,
};
use hort_domain::ports::BoxFuture;

use crate::upload_session::session_key;

/// The owner name every OCI staging write carries.
///
/// It is also the `format` label value of
/// `hort_stateful_upload_staging_orphans_cleaned_total`, which has always
/// been `oci` for OCI blob uploads. It is independent of the session
/// record's key-space token (`oci_v3`): a record wire-format change forks
/// the key space, not the staging names.
pub const OCI_STAGING_OWNER: StagingOwner = StagingOwner::new("oci");

/// Answers "is this OCI upload session still live?" from the record the
/// upload handlers themselves write.
///
/// Built from the same store the upload handlers read and write
/// (`AppContext::ephemeral_durable`) and the same session max-age they
/// apply (`OciHttpConfig::session_max_age`). Handed any other store, it
/// reports every session as ended — which is why the composition root
/// passes it the one store instance it also hands the context.
pub struct OciStagingOwner {
    sessions: Arc<dyn EphemeralStore>,
    session_max_age: Duration,
}

impl OciStagingOwner {
    /// `sessions` is the durable ephemeral store the upload handlers keep
    /// their session records in; `session_max_age` is the TTL they apply
    /// to those records.
    pub fn new(sessions: Arc<dyn EphemeralStore>, session_max_age: Duration) -> Self {
        Self {
            sessions,
            session_max_age,
        }
    }
}

impl StagingOwnerLiveness for OciStagingOwner {
    fn owner(&self) -> StagingOwner {
        OCI_STAGING_OWNER
    }

    /// Every write to a session's staging is preceded by a record write
    /// that slides the record's TTL to the session max-age (the claim
    /// before a PATCH body lands), so a session can outlive its last
    /// staging write by the max-age — plus, for an unframed body, the
    /// latency of the settle write that follows the bytes. That tail is
    /// why the sweep asks [`Self::session_liveness`] as well as comparing
    /// ages.
    fn session_lifetime(&self) -> Duration {
        self.session_max_age
    }

    /// Live while the session record exists. The record's contents are
    /// deliberately not decoded: a record this build cannot read is
    /// still one the store has not expired, and "cannot say" must never
    /// read as "ended".
    fn session_liveness(&self, session_id: Uuid) -> BoxFuture<'_, DomainResult<SessionLiveness>> {
        let key = session_key("oci", session_id);
        Box::pin(async move {
            Ok(match self.sessions.get(&key).await? {
                Some(_) => SessionLiveness::Live,
                None => SessionLiveness::Ended,
            })
        })
    }
}

#[cfg(test)]
#[path = "staging_owner_tests.rs"]
mod tests;
