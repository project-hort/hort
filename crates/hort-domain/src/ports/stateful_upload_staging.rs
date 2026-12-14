//! Stateful-upload staging port.
//!
//! Staging is the scratch-space side of any three-phase / chunked
//! stateful upload (OCI blob upload, Maven chunked PUT, Git LFS batch
//! transfer, …). It holds the raw bytes accumulated from PATCH / PUT
//! chunks, addressed by the caller-supplied session UUID (not by
//! content hash — the final SHA-256 is not known until finalize). On
//! finalize the use case streams staging through `StoragePort::put`
//! (which hashes + writes to CAS) and calls
//! [`StatefulUploadStagingPort::delete`] to clean up.
//!
//! # Format-agnostic
//!
//! The port has no OCI-specific contract. It is a bytes-on-disk
//! primitive shared by every format that needs a pre-finalization
//! staging area. Every entry is addressed by a [`StagingOwner`] — the
//! stateful-upload protocol whose session the bytes belong to — and the
//! owner's session UUID. Adapters MUST NOT interpret either beyond
//! converting them to a filesystem-safe name, and MUST record the owner
//! with the bytes so [`StatefulUploadStagingPort::list`] can report it.
//!
//! # Who decides that staged bytes are orphaned
//!
//! Not the staging area, and not the sweep that reclaims it. Whether a
//! session is still live is a statement about the session, and only the
//! owner — the code that writes the session record — can make it without
//! restating that record's key, encoding or store. The owner answers it
//! through [`StagingOwnerLiveness`], which the owner implements and the
//! sweep consumes. A sweep holding its own copy of an owner's key format
//! is the shape that drifted once already: the copy kept a stale token,
//! every lookup missed, and a miss read as "orphaned".
//!
//! # Distinct from `StoragePort`
//!
//! The two ports are deliberately separate:
//!
//! - `StoragePort` is content-addressable. Callers never supply keys;
//!   the hash is derived from the bytes as they stream through `put`.
//! - `StatefulUploadStagingPort` is session-addressable. Keys are the
//!   upload session UUID. Chunks accumulate before the content hash
//!   exists; CAS cannot represent that state.
//!
//! Adapters MUST own separate directory trees and MUST NOT share CAS
//! code paths. Staging bytes are pre-finalization and may never land in
//! CAS (client aborts the upload, digest mismatch on finalize, GC
//! sweep of expired sessions).

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::io::AsyncRead;
use uuid::Uuid;

use crate::error::DomainResult;

use super::BoxFuture;

/// Longest accepted [`StagingOwner`] name, in bytes.
pub const MAX_STAGING_OWNER_NAME_LEN: usize = 32;

/// Whether `name` is a well-formed [`StagingOwner`] name: 1 to
/// [`MAX_STAGING_OWNER_NAME_LEN`] bytes of `[a-z0-9_]`.
///
/// The charset is what lets an adapter embed the owner in a filename
/// without escaping, and what lets it split an owner back off a name it
/// listed: `.` and `-` are both excluded, so neither the adapter's
/// separator nor a hyphenated UUID can occur inside an owner.
#[must_use]
pub const fn is_valid_staging_owner_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_STAGING_OWNER_NAME_LEN {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// The stateful-upload protocol a staging entry belongs to — `oci` for
/// an OCI blob upload session, and so on for each later format.
///
/// Every write names its owner and the adapter records it with the
/// bytes, so an entry the sweep enumerates says whose session it is and
/// therefore whose liveness rule applies to it
/// ([`StagingOwnerLiveness`]). An owner is declared once, as a `const`,
/// in the crate that writes the sessions:
///
/// ```
/// use hort_domain::ports::stateful_upload_staging::StagingOwner;
/// const OWNER: StagingOwner = StagingOwner::new("oci");
/// assert_eq!(OWNER.as_str(), "oci");
/// ```
///
/// [`Self::new`] asserts [`is_valid_staging_owner_name`], so in a `const`
/// a malformed name is a compile error rather than a runtime one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StagingOwner(&'static str);

impl StagingOwner {
    /// Declare an owner.
    ///
    /// # Panics
    ///
    /// If `name` fails [`is_valid_staging_owner_name`]. Evaluated in a
    /// `const` — the only way an owner is meant to be declared — that is
    /// a compile-time error.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        assert!(
            is_valid_staging_owner_name(name),
            "a staging owner name is 1..=32 bytes of [a-z0-9_]"
        );
        Self(name)
    }

    /// The owner's name, exactly as the adapter records it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for StagingOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// One staging entry as [`StatefulUploadStagingPort::list`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedUpload {
    /// The owner the entry was written under, or `None` when the entry
    /// records none — written before owners were recorded, or by
    /// something that is not this port. An entry with no owner has no
    /// liveness rule that can be asked about it, so a sweep must leave
    /// it alone.
    pub owner: Option<String>,
    /// The owner's session id.
    pub session_id: Uuid,
    /// When the entry's bytes were last written, or `None` when the
    /// adapter could not read it. An entry whose age is unknown cannot
    /// be shown to be old, so a sweep must leave it alone.
    pub last_written_at: Option<DateTime<Utc>>,
}

/// What [`StatefulUploadStagingPort::list`] could see.
///
/// The two variants are distinct on purpose. A staging area that does
/// not exist and one that exists and is empty both enumerate nothing,
/// and a sweep that cannot tell them apart reports "no orphans" while
/// it is looking at nothing at all — which is indistinguishable, from
/// the outside, from a sweep doing its job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagingListing {
    /// The staging area this adapter writes to does not exist, so
    /// nothing staged through it can be seen from here.
    Absent,
    /// The staging area exists; these are (up to the requested bound)
    /// its entries. Empty means empty.
    Present(Vec<StagedUpload>),
}

/// Outcome of one [`StatefulUploadStagingPort::append_at`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagingAppend {
    /// The staging file's physical length after the write — always
    /// `offset + <bytes written>`, because the write is positioned at
    /// `offset` and the adapter drops anything that was beyond it.
    pub total: u64,
    /// `stream` still had bytes when the `limit` was reached. The
    /// surplus was **not** written: the over-limit signal lives here,
    /// never in the file's length. A caller that cannot distinguish "the
    /// body exactly filled the budget" (legal) from "the body wanted
    /// more than the budget" (reject) has to encode that bit somewhere,
    /// and encoding it by letting one surplus byte land on disk makes
    /// the file exceed the very cap the budget expresses.
    pub truncated: bool,
}

/// Scratch-space port for chunks-in-flight during three-phase / chunked
/// stateful upload.
///
/// Distinct from [`StoragePort`](crate::ports::storage::StoragePort)
/// (CAS) by design: chunks are not content-addressable until the final
/// digest is known. Adapters stage under the `(owner, session UUID)`
/// pair; on finalize, the use case streams staging through
/// `StoragePort::put` (which computes the real hash) and calls
/// [`delete`](Self::delete) here to clean up.
///
/// Two writers that name different owners never address the same
/// entry, even for the same session UUID.
pub trait StatefulUploadStagingPort: Send + Sync {
    /// Write up to `limit` bytes from `stream` into `owner`'s staging
    /// entry for `session_id`, **starting at `offset`**. Creates the
    /// entry on first call, recording `owner` with it.
    ///
    /// # Position is asserted, not discovered
    ///
    /// `offset` is the caller's recorded progress for the session. The
    /// adapter writes there rather than at whatever the file's current
    /// end happens to be, which is what keeps the physical file from
    /// ever becoming the authority on how much of the upload has landed:
    ///
    /// - `offset == len(file)` — the ordinary case. The bytes extend the
    ///   file and `total` is `offset + n`.
    /// - `offset > len(file)` — a gap. The adapter writes **nothing**
    ///   and returns [`DomainError::Invariant`](crate::error::DomainError::Invariant):
    ///   filling the hole would put bytes the client never sent into the
    ///   middle of the content, and the finalize-time digest check would
    ///   then reject a blob whose body the registry itself corrupted.
    /// - `offset < len(file)` — bytes past the caller's recorded
    ///   progress, i.e. debris from an earlier write whose record update
    ///   never landed. The adapter truncates to `offset` before writing.
    ///   That is a repair, not data loss: the caller's record is the
    ///   authority and does not account for those bytes, so no finalize
    ///   can ever turn them into content.
    ///
    /// At most `limit` bytes are written. If `stream` has more,
    /// [`StagingAppend::truncated`] is set and the surplus is discarded,
    /// so the file's length never exceeds `offset + limit`.
    ///
    /// # Concurrency contract
    ///
    /// The port does **not** resolve concurrent writers and callers must
    /// not lean on it to. Two `append_at` calls racing on one
    /// `session_id` aim at the same `offset`, so the loser overwrites the
    /// winner's bytes rather than extending past them.
    ///
    /// **Callers MUST serialise `append_at` per session by claiming the
    /// byte range in their own session record BEFORE calling here.** The
    /// OCI use case advances the session record's `bytes_received` to
    /// `offset + limit` through
    /// [`EphemeralStore::compare_and_swap`](crate::ports::ephemeral_store::EphemeralStore::compare_and_swap)
    /// *first*, so the loser of a `PATCH` race is rejected having written
    /// nothing at all. Claiming the range **after** the write serialises
    /// nothing: both racers reach the port, both write, and the file ends
    /// up longer than either record claims — which then makes every
    /// subsequent cap check compute against a length that is already
    /// stale, and the file grows once more on each retry.
    ///
    /// What position-checked writing buys even where a caller gets that
    /// ordering wrong: the file is bounded by `offset + limit` instead of
    /// growing by the sum of the racers' lengths. That is a backstop, not
    /// a substitute for the claim.
    fn append_at(
        &self,
        owner: StagingOwner,
        session_id: Uuid,
        offset: u64,
        limit: u64,
        stream: Box<dyn AsyncRead + Send + Unpin>,
    ) -> BoxFuture<'_, DomainResult<StagingAppend>>;

    /// Open `owner`'s staging entry for `session_id` for reading.
    ///
    /// Returns an `AsyncRead` positioned at the start of the file.
    /// Missing → `DomainError::NotFound { entity: "stateful_upload_staging", .. }`.
    /// Used on finalize to stream staging bytes through
    /// `StoragePort::put` for hashing.
    fn stream_read(
        &self,
        owner: StagingOwner,
        session_id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>>;

    /// Remove `owner`'s staging entry for `session_id`.
    ///
    /// Idempotent — a missing file returns `Ok(())`. Finalize and GC
    /// races (both racing to delete the same session) are therefore
    /// benign.
    fn delete(&self, owner: StagingOwner, session_id: Uuid) -> BoxFuture<'_, DomainResult<()>>;

    /// Enumerate up to `max` staging entries currently held by the
    /// adapter, each with the owner it was written under and when it was
    /// last written.
    ///
    /// Bounded iteration — adapters MUST cap at `max` even if more entries
    /// exist. Entries that record an owner come before entries that do
    /// not, so entries no sweep may delete cannot crowd out, tick after
    /// tick, the ones it may. Beyond that the order is unspecified.
    ///
    /// [`StagingListing::Absent`] when the staging area itself does not
    /// exist — never an empty [`StagingListing::Present`], which means the
    /// area exists and holds nothing.
    fn list(&self, max: usize) -> BoxFuture<'_, DomainResult<StagingListing>>;
}

/// The owner's answer to "is this session still live?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLiveness {
    /// The owner still holds a session under this id: its staged bytes
    /// are in use and must not be reclaimed.
    Live,
    /// The owner holds no session under this id — it was finalized,
    /// cancelled, or expired. Its staged bytes, if any remain, belong to
    /// nobody.
    Ended,
}

/// The liveness half of a stateful-upload protocol, implemented by the
/// code that **writes** the protocol's sessions.
///
/// A staging sweep asks the owner of each entry whether the session the
/// bytes belong to is still live, instead of looking the session up
/// itself. The lookup needs the owner's session key, its record store
/// and its notion of expiry, and every one of those is the owner's
/// private detail: a second definition of any of them is a copy, and a
/// copy can drift without either side noticing. The sweep therefore
/// knows only an owner's [`StagingOwner`] name, and this answer.
///
/// An implementation must answer from the same key and the same store
/// its own session writes use. An `Err` is "cannot say", never
/// [`SessionLiveness::Ended`]: a sweep leaves the entry in place on an
/// error.
pub trait StagingOwnerLiveness: Send + Sync {
    /// The owner this implementation answers for — the same
    /// [`StagingOwner`] the owner's staging writes name.
    fn owner(&self) -> StagingOwner;

    /// The longest a session can stay live after its last staging write.
    ///
    /// A staging reclamation window shorter than this would treat the
    /// bytes of a session the owner still considers live as old enough
    /// to reclaim, so a sweep refuses to be constructed with one.
    fn session_lifetime(&self) -> Duration;

    /// Whether the owner still holds a live session under `session_id`.
    fn session_liveness(&self, session_id: Uuid) -> BoxFuture<'_, DomainResult<SessionLiveness>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time assertion that `StatefulUploadStagingPort` is
    /// dyn-compatible — adapters are held as
    /// `Arc<dyn StatefulUploadStagingPort>` at composition.
    #[test]
    fn port_is_dyn_compatible() {
        let _ = size_of::<&dyn StatefulUploadStagingPort>();
        let _ = size_of::<&dyn StagingOwnerLiveness>();
    }

    #[test]
    fn owner_name_charset_and_length_are_enforced() {
        assert!(is_valid_staging_owner_name("oci"));
        assert!(is_valid_staging_owner_name("oci_v3"));
        assert!(is_valid_staging_owner_name("lfs2"));
        assert!(is_valid_staging_owner_name(
            &"a".repeat(MAX_STAGING_OWNER_NAME_LEN)
        ));

        assert!(!is_valid_staging_owner_name(""));
        assert!(!is_valid_staging_owner_name(
            &"a".repeat(MAX_STAGING_OWNER_NAME_LEN + 1)
        ));
        // The adapter's separator and a UUID's hyphen must never occur
        // inside an owner, or a listed name would split ambiguously.
        assert!(!is_valid_staging_owner_name("oci.v3"));
        assert!(!is_valid_staging_owner_name("oci-v3"));
        assert!(!is_valid_staging_owner_name("OCI"));
        assert!(!is_valid_staging_owner_name("oci/x"));
        assert!(!is_valid_staging_owner_name("ocï"));
    }

    #[test]
    fn owner_round_trips_its_name() {
        const OWNER: StagingOwner = StagingOwner::new("oci");
        assert_eq!(OWNER.as_str(), "oci");
        assert_eq!(OWNER.to_string(), "oci");
        // The same constructor outside a const context, where the check
        // runs at run time rather than at compile time.
        let at_run_time = StagingOwner::new(std::hint::black_box("oci"));
        assert_eq!(at_run_time, OWNER);
    }

    #[test]
    #[should_panic(expected = "a staging owner name is 1..=32 bytes of [a-z0-9_]")]
    fn owner_refuses_a_malformed_name() {
        let name = String::from("Not.An-Owner");
        let leaked: &'static str = Box::leak(name.into_boxed_str());
        let _ = StagingOwner::new(leaked);
    }
}
