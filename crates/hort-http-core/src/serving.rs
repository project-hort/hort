//! The serving protocol a route tree implements.
//!
//! A serving crate's routes resolve repositories by the key in their URL,
//! and every such resolution is scoped by the formats that crate's
//! protocol speaks ([`AppContext::served_by`]). Where the resolution is a
//! type rather than a call — the repository-access extractors in
//! [`crate::authz`] — the protocol is a type parameter, so an extractor
//! that does not name its protocol does not compile.
//!
//! [`AppContext::served_by`]: crate::context::AppContext::served_by

use hort_domain::entities::repository::RepositoryFormat;

/// A serving protocol: the format its handler speaks as its own.
///
/// Implemented by a unit marker type in each serving crate, with
/// [`Self::FORMAT`] set to the crate's own protocol constant.
pub trait ServingProtocol: Send + Sync + 'static {
    /// The protocol's own format — the key its served set is derived under.
    const FORMAT: RepositoryFormat;

    /// Whether this crate's routes serve a `type: virtual` repository —
    /// branch on it into member resolution (ADR 0031) — rather than
    /// answering for its own artifacts only.
    ///
    /// Serving a virtual is the crate's capability, not the format
    /// handler's: the member walk runs in the inbound crate that serves the
    /// format. So the crate states *whether*, here, and never *which
    /// formats* — a virtual may be declared with every format its served
    /// set holds, the registry-derived set the routes already resolve
    /// repositories through, aliases included. Required rather than
    /// defaulted, so a crate that serves no virtual says so rather than
    /// leaving an absence for someone to notice.
    const SERVES_VIRTUAL: bool;
}
