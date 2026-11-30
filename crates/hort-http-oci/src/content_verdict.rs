//! What an OCI read answers when a terminal verdict stands against the
//! **bytes** it would serve, rather than against the row it resolved.
//!
//! A scan verdict is a statement about content, so one repository's rows
//! over one checksum answer to one verdict, strictest winning. `artifacts`
//! is unique on `(repository_id, path)` and not on the checksum, and OCI
//! rows are name-scoped, so the same layer bound by two image names is two
//! rows with independent statuses — and the same bytes were served under
//! one name while a verdict stood against them under another.
//!
//! The rule itself is **not** here: it is one fold in the application
//! layer (`ArtifactUseCase::content_verdict`), asked by both download
//! gates, so it holds for every format rather than for the one that
//! noticed. This module is only the OCI mapping from its answer onto the
//! wire.
//!
//! # Where it is asked, and why not everywhere
//!
//! A content `GET` reaches `ArtifactUseCase::{download, download_range}`,
//! whose own gate is the authority and whose refusal is answered in the
//! right envelope by [`crate::download_refusal`]. Asking here as well
//! would put a second catalog read on every **served** pull, which is the
//! registry's hottest path. A `HEAD` reaches neither — it answers
//! existence and size and returns — so `HEAD` is where the pull handlers
//! ask, and a served `GET` still pays exactly one read.
//!
//! That split is also what keeps `HEAD` from advertising what `GET`
//! refuses. ADR 0062's rule is that hort advertises nothing it will not
//! serve, and a `HEAD` answering `200` beside a `GET` answering `403` is
//! that contradiction in its smallest form.
//!
//! # Which envelope
//!
//! The same one a *constituent's* terminal verdict already earns on the
//! manifest route — [`crate::manifests::terminal_constituent_response`],
//! called rather than re-stated. A `Rejected` verdict answers `403
//! DENIED` naming the digest, an indeterminate one `503 UNAVAILABLE`
//! with no `Retry-After` (that hold has no self-resolving deadline). Both
//! are envelopes these routes already send, so a client meets no shape it
//! does not know and learns nothing it would not have learned by asking
//! for the sibling name instead.
//!
//! The three **row-own** refusal shapes are untouched: the handlers' own
//! `QuarantineStatus` gates run first and return first, so every artifact
//! that was already being refused is refused in exactly the same code,
//! message and header as before, and the two `Quarantined` holds stay
//! indistinguishable beyond the presence of the header.
//!
//! # A question hort could not settle is not an answer in the content's
//! favour
//!
//! A failed resolution refuses with `500` (ADR 0007), exactly as the
//! manifest route's closure resolution does, and is **not** recorded as a
//! refused read: the refusal record is the register of artifacts hort
//! withheld on purpose, and a question it could not answer belongs in the
//! `error!` instead.

use std::sync::Arc;

use axum::response::{IntoResponse, Response};

use hort_domain::entities::artifact::Artifact;
use hort_domain::ports::constituent_status::TerminalConstituent;
use hort_http_core::context::AppContext;

use crate::error::OciError;
use crate::manifests::terminal_constituent_response;
use crate::refusal::RefusedRead;

/// The strongest terminal verdict standing against `artifact`'s bytes
/// inside its own repository.
///
/// `Ok(None)` is "nothing terminal binds these bytes" — the read
/// continues. `Err` carries the fail-closed answer for a resolution that
/// failed, already logged; the caller returns it.
///
/// Boxed because `Response` is well over the `clippy::result_large_err`
/// threshold, the same carry `resolve_digest_reference` makes.
pub(crate) async fn bytes_verdict(
    ctx: &Arc<AppContext>,
    artifact: &Artifact,
) -> Result<Option<TerminalConstituent>, Box<Response>> {
    match ctx.artifact_use_case.content_verdict(artifact).await {
        Ok(verdict) => Ok(verdict),
        Err(e) => {
            tracing::error!(
                artifact_id = %artifact.id,
                content_hash = %artifact.sha256_checksum,
                error = %e,
                "OCI read: the verdict over this content could not be resolved; refusing to \
                 serve it"
            );
            Err(Box::new(OciError::Internal.into_response()))
        }
    }
}

/// The refusal a read owes its caller when `constituent` names the
/// verdict standing against the bytes it asked for.
///
/// Delegates the mapping, so one state has one answer however it was
/// reached: the subject is the content's digest and the axis is recovered
/// the same way, whether the terminal verdict was found on something a
/// manifest *binds* or on the bytes the read *is*.
pub(crate) async fn refusal_for(
    ctx: &AppContext,
    artifact: &Artifact,
    constituent: &TerminalConstituent,
    refused: &RefusedRead<'_>,
) -> Response {
    terminal_constituent_response(
        ctx,
        artifact.repository_id,
        refused.repo_key,
        constituent,
        refused,
    )
    .await
}
