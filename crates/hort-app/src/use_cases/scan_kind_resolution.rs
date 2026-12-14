//! Shared "what does this artifact's own format handler say about its
//! bytes?" resolvers — the single definition of those lookups in the
//! application layer.
//!
//! Two questions, both answered by the handler and only asked here:
//!
//! - [`scan_shape_of`] — the shape the handler gives the row and the
//!   **payload layout** its format declares for that shape: how the bytes
//!   are put on disk for a scanner that reads them, and what they are read
//!   for. The shape travels beside the layout for attribution; the layout
//!   is what a scanner adapter executes.
//! - [`composition_role_of`] — the part the row plays in a composition,
//!   which is ADR 0064 D2's role half: it decides whether a finding's
//!   filesystem claim is about the filesystem the artifact *is* or about
//!   one it is a constituent of
//!   ([`Finding::may_condemn_artifact`](hort_domain::types::Finding::may_condemn_artifact)),
//!   and whether an *absent* assessment of that surface holds the row
//!   ([`NotAnalysable::gates_release`](hort_domain::ports::scanner::NotAnalysable::gates_release)).
//!
//! Four call sites need the role — the scan run, the tighten and loosen
//! directions of the policy re-evaluation pass, and the curator's
//! single-artifact re-evaluation — and all four must get the same answer
//! for one row, or a verdict re-taken over stored findings answers a
//! different question from the one the fresh scan answered.
//!
//! **The handler decides; these functions only ask it.** Re-deriving the
//! shape from a path prefix would be a second copy of
//! [`FormatHandler::scan_kind`], re-deriving the layout from a shape would
//! be a second copy of the format's materialisation capability
//! ([`FormatHandler::payload_materialisation`]), and re-deriving the role
//! from a shape or a format key would be a second copy of the format's
//! composite capability ([`FormatHandler::composite_format`]). The role is the one
//! input ADR 0064 D2's loosening is scoped by — a second copy that drifted
//! would hand a format a decision nobody took, silently, with the findings
//! still recorded and simply no longer gating. This is the shape
//! `crates/hort-app/tests/https_rule_is_single_sourced.rs` exists to
//! prevent one axis over.
//!
//! The registry key is the repository's format rendered with
//! `RepositoryFormat::to_string()` — the same string the ingest-time
//! scan enqueue writes onto `jobs.format`, so the scan run and a later
//! re-evaluation of the same row look the handler up under one key.

use std::collections::HashMap;
use std::sync::Arc;

use hort_domain::entities::artifact::Artifact;
use hort_domain::ports::format_handler::{payload_layout_of, FormatHandler};
use hort_domain::types::{ArtifactKind, CompositionRole, PayloadLayout};

/// The shape `format`'s registered [`FormatHandler`] gives `artifact`, and
/// the payload layout the format declares for that shape.
///
/// Both halves come from one classification, so the layout a scanner is
/// handed is always the one declared for the shape the target names.
///
/// `(ArtifactKind::Other, None)` when no handler claims `format`. That is
/// not a fallback standing in for an answer nobody could give — it is the
/// handler registry's honest answer: no format declares how these bytes
/// are laid out, so no scanner materialises them, and a scanner handed the
/// row reports it had nothing to analyse. It decides the materialisation
/// only: the role such a row plays is [`composition_role_of`]'s answer,
/// which for an unregistered format is *neither*.
pub(crate) fn scan_shape_of(
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
    format: &str,
    artifact: &Artifact,
) -> (ArtifactKind, Option<PayloadLayout>) {
    handlers
        .get(format)
        .map_or((ArtifactKind::Other, None), |h| {
            let kind = h.scan_kind(artifact);
            (kind, payload_layout_of(h.as_ref(), kind, artifact))
        })
}

/// The part `artifact` plays in a composition, as `format`'s registered
/// [`FormatHandler`] answers it through its composite capability for the
/// shape its own [`FormatHandler::scan_kind`] gives the row
/// ([`CompositionRole::of`]).
///
/// [`CompositionRole::Neither`] when no handler claims `format` — the same
/// answer a registered format without the capability gives every row. It
/// is not a fallback standing in for an answer nobody could give: with no
/// handler there is no composite capability, so there is no composition
/// for any obligation to move to, and every finding on the row keeps the
/// authority it would have anywhere else. A role invented in the other
/// direction would move an obligation off a row onto a composition no
/// handler supplies.
pub(crate) fn composition_role_of(
    handlers: &HashMap<String, Arc<dyn FormatHandler>>,
    format: &str,
    artifact: &Artifact,
) -> CompositionRole {
    handlers.get(format).map_or(CompositionRole::Neither, |h| {
        CompositionRole::of(h.as_ref(), h.scan_kind(artifact))
    })
}
