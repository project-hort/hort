//! A stored row's part in a composition — the role ADR 0064 reads when it
//! decides whether a statement about a filesystem is about this row or about
//! the composition above it.
//!
//! Three answers and no fourth: a row is a **constituent** of a composition,
//! **the composition** itself, or **neither**. What each answer *means* for
//! release stays where ADR 0064 put it —
//! [`Finding::may_condemn_artifact`](crate::types::Finding::may_condemn_artifact)
//! and
//! [`NotAnalysable::gates_release`](crate::ports::scanner::NotAnalysable::gates_release)
//! read [`CompositionRole::is_constituent`] and nothing else. What this module
//! decides is **where the answer comes from**: from the format's composite
//! capability, or from nothing.
//!
//! # Why a role follows from a capability and is never declared
//!
//! A constituent's filesystem findings do not condemn it, because the
//! obligation to answer for that filesystem moves up to the composition, which
//! is assessed as one unit and carries the verdict (ADR 0064 D2, D4). That move
//! is sound only where the composition exists. A row called a constituent by a
//! format that has no composition hands its obligation to something that can
//! never be assessed: its filesystem findings never condemn it and no
//! abstention ever holds it. One declared value would be enough to let a format
//! out of condemnation.
//!
//! So [`CompositionRole::of`] reaches [`CompositionRole::Constituent`] only
//! through [`FormatHandler::composite_format`], and a [`CompositeFormat`]
//! cannot be implemented without naming its composition —
//! [`CompositeFormat::composition_kind`] has no default. The implementation
//! that makes a row a constituent is, by construction, the implementation that
//! supplies the composition the obligation moves to. A format without the
//! capability has no composition roles at all: every row it stores is
//! [`CompositionRole::Neither`], and a filesystem finding on it decides that
//! row.
//!
//! # How a row's shape reaches the question
//!
//! The input is the row's [`ArtifactKind`] — what the row's own format handler
//! said its bytes are ([`FormatHandler::scan_kind`]) — and nothing else. The
//! role is a function of that shape and of the capability, so it is never
//! re-derived from a path, and a row's role and the materialisation its scan
//! was given cannot disagree about which shape the row has.

use crate::ports::format_handler::{CompositeFormat, FormatHandler};
use crate::types::ArtifactKind;

/// A stored row's part in a composition hort assesses as one unit
/// (ADR 0064 D1).
///
/// Obtained from [`Self::of`]; a production caller never names a variant to
/// decide a row, because the variant a row has is its format's statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositionRole {
    /// One step in building a composition whose assessment, not this row's
    /// own, is the unit of filesystem assessment. An OCI layer blob today: a
    /// later layer adds packages an earlier one cannot be read for, and
    /// removes packages it carries, so what is installed in a layer's
    /// isolated tree is a statement about a tree nothing runs.
    Constituent,
    /// The row that **is** the composition: assessed as one unit, and the row
    /// the composite verdict is carried on (ADR 0064 D4). An OCI manifest
    /// today. It is not a constituent of itself — moving its filesystem
    /// verdict away would leave no row holding one.
    Composition,
    /// No part in any composition. Every row of a format without the
    /// composite capability, and every row of a composing format whose shape
    /// that format names as neither.
    Neither,
}

impl CompositionRole {
    /// The role a row of shape `kind` has under `handler` — the single place
    /// a role is resolved.
    ///
    /// `kind` is what `handler`'s own [`FormatHandler::scan_kind`] said about
    /// the row. The answer follows from the capability and from nothing the
    /// format can declare beside it:
    ///
    /// - no [`FormatHandler::composite_format`] → [`Self::Neither`], for
    ///   every shape;
    /// - the shape the capability names as its composition →
    ///   [`Self::Composition`], asked **first**, so a capability that also
    ///   called that shape a constituent cannot make the composition shed
    ///   its obligation onto itself;
    /// - a shape the capability calls a constituent → [`Self::Constituent`];
    /// - any other shape → [`Self::Neither`].
    #[must_use]
    pub fn of(handler: &dyn FormatHandler, kind: ArtifactKind) -> Self {
        let Some(composite) = handler.composite_format() else {
            return Self::Neither;
        };
        Self::under(composite, kind)
    }

    /// The role `kind` has under a format that does compose.
    fn under(composite: &dyn CompositeFormat, kind: ArtifactKind) -> Self {
        if kind == composite.composition_kind() {
            Self::Composition
        } else if composite.is_constituent_kind(kind) {
            Self::Constituent
        } else {
            Self::Neither
        }
    }

    /// Whether a row with this role hands its filesystem obligation to the
    /// composition above it (ADR 0064 D2) — the one thing a role means for
    /// release, read by both the finding predicate and the abstention
    /// predicate so the two cannot disagree about one row.
    ///
    /// Exhaustive with no wildcard arm: a fourth role has to state which
    /// side of the line it is on before it compiles.
    #[must_use]
    pub const fn is_constituent(&self) -> bool {
        match self {
            Self::Constituent => true,
            Self::Composition | Self::Neither => false,
        }
    }
}

/// Format-handler doubles shared by the tests that prove a role is reachable
/// only through the capability — here, and against the predicate the
/// fail-open case ran through in `types::finding`.
#[cfg(test)]
pub(crate) mod doubles {
    use crate::entities::artifact::{Artifact, QuarantineStatus};
    use crate::entities::repository::RepositoryFormat;
    use crate::error::DomainResult;
    use crate::ports::format_handler::{CompositeFormat, FormatHandler};
    use crate::types::{ArtifactCoords, ArtifactKind};

    /// An artifact row good enough to classify and to name a layout after.
    /// Only `path`, `name` and `content_type` carry any signal; the rest
    /// exists to satisfy the struct.
    pub(crate) fn artifact_at(path: &str) -> Artifact {
        Artifact {
            id: uuid::Uuid::nil(),
            repository_id: uuid::Uuid::nil(),
            name: "x".into(),
            name_as_published: "x".into(),
            version: Some("1.0.0".into()),
            path: path.into(),
            size_bytes: 1,
            sha256_checksum: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .parse()
                .unwrap(),
            sha1_checksum: None,
            md5_checksum: None,
            content_type: "application/octet-stream".into(),
            quarantine_status: QuarantineStatus::None,
            rejection_reason: None,
            quarantine_window_start: None,
            quarantine_deadline: None,
            provenance_hold_indefinite: false,
            deleted_at: None,
            upstream_published_at: None,
            uploaded_by: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn coords() -> ArtifactCoords {
        ArtifactCoords {
            name: "x".into(),
            name_as_published: "x".into(),
            version: None,
            path: "x".into(),
            format: RepositoryFormat::Generic,
            metadata: serde_json::Value::Null,
        }
    }

    /// The three required members every double shares.
    macro_rules! required_members {
        () => {
            fn format_key(&self) -> &str {
                "double"
            }
            fn parse_download_path(&self, _path: &str) -> DomainResult<ArtifactCoords> {
                Ok(coords())
            }
            fn normalize_name(&self, name: &str) -> String {
                name.to_owned()
            }
        };
    }

    /// A format that does not compose: it inherits the `None` accessor.
    pub(crate) struct NoCapability;

    impl FormatHandler for NoCapability {
        required_members!();
    }

    /// A format composed the way an OCI image is: the manifest is the
    /// composition and a blob is a constituent.
    pub(crate) struct LayeredImage;

    impl FormatHandler for LayeredImage {
        required_members!();
        fn composite_format(&self) -> Option<&dyn CompositeFormat> {
            Some(self)
        }
    }

    impl CompositeFormat for LayeredImage {
        fn composition_kind(&self) -> ArtifactKind {
            ArtifactKind::OciManifest
        }
        fn is_constituent_kind(&self, kind: ArtifactKind) -> bool {
            kind == ArtifactKind::OciBlob
        }
    }

    /// The adversarial capability: it calls **every** shape a constituent,
    /// its own composition included — the most a format could try in order
    /// to have no row it answers for.
    pub(crate) struct ClaimsEveryShape;

    impl FormatHandler for ClaimsEveryShape {
        required_members!();
        fn composite_format(&self) -> Option<&dyn CompositeFormat> {
            Some(self)
        }
    }

    impl CompositeFormat for ClaimsEveryShape {
        fn composition_kind(&self) -> ArtifactKind {
            ArtifactKind::NpmTarball
        }
        fn is_constituent_kind(&self, _kind: ArtifactKind) -> bool {
            true
        }
    }

    /// Every double, for the sweeps that must hold of any implementation.
    pub(crate) fn every_double() -> [&'static dyn FormatHandler; 3] {
        [&NoCapability, &LayeredImage, &ClaimsEveryShape]
    }

    /// The doubles' required members are never reached by a role
    /// question; called here so a double is not a stretch of untested
    /// code.
    #[test]
    fn the_doubles_answer_their_required_members() {
        for double in every_double() {
            assert_eq!(double.format_key(), "double");
            assert_eq!(double.normalize_name("n"), "n");
            assert_eq!(
                double.parse_download_path("p").map(|c| c.name).ok(),
                Some("x".into())
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::doubles::{every_double, ClaimsEveryShape, LayeredImage, NoCapability};
    use super::*;

    /// `None` means no composition roles at all — not "declared neither",
    /// but nothing to declare — for every shape there is.
    #[test]
    fn a_format_without_the_capability_has_no_role_for_any_shape() {
        for kind in ArtifactKind::ALL {
            assert_eq!(
                CompositionRole::of(&NoCapability, kind),
                CompositionRole::Neither,
                "{kind}: a format without the composite capability has no composition"
            );
        }
    }

    /// A composing format answers all three roles, each from its own
    /// answer, and every shape it names as neither stays neither.
    #[test]
    fn a_composing_format_answers_constituent_composition_and_neither() {
        for kind in ArtifactKind::ALL {
            let expected = match kind {
                ArtifactKind::OciBlob => CompositionRole::Constituent,
                ArtifactKind::OciManifest => CompositionRole::Composition,
                _ => CompositionRole::Neither,
            };
            assert_eq!(CompositionRole::of(&LayeredImage, kind), expected, "{kind}");
        }
    }

    /// **The composition is asked first.** A capability that calls its own
    /// composition a constituent still has a composition, so the row the
    /// obligation moves to cannot shed it onto itself.
    #[test]
    fn a_capability_cannot_make_its_composition_a_constituent() {
        assert_eq!(
            CompositionRole::of(&ClaimsEveryShape, ArtifactKind::NpmTarball),
            CompositionRole::Composition
        );
        assert_eq!(
            CompositionRole::of(&ClaimsEveryShape, ArtifactKind::OciBlob),
            CompositionRole::Constituent
        );
    }

    /// **The fail-open case ADR 0064's 2026-12-05 amendment closes is
    /// unreachable, for any implementation.** A constituent answer is
    /// reachable only where the same format also answers *composition* for
    /// some shape — the row the constituent's filesystem obligation moves
    /// to. Swept over every double, the adversarial one included, and over
    /// every shape; the counter-assertions keep the sweep from passing on a
    /// set of doubles none of which ever answers `Constituent`.
    #[test]
    fn a_constituent_is_reachable_only_beside_a_composition() {
        let mut constituents = 0;
        for double in every_double() {
            let roles: Vec<CompositionRole> = ArtifactKind::ALL
                .into_iter()
                .map(|kind| CompositionRole::of(double, kind))
                .collect();
            if roles.contains(&CompositionRole::Constituent) {
                constituents += 1;
                assert!(
                    double.composite_format().is_some(),
                    "a constituent was answered without the composite capability"
                );
                assert!(
                    roles.contains(&CompositionRole::Composition),
                    "a constituent was answered with no composition for its obligation \
                     to move to: {roles:?}"
                );
            }
        }
        assert_eq!(
            constituents, 2,
            "two doubles compose; the sweep proved nothing if neither answered constituent"
        );
    }

    /// The one thing a role means for release, over every role.
    #[test]
    fn only_a_constituent_hands_its_filesystem_obligation_upward() {
        assert!(CompositionRole::Constituent.is_constituent());
        assert!(!CompositionRole::Composition.is_constituent());
        assert!(!CompositionRole::Neither.is_constituent());
    }
}
