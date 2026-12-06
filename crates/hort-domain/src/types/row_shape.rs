//! The shape of a stored row as a content-scan backend sees it — the key a
//! backend's claim "I produce a verdict for rows like this" is stated over.
//!
//! A [`RowShape`] is two facts, both resolved from the row's own format
//! handler and neither from the row's bytes:
//!
//! - the row's [`CompositionRole`] — whether it is a constituent of a
//!   composition, the composition itself, or neither;
//! - the row's materialisation layout with every **name** erased
//!   ([`LayoutKey`]), or `None` when the format declares no layout for it.
//!
//! # Why names are erased
//!
//! A [`PayloadLayout`] names paths — the leaf a single file is written under,
//! the directory a tree is planted beneath — and those names come from the
//! row: a Maven jar keeps its own file name, an npm tarball is planted under
//! its own package name. That is the only place an artifact enters a layout.
//! A backend's claim never depends on a name (Trivy picks its target from
//! what the bytes are read for, not from what they are called), and the set
//! of shapes a format can produce has to be statable **without** an artifact
//! in hand — the apply path that asks it has none. So the key keeps
//! everything a layout says except its names, and two rows that differ only
//! in what they are called have one shape.
//!
//! # Why the role is part of the key
//!
//! The composition row is verdicted by assembling the composition, not by
//! materialising the row's own bytes: an OCI image manifest has no layout and
//! still carries the only verdict its image gets (ADR 0064 D4). A claim keyed
//! on the layout alone would answer "nothing to read" for it, and a gate
//! reading that answer would skip the one scan able to clear the image —
//! held fail-closed with nothing able to release it. Carrying the role lets a
//! backend claim the composition **by role**, before and independently of
//! any layout a format ships.
//!
//! # The shapes a format can store, with no row in hand
//!
//! "Which backends cover this format?" is asked per format — at apply time,
//! by a policy that names no artifact — so it needs every shape the format's
//! rows can have rather than the shape of one row. That is
//! [`RowShape::range_of`], and it is a derivation, not a list the format
//! keeps: each [`ArtifactKind`] is put to the same two capabilities a row
//! being scanned is put to — the role through
//! [`CompositionRole::of`], the layout through
//! [`layout_rule_of`] — so a format's range moves exactly when what its
//! rows are handed moves.

use crate::ports::format_handler::{layout_rule_of, FormatHandler};
use crate::types::payload_layout::{ArchiveContainer, EvidenceClasses, PayloadLayout};
use crate::types::{ArtifactKind, CompositionRole, PayloadShape, Placement};

/// Where an unpacked tree is planted, with the directory's name erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlacementKey {
    /// [`Placement::AtRoot`].
    AtRoot,
    /// [`Placement::Under`], whatever the directory is called.
    Under,
}

/// How a row's bytes unpack, with every name erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShapeKey {
    /// [`PayloadShape::SingleFile`], whatever the leaf is called.
    SingleFile,
    /// [`PayloadShape::Tree`] — the container and the kind of placement.
    Tree {
        /// What the bytes are packed in.
        container: ArchiveContainer,
        /// Where the unpacked tree goes, unnamed.
        placement: PlacementKey,
    },
    /// [`PayloadShape::Opaque`].
    Opaque,
}

/// A [`PayloadLayout`] with every name erased — see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LayoutKey {
    /// How the bytes unpack.
    pub shape: ShapeKey,
    /// What the bytes are read for — kept whole, because it is what a
    /// backend chooses its invocation by.
    pub evidence: EvidenceClasses,
}

impl LayoutKey {
    /// The key of `layout`: the same statement, without its names.
    #[must_use]
    pub fn of(layout: &PayloadLayout) -> Self {
        let shape = match layout.shape() {
            PayloadShape::SingleFile { .. } => ShapeKey::SingleFile,
            PayloadShape::Tree {
                container,
                placement,
            } => ShapeKey::Tree {
                container: *container,
                placement: match placement {
                    Placement::AtRoot => PlacementKey::AtRoot,
                    Placement::Under(_) => PlacementKey::Under,
                },
            },
            PayloadShape::Opaque => ShapeKey::Opaque,
        };
        Self {
            shape,
            evidence: layout.evidence(),
        }
    }
}

/// A stored row as a content-scan backend sees it — the row's
/// [`CompositionRole`] and its name-free layout. See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowShape {
    /// The row's part in a composition.
    pub role: CompositionRole,
    /// The row's layout without its names; `None` when the row's format
    /// declares no layout for it.
    pub layout: Option<LayoutKey>,
}

impl RowShape {
    /// The shape of a row with `role` whose format declared `layout`.
    #[must_use]
    pub fn new(role: CompositionRole, layout: Option<&PayloadLayout>) -> Self {
        Self {
            role,
            layout: layout.map(LayoutKey::of),
        }
    }

    /// Every shape a row stored under `handler` can have — stated with no
    /// row in hand. See the module docs.
    ///
    /// **Complete**: a row's shape is its role and the key of its layout,
    /// both answered for the kind the handler gave it, and a layout's key is
    /// its rule's whatever the row is called ([`LayoutRule::key`]) — so for
    /// every kind there is, the shape any row of that kind has is here.
    ///
    /// **Exact where the format is**: a kind the handler never gives a row
    /// has no layout and no role under it — a format's layout and its
    /// composite capability answer only for their own shapes — so it reads
    /// as the format's unclassified shape, `(Neither, no layout)`, which
    /// every format stores: whatever its handler does not classify is
    /// [`ArtifactKind::Other`]. A format that declared a layout for a kind
    /// it never stores would put that layout's shape here; the compiled-in
    /// handlers are held against that in `hort-formats`.
    ///
    /// In [`ArtifactKind::ALL`] order of each shape's first kind, each
    /// shape once.
    ///
    /// [`LayoutRule::key`]: crate::types::LayoutRule::key
    #[must_use]
    pub fn range_of(handler: &dyn FormatHandler) -> Vec<Self> {
        let mut range: Vec<Self> = Vec::new();
        for kind in ArtifactKind::ALL {
            let shape = Self {
                role: CompositionRole::of(handler, kind),
                layout: layout_rule_of(handler, kind).map(|rule| rule.key()),
            };
            if !range.contains(&shape) {
                range.push(shape);
            }
        }
        range
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::payload_layout::{EvidenceClass, PathSegment, RelativePath};

    fn installed() -> EvidenceClasses {
        EvidenceClasses::only(EvidenceClass::Installed)
    }

    /// Every arm of the layout maps to the key that names the same
    /// statement, and the evidence set travels unchanged.
    #[test]
    fn a_layout_key_keeps_every_fact_but_the_names() {
        let declaration = EvidenceClasses::only(EvidenceClass::Declaration);
        let cases = [
            (
                PayloadLayout::new(
                    PayloadShape::SingleFile {
                        leaf: PathSegment::literal("pom.xml"),
                    },
                    declaration,
                ),
                LayoutKey {
                    shape: ShapeKey::SingleFile,
                    evidence: declaration,
                },
            ),
            (
                PayloadLayout::new(
                    PayloadShape::Tree {
                        container: ArchiveContainer::Zip,
                        placement: Placement::AtRoot,
                    },
                    installed(),
                ),
                LayoutKey {
                    shape: ShapeKey::Tree {
                        container: ArchiveContainer::Zip,
                        placement: PlacementKey::AtRoot,
                    },
                    evidence: installed(),
                },
            ),
            (
                PayloadLayout::new(
                    PayloadShape::Tree {
                        container: ArchiveContainer::GzipTar,
                        placement: Placement::Under(
                            RelativePath::new(vec![PathSegment::literal("node_modules")])
                                .expect("one segment"),
                        ),
                    },
                    installed(),
                ),
                LayoutKey {
                    shape: ShapeKey::Tree {
                        container: ArchiveContainer::GzipTar,
                        placement: PlacementKey::Under,
                    },
                    evidence: installed(),
                },
            ),
            (
                PayloadLayout::new(PayloadShape::Opaque, installed()),
                LayoutKey {
                    shape: ShapeKey::Opaque,
                    evidence: installed(),
                },
            ),
        ];
        for (layout, key) in cases {
            assert_eq!(LayoutKey::of(&layout), key, "{layout:?}");
        }
    }

    /// Two rows that differ only in what they are called have one shape:
    /// the key is what lets a format's shapes be stated without an artifact.
    #[test]
    fn rows_that_differ_only_in_their_names_have_one_shape() {
        let jar = |leaf: &'static str| {
            PayloadLayout::new(
                PayloadShape::SingleFile {
                    leaf: PathSegment::literal(leaf),
                },
                installed(),
            )
        };
        assert_eq!(
            RowShape::new(CompositionRole::Neither, Some(&jar("a-1.0.jar"))),
            RowShape::new(CompositionRole::Neither, Some(&jar("b-2.0.jar"))),
        );
    }

    /// The role is part of the key, so a composition with no layout is a
    /// shape of its own rather than the same answer as any unlaid-out row.
    #[test]
    fn a_composition_with_no_layout_is_not_any_other_unlaid_out_row() {
        let composition = RowShape::new(CompositionRole::Composition, None);
        assert_eq!(composition.role, CompositionRole::Composition);
        assert_eq!(composition.layout, None);
        assert_ne!(composition, RowShape::new(CompositionRole::Neither, None));
        assert_ne!(
            composition,
            RowShape::new(CompositionRole::Constituent, None)
        );
    }

    // ---- the range ------------------------------------------------------

    mod range {
        use super::*;
        use crate::entities::artifact::Artifact;
        use crate::error::{DomainError, DomainResult};
        use crate::ports::format_handler::{
            payload_layout_of, CompositeFormat, PayloadMaterialisation,
        };
        use crate::types::composition_role::doubles::{artifact_at, NoCapability};
        use crate::types::{ArtifactCoords, LayoutRule, PlacementRule, ShapeRule};

        fn declaration() -> EvidenceClasses {
            EvidenceClasses::only(EvidenceClass::Declaration)
        }

        /// The three members every handler must have; never reached by a
        /// range question, and called by [`the_doubles_answer_their_required_members`].
        macro_rules! required_members {
            ($key:literal) => {
                fn format_key(&self) -> &str {
                    $key
                }
                fn parse_download_path(&self, path: &str) -> DomainResult<ArtifactCoords> {
                    Err(DomainError::Validation(path.to_owned()))
                }
                fn normalize_name(&self, name: &str) -> String {
                    name.to_owned()
                }
            };
        }

        /// A format laid out the way an OCI repository is: the blob is an
        /// opaque constituent, the manifest the composition with no layout.
        struct LaidOutImage;

        impl FormatHandler for LaidOutImage {
            required_members!("laid-out-image");
            fn composite_format(&self) -> Option<&dyn CompositeFormat> {
                Some(self)
            }
            fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
                Some(self)
            }
        }

        impl CompositeFormat for LaidOutImage {
            fn composition_kind(&self) -> ArtifactKind {
                ArtifactKind::OciManifest
            }
            fn is_constituent_kind(&self, kind: ArtifactKind) -> bool {
                kind == ArtifactKind::OciBlob
            }
        }

        impl PayloadMaterialisation for LaidOutImage {
            fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
                (kind == ArtifactKind::OciBlob)
                    .then(|| LayoutRule::new(ShapeRule::Opaque, installed()))
            }
        }

        fn leaf_named_after(row: &Artifact) -> PathSegment {
            PathSegment::new(&row.path).unwrap_or(PathSegment::literal("fallback"))
        }

        fn directory_named_after(row: &Artifact) -> RelativePath {
            RelativePath::new(vec![
                PathSegment::literal("installed"),
                leaf_named_after(row),
            ])
            .expect("two segments")
        }

        /// A format whose layouts carry names, each read off the row: the
        /// range has to hold one shape per rule however its rows are called.
        struct NamesItsRows;

        impl FormatHandler for NamesItsRows {
            required_members!("names-its-rows");
            fn payload_materialisation(&self) -> Option<&dyn PayloadMaterialisation> {
                Some(self)
            }
        }

        impl PayloadMaterialisation for NamesItsRows {
            fn layout(&self, kind: ArtifactKind) -> Option<LayoutRule> {
                match kind {
                    ArtifactKind::MavenJar => Some(LayoutRule::new(
                        ShapeRule::SingleFile {
                            leaf: leaf_named_after,
                        },
                        installed(),
                    )),
                    ArtifactKind::NpmTarball => Some(LayoutRule::new(
                        ShapeRule::Tree {
                            container: ArchiveContainer::GzipTar,
                            placement: PlacementRule::Under(directory_named_after),
                        },
                        installed(),
                    )),
                    ArtifactKind::CargoCrate => Some(LayoutRule::new(
                        ShapeRule::Tree {
                            container: ArchiveContainer::Zip,
                            placement: PlacementRule::AtRoot,
                        },
                        declaration(),
                    )),
                    ArtifactKind::MavenPom
                    | ArtifactKind::PyWheel
                    | ArtifactKind::PySdist
                    | ArtifactKind::OciBlob
                    | ArtifactKind::OciManifest
                    | ArtifactKind::Other => None,
                }
            }
        }

        #[test]
        fn the_doubles_answer_their_required_members() {
            for (double, key) in [
                (&LaidOutImage as &dyn FormatHandler, "laid-out-image"),
                (&NamesItsRows, "names-its-rows"),
            ] {
                assert_eq!(double.format_key(), key);
                assert_eq!(double.normalize_name("n"), "n");
                assert!(double.parse_download_path("p").is_err());
            }
        }

        fn unlaid_out() -> RowShape {
            RowShape::new(CompositionRole::Neither, None)
        }

        /// A format with neither capability stores one shape: whatever it
        /// is handed is unclassified and has nothing to read.
        #[test]
        fn a_format_with_no_capability_stores_only_the_unclassified_shape() {
            assert_eq!(RowShape::range_of(&NoCapability), [unlaid_out()]);
        }

        /// The composing format's range is its two roles plus the
        /// unclassified shape every format stores — and the composition is
        /// in it with no layout, which is the row a backend claims by role.
        #[test]
        fn a_composing_format_stores_its_constituent_its_composition_and_the_rest() {
            assert_eq!(
                RowShape::range_of(&LaidOutImage),
                [
                    unlaid_out(),
                    RowShape {
                        role: CompositionRole::Constituent,
                        layout: Some(LayoutKey {
                            shape: ShapeKey::Opaque,
                            evidence: installed(),
                        }),
                    },
                    RowShape::new(CompositionRole::Composition, None),
                ]
            );
        }

        /// Each rule is one shape, its names erased; a kind the format
        /// never lays out reads as the unclassified shape, once.
        #[test]
        fn each_layout_rule_is_one_name_free_shape() {
            let laid_out = |shape, evidence| RowShape {
                role: CompositionRole::Neither,
                layout: Some(LayoutKey { shape, evidence }),
            };
            assert_eq!(
                RowShape::range_of(&NamesItsRows),
                [
                    laid_out(ShapeKey::SingleFile, installed()),
                    unlaid_out(),
                    laid_out(
                        ShapeKey::Tree {
                            container: ArchiveContainer::GzipTar,
                            placement: PlacementKey::Under,
                        },
                        installed()
                    ),
                    laid_out(
                        ShapeKey::Tree {
                            container: ArchiveContainer::Zip,
                            placement: PlacementKey::AtRoot,
                        },
                        declaration()
                    ),
                ]
            );
        }

        /// **Complete**: every row's shape, whatever the row is called and
        /// whatever kind it was given, is one the range holds — the shape
        /// the scan run hands a backend is one the per-format question saw.
        #[test]
        fn every_rows_shape_is_in_its_formats_range() {
            let rows = [
                artifact_at("a-1.0.jar"),
                artifact_at("b"),
                artifact_at("not/a/segment"),
            ];
            let mut checked = 0;
            for handler in [
                &NoCapability as &dyn FormatHandler,
                &LaidOutImage,
                &NamesItsRows,
            ] {
                let range = RowShape::range_of(handler);
                for kind in ArtifactKind::ALL {
                    for row in &rows {
                        let shape = RowShape::new(
                            CompositionRole::of(handler, kind),
                            payload_layout_of(handler, kind, row).as_ref(),
                        );
                        assert!(range.contains(&shape), "{kind} {shape:?}");
                        checked += 1;
                    }
                }
            }
            assert_eq!(checked, 3 * 9 * 3);
        }
    }
}
