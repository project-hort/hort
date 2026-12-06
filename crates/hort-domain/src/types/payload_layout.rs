//! How a format's stored bytes are put on disk for a content scanner, and
//! what they are read **for** — the vocabulary of the
//! [`PayloadMaterialisation`](crate::ports::format_handler::PayloadMaterialisation)
//! capability.
//!
//! A scanner like Trivy selects its analyzers by file name, extension and
//! directory layout and does not open archives in filesystem mode, so the
//! bytes alone say nothing to it: a Java archive has to keep its
//! extension, a POM has to be called by its project-file name, an npm
//! tarball has to be planted where an installed package lives. Those are
//! facts about the **format**, and a format states them here — as data a
//! scanner adapter executes, never as I/O the format performs. Opening the
//! bytes, bounding the extraction and choosing where on disk the tree lives
//! stay with the adapter, which is why nothing in this module names a
//! filesystem location: every path in it is relative and is joined onto a
//! root only the adapter holds.
//!
//! # Two facts, and a third that is not here
//!
//! A [`PayloadLayout`] carries two facts, both the format's:
//!
//! - **Shape** — how the bytes unpack: one file under a name the format
//!   chooses ([`PayloadShape::SingleFile`]), an archive unpacked into a
//!   tree ([`PayloadShape::Tree`]), or bytes whose container the format
//!   cannot name and the consumer has to recognise itself
//!   ([`PayloadShape::Opaque`]).
//! - **Evidence classes** — what the bytes are read for, in the
//!   ecosystem's own terms: a [`EvidenceClass::Declaration`] of what a
//!   build will use (a manifest, a lockfile), or the
//!   [`EvidenceClass::Installed`] metadata of something already built. A
//!   **set**, never a single value, because one artifact can carry both.
//!
//! The third fact — which scanner *invocation* reads which class — is the
//! backend's and is deliberately absent. Trivy reads a declaration under
//! one subcommand and installed metadata under another; another backend
//! would draw that line differently or not at all. A format that named a
//! subcommand would be making a statement about a scanner it does not
//! know, so the map from class to invocation stays in the adapter, and a
//! layout's invocations are the union of what each of its classes maps to.
//!
//! # Paths cannot escape, by construction
//!
//! A layout names paths — the leaf a single file is written under, the
//! directory a tree is planted beneath — and those values come from
//! repository data (a stored path, a package name). A path with a `..` in
//! it, or one that starts at the filesystem root, would turn a layout into
//! a write outside the scan workspace. So a path here is a sequence of
//! [`PathSegment`]s, and a segment is constructible only from a single
//! component that cannot leave the directory it is joined onto: an
//! absolute path, a parent reference and an embedded separator are not
//! values of the type. A format whose own repository data does not yield a
//! safe name chooses its own replacement for it, because only the format
//! knows which part of the name the scanner keys on.
//!
//! # Stated before a row is in hand
//!
//! A format states its layouts per **shape** of row, as a [`LayoutRule`],
//! and a rule holds everything a [`PayloadLayout`] says except the names —
//! in their place, the function that reads each name off a row. That split
//! is the whole reason the type exists: the shape is a function of the
//! row's [`ArtifactKind`](crate::types::ArtifactKind) alone, and a row
//! enters only to supply a name inside it.
//!
//! So the same declaration answers two readers that cannot both hold a
//! row. The scan run resolves it for the row it is scanning
//! ([`LayoutRule::resolve`]); a question asked per format, with no row at
//! all — which shapes this format's rows can have, and so which scanner can
//! read any of them — reads its name-free key ([`LayoutRule::key`]). One
//! statement with two readers, and a key that cannot disagree with what the
//! scan executes: each name sits inside the arm of the shape that needs it,
//! so a shape with a name missing, or a name with no shape to put it in, is
//! not a value. Stating the key and the names as two answers beside each
//! other would make that disagreement expressible, and the run's only
//! answers to it would be to refuse a good row or to invent a name no
//! analyzer reads — a row released as not applicable.

use std::borrow::Cow;

use crate::entities::artifact::Artifact;
use crate::types::row_shape::{LayoutKey, PlacementKey, ShapeKey};

/// One component of a relative path a layout names: a single file or
/// directory name that stays inside whatever directory it is joined onto.
///
/// Refused at construction: the empty string, `.` and `..`, any `/` or `\`
/// (so neither a nested path nor an absolute one can be smuggled in as one
/// "segment"), and NUL. Nothing else is refused — a segment is a name, and
/// what a scanner makes of the name is the format's business.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathSegment(Cow<'static, str>);

impl PathSegment {
    /// `raw` as a segment, or `None` when it is not one contained name.
    #[must_use]
    pub fn new(raw: &str) -> Option<Self> {
        Self::is_contained(raw).then(|| Self(Cow::Owned(raw.to_owned())))
    }

    /// A segment from a literal the format fixes in its source.
    ///
    /// # Panics
    ///
    /// When `raw` is not one contained name. Called in a `const` item, that
    /// is a compile error rather than a runtime one, which is how every
    /// fixed name a format declares is checked before the format can ship.
    #[must_use]
    pub const fn literal(raw: &'static str) -> Self {
        assert!(
            Self::is_contained(raw),
            "a path segment is one contained name"
        );
        Self(Cow::Borrowed(raw))
    }

    /// The segment as it will be joined.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The rule both constructors apply — the one definition of "a name
    /// that stays where it is put".
    const fn is_contained(raw: &str) -> bool {
        let bytes = raw.as_bytes();
        match bytes {
            [] | [b'.'] | [b'.', b'.'] => return false,
            _ => {}
        }
        let mut i = 0;
        while i < bytes.len() {
            if matches!(bytes[i], b'/' | b'\\' | 0) {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// A relative path of one or more [`PathSegment`]s — a directory below
/// the scan workspace's root.
///
/// Non-empty by construction: "no directory" is
/// [`Placement::AtRoot`], a different statement, and an empty path that
/// meant the root would be one value spelling two.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelativePath(Vec<PathSegment>);

impl RelativePath {
    /// The path through `segments`, in order; `None` when there are none.
    #[must_use]
    pub fn new(segments: Vec<PathSegment>) -> Option<Self> {
        (!segments.is_empty()).then_some(Self(segments))
    }

    /// The segments, outermost first.
    #[must_use]
    pub fn segments(&self) -> &[PathSegment] {
        &self.0
    }
}

/// The archive container a [`PayloadShape::Tree`] is unpacked from.
///
/// Only containers a consumer can open are representable, so a format
/// cannot declare a tree no materialisation can produce: a payload in any
/// other container is either [`PayloadShape::Opaque`] (the consumer
/// recognises it from its bytes) or has no layout at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArchiveContainer {
    /// A gzip-compressed tar stream.
    GzipTar,
    /// A ZIP archive.
    Zip,
}

impl ArchiveContainer {
    /// Stable lowercase identifier for logs.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GzipTar => "gzip_tar",
            Self::Zip => "zip",
        }
    }
}

/// Where an unpacked tree is planted, relative to the scan root.
///
/// Orthogonal to the container: either container can be planted either
/// way, because how the bytes are packed and where the ecosystem installs
/// what they hold are separate facts.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Placement {
    /// The archive's entries land at the root exactly as they are named.
    AtRoot,
    /// The archive's contents land beneath this directory — where the
    /// ecosystem's own installer would put them — with the archive's
    /// single root directory stripped on the way, as that installer
    /// strips it. An archive with any other top level is planted whole
    /// beneath the directory: which of several roots was meant is not a
    /// thing the consumer may guess.
    Under(RelativePath),
}

/// How a row's stored bytes unpack into something a scanner can read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PayloadShape {
    /// The bytes are written, unopened, as one file named `leaf` — for a
    /// payload a scanner recognises by its name and opens itself.
    SingleFile {
        /// The file name the bytes are written under.
        leaf: PathSegment,
    },
    /// The bytes are an archive the consumer unpacks into a tree.
    Tree {
        /// What the bytes are packed in.
        container: ArchiveContainer,
        /// Where the unpacked tree goes.
        placement: Placement,
    },
    /// The format cannot name the container from the row: the consumer
    /// recognises it from the bytes themselves, and anything it cannot
    /// positively recognise is refused rather than read as empty.
    Opaque,
}

impl PayloadShape {
    /// Stable lowercase identifier for logs — the shape alone, never the
    /// repository data a leaf or a placement carries.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SingleFile { .. } => "single_file",
            Self::Tree { .. } => "tree",
            Self::Opaque => "opaque",
        }
    }
}

/// What a payload is read **for**, in the ecosystem's own terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceClass {
    /// A statement of what a build will use, made before the build: a
    /// project manifest, a lockfile — `Cargo.lock` included.
    Declaration,
    /// The metadata a built or installed package carries about itself,
    /// and the built archives themselves.
    Installed,
}

impl EvidenceClass {
    /// Every class, in a fixed order.
    pub const ALL: [Self; 2] = [Self::Declaration, Self::Installed];

    /// Stable lowercase identifier for logs.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Declaration => "declaration",
            Self::Installed => "installed",
        }
    }
}

/// A **non-empty** set of [`EvidenceClass`]es.
///
/// Built from one class and grown one class at a time, so the empty set —
/// a payload read for nothing — is not a value: a row with nothing to read
/// declares no layout at all. Growing a format's set is a change to the
/// data at its one declaration site, not to any type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvidenceClasses {
    declaration: bool,
    installed: bool,
}

impl EvidenceClasses {
    /// The set holding `class` alone.
    #[must_use]
    pub const fn only(class: EvidenceClass) -> Self {
        Self {
            declaration: false,
            installed: false,
        }
        .with(class)
    }

    /// This set with `class` added.
    #[must_use]
    pub const fn with(self, class: EvidenceClass) -> Self {
        match class {
            EvidenceClass::Declaration => Self {
                declaration: true,
                ..self
            },
            EvidenceClass::Installed => Self {
                installed: true,
                ..self
            },
        }
    }

    /// Whether `class` is in the set.
    #[must_use]
    pub const fn contains(self, class: EvidenceClass) -> bool {
        match class {
            EvidenceClass::Declaration => self.declaration,
            EvidenceClass::Installed => self.installed,
        }
    }

    /// The classes in the set, in [`EvidenceClass::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = EvidenceClass> {
        EvidenceClass::ALL
            .into_iter()
            .filter(move |class| self.contains(*class))
    }
}

/// A format's declaration of how one row's bytes are materialised for a
/// content scanner and what they are read for — see the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PayloadLayout {
    shape: PayloadShape,
    evidence: EvidenceClasses,
}

impl PayloadLayout {
    /// A layout of `shape`, read for `evidence`.
    #[must_use]
    pub const fn new(shape: PayloadShape, evidence: EvidenceClasses) -> Self {
        Self { shape, evidence }
    }

    /// How the bytes unpack.
    #[must_use]
    pub fn shape(&self) -> &PayloadShape {
        &self.shape
    }

    /// What the bytes are read for.
    #[must_use]
    pub fn evidence(&self) -> EvidenceClasses {
        self.evidence
    }
}

/// How a name a layout carries is read off the row the layout is resolved
/// for — a function, never a value, because what a row is called is the
/// row's, and a rule is stated before any row is in hand.
pub type RowName<T> = fn(&Artifact) -> T;

/// Where an unpacked tree is planted, with the directory still to be read
/// off the row — the [`Placement`] of a [`LayoutRule`].
#[derive(Debug, Clone, Copy)]
pub enum PlacementRule {
    /// [`Placement::AtRoot`]: there is no name to read.
    AtRoot,
    /// [`Placement::Under`] the directory this reads off the row.
    Under(RowName<RelativePath>),
}

/// How the bytes unpack, with every name still to be read off the row —
/// the [`PayloadShape`] of a [`LayoutRule`], arm for arm.
#[derive(Debug, Clone, Copy)]
pub enum ShapeRule {
    /// [`PayloadShape::SingleFile`], under the leaf this reads off the row.
    SingleFile {
        /// Reads the file name the bytes are written under.
        leaf: RowName<PathSegment>,
    },
    /// [`PayloadShape::Tree`].
    Tree {
        /// What the bytes are packed in.
        container: ArchiveContainer,
        /// Where the unpacked tree goes.
        placement: PlacementRule,
    },
    /// [`PayloadShape::Opaque`]: there is no name to read.
    Opaque,
}

/// A format's layout for every row of one shape — a [`PayloadLayout`] with
/// its names still to be read off a row. See the module docs, *Stated
/// before a row is in hand*.
#[derive(Debug, Clone, Copy)]
pub struct LayoutRule {
    shape: ShapeRule,
    evidence: EvidenceClasses,
}

impl LayoutRule {
    /// A rule of `shape`, read for `evidence`.
    #[must_use]
    pub const fn new(shape: ShapeRule, evidence: EvidenceClasses) -> Self {
        Self { shape, evidence }
    }

    /// What every row of this shape is, as a scanner backend's claim sees
    /// it: the layout with its names erased. Answered with no row in hand.
    #[must_use]
    pub fn key(&self) -> LayoutKey {
        let shape = match self.shape {
            ShapeRule::SingleFile { .. } => ShapeKey::SingleFile,
            ShapeRule::Tree {
                container,
                placement,
            } => ShapeKey::Tree {
                container,
                placement: match placement {
                    PlacementRule::AtRoot => PlacementKey::AtRoot,
                    PlacementRule::Under(_) => PlacementKey::Under,
                },
            },
            ShapeRule::Opaque => ShapeKey::Opaque,
        };
        LayoutKey {
            shape,
            evidence: self.evidence,
        }
    }

    /// The layout `artifact`'s bytes are materialised as: this rule with
    /// each name read off the row. Its key is [`Self::key`], whatever the
    /// row is called.
    #[must_use]
    pub fn resolve(&self, artifact: &Artifact) -> PayloadLayout {
        let shape = match self.shape {
            ShapeRule::SingleFile { leaf } => PayloadShape::SingleFile {
                leaf: leaf(artifact),
            },
            ShapeRule::Tree {
                container,
                placement,
            } => PayloadShape::Tree {
                container,
                placement: match placement {
                    PlacementRule::AtRoot => Placement::AtRoot,
                    PlacementRule::Under(directory) => Placement::Under(directory(artifact)),
                },
            },
            ShapeRule::Opaque => PayloadShape::Opaque,
        };
        PayloadLayout::new(shape, self.evidence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every value a contained name refuses, and why each would escape
    /// the directory it is joined onto.
    #[test]
    fn a_segment_refuses_everything_that_is_not_one_contained_name() {
        for raw in [
            "",          // joins to the directory itself
            ".",         // likewise
            "..",        // the parent
            "/etc",      // replaces the base on `Path::join`
            "a/b",       // two components spelled as one
            "a\\b",      // a separator on another platform
            "nul\0byte", // truncates at the system call
            "../escape",
        ] {
            assert_eq!(PathSegment::new(raw), None, "{raw:?} must be refused");
        }
    }

    #[test]
    fn a_segment_keeps_any_other_name_verbatim() {
        for raw in [
            "pom.xml",
            "log4j-core-2.14.1.jar",
            "@scope",
            "...",
            ".hidden",
            "a b",
        ] {
            let segment = PathSegment::new(raw).expect("a contained name");
            assert_eq!(segment.as_str(), raw);
        }
    }

    /// A literal and a runtime value of the same name are the same
    /// segment, so a format may spell a fixed name either way.
    #[test]
    fn a_literal_is_the_same_segment_as_its_runtime_spelling() {
        const POM: PathSegment = PathSegment::literal("pom.xml");
        assert_eq!(Some(POM.clone()), PathSegment::new("pom.xml"));
        assert_eq!(POM.as_str(), "pom.xml");
    }

    #[test]
    #[should_panic(expected = "a path segment is one contained name")]
    fn a_literal_that_is_not_one_contained_name_is_refused() {
        let _ = PathSegment::literal("../escape");
    }

    #[test]
    fn a_relative_path_has_at_least_one_segment() {
        assert_eq!(RelativePath::new(Vec::new()), None);
        let path = RelativePath::new(vec![
            PathSegment::literal("node_modules"),
            PathSegment::literal("lodash"),
        ])
        .expect("two segments");
        let names: Vec<&str> = path.segments().iter().map(PathSegment::as_str).collect();
        assert_eq!(names, ["node_modules", "lodash"]);
    }

    /// The set is never empty and grows one class at a time; growing it
    /// keeps what it held.
    #[test]
    fn an_evidence_set_holds_what_it_was_built_from() {
        let installed = EvidenceClasses::only(EvidenceClass::Installed);
        assert!(installed.contains(EvidenceClass::Installed));
        assert!(!installed.contains(EvidenceClass::Declaration));
        assert_eq!(
            installed.iter().collect::<Vec<_>>(),
            [EvidenceClass::Installed]
        );

        let declaration = EvidenceClasses::only(EvidenceClass::Declaration);
        assert_eq!(
            declaration.iter().collect::<Vec<_>>(),
            [EvidenceClass::Declaration]
        );

        let both = installed.with(EvidenceClass::Declaration);
        assert_eq!(both, declaration.with(EvidenceClass::Installed));
        assert_eq!(both.iter().collect::<Vec<_>>(), EvidenceClass::ALL);
        assert_eq!(both.with(EvidenceClass::Installed), both);
    }

    #[test]
    fn a_layout_returns_what_it_was_built_from() {
        let shape = PayloadShape::Tree {
            container: ArchiveContainer::Zip,
            placement: Placement::AtRoot,
        };
        let evidence = EvidenceClasses::only(EvidenceClass::Installed);
        let layout = PayloadLayout::new(shape.clone(), evidence);
        assert_eq!(layout.shape(), &shape);
        assert_eq!(layout.evidence(), evidence);
    }

    /// Log identifiers are distinct within each vocabulary and never carry
    /// the repository data a shape holds.
    #[test]
    fn log_identifiers_are_distinct_and_carry_no_repository_data() {
        let shapes = [
            PayloadShape::SingleFile {
                leaf: PathSegment::literal("secret-name.jar"),
            },
            PayloadShape::Tree {
                container: ArchiveContainer::GzipTar,
                placement: Placement::Under(
                    RelativePath::new(vec![PathSegment::literal("secret")]).expect("one"),
                ),
            },
            PayloadShape::Opaque,
        ];
        let labels: Vec<&str> = shapes.iter().map(PayloadShape::as_str).collect();
        assert_eq!(labels, ["single_file", "tree", "opaque"]);
        assert!(labels.iter().all(|l| !l.contains("secret")));

        assert_eq!(ArchiveContainer::GzipTar.as_str(), "gzip_tar");
        assert_eq!(ArchiveContainer::Zip.as_str(), "zip");
        assert_eq!(EvidenceClass::Declaration.as_str(), "declaration");
        assert_eq!(EvidenceClass::Installed.as_str(), "installed");
    }
}
