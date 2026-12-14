//! Bounded, fail-closed archive extraction for scan materialisation.
//!
//! Trivy's filesystem mode does not open archives: it picks analyzers
//! from file names and directory layout. A wheel, an npm tarball, a
//! `.crate` or an OCI layer therefore has to be **unpacked onto disk**
//! before the scanner sees anything at all. That makes this module the
//! one place in the workspace that writes attacker-supplied archive
//! entries to a filesystem path, so every guard lives here and every
//! guard refuses the whole archive rather than skipping past a bad entry.
//!
//! # Why not `hort-formats::archive_bounds`
//!
//! That helper is the sanctioned route for archive *metadata* reads: it
//! pulls one named entry into memory and never touches a path. It has no
//! extract-to-disk API, and adding one would put path-traversal and
//! link-escape handling in a crate whose callers do not need it, while
//! this adapter (which depends only on `hort-domain`, per the port
//! contract) cannot reach it anyway. The caps below bound the same three
//! things that helper's do — output bytes, entry count, compression
//! ratio — with one difference: here the ratio is consulted only above a
//! floor. This extractor unpacks whole root filesystems, whose
//! zero-filled files compress at deflate's own limit, and a ratio refusal
//! here is a held artifact rather than a refused metadata read.
//!
//! # The guards
//!
//! Every one of them is a refusal, not a repair. Tripping one means the
//! payload is hostile or pathological, and the caller turns that into
//! `NotAnalysable::UnusableArchive` → a fail-closed hold. Continuing with
//! a partially-extracted tree would be worse than refusing, because the
//! scanner would adjudicate the fragment as if it were the artifact. A
//! legitimate wheel, tarball or image layer trips none of them, with one
//! stated exception: above its floor, the ratio cap cannot tell a large
//! zero-filled file of ordinary origin from a bomb, and
//! [`RATIO_FLOOR_BYTES`] says why that residue is the accepted price.
//!
//! 1. **Extracted-bytes cap** — an absolute ceiling on bytes written,
//!    independent of how well the input compressed. **This is the bomb
//!    defence.** What makes a decompression bomb dangerous is how many
//!    bytes it writes, and this bounds that completely, whatever the
//!    ratio.
//! 2. **Decompression-ratio cap, above a floor** — bytes written relative
//!    to the compressed input size, consulted only once more than
//!    [`RATIO_FLOOR_BYTES`] have been written. This is **early
//!    detection**, not a safety bound: it refuses a bomb at the floor (or
//!    at the ratio, if that is later) instead of at the absolute cap,
//!    which saves disk and time and protects nothing the absolute cap
//!    does not. Below the floor the absolute cap alone decides, because
//!    there a ratio carries no information about the archive.
//! 3. **Entry-count cap** — bounds the per-entry syscall and inode cost
//!    of an archive made of a million one-byte files.
//! 4. **Path containment** — an entry's own **name** must not contain a
//!    `..` component (nor a Windows drive/UNC prefix). Checked
//!    **lexically, before any filesystem call**, so nothing is created
//!    outside the root even transiently. A name that escapes is refused:
//!    it is the one property that decides whether extraction ever writes
//!    outside the root. A *leading separator* is not an escape — it is
//!    dropped, because `/usr/bin/foo` names the same place under the
//!    root as `usr/bin/foo` and is the shape an archiver produces when
//!    it is handed an absolute path; see
//!    [`contained_relative_path`] for why dropping it cannot widen what
//!    the `..` rule admits.
//! 5. **Stripped permissions** — files land `0o644`, directories
//!    `0o755`, regardless of the archive's mode bits. setuid/setgid and
//!    world-writable modes from an untrusted archive have no business on
//!    the worker's disk, and Trivy reads content, not modes.
//!
//! A symlink or hardlink entry is **never materialised**, regardless of
//! where its target points: a link carries no bytes of its own, so
//! creating it would only hand the scanner another path to follow for no
//! added evidence. Because it is never created, an out-of-root or
//! absolute *target* cannot write, read or expose anything either — only
//! the entry's own name (guard 4, above) can. So every link entry is
//! skipped and counted (`skipped_links`), never a refusal: a root
//! filesystem is full of absolute symlinks (`/bin/sh -> /bin/busybox`,
//! merged-usr `lib -> usr/lib`), which is the normal shape of the payload,
//! not an attack.
//!
//! Anything that is neither a regular file, a directory, nor a link —
//! device nodes, FIFOs, sockets — is likewise skipped without being
//! created, though not counted: such an entry carries nothing to analyse
//! and materialising one is pure risk, but it is not the fact
//! [`ExtractStats::skipped_links`] exists to surface.

use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Caps for one extraction. Compile-time policy, **not** an operator
/// surface. The absolute and entry caps are safety bounds on untrusted
/// input, and an operator who could raise them could re-open the bomb
/// surface the adapter exists to close. The ratio and its floor are a
/// detection budget whose right value does not depend on the installation
/// — what it trades is stated at [`RATIO_FLOOR_BYTES`] — and a knob would
/// only let one installation weaken detection for every archive it holds
/// to admit one. Tests construct tightened values directly.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExtractBounds {
    /// Absolute ceiling on bytes written across the whole archive.
    pub(crate) max_extracted_bytes: u64,
    /// Ceiling on `extracted / compressed`, consulted only once more than
    /// `ratio_floor_bytes` have been written. Early detection, not a
    /// bound: see [`MAX_COMPRESSION_RATIO`].
    pub(crate) max_compression_ratio: u64,
    /// Bytes written before `max_compression_ratio` is consulted at all.
    /// See [`RATIO_FLOOR_BYTES`].
    pub(crate) ratio_floor_bytes: u64,
    /// Ceiling on entries iterated from one archive.
    pub(crate) max_entries: usize,
}

/// Absolute extracted-bytes ceiling. 4 GiB: above any real image layer
/// or distribution archive (layers are typically well under 1 GiB
/// uncompressed, and the input copy is already capped at
/// `max_artifact_size`), and low enough that one artifact cannot fill a
/// worker's scratch disk.
const MAX_EXTRACTED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Decompression-ratio ceiling, consulted only above [`RATIO_FLOOR_BYTES`].
///
/// **Early detection, not a safety bound.** [`MAX_EXTRACTED_BYTES`] bounds
/// what a bomb can write whatever its ratio; this lets the extractor give
/// up on one sooner. A bomb is built for ratio — deflate alone reaches
/// about 1000:1 on a run of zeros, and a ZIP whose entries share one
/// compressed body goes far past that — so a ceiling of 100× refuses one
/// well before the absolute cap would.
///
/// What a ratio does **not** measure is intent. It measures how redundant
/// the content is, and a zero-filled file is entirely redundant whatever
/// it is for: the accounting files `useradd` writes (`lastlog`,
/// `faillog`, `tallylog`, each sized by the highest UID), a preallocated
/// database or swap file, a sparse file a layer stores densely. Such a
/// file compresses at deflate's limit at any size, so a layer made mostly
/// of them sits far above 100× while being entirely ordinary. Text and
/// source archives do land in the single digits, but that is a property
/// of archives large enough for their text to dominate: over a few
/// kilobytes a ratio counts zero-filled files rather than measuring
/// anything, and three of them put a layer well past 100×. Hence the floor.
const MAX_COMPRESSION_RATIO: u64 = 100;

/// Bytes an archive may write before [`MAX_COMPRESSION_RATIO`] is consulted
/// at all: 256 MiB, one sixteenth of [`MAX_EXTRACTED_BYTES`].
///
/// **A budget, not an observation.** This is how much disk and time an
/// archive may cost before the ratio is allowed to refuse it. It is not
/// "the largest legitimate expansion", because there is none: a `lastlog`
/// is sized by the highest UID on the system, so an image built with a
/// high UID carries a zero-filled file of hundreds of megabytes that
/// compresses to kilobytes. A floor fitted to the expansions seen so far
/// only moves the false refusal to the next image, and raising this to
/// admit one such layer repeats the mistake the floor exists to undo.
///
/// The budget, from what it trades:
///
/// - **Disk does not bind it.** [`MAX_EXTRACTED_BYTES`] admits a
///   legitimate 4 GiB archive, so every extraction already needs that much
///   scratch space, and the tree is removed when the workspace drops. Any
///   floor below the absolute cap adds no provisioning.
/// - **How early detection stays does.** The ratio's whole value is
///   refusing a bomb before the absolute cap would. A detected bomb costs
///   `max(floor, ratio × compressed)` bytes written, so an input whose
///   ratio allowance is above the floor — anything over 2.56 MiB
///   compressed — is held to its ratio exactly as before, and the floor is
///   what detecting a *small* bomb costs: one whose few kilobytes could
///   otherwise write up to the absolute cap (a ZIP whose entries share
///   one compressed body can). The rule is that this must stay at least
///   an order of magnitude below the absolute cap it front-runs. One
///   sixteenth is the largest power-of-two fraction that keeps it so, and
///   every byte of floor is a byte of ordinary content the ratio can no
///   longer refuse, so the floor is set as high as that rule allows.
///   Defined from the absolute cap so the relation survives a change to
///   either.
///
/// The price of keeping detection is named rather than hidden: an archive
/// that writes more than this at more than [`MAX_COMPRESSION_RATIO`] is
/// still refused, and a large zero-filled file of ordinary origin — a
/// `lastlog` for a UID near a million, say — is such an archive. Removing
/// that residue means removing the ratio cap, at the price of a small bomb
/// writing the full [`MAX_EXTRACTED_BYTES`] before it is refused.
const RATIO_FLOOR_BYTES: u64 = MAX_EXTRACTED_BYTES / 16;

/// Entry-count ceiling. 200 000: a Debian-based rootfs layer carries tens
/// of thousands of files and a large wheel a few thousand, so this leaves
/// an order of magnitude of headroom while still refusing the
/// million-tiny-entries inode-exhaustion shape.
const MAX_ENTRIES: usize = 200_000;

impl ExtractBounds {
    /// The shipped caps. See the module doc for what each one defends.
    pub(crate) const fn default_for_scan_materialisation() -> Self {
        Self {
            max_extracted_bytes: MAX_EXTRACTED_BYTES,
            max_compression_ratio: MAX_COMPRESSION_RATIO,
            ratio_floor_bytes: RATIO_FLOOR_BYTES,
            max_entries: MAX_ENTRIES,
        }
    }
}

/// Which lexical containment rule an archive entry's own name broke.
///
/// Carried on [`ExtractError::UncontainedPath`]. Both values are fixed
/// strings from this crate, never a byte of the entry's name: the name
/// is attacker-controlled and the rule is what an operator can act on.
///
/// Only `ParentDir` is constructible on the targets hort ships: `std::path`
/// parses a `Component::Prefix` only on a Windows target, so no entry name
/// can produce `Prefix` on a build of this crate that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UncontainedComponent {
    /// A `..` component. The one shape that names a location *outside*
    /// the extraction root, and so the refusal that makes containment a
    /// property of the path bytes rather than of the filesystem.
    ParentDir,
    /// A Windows path prefix (`C:`, `\\server\share`): it names a volume
    /// root, which no extraction root contains. `std::path` parses a
    /// prefix only on a Windows target, so a Unix build refuses the
    /// shape without being able to produce it.
    Prefix,
}

impl UncontainedComponent {
    /// The rule, in the words the refusal's `Display` carries.
    const fn as_str(self) -> &'static str {
        match self {
            Self::ParentDir => "upward-traversing `..` component",
            Self::Prefix => "Windows drive or UNC path prefix",
        }
    }
}

/// Why an extraction was refused.
///
/// Every variant is terminal for that archive. None of them means "retry
/// with a bigger cap".
///
/// The variants split in two, and the caller reads the split off the
/// type rather than off a message:
///
/// - Every variant but [`Self::UnsupportedContainer`] is a statement
///   about the **payload's own bytes** — a bound it tripped, a path it
///   tried to escape through, a name that could not be decoded, or an
///   archive that could not be read — and maps to
///   `NotAnalysable::UnusableArchive`.
/// - [`Self::UnsupportedContainer`] is a statement about **this
///   adapter's decoder inventory**: the container was positively
///   identified and there is no decoder for it. It maps to
///   `NotAnalysable::UnsupportedContainer`.
///
/// Both outcomes gate the artifact today. The split exists because the
/// two are not the same statement, and ADR 0064 D2 places only the
/// second one with the composition rather than with the constituent.
///
/// [`Self::Malformed`] deliberately keeps the first side even though it
/// covers "the archive could not be read": a reader that fails to open
/// its input cannot tell a container it has no decoder for from a
/// corrupt archive of a container it does decode, and an undecidable
/// case goes to the gating side.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ExtractError {
    #[error("extracted-bytes cap exceeded ({cap} bytes)")]
    ExtractedBytesCap { cap: u64 },
    /// More than `floor` bytes were written, at more than `limit` times
    /// the `compressed` input. Both are on the line: no ratio refuses
    /// below the floor, so an operator reading only `limit × compressed`
    /// would place the refusal where it cannot have happened.
    #[error(
        "decompression-ratio cap exceeded ({limit}x of {compressed} compressed bytes, \
         past the {floor}-byte floor)"
    )]
    CompressionRatioCap {
        limit: u64,
        compressed: u64,
        floor: u64,
    },
    #[error("archive entry cap exceeded ({cap} entries)")]
    EntryCap { cap: usize },
    /// An entry's own name broke one of the lexical containment rules,
    /// named by `component` so the refusal an operator reads says
    /// *which* rule fired, and located by `index` — the entry's
    /// zero-based position in the archive's own iteration order — so the
    /// operator can reach that entry. The name itself is never
    /// reproduced: it is archive data, and the rule plus the position
    /// are the actionable part. A position is not archive content, so
    /// nothing attacker-controlled reaches a log field.
    #[error(
        "archive entry {index} has a path that is not contained in the workspace ({})",
        component.as_str()
    )]
    UncontainedPath {
        index: usize,
        component: UncontainedComponent,
    },
    /// A ZIP entry carries a name this process cannot decode, so the name
    /// cannot be evaluated against the containment rule at all. Carries
    /// the entry index and nothing else: the undecodable bytes are not
    /// reproduced in a message.
    #[error("archive entry {index} has a name that cannot be decoded")]
    UndecodableEntryName { index: usize },
    #[error("archive could not be read: {0}")]
    Malformed(String),
    /// The payload is a container this adapter has **no decoder for**,
    /// identified positively from its own leading bytes rather than
    /// inferred from a failed read. Nothing inside it was reached, so
    /// this says nothing about those bytes.
    ///
    /// `container` is the compile-time name of the identified format
    /// (`"zstd"`, `"xz"`, `"bzip2"`) — a fixed string from this crate,
    /// never archive data, so it is safe in a metric-adjacent log field.
    #[error("no decoder for this container: {container}")]
    UnsupportedContainer { container: &'static str },
}

/// What an extraction produced, for the caller's log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ExtractStats {
    /// Entries iterated (including directories and skipped entries).
    pub(crate) entries: usize,
    /// Bytes written to disk.
    pub(crate) bytes: u64,
    /// Symlink and hardlink entries skipped: never materialised, and
    /// never a reason to refuse the archive regardless of where their
    /// target points. Surfaced so a caller's log line can tell "this
    /// archive carried N links" from "this archive carried none".
    pub(crate) skipped_links: usize,
}

/// Running byte budget shared by the absolute cap and the ratio cap.
struct ByteBudget {
    bounds: ExtractBounds,
    compressed: u64,
    written: u64,
}

impl ByteBudget {
    fn new(bounds: ExtractBounds, compressed: u64) -> Self {
        Self {
            bounds,
            compressed,
            written: 0,
        }
    }

    /// Account `n` freshly-written bytes, refusing if either ceiling is
    /// now exceeded. Both are checked every time so the error names the
    /// guard that actually fired rather than whichever was checked first
    /// by accident.
    fn charge(&mut self, n: u64) -> Result<(), ExtractError> {
        self.written = self.written.saturating_add(n);
        if self.written > self.bounds.max_extracted_bytes {
            return Err(ExtractError::ExtractedBytesCap {
                cap: self.bounds.max_extracted_bytes,
            });
        }
        // The ratio is early detection, not a bound, so it may refuse only
        // past the floor: below it the absolute cap alone decides. The
        // floor raises the allowance and never adds to it — an archive
        // whose ratio allowance is already above the floor is held to its
        // ratio exactly as before. `saturating_mul` so a huge compressed
        // size cannot wrap the product into a small (and therefore
        // over-tight) allowance.
        let ratio_allowance = self
            .compressed
            .saturating_mul(self.bounds.max_compression_ratio)
            .max(self.bounds.ratio_floor_bytes);
        if self.written > ratio_allowance {
            return Err(ExtractError::CompressionRatioCap {
                limit: self.bounds.max_compression_ratio,
                compressed: self.compressed,
                floor: self.bounds.ratio_floor_bytes,
            });
        }
        Ok(())
    }
}

/// How an archive entry's lexically-validated path relates to the
/// extraction root.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PathContainment {
    /// A safe, non-empty, root-relative path.
    Relative(PathBuf),
    /// The name normalises to the workspace root itself: made only of
    /// components that do not move the path — `CurDir` (`.`, `./`,
    /// `./.`, …) and a leading separator (`/`). Every `tar -C dir .`
    /// producer emits the first shape as the archive's own first entry,
    /// and an archiver handed an absolute directory emits the second for
    /// the same member. Both name a location that already exists — not a
    /// traversal.
    Root,
}

/// Lexically validate an archive entry path.
///
/// `Err` means refuse the whole archive, and names the rule that fired:
/// a `..` component or a Windows path prefix. Components that do not
/// move the path — `.` and a leading separator — are dropped; if that
/// leaves nothing, the entry named the workspace root itself
/// ([`PathContainment::Root`]), not an escape. **No filesystem call
/// happens here**: containment is decided from the bytes of the path
/// alone, so a hostile entry never reaches a `create_dir_all` or an
/// `open`.
///
/// # A leading separator is dropped, not refused
///
/// `/usr/bin/foo` and `usr/bin/foo` name the same place under the
/// extraction root. The first is the shape an archiver produces when it
/// is handed an absolute path, so it is an ordinary tar — a whole OCI
/// layer inventory can carry it, and the mainstream extractor strips the
/// separator rather than erroring. Dropping it cannot turn a contained
/// path into an escaping one:
///
/// - The refusal that prevents an escape is the `..` arm, and it runs
///   over the **same component stream**, so `/../etc/passwd` is refused
///   exactly as `../etc/passwd` is. A dropped separator buys nothing
///   past that arm, because the arm does not depend on what preceded it.
/// - A name that drops to nothing names the extraction root, which
///   already exists: the [`PathContainment::Root`] answer. A member
///   named `/` is that same answer, not a traversal.
/// - The accumulated result is still built only from `Normal`
///   components and is still joined onto the root, so every path this
///   returns is under it.
fn contained_relative_path(raw: &Path) -> Result<PathContainment, UncontainedComponent> {
    let mut out = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => out.push(part),
            // Neither moves the accumulated path: `.` names where the
            // path already is, and a leading separator names the root
            // the result is joined onto.
            Component::CurDir | Component::RootDir => {}
            // Upward-traversing or drive-prefixed: either can name a
            // location outside the root, so the archive is refused
            // rather than the entry sanitised. Sanitising *these* is
            // what would let a crafted archive smuggle a payload in
            // under a name the operator never sees.
            Component::ParentDir => return Err(UncontainedComponent::ParentDir),
            Component::Prefix(_) => return Err(UncontainedComponent::Prefix),
        }
    }
    if out.as_os_str().is_empty() {
        return Ok(PathContainment::Root);
    }
    Ok(PathContainment::Relative(out))
}

/// Create `root`-relative `rel` as a directory with permissions stripped
/// to `0o755`.
fn create_dir(root: &Path, rel: &Path) -> Result<(), ExtractError> {
    let full = root.join(rel);
    fs::create_dir_all(&full).map_err(|e| ExtractError::Malformed(e.to_string()))?;
    set_mode(&full, 0o755)
}

/// Bytes copied per read in [`write_file`]: the granularity at which the
/// byte budget is charged.
const COPY_CHUNK_BYTES: u64 = 64 * 1024;

/// Write one entry's bytes to `root`-relative `rel`, charging the byte
/// budget as the copy proceeds so a lying header size cannot buy an
/// unbounded write.
///
/// The copy is chunked and the budget is charged **per chunk**: the
/// refusal therefore lands after at most one chunk past the cap, not
/// after the whole entry. That matters because the tar header's declared
/// size is attacker-controlled and is never trusted as the bound.
fn write_file<R: Read>(
    root: &Path,
    rel: &Path,
    reader: &mut R,
    budget: &mut ByteBudget,
) -> Result<u64, ExtractError> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| ExtractError::Malformed(e.to_string()))?;
    }
    let mut file = fs::File::create(&full).map_err(|e| ExtractError::Malformed(e.to_string()))?;
    let mut buf = vec![0u8; COPY_CHUNK_BYTES as usize];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| ExtractError::Malformed(e.to_string()))?;
        if n == 0 {
            break;
        }
        budget.charge(n as u64)?;
        io::Write::write_all(&mut file, &buf[..n])
            .map_err(|e| ExtractError::Malformed(e.to_string()))?;
        total += n as u64;
    }
    io::Write::flush(&mut file).map_err(|e| ExtractError::Malformed(e.to_string()))?;
    drop(file);
    set_mode(&full, 0o644)?;
    Ok(total)
}

/// Force a fixed mode on a freshly-created path, discarding whatever the
/// archive declared. Non-Unix targets have no mode bits to strip, so the
/// call is a no-op there.
fn set_mode(path: &Path, mode: u32) -> Result<(), ExtractError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| ExtractError::Malformed(e.to_string()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// Extract a tar stream into `root` under `bounds`.
///
/// `input` is the **decompressed** tar byte stream; `compressed_size` is
/// the size of the bytes it was decompressed *from* (equal to the tar's
/// own size when there is no compression layer), which is what the ratio
/// cap is measured against. The caller supplies the decoder, so one
/// implementation serves plain tar and gzip-tar alike.
pub(crate) fn extract_tar<R: Read>(
    input: R,
    compressed_size: u64,
    root: &Path,
    bounds: ExtractBounds,
) -> Result<ExtractStats, ExtractError> {
    let mut archive = tar::Archive::new(input);
    let mut budget = ByteBudget::new(bounds, compressed_size);
    let mut stats = ExtractStats::default();

    let entries = archive
        .entries()
        .map_err(|e| ExtractError::Malformed(format!("expected a tar archive: {e}")))?;

    for (index, entry) in entries.enumerate() {
        if stats.entries >= bounds.max_entries {
            return Err(ExtractError::EntryCap {
                cap: bounds.max_entries,
            });
        }
        stats.entries += 1;

        let mut entry = entry.map_err(|e| ExtractError::Malformed(format!("tar entry: {e}")))?;
        let entry_type = entry.header().entry_type();

        // Extension headers (PAX/GNU long-name records) carry no
        // materialisable content — the `tar` crate has already folded
        // them into the following entry's path — and a global extension
        // header has no path of its own to validate.
        if entry_type.is_pax_global_extensions() || entry_type.is_gnu_longname() {
            continue;
        }

        let raw = entry
            .path()
            .map_err(|e| ExtractError::Malformed(format!("tar entry path: {e}")))?
            .into_owned();
        let rel = match contained_relative_path(&raw) {
            Err(component) => return Err(ExtractError::UncontainedPath { index, component }),
            Ok(PathContainment::Root) => {
                // The archive's own root entry: nothing to create for a
                // directory, since the root already exists. A regular
                // file cannot be named "the workspace root" — refuse
                // only if it actually carries a body; an empty one is
                // the same no-op as the directory case.
                if entry_type.is_dir() || entry.size() == 0 {
                    continue;
                }
                return Err(ExtractError::Malformed(
                    "archive root entry cannot be a regular file with content".to_string(),
                ));
            }
            Ok(PathContainment::Relative(rel)) => rel,
        };

        if entry_type.is_symlink() || entry_type.is_hard_link() {
            // Never materialised, so the target is never followed and
            // never validated: an absolute or escaping target cannot
            // write, read or expose anything if it is never created. Only
            // the entry's own name, validated above, matters.
            stats.skipped_links += 1;
            continue;
        }

        if entry_type.is_dir() {
            create_dir(root, &rel)?;
            continue;
        }

        if !entry_type.is_file() {
            // Device nodes, FIFOs, sockets: nothing to analyse, and
            // creating one on the worker's disk is pure risk.
            continue;
        }

        stats.bytes += write_file(root, &rel, &mut entry, &mut budget)?;
    }

    Ok(stats)
}

/// Extract a ZIP archive into `root` under `bounds`.
///
/// `compressed_size` is the archive's own byte length, for the ratio cap.
/// ZIP needs `Seek` because entries are located through the central
/// directory rather than by scanning.
pub(crate) fn extract_zip<R: Read + io::Seek>(
    input: R,
    compressed_size: u64,
    root: &Path,
    bounds: ExtractBounds,
) -> Result<ExtractStats, ExtractError> {
    let mut archive = zip::ZipArchive::new(input)
        .map_err(|e| ExtractError::Malformed(format!("expected a zip archive: {e}")))?;
    let mut budget = ByteBudget::new(bounds, compressed_size);
    let mut stats = ExtractStats::default();

    for i in 0..archive.len() {
        if stats.entries >= bounds.max_entries {
            return Err(ExtractError::EntryCap {
                cap: bounds.max_entries,
            });
        }
        stats.entries += 1;

        let mut entry = archive
            .by_index(i)
            .map_err(|e| ExtractError::Malformed(format!("zip entry {i}: {e}")))?;

        // The entry's declared name goes through the same lexical
        // containment check as a tar path rather than through the zip
        // crate's own sanitiser, so one rule governs both containers and
        // a hostile name is a refusal in both.
        //
        // A ZIP entry name is a byte string, not text, so decoding one
        // can fail — and here the name becomes a filesystem path, which
        // means a name that cannot be decoded cannot be put to the
        // containment rule at all. An unevaluable name is not a weaker
        // case than one that fails the rule, and that one refuses the
        // whole archive. Dropping the single entry instead would have a
        // consequence it does not have in an in-memory metadata read:
        // the scanner would go on to judge a tree with a file missing
        // from it that nobody ever looked at, and report "clean" over
        // unexamined material. So the archive is refused. Substituting an
        // empty or lossily-decoded name is worse than either, because it
        // turns bytes nobody could read into a path on this disk.
        //
        // This arm does not fire with `zip` 9.0.3, and it must not be read
        // as a guarantee that every materialised path came from a name the
        // producer wrote: `name()` falls back to CP437, which is total over
        // bytes, so a non-UTF-8 name is transliterated rather than refused
        // and lands on disk under the transliteration. The arm is what this
        // extractor does when a decode *does* fail. The probe test
        // `extract_zip_undecodable_name_probe_zip9_materialises_a_cp437_path`
        // pins the current behaviour and goes red if it changes.
        let raw = match entry.name() {
            Ok(name) => PathBuf::from(name.as_ref()),
            Err(source) => {
                tracing::warn!(
                    entry_index = i,
                    error = %source,
                    "zip entry name could not be decoded; refusing the archive"
                );
                return Err(ExtractError::UndecodableEntryName { index: i });
            }
        };
        let rel = match contained_relative_path(&raw) {
            Err(component) => {
                return Err(ExtractError::UncontainedPath {
                    index: i,
                    component,
                })
            }
            Ok(PathContainment::Root) => {
                // Same reasoning as the tar path: the archive's own root
                // entry is a no-op for a directory (or an empty file),
                // and a refusal only if a "root" file actually carries a
                // body.
                if entry.is_dir() || entry.size() == 0 {
                    continue;
                }
                return Err(ExtractError::Malformed(
                    "archive root entry cannot be a regular file with content".to_string(),
                ));
            }
            Ok(PathContainment::Relative(rel)) => rel,
        };

        if entry.is_symlink() {
            // Same reasoning as the tar path: never materialised, target
            // never followed, so never a refusal regardless of where it
            // points.
            stats.skipped_links += 1;
            continue;
        }

        if entry.is_dir() {
            create_dir(root, &rel)?;
            continue;
        }
        if !entry.is_file() {
            continue;
        }

        stats.bytes += write_file(root, &rel, &mut entry, &mut budget)?;
    }

    Ok(stats)
}

/// Archive fixtures shared with the workspace tests, which drive the same
/// shapes through the adapter boundary.
#[cfg(test)]
pub(crate) mod fixtures {
    use std::io::{self, Read as _};

    /// Bytes per account in the three accounting files an image build's
    /// `useradd` leaves behind. Each is indexed by UID, so it is sized
    /// `(UID + 1) × record` and is zero-filled wherever no login was
    /// recorded — which, in an image that has never been logged into, is
    /// every byte.
    const ACCOUNTING_FILES: [(&str, u64); 3] = [
        ("var/log/lastlog", 292),
        ("var/log/faillog", 32),
        ("var/log/tallylog", 64),
    ];

    /// The gzip-tar layer a `useradd` step produces for one account at
    /// `uid`: the account databases it edits, a home directory, and the
    /// three accounting files. Ordinary content in every byte, and a
    /// compression ratio far above any text archive's, because nearly every
    /// byte is a zero.
    pub(crate) fn useradd_layer_gzip_tar(uid: u64) -> Vec<u8> {
        let passwd =
            format!("root:x:0:0:root:/root:/bin/sh\napp:x:{uid}:{uid}::/home/app:/bin/sh\n");
        let group = format!("root:x:0:\napp:x:{uid}:\n");
        let shadow = "root:*:20000:0:99999:7:::\napp:!:20000:0:99999:7:::\n";
        let gshadow = "root:*::\napp:!::\n";
        let mut builder = gzip_tar_builder();
        for dir in ["etc/", "home/app/"] {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            header.set_path(dir).expect("directory path");
            header.set_cksum();
            builder
                .append(&header, io::empty())
                .expect("append directory");
        }
        let text: [(&str, &[u8]); 4] = [
            ("etc/passwd", passwd.as_bytes()),
            ("etc/group", group.as_bytes()),
            ("etc/shadow", shadow.as_bytes()),
            ("etc/gshadow", gshadow.as_bytes()),
        ];
        for (path, body) in text {
            append_file(&mut builder, path, body.len() as u64, body);
        }
        for (path, record) in ACCOUNTING_FILES {
            let size = (uid + 1) * record;
            append_file(&mut builder, path, size, io::repeat(0).take(size));
        }
        finish(builder)
    }

    /// A gzip-tar holding one zero-filled file of `size` bytes: the
    /// classic bomb, and — byte for byte — what a zero-filled file of
    /// ordinary origin looks like too.
    pub(crate) fn zero_file_gzip_tar(name: &str, size: u64) -> Vec<u8> {
        let mut builder = gzip_tar_builder();
        append_file(&mut builder, name, size, io::repeat(0).take(size));
        finish(builder)
    }

    type GzipTar = tar::Builder<flate2::write::GzEncoder<Vec<u8>>>;

    /// A tar builder streaming into gzip, so a body is compressed as it is
    /// appended and a large zero-filled file never exists in memory.
    fn gzip_tar_builder() -> GzipTar {
        tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ))
    }

    fn finish(builder: GzipTar) -> Vec<u8> {
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gzip")
    }

    fn append_file<W: io::Write, R: io::Read>(
        builder: &mut tar::Builder<W>,
        path: &str,
        size: u64,
        body: R,
    ) {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(size);
        header.set_path(path).expect("file path");
        header.set_cksum();
        builder.append(&header, body).expect("append file");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Cursor;
    use std::io::Write as _;

    /// Tight bounds so a fixture of a few hundred bytes can trip a cap
    /// without building a real bomb.
    fn tight() -> ExtractBounds {
        ExtractBounds {
            max_extracted_bytes: 4096,
            max_compression_ratio: 4,
            ratio_floor_bytes: 0,
            max_entries: 8,
        }
    }

    /// Write `name` straight into the header's name field, bypassing
    /// `Header::set_path`'s own validation.
    ///
    /// `set_path` refuses absolute and `..`-bearing paths — sensible for
    /// an archive *writer*, and exactly why it cannot build the hostile
    /// fixtures this module's guards exist to refuse. A real attacker's
    /// tar is bytes, not a `tar::Builder` call, so the fixtures are bytes
    /// too.
    fn set_raw_path(header: &mut tar::Header, name: &str) {
        let bytes = name.as_bytes();
        assert!(bytes.len() <= 100, "raw tar name must fit the ustar field");
        let field = &mut header.as_old_mut().name;
        field.fill(0);
        field[..bytes.len()].copy_from_slice(bytes);
    }

    /// Build a tar archive from `(path, entry_type, body_or_link_target)`.
    /// Link entries carry their target in the third element.
    fn tar_bytes(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, body) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(*kind);
            header.set_mode(0o777);
            let is_link = *kind == tar::EntryType::Symlink || *kind == tar::EntryType::Link;
            let payload: &[u8] = if is_link { &[] } else { body };
            header.set_size(payload.len() as u64);
            if is_link {
                header
                    .set_link_name(std::str::from_utf8(body).expect("link name is utf-8"))
                    .expect("set_link_name");
            }
            set_raw_path(&mut header, path);
            header.set_cksum();
            builder.append(&header, payload).expect("append entry");
        }
        builder.into_inner().expect("finish tar")
    }

    fn file_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let owned: Vec<(&str, tar::EntryType, &[u8])> = entries
            .iter()
            .map(|(p, b)| {
                let kind = if p.ends_with('/') {
                    tar::EntryType::Directory
                } else {
                    tar::EntryType::Regular
                };
                (*p, kind, *b)
            })
            .collect();
        tar_bytes(&owned)
    }

    fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        {
            let cursor = Cursor::new(&mut buf);
            let mut zw = zip::ZipWriter::new(cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(0o777);
            for (name, body) in entries {
                zw.start_file(*name, opts).expect("start_file");
                zw.write_all(body).expect("write_all");
            }
            zw.finish().expect("finish zip");
        }
        buf
    }

    fn root() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    // -- happy paths ---------------------------------------------------

    #[test]
    fn extract_tar_writes_files_and_directories() {
        let bytes = file_tar(&[
            ("pkg/", b""),
            ("pkg/package.json", br#"{"name":"x"}"#),
            ("pkg/lib/index.js", b"module.exports = 1;"),
        ]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("extract");
        assert_eq!(
            fs::read(dir.path().join("pkg/package.json")).expect("read"),
            br#"{"name":"x"}"#
        );
        assert!(dir.path().join("pkg/lib/index.js").exists());
        assert!(stats.bytes > 0);
        assert_eq!(stats.entries, 3);
    }

    #[test]
    fn extract_zip_writes_nested_entries() {
        let bytes = zip_bytes(&[
            ("urllib3-1.26.4.dist-info/METADATA", b"Name: urllib3\n"),
            ("urllib3/__init__.py", b"# urllib3\n"),
        ]);
        let dir = root();
        let len = bytes.len() as u64;
        extract_zip(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("extract");
        assert_eq!(
            fs::read(dir.path().join("urllib3-1.26.4.dist-info/METADATA")).expect("read"),
            b"Name: urllib3\n"
        );
        assert!(dir.path().join("urllib3/__init__.py").exists());
    }

    /// Permissions are stripped: an archive declaring `0o777` (or
    /// setuid) must not produce a world-writable or executable file on
    /// the worker's disk.
    #[cfg(unix)]
    #[test]
    fn extracted_permissions_are_stripped_to_a_fixed_mode() {
        use std::os::unix::fs::PermissionsExt;
        let bytes = file_tar(&[("dir/", b""), ("dir/f", b"x")]);
        let dir = root();
        let len = bytes.len() as u64;
        extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("extract");
        let file_mode = fs::metadata(dir.path().join("dir/f"))
            .expect("stat file")
            .permissions()
            .mode()
            & 0o7777;
        let dir_mode = fs::metadata(dir.path().join("dir"))
            .expect("stat dir")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(file_mode, 0o644, "file mode must be forced to 0o644");
        assert_eq!(dir_mode, 0o755, "dir mode must be forced to 0o755");
    }

    // -- bound: entry count --------------------------------------------

    #[test]
    fn extract_tar_refuses_over_entry_cap() {
        let bodies: Vec<(String, Vec<u8>)> =
            (0..12).map(|i| (format!("f{i}"), b"x".to_vec())).collect();
        let refs: Vec<(&str, &[u8])> = bodies
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let bytes = file_tar(&refs);
        let dir = root();
        let len = bytes.len() as u64;
        let err = extract_tar(Cursor::new(bytes), len, dir.path(), tight())
            .expect_err("entry cap must trip");
        assert_eq!(err, ExtractError::EntryCap { cap: 8 });
    }

    #[test]
    fn extract_zip_refuses_over_entry_cap() {
        let bodies: Vec<(String, Vec<u8>)> =
            (0..12).map(|i| (format!("f{i}"), b"x".to_vec())).collect();
        let refs: Vec<(&str, &[u8])> = bodies
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let bytes = zip_bytes(&refs);
        let dir = root();
        let len = bytes.len() as u64;
        let err = extract_zip(Cursor::new(bytes), len, dir.path(), tight())
            .expect_err("entry cap must trip");
        assert_eq!(err, ExtractError::EntryCap { cap: 8 });
    }

    // -- bound: extracted bytes ----------------------------------------

    #[test]
    fn extract_tar_refuses_over_extracted_bytes_cap() {
        // 8 KiB of content against a 4 KiB absolute cap, with the ratio
        // allowance kept generous so the absolute cap is unambiguously
        // the guard that fires.
        let body = vec![b'A'; 8 * 1024];
        let bytes = file_tar(&[("big", &body)]);
        let dir = root();
        let bounds = ExtractBounds {
            max_extracted_bytes: 4096,
            max_compression_ratio: 1_000_000,
            ratio_floor_bytes: 0,
            max_entries: 8,
        };
        let len = bytes.len() as u64;
        let err = extract_tar(Cursor::new(bytes), len, dir.path(), bounds)
            .expect_err("byte cap must trip");
        assert_eq!(err, ExtractError::ExtractedBytesCap { cap: 4096 });
    }

    // -- bound: compression ratio --------------------------------------

    /// **The direction that still refuses.** A bomb against the shipped
    /// bounds: one zero-filled file expanding past the floor from an input
    /// whose ratio allowance is a small fraction of it. The ratio cap
    /// still refuses it, and refuses it at the floor — the file on disk is
    /// cut within one copy chunk *below* the floor, because the chunk that
    /// would cross it is charged before it is written — so a detected bomb
    /// costs the floor rather than the absolute cap's 4 GiB.
    #[test]
    fn a_bomb_past_the_floor_is_still_refused_at_the_floor() {
        let gz = fixtures::zero_file_gzip_tar("bomb", RATIO_FLOOR_BYTES + 4 * 1024 * 1024);
        let compressed_len = gz.len() as u64;
        assert!(
            compressed_len * MAX_COMPRESSION_RATIO < RATIO_FLOOR_BYTES / 2,
            "the fixture's ratio allowance must sit well below the floor, or the floor \
             is not what this pins; got {compressed_len} compressed"
        );
        let dir = root();
        let err = extract_tar(
            flate2::read::GzDecoder::new(Cursor::new(gz)),
            compressed_len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("a bomb past the floor must still be refused");
        assert_eq!(
            err,
            ExtractError::CompressionRatioCap {
                limit: MAX_COMPRESSION_RATIO,
                compressed: compressed_len,
                floor: RATIO_FLOOR_BYTES,
            }
        );
        let written = fs::metadata(dir.path().join("bomb"))
            .expect("stat the cut file")
            .len();
        assert!(
            written <= RATIO_FLOOR_BYTES && written > RATIO_FLOOR_BYTES - COPY_CHUNK_BYTES,
            "refused at the floor: {written} bytes on disk against a {RATIO_FLOOR_BYTES}-byte floor"
        );
    }

    /// Below the floor no ratio refuses: an expansion far past its ratio
    /// allowance and short of the floor is decided by the absolute cap
    /// alone — here tightened below the floor, and above one copy chunk,
    /// so that it is visibly the guard that fires. The same archive under
    /// the same bounds with no floor is refused by the ratio instead, which
    /// is what shows the floor, and nothing else, moved the outcome.
    #[test]
    fn below_the_floor_the_absolute_cap_alone_decides() {
        let gz = fixtures::zero_file_gzip_tar("zeros", 512 * 1024);
        let compressed_len = gz.len() as u64;
        let floored = ExtractBounds {
            max_extracted_bytes: 4 * COPY_CHUNK_BYTES,
            max_compression_ratio: 2,
            ratio_floor_bytes: 16 * COPY_CHUNK_BYTES,
            max_entries: 8,
        };
        assert!(
            compressed_len * 2 < COPY_CHUNK_BYTES,
            "the ratio must be past its cap within the first chunk; got {compressed_len}"
        );
        let refusal = |bounds: ExtractBounds| {
            let dir = root();
            extract_tar(
                flate2::read::GzDecoder::new(Cursor::new(gz.clone())),
                compressed_len,
                dir.path(),
                bounds,
            )
            .expect_err("a cap must trip")
        };

        assert_eq!(
            refusal(floored),
            ExtractError::ExtractedBytesCap {
                cap: 4 * COPY_CHUNK_BYTES
            }
        );
        assert!(
            matches!(
                refusal(ExtractBounds {
                    ratio_floor_bytes: 0,
                    ..floored
                }),
                ExtractError::CompressionRatioCap { floor: 0, .. }
            ),
            "without the floor the ratio refuses first"
        );
    }

    /// A gzip-tar whose expansion is ordinary must extract cleanly —
    /// the ratio cap must not false-positive on real archives.
    #[test]
    fn extract_tar_accepts_an_ordinary_gzip_tar() {
        // Pseudorandom (incompressible) bodies keep the ratio near 1.
        let body: Vec<u8> = {
            let mut state: u32 = 0x1234_5678;
            (0..8192)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect()
        };
        let tar = file_tar(&[
            ("package/package.json", br#"{"name":"x"}"#),
            ("package/blob", &body),
        ]);
        let gz = {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&tar).expect("gz write");
            enc.finish().expect("gz finish")
        };
        let compressed_len = gz.len() as u64;
        let dir = root();
        let stats = extract_tar(
            flate2::read::GzDecoder::new(Cursor::new(gz)),
            compressed_len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("an ordinary gzip-tar must extract");
        assert!(dir.path().join("package/package.json").exists());
        assert_eq!(stats.entries, 2);
    }

    /// The layer a `useradd` step leaves behind: a few hundred kilobytes
    /// of ordinary content, nearly all of it the zero-filled accounting
    /// files, compressing to under two kilobytes. Its ratio is far above
    /// the ratio cap and says nothing about it — over so few bytes a ratio
    /// is a property of how many zero-filled files there are, not of
    /// whether the archive is hostile — so it must extract whole.
    #[test]
    fn a_small_layer_of_zero_filled_files_extracts_whatever_its_ratio() {
        let gz = fixtures::useradd_layer_gzip_tar(1000);
        let compressed_len = gz.len() as u64;
        let dir = root();
        let stats = extract_tar(
            flate2::read::GzDecoder::new(Cursor::new(gz)),
            compressed_len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("a small archive must not be refused for its ratio");

        assert!(
            stats.bytes > compressed_len * MAX_COMPRESSION_RATIO,
            "the fixture must be past the ratio cap, or it proves nothing: \
             {} bytes from {compressed_len} compressed",
            stats.bytes
        );
        assert_eq!(stats.entries, 9);
        assert_eq!(
            fs::metadata(dir.path().join("var/log/lastlog"))
                .expect("stat lastlog")
                .len(),
            1001 * 292,
            "the largest zero-filled file lands whole, not cut at a cap"
        );
        assert!(dir.path().join("etc/passwd").is_file());
        assert!(dir.path().join("home/app").is_dir());
    }

    // -- bound: path containment ---------------------------------------

    /// `/../escape` is in the list deliberately: the leading separator
    /// is dropped, and the `..` behind it is refused over the same
    /// component stream, so an absolutely-spelled traversal is refused
    /// exactly as its relative spelling is.
    #[test]
    fn extract_tar_refuses_a_traversing_entry_path() {
        for path in ["../escape", "a/../../escape", "./../escape", "/../escape"] {
            let bytes = file_tar(&[(path, b"payload")]);
            let dir = root();
            let len = bytes.len() as u64;
            let err = extract_tar(
                Cursor::new(bytes),
                len,
                dir.path(),
                ExtractBounds::default_for_scan_materialisation(),
            )
            .expect_err("traversal must be refused");
            assert_eq!(
                err,
                ExtractError::UncontainedPath {
                    index: 0,
                    component: UncontainedComponent::ParentDir
                },
                "path {path}"
            );
        }
    }

    #[test]
    fn extract_zip_refuses_a_traversing_entry_path() {
        let bytes = zip_bytes(&[("../escape", b"payload")]);
        let dir = root();
        let len = bytes.len() as u64;
        let err = extract_zip(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("traversal must be refused");
        assert_eq!(
            err,
            ExtractError::UncontainedPath {
                index: 0,
                component: UncontainedComponent::ParentDir
            }
        );
    }

    /// The refusal locates the entry it refused: a traversal is refused
    /// wherever in the archive it sits, and the index an operator reads
    /// is that member's own position rather than the first one's. Two
    /// benign members ahead of it is what makes the assertion falsifiable
    /// — a refusal hard-coded to the start would read `0` here.
    #[test]
    fn extract_tar_refusal_names_the_position_of_the_traversing_member() {
        let bytes = file_tar(&[
            ("pkg/one.txt", b"first"),
            ("pkg/two.txt", b"second"),
            ("../escape", b"payload"),
        ]);
        let dir = root();
        let len = bytes.len() as u64;
        let err = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("traversal must be refused");
        assert_eq!(
            err,
            ExtractError::UncontainedPath {
                index: 2,
                component: UncontainedComponent::ParentDir
            }
        );
        assert!(err.to_string().contains('2'), "{err}");
    }

    /// A refusal must leave nothing behind outside the root. The
    /// containment check is lexical and runs before any filesystem call,
    /// so there is no window in which the escaping path exists.
    #[test]
    fn a_refused_traversal_creates_nothing_outside_the_root() {
        let outer = root();
        let inner = outer.path().join("scan-root");
        fs::create_dir(&inner).expect("mkdir inner");
        let bytes = file_tar(&[("../escaped.txt", b"payload")]);
        let len = bytes.len() as u64;
        let _ = extract_tar(
            Cursor::new(bytes),
            len,
            &inner,
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("traversal must be refused");
        assert!(
            !outer.path().join("escaped.txt").exists(),
            "the refused entry must not have been written outside the root"
        );
    }

    /// An absolute member name is not an escape attempt: it names the
    /// same place under the root that its relative spelling does, so it
    /// extracts there. The leading separator is the *only* thing dropped
    /// — the entry lands under the extraction root, never at the
    /// filesystem path it spells.
    #[test]
    fn an_absolute_entry_path_extracts_under_the_root() {
        let bytes = tar_bytes(&[("/etc/passwd", tar::EntryType::Regular, b"root:x:0:0")]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("an absolute member name is an ordinary tar shape, not a refusal");
        assert_eq!(stats.entries, 1);
        assert_eq!(
            fs::read(dir.path().join("etc/passwd")).expect("read the contained path"),
            b"root:x:0:0"
        );
    }

    #[test]
    fn an_absolute_zip_entry_path_extracts_under_the_root() {
        let bytes = zip_bytes(&[("/etc/passwd", b"root:x:0:0")]);
        let dir = root();
        let len = bytes.len() as u64;
        extract_zip(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("an absolute member name is an ordinary zip shape, not a refusal");
        assert_eq!(
            fs::read(dir.path().join("etc/passwd")).expect("read the contained path"),
            b"root:x:0:0"
        );
    }

    /// The member list measured on every OCI layer blob of the
    /// population this rule exists for — `/PaxHeaders.0`, `/`, then
    /// ordinary relative members — with every one of them an entry the
    /// iteration yields, so every one of them is put to the containment
    /// rule. Each absolute name used to refuse the whole archive, so
    /// none of those layers was ever examined; all four must now land.
    ///
    /// A real pax extension record is folded away before the rule sees
    /// it, which is what
    /// `a_pax_extension_record_is_folded_away_before_the_path_check`
    /// pins; this test is the containment rule over the same names.
    #[test]
    fn extract_tar_accepts_the_measured_absolute_member_shape() {
        let bytes = file_tar(&[
            ("/PaxHeaders.0", b""),
            ("/", b""),
            ("app/", b""),
            ("app/app.jar", b"jar bytes"),
        ]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("the measured real-world layer shape must extract");
        assert_eq!(stats.entries, 4);
        assert!(
            dir.path().join("PaxHeaders.0").is_file(),
            "the absolute pax-header member lands under the root"
        );
        assert!(dir.path().join("app").is_dir());
        assert_eq!(
            fs::read(dir.path().join("app/app.jar")).expect("read app.jar"),
            b"jar bytes"
        );
    }

    /// The shape every `tar -C dir .` producer emits: the archive's own
    /// first entry is the root directory `./`, followed by ordinary
    /// `./`-prefixed paths. None of it is a traversal — `./` names the
    /// workspace root, which already exists — so the whole archive must
    /// extract, not refuse on the first entry.
    #[test]
    fn extract_tar_accepts_its_own_root_entry() {
        let bytes = file_tar(&[("./", b""), ("./usr/", b""), ("./usr/share/x.crt", b"cert")]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("a tar -C dir . root entry must not refuse the archive");
        assert_eq!(
            fs::read(dir.path().join("usr/share/x.crt")).expect("read"),
            b"cert"
        );
        assert_eq!(stats.entries, 3);
    }

    #[test]
    fn extract_zip_accepts_its_own_root_entry() {
        let bytes = zip_bytes(&[("./", b""), ("./usr/share/x.crt", b"cert")]);
        let dir = root();
        let len = bytes.len() as u64;
        extract_zip(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("a zip root entry must not refuse the archive");
        assert_eq!(
            fs::read(dir.path().join("usr/share/x.crt")).expect("read"),
            b"cert"
        );
    }

    /// Where the refusal in the measured population actually came from.
    ///
    /// A pax local-extension record (tar `typeflag 'x'`) whose header
    /// carries recognised ustar or GNU magic is **not** yielded by `tar`
    /// 0.4.46: the crate reads it, folds its fields into the member that
    /// follows, and the iteration never sees it. So its name never
    /// reaches [`contained_relative_path`], and an archive whose only
    /// absolute names are such a record plus the root member `/` was
    /// refused by the `/` member alone.
    ///
    /// Pinned because the containment rule's reach rests on it: if the
    /// crate ever starts yielding these records, their names start being
    /// evaluated and this test goes red instead of the behaviour
    /// changing unobserved.
    #[test]
    fn a_pax_extension_record_is_folded_away_before_the_path_check() {
        let bytes = tar_bytes(&[
            ("/PaxHeaders.0", tar::EntryType::XHeader, b""),
            ("/", tar::EntryType::Directory, b""),
            ("app/app.jar", tar::EntryType::Regular, b"jar bytes"),
        ]);
        let yielded: Vec<PathBuf> = {
            let mut archive = tar::Archive::new(Cursor::new(bytes.clone()));
            archive
                .entries()
                .expect("entries")
                .map(|e| e.expect("entry").path().expect("entry path").into_owned())
                .collect()
        };
        assert_eq!(
            yielded,
            vec![PathBuf::from("/"), PathBuf::from("app/app.jar")],
            "a pax extension record must not reach the iteration"
        );

        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("the absolute root member must not refuse the archive");
        assert_eq!(stats.entries, 2);
        assert_eq!(
            fs::read(dir.path().join("app/app.jar")).expect("read app.jar"),
            b"jar bytes"
        );
    }

    /// A root entry carrying an actual body is a malformed archive shape
    /// (a regular file cannot be named "the workspace root"), not a path
    /// escape — the refusal must be `Malformed`, not `UncontainedPath`.
    #[test]
    fn extract_tar_refuses_a_root_entry_with_a_body_as_malformed() {
        let bytes = tar_bytes(&[(".", tar::EntryType::Regular, b"unexpected")]);
        let dir = root();
        let len = bytes.len() as u64;
        let err = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("a root entry with a body must be refused");
        assert!(matches!(err, ExtractError::Malformed(_)), "{err:?}");
    }

    // -- links: skipped and counted, never a refusal --------------------

    #[test]
    fn extract_tar_skips_and_counts_a_symlink_escaping_the_root() {
        let bytes = tar_bytes(&[("evil", tar::EntryType::Symlink, b"../../etc/passwd")]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("an escaping symlink target must not refuse the archive");
        assert_eq!(stats.skipped_links, 1);
        assert!(!dir.path().join("evil").exists());
    }

    #[test]
    fn extract_tar_skips_and_counts_an_absolute_symlink_target() {
        let bytes = tar_bytes(&[("evil", tar::EntryType::Symlink, b"/etc/passwd")]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("an absolute symlink target must not refuse the archive");
        assert_eq!(stats.skipped_links, 1);
        assert!(!dir.path().join("evil").exists());
    }

    #[test]
    fn extract_tar_skips_and_counts_a_hardlink_escaping_the_root() {
        let bytes = tar_bytes(&[("evil", tar::EntryType::Link, b"../outside")]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("an escaping hardlink target must not refuse the archive");
        assert_eq!(stats.skipped_links, 1);
        assert!(!dir.path().join("evil").exists());
    }

    /// A link entry is skipped and counted regardless of where its target
    /// points, contained or not: it carries no bytes, so creating it
    /// would only give the scanner another path to follow.
    #[test]
    fn a_link_is_skipped_and_counted_whether_or_not_its_target_is_contained() {
        let bytes = tar_bytes(&[
            ("real.txt", tar::EntryType::Regular, b"content"),
            ("link.txt", tar::EntryType::Symlink, b"real.txt"),
            ("sub/up.txt", tar::EntryType::Symlink, b"../real.txt"),
            ("escaping.txt", tar::EntryType::Symlink, b"/etc/passwd"),
        ]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("no link, contained or not, refuses the archive");
        assert!(dir.path().join("real.txt").exists());
        assert!(
            !dir.path().join("link.txt").exists(),
            "a link entry must not be materialised"
        );
        assert!(!dir.path().join("sub/up.txt").exists());
        assert!(!dir.path().join("escaping.txt").exists());
        assert_eq!(stats.skipped_links, 3);
    }

    /// The busybox-shaped root filesystem this change exists for: a real
    /// distro layer's ordinary mix of an absolute symlink, a relative
    /// symlink, an escaping symlink and a hardlink, none of which are an
    /// attack — a `/bin/sh -> /bin/busybox` is exactly what every real OS
    /// layer looks like.
    #[test]
    fn a_busybox_shaped_layer_extracts_its_regular_files_and_skips_every_link() {
        let bytes = tar_bytes(&[
            ("bin/busybox", tar::EntryType::Regular, b"#!/bin/busybox\n"),
            ("bin/sh", tar::EntryType::Symlink, b"/bin/busybox"),
            ("lib", tar::EntryType::Symlink, b"usr/lib"),
            ("usr/lib/libc.so", tar::EntryType::Regular, b"not real"),
            ("etc/passwd", tar::EntryType::Regular, b"root:x:0:0\n"),
            (
                "etc/escape",
                tar::EntryType::Symlink,
                b"../../../../outside",
            ),
            ("etc/hardlink", tar::EntryType::Link, b"etc/passwd"),
        ]);
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_tar(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("a real root filesystem's absolute symlinks must not refuse the archive");

        assert_eq!(stats.skipped_links, 4);
        assert!(dir.path().join("bin/busybox").exists());
        assert!(dir.path().join("usr/lib/libc.so").exists());
        assert!(dir.path().join("etc/passwd").exists());
        for link in ["bin/sh", "lib", "etc/escape", "etc/hardlink"] {
            assert!(
                !dir.path().join(link).exists(),
                "link entry {link} must not be materialised"
            );
        }
    }

    // -- malformed input -----------------------------------------------

    #[test]
    fn extract_zip_refuses_a_non_zip_input() {
        let dir = root();
        let err = extract_zip(
            Cursor::new(b"not a zip".to_vec()),
            9,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("non-zip must be refused");
        assert!(matches!(err, ExtractError::Malformed(_)), "{err:?}");
    }

    #[test]
    fn extract_tar_refuses_a_truncated_archive() {
        let mut bytes = file_tar(&[("f", &vec![b'x'; 2048])]);
        bytes.truncate(700);
        let dir = root();
        let err = extract_tar(
            Cursor::new(bytes),
            700,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("a truncated archive must be refused");
        assert!(matches!(err, ExtractError::Malformed(_)), "{err:?}");
    }

    #[test]
    fn extract_tar_of_a_non_tar_input_is_refused() {
        let dir = root();
        let err = extract_tar(
            Cursor::new(b"definitely not a tar archive at all".to_vec()),
            35,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect_err("non-tar must be refused");
        assert!(matches!(err, ExtractError::Malformed(_)), "{err:?}");
    }

    // -- pure helpers --------------------------------------------------

    #[test]
    fn contained_relative_path_normalises_a_relative_name() {
        assert_eq!(
            contained_relative_path(Path::new("./a/./b")),
            Ok(PathContainment::Relative(PathBuf::from("a/b")))
        );
        assert_eq!(
            contained_relative_path(Path::new("a/b")),
            Ok(PathContainment::Relative(PathBuf::from("a/b")))
        );
    }

    #[test]
    fn contained_relative_path_reads_a_name_that_normalises_to_nothing_as_the_root() {
        for name in ["", ".", "./"] {
            assert_eq!(
                contained_relative_path(Path::new(name)),
                Ok(PathContainment::Root),
                "name {name:?}"
            );
        }
    }

    /// A leading separator is dropped: `/usr/bin/foo` names the same
    /// place under the extraction root as `usr/bin/foo`, and is what an
    /// archiver produces when it is handed an absolute path.
    #[test]
    fn contained_relative_path_strips_a_leading_separator() {
        assert_eq!(
            contained_relative_path(Path::new("/usr/bin/foo")),
            Ok(PathContainment::Relative(PathBuf::from("usr/bin/foo")))
        );
    }

    /// The measured real-world entry: the pax-header member an archiver
    /// writes beside an absolute member name.
    #[test]
    fn contained_relative_path_strips_the_separator_from_a_pax_header_name() {
        assert_eq!(
            contained_relative_path(Path::new("/PaxHeaders.0")),
            Ok(PathContainment::Relative(PathBuf::from("PaxHeaders.0")))
        );
    }

    /// A bare separator takes the same answer `.` takes: it names the
    /// extraction root, which already exists.
    #[test]
    fn contained_relative_path_reads_a_bare_separator_as_the_root() {
        assert_eq!(
            contained_relative_path(Path::new("/")),
            Ok(PathContainment::Root)
        );
    }

    /// The arm that does not move. Dropping the leading separator runs
    /// over the same component stream the `..` refusal does, so an
    /// absolutely-spelled traversal is refused exactly as its relative
    /// spelling is — and the refusal names the rule that fired.
    #[test]
    fn contained_relative_path_refuses_a_traversal_however_it_is_spelled() {
        for name in ["../up", "a/../../up", "/../etc/passwd", "/a/../../up"] {
            assert_eq!(
                contained_relative_path(Path::new(name)),
                Err(UncontainedComponent::ParentDir),
                "name {name:?}"
            );
        }
    }

    /// A refusal names its rule in words and the refused entry's
    /// position as a number, and never reproduces the entry's own name,
    /// which is archive data.
    #[test]
    fn an_uncontained_refusal_names_the_rule_and_the_position_and_not_the_entry() {
        for component in [
            UncontainedComponent::ParentDir,
            UncontainedComponent::Prefix,
        ] {
            let rendered = ExtractError::UncontainedPath {
                index: 9,
                component,
            }
            .to_string();
            assert!(rendered.contains("not contained"), "{rendered}");
            assert!(rendered.contains(component.as_str()), "{rendered}");
            assert!(rendered.contains('9'), "{rendered}");
        }
        assert!(UncontainedComponent::ParentDir.as_str().contains(".."));
        assert!(UncontainedComponent::Prefix.as_str().contains("prefix"));
        assert_ne!(
            ExtractError::UncontainedPath {
                index: 0,
                component: UncontainedComponent::ParentDir
            },
            ExtractError::UncontainedPath {
                index: 0,
                component: UncontainedComponent::Prefix
            },
            "the two rules are different refusals, not one"
        );
        assert_ne!(
            ExtractError::UncontainedPath {
                index: 0,
                component: UncontainedComponent::ParentDir
            },
            ExtractError::UncontainedPath {
                index: 2,
                component: UncontainedComponent::ParentDir
            },
            "one rule at two positions is two refusals, not one"
        );
    }

    #[test]
    fn byte_budget_charges_both_ceilings() {
        let bounds = ExtractBounds {
            max_extracted_bytes: 100,
            max_compression_ratio: 2,
            ratio_floor_bytes: 0,
            max_entries: 8,
        };
        // Ratio allowance is 2 x 10 = 20, below the absolute 100, so the
        // ratio is what fires.
        let mut budget = ByteBudget::new(bounds, 10);
        assert!(budget.charge(20).is_ok(), "at the ratio allowance is fine");
        assert!(matches!(
            budget.charge(1),
            Err(ExtractError::CompressionRatioCap { .. })
        ));
        // With a compressed size large enough that the ratio allowance
        // exceeds the absolute cap, the absolute cap fires instead.
        let mut budget = ByteBudget::new(bounds, 1_000);
        assert!(budget.charge(100).is_ok());
        assert!(matches!(
            budget.charge(1),
            Err(ExtractError::ExtractedBytesCap { cap: 100 })
        ));
    }

    /// The floor's arithmetic, on the shipped bounds. It raises the ratio
    /// allowance to the floor and never adds to it: an input whose ratio
    /// allowance is below the floor may write exactly the floor and not a
    /// byte more, and an input whose allowance is above the floor is held
    /// to its ratio exactly as it was before there was a floor.
    #[test]
    fn the_floor_raises_the_ratio_allowance_and_never_adds_to_it() {
        let shipped = ExtractBounds::default_for_scan_materialisation();

        let mut budget = ByteBudget::new(shipped, 1024);
        assert!(
            budget.charge(RATIO_FLOOR_BYTES).is_ok(),
            "up to the floor, the ratio does not refuse"
        );
        assert_eq!(
            budget.charge(1),
            Err(ExtractError::CompressionRatioCap {
                limit: MAX_COMPRESSION_RATIO,
                compressed: 1024,
                floor: RATIO_FLOOR_BYTES,
            }),
            "past the floor, it does"
        );

        let compressed = RATIO_FLOOR_BYTES / MAX_COMPRESSION_RATIO * 2;
        let ratio_allowance = compressed * MAX_COMPRESSION_RATIO;
        assert!(ratio_allowance > RATIO_FLOOR_BYTES && ratio_allowance < MAX_EXTRACTED_BYTES);
        let mut budget = ByteBudget::new(shipped, compressed);
        assert!(budget.charge(ratio_allowance).is_ok());
        assert!(
            matches!(
                budget.charge(1),
                Err(ExtractError::CompressionRatioCap { .. })
            ),
            "an allowance above the floor is the ratio's own, not the floor's plus the ratio's"
        );
    }

    /// A compressed size large enough to wrap the ratio multiplication
    /// must not produce a *tighter* allowance than intended.
    #[test]
    fn byte_budget_ratio_saturates_instead_of_wrapping() {
        let bounds = ExtractBounds {
            max_extracted_bytes: u64::MAX,
            max_compression_ratio: 100,
            ratio_floor_bytes: 0,
            max_entries: 8,
        };
        let mut budget = ByteBudget::new(bounds, u64::MAX);
        assert!(budget.charge(1_000_000).is_ok());
    }

    #[test]
    fn shipped_bounds_are_the_documented_values() {
        let b = ExtractBounds::default_for_scan_materialisation();
        assert_eq!(b.max_extracted_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(b.max_compression_ratio, 100);
        assert_eq!(b.ratio_floor_bytes, 256 * 1024 * 1024);
        assert_eq!(b.max_entries, 200_000);
    }

    #[test]
    fn extract_errors_name_their_guard() {
        assert!(ExtractError::ExtractedBytesCap { cap: 7 }
            .to_string()
            .contains("extracted-bytes cap"));
        let ratio = ExtractError::CompressionRatioCap {
            limit: 100,
            compressed: 5,
            floor: 4096,
        }
        .to_string();
        assert!(ratio.contains("decompression-ratio cap"), "{ratio}");
        assert!(
            ratio.contains("4096-byte floor"),
            "the floor is part of the refusal: {ratio}"
        );
        assert!(ExtractError::EntryCap { cap: 3 }
            .to_string()
            .contains("entry cap"));
        assert!(ExtractError::UncontainedPath {
            index: 0,
            component: UncontainedComponent::ParentDir
        }
        .to_string()
        .contains("not contained"));
        assert!(ExtractError::UndecodableEntryName { index: 4 }
            .to_string()
            .contains("cannot be decoded"));
        assert!(ExtractError::Malformed("why".into())
            .to_string()
            .contains("why"));
    }

    /// Overwrite an ASCII placeholder name in a built archive with bytes
    /// that are not valid UTF-8, and set general-purpose bit 11 — the flag
    /// by which a producer declares "the name in this header is UTF-8" —
    /// in the header the name belongs to.
    ///
    /// The name is stored twice (local file header, central directory) and
    /// both copies must agree, so the rewrite is driven by scanning for
    /// the placeholder; the returned count is how many headers were
    /// rewritten, which lets a caller prove it hit real name fields and
    /// not a coincidental byte run in compressed data. Flags sit at +6 of
    /// a local file header (name at +30) and +8 of a central directory
    /// record (name at +46); bit 11 is `0x08` of that u16's high byte.
    fn forge_non_utf8_name(bytes: &mut [u8], placeholder: &[u8], replacement: &[u8]) -> usize {
        assert_eq!(
            placeholder.len(),
            replacement.len(),
            "name length is declared"
        );
        let headers: [(&[u8], usize, usize); 2] = [
            (&[0x50, 0x4b, 0x03, 0x04], 30, 6),
            (&[0x50, 0x4b, 0x01, 0x02], 46, 8),
        ];
        let mut patched = 0;
        let mut at = 0;
        while at + placeholder.len() <= bytes.len() {
            let hit = &bytes[at..at + placeholder.len()] == placeholder;
            let header = headers.iter().find(|(sig, name_off, _)| {
                hit && at >= *name_off && &bytes[at - name_off..at - name_off + 4] == *sig
            });
            match header {
                Some((_, name_off, flags_off)) => {
                    let flags_at = at - name_off + flags_off;
                    bytes[at..at + placeholder.len()].copy_from_slice(replacement);
                    bytes[flags_at + 1] |= 0x08;
                    patched += 1;
                    at += placeholder.len();
                }
                None => at += 1,
            }
        }
        patched
    }

    /// The condition `ExtractError::UndecodableEntryName` is about, driven
    /// as far as this `zip` version permits — and a tripwire for the day
    /// it permits further.
    ///
    /// Measured against zip 9.0.3: `ZipFile::name()` is fallible in its
    /// signature but unconditionally `Ok` in its body. It tries UTF-8 and
    /// otherwise decodes CP437, which is total over bytes — all 256 values
    /// map to a character — and it never consults the UTF-8 flag. So a
    /// name that declares itself UTF-8 and is not UTF-8 is transliterated
    /// rather than refused, the refusal arm is unreachable through the
    /// crate's public reader, and what this archive actually produces is a
    /// file materialised under an **invented** path.
    ///
    /// This test asserts that outcome, because asserting the refusal would
    /// be asserting something no input can cause. If a future `zip` makes
    /// the decode fail, the `expect` below goes red and names the arm that
    /// has become live.
    #[test]
    fn extract_zip_undecodable_name_probe_zip9_materialises_a_cp437_path() {
        let mut bytes = zip_bytes(&[("NAME.txt", b"payload")]);
        let patched = forge_non_utf8_name(&mut bytes, b"NAME", &[0xff, 0xfe, 0xff, 0xfe]);
        assert_eq!(
            patched, 2,
            "the forged name must land in both the local header and the central directory"
        );

        let mut archive =
            zip::ZipArchive::new(Cursor::new(bytes.clone())).expect("forged archive still opens");
        let forged = archive.by_index(0).expect("forged entry opens");
        assert!(
            std::str::from_utf8(forged.name_raw()).is_err(),
            "the forged name bytes must not be valid UTF-8, or the probe proves nothing"
        );
        let decoded = forged
            .name()
            .expect(
                "zip 9.0.3 decodes any name byte sequence via CP437; an Err here means the \
                 crate became fallible in fact as well as in signature — rewrite this probe to \
                 assert ExtractError::UndecodableEntryName and an empty extraction root, which \
                 is then reachable",
            )
            .into_owned();
        assert_eq!(decoded, "\u{a0}\u{25a0}\u{a0}\u{25a0}.txt");
        drop(forged);

        // Consequence for materialisation: the entry is written, under the
        // name CP437 invented for it.
        let dir = root();
        let len = bytes.len() as u64;
        let stats = extract_zip(
            Cursor::new(bytes),
            len,
            dir.path(),
            ExtractBounds::default_for_scan_materialisation(),
        )
        .expect("zip 9.0.3 raises no undecodable name, so the archive is accepted");
        assert_eq!(stats.entries, 1);
        assert_eq!(
            fs::read(dir.path().join(&decoded)).expect("the invented path was materialised"),
            b"payload"
        );
    }

    /// The refusal is terminal and carries the entry index, so an operator
    /// reading the `UnusableArchive` log line can tell which member of the
    /// archive could not be evaluated — without the undecodable bytes
    /// themselves being reproduced anywhere.
    #[test]
    fn undecodable_entry_name_refusal_names_the_index_and_not_the_bytes() {
        let e = ExtractError::UndecodableEntryName { index: 17 };
        let rendered = e.to_string();
        assert!(rendered.contains("17"), "{rendered}");
        assert!(rendered.contains("cannot be decoded"), "{rendered}");
        assert_ne!(
            e,
            ExtractError::UncontainedPath {
                index: 17,
                component: UncontainedComponent::ParentDir
            }
        );
        assert_eq!(e, ExtractError::UndecodableEntryName { index: 17 });
    }

    #[test]
    fn extract_stats_defaults_to_empty() {
        let s = ExtractStats::default();
        assert_eq!(s.entries, 0);
        assert_eq!(s.bytes, 0);
        assert_eq!(s.skipped_links, 0);
    }
}
