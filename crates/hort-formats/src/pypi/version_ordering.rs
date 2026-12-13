//! PyPI's version ordering — [PEP 440] precedence over the version
//! strings a simple index carries.
//!
//! The comparator [`PyPiFormatHandler`](crate::pypi::PyPiFormatHandler)
//! hands out as its `VersionDiscovery::version_ordering`, and the one the
//! PyPI serve path builds its indexes with.
//!
//! [PEP 440]: https://peps.python.org/pep-0440/

use std::cmp::Ordering;

use hort_domain::ports::format_handler::VersionOrdering;

use crate::version_number::Decimal;

/// [PEP 440][pep440] version ordering for PyPI.
///
/// Parses the public-version layout
/// `[N!]N(.N)*[{a|b|rc}N][.postN][.devN][+local]` in every spelling PEP 440
/// §Normalization admits, which is the grammar of `packaging`'s
/// `VERSION_PATTERN` (PyPI's reference implementation):
///
/// - **Case and whitespace** — case-insensitive; leading and trailing
///   whitespace ignored; an optional leading `v`.
/// - **Epoch** (`N!`) — default 0. Higher epoch wins absolutely.
/// - **Release segment** (`N(.N)*`) — any count of dotted non-negative
///   integers; trailing zeros are insignificant (`1.0` == `1.0.0`).
/// - **Pre-release** — `a`/`alpha`, `b`/`beta`, `rc`/`c`/`pre`/`preview`,
///   normalized to `a < b < rc`; sorts *below* the release
///   (`1.0a1 < 1.0`). A separator (`.`, `-`, `_`) may stand before the
///   signifier and between it and its number (`1.0-rc.1` == `1.0rc1`).
/// - **Post-release** — `post`/`rev`/`r`, with the same separators, or
///   the implicit `-N` (`1.0-1` == `1.0.post1`); sorts *above* the release.
///   The implicit form is position-sensitive: `-1` is a post release only
///   where a post release may stand, while `-rc1` is a pre-release
///   separator — which is why this is a grammar and not a punctuation
///   rewrite.
/// - **Dev-release** — `dev`, same separators; sorts below a pre-release
///   and release of the same version (`1.0.dev1 < 1.0a1 < 1.0`), and a
///   pre or post with a dev sorts just below the same without one.
/// - **Implicit numbers** — a signifier with no number reads as `0`
///   (`1.0a` == `1.0a0`).
/// - **Width** — every numeric component (epoch, release, pre, post, dev,
///   a numeric local segment) is an integer of any width, as PEP 440
///   bounds none; leading zeros are insignificant (`01.0` == `1.0`).
/// - **Local version** (`+label`) — one or more ASCII alphanumeric
///   segments separated by `.`, `-` or `_`; a version *with* a local label
///   sorts above the same version without one; segment by segment, a
///   numeric segment outranks an alphanumeric one and alphanumerics
///   compare lexically. An upstream PyPI simple index does not advertise
///   local versions (they exist for private builds), so this is mainly
///   defensive.
///
/// The comparison is `packaging`'s sort key: epoch, release, then the
/// pre/post/dev tiers, then the local label.
///
/// **Malformed bucket.** A string the grammar refuses — `1.0+` (an empty
/// local label), `1.0-`, `not-a-version` — is not a PEP 440 version. It
/// still has to land somewhere, so it forms its own class below every
/// valid version, ordered bytewise within the class. A single weird
/// upstream entry therefore never breaks the serve-side filter, and the
/// order stays total over every string.
///
/// **Not supported,** two corners, both of which land the string in the
/// malformed bucket. `packaging` matches the grammar case-insensitively
/// under Python's Unicode case folding, so a few non-ASCII characters that
/// fold to an ASCII letter (U+212A KELVIN SIGN and U+004B for `k`, U+017F
/// LATIN SMALL LETTER LONG S and U+0130 LATIN CAPITAL LETTER I WITH DOT
/// ABOVE among them) are accepted there in a signifier or local label;
/// here case folding is ASCII-only. And the whitespace this parser trims
/// is Rust's `char::is_whitespace`, while Python's `\s` also matches
/// U+001C to U+001F, so a version wrapped in those four control
/// characters is accepted by the PEP's own regex and refused here.
///
/// Hand-rolled rather than built on the `pep440_rs` crate this crate uses
/// for specifier resolution: the need here is *ordering only*, and it has
/// to be total over whatever the upstream index advertises — a version
/// string a strict parser refuses still has to land somewhere, not fail
/// the serve path. Consistent with the npm comparator for the same
/// reason. `pep440_rs` is the independent implementation the tests hold
/// this one against.
///
/// [pep440]: https://peps.python.org/pep-0440/
#[derive(Debug, Default, Clone, Copy)]
pub struct Pep440Ordering;

impl VersionOrdering for Pep440Ordering {
    fn compare(&self, a: &str, b: &str) -> Ordering {
        Pep440SortKey::of(a).cmp(&Pep440SortKey::of(b))
    }
}

/// Where a version string sorts: its class, then its place in the class.
///
/// The variant order is the class order — a malformed string sorts below
/// every valid version.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440SortKey<'a> {
    /// Refused by the grammar: ordered bytewise among its class.
    Malformed(&'a [u8]),
    /// A valid PEP 440 version.
    Valid(ParsedPep440Version),
}

impl<'a> Pep440SortKey<'a> {
    fn of(version: &'a str) -> Self {
        match ParsedPep440Version::parse(version) {
            Some(parsed) => Self::Valid(parsed),
            None => Self::Malformed(version.as_bytes()),
        }
    }
}

/// A parsed PEP 440 version, as `packaging`'s sort key. The field order is
/// the comparison order and every field's type orders as PEP 440 requires,
/// so the derived `Ord` is the PEP 440 order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ParsedPep440Version {
    epoch: Decimal,
    /// Release segments with every trailing zero stripped (`1.0.0` and
    /// `1.0` are both `[1]`, `0.0` is `[]`). Stripped, comparing as a
    /// sequence — a proper prefix first — is comparing zero-padded.
    release: Vec<Decimal>,
    pre: Pep440PreRank,
    /// `None` sorts below every post release.
    post: Option<Decimal>,
    dev: Pep440DevRank,
    /// `None` sorts below every local label.
    local: Option<Vec<Pep440LocalSegment>>,
}

/// The pre-release tier. The variant order is the tier order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440PreRank {
    /// A dev release with neither a pre nor a post release (`1.0.dev1`):
    /// below every pre-release of the same version.
    DevOnly,
    /// A pre-release.
    Pre(Pep440PreKind, Decimal),
    /// No pre-release: a final or post release.
    Release,
}

/// The dev-release tier. The variant order is the tier order: a dev
/// release sorts below the same version without one.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440DevRank {
    Dev(Decimal),
    NoDev,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Pep440PreKind {
    /// `a` / `alpha`
    Alpha,
    /// `b` / `beta`
    Beta,
    /// `rc` / `c` / `pre` / `preview`
    Rc,
}

/// PEP 440 local-version segment. Per §Local version identifiers, numeric
/// segments outrank alphanumeric ones; the variant order is that order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440LocalSegment {
    Alphanumeric(String),
    Numeric(Decimal),
}

/// The pre-release signifiers in the order `packaging`'s pattern tries
/// them — a longer spelling before its own prefix.
const PRE_SIGNIFIERS: [(&str, Pep440PreKind); 8] = [
    ("alpha", Pep440PreKind::Alpha),
    ("a", Pep440PreKind::Alpha),
    ("beta", Pep440PreKind::Beta),
    ("b", Pep440PreKind::Beta),
    ("preview", Pep440PreKind::Rc),
    ("pre", Pep440PreKind::Rc),
    ("c", Pep440PreKind::Rc),
    ("rc", Pep440PreKind::Rc),
];

/// The post-release signifiers, in the same order discipline.
const POST_SIGNIFIERS: [&str; 3] = ["post", "rev", "r"];

impl ParsedPep440Version {
    /// Parse `input` against `packaging`'s `VERSION_PATTERN`, or `None` if
    /// the grammar refuses it.
    ///
    /// The pattern's only optional pieces that could be read more than one
    /// way are the separators. A separator before a signifier is taken only
    /// when the signifier follows it; a separator after a signifier is
    /// taken whenever present, as the pattern's greedy `[-_\.]?` takes it —
    /// what follows a signifier (another signifier's optional separator, a
    /// `-N` post release, `+`, the end) parses the same either way, so the
    /// greedy reading never refuses a string the pattern accepts.
    fn parse(input: &str) -> Option<Self> {
        let lowered = input.trim().to_ascii_lowercase();
        let mut cursor = Cursor::new(&lowered);
        cursor.eat("v");

        let epoch = cursor.epoch();
        if !cursor.digit_at(0) {
            return None;
        }
        let mut release = vec![cursor.number()];
        while cursor.peek(0) == Some(b'.') && cursor.digit_at(1) {
            cursor.advance(1);
            release.push(cursor.number());
        }
        while release.last().is_some_and(Decimal::is_zero) {
            release.pop();
        }

        let pre = cursor.pre();
        let post = cursor.post();
        let dev = cursor.signified(&["dev"]).map(|(_, n)| n);
        let local = if cursor.eat("+") {
            Some(cursor.local()?)
        } else {
            None
        };
        if !cursor.at_end() {
            return None;
        }

        let pre = match (pre, &post, &dev) {
            (Some((kind, n)), _, _) => Pep440PreRank::Pre(kind, n),
            (None, None, Some(_)) => Pep440PreRank::DevOnly,
            (None, _, _) => Pep440PreRank::Release,
        };
        Some(Self {
            epoch,
            release,
            pre,
            post,
            dev: dev.map_or(Pep440DevRank::NoDev, Pep440DevRank::Dev),
            local,
        })
    }
}

/// A position in a lowercased version string.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self, ahead: usize) -> Option<u8> {
        self.bytes.get(self.pos + ahead).copied()
    }

    /// Whether the byte `ahead` of here is an ASCII digit.
    fn digit_at(&self, ahead: usize) -> bool {
        self.peek(ahead).is_some_and(|b| b.is_ascii_digit())
    }

    fn advance(&mut self, by: usize) {
        self.pos += by;
    }

    fn at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    /// Consume `literal` if it is next.
    fn eat(&mut self, literal: &str) -> bool {
        let matches = self.bytes[self.pos..].starts_with(literal.as_bytes());
        if matches {
            self.advance(literal.len());
        }
        matches
    }

    /// Consume one `.`, `-` or `_` if it is next.
    fn eat_separator(&mut self) -> bool {
        let matches = matches!(self.peek(0), Some(b'.' | b'-' | b'_'));
        if matches {
            self.advance(1);
        }
        matches
    }

    /// Consume the run of ASCII digits starting here, possibly empty.
    fn digit_run(&mut self) -> &'a str {
        let start = self.pos;
        while self.digit_at(0) {
            self.advance(1);
        }
        // Only ASCII digits were consumed, so the slice is UTF-8.
        std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or_default()
    }

    /// The number starting here; zero when no digit is next, which is
    /// PEP 440's implicit number where one is optional.
    fn number(&mut self) -> Decimal {
        Decimal::from_digit_run(self.digit_run())
    }

    /// `N!` if present, `0` otherwise.
    fn epoch(&mut self) -> Decimal {
        let start = self.pos;
        let run = self.digit_run();
        if !run.is_empty() && self.eat("!") {
            return Decimal::from_digit_run(run);
        }
        self.pos = start;
        Decimal::zero()
    }

    /// `[-_.]? signifier [-_.]? N?` for the first of `signifiers` that is
    /// next: the signifier's index and its number, `0` when it has none
    /// (PEP 440's implicit number). `None`, with nothing consumed, when no
    /// signifier is next.
    fn signified(&mut self, signifiers: &[&str]) -> Option<(usize, Decimal)> {
        let start = self.pos;
        self.eat_separator();
        let Some(index) = signifiers.iter().position(|s| self.eat(s)) else {
            self.pos = start;
            return None;
        };
        self.eat_separator();
        Some((index, self.number()))
    }

    /// The pre-release, if one is next.
    fn pre(&mut self) -> Option<(Pep440PreKind, Decimal)> {
        let spellings = PRE_SIGNIFIERS.map(|(spelling, _)| spelling);
        self.signified(&spellings)
            .map(|(index, n)| (PRE_SIGNIFIERS[index].1, n))
    }

    /// The post release, if one is next: the implicit `-N`, or a signified
    /// one.
    fn post(&mut self) -> Option<Decimal> {
        if self.peek(0) == Some(b'-') && self.digit_at(1) {
            self.advance(1);
            return Some(self.number());
        }
        self.signified(&POST_SIGNIFIERS).map(|(_, n)| n)
    }

    /// A local label: one or more ASCII alphanumeric segments separated by
    /// single `.`, `-` or `_`, running to the end of the string. `None` if
    /// a segment is empty.
    fn local(&mut self) -> Option<Vec<Pep440LocalSegment>> {
        let mut segments = Vec::new();
        loop {
            let start = self.pos;
            while self.peek(0).is_some_and(|b| b.is_ascii_alphanumeric()) {
                self.advance(1);
            }
            // Only ASCII alphanumerics were consumed, so the slice is UTF-8.
            let segment = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or_default();
            if segment.is_empty() {
                return None;
            }
            segments.push(match Decimal::parse(segment) {
                Some(n) => Pep440LocalSegment::Numeric(n),
                None => Pep440LocalSegment::Alphanumeric(segment.to_string()),
            });
            if !self.eat_separator() {
                return Some(segments);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use hort_app::use_cases::index_serve_filter::filter_served_versions;
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::repository::IndexMode;

    use crate::version_ordering_laws::assert_order_laws;

    // ---------- Pep440Ordering ----------

    fn pep(a: &str, b: &str) -> Ordering {
        Pep440Ordering.compare(a, b)
    }

    /// Assert `a == b` in both directions.
    fn assert_pep_eq(a: &str, b: &str) {
        assert_eq!(pep(a, b), Ordering::Equal, "expected {a:?} == {b:?}");
        assert_eq!(pep(b, a), Ordering::Equal, "expected {b:?} == {a:?}");
    }

    /// Whether `version` sorts as a valid PEP 440 version rather than in
    /// the malformed bucket — read off the key `compare` orders by.
    fn is_valid(version: &str) -> bool {
        matches!(Pep440SortKey::of(version), Pep440SortKey::Valid(_))
    }

    /// `packaging`'s `VERSIONS` ordering list (its `tests/test_version.py`),
    /// ascending, under epoch 0 and then epoch 1.
    fn packaging_reference_list() -> Vec<String> {
        let base = [
            "1.0.dev456",
            "1.0a1",
            "1.0a2.dev456",
            "1.0a12.dev456",
            "1.0a12",
            "1.0b1.dev456",
            "1.0b2",
            "1.0b2.post345.dev456",
            "1.0b2.post345",
            "1.0b2-346",
            "1.0c1.dev456",
            "1.0c1",
            "1.0rc2",
            "1.0c3",
            "1.0",
            "1.0.post456.dev34",
            "1.0.post456",
            "1.1.dev1",
            "1.2+123abc",
            "1.2+123abc456",
            "1.2+abc",
            "1.2+abc123",
            "1.2+abc123def",
            "1.2+1234.abc",
            "1.2+123456",
            "1.2.r32+123456",
            "1.2.rev33+123456",
        ];
        base.iter()
            .map(ToString::to_string)
            .chain(base.iter().map(|v| format!("1!{v}")))
            .collect()
    }

    /// Version strings the PyPI order laws and the independent-implementation
    /// check run over: the reference list, the normalization table, the
    /// malformed bucket, and real-world shapes.
    fn pep440_corpus() -> Vec<String> {
        let mut corpus = packaging_reference_list();
        corpus.extend(
            [
                "1.0.rc1",
                "1.0-rc1",
                "1.0_rc1",
                "1.0rc1",
                "1.0rc.1",
                "1.0.post-1",
                "1.0.post1",
                "1.0.dev_1",
                "1.0.dev1",
                " 1.0 ",
                "1.0",
                "1.0.0",
                "1",
                "0",
                "0.0",
                "0.1",
                "v1.0",
                "V2.0",
                "1.0rev1",
                "1.0.r1",
                "1.0-1",
                "1.0-1.dev2",
                "1.0+",
                "1.0+local",
                "1.0+abc.",
                "1.0+ubuntu-1",
                "1.0+ubuntu.1",
                "1.0+ubuntu_1",
                "1.0a",
                "1.0a0",
                "1.0.post",
                "1.0.dev",
                "1.0alpha1",
                "1.0beta1",
                "1.0c1",
                "1.0pre1",
                "1.0preview1",
                "1!1.0",
                "0!2.0",
                "2.0",
                "10.0",
                "1.10",
                "1.9",
                "1.0.0.0.1",
                "2.0a1",
                "1.0post1",
                "1.0dev1",
                "not-a-version",
                "also-bad",
                "1.0-",
                "",
                "1.0.",
                "1..0",
                "1.0a1.b2",
                "1.0+007",
                "1.0+7",
                "1.0.post1.dev1+abc.5",
                "0!1.0",
                "!1.0",
                "1.0.foo",
                "1.0a.",
                "1.0.dev.",
                "1.0a.post1",
                "1.0a.-1",
                "1.0.post.-1",
                "1.0+abc def",
                "1.0+ABC-1_x",
                "1.0+abc.1.x",
                "1.0+abc",
                "1.0+abc.1",
                "1.0r",
                "1.0-r-1",
                "1.0rev1",
                "1.0b2-346",
                "1.0-alpha",
                "1.0.a.1",
                "1.0_c-1",
                "1.0-preview.2",
                "1.0RC1",
                "1.0-rc1.post2.dev3",
                "1.0-1-1",
                "1.0rc1-1",
                "1.0.post1-1",
                "2012.04.01",
                "1.0a1-dev",
                "1.0-dev",
            ]
            .iter()
            .map(ToString::to_string),
        );
        corpus
    }

    #[test]
    fn pep440_orders_release_segments_numerically() {
        // PEP 440 §Final releases: components compared as integers.
        assert_eq!(pep("1.10", "1.9"), Ordering::Greater);
        assert_eq!(pep("2.0", "10.0"), Ordering::Less);
        assert_eq!(pep("1.2.3", "1.2.3"), Ordering::Equal);
    }

    #[test]
    fn pep440_trailing_zeros_insignificant() {
        // PEP 440 §Insignificant trailing zeros.
        assert_eq!(pep("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(pep("1.0.0", "1.0.0.0"), Ordering::Equal);
        assert_eq!(pep("1", "1.0.0.0"), Ordering::Equal);
        assert_eq!(pep("1.0.0", "1.0.0.1"), Ordering::Less);
    }

    #[test]
    fn pep440_arbitrary_release_segment_count() {
        // Unlike semver, PEP 440 admits 4+ release segments.
        assert_eq!(pep("1.0.0.0", "1.0.0.1"), Ordering::Less);
        assert_eq!(pep("1.0.0.5", "1.0.1"), Ordering::Less);
    }

    #[test]
    fn pep440_prerelease_below_release() {
        // PEP 440 §Pre-release: aN/bN/rcN < release.
        assert_eq!(pep("1.0a1", "1.0"), Ordering::Less);
        assert_eq!(pep("1.0b1", "1.0"), Ordering::Less);
        assert_eq!(pep("1.0rc1", "1.0"), Ordering::Less);
        assert_eq!(pep("1.0", "1.0a1"), Ordering::Greater);
    }

    #[test]
    fn pep440_prerelease_alpha_beta_rc_ordering() {
        // PEP 440 §Pre-release ordering: a < b < rc.
        assert_eq!(pep("1.0a1", "1.0b1"), Ordering::Less);
        assert_eq!(pep("1.0b1", "1.0rc1"), Ordering::Less);
        // Same kind: number compared numerically (not lex).
        assert_eq!(pep("1.0a2", "1.0a10"), Ordering::Less);
    }

    #[test]
    fn pep440_normalises_long_pre_spellings() {
        // PEP 440 §Pre-release spelling: alpha→a, beta→b, c/pre/preview→rc.
        assert_eq!(pep("1.0alpha1", "1.0a1"), Ordering::Equal);
        assert_eq!(pep("1.0beta1", "1.0b1"), Ordering::Equal);
        assert_eq!(pep("1.0rc1", "1.0c1"), Ordering::Equal);
        assert_eq!(pep("1.0rc1", "1.0pre1"), Ordering::Equal);
        assert_eq!(pep("1.0rc1", "1.0preview1"), Ordering::Equal);
    }

    #[test]
    fn pep440_postrelease_above_release() {
        // PEP 440 §Post-releases: release < release.postN.
        assert_eq!(pep("1.0", "1.0.post1"), Ordering::Less);
        assert_eq!(pep("1.0.post1", "1.0.post2"), Ordering::Less);
    }

    #[test]
    fn pep440_devrelease_below_release_and_pre() {
        // PEP 440 §Developmental releases: .devN sorts below everything
        // at the same epoch+release+pre+post.
        assert_eq!(pep("1.0.dev1", "1.0"), Ordering::Less);
        assert_eq!(pep("1.0.dev1", "1.0a1"), Ordering::Less);
        assert_eq!(pep("1.0.dev1", "1.0.dev2"), Ordering::Less);
    }

    #[test]
    fn pep440_epoch_dominates() {
        // PEP 440 §Version epochs: epoch wins absolutely.
        assert_eq!(pep("1!1.0", "2.0"), Ordering::Greater);
        assert_eq!(pep("0!2.0", "1!0.0.1"), Ordering::Less);
    }

    #[test]
    fn pep440_local_version_above_public() {
        // PEP 440 §Local version semantics: local-present > local-absent
        // at the same public version.
        assert_eq!(pep("1.0", "1.0+local"), Ordering::Less);
        // Numeric segments outrank alphanumeric within the local part.
        assert_eq!(pep("1.0+abc", "1.0+1"), Ordering::Less);
    }

    #[test]
    fn pep440_implicit_pre_post_dev_number_defaults_to_zero() {
        // PEP 440 §Implicit pre-release number.
        assert_eq!(pep("1.0a", "1.0a0"), Ordering::Equal);
        assert_eq!(pep("1.0.post", "1.0.post0"), Ordering::Equal);
        assert_eq!(pep("1.0.dev", "1.0.dev0"), Ordering::Equal);
    }

    #[test]
    fn pep440_v_prefix_tolerated() {
        // PEP 440 §Preceding v character.
        assert_eq!(pep("v1.0", "1.0"), Ordering::Equal);
        assert_eq!(pep("V2.0", "v1.0"), Ordering::Greater);
    }

    #[test]
    fn pep440_malformed_input_falls_back_to_lex() {
        assert_eq!(
            pep("not-a-version", "also-bad"),
            "not-a-version".cmp("also-bad")
        );
        assert_eq!(pep("1.0", "not-a-version"), Ordering::Greater);
        assert_eq!(pep("not-a-version", "1.0"), Ordering::Less);
    }

    #[test]
    fn pep440_partial_ord_agrees_with_ord() {
        let a = ParsedPep440Version::parse("1.0").unwrap();
        let b = ParsedPep440Version::parse("2.0").unwrap();
        assert_eq!(a.partial_cmp(&b), Some(Ordering::Less));
    }

    #[test]
    fn pep440_used_via_filter_picks_pep440_latest_not_lex() {
        // Build-safety property at the helper layer: with both versions
        // released, the filter must pick the PEP 440 latest (1.10.0),
        // not the lexicographic latest (1.9.0).
        let upstream = ["1.9.0", "1.10.0"];
        let status = vec![
            ("1.9.0".to_string(), QuarantineStatus::Released),
            ("1.10.0".to_string(), QuarantineStatus::Released),
        ];
        let out =
            filter_served_versions(&upstream, &status, IndexMode::ReleasedOnly, &Pep440Ordering);
        assert_eq!(out.latest, Some("1.10.0".to_string()));
    }

    #[test]
    fn pep440_include_pending_drops_dev_and_keeps_release() {
        // IncludePending: never-ingested versions stay; hort-known
        // non-servable versions get dropped. The `latest` is the
        // PEP 440 max over the *served* set.
        let upstream = ["1.0", "1.0.dev1", "10.0a1", "9.0", "10.0"];
        let status = vec![
            // 10.0 quarantined: drop it.
            ("10.0".to_string(), QuarantineStatus::Quarantined),
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::IncludePending,
            &Pep440Ordering,
        );
        assert!(
            !out.served.contains("10.0"),
            "10.0 quarantined must be dropped"
        );
        // 10.0a1 stays (never ingested → not known non-servable). PEP 440
        // max over {1.0, 1.0.dev1, 10.0a1, 9.0} is 10.0a1, where the
        // lexicographic max — and so a comparator that ties everything,
        // over the lexicographically ordered served set — is 9.0.
        assert_eq!(out.latest, Some("10.0a1".to_string()));
    }

    /// A local version outranks its absence, from either side of the
    /// comparison (PEP 440 §Local version identifiers).
    #[test]
    fn pep440_local_version_outranks_its_absence_both_ways() {
        assert_eq!(pep("1.0+local", "1.0"), Ordering::Greater);
        assert_eq!(pep("1.0", "1.0+local"), Ordering::Less);
    }

    /// A bare `postN` / `devN` (no separator) is the dotted spelling.
    #[test]
    fn pep440_bare_post_and_dev_equal_their_dotted_spelling() {
        assert_eq!(pep("1.0post1", "1.0.post1"), Ordering::Equal);
        assert_eq!(pep("1.0dev1", "1.0.dev1"), Ordering::Equal);
    }

    /// PEP 440 §Normalization: a separator is permitted before a pre,
    /// post or dev signifier *and* between the signifier and its number,
    /// and surrounding whitespace is ignored. Each row equals its
    /// canonical spelling.
    #[test]
    fn pep440_normalization_table_equals_the_canonical_spelling() {
        for (spelled, canonical) in [
            ("1.0.rc1", "1.0rc1"),
            ("1.0-rc1", "1.0rc1"),
            ("1.0_rc1", "1.0rc1"),
            ("1.0rc.1", "1.0rc1"),
            ("1.0.post-1", "1.0.post1"),
            ("1.0.dev_1", "1.0.dev1"),
            (" 1.0 ", "1.0"),
            ("\t1.0\n", "1.0"),
            ("1.0-alpha", "1.0a0"),
            ("1.0.a.1", "1.0a1"),
            ("1.0_c-1", "1.0rc1"),
            ("1.0-preview.2", "1.0rc2"),
            ("1.0RC1", "1.0rc1"),
        ] {
            assert_pep_eq(spelled, canonical);
        }
    }

    /// PEP 440 §Post release spelling: `rev` and `r` are post signifiers.
    #[test]
    fn pep440_rev_and_r_spell_a_post_release() {
        assert_pep_eq("1.0rev1", "1.0.post1");
        assert_pep_eq("1.0.r1", "1.0.post1");
        assert_pep_eq("1.0-r-1", "1.0.post1");
        assert_pep_eq("1.0r", "1.0.post0");
    }

    /// PEP 440 §Implicit post releases: `-N` directly after the release
    /// (or after a pre-release) is a post release. Position decides it:
    /// a `-` before a signifier is that signifier's separator instead.
    #[test]
    fn pep440_implicit_post_release_is_position_sensitive() {
        assert_pep_eq("1.0-1", "1.0.post1");
        assert_pep_eq("1.0b2-346", "1.0b2.post346");
        assert_pep_eq("1.0-1.dev2", "1.0.post1.dev2");
        assert_eq!(pep("1.0-1", "1.0"), Ordering::Greater);
        // `-rc1` is a pre-release separator, not a post.
        assert_eq!(pep("1.0-rc1", "1.0"), Ordering::Less);
        // A bare `-` with no number is neither.
        assert!(!is_valid("1.0-"));
    }

    /// PEP 440 requires a non-empty local label, so `1.0+` is malformed —
    /// below every valid version, `1.0` included — rather than `1.0`
    /// with an empty local part.
    #[test]
    fn pep440_empty_local_label_is_malformed() {
        assert!(!is_valid("1.0+"));
        assert_eq!(pep("1.0+", "1.0"), Ordering::Less);
        assert_eq!(pep("1.0", "1.0+"), Ordering::Greater);
        assert_eq!(pep("1.0+", "0"), Ordering::Less);
        for malformed in ["1.0+abc.", "1.0+a..b", "1.0+.a", "1.0+a+b", "1.0+a b"] {
            assert!(
                !is_valid(malformed),
                "{malformed:?} has an invalid local label"
            );
        }
    }

    /// The ascending order `packaging`'s own test suite pins — PyPI's
    /// reference implementation of PEP 440 — under each epoch: every
    /// earlier entry sorts strictly below every later one.
    #[test]
    fn pep440_packaging_reference_list_is_strictly_ascending() {
        let list = packaging_reference_list();
        for (i, lower) in list.iter().enumerate() {
            for upper in &list[i + 1..] {
                assert_eq!(
                    pep(lower, upper),
                    Ordering::Less,
                    "expected {lower} < {upper}"
                );
                assert_eq!(
                    pep(upper, lower),
                    Ordering::Greater,
                    "expected {upper} > {lower}"
                );
            }
        }
    }

    /// The port's contract over the corpus: reflexive, antisymmetric and
    /// transitive, the malformed bucket and the widths `pep440_rs` cannot
    /// represent included.
    #[test]
    fn pep440_obeys_the_order_laws_over_its_corpus() {
        let mut corpus = pep440_corpus();
        corpus.extend(
            [
                "18446744073709551616.0",
                "18446744073709551616!1.0",
                "1.0a18446744073709551616",
                "1.0.post18446744073709551616",
                "1.0.dev18446744073709551616",
                "1.0+999999999999999999999",
                "1.0+18446744073709551615",
                "\u{a0}1.0\u{a0}",
                "1.0+\u{212a}",
            ]
            .iter()
            .map(ToString::to_string),
        );
        let corpus: Vec<&str> = corpus.iter().map(String::as_str).collect();
        assert_order_laws(&Pep440Ordering, &corpus);
    }

    /// The unsupported corner the type docs state: a non-ASCII character
    /// that Python's case folding maps to an ASCII letter is malformed here.
    #[test]
    fn pep440_non_ascii_case_folding_is_not_supported() {
        assert!(!is_valid("1.0+\u{212a}"));
        assert_eq!(pep("1.0+\u{212a}", "0"), Ordering::Less);
        assert!(!is_valid("1.0.po\u{17f}t1"));
        assert!(is_valid("\u{a0}1.0\u{a0}"), "Unicode whitespace is trimmed");
    }

    /// Every version the corpus holds orders exactly as `pep440_rs` — an
    /// independent PEP 440 implementation — orders it, and is accepted
    /// exactly when `pep440_rs` accepts it.
    #[test]
    fn pep440_agrees_with_an_independent_implementation() {
        let corpus = pep440_corpus();
        for a in &corpus {
            let theirs_a = a.parse::<pep440_rs::Version>();
            assert_eq!(is_valid(a), theirs_a.is_ok(), "validity of {a:?}");
            let Ok(theirs_a) = theirs_a else { continue };
            for b in &corpus {
                if let Ok(theirs_b) = b.parse::<pep440_rs::Version>() {
                    assert_eq!(pep(a, b), theirs_a.cmp(&theirs_b), "{a:?} vs {b:?}");
                }
            }
        }
    }

    /// PEP 440 bounds no numeric component. A valid version past
    /// `u64::MAX` orders by magnitude in every numeric position — epoch,
    /// release, pre, post, dev and a numeric local segment — never into
    /// the malformed bucket, and a numeric local segment stays numeric.
    #[test]
    fn pep440_numeric_components_have_no_width_limit() {
        // u64::MAX is 18446744073709551615.
        let huge = "18446744073709551616";
        assert_eq!(pep(&format!("{huge}.0"), "1.0"), Ordering::Greater);
        assert_eq!(
            pep(&format!("1.{huge}"), "1.18446744073709551615"),
            Ordering::Greater
        );
        assert_eq!(pep(&format!("{huge}!1.0"), "1!1.0"), Ordering::Greater);
        assert_eq!(pep(&format!("1.0a{huge}"), "1.0a1"), Ordering::Greater);
        assert_eq!(pep(&format!("1.0a{huge}"), "1.0b1"), Ordering::Less);
        assert_eq!(
            pep(&format!("1.0.post{huge}"), "1.0.post1"),
            Ordering::Greater
        );
        assert_eq!(pep(&format!("1.0-{huge}"), "1.0.post1"), Ordering::Greater);
        assert_eq!(
            pep(&format!("1.0.dev{huge}"), "1.0.dev1"),
            Ordering::Greater
        );
        assert_eq!(pep(&format!("1.0.dev{huge}"), "1.0a1"), Ordering::Less);
        assert_eq!(
            pep("1.0+999999999999999999999", "1.0+abc"),
            Ordering::Greater
        );
        assert_eq!(
            pep("1.0+999999999999999999999", "1.0+18446744073709551615"),
            Ordering::Greater
        );
        assert_pep_eq(&format!("0{huge}.0"), huge);
    }

    /// The grammar's edges the comparisons above do not reach: digits
    /// without a `!` are the release, not an epoch; a separator is taken
    /// before a signifier only when the signifier follows, and after one
    /// whenever present; a local label runs to the end.
    #[test]
    fn pep440_grammar_edges() {
        assert_pep_eq("0!1.0", "1.0");
        assert!(!is_valid("!1.0"));
        assert!(!is_valid(""));
        assert!(!is_valid("v"));
        assert!(!is_valid("1!"));
        assert!(!is_valid("a1"));
        assert!(!is_valid("1.0.foo"));
        assert!(!is_valid("1.0."));
        assert_pep_eq("1.0a.", "1.0a0");
        assert_pep_eq("1.0.dev.", "1.0.dev0");
        assert_pep_eq("1.0a.post1", "1.0a0.post1");
        assert_pep_eq("1.0a.-1", "1.0a0.post1");
        assert!(!is_valid("1.0.post.-1"));
        assert!(!is_valid("1.0a1.b2"));
        assert!(!is_valid("1.0+abc def"));
        assert_pep_eq("1.0+ABC-1_x", "1.0+abc.1.x");
        assert_eq!(pep("1.0+abc", "1.0+abc.1"), Ordering::Less);
        assert_pep_eq("1.0+007", "1.0+7");
    }
}
