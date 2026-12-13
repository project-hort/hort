//! Maven's version ordering — `ComparableVersion`'s rules, the algorithm
//! `maven-artifact` orders versions with, as a total order.
//!
//! The comparator [`MavenFormatHandler`](crate::maven::MavenFormatHandler)
//! hands out as its `VersionDiscovery::version_ordering`, and the one the
//! Maven serve path builds `maven-metadata.xml` with.

use std::cmp::Ordering;

use hort_domain::ports::format_handler::VersionOrdering;

use crate::version_number::Decimal;

/// Maven version ordering — Maven's [`ComparableVersion`][cv] rules (the
/// shipped `maven-artifact` **3.9.x** generation; the "Version Order
/// Specification" in Maven's `pom.html`), compared as a total order.
/// Maven 4 changed the parser — it added `_` as a separator, among other
/// things — so the generation is pinned: a move to Maven 4 rules is a
/// deliberate change to this type, not a drift. Parsing, aliasing and
/// trailing-null trimming were cross-checked against real
/// `maven-artifact` 3.9.11 over the full official vector set.
///
/// Maven ordering is **not** semver: there is no special-casing of
/// `+build` metadata, and the qualifier vocabulary and trailing-null
/// trimming are Maven-specific. The algorithm:
///
/// 1. **Lowercase** the whole string — comparison is case-insensitive
///    (`3.2-ALPHA1` == `3.2-alpha1`).
/// 2. **Tokenise** into a tree of `Int`/`Str`/`List` items. `.` continues
///    the current list; `-` flushes the token and opens a new nested
///    sub-list. `.` and `-` are the ONLY separators — `_` is *not* a
///    separator (it is an ordinary qualifier character, so `1_0` parses to
///    `1-_`, not `1.0`; this matches the cited `ComparableVersion.java`,
///    which only branches on `.` and `-`). A digit↔letter transition with
///    no separator *also* splits — and, for the `.X`/letter→digit case,
///    opens a sub-list (Maven's "treat `.X` as `-X` for any string
///    qualifier"). Empty tokens become numeric `0`.
/// 3. **Classify** each token: all-ASCII-digits → numeric (any width);
///    else → qualifier. Aliases are applied in the qualifier constructor:
///    `ga`/`final`/`release` → `""`; `cr` → `rc`; and a single-char
///    `a`/`b`/`m` → `alpha`/`beta`/`milestone` *when it is immediately
///    followed by a digit* (so `a1` = `alpha-1`, but a bare trailing `a`
///    stays an unknown qualifier).
/// 4. **Trim trailing nulls** at the end of every sub-list (Maven's
///    `normalize`): from the end, drop null items (numeric `0`, the empty
///    `""`-equivalent qualifier, and empty/all-null lists), stopping at
///    the first non-null *scalar* (trailing nested lists are recursed
///    into and skipped past). Hence `1.ga` == `1-0` == `1.0` == `1`.
/// 5. **Rank** every item of the normalized tree by three keys, in order:
///    - **side of nothing** — where the item sorts against the end of a
///      shorter version, which is Maven's comparison against `null`:
///      *below* for `alpha`/`beta`/`milestone`/`rc`/`snapshot` and a
///      sub-list that opens below (`1-alpha < 1`), *above* for `sp`, an
///      unknown qualifier, a non-zero number and a sub-list that opens
///      above (`1-sp > 1`, `1.1 > 1`). A null item that trimming kept (a
///      `0` or `ga` before something that is not null) is nothing itself,
///      so it takes the side of the first non-null item after it
///      (`1.0.1 > 1`, `1.0.alpha.1 < 1`) — the verdict Maven reaches by
///      stepping past it;
///    - **kind** — qualifier < sub-list < number, Maven's precedence
///      (`1.K < 1-1 < 1.1`);
///    - **value** — a qualifier by its `comparableQualifier` key, a number
///      by magnitude, a sub-list by this same comparison of its items.
/// 6. **Compare** the two ranked lists item by item, padding the shorter
///    one with *nothing*: a fixed item that sits between the two sides,
///    so it ranks the same whichever version ran out.
///
/// Qualifier order (the canonical `QUALIFIERS` list):
/// `alpha < beta < milestone < rc(=cr) < snapshot < (""=ga=final=release) < sp`.
/// An unknown qualifier sorts *after* every known one, then lexically
/// (Maven encodes it as `"{len}-{qualifier}"`, which collates after every
/// single-digit known index). A qualifier sorts *before* a numeric at the
/// same position (`1.K < 1.7`).
///
/// Two versions compare `Equal` exactly when they normalize to the same
/// tree: ranking never ties two different items, so `1`, `1.0`, `1-ga` and
/// `1.final` are one version, as in Maven, and nothing else is.
///
/// # Where this deliberately differs from `ComparableVersion`
///
/// `ComparableVersion` is not a total order, and the
/// [`VersionOrdering`] contract requires one. ASF **`MNG-6568`** (open)
/// records the cycle on short, ordinary inputs: `ComparableVersion` holds
/// `0-alpha > x`, `x > 0` and `0 > 0-alpha`. The cause is that it ranks
/// *kind* before *side*: `x` is a qualifier above nothing and `0-alpha`
/// (which normalizes to the sub-list `-alpha`) a sub-list below nothing,
/// so kind says `x < 0-alpha` while `0` — nothing itself — sits between
/// them the other way. This comparator ranks side first, so on that
/// triple it keeps Maven's `0 < x` and `0-alpha < 0` and changes the edge
/// `x` vs `0-alpha`: `0-alpha < 0 < x`.
///
/// That is the only kind of change. Wherever the two rankings disagree on
/// a pair, the version that stops where the pair first differs lies
/// between them by side — so `ComparableVersion` is itself inconsistent on
/// that triple, and no total order could keep all three of its verdicts.
/// The tests carry `ComparableVersion`'s walk as a reference and assert
/// this over their corpus. Stated per pair, which is where it is true: a
/// pair that lies on no `ComparableVersion` cycle keeps its verdict. It
/// does not hold per triple — a changed pair still appears in triples that
/// are themselves consistent, and there its verdict differs.
///
/// One input class is not `ComparableVersion`'s at all: a version over
/// [`MAVEN_VERSION_PARSE_MAX_BYTES`] is never parsed. It forms its own
/// class, below every in-cap version, ordered bytewise within the class.
/// That is a preference, not an exclusion: an over-cap version is still
/// selected when nothing in-cap competes with it.
///
/// Numeric tokens are compared as arbitrary-width decimals, which exactly
/// reproduces Maven's `IntItem`/`LongItem`/`BigIntegerItem`
/// magnitude-tier cascade without a bignum dependency (a value needing a
/// wider tier has strictly more digits). A digit is an ASCII digit:
/// `ComparableVersion` classifies with `Character.isDigit`, which also
/// admits other Unicode decimal digits, and such a token is a qualifier
/// here.
///
/// **Wiring:** the Maven serve/builder path constructs it directly into
/// the index builder's `ordering`; every prefetch consumer reaches it as
/// [`MavenFormatHandler`](crate::maven::MavenFormatHandler)'s
/// `VersionDiscovery::version_ordering`, which is what makes a Maven
/// `triggers: [scheduled]` policy plan versions in Maven order — and a
/// Gradle repository's too, since `gradle` resolves the same handler.
///
/// [cv]: https://maven.apache.org/pom.html#version-order-specification
#[derive(Debug, Default, Clone, Copy)]
pub struct MavenVersionOrdering;

/// Self-bounding cap on the byte length of an input that
/// [`MavenVersionOrdering::compare`] parses.
///
/// The `ComparableVersion` parse opens one nested `List` level per `-`
/// separator, and the downstream normalize, ranking and comparison recurse
/// to that nesting depth. A pathological version (e.g. tens of thousands
/// of `-`) would recurse deep enough to overflow the thread stack — a
/// SIGABRT that is process-wide and uncatchable, not a recoverable panic.
/// This guard makes the ordering overflow-safe **independent of any
/// caller**: an over-cap input is never parsed.
///
/// In practice every real request is already kept far under this cap by
/// `MAX_ROUTE_PARAM_BYTES` (512) in `hort-http-core`'s `BoundedPath`
/// extractor, and a legitimate Maven version is orders of magnitude shorter
/// still. This constant is the *local, self-contained* invariant so the
/// ordering's safety does not depend on that upstream extractor being
/// present. The value (1024) sits comfortably below the recursion-overflow
/// floor and far above any real Maven version.
///
/// An over-cap input is its own class, below every in-cap version and
/// ordered bytewise within it (see [`MavenSortKey`]) — never compared
/// bytewise *against* an in-cap version, which would make the order depend
/// on which pair it was asked about.
const MAVEN_VERSION_PARSE_MAX_BYTES: usize = 1024;

impl VersionOrdering for MavenVersionOrdering {
    fn compare(&self, a: &str, b: &str) -> Ordering {
        MavenSortKey::of(a).cmp(&MavenSortKey::of(b))
    }
}

/// Where a version string sorts: its class, then its place in the class.
///
/// The variant order is the class order — an over-cap input sorts below
/// every in-cap one.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MavenSortKey<'a> {
    /// Over [`MAVEN_VERSION_PARSE_MAX_BYTES`]: never parsed, ordered
    /// bytewise among its class.
    OverCap(&'a [u8]),
    /// Parsed, normalized and ranked.
    Ranked(RankedList),
}

impl<'a> MavenSortKey<'a> {
    fn of(version: &'a str) -> Self {
        if version.len() > MAVEN_VERSION_PARSE_MAX_BYTES {
            return Self::OverCap(version.as_bytes());
        }
        Self::Ranked(RankedList::of(&maven_parse_normalized(version)))
    }
}

/// A normalized item list with every item ranked (see the type docs on
/// [`MavenVersionOrdering`], step 5).
#[derive(Debug, PartialEq, Eq)]
struct RankedList(Vec<RankedItem>);

/// One ranked item. The field order is the rank order: side first, then
/// kind and value together through [`RankedKind`]'s variant order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RankedItem {
    /// Which side of *nothing* the item sorts on: `Less` below it, `Greater`
    /// above. Never `Equal` in a normalized list — trimming keeps a null
    /// item only when a non-null one follows it, whose side it takes.
    side: Ordering,
    kind: RankedKind,
}

/// An item's kind and value. The variant order is Maven's kind precedence.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RankedKind {
    /// A qualifier, by its `comparableQualifier` key.
    Qualifier(String),
    /// A sub-list.
    List(RankedList),
    /// A number, by magnitude.
    Number(Decimal),
}

impl RankedList {
    /// Rank a normalized item list. Walks it back to front so a null item
    /// can take the side of the first non-null item after it.
    fn of(items: &[MavenItem]) -> Self {
        let mut ranked = Vec::with_capacity(items.len());
        let mut side_after = Ordering::Equal;
        for item in items.iter().rev() {
            let kind = RankedKind::of(item);
            let side = match kind.own_side() {
                Ordering::Equal => side_after,
                own => own,
            };
            side_after = side;
            ranked.push(RankedItem { side, kind });
        }
        ranked.reverse();
        Self(ranked)
    }
}

impl Ord for RankedList {
    /// Item by item; where one list has run out, it contributes *nothing*,
    /// whose side is `Equal` — between the two sides of every item.
    fn cmp(&self, other: &Self) -> Ordering {
        (0..self.0.len().max(other.0.len()))
            .map(|i| match (self.0.get(i), other.0.get(i)) {
                (Some(a), Some(b)) => a.cmp(b),
                (a, b) => side_of(a).cmp(&side_of(b)),
            })
            .find(|ordering| ordering.is_ne())
            .unwrap_or(Ordering::Equal)
    }
}

impl PartialOrd for RankedList {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The side of an item, or of the *nothing* that pads a list that has run
/// out (`None`).
fn side_of(slot: Option<&RankedItem>) -> Ordering {
    slot.map_or(Ordering::Equal, |item| item.side)
}

impl RankedKind {
    fn of(item: &MavenItem) -> Self {
        match item {
            MavenItem::Int(value) => Self::Number(value.clone()),
            MavenItem::Str(qualifier) => Self::Qualifier(maven_comparable_qualifier(qualifier)),
            MavenItem::List(items) => Self::List(RankedList::of(items)),
        }
    }

    /// Which side of nothing this item sorts on by itself: Maven's
    /// `compareTo(null)`. `Equal` for a null item (a zero, the
    /// release-equivalent qualifier, an empty list).
    fn own_side(&self) -> Ordering {
        match self {
            Self::Qualifier(key) => key.as_str().cmp(&maven_release_version_index()),
            Self::List(list) => side_of(list.0.first()),
            Self::Number(value) => {
                if value.is_zero() {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
        }
    }
}

/// A parsed Maven version item — a port of `ComparableVersion`'s `Item`
/// hierarchy (`IntItem`/`LongItem`/`BigIntegerItem` collapsed into one
/// arbitrary-width `Int`, plus `Str` and `List`).
///
/// The three numeric Java tiers collapse to a single [`Decimal`] because
/// the cross-tier compare rules are pure magnitude ordering.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MavenItem {
    /// Numeric token. Zero is the numeric-null sentinel.
    Int(Decimal),
    /// Qualifier token (already lowercased + aliased).
    Str(String),
    /// A (possibly nested) list of items.
    List(Vec<MavenItem>),
}

/// The canonical Maven qualifier ordering table. The release-equivalent
/// position (`""` / `ga` / `final` / `release`) is [`MAVEN_RELEASE_INDEX`].
const MAVEN_QUALIFIERS: [&str; 7] = [
    "alpha",     // 0
    "beta",      // 1
    "milestone", // 2
    "rc",        // 3
    "snapshot",  // 4
    "",          // 5  (== ga == final == release)
    "sp",        // 6
];

/// Index in [`MAVEN_QUALIFIERS`] of the release-equivalent qualifier
/// (`""`). A qualifier whose key is below this sorts before "nothing"
/// (a `null` pad); equal sorts equal; above sorts after.
const MAVEN_RELEASE_INDEX: usize = 5;

/// Maven's `comparableQualifier`: a lexically-comparable key for a
/// qualifier. Known qualifiers map to their index (`"0".."6"`); an
/// unknown qualifier maps to `"{len}-{qualifier}"` so it sorts *after*
/// every known one (because `QUALIFIERS.len() == 7 > 6`), then lexically.
///
/// The `ga`/`final`/`release` → `""` and `cr` → `rc` aliases are applied
/// in [`maven_string_value`] (the `StringItem` constructor), so by the
/// time a qualifier reaches here it is already `""` / `rc` / etc.
fn maven_comparable_qualifier(qualifier: &str) -> String {
    match MAVEN_QUALIFIERS.iter().position(|&q| q == qualifier) {
        Some(idx) => idx.to_string(),
        None => format!("{}-{}", MAVEN_QUALIFIERS.len(), qualifier),
    }
}

/// Maven's `RELEASE_VERSION_INDEX` — the comparable key of the empty
/// qualifier, used when comparing a qualifier against `null` (nothing).
fn maven_release_version_index() -> String {
    MAVEN_RELEASE_INDEX.to_string()
}

impl MavenItem {
    /// Maven `Item.isNull`. `Int` zero, the empty/release-equivalent
    /// `Str` (`""` after aliasing), and an empty/all-null `List` are null.
    fn is_null(&self) -> bool {
        match self {
            MavenItem::Int(value) => value.is_zero(),
            // After aliasing, ga/final/release are already "" — but the
            // `isNull` predicate is "comparableQualifier == release index"
            // exactly, so a qualifier whose key equals index 5 is null.
            MavenItem::Str(s) => maven_comparable_qualifier(s) == maven_release_version_index(),
            MavenItem::List(items) => items.iter().all(MavenItem::is_null),
        }
    }
}

/// Parse a version string into the root list's items (Maven's
/// `parseVersion` + the `normalize` pass).
fn maven_parse_normalized(input: &str) -> Vec<MavenItem> {
    let lower = input.to_lowercase();
    let mut root = maven_parse_version(&lower);
    maven_normalize(&mut root);
    root
}

/// Build a single non-list item from a buffered token, mirroring Maven's
/// `parseItem(isDigit, buf)`.
fn maven_parse_item(is_digit: bool, buf: &str) -> MavenItem {
    if is_digit {
        MavenItem::Int(Decimal::from_digit_run(buf))
    } else {
        maven_string_item(buf, false)
    }
}

/// Maven `StringItem` constructor: apply the `a`/`b`/`m` →
/// `alpha`/`beta`/`milestone` alias when `followed_by_digit` and the
/// value is a single char, then the `ga`/`final`/`release` → `""` and
/// `cr` → `rc` aliases.
fn maven_string_item(value: &str, followed_by_digit: bool) -> MavenItem {
    MavenItem::Str(maven_string_value(value, followed_by_digit))
}

/// The aliasing logic for a Maven `StringItem` value.
fn maven_string_value(value: &str, followed_by_digit: bool) -> String {
    let mut v = value.to_string();
    if followed_by_digit && v.chars().count() == 1 {
        v = match v.as_str() {
            "a" => "alpha".to_string(),
            "b" => "beta".to_string(),
            "m" => "milestone".to_string(),
            other => other.to_string(),
        };
    }
    // ALIASES: ga/final/release → "" ; cr → rc.
    match v.as_str() {
        "ga" | "final" | "release" => String::new(),
        "cr" => "rc".to_string(),
        _ => v,
    }
}

/// Port of `ComparableVersion.parseVersion` (maven-artifact 3.9.x) —
/// returns the root list's items (without the outer `List` wrapper; the
/// caller wraps + normalizes).
///
/// We keep an explicit stack of owned item-vectors and splice each child
/// back into its parent on pop, matching the Java `Deque<ListItem>`. The
/// "current list" is always `stack.last_mut()`.
fn maven_parse_version(version: &str) -> Vec<MavenItem> {
    let mut stack: Vec<Vec<MavenItem>> = vec![Vec::new()];
    let chars: Vec<char> = version.chars().collect();
    let mut is_digit = false;
    let mut start_index = 0usize;

    // Push a fresh nested list (becomes the new "current" list).
    fn open_sublist(stack: &mut Vec<Vec<MavenItem>>) {
        stack.push(Vec::new());
    }
    fn cur_is_empty(stack: &[Vec<MavenItem>]) -> bool {
        stack.last().expect("nonempty").is_empty()
    }
    fn push_item(stack: &mut [Vec<MavenItem>], item: MavenItem) {
        stack.last_mut().expect("nonempty").push(item);
    }

    for i in 0..chars.len() {
        let c = chars[i];
        if c == '.' {
            if i == start_index {
                push_item(&mut stack, MavenItem::Int(Decimal::zero()));
            } else {
                let buf: String = chars[start_index..i].iter().collect();
                push_item(&mut stack, maven_parse_item(is_digit, &buf));
            }
            start_index = i + 1;
        } else if c == '-' {
            // NOTE: `-` (and `.`) are the ONLY separators. `_` is NOT a
            // separator in Maven's `ComparableVersion` — it is an ordinary
            // qualifier character (so `1_0` parses to `1-_`, NOT `1.0`).
            // The cited spec (`ComparableVersion.java`) only branches on
            // `.` and `-`; this matches real maven-artifact 3.9.11.
            if i == start_index {
                push_item(&mut stack, MavenItem::Int(Decimal::zero()));
            } else {
                let buf: String = chars[start_index..i].iter().collect();
                push_item(&mut stack, maven_parse_item(is_digit, &buf));
            }
            start_index = i + 1;
            // Maven 3.9.x always opens a sub-list on '-'.
            open_sublist(&mut stack);
        } else if c.is_ascii_digit() {
            if !is_digit && i > start_index {
                // letter → digit with no separator: "treat .X as -X" —
                // open a sub-list (if the current list is non-empty),
                // flush the StringItem (followedByDigit = true), then open
                // a fresh sub-list for the digit run.
                if !cur_is_empty(&stack) {
                    open_sublist(&mut stack);
                }
                let buf: String = chars[start_index..i].iter().collect();
                push_item(&mut stack, maven_string_item(&buf, true));
                start_index = i;
                open_sublist(&mut stack);
            }
            is_digit = true;
        } else {
            if is_digit && i > start_index {
                // digit → letter: flush the numeric token, then open a
                // sub-list for the qualifier section.
                let buf: String = chars[start_index..i].iter().collect();
                push_item(&mut stack, maven_parse_item(true, &buf));
                start_index = i;
                open_sublist(&mut stack);
            }
            is_digit = false;
        }
    }

    if chars.len() > start_index {
        // Trailing token. "treat .X as -X" for a string qualifier: open a
        // sub-list before flushing (Maven: `if (!isDigit && !list.isEmpty())`).
        if !is_digit && !cur_is_empty(&stack) {
            open_sublist(&mut stack);
        }
        let buf: String = chars[start_index..].iter().collect();
        push_item(&mut stack, maven_parse_item(is_digit, &buf));
    }

    // Collapse the stack: each sub-list becomes the last child of its
    // parent (nesting order preserved by splicing on pop).
    while stack.len() > 1 {
        let child = stack.pop().expect("len > 1");
        stack
            .last_mut()
            .expect("parent")
            .push(MavenItem::List(child));
    }
    stack.pop().expect("root list always present")
}

/// Port of `ListItem.normalize` (maven-artifact 3.9.x): from the end,
/// remove null trailing items (numeric `0`, the empty `""`-equivalent
/// qualifier, empty/all-null lists); stop at the first non-null item that
/// is *not* a list (trailing nested lists are skipped past, so a null
/// scalar buried behind a list still trims). Applied recursively so
/// nested lists are normalized first.
fn maven_normalize(items: &mut Vec<MavenItem>) {
    // Recurse first so nested lists are normalized before this list's
    // null-ness checks examine them.
    for item in items.iter_mut() {
        if let MavenItem::List(inner) = item {
            maven_normalize(inner);
        }
    }
    let mut i = items.len();
    while i > 0 {
        i -= 1;
        let item_is_list = matches!(items[i], MavenItem::List(_));
        if items[i].is_null() {
            items.remove(i);
        } else if !item_is_list {
            // First non-null non-list scalar from the end: stop.
            break;
        }
        // A non-null list: keep it, but continue scanning earlier items.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use hort_app::use_cases::index_serve_filter::filter_served_versions;
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::repository::IndexMode;

    use crate::version_ordering_laws::{
        assert_order_laws, assert_sorts_to_under_every_permutation,
    };

    // ---------- MavenVersionOrdering ----------

    fn mvn(a: &str, b: &str) -> Ordering {
        MavenVersionOrdering.compare(a, b)
    }

    /// Assert `a < b` and, by antisymmetry, `b > a`.
    fn assert_mvn_lt(a: &str, b: &str) {
        assert_eq!(mvn(a, b), Ordering::Less, "expected {a} < {b}");
        assert_eq!(mvn(b, a), Ordering::Greater, "antisymmetry: {b} > {a}");
    }

    /// Assert `a == b` in both directions.
    fn assert_mvn_eq(a: &str, b: &str) {
        assert_eq!(mvn(a, b), Ordering::Equal, "expected {a} == {b}");
        assert_eq!(mvn(b, a), Ordering::Equal, "expected {b} == {a}");
    }

    #[test]
    fn maven_basic_numeric_ordering() {
        // Official: 1 < 1.1.
        assert_mvn_lt("1", "1.1");
        // Numeric tokens compare as integers, not lexically.
        assert_mvn_lt("1-foo2", "1-foo10");
    }

    #[test]
    fn maven_snapshot_and_sp_around_release() {
        // Official: 1-snapshot < 1 < 1-sp.
        assert_mvn_lt("1-snapshot", "1");
        assert_mvn_lt("1", "1-sp");
        assert_mvn_lt("1-snapshot", "1-sp");
    }

    #[test]
    fn maven_qualifier_vs_subsequent_numeric_section() {
        // Official: 1.foo = 1-foo < 1-1 < 1.1.
        assert_mvn_eq("1.foo", "1-foo");
        assert_mvn_lt("1-foo", "1-1");
        assert_mvn_lt("1-1", "1.1");
    }

    #[test]
    fn maven_trailing_null_equivalences() {
        // Official: 1.ga = 1-ga = 1-0 = 1.0 = 1.
        // (The original spec wording also chains `= 1_0`, but real
        // maven-artifact does NOT treat `_` as a separator — `1_0`
        // parses to `1-_` and is NOT equal to `1`. See
        // `maven_underscore_is_not_a_separator` below. The authoritative
        // `ComparableVersion.java` branches only on `.` and `-`, so this
        // implementation follows the spec over the example's `_` link.)
        assert_mvn_eq("1.ga", "1-ga");
        assert_mvn_eq("1-ga", "1-0");
        assert_mvn_eq("1-0", "1.0");
        assert_mvn_eq("1.0", "1");
        // Transitivity spot-check through the chain.
        assert_mvn_eq("1.ga", "1");
        // final / release are also release-equivalent nulls.
        assert_mvn_eq("1.final", "1");
        assert_mvn_eq("1.release", "1");
    }

    #[test]
    fn maven_underscore_is_not_a_separator() {
        // `_` is an ordinary qualifier character, NOT a separator —
        // verified against real maven-artifact 3.9.11
        // (`1_0` -> canonical `1-_`). So `1_0` is an *unknown* qualifier
        // section and sorts ABOVE the bare release `1` (unknown > release),
        // and is distinct from `1.0` / `1-0` (which equal `1`).
        assert_mvn_lt("1", "1_0");
        assert_ne!(mvn("1_0", "1.0"), Ordering::Equal);
        assert_ne!(mvn("1_0", "1-0"), Ordering::Equal);
        // `1_0` and `1_0` are of course equal (reflexive).
        assert_mvn_eq("1_0", "1_0");
    }

    #[test]
    fn maven_alias_before_digit() {
        // Official: 1-a1 = 1-alpha-1 (a→alpha only before a digit; the
        // digit↔letter transition then splits `1` into its own section).
        assert_mvn_eq("1-a1", "1-alpha-1");
        // b→beta, m→milestone, same rule.
        assert_mvn_eq("1-b2", "1-beta-2");
        assert_mvn_eq("1-m3", "1-milestone-3");
        // cr→rc alias.
        assert_mvn_eq("1-cr1", "1-rc1");
    }

    #[test]
    fn maven_bare_letter_is_not_aliased() {
        // A bare trailing `a` is NOT alpha — it is an unknown qualifier
        // (the alias only fires before a digit). An unknown qualifier
        // sorts AFTER all known ones and after release, so `1-a` > `1`
        // (whereas `1-alpha` < `1`).
        assert_mvn_lt("1-alpha", "1");
        assert_mvn_lt("1", "1-a");
        // Therefore alpha (known, < release) sorts below a bare `a`
        // (unknown, > release).
        assert_mvn_lt("1-alpha", "1-a");
        // Same for bare `b` / `m`.
        assert_mvn_lt("1", "1-b");
        assert_mvn_lt("1", "1-m");
    }

    #[test]
    fn maven_case_insensitive() {
        // Official: 1.0-alpha1 = 1.0-ALPHA1.
        assert_mvn_eq("1.0-alpha1", "1.0-ALPHA1");
        assert_mvn_eq("3.2-ALPHA1", "3.2-alpha1");
    }

    #[test]
    fn maven_qualifier_sorts_before_numeric() {
        // Official: 1.7 > 1.K (a qualifier sorts before a numeric at the
        // same position).
        assert_eq!(mvn("1.7", "1.K"), Ordering::Greater);
        assert_eq!(mvn("1.K", "1.7"), Ordering::Less);
    }

    #[test]
    fn maven_unknown_qualifiers_lexical() {
        // Official: 5.zebra > 5.aardvark (unknown qualifiers compare
        // lexically among themselves).
        assert_mvn_lt("5.aardvark", "5.zebra");
    }

    /// A number's leading zeros are not significant, as `IntItem` parses
    /// them: `01` is `1`, `00` is the null `0`, `010` is `10`.
    #[test]
    fn maven_leading_zeros_are_insignificant() {
        assert_mvn_eq("1.01", "1.1");
        assert_mvn_eq("1.00", "1");
        assert_mvn_eq("1.010", "1.10");
        assert_mvn_lt("1.09", "1.010");
    }

    /// An unknown qualifier ranks by its whole spelling, not a prefix of
    /// it: two that share their first letters still differ.
    #[test]
    fn maven_unknown_qualifiers_compare_by_their_whole_spelling() {
        assert_mvn_lt("5.aardvark", "5.aardwolf");
        assert_mvn_lt("1-foo", "1-foobar");
    }

    #[test]
    fn maven_non_ascii_letters_are_unknown_qualifiers() {
        // Official: 1.α > 1.b — a non-ASCII letter is an unknown
        // qualifier, sorting after the known `beta`.
        assert_eq!(mvn("1.\u{3b1}", "1.b"), Ordering::Greater);
    }

    #[test]
    fn maven_ga_trims_but_sp_does_not() {
        // Official: 1-sp-1 < 1-ga-1. `ga` is a release-equivalent null,
        // so `1-ga-1` trims `ga` away from the section and compares as
        // `1` then `1`; `sp` is a real qualifier above release, so
        // `1-sp-1` carries the `sp` section and sorts below.
        assert_mvn_lt("1-sp-1", "1-ga-1");
    }

    #[test]
    fn maven_canonical_worked_example_equivalences() {
        // The doc's worked tokenisation: 1-1.foo-bar1baz-.1 normalises to
        // 1-1.foo-bar-1-baz-0.1 (the digit↔letter transitions split
        // bar1baz, the empty token before `.1` becomes 0). The two
        // spellings must therefore compare equal.
        assert_mvn_eq("1-1.foo-bar1baz-.1", "1-1.foo-bar-1-baz-0.1");
    }

    #[test]
    fn maven_reflexivity() {
        for v in [
            "1.0",
            "1.0.0",
            "1-SNAPSHOT",
            "31.1-jre",
            "1-alpha-1",
            "2.0-rc2",
            "",
        ] {
            assert_eq!(mvn(v, v), Ordering::Equal, "reflexivity for {v:?}");
        }
    }

    #[test]
    fn maven_sort_stability_check() {
        // Sort a shuffled set and assert the ComparableVersion order.
        let mut versions = vec![
            "1.0",
            "1-sp",
            "2.0",
            "1-snapshot",
            "1.0-alpha1",
            "1.0-beta1",
            "1.0-rc1",
            "1.0.1",
            "1-milestone1",
        ];
        versions.sort_by(|a, b| MavenVersionOrdering.compare(a, b));
        assert_eq!(
            versions,
            vec![
                "1.0-alpha1",
                "1.0-beta1",
                "1-milestone1",
                "1.0-rc1",
                "1-snapshot",
                "1.0",
                "1-sp",
                "1.0.1",
                "2.0",
            ],
        );
    }

    #[test]
    fn maven_empty_and_zero_equivalent() {
        // Empty input and "0" are both the canonical zero/null.
        assert_mvn_eq("", "0");
        assert_mvn_eq("0", "0.0");
    }

    #[test]
    fn maven_snapshot_lowercase_equivalence() {
        // SNAPSHOT is a known qualifier; case-insensitive.
        assert_mvn_eq("1.0-SNAPSHOT", "1.0-snapshot");
        assert_mvn_lt("1.0-SNAPSHOT", "1.0");
    }

    /// A version of ~10k `-` separators would, parsed, recurse one list
    /// level per `-` and overflow the thread stack (an uncatchable
    /// SIGABRT). Over the cap it is never parsed: it returns, it orders
    /// bytewise within its class, and it sorts below every in-cap version
    /// from either side of the comparison.
    #[test]
    fn maven_self_bounding_guard_no_overflow_on_pathological_input() {
        let pathological = "1-".repeat(10_000);
        assert!(pathological.len() > MAVEN_VERSION_PARSE_MAX_BYTES);
        assert_eq!(mvn(&pathological, &pathological), Ordering::Equal);

        let other = "2-".repeat(10_000);
        assert_mvn_lt(&pathological, &other);

        assert_mvn_lt(&pathological, "1.2.3");
        assert_mvn_lt(&other, "0");
    }

    /// The cap boundary: an input of exactly the cap is parsed — `a`×1024
    /// is an unknown qualifier, above the release `0` — while one byte more
    /// is the over-cap class, below it.
    #[test]
    fn maven_input_at_the_cap_is_parsed_and_one_byte_more_is_not() {
        let at_cap = "a".repeat(MAVEN_VERSION_PARSE_MAX_BYTES);
        let over_cap = "a".repeat(MAVEN_VERSION_PARSE_MAX_BYTES + 1);
        assert_eq!(mvn(&at_cap, &at_cap), Ordering::Equal);
        assert_mvn_lt("0", &at_cap);
        assert_mvn_lt(&over_cap, "0");
        assert_mvn_lt(&over_cap, &at_cap);
    }

    #[test]
    fn maven_used_via_filter_picks_maven_latest_not_lex() {
        // Exercises MavenVersionOrdering through the shared
        // filter_served_versions helper (its real consumer shape). With
        // all versions released, the resolved latest is the Maven max
        // (1.10): not the lexicographic max (1.9), and not 1.10-SNAPSHOT,
        // which is lexicographically above 1.10 but sorts below its
        // release. The served set iterates lexicographically, so a
        // comparator that ties everything would answer 1.9 too.
        let upstream = ["1.10", "1.10-SNAPSHOT", "1.9"];
        let status = vec![
            ("1.9".to_string(), QuarantineStatus::Released),
            ("1.10".to_string(), QuarantineStatus::Released),
            ("1.10-SNAPSHOT".to_string(), QuarantineStatus::Released),
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::ReleasedOnly,
            &MavenVersionOrdering,
        );
        assert_eq!(out.latest, Some("1.10".to_string()));
    }

    /// The triple ASF `MNG-6568` records as a cycle in `ComparableVersion`
    /// (`0-alpha > x`, `x > 0`, `0 > 0-alpha`), through the production
    /// path: two of its edges are Maven's and stay, the third follows them.
    #[test]
    fn maven_mng_6568_triple_has_one_order() {
        assert_mvn_lt("0", "x");
        assert_mvn_lt("0-alpha", "0");
        assert_mvn_lt("0-alpha", "x");
        assert_sorts_to_under_every_permutation(
            &MavenVersionOrdering,
            &["0", "x", "0-alpha"],
            &["0-alpha", "0", "x"],
        );
    }

    /// Each row is a pair `ComparableVersion` orders one way while a third
    /// version sits between them the other way — a cycle, so no total
    /// order can keep all three of its verdicts. The pair is ordered by
    /// its side of the third version (`lower < witness < upper`).
    #[test]
    fn maven_pairs_on_a_comparable_version_cycle_follow_the_version_between_them() {
        for (lower, witness, upper) in [
            ("0-alpha", "0", "x"),
            ("0.0-SNAPSHOT", "0", "foo"),
            ("1.0.alpha.1", "1", "1.sp.1"),
            ("1.0.alpha.1", "1", "1-jre"),
            ("1-alpha", "1", "1.ga.1"),
        ] {
            assert_mvn_lt(lower, witness);
            assert_mvn_lt(witness, upper);
            assert_mvn_lt(lower, upper);
        }
    }

    /// A further numeric component outranks a qualifier section even when
    /// that component is zero, as in `ComparableVersion`: Guava's
    /// `31.0-jre < 31.0.1-jre < 31.1-jre`.
    #[test]
    fn maven_zero_component_before_a_number_outranks_a_qualifier_section() {
        assert_mvn_lt("31.0-jre", "31.0.1-jre");
        assert_mvn_lt("31.0.1-jre", "31.1-jre");
        assert_mvn_lt("1-sp", "1.0.1");
        assert_mvn_lt("1-1", "1.0.1");
        assert_mvn_lt("1.ga.1", "1.0.1");
    }

    /// The first draft's cross-cap triple: `1.9 < 1.10` structurally, while
    /// an over-cap version sits bytewise between them (`"1.10" < it <
    /// "1.9"`). A cap fallback that compares the pair bytewise closes a
    /// cycle; a class does not.
    #[test]
    fn maven_cross_cap_triple_is_transitive() {
        let over_cap = format!("1.5{}", "0".repeat(MAVEN_VERSION_PARSE_MAX_BYTES));
        assert!("1.10" < over_cap.as_str() && over_cap.as_str() < "1.9");
        assert_mvn_lt("1.9", "1.10");
        assert_order_laws(&MavenVersionOrdering, &["1.9", "1.10", &over_cap]);
    }

    /// The deepest nesting an in-cap input can reach — a digit/letter
    /// alternation opens a sub-list at every switch, about one level per
    /// byte — is ranked and compared on a 1 MiB stack, half a default
    /// thread's. Measured need in a debug build is 512 KiB.
    #[test]
    fn maven_deepest_in_cap_nesting_compares_within_a_bounded_stack() {
        std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                let deepest = "1a".repeat(MAVEN_VERSION_PARSE_MAX_BYTES / 2);
                let deeper_number =
                    format!("{}2a", "1a".repeat(MAVEN_VERSION_PARSE_MAX_BYTES / 2 - 1));
                assert!(deepest.len() <= MAVEN_VERSION_PARSE_MAX_BYTES);
                assert_eq!(mvn(&deepest, &deepest), Ordering::Equal);
                // They differ only at the innermost number: 1 < 2.
                assert_mvn_lt(&deepest, &deeper_number);
                let dashes = "1-".repeat(MAVEN_VERSION_PARSE_MAX_BYTES / 2);
                assert_mvn_lt(&"-".repeat(MAVEN_VERSION_PARSE_MAX_BYTES), &dashes);
            })
            .expect("spawn")
            .join()
            .expect("the deepest in-cap comparison completes");
    }

    /// An over-cap input is a class below every in-cap version — even one
    /// that is bytewise above it, which is what catches a reversed class.
    #[test]
    fn maven_over_cap_sorts_below_in_cap_even_when_bytewise_above() {
        let over_cap = "9".repeat(MAVEN_VERSION_PARSE_MAX_BYTES + 1);
        assert!(over_cap.as_str() > "1.0");
        assert_mvn_lt(&over_cap, "1.0");
        assert_mvn_lt(&over_cap, "");
    }

    /// An empty token between separators reads as `0`, at a `-` exactly
    /// as at a `.`; and a letter-to-digit switch after a `.` opens a
    /// sub-list, so `.X` reads as `-X`.
    #[test]
    fn maven_empty_token_and_dot_qualifier_parse_as_their_explicit_spelling() {
        assert_mvn_eq("1--1", "1-0-1");
        assert_mvn_eq("1.a1", "1-a1");
    }

    /// A null item has no side of its own; one that trimming kept takes
    /// the side of the first non-null item after it.
    #[test]
    fn maven_null_items_take_the_side_of_what_follows_them() {
        assert_eq!(
            RankedKind::Number(Decimal::zero()).own_side(),
            Ordering::Equal
        );
        assert_eq!(
            RankedKind::Qualifier(maven_comparable_qualifier("")).own_side(),
            Ordering::Equal
        );
        assert_eq!(
            RankedKind::List(RankedList(Vec::new())).own_side(),
            Ordering::Equal
        );

        let sides = |version: &str| -> Vec<Ordering> {
            RankedList::of(&maven_parse_normalized(version))
                .0
                .iter()
                .map(|item| item.side)
                .collect()
        };
        // `1.0.alpha.1`: the kept `0` is followed by `alpha`, below nothing.
        assert_eq!(
            sides("1.0.alpha.1"),
            vec![
                Ordering::Greater,
                Ordering::Less,
                Ordering::Less,
                Ordering::Greater
            ]
        );
        // `1.0.1`: the kept `0` is followed by `1`, above nothing.
        assert_eq!(sides("1.0.1"), vec![Ordering::Greater; 3]);
        // `1.ga.sp.1`: the kept `ga` is followed by `sp`, above nothing.
        assert_eq!(sides("1.ga.sp.1"), vec![Ordering::Greater; 4]);
        // A sub-list sits on the side of its first item.
        assert_eq!(sides("1-alpha"), vec![Ordering::Greater, Ordering::Less]);
    }

    /// `ComparableVersion.compareTo` as `maven-artifact` 3.9.x walks the
    /// normalized tree: kind before side, and a list that runs out compares
    /// what the other has left against `null`. The reference the
    /// production ranking is held against — not a total order (ASF
    /// `MNG-6568`), so never a thing to sort with.
    mod comparable_version {
        use std::cmp::Ordering;

        use super::super::{
            maven_comparable_qualifier, maven_parse_normalized, maven_release_version_index,
            MavenItem,
        };

        pub(super) fn compare(a: &str, b: &str) -> Ordering {
            list_vs_list(&maven_parse_normalized(a), &maven_parse_normalized(b))
        }

        /// `item.compareTo(other)`, `None` being Maven's `null`.
        fn item_vs(item: &MavenItem, other: Option<&MavenItem>) -> Ordering {
            match (item, other) {
                (MavenItem::Int(value), None) => {
                    if value.is_zero() {
                        Ordering::Equal
                    } else {
                        Ordering::Greater
                    }
                }
                (MavenItem::Int(value), Some(MavenItem::Int(other))) => value.cmp(other),
                (MavenItem::Int(_), Some(_)) => Ordering::Greater,
                (MavenItem::Str(qualifier), None) => {
                    maven_comparable_qualifier(qualifier).cmp(&maven_release_version_index())
                }
                (MavenItem::Str(qualifier), Some(MavenItem::Str(other))) => {
                    maven_comparable_qualifier(qualifier).cmp(&maven_comparable_qualifier(other))
                }
                (MavenItem::Str(_), Some(_)) => Ordering::Less,
                (MavenItem::List(items), None) => items
                    .iter()
                    .map(|child| item_vs(child, None))
                    .find(|ordering| ordering.is_ne())
                    .unwrap_or(Ordering::Equal),
                (MavenItem::List(_), Some(MavenItem::Int(_))) => Ordering::Less,
                (MavenItem::List(_), Some(MavenItem::Str(_))) => Ordering::Greater,
                (MavenItem::List(items), Some(MavenItem::List(other))) => {
                    list_vs_list(items, other)
                }
            }
        }

        fn list_vs_list(left: &[MavenItem], right: &[MavenItem]) -> Ordering {
            (0..left.len().max(right.len()))
                .map(|i| match (left.get(i), right.get(i)) {
                    (Some(l), r) => item_vs(l, r),
                    (None, r) => r.map_or(Ordering::Equal, |r| item_vs(r, None).reverse()),
                })
                .find(|ordering| ordering.is_ne())
                .unwrap_or(Ordering::Equal)
        }
    }

    /// Version strings the order laws and the `ComparableVersion` reference
    /// are checked over: the official vector set, the qualifier aliases,
    /// real-world shapes, the cycles `ComparableVersion` holds, and the
    /// over-cap class.
    fn maven_corpus() -> Vec<String> {
        let mut corpus: Vec<String> = [
            // Official vectors (`pom.html`) and their aliases.
            "1",
            "1.1",
            "1-snapshot",
            "1-SNAPSHOT",
            "1-sp",
            "1-foo",
            "1.foo",
            "1-1",
            "1-alpha",
            "1-beta",
            "1-milestone",
            "1-rc",
            "1-cr",
            "1.ga",
            "1-ga",
            "1-0",
            "1.0",
            "1.final",
            "1.release",
            "1_0",
            "1-a",
            "1-a1",
            "1-alpha-1",
            "1-b2",
            "1-beta-2",
            "1-m3",
            "1-milestone-3",
            "1.0-alpha1",
            "1.0-ALPHA1",
            "1.7",
            "1.K",
            "5.zebra",
            "5.aardvark",
            "5.aardwolf",
            "1-foobar",
            "1.01",
            "1.00",
            "1.010",
            "1.\u{3b1}",
            "1.b",
            "1-sp-1",
            "1-ga-1",
            "1-1.foo-bar1baz-.1",
            "1-1.foo-bar-1-baz-0.1",
            "1--1",
            "1-0-1",
            "1.a1",
            // Real-world shapes.
            "31.0-jre",
            "31.0.1-jre",
            "31.1-jre",
            "31.1-android",
            "1.0-SNAPSHOT",
            "2.0-SNAPSHOT",
            "1.0.0",
            "1.0.1",
            "1.9",
            "1.10",
            "2.0",
            "2.0-alpha-1",
            "5.0.0.CR1",
            "5.0.0.Final",
            "4.0.0.M1",
            "1.0.0.RC1",
            "1.0.0.RELEASE",
            "3.2.1.Final",
            "1.2.3-20230101.123456-1",
            "0.0.1-SNAPSHOT",
            "0.1",
            "0.9",
            "1.0.0.1",
            // `ComparableVersion` cycles and their witnesses.
            "0",
            "",
            "x",
            "0-alpha",
            "0.0-SNAPSHOT",
            "foo",
            "1.0.alpha.1",
            "1.sp.1",
            "1.ga.1",
            "1-jre",
            "1.0.beta.2",
            "1-0-x",
            "1-x",
            "1.ga.sp.1",
            "1.ga.alpha.1",
            "1.0.0.alpha.1",
            "1.ga.0.alpha.1",
            // Width.
            "18446744073709551616",
            "18446744073709551615.1",
            "1.00000000000000000000000000001",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        // The over-cap class, bytewise above and below in-cap versions.
        corpus.push("9".repeat(MAVEN_VERSION_PARSE_MAX_BYTES + 1));
        corpus.push(format!("1.5{}", "0".repeat(MAVEN_VERSION_PARSE_MAX_BYTES)));
        corpus.push("-".repeat(MAVEN_VERSION_PARSE_MAX_BYTES + 1));
        corpus
    }

    /// The port's contract over the corpus: reflexive, antisymmetric and
    /// transitive — for `Equal` as for `Less` — across the cap included.
    #[test]
    fn maven_obeys_the_order_laws_over_its_corpus() {
        let corpus = maven_corpus();
        let corpus: Vec<&str> = corpus.iter().map(String::as_str).collect();
        assert_order_laws(&MavenVersionOrdering, &corpus);
    }

    /// `Equal` holds exactly when two in-cap versions normalize to the same
    /// item tree (and an over-cap one only to itself). This is what makes a
    /// tie-break on the canonical string unnecessary: ranking never ties
    /// two different items, so there is no tie left to break.
    #[test]
    fn maven_equal_exactly_when_the_normalized_trees_agree() {
        let corpus = maven_corpus();
        let mut distinct_but_equal = 0usize;
        for a in &corpus {
            for b in &corpus {
                let in_cap = |v: &str| v.len() <= MAVEN_VERSION_PARSE_MAX_BYTES;
                let same = if in_cap(a) && in_cap(b) {
                    maven_parse_normalized(a) == maven_parse_normalized(b)
                } else {
                    a == b
                };
                assert_eq!(mvn(a, b) == Ordering::Equal, same, "{a:?} vs {b:?}");
                if same && a != b {
                    distinct_but_equal += 1;
                }
            }
        }
        // `1`, `1.0`, `1-ga`, … are in the corpus: equality is exercised.
        assert!(distinct_but_equal > 0);
    }

    /// Wherever this comparator and `ComparableVersion` disagree on a pair,
    /// some corpus version lies between the two *in `ComparableVersion`'s
    /// own order*, on the side this comparator puts them — so the
    /// disagreement is one of `ComparableVersion`'s cycles resolved, never a
    /// verdict it holds consistently.
    #[test]
    fn maven_differs_from_comparable_version_only_on_its_cycles() {
        // The reference really is `ComparableVersion`: it reproduces the
        // cycle `MNG-6568` reports, edge for edge.
        assert_eq!(
            comparable_version::compare("0-alpha", "x"),
            Ordering::Greater
        );
        assert_eq!(comparable_version::compare("x", "0"), Ordering::Greater);
        assert_eq!(
            comparable_version::compare("0", "0-alpha"),
            Ordering::Greater
        );
        assert_eq!(comparable_version::compare("1", "1.0"), Ordering::Equal);

        let corpus = maven_corpus();
        let in_cap: Vec<&str> = corpus
            .iter()
            .map(String::as_str)
            .filter(|v| v.len() <= MAVEN_VERSION_PARSE_MAX_BYTES)
            .collect();
        let mut disagreements = 0usize;
        let mut unexplained = Vec::new();
        for x in &in_cap {
            for y in &in_cap {
                let ours = mvn(x, y);
                let theirs = comparable_version::compare(x, y);
                if ours == theirs {
                    continue;
                }
                disagreements += 1;
                let between = in_cap.iter().any(|w| {
                    comparable_version::compare(x, w) == ours
                        && comparable_version::compare(w, y) == ours
                });
                if !between {
                    unexplained.push(format!(
                        "{x:?} vs {y:?}: this comparator {ours:?}, ComparableVersion {theirs:?}"
                    ));
                }
            }
        }
        assert!(
            unexplained.is_empty(),
            "disagreements with no corpus version between them:\n{}",
            unexplained.join("\n")
        );
        // The corpus holds `MNG-6568`'s triple, so a reference that never
        // disagrees is not `ComparableVersion`.
        assert!(
            disagreements > 0,
            "the reference walk must disagree on MNG-6568's triple"
        );
    }
}
