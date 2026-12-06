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

/// [PEP 440][pep440] version ordering for PyPI.
///
/// Supports the public-version layout
/// `[N!]N(.N)*[{a|b|c|rc|alpha|beta|pre|preview}N][.postN][.devN]`:
///
/// - **Epoch** (`N!`) — leading `N!` (default 0). Higher epoch wins
///   absolutely; a present epoch sorts above an absent (default-0) one
///   only when its numeric value exceeds 0.
/// - **Release segment** (`N(.N)*`) — arbitrary count of dotted
///   non-negative integers; trailing zeros are insignificant
///   (`1.0` == `1.0.0`); fewer segments are zero-padded for comparison
///   (PEP 440 §Final releases).
/// - **Pre-release** (`a/alpha`, `b/beta`, `c/rc/pre/preview`) — sorts
///   *below* the corresponding release (`1.0a1 < 1.0`). Order between
///   markers: `a < b < c == rc == pre == preview`. PyPI normalises
///   `alpha → a`, `beta → b`, `c/pre/preview → rc`; we apply the same
///   normalisation before comparing (PEP 440 §Pre-release spelling).
/// - **Post-release** (`.postN`) — sorts *above* the corresponding
///   release (`1.0 < 1.0.post1`).
/// - **Dev-release** (`.devN`) — sorts *below* both pre-release and
///   release at the same triplet (`1.0.dev1 < 1.0a1 < 1.0`).
///
/// Implicit pre/post/dev numbers (`1.0a`, `1.0.post`, `1.0.dev`) default
/// to `0` (PEP 440 §Implicit pre-release number).
///
/// **Local versions** (`1.0+localpart`) — PEP 440 reserves them; we
/// follow PEP 440 §Local version identifiers: the local part is
/// compared by parsing it as a sequence of dot-separated segments where
/// numeric segments outrank alphanumeric ones. A version *with* a local
/// part sorts above the same version *without*. In practice an upstream
/// PyPI simple index does not advertise local versions (they exist for
/// private builds), so this branch is mainly defensive.
///
/// **Robustness over strictness.** Malformed input degrades to a
/// lexicographic fallback, never panic — mirrors the
/// [`NpmSemverOrdering`](crate::npm::NpmSemverOrdering) policy. A single weird upstream entry must
/// never break the serve-side filter.
///
/// Hand-rolled rather than built on the `pep440_rs` crate this crate uses
/// for specifier resolution: the need here is *ordering only*, and it has
/// to be total over whatever the upstream index advertises — a version
/// string a strict parser refuses still has to land somewhere, not fail
/// the serve path. Consistent with the npm comparator for the same
/// reason.
///
/// [pep440]: https://peps.python.org/pep-0440/
#[derive(Debug, Default, Clone, Copy)]
pub struct Pep440Ordering;

impl VersionOrdering for Pep440Ordering {
    fn compare(&self, a: &str, b: &str) -> Ordering {
        let pa = ParsedPep440Version::parse(a);
        let pb = ParsedPep440Version::parse(b);
        match (pa, pb) {
            (Some(pa), Some(pb)) => pa.cmp(&pb),
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => a.cmp(b),
        }
    }
}

/// Parsed PEP 440 version. Internal — exposed through [`Pep440Ordering`] only.
#[derive(Debug, PartialEq, Eq)]
struct ParsedPep440Version {
    epoch: u64,
    /// Release segments with trailing zeros stripped (so `1.0.0` and
    /// `1.0` normalise to `[1]`). Comparison zero-pads the shorter
    /// side at compare time.
    release: Vec<u64>,
    /// `None` for a final release; `Some` for an `a`/`b`/`rc` marker.
    /// Pre-release sorts *below* release at the same epoch+release.
    pre: Option<(Pep440PreKind, u64)>,
    /// `None` for non-post; `Some(N)` for `.postN`. Post-release sorts
    /// *above* release at the same epoch+release.
    post: Option<u64>,
    /// `None` for non-dev; `Some(N)` for `.devN`. Dev-release sorts
    /// *below* pre, release, and post at the same epoch+release.
    dev: Option<u64>,
    /// Local version part (`+local.parts`), already split on `.`.
    /// Empty when absent. A non-empty `local` sorts above an empty one
    /// at the same public version (PEP 440 §Local version semantics).
    local: Vec<Pep440LocalSegment>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Pep440PreKind {
    /// `a` / `alpha`
    Alpha,
    /// `b` / `beta`
    Beta,
    /// `c` / `rc` / `pre` / `preview`
    Rc,
}

/// PEP 440 local-version segment. Per §Local version semantics, numeric
/// segments outrank alphanumeric ones (the spec wording is "numeric
/// segments are always greater than alphanumeric segments" when ordering
/// a local part). `Ord` derive on this enum places `Alphanumeric < Numeric`
/// — the variant order is load-bearing.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440LocalSegment {
    Alphanumeric(String),
    Numeric(u64),
}

impl ParsedPep440Version {
    fn parse(input: &str) -> Option<Self> {
        // Strip an optional leading `v` / `V` (PEP 440 §Preceding v
        // character — explicitly tolerated).
        let input = input.strip_prefix(['v', 'V']).unwrap_or(input);

        // Split off the local part (`+...`).
        let (public, local_str) = match input.split_once('+') {
            Some((p, l)) => (p, Some(l)),
            None => (input, None),
        };

        // Parse the epoch (`N!`) if present.
        let (epoch, rest) = match public.split_once('!') {
            Some((e, r)) => (e.parse::<u64>().ok()?, r),
            None => (0, public),
        };

        // The public part is now `release[pre][post][dev]`. PEP 440
        // makes the separators flexible (`.post1`, `-post1`, `_post1`,
        // and `post1` all accepted; same for pre/dev). Normalise to
        // lowercase and substitute long spellings for short ones, then
        // split off post/dev by suffix scan.
        let normalised = pep440_normalise_public(rest);

        // Pop dev: `.devN` (after normalisation, always `.dev` then digits).
        let (without_dev, dev) = pep440_pop_suffix(&normalised, ".dev");
        // Pop post: `.postN`.
        let (without_post, post) = pep440_pop_suffix(without_dev, ".post");
        // Pop pre: `a`/`b`/`rc` followed by digits (no leading `.`).
        let (release_str, pre) = pep440_pop_pre(without_post);

        // Parse the release segments.
        let release_raw: Vec<u64> = release_str
            .split('.')
            .map(str::parse::<u64>)
            .collect::<Result<_, _>>()
            .ok()?;
        if release_raw.is_empty() {
            return None;
        }
        // Strip trailing zeros — `1.0.0` and `1.0` compare equal at the
        // release segment (PEP 440 §Insignificant trailing zeros).
        let mut release = release_raw;
        while release.len() > 1 && *release.last().unwrap() == 0 {
            release.pop();
        }

        // Parse the local part — PEP 440 §Local version segments split
        // on `.` (and accept `-` / `_` as equivalent — normalise to `.`).
        let local: Vec<Pep440LocalSegment> = local_str
            .map(|s| {
                s.to_lowercase()
                    .replace(['-', '_'], ".")
                    .split('.')
                    .filter(|seg| !seg.is_empty())
                    .map(|seg| match seg.parse::<u64>() {
                        Ok(n) => Pep440LocalSegment::Numeric(n),
                        Err(_) => Pep440LocalSegment::Alphanumeric(seg.to_string()),
                    })
                    .collect()
            })
            .unwrap_or_default();

        Some(Self {
            epoch,
            release,
            pre,
            post,
            dev,
            local,
        })
    }
}

impl Ord for ParsedPep440Version {
    fn cmp(&self, other: &Self) -> Ordering {
        // Epoch dominates.
        match self.epoch.cmp(&other.epoch) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // Release segments — zero-pad the shorter side.
        let max_len = self.release.len().max(other.release.len());
        for i in 0..max_len {
            let a = self.release.get(i).copied().unwrap_or(0);
            let b = other.release.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }

        // Same epoch + release: pre / post / dev decide. The PEP 440
        // ordering at this level is:
        //
        //   .devN  <  aN[.devM]  <  bN[.devM]  <  rcN[.devM]  <
        //     (release)  <  .postN[.devM]
        //
        // (i.e. a bare `.devN` with NO pre / post sorts strictly
        // *below* every pre-release; a pre with its own `.devM` sorts
        // immediately below the same pre without the dev; same for
        // post.) Canonicalise each side to a comparable key and compare
        // lexicographically.
        let a_key = pep440_postpredev_key(self);
        let b_key = pep440_postpredev_key(other);
        match a_key.cmp(&b_key) {
            Ordering::Equal => {}
            ord => return ord,
        }

        // Local version — present-outranks-absent; otherwise per-segment.
        match (self.local.is_empty(), other.local.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.local.cmp(&other.local),
        }
    }
}

impl PartialOrd for ParsedPep440Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Lower-case and rewrite the long PEP 440 pre-release spellings to
/// their canonical short forms so the suffix-scan loop has a fixed
/// alphabet. Also normalises the separators around `post` / `dev` to
/// `.` (PEP 440 accepts `-` / `_` / nothing equivalently — §Preceding
/// and trailing separators).
fn pep440_normalise_public(s: &str) -> String {
    let lower = s.to_lowercase();
    // Substitute long pre-release spellings. Order matters: longer
    // strings first so `alpha` doesn't get half-rewritten by `a`.
    // `preview` must run before `pre`, and the deprecated bare `c`
    // marker is canonicalised separately by [`pep440_canonicalise_c`]
    // so it doesn't accidentally smash the `c` already inside `rc`
    // (a naive `.replace('c', "rc")` here would turn `rc` into `rrc`).
    let lower = lower
        .replace("alpha", "a")
        .replace("beta", "b")
        .replace("preview", "rc")
        .replace("pre", "rc");
    let lower = pep440_canonicalise_c(&lower);
    // Normalise the separators *around* `post` and `dev` (PEP 440 admits
    // `.post`, `-post`, `_post`, `post`).
    let lower = lower
        .replace("_post", ".post")
        .replace("-post", ".post")
        .replace("_dev", ".dev")
        .replace("-dev", ".dev");
    // A bare `postN` / `devN` (no separator at all) — accept by
    // injecting a `.` before the marker. The release segment never
    // contains the letters `p` or `d`, so a search for `post` / `dev`
    // not preceded by `.` is unambiguous.
    let lower = pep440_inject_dot_before(&lower, "post");
    pep440_inject_dot_before(&lower, "dev")
}

/// Rewrite the deprecated bare-`c` pre-release marker into the canonical
/// `rc` spelling **without** mangling the `c` inside an existing `rc`.
///
/// PEP 440 §Pre-release spelling treats `c`, `rc`, `pre`, `preview` as
/// equivalent. The normaliser handles `pre` and `preview` with straight
/// string substitutions; the bare `c` needs the position check below to
/// avoid the naive `.replace('c', "rc")` pitfall — that pitfall would
/// turn the already-canonical `rc` into `rrc`, which then refuses to
/// parse as a pre-release marker. A standalone `c` is one preceded by an
/// ascii digit or a separator (`.` / `-` / `_`); the `c` inside `rc` is
/// preceded by `r` (an ascii letter), so we skip it. The deprecated
/// trailing-letter case (`1.0c`) is also covered: position 3 is preceded
/// by `0`, a digit.
fn pep440_canonicalise_c(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + 2);
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'c' {
            let prev = if i == 0 { None } else { Some(bytes[i - 1]) };
            let is_standalone = match prev {
                None => true,
                Some(p) => p.is_ascii_digit() || matches!(p, b'.' | b'-' | b'_'),
            };
            if is_standalone {
                out.push_str("rc");
                continue;
            }
        }
        out.push(b as char);
    }
    out
}

/// If `marker` appears in `s` without a preceding `.`, inject one.
/// Used by [`pep440_normalise_public`] to canonicalise `1.0post1` →
/// `1.0.post1`.
fn pep440_inject_dot_before(s: &str, marker: &str) -> String {
    let Some(pos) = s.find(marker) else {
        return s.to_string();
    };
    if pos == 0 {
        return s.to_string();
    }
    let prev = s.as_bytes()[pos - 1];
    if prev == b'.' {
        return s.to_string();
    }
    // Don't inject if the previous byte is a letter — that means it's
    // part of another token (e.g. the `pre` substring inside `preview`,
    // which the normaliser already rewrote anyway). The normaliser
    // ensures only canonical short forms reach this function.
    if prev.is_ascii_alphabetic() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 1);
    out.push_str(&s[..pos]);
    out.push('.');
    out.push_str(&s[pos..]);
    out
}

/// Look for `.{marker}` followed by an optional integer. If found,
/// strip the suffix and return the parsed integer (default `0` if the
/// integer is absent — PEP 440 §Implicit pre-release number).
fn pep440_pop_suffix<'a>(s: &'a str, marker: &str) -> (&'a str, Option<u64>) {
    let Some(pos) = s.rfind(marker) else {
        return (s, None);
    };
    let rest = &s[pos + marker.len()..];
    if rest.is_empty() {
        return (&s[..pos], Some(0));
    }
    match rest.parse::<u64>() {
        Ok(n) => (&s[..pos], Some(n)),
        // Trailing junk after the marker — refuse to pop; the caller
        // sees the whole string and treats it as malformed at the
        // release-parse step (which then fails and the comparator
        // falls back to lex).
        Err(_) => (s, None),
    }
}

/// Pop a pre-release marker (`a`/`b`/`rc`) from the end of `s`. Returns
/// the residual + parsed `(kind, number)`. Implicit number defaults to
/// `0`. The normaliser already rewrote long spellings (`alpha`/`beta`/
/// `pre`/`preview`/`c`) to the short forms, so the scan only needs
/// `a` / `b` / `rc`.
fn pep440_pop_pre(s: &str) -> (&str, Option<(Pep440PreKind, u64)>) {
    for (marker, kind) in [
        ("rc", Pep440PreKind::Rc),
        ("b", Pep440PreKind::Beta),
        ("a", Pep440PreKind::Alpha),
    ] {
        if let Some(pos) = s.rfind(marker) {
            // The marker must be preceded by a digit or end-of-release
            // (never by another letter — that means it's mid-token).
            if pos > 0 {
                let prev = s.as_bytes()[pos - 1];
                if !prev.is_ascii_digit() && prev != b'.' {
                    continue;
                }
            }
            let rest = &s[pos + marker.len()..];
            if rest.is_empty() {
                return (&s[..pos], Some((kind, 0)));
            }
            if let Ok(n) = rest.parse::<u64>() {
                return (&s[..pos], Some((kind, n)));
            }
            // Trailing junk — fall through, not a pre marker.
        }
    }
    (s, None)
}

/// Compute the PEP 440 post/pre/dev ordering key for a parsed version.
///
/// At the same epoch+release the order is:
///
/// ```text
///   .devN  <  aN[.devM]  <  bN[.devM]  <  rcN[.devM]  <
///     (release)  <  .postN[.devM]
/// ```
///
/// Encoded as `(pre_tier, pre_num, post_tier, post_num, dev_tier, dev_num)`:
///
/// - **`pre_tier`** — a *three-way* tier ordered `dev_only < real_pre <
///   no_pre_no_dev`:
///     - `0` for "dev-only at release level" (no pre, no post, has dev).
///       This is what makes `1.0.dev1 < 1.0a1`: the bare `.devN` sorts
///       below ALL pres at the same release.
///     - `1` + the pre kind's discriminant for a real pre — `a` (1.0),
///       `b` (1.1), `rc` (1.2). Tuple-coded as `(1, kind_disc)` so the
///       lex compare reproduces `a < b < rc`.
///     - `2` for "no pre" — either a final release or a post-release.
///       Final/post are separated by `post_tier`, not here.
///
///   `pre_num` is the pre number for tier-1, zero otherwise.
/// - **`post_tier`** — `0` if no post, `1` if a post is present. Orders
///   post-release ABOVE the corresponding release (pre is irrelevant —
///   PEP 440 §Post-releases). `post_num` is the post number or zero.
/// - **`dev_tier`** — `0` if a dev is present, `1` otherwise. Orders a
///   dev-bearing version BELOW the non-dev version with the same
///   pre/post key (so `1.0a1.dev1 < 1.0a1` and `1.0.post1.dev1 <
///   1.0.post1`). `dev_num` is the dev number or zero.
///
/// The lexicographic compare of the four-tuples therefore reproduces
/// PEP 440's section ordering exactly. The dev-only tier (`pre_tier=0`)
/// uses `dev_num` directly through the `dev_tier`/`dev_num` slot so two
/// dev-only versions order by their dev numbers.
fn pep440_postpredev_key(v: &ParsedPep440Version) -> (u8, u8, u64, u8, u64, u8, u64) {
    // Pre tier — three-way as documented above.
    let (pre_tier, pre_kind_disc, pre_num) = match (&v.pre, &v.post, &v.dev) {
        // No pre, no post, has dev: dev-only at release level — sorts
        // BELOW every pre at the same release.
        (None, None, Some(_)) => (0u8, 0u8, 0u64),
        // Real pre (with or without dev/post).
        (Some((kind, n)), _, _) => {
            let disc: u8 = match kind {
                Pep440PreKind::Alpha => 0,
                Pep440PreKind::Beta => 1,
                Pep440PreKind::Rc => 2,
            };
            (1u8, disc, *n)
        }
        // No pre — final/release or post-release. Post-release is
        // disambiguated by `post_tier` below; this tier alone is "above
        // every pre".
        (None, _, _) => (2u8, 0u8, 0u64),
    };
    let post_tier: u8 = if v.post.is_some() { 1 } else { 0 };
    let post_num = v.post.unwrap_or(0);
    // dev_tier: 0 if dev is present (sorts BELOW non-dev), 1 otherwise.
    let dev_tier: u8 = if v.dev.is_some() { 0 } else { 1 };
    let dev_num = v.dev.unwrap_or(0);
    (
        pre_tier,
        pre_kind_disc,
        pre_num,
        post_tier,
        post_num,
        dev_tier,
        dev_num,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use hort_app::use_cases::index_serve_filter::filter_served_versions;
    use hort_domain::entities::artifact::QuarantineStatus;
    use hort_domain::entities::repository::IndexMode;

    // ---------- Pep440Ordering ----------

    fn pep(a: &str, b: &str) -> Ordering {
        Pep440Ordering.compare(a, b)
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
        let upstream = ["1.0", "1.0.dev1", "2.0a1", "2.0"];
        let status = vec![
            // 2.0 quarantined: drop it.
            ("2.0".to_string(), QuarantineStatus::Quarantined),
        ];
        let out = filter_served_versions(
            &upstream,
            &status,
            IndexMode::IncludePending,
            &Pep440Ordering,
        );
        assert!(
            !out.served.contains("2.0"),
            "2.0 quarantined must be dropped"
        );
        // 2.0a1 stays (never ingested → not known non-servable). PEP 440
        // max over {1.0, 1.0.dev1, 2.0a1} is 2.0a1.
        assert_eq!(out.latest, Some("2.0a1".to_string()));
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

    /// The normaliser's helpers on the inputs the comparisons above do
    /// not reach: a marker at the very start, a marker inside a word, a
    /// bare `c` at the start, and trailing junk after a marker.
    #[test]
    fn pep440_normaliser_helpers_leave_unrecognised_shapes_alone() {
        assert_eq!(pep440_inject_dot_before("post1", "post"), "post1");
        assert_eq!(pep440_inject_dot_before("1.0apost1", "post"), "1.0apost1");
        assert_eq!(pep440_inject_dot_before("1.0post1", "post"), "1.0.post1");
        assert_eq!(pep440_canonicalise_c("c1"), "rc1");
        assert_eq!(
            pep440_pop_suffix("1.0.post1x", ".post"),
            ("1.0.post1x", None)
        );
        assert_eq!(pep440_pop_pre("a1"), ("", Some((Pep440PreKind::Alpha, 1))));
        assert_eq!(pep440_pop_pre("1.0a1x"), ("1.0a1x", None));
    }
}
