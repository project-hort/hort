# 533 — Each version ordering is a total order, and matches its published rule

**Issue:** #502 (one item, five ordered parts)

**Status.** This item has been through one full-scope codex spec review, whose
verdict was **"wrong as written"**, and it is rewritten accordingly. The review
found a defect worse than the three the item was opened for, and I reproduced it
against the production module before rewriting: **the Maven comparator holds a
cycle with short, ordinary inputs** — not only across the 1024-byte cap the
first draft was about. Three further claims of the first draft were wrong and
are corrected below, including one it made about release safety.

**Governing decisions.** None of the ADRs governs version ordering. The
authority is the published rule itself — [PEP 440](https://peps.python.org/pep-0440/),
[SemVer 2.0.0](https://semver.org/spec/v2.0.0.html), and Maven's
`ComparableVersion` **of the 3.9.x generation**, which is what this port targets
(`crates/hort-formats/src/maven/version_ordering.rs:12-16`; Maven 4 changed the
parser and added `_` as a separator, so the generation must stay pinned in the
code and in any future amendment). Above both sits the port's own contract: a
consistent order over the **full, unvalidated string domain**
(`crates/hort-domain/src/ports/format_handler.rs:255-262`). No port or
`ArtifactKind` change is called for.

## Part 1 — the blocker: the Maven comparator is not a total order

Measured on `develop`, through the production path
(`MavenVersionOrdering::compare`), with three inputs all far below the cap:

```
cmp("0", "x")        = Less
cmp("x", "0-alpha")  = Less
cmp("0-alpha", "0")  = Less        →  0 < x < 0-alpha < 0
```

Sorting the six permutations of those three strings produces **three different
last elements** — `0-alpha`, `x`, and `0`:

```
["0", "x", "0-alpha"] -> ["0", "x", "0-alpha"]  last = 0-alpha
["0", "0-alpha", "x"] -> ["0-alpha", "0", "x"]  last = x
["x", "0-alpha", "0"] -> ["x", "0-alpha", "0"]  last = 0
```

No panic occurred **on three inputs** — and that is where this item's first
assessment stopped, wrongly. Two later measurements each moved the number, so
the figure below is the third and the earlier two are superseded:

- The implementation's census found **5,898 transitivity violations** among 180
  in-cap strings, and panics on 1.3–2.2 % of random entry orders once a listing
  holding one of *its* triples reached 73 entries.
- The post-implementation review showed why that rate is low — those triples
  sort below every ordinary version, where the cyclic elements rarely meet —
  and measured the realistic shape instead: **a 30-version listing fails
  deterministically**, 71 of 216 Spring-style version sets (32.9 %) fail in
  bytewise order, and a 96-version release-train listing panics on 42.3 % of
  random orders. The cycle needs a flat unknown qualifier (`.BUILD-SNAPSHOT`,
  `.jbossorg-1`, `.Final.1`) beside a pre-release of the same base, with the
  base's last numeric component non-zero or the base a name — **the Spring
  1.x–2.3 and Spring Cloud naming scheme**, not a contrived shape.

**"Percentage of orders" is the wrong frame for a single repository.** The serve
path collects entries through a `BTreeMap`
(`crates/hort-http-maven/src/serve.rs`, `materialise_a_level`), so the builder
always receives bytewise order: a given version set fails **every request or
none**. `panic = "unwind"` with no abort hook, so what fails is the one request
or prefetch task, not the process. So the consequence is **source-order
dependence, and for an affected artifact a metadata request that fails every
time**, in two places that answer operator-visible questions: Maven's `<latest>`/`<release>` (`crates/hort-formats/src/maven/metadata.rs:198-214`)
and the prefetch planner's descending sort plus depth truncation
(`crates/hort-app/src/use_cases/prefetch_use_case.rs:329-332`).

This is **inherent to reproducing `ComparableVersion` exactly**: Maven itself has
a recorded short-input cycle (ASF `MNG-6568`). "Exact Maven behaviour" and "a
total order over every string" cannot both be promised, and the port's contract
demands the second. The first draft's class-first fix addressed only the cap
boundary and would have left this untouched.

**Target form.** Compare by a **canonical key**, not by a direction-dependent
walk:

1. Derive, per version, the canonical normalized item list Maven's own
   `canonical()` notion describes — type-tagged items, trailing nulls stripped,
   qualifier aliases applied.
2. Compare the two keys element-wise with a **total** item order, padding the
   shorter side with a *fixed* null item rather than a side-dependent one. A
   lexicographic comparison of equal-rule keys is transitive by construction.
   **Corrected 2026-12-13**: this item first blamed the cycle on a walk that
   normalizes differently depending on which side it is called from. Measured
   against the old comparator, that is false — it is antisymmetric and
   reflexive over all 17,020 corpus pairs. The actual cause is that
   `ComparableVersion` ranks an item's *kind* (qualifier < sub-list < number)
   **before** its side of nothing: `x` is a qualifier above nothing and
   `-alpha` a sub-list below it, so kind and side disagree while `0`, which is
   nothing itself, sits between them. The fix is unaffected — ranking side
   before kind is what makes the order total — but the comparator must state
   the real cause, not this one.
3. Break a remaining tie on the canonical string, so the order is also
   antisymmetric in the `Equal` case only when the canonical forms agree.
4. **Say where we deviate from Maven and why**, at the comparator: on the
   triples where `ComparableVersion` is itself cyclic, we are consistent and
   Maven is not; name `MNG-6568` and name which edge changes (the measured
   triple is the test vector).
5. Keep the 1024-byte parse gate — it exists for recursion depth, and that
   reason is untouched. Over-cap inputs stay a separate class so the order
   stays total over the full domain.

## Part 2 — PEP 440: the whole normalization table, not one separator

The first draft named one gap (the separator before `a`/`b`/`rc`). The review
measured four more against the production comparator, all of which return `Less`
instead of `Equal`:

| input | should equal | today |
|---|---|---|
| `1.0.rc1`, `1.0-rc1`, `1.0_rc1` | `1.0rc1` | malformed bucket |
| `1.0rc.1` | `1.0rc1` | `Less` |
| `1.0.post-1` | `1.0.post1` | `Less` |
| `1.0.dev_1` | `1.0.dev1` | `Less` |
| `" 1.0 "` | `1.0` | `Less` |

PEP 440 permits a separator **between** the signifier and its number as well as
before the signifier, and permits surrounding whitespace
([normalization](https://peps.python.org/pep-0440/#normalization)). Missing
besides: the `rev`/`r` post spellings, and the **implicit post release** `-N`,
which is position-sensitive — so a blanket punctuation rewrite is the wrong
instrument, because `-1` is an implicit post only in its specified position and
`-rc1` is a pre separator.

Also in this part: `1.0+` parses today with an empty local list and compares
**equal** to `1.0` (`crates/hort-formats/src/pypi/version_ordering.rs:126-130`),
while PEP 440 requires a non-empty local component. It belongs in the documented
malformed bucket.

**Target form.** A token-aware normalizer over the public substring, before the
suffix pops, that handles separators in both positions and the whitespace trim;
`rev`/`r` added as post signifiers in that stage or in the post parser; the
implicit `-N` recognized as its own form before the release parse. Invalid
strings stay in the explicit malformed bucket.

## Part 3 — arbitrary-width numerics, in both parsers

The first draft's `(length, bytes)` fix for SemVer pre-release identifiers is
**insufficient for the rule it cites**. The `u64` assumption is wider:

- SemVer's **core** major/minor/patch parse as `u64`
  (`crates/hort-formats/src/npm/version_ordering.rs:105-120`), so the valid
  version `18446744073709551616.0.0` falls into the malformed bucket and sorts
  **below** `1.0.0`, contrary to [SemVer §11](https://semver.org/spec/v2.0.0.html#spec-item-11).
- PEP 440 uses `u64` for epoch, release, pre/post/dev and local numeric
  segments. Measured: `18446744073709551616.0 < 1.0` through the malformed
  fallback, and `1.0+999999999999999999999 < 1.0+abc` because an overflowing
  all-digit local part is classified alphanumeric — the opposite of PEP 440's
  numeric-local precedence.

**Target form.** Compare numeric components as arbitrary-width: strip the
leading zeros each spec permits, then compare by `(length, bytes)`. Keep the
numeric/alphanumeric split so numeric-before-alphanumeric survives. Where a
valid input is deliberately **not** supported, state it at the comparator and
narrow this item's conformance claim accordingly — a silent gap is the defect
class this item exists to remove.

## Part 4 — the tests, which currently cannot catch any of this

- `assert_eq!(ab, ab.reverse().reverse())`
  (`crates/hort-formats/src/maven/version_ordering.rs:714-718`) is a tautology
  for every `Ordering` value; the mixed-cap `let _` calls beside it (`:720-723`)
  prove only that the call returns. Replace both with real claims.
- Add, as **red-before-green** vectors: the short cycle above as a transitivity
  property; the cross-cap triple from the first draft; the PEP 440 table of Part
  2; the SemVer and PEP 440 width cases of Part 3; an over-cap input that is
  lexically *above* an in-cap one, so a reversed class is caught.
- Add a **stability** assertion at the consumer level: the selected output of
  the prefetch sort and of the Maven `<latest>` builder does not depend on the
  input permutation. That is the property the defect actually breaks, and no
  test states it today.

## Part 5 — two claims of the first draft that were false

1. **"Over-cap sorts below everything, so a pathological version never wins
   `<latest>` and is never chosen as newest" — wrong.** A class is a preference,
   not an exclusion: an over-cap value is still selected when it is the only
   candidate, or when the policy depth exceeds the number of in-cap candidates.
   And an over-cap **held** version makes every in-cap upstream version compare
   as newer, so they survive truncation regardless of their Maven meaning. If
   pathological values must never be fetched or advertised, that is an explicit
   exclusion at the consumer and a separate decision — the ordering must not be
   described as an exclusion policy.
2. **"All pre-existing, so nothing blocks a pre-release" — overstated.** The
   age is right (`v0.19.1`'s `index_serve_filter.rs` holds the same PyPI pre
   pop, Maven cap and SemVer `u64` classification), but the short Maven cycle
   affects served `<latest>` and prefetch **without** any pathological input, so
   release impact is a judgement to make rather than a sentence to assert. The
   assessment, made rather than claimed: the exposure is **identical to what is
   already released**, and reaching it needs a repository whose version set
   contains such a triple (a bare number, a bare unknown qualifier, and a
   number-with-qualifier). That is unusual, and no deployment measurement
   exists. So it is not a release blocker — and it is not "nothing".

   **Revised 2026-12-13, twice, and this is the standing version.** The word
   "unusual" does not survive. Part 1 now carries the measurement: 30 versions
   in Spring's naming scheme are enough, the failure is a `maven-metadata.xml`
   request that fails on **every** attempt for that artifact rather than on a
   percentage of read orders, and the shape is one of the Java ecosystem's
   common ones. What still holds: the exposure is **identical to what is
   already released** (0.19.x and the 0.20.0 pre-releases alike), the failure
   is one request rather than the process, no security property is touched,
   and the fix is on this branch.

   **The judgement, re-made on that evidence: still not a release blocker, and
   the next cut should not wait long.** One fact is deliberately not asserted
   here because nobody has measured it — whether any real upstream's version
   list actually holds such a set. The naming scheme is common; a *cycle*
   needs the qualifier and the pre-release of the **same** base in one
   listing. Until that is measured, the honest statement is "reachable in
   principle by a common naming scheme, unknown in practice", and a patch to
   the released line is a decision for the project owner rather than something
   this item can settle.

## Acceptance

- Every vector in Parts 1–3 exists as a test, and each is shown to fail against
  the current code before the fix. Quote the failures.
- **A transitivity property over a corpus**, not a single triple: for every
  ordered triple in a fixed corpus of version strings per format — including the
  measured cycle, the cross-cap case, qualifier aliases and the PEP 440 table —
  `a < b && b < c ⇒ a < c`, plus antisymmetry and reflexivity. This is the
  assertion the port's contract has always implied and no test has ever made.
- **Permutation stability** at both consumers: the selected `<latest>` and the
  truncated prefetch candidate set are identical under every input permutation
  of the same version set.
- The Maven deviation from `ComparableVersion` is stated at the comparator, with
  `MNG-6568` named and the affected triple given.
- No test remains in these three files that passes regardless of the
  comparator's behaviour.
- Documented ecosystem tolerances stay: npm's `v` prefix and missing
  minor/patch, the leading-zero identifier, Maven's qualifier vocabulary and its
  lack of SemVer build-metadata semantics.
- `CHANGELOG.md` under `### Fixed`: one or two lines — version selection no
  longer depends on the order in which versions were read, and the three
  comparators follow their published rules in the cases listed.
- One merge request, with a commit per format so the diff stays readable.
- The full local gate; no issue reference in any code comment.
