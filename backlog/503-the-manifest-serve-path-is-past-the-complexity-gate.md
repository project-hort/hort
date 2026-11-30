# 503 — The manifest serve path is past the cognitive-complexity gate

Issue: **#459** (the fold is the change that crossed it). 0.19.0 cycle.

## Why — what this is for, and what the fix buys

`manifests::serve` answers `GET`/`HEAD /v2/<name>/manifests/<reference>`: it is
the OCI read path, the registry's hottest request, and the place where identity
resolution, the servability verdict, media-type negotiation and the refusal
shapes all meet. Three units landed in it this cycle — OCI-scoped identity, the
document's own media type, and the content-level verdict fold — and it is now
**544 lines** (`crates/hort-http-oci/src/manifests.rs:128-671`) carrying some
27 decision points at several nesting levels.

SonarQube's server-side gate refused develop on exactly one condition:

```
new_violations: 1 GT 0
[CRITICAL] crates/hort-http-oci/src/manifests.rs:128  rust:S3776
Refactor this function to reduce its Cognitive Complexity from 52 to the 50 allowed.
```

What the fix buys is not a number. A 544-line function in the read path is
where the next reviewer cannot tell whether a refusal arm is reachable, and
this cycle has already produced two defects of exactly that shape — a refusal
that misstated the bytes, and a verdict that applied to one name instead of the
content. Shorter named phases make the next such question answerable by
reading one function.

## The gate is develop-only, which is why this is being scheduled now

`quality:sonar` runs on pushes to `develop` and `main` and **never on an MR**,
so this condition cannot be seen on a feature branch and did not block any of
the four MRs that produced it. It reds develop's pipeline until it is fixed.

## Shape of the fix

Follow the pattern the file already uses rather than inventing one. `serve`'s
neighbours are extracted phases — `resolve_digest_reference` (`:903`),
`resolve_tag_reference` (`:936`), `resolve_media_type` (`:998`),
`stored_media_type` (`:1033`), `accept_matches` (`:1079`), `build_response`
(`:1164`), `constituent_deliverability_refusal` (`:697`). Extract the
remaining top-level phases of `serve` the same way, each named for the question
it answers, so the body reads as a sequence of named decisions.

**Behaviour must not change at all.** This is a pure restructuring of the
registry's hottest read path, days after three behavioural units landed in it.
Every status code, header, refusal body and log field stays byte-identical.

## You cannot measure the metric locally — so here is the criterion instead

`rust:S3776` is SonarQube's own rule and there is no local equivalent; clippy's
`cognitive_complexity` is a different, unstable metric. Do **not** try to
install or approximate the scanner.

The criterion to satisfy, which is structural and checkable by reading:

- no function in this file carries more than a handful of nested decision
  points, and `serve` in particular reads as a short sequence of named calls;
- state in the report the **before and after** line span of `serve` and the
  count of `if`/`if let`/`match`/`for`/`while`/`else` at each nesting depth, so
  the reduction is a measurement rather than a claim.

The real verdict is develop's next `quality:sonar` run, which the architect
checks after the merge. If it is still over, that is one more extraction, not
a failed unit.

## Hard constraints

- **No behaviour change.** No status code, header, body, refusal shape or log
  field moves. If you believe one is wrong, say so in the report and leave it.
- **Do not touch `docs/adr/`.**
- **No migration.**
- **Do not weaken a test to fit a new shape.** If an extraction makes a test
  read oddly, the extraction is wrong.
- **No issue, MR or backlog reference in any code comment**, tests and YAML
  included. State the invariant instead.

## Tests

The existing suite is the contract: it already covers the refusal arms, the
`406` negotiation, the verdict fold and the HEAD/GET agreement. A refactor that
needs a test changed has changed behaviour.

Add nothing new unless an extracted helper has a branch the current tests do
not reach — in which case say so, because that is a pre-existing coverage gap
the extraction made visible.

## Acceptance

- `serve`'s body is a sequence of named phases; the before/after measurement is
  in the report.
- `cargo test --workspace` green, **no test modified**.
- clippy, fmt, shell guards clean.
- Not in this unit: any behavioural change to the read path, and any other
  Sonar finding that is not this one.
