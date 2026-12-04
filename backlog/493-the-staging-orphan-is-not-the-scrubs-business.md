# 493 — the staging orphan is not the scrub's business, and the comment says it is

**Issue:** #383 (audit #332, finding **F7b-3**) · **Branch:**
`agent/383-staging-orphan-obligation`

#458 re-anchored this as *"besteht / Risikoentscheidung"*. The maintainer
settled the risk question on 2026-11-27 from the domain side: **nobody consumes
a staging object, and a fix buys storage cost in the operator's bucket, not
correctness.** So this unit does **not** add an abort path. It corrects a false
justification and turns the real remedy into a stated obligation.

Anchors measured against `develop 9d598d6b`.

## What is actually wrong

`crates/hort-adapters-storage/src/object_store_backend.rs:348` wraps the whole
multipart sequence in `tokio::time::timeout(put_timeout, inner)`. On elapse the
inner future is **dropped**, so the only `upload.abort()` in the file (`:306`,
on the dedup branch) never runs and an in-flight multipart is abandoned
server-side. The comment at `:186-192` declares that deliberately, and its
disposition is the problem:

> an accepted, minor limitation (orphaned staging objects are **the same class
> of cleanup the existing "orphaned content" story already covers**, not a new
> failure mode this introduces)

**That equivalence is false.** `list_all` deliberately does not descend into
`.staging/` — its own test is named `list_all_ignores_staging_keys` (`:1207`), with the
reason *"must not pollute the scrub"*. The CAS scrub reaches orphaned *content*
and is **built not to reach** orphaned staging keys. And an *incomplete*
multipart leaves no object at all, only parts, which no object listing shows
and no scrub can delete; they go only through the bucket's own lifecycle
configuration.

So the comment hands the cleanup to a mechanism that is constructed to ignore
it. The cost is small and the misdirection is not: the next reader concludes
the orphans are handled.

## What to do

1. **Correct the comment.** State what is true: the dropped future leaves
   staging objects and incomplete multipart parts that **the CAS scrub does not
   and must not reach**, and whose removal is the anchor bucket's lifecycle
   configuration — an operator obligation, not application cleanup.
2. **Write the obligation down where operators look**, mirroring the precedent
   in `docs/architecture/how-to/deploy/security-hardening-checklist.md`'s
   *Provision the anchor bucket for WORM* section: what to configure (an
   expiry for `.staging/` objects and an abort rule for incomplete multipart
   uploads), why the application cannot do it, and **a command the operator can
   run to verify the rule is provisioned**. The WORM section carries exactly
   that shape — an out-of-band verification command for a property the
   application can neither enforce nor observe. Follow it; do not invent a
   second format.
3. **Drop the `#53` issue references from the comments you rewrite.** Code
   comments carry no issue references (CLAUDE.md → *Code comments*). There are
   15 `#53` mentions in that file; **touch only the ones in the comments this
   change rewrites.** A wholesale sweep is not this unit's business and would
   bury the change.

## What NOT to do

- **No abort path, no cleanup task, no retry.** The maintainer's call: the
  exposure is bucket storage cost, which lands outside this repository, and an
  abort on a cancelled future is machinery for a cost rather than a
  correctness problem.
- Do not make the scrub descend into `.staging/`. The exclusion is deliberate
  and its test says why.
- Do not change the timeout, its default, or the phase diagnostics.
- Do not touch the dedup-branch `abort()` at `:306`, which is reached and
  correct.

## Acceptance

- The comment at `:186-192` no longer claims the scrub covers staging orphans,
  and names what does.
- The hardening checklist carries the lifecycle obligation with a verification
  command, in the same shape as the WORM section.
- No behavioural change: no new code path, and the existing storage tests pass
  unchanged. If a test asserts the old comment's claim, say so in the report
  rather than editing the assertion to match.
- No `#53` (or any issue reference) in a comment this change rewrites.
- No changelog entry: nothing a user can observe changes. The obligation is
  documentation, and `docs/` prose is where it belongs.

## Governing decisions

ADR 0003 (CAS — what the scrub is for and why staging is outside it). No
standing decision covers a bucket-lifecycle obligation; the WORM provisioning
requirement in the hardening checklist is the precedent for the *shape*, not a
decision this amends.
