# 514 — An abstention on one name does not displace a verdict over the same bytes

**Issue:** #473
**Branch:** `agent/473-abstention-does-not-displace`

## The defect

A copy of an artifact under a second name makes the **released original
undeliverable**. `scan_indeterminate` reached through a sibling name blocks the
bytes, although a **completed verdict** already exists for exactly those bytes
under another name.

The reporter's framing was that `scan_indeterminate` acts over the content hash
instead of over `(name, hash)`. That is **half right, and the half it gets
wrong matters**: content-scoped folding is *by design* — one verdict per
content, narrowed to the most precise and strictest available (decided
2026-11-26, `backlog/467`, closed works-as-designed). A sibling name blocking a
push is that invariant working. **What is wrong is that an abstention is
counted as one of the verdicts being folded.**

## Where it hangs, measured on `origin/develop` 2026-12-07

`crates/hort-domain/src/ports/constituent_status.rs:148-155`:

```rust
pub fn terminal_statuses_by_refusal_precedence() -> Vec<QuarantineStatus> {
    let mut statuses: Vec<QuarantineStatus> = QuarantineStatus::ALL
        .into_iter()
        .filter(|status| status.is_terminal())
        .collect();
    statuses.sort_by_key(|status| refusal_precedence(*status));
    statuses
}
```

**The domain already knows the distinction this item needs.**
`refusal_precedence` ranks `Rejected` above `ScanIndeterminate` and its doc
gives exactly the right reason:

> *"a verdict was rendered against these bytes, rather than no verdict being
> reachable"*

So the right instinct is applied at the wrong moment: it picks **between**
refusals, when the open question is whether there should be a refusal **at
all**.

## Two constraints that rule out the obvious fixes

**1. Do not change `QuarantineStatus::is_terminal`.** It has **seven**
production call sites, measured:
`hort-adapters-postgres/src/constituent_status.rs:418`,
`hort-adapters-postgres/src/list_deliverability.rs:477`,
`hort-app/src/use_cases/ingest_use_case.rs:5158`,
`hort-app/src/use_cases/manifest_deliverability.rs:712`,
`hort-domain/src/ports/constituent_status.rs:152`,
`hort-http-oci/src/referrers.rs:346`,
`hort-http-oci/src/uploads.rs:368`.

(An earlier census of mine said four and named the CLI. That was wrong twice
over: the CLI hits are `std::io::IsTerminal`, a different method entirely, and
four real sites were missing from it. Re-grep rather than trusting a recorded
figure.)

**2. Do not spell the status list out at the fold.** The function's own doc
forbids it, and the reason is this project's recurring one:

> *"A persisted query binds this; it must never spell the statuses out, because
> a spelled-out list is a second definition of the predicate that a sixth
> variant leaves narrower with nothing failing."*

So the fix is **not** "remove `ScanIndeterminate` from the derived set" either —
that re-states the predicate by exclusion and silently changes six other
decisions.

## The shape

A **second axis** beside terminality: *does this row carry a verdict about these
bytes?* `Rejected` does; `ScanIndeterminate` does not — it records that no
verdict was reachable. The fold then refuses on an abstention **only when no
sibling row over the same content carries a verdict**, and the existing
precedence ordering keeps deciding which verdict is reported when several do.

**The axis must be derived, not enumerated**, for the same reason the status
list must not be spelled out — a seventh variant must not default into the
wrong half silently. An exhaustive match over `QuarantineStatus` with no
wildcard is the shape that holds it.

## Acceptance

1. **A released artifact stays deliverable** when a sibling name over the same
   content is `scan_indeterminate`. This is the reported defect; test it
   end-to-end through the serving path, not only at the fold.
2. **A sibling `Rejected` still blocks.** The content-scoped fold is the
   invariant from `backlog/467` and must not be weakened — a verdict over these
   bytes under any name still refuses them under every name.
3. **An abstention still refuses when it is the only thing known** about the
   content: an artifact whose every name is `scan_indeterminate` stays
   withheld. Fail-closed where no verdict exists.
4. `QuarantineStatus::is_terminal` is **unchanged**, and so are the other six
   call sites' decisions. Assert that explicitly — a test per site class, or a
   stated argument per site, whichever is honest.
5. The new axis is derived through an **exhaustive, wildcard-free** match, so a
   future variant cannot default into either half.
6. The refusal an operator sees still names which name carried the blocking
   verdict — a push refused for a sibling must stay diagnosable. If the
   anti-enumeration posture bounds what may be said, say what it bounds.
7. No new uncovered lines, per touched file, with the authoritative run named
   per file. `cargo llvm-cov clean --workspace` first; `cargo-llvm-cov` drops
   `crates/*/tests/` sources, so a guard's own lines need an lcov export from
   the instrumented binary.
8. No issue, MR or backlog reference in any code comment, test or YAML.
9. `CHANGELOG.md` owes an entry: a push that was refused now succeeds. Name what
   an operator observes, in one or two lines.

## This is the third site of one confusion

| | site | the abstention is |
|---|---|---|
| #474 (landed) | `extract.rs` ratio cap | **itself a false positive** |
| #471 (landed) | `gates_release` | booked as "nothing to assess" ⇒ **releases** |
| **#473 (this)** | the constituent fold | booked as a terminal verdict ⇒ **blocks**, displacing a completed one |

Both landed siblings made the **reason** more precise rather than widening a
broad predicate. #471 in particular keyed its exemption on the **role** and left
`gates_release`'s other arms alone. Copy that discipline: the narrowest change
that makes the statement true.
