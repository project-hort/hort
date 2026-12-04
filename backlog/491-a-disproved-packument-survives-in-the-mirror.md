# 491 — a disproved packument survives in the metadata mirror and is served from it

**Issue:** #383 (audit #332, finding **F7-2**) · **Branch:**
`agent/383-npm-mirror-eviction`

#458's re-anchoring judged F7-2 *teilweise*, with the residue *"both eviction
arms are best-effort and name their own consequence in the log"* — **Declared**.
That covers one half. Re-measuring against `develop 9d598d6b` found the other:
there is a **third** copy of the packument, nothing evicts it, and it is the one
the serve path falls back to.

## The mechanism

A `ChecksumMismatch` on an npm tarball pull is not just a refusal: the bytes
have **disproved the `dist.integrity` the packument declared**, so the
packument has stopped being a usable cache entry. The pull path says so and
acts on it, calling `evict_packument` from inside the refusal
(`hort-http-npm/src/upstream_pull.rs:506-528`) — its only production caller.

`evict_packument` (`hort-http-npm/src/packument.rs:283-310`) enumerates what it
drops and says *"There are **two** such copies, and leaving either one behind
keeps the document answerable"*:

1. the projection cache row, and
2. the pull-dedup window's terminal record.

**There is a third.** The raw body is streamed into the `MetadataMirrorStore`
under `mirror_key("npm", mapping_id, encoded)` (`packument.rs:409`), and the
serve path's own module doc names it as the fallback: *"if a stale projection
exists serve it; else **re-project from the raw mirror** (`stale-while-error` /
air-gapped)"* (`:19-20`).

So after a mismatch the disproved document is still reachable — not
immediately, but as soon as the upstream becomes unreachable. At that moment a
client is served exactly the document whose `dist.integrity` the bytes refuted,
from hort's own copy. The function's "two copies" sentence is what hides it:
it reads as a complete census and is not one.

## Why this half is not covered by the "Declared" verdict

The declaration #458 quotes is about the **fresh window** — *"a reader inside
the fresh window can still be served the evicted document"* — a bounded,
named consequence of a best-effort drop. The mirror is a different thing: it is
not a window that closes, and nothing declares it. The two copies' eviction
being best-effort and a third copy never being evicted are separate facts.

## The fix

`MetadataMirrorStore` already carries `delete(&self, key: &str)`
(`hort-domain/src/ports/metadata_mirror_store.rs:120`), and `evict_packument`
already receives the `mapping_id` and `pkg_name` the key is built from. So the
third drop is a third arm of the same function, with the same contract the
other two carry: **best-effort and idempotent** — an already-absent entry is
success, an infrastructure failure is warned and swallowed, because the
caller's own outcome is already a refusal and does not depend on it.

Update the function's census sentence from two to three, and name each copy's
role, so the next reader is not misled the same way.

## The trade, stated rather than discovered

Dropping the mirror entry costs the **air-gapped / stale-while-error
availability of that one package** until the next successful upstream fetch.
That is the right side of the trade: serving a document whose checksum the
bytes have disproved is worse than serving nothing, and the refusal a client
gets instead names a real condition. The cost is per package and self-healing
— the mirror is repopulated by the next successful fetch of the same packument.

## Acceptance

- `evict_packument` drops all three copies; its doc states three and what each
  is.
- A test drives a mismatch-triggered eviction and asserts the **mirror entry is
  gone**, not merely that the call returned. The existing
  `evict_packument_tolerates_an_unreachable_store_on_both_legs` test
  (`packument.rs:877`) gains the third leg: an unreachable mirror store must
  still leave the eviction non-fatal.
- The mismatch path's own behaviour is unchanged: it still returns
  `UpstreamPullError::ChecksumMismatch` and still logs with the same fields.
- No issue, MR or backlog reference in any added comment.
- The change adds no uncovered lines.

## Explicitly not in scope — but worth recording

`grep -rn 'fn evict_' crates/hort-http-*/src/*.rs` finds **only** npm's. So no
other format evicts anything on a checksum mismatch. Whether cargo, PyPI or
Maven can hold an equivalent disproved upstream document is a **separate
measurement**, not an assumption to act on here, and not this unit's business.
Report it if you happen to establish it; do not fix it.

## Governing decisions

ADR 0006 (mandatory upstream verification — why a mismatch is terminal for the
document that declared the checksum), ADR 0026 (the metadata mirror and its
stale-while-error role, which is exactly what makes the surviving copy
reachable).
