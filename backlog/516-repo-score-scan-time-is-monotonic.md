# 516 — The repository score's scan time is a maximum, not the last writer's value

**Issue:** #479 (timestamp half; the `quarantined` half is out of scope)
**Branch:** `agent/479-repo-score-scan-time`

**Self-contained.** Every claim below is readable in this checkout. **No
figure from any running instance is used, quoted, or relied on** — an earlier
version of this ticket rested on instance measurements and they are struck.

## Mechanism — two sites, one rule, neither compares

The repository security score's `last_scan_at` takes the incoming value
whenever one is present, instead of the later of incoming and stored:

- `crates/hort-adapters-postgres/src/repo_security_score_repository.rs:117`
  — `last_scan_at = COALESCE($9, repo_security_scores.last_scan_at)`
- `crates/hort-app/src/projectors/repo_security_score.rs:310`
  — `last_scan_at: delta.last_scan_at.or(row.last_scan_at)`

`COALESCE` and `Option::or` are the same rule: *if the incoming value exists,
use it*. **Neither compares the two**, so an incoming **older** timestamp
replaces a newer stored one.

The field's documented wire contract is *"Most-recent scan time across the
repository"* (`crates/hort-http-admin-security/src/dto.rs:32-35`). A value that
can move backwards does not satisfy it.

## The prediction that makes this checkable without an instance

**Apply two score updates for one repository carrying scan times `T2` then
`T1`, with `T1 < T2`. The stored and advertised `last_scan_at` ends at `T1`.**

That is a test, not an observation, and it fails today at both sites. Scan
completions for different artifacts in one repository commit independently, so
their arrival order is not their timestamp order.

## Second mechanism: a scan that happened may not advance the field at all

Several scan paths pass **no score update** — deliberately, so that a rescan
does not re-count severity it already counted:

- a rescan of an already-terminal artifact (`quarantine_use_case.rs:1189-1215`)
- the clean path (`:778-800`, `:997-1009`)

With `COALESCE` / `or`, "no update" also means "no timestamp", so **a scan that
completed leaves the advertised time stale**. The omission is right about
severity and wrong about the timestamp: the two were never independent, and they
have to become so.

**The fix must stay severity-neutral on these paths.** Re-counting severity to
get the timestamp moving would trade this defect for a worse one.

## What the fix changes for callers — and what it leaves behind

- **No field, type, route or JSON shape changes.** The advertised value becomes
  monotonic and advances on scans it previously missed, so a consumer reading
  "most recent scan" gets a value that is correct more often and never less
  correct.
- **Deployed rows do not repair themselves.** A repository's stored value stays
  as wrong as it is until its next score-updating commit
  (`security_score_use_case.rs:120-123` synthesizes zeros only when the row is
  absent). **A repair or reconciliation pass is explicitly NOT part of this
  unit** — it needs the authoritative-population decision that the out-of-scope
  `quarantined` half carries. Say this in the changelog so an operator is not
  surprised by a stale value surviving the upgrade.
- **Verify, do not assume, what `GREATEST` does with `NULL` in PostgreSQL**
  before using it to replace `COALESCE`. Today's NULL preservation is
  load-bearing: an update with no scan time must not erase a stored one. If the
  function's NULL handling does not give that for free, write the comparison
  explicitly.

## Acceptance

1. Both sites take the **later** of stored and incoming, and are pinned to the
   same rule by tests — a divergence between the SQL and the projector is the
   defect in a new place.
2. **The reverse-order prediction above is a test at both sites** and fails
   without the fix.
3. The three `NULL` cases are tested at both sites: incoming absent keeps the
   stored value; stored absent takes the incoming; both absent stays absent.
4. **A scan path that supplies no severity delta still advances the timestamp,
   and the same assertion proves every count is unchanged.** Cover the
   terminal-artifact rescan and the clean path named above.
5. No new uncovered lines, per touched file, with the authoritative run named
   per file. DB-backed tests carry `#[serial(hort_pg_db)]`; state plainly which
   ran and which self-skipped without `DATABASE_URL` — **a self-skip is not a
   pass.**
6. No issue, MR or backlog reference in any code comment, test, or SQL.
7. `CHANGELOG.md`: the repository security score's scan time no longer moves
   backwards and advances on every completed scan; plus one line that existing
   stored values are corrected by the next scan rather than on upgrade.

## Out of scope

The `quarantined` count half of #479, the ingest-path score write, and any
repair of already-stored rows. Each needs the authoritative-population decision
this unit does not make.
