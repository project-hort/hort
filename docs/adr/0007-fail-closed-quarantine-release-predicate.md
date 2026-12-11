# 0007 — Fail-closed quarantine release predicate

- **Status:** Accepted
- **Enforced by:** the background sweep releases an artifact only when `quarantine_until <= now()` **AND** the application layer can supply a recognised release authority; the predicate accepts exactly seven `(reason, authority)` pairs over six authorities (five pairs as originally decided, plus `ScanRecorded` — 2026-08-21 — and `ScanCleared` — 2026-10-11, minus `AdminOverride`, folded into the single manual authority — 2026-10-11, plus `(Timer, PolicyReEvaluation)` — 2026-12-10, a second pairing for an existing authority) and denies every other. The predicate is implemented in `Artifact::release` (`crates/hort-domain/src/entities/artifact.rs`) with exhaustive per-authority tests; the architect anti-pattern *scanner clean → immediate release* is a review hard-block.
- **Supersedes:** —

## Context

Quarantine is the observation window that lets a scan run and lets a malicious package's reputation catch up before it can be downloaded or promoted. Two failure modes must be impossible: (1) a clean scan releasing an artifact *early* (before the window elapses), and (2) a never-successfully-scanned artifact releasing on the timer alone when its window expires. Both would let an unvetted artifact through.

`quarantine_until <= now()` answers "is the window over?" — it must never, by itself, answer "may this be released?".

## Decision

Downloads are blocked while `quarantine_status = 'quarantined'`, regardless of the timestamp — the **status** is the gate, the **timestamp** is only the sweep's candidacy filter.

The background sweep transitions an artifact to `released` only when `quarantine_until <= now()` **AND** a release authority is available. The release predicate accepts **exactly six authorities** — the five originally decided, plus `ScanRecorded` (2026-08-21) and `ScanCleared` (2026-10-11), minus `AdminOverride`, which the 2026-10-11 one-authority amendment folded into the single manual authority — and denies every other `(reason, authority)` pair. Slot 3 below is struck rather than renumbered, so every ordinal this ADR cites still names the authority it named when it was written:

1. `ScanSucceeded` — a successful `ScanCompleted` on the artifact stream.
2. `ScanWaived` — the resolved `ScanPolicy` declares `scan_backends: []`.
3. ~~`AdminOverride` — explicit admin release.~~ Retired by the one-authority amendment below (2026-10-11): the manual release is item 4, in every state it reaches. `ReleaseReason::Admin` stays readable on historical streams — the stream is append-only (ADR 0002).
4. `CuratorWaiver` — **the** manual release: a curator decided this artifact's case and recorded a justification. One authority for the whole manual surface, with a source-state rule in place of the second permission tier it used to share the surface with (one-authority amendment below — it reverses this item's former `Quarantined`-only bound).
5. `PolicyReEvaluation` — post-exclusion policy re-evaluation. Pairs with `ReleaseReason::PolicyReEvaluation` and, since the 2026-12-10 amendment below, also with `ReleaseReason::Timer`: a timer release — the sweep's, or the scan path's inline fast path on an unchanged verdict — completes a re-judgement that returned the artifact to the hold while its window was still open. Still one authority; the predicate gains a pairing row, not an authority.
6. `ScanRecorded` — the artifact was scanned and the resolved `ScanPolicy` declares `enforcement: record` (added by the 2026-08-21 amendment below; not part of the original five).
7. `ScanCleared` — the artifact was scanned, its findings exist, and the policy verdict recorded beside the scan did **not** block. Distinct from `ScanSucceeded`, which asserts an empty finding list, and from `ScanRecorded`, which asserts the operator declared a *blocking* verdict non-gating (added by the 2026-10-11 amendment below; not part of the original five).

`ScanCompleted(clean)` does **not** clear `quarantine_until` or set `released`. `ScanCompleted(findings)` sets `rejected` **iff the policy verdict recorded beside it blocks** — the finding list is evidence, the `PolicyEvaluated` verdict is the decision (2026-10-11 amendment). Where it does block, time never reverses it. A scan job that exhausts retries fails closed — see the exhaustion split below.

### "A successful `ScanCompleted`" means the latest verdict, not mere presence (issue #108, amended 2026-08-05; human-approved via `workflow::ready`)

Authority 1 above reads "a successful `ScanCompleted` on the artifact stream" — this was under-specified enough to have been misimplemented as *any* `ScanCompleted`, full stop. That is wrong: the **rejecting** scan branch (the `ScanCompleted(findings)` → `rejected` path noted above) itself commits a `ScanCompleted` event — with a nonzero `finding_count` — immediately before the `ArtifactRejected` that makes the verdict terminal. A presence-only reading of authority 1 therefore treated a dirty scan's own rejection record as a release authority for the very artifact it had just condemned, defeating the `rejected` status it landed in the same commit (issue #108 H3 — closed by hardening the two verdict-commit paths that made the resulting timer-release *reachable*, items 1–2 of the same issue; this clarification closes the authority predicate itself as defense-in-depth, so the amplifier cannot resurface even if a future write path reopens the underlying race).

**"Successful" is defined precisely as:** the artifact's **latest** `ScanCompleted` on the stream carries `finding_count == 0`, **AND** no `ArtifactRejected` appears **later** on the stream than that `ScanCompleted`. Both clauses matter and are independent failure modes:

- A stream whose latest `ScanCompleted` is dirty (`finding_count > 0`) never authorizes release, regardless of how many earlier clean scans preceded it — the latest verdict governs, not any-verdict-ever.
- A stream whose latest `ScanCompleted` is clean but is followed by a later `ArtifactRejected` (an admin/curation rejection landing after the scan, for instance) also never authorizes release — the clean scan is stale with respect to the subsequent rejection.
- Symmetrically, an earlier dirty scan + rejection followed by a genuinely later clean **rescan**, with no further rejection after it, DOES authorize release — the predicate is about the latest verdict on the stream, not "was there ever a rejection anywhere in this artifact's history".

This reads the SAME artifact stream `resolve_release_authority` already reads to check for presence; no new port, query shape, or release authority is introduced. The other four authorities (`ScanWaived`, `AdminOverride`, `CuratorWaiver`, `PolicyReEvaluation`) are unaffected — this clarification is scoped to authority 1 alone.

### Scan-execution failure vs ambiguous result on retry-exhaustion (issue #6, amended 2026-07-14)

A `ScanRunOutcome::Failed` that exhausts `HORT_SCANNER_MAX_ATTEMPTS` is a scanner-**execution** failure (every configured backend errored — the scan could not run), which is operationally distinct from a genuinely ambiguous scan **result**. On exhaustion, `ScanOrchestrationUseCase::record_outcome` splits by the artifact's **current** `quarantine_status`:

- **`quarantined`** (mid-observation-window) → the artifact **stays `quarantined`**. No `ScanIndeterminate` event and **no `quarantine_status` UPDATE at all** — the failed `jobs` row (`status='failed'`, `last_error`) is the persisted "last scan errored" signal. It is re-picked by `RescanCandidatesRepository::select_stranded` + `CronRescanTickHandler` and re-scanned once the scanner recovers, self-healing without operator intervention.

  **Amended (issue #115, 2026-08-05) — "failed **or no job row at all**".** The rescue path above keyed on a *failed* job row, which silently excluded a second, worse stranding shape: an artifact quarantined with **no `kind='scan'` job ever enqueued**. Such a row is invisible to `select_eligible` (which requires `released`/`NULL`) *and* to the original `select_stranded` (whose `JOIN LATERAL` on the most-recent scan job produces no join row at all when none exists) — so it stays `quarantined` and 503s indefinitely, and with no manual per-artifact rescan surface in the product there is no operator recovery. The concrete producer was the seed-import cutover path (`register_by_hash_inner`'s `quarantine_anchor_override` branch), which stamped the backdated anchor without enqueueing the scan; that inflow is now closed at the source (the branch enqueues scan + provenance atomically with the quarantine transition, the same `commit_transition_with_enqueues` shape `ingest_inner` uses). For the rows already stranded in deployed environments, `select_stranded` is widened to a `LEFT JOIN LATERAL` with predicate `(last_job.status = 'failed' OR last_job.status IS NULL)`.

  The widening carries a **scan-policy guard**, and it is load-bearing: candidacy additionally requires the artifact's resolved policy (repo-scoped-else-global-else-`DefaultPolicy`, the same resolution `select_eligible` uses) to actually scan — `COALESCE(cardinality(scan_backends), <default-len>) > 0`. A job-less quarantined artifact under a `scan_backends: []` (ScanWaived) policy is **not** stranded: it releases via the existing `ScanWaived` authority, and enqueueing a scan for it would contradict the operator's own explicit opt-out. Terminal states (`rejected`, `scan_indeterminate`) and `is_deleted` remain never selected, exactly as before. *(Stale for `scan_indeterminate` on both sweeps: the rescan selects it since the 2026-11-07 amendment below, and the release sweep selects it in a scan-waived scope since the 2026-12-09 amendment below.)* No new release authority is added — this only restores the *scan* that the existing authorities already required.
- **any other status** (`None` — the permissive default, no window to fall back into; or an already-terminal status) → terminal **`scan_indeterminate`**, exactly as before this amendment. A best-effort artifact-load failure resolves to `None` here and therefore also fails to `scan_indeterminate` (safe direction).

**The self-healing promise is about the release axis, not about retention (amended 2026-11-09; issue #288 — *wording pending maintainer approval*).** "Re-scanned once the scanner recovers, self-healing without operator intervention" describes what *ends the hold*, and that is unchanged: only a scan, or one of the enumerated authorities, releases the artifact. It is not a promise that the artifact's row and bytes persist until that happens. An independently authorised retention policy — one whose `heldStates` names `quarantined` or `scan_indeterminate`, and whose predicate carries a positive age bound on every successful branch, measured from the artifact's **entry into that state** — may dispose of the artifact after that span has run in the state. The hold is still indefinite in the sense that matters here: nothing times out into `released`, nothing times out into `rejected`, and an artifact a scanner can still reach is still healed by reaching it.

**Why staying `quarantined` is still fail-closed.** The two impossible failure modes in *Context* are unchanged. A `quarantined`, never-successfully-scanned artifact is **not** releasable by the timer: release still requires one of the five enumerated authorities, and the only one the sweep can synthesize is `ScanSucceeded` — derived from a `ScanCompleted` **event on the artifact stream**, which a stranded artifact does not have. `resolve_release_authority` returns `None`, the sweep skips it (`skipped_no_authority`), and `Artifact::release` re-denies deny-by-default. Window expiry remains candidacy-only. This amendment adds **no new release authority** and changes **no** release path; it only avoids escalating a recoverable outage to the stricter terminal state, so the artifact can heal via the *existing* `ScanSucceeded` path instead of requiring an admin override.

### Referenced-tree descendant zero-window carve-out (issue #46, amended 2026-07-17)

A **scoped carve-out**, NOT a reversal of the rejected "clean scan releases immediately" alternative below: a scanned-clean artifact that is a `content_references` **target** of an already-ingested parent (a referenced-tree descendant — e.g. an OCI image-index child manifest, or a manifest's config/layer blob) releases on its own `ScanSucceeded` **without re-applying the observation window**; forward observation is the standard released-artifact rescan.

**Explicitly narrow.** This is *not* the general "clean scan releases immediately" alternative (below), which stays rejected. Only `content_references` **targets** qualify — an artifact with no parent referencing it keeps the full window, unchanged. A blob touched before its referencing manifest exists (no edge yet) takes the normal window; a later re-touch after the edge appears is a non-issue because the pull flow ingests the manifest before its blobs.

**The two impossible failure modes from *Context* are preserved verbatim:**

1. A clean scan cannot release *early*: the release predicate is completely untouched (`Artifact::release`'s deny-by-default `(reason, authority)` match) — a descendant still needs its own `ScanSucceeded`; releasing purely because the window collapsed to zero, with no scan, remains impossible.
2. A never-successfully-scanned artifact cannot release on the timer alone: the carve-out changes only the ingest-time **anchor** (`quarantine_window_start`), never the authority check — `resolve_release_authority` still requires a real `ScanCompleted` event on the artifact's own stream.

#### The carve-out is conditional on inherited trust (amended 2026-11-15; human-approved)

**Decision.** The observation window belongs to the bytes. A referenced-tree
descendant skips it only where it inherits trust that already exists: the
window is waived for a `content_references` target of which **at least one
referencing parent is itself `Released`**. A descendant whose parents are all
still held keeps the full window. `content_references` are resolved within one
repository, so a parent and the constituent it references are governed by the
same policy and the same window length.

**Why the condition is the rationale.** The carve-out rested on the
descendant's scan being more recent than *the parent's ingest-time scan the
operator already trusted at release*, which presupposes a released parent. On
a cold pull of a composed artifact, parent and constituents are minted seconds
apart against the same advisory data and the parent's own window is still
running: there is no earlier trusted assessment for the descendant's to be
fresher than, so the premise is absent and the waiver rests on nothing. Making
it a condition takes nothing from the carve-out — it states when it applies.

**What the window is for.** It is a proxy for elapsed *ecosystem exposure*
([ADR 0054](0054-content-level-age-evidence-anchors-quarantine.md)): the
assumption that content available in the world for the window's duration has
had the ecosystem's scanners, advisories and researchers looking at it. An
argument from hort's own behaviour — the window never re-scans a quarantined
artifact, so it is pure latency — is true and not the point: the protection is
the world's clock, not hort's rescan, and a first-touch scan against advisory
data that has had no time to learn about the content is the gap the window
covers. Where the two readings disagree, ADR 0054's governs, because it states
what the window measures.

**No authority is added and no release path changes.** The carve-out touches
only the ingest-time anchor, never the authority check; `resolve_release_authority`
still requires the artifact's own `ScanSucceeded` / `ScanWaived`. The condition
can only lengthen a window, never shorten one — the direction ADR 0054's anchor
module names as the one that cannot open a hole.

**Retired with this amendment:** the as-built paragraph naming the anchor
arithmetic and its call sites, and the three-part justification that preceded
this one. A mechanism recorded in an ADR expires with the mechanism while the
decision underneath does not — the same correction
[ADR 0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md) D6
made for its own retired posture field. What this ADR carries is the decision
above.

**Corrected here because it misleads a reader of this ADR:** the #115
amendment below states that `Artifact::complete_provenance`'s
`NoAttestation × Required` arm holds on
`window_open || is_referenced_descendant`. That enumeration was removed on
2026-09-12 ([ADR 0039](0039-keyed-provenance-verification.md) D1/D3): an
absent attestation holds unconditionally, and only a signature that is
present, readable and invalid is terminal. The provenance axis no longer
consults the window, and nothing in this amendment affects it.

#### The window is ALSO the `Required`-mode provenance hold predicate (issue #115, amended 2026-08-05)

The #46 rationale above was written against the **scan** release authority, and its "the window is pure latency for every artifact, not protection" claim is correct *on that axis*. It missed that `window_open` had since become load-bearing on a **second** axis: it is the HOLD predicate for the `NoAttestation × Required` provenance arm (issue #13). Collapsing the window to zero therefore did not merely remove a timer for descendants — it flipped "held pending signature" to "terminally rejected as `Unsigned`" the instant a descendant's ingest-enqueued `provenance-verify` ran.

That is a real, reachable failure: OCI pull-through writes `oci_config`/`oci_layer` edges *before* the blobs are pulled, so every layer ingests as a zero-window descendant; cosign signs only the top-level digest, so a layer has no attestation of its own and never will; under `Required` the verify resolved `NoAttestation × window_open == false` → terminal `Rejected{Unsigned}` — **before** the subject's signature cascade could clear the constituent. `cascade_provenance_clearance` refuses a rejected constituent ("terminal is terminal"), so a correctly-signed multi-layer image became permanently unpullable.

**Decision:** `Artifact::complete_provenance`'s `NoAttestation × Required` arm holds on `window_open || is_referenced_descendant`. A descendant's provenance authority **is its parent's signature** — delivered by the ADR 0039 cascade, not by an attestation of its own — so it must never be terminally rejected for lacking one. This is scoped exactly like `window_open`: **only** that arm consults the flag. A forged / untrusted / digest-mismatch signature on a descendant is position-independent (already wrong) and still rejects terminally, so the carve-out cannot launder a tampered layer.

**This strengthens fail-closed rather than relaxing it.** The held descendant stays `Quarantined` — not downloadable, 503 — until either the cascade clears it or an admin releases it under the ADR 0025 source-state rules. An unsigned parent under `Required` leaves its constituents held **forever**, which is the correct outcome and, unlike the terminal rejection it replaces, is recoverable: sign the parent, the S3 hook re-verifies the subject, the cascade clears the constituents. No release authority is added; `Pending` is the fail-closed reading at the release gate either way.

**"Held forever" is a statement about the provenance axis (amended 2026-11-09; issue #288 — *wording pending maintainer approval*).** "An unsigned parent under `Required` leaves its constituents held **forever**" says that nothing on the provenance axis ends the hold by itself, and that stays true: no deadline rejects the constituent, no timer releases it, and signing the parent still clears it through the cascade. It does not say the artifact is undeletable. A retention policy that explicitly names `quarantined` in its `heldStates` and bounds every successful branch of its predicate by time **in that state** may dispose of a constituent that has sat there for that span. The disposal is a separate, independently authorised decision recorded as its own event; it is not a provenance verdict, and it does not make the held artifact deliverable for even an instant.

The carve-out is automatic (derived from the reference graph), not an operator opt-in, so it adds no ADR 0016 cross-opt-in matrix row — it is recorded here as a prose interaction between two existing mechanisms.

### `register_by_hash` is gated for every caller, not only the ingest path (issue #107, amended 2026-08-09; human-approved via `workflow::ready`)

The quarantine gate was applied by the ingest path, while `register_by_hash`
— the path that registers a blob already present in CAS — reached the same
artifact table without it. Two callers exercised that gap: the OCI cross-repo
blob **mount**, and a **pull-dedup follower** registering the leader's fetched
bytes. Both produced a target-repository row that had never been held and
never been scanned, and served it.

**The gate belongs to the artifact row, not to the code path that created
it.** `register_by_hash` resolves the target repository's active policy and,
for a non-zero effective duration, commits the `None → Quarantined`
transition together with its scan and provenance enqueues in one transition —
the same shape the ingest path uses. A freshly mounted or follower-registered
blob is therefore held for the target repository's window and scanned before
it serves. `quarantineDuration: 0` remains the single honoured permissive
opt-out, exactly as on the ingest path.

**Source-status refusal is anti-enumeration-shaped.** When registration names
a source row, a source in a terminal state (`Rejected` / `ScanIndeterminate`)
is refused **as `NotFound`**, so a caller cannot distinguish "no such blob"
from "terminally blocked blob"; the OCI handler then falls through to a
regular upload per the spec, with no handler-level special case. A
`Quarantined` source stays mountable on purpose: the target copy is itself
quarantined and scanned under the rule above, so no unscanned bytes serve,
and refusing it would break legitimate mid-window mounts for no gain.

### The scan axis covers artifacts with a scannable surface (clarified 2026-09-18, no new authority)

Authority 1 ("a successful `ScanCompleted`") presumes there is something for a scanner to examine. Some artifacts carry **no package surface at all, by construction** — a manifest row that binds no runnable filesystem (an image index, an artifact or attestation manifest), a non-tar OCI blob such as the image config JSON. **Narrowed 2026-10-19 by [ADR 0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md):** an *image* manifest is no longer in this list — it binds the composed filesystem and therefore carries the only package surface that describes what an operator runs. No scanner can assign them a threat level, because there is nothing in them for an analyzer to claim. Treating the resulting absence of a verdict as the fail-closed absence this ADR holds on is a category error rather than caution: the hold has nothing to wait on, so it never lifts and a Trivy-policed OCI repository holds every image it ingests, forever.

**Clarification (no authority added, none changed):** the fail-closed rule governs an *expected* surface that could not be assessed. For an artifact with no surface, the recorded assessment is **"not applicable"** — a completed assessment with nothing to assess. It satisfies authority 1 exactly as a clean verdict does, and the **time gate alone** governs the release; the observation window is not shortened, skipped or otherwise weakened. The trail stays honest: `ScanCompleted.assessment` distinguishes `analysed` from `not_applicable`, so a reader can never mistake "nothing to assess" for "examined and clean", and the terminal-decision counter `hort_scan_terminal_total{result="not_applicable"}` keeps the two apart in monitoring.

The **code-level definition** of "nothing for this artifact to be held for" is `NotAnalysable::gates_release` (`crates/hort-domain/src/ports/scanner.rs`) answering `false`, and that is the single place the split is decided. `NotAnalysable::NotApplicable` answers so unconditionally — it is the absence of a surface. **Widened 2026-11-01 to conform to [ADR 0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md) D2, and made unconditional by that ADR's 2026-11-10 amendment — two siblings answer so conditionally on the row's composition *role*, and they are the only ones:** `UnsupportedContainer` (a container this adapter has no decoder for) and `NoAnalyzerMatched` (a materialised target no analyzer claimed) never hold an **OCI blob**, because an OCI blob is a composition constituent and neither statement is about the composition that runs — where an image binds the layer, that composition decodes it and owns its filesystem verdict (ADR 0064 D2); where nothing binds it, a package finding read out of it is a statement about a tree nothing runs (ADR 0064 D6). This is the same "this surface is assessed elsewhere" reasoning the rootfs-empty clarification below now rests on. Neither says anything about the layer's bytes, and D2 governs the **absence** of an assessment exactly as it governs a finding. The predicate therefore takes the row's **composition role** alongside the reason and nothing else, reducing to `!role.is_constituent()` for these two — the role being the answer of the row's own format's composite capability ([0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md)'s 2026-12-05 amendment), never a property of its kind: a row whose format has no composition has no constituents, so on it this arm always holds; **no eighth authority is added**, and the release predicate above is untouched. Its siblings `UnusableArchive` (an archive the adapter refused to unpack — a statement about the bytes) and `IncompleteComposition` (the composition's own assessment is absent, so there is nothing above the constituent to inherit the obligation) are an expected surface left unassessed and keep the fail-closed `scan_indeterminate` hold unchanged — a single one of them among the abstentions holds the artifact even when every other backend abstained as not-applicable. Advisory enrichment that produced a finding while every backend abstained also keeps the hold: something did have an opinion, so "nothing to assess" would be a false statement.

Consequence for future work: a new `NotAnalysable` variant has to state which side of `gates_release` it falls on (the match is exhaustive, so it cannot inherit an answer), and "not applicable" must never be widened into a way to *skip* a scan an operator asked for — `scan_backends: []` is the sanctioned waiver (authority 2) and stays the only one.

**Further clarification (same date, still no new authority; reason replaced 2026-10-19 by [ADR 0064](0064-a-filesystem-finding-is-about-the-composed-filesystem.md)): a `rootfs`-target scan that comes back empty is "not applicable", not unassessed.** The reason originally given here — that Trivy's `rootfs` target runs every OS-package, language and binary analyzer over the *whole* materialised tree, so an empty result is those analyzers agreeing the tree carries no package surface at all — is **false**, and was measured to be: the OS-package analyzer does not run over a tree that carries a package database but no OS marker; it is skipped for want of an identity, so an empty report is also what a package-bearing layer with no marker produces. The mapping stands for a different reason. Under ADR 0064 the OS-package surface of a layer is assessed by the **composition** that contains it, which is itself a required scan unit; a layer's empty `rootfs` report therefore means "this surface is assessed elsewhere", not "this surface does not exist", and holding the layer for it would hold an obligation that is already owned. Without the mapping a layer would reach no release authority of its own at all; **no eighth authority is added** by ADR 0064, and the release predicate above is untouched. A `fs`-target scan is the other shape: it targets one artifact whose analyzer either engages or does not, so an empty result there stays an *expected* surface left unassessed and keeps the fail-closed `NoAnalyzerMatched` hold.

### A sixth authority: `ScanRecorded` under `enforcement: record` (amended 2026-08-21)

`ScanPolicy` gained an `enforcement: reject | record` mode. Under `record`
the scan still runs, the findings and the `PolicyEvaluated(Fail)` verdict are
still persisted, and the artifact is **not** rejected — the operator has
declared that a scan verdict does not gate publication for that scope
("publish proceeds with findings; blocking at retrieval is the consuming
policy's job").

That declaration cannot be honoured without a release authority. Such an
artifact's own latest `ScanCompleted` carries `finding_count > 0`, so
authority 1 is by construction unavailable to it; with no authority the
artifact stays `Quarantined` and 503s forever — the operator's opt-in would
be inert (ADR 0015). The predicate therefore accepts a **sixth** authority:

6. `ScanRecorded` — the artifact was scanned, and its resolved `ScanPolicy`
   declares `enforcement: record`.

**Why a new variant rather than widening an existing one.** Both
alternatives were considered and are worse, for the same reason:

- *Widening `ScanSucceeded`* would make the "latest verdict, not mere
  presence" clause above (`finding_count == 0`) conditional on a policy
  field — softening a defence-in-depth hardening — and would stamp
  `authority = scan_succeeded` on a release of an artifact that did not
  pass, destroying the audit trail's ability to distinguish the two.
- *Reusing `ScanWaived`* would assert the operator declared the scope
  un-scanned, which is precisely what did **not** happen here: the scan ran
  and its evidence exists.

A distinct token keeps "released with recorded, over-threshold findings"
queryable, and leaves all five existing arms byte-identical. This is the
"adding any new release path means adding an authority to the enumerated
predicate, with its own guard" consequence below, applied as written.

**Its guard, and what it does not relax.** `ScanRecorded` is constructible
only by the application layer, from two verified facts: a `ScanCompleted`
exists on the artifact's own stream with **no later `ArtifactRejected`**, and
the resolved policy's `enforcement` is `record`. The `ScanCompleted`-must-
exist clause is load-bearing — it keeps the second impossible failure mode
from *Context* (a never-successfully-scanned artifact releasing on the timer
alone) true under `record` as well: the mode un-gates the *verdict*, never
the *observation*. It pairs only with `ReleaseReason::Timer` and carries the
**same** provenance AND-precondition as authorities 1 and 2, so a `Required`
-mode artifact with `Pending` clearance still does not release; the curation
conjunct and the observation window are likewise untouched. `record` un-gates
exactly one axis.

Per the bounded-await corollary below, the read-path candidacy gates were
re-validated against this authority: they consult `quarantine_status` and the
provenance clearance only, so a `record`-mode artifact is a wait candidate on
the same terms as a clean-scan one, and the inline fast-path release in
`record_scan_result` mints `ScanRecorded` (not `ScanSucceeded`) for it — the
same token the sweep's `resolve_release_authority` would mint for the same
artifact.

### A seventh authority: `ScanCleared` — findings are evidence, the verdict is the decision (issue #344, amended 2026-10-11)

The release authority was derived in two places from two different facts. The
scan-time fast path asked "did the policy block?" (`!violations.is_empty()`);
the release sweep asked "did the scanner find anything?"
(`finding_count == 0`), under a comment claiming it mirrored the resolver it
contradicted. Both were wrong, in opposite directions, and the same artifact
therefore released or hung forever depending on whether its scan completed
**after** or **inside** its observation window — a behaviour no decision ever
took, and the arithmetic of a divergence rather than a rule.

**The sentence above is where it began.** "`ScanCompleted(findings)`
immediately sets `rejected`" stopped being true when `enforcement: record`
shipped, and was never true for findings below the configured threshold; it
made the finding *count* the authority where the *policy* decides. It is
corrected in the Decision above by the same amendment that adds this authority.

The rule, as decided: an artifact whose latest scan carries findings
**exclusively below** the configured threshold is released when the observation
window ends, regardless of when that scan ran; the earliest release is the end
of the window and the latest is the arrival of a non-blocking verdict. Without
a scan result nothing releases (fail closed).

Three consequences. **The verdict is recorded**: every `record_scan_result`
appends a `PolicyEvaluated` — `Pass` or `Fail` — beside the `ScanCompleted`, so
the durable record answers "what was decided?" without re-running the
evaluator. **One predicate reads it**: both paths call `latest_scan_standing`,
which takes the first verdict after the latest `ScanCompleted` and keeps "no
observation" and "superseded by a later rejection" distinct from "holds", so
`enforcement: record` can never un-gate a missing observation or another axis's
rejection. **And the authority says what it checked**: `ScanCleared` exists
because widening `ScanSucceeded` would have produced correct releases with a
permanently false premise — that token asserts an empty finding list, and a
release log reading `authority = scan_succeeded` over an artifact with findings
is a record no operator can trust. It carries the same provenance
AND-precondition as the other three timer authorities: a recorded,
non-blocking scan verdict says nothing about provenance.

The precondition behind all three was **#264** (fixed in 0.14.0): the Trivy
adapter wrote every artifact as `<sha256>.bin`, Trivy matched no analyzer, and
the empty finding list was recorded as a clean scan — for 54 days and 26,267
scans. The authority rule was therefore never exercised against a non-empty
finding list before, which is why a divergence this old surfaced only now.

### One authority owns the manual release (issue #345, amended 2026-10-11)

The predicate carried **two** manual authorities, told apart by permission and by source state: `AdminOverride` (`Permission::Admin`, from `Quarantined` or `ScanIndeterminate`) and `CuratorWaiver`. Item 4 of the enumeration above read, until this amendment:

> 4. `CuratorWaiver` — curator waive (`Quarantined`-state only).

and the operator guide argued that bound as deliberate (`docs/architecture/how-to/curator-workflow.md`, before this amendment):

> *"The narrower source-state guard on waive is intentional. `ScanIndeterminate` means the scanner could not complete (a terminal scan failure, not a clean result); releasing such an artifact requires the broader deliberation that `admin_release` represents (the broader role, the emergency escalation context)."*

**The decision (maintainer, confirmed 2026-10-11):**

> **Admin serves technical and operative actions; the curator holds the domain's authority. A curator who may override known severe findings may also act when no finding exists yet.**

The bound did not protect the greater power; it split one power across two roles. The two paths differed in exactly three things — the permission, the source state, and the `released_by` discriminator. Effect, attribution, the ignored provenance parameter, the event type and the re-blockability were identical, and each had exactly one production caller. And the state the narrower path was kept away from is not the graver one: `ScanIndeterminate` means *no* verdict was reached, while a waivable `Quarantined` artifact may carry findings a policy weighed and permitted. An authority trusted to decide with a verdict in view is not the weaker one for the case where there is nothing to see. The split in *kind* this completes is already named in `docs/glossary.md` ("Curator (`Permission::Curate`)"): a verdict about an artifact is a curation decision; a structurally invalid state being withdrawn is not.

**The rule, as decided.** One authority — item 4 above — whose requirement depends on the **source state** rather than on a second permission tier:

- **Permission:** `Permission::Curate`, in every state the authority reaches. An admin caller satisfies the same gate (`CurateOrAdminPrincipal` admits either, and the RBAC evaluator short-circuits admin globally), so this **removes a route from the admin-only gate** — it adds nothing to it.
- **Source state:** `Quarantined`; `ScanIndeterminate`; and `Rejected` on the axes the next subsection enumerates. Never `None` and never `Released` — there is nothing there to release.
- **Record:** a justification is required (non-empty, ≤ 512 bytes) and the `ArtifactReleased` carries `released_by: Curator` plus the deciding curator's user id. Who decided, and why, stays answerable from the stream alone (ADR 0002).
- **A state the rule does not admit answers 409, never 500.** An operator can POST a release against an artifact in any state, so the refusal is a caller-reachable state precondition — `DomainError::InvalidState` (ADR 0025).

**What keeps automation out is a grant nobody makes, not a token-kind check.** The deployed curator identity is itself a PAT-only `kind: ServiceAccount` carrying a global `curate` grant (`deploy/ansible/files/gitops/auth/service-accounts/maintainer-curator.yaml`), and service accounts are strictly non-admin (ADR 0038) — so `TokenKind::ServiceAccount` has never meant "a pipeline", and a principal-shape gate on this route would lock out the very operator it was meant to protect. ADR 0055 governs the question and answers it by refusing the grant: *"Granting `curate` to the release identity. Would work, and hands CI standing authority over other people's artifacts to solve a problem about its own."* That refusal is the control. This amendment does not reopen it, and the curator surface keeps its deliberate non-features: **no rule-driven release and no self-service release.** A bulk waive is neither — it is an explicit, operator-written list of targets under one justification, bounded, applied all-or-nothing, with the same `CuratorWaiver` authority evaluated per artifact. What the refused grant keeps out is an identity that decides *which* artifacts to release; it was never about how many names one decision may carry.

#### The axis boundary for a `Rejected` artifact: as far as the curator's instrument reaches

`Rejected` is reached on four axes — scan (a fresh verdict, and the ADR 0041 retroactive tighten), curation (a curator's block, a retroactive rule), provenance (a positive disproof, ADR 0039's 2026-09-12 amendment) and corruption (the CAS integrity tombstone). The manual release overrides the first three and **never** the fourth. In the vocabulary the stream records (`RejectionReason`): `Scanner`, `ScanPolicyRetroactive`, `Curator { .. }`, `CurationRetroactive { .. }` and `Provenance` are overridable; `Corruption` is not. `Admin` keeps its place in the enum with no production minting path — admin does not make domain verdicts — so it needs no override arm.

The boundary is **what the curator's instrument can reach**, not a ranking of severities. The instrument is the comparison the curator's job is built on: this content hash against the publisher's own release page. That answers exactly the question a signature answers, so it reaches a **missing** signature and a **disproved** one alike. A third party who attaches a broken signature to a genuine artifact leaves the bytes genuine, and the comparison confirms it. An attacker who modified the artifact and signed it with their own key fails that same comparison, so the curator does not override. The instrument works in both directions, which is why the provenance axis resolves here rather than staying deferred.

It cannot reach bytes that disagree with the hash naming them. Whatever the publisher attests, the bytes hort holds are not those bytes: the comparison confirms nothing, and `VerifyingReader` fails the read regardless (ADR 0003's read-verification amendment). A corruption override would not be a risky decision but a meaningless one, so it stays refused — permanently, not pending a mechanism.

**The provenance position was argued the other way first and withdrawn on that reasoning** (maintainer, 2026-10-11), so a later reader sees a decision and not a silence. The withdrawn position was that a missing signature leaves the artifact insufficiently identified, so a curator can hold no information that permits an alternative decision. It does not survive the answer: the artifact *is* identified — by its content hash, and on a pull-through path by a verified upstream checksum (ADR 0006). What provenance adds is **attribution**, and the hash comparison above is precisely the information the premise said could not exist.

**ADR 0041's invariant #6(a) is untouched.** It bars a *scan re-judgement* from clearing a provenance rejection, and a curator's override is not a re-judgement of the evidence — which is why the override is a predicate of its own beside `is_scan_clearable` rather than a widening of it. A policy re-evaluation still must not clear a curator's block or a provenance disproof.

ADR 0025's observation that `rejected` exits only through finding-exclusion re-evaluation describes the predicate *before* this amendment; the 409 contract it records, and its example, are about the status code a state precondition answers and are unaffected either way.

#### What this amendment does not change

The narrow reading is the one that survives.

- **`Permission::Curate` stays strictly less than `Permission::Admin` for every other route.** The curate extractor's own contract refuses the inverse move — mounting an existing `/admin/...` route behind it would broaden the global admin gate to also accept curators (`crates/hort-http-core/src/authz/extractors.rs`). This amendment does the opposite: it takes one route *out* of the admin gate. No other admin surface moves, and the technical/operative ones (gitops status, effective config, the provenance-misrejection repair) stay admin-only.
- **Curation keeps re-blocking a manually released artifact.** The partition that shipped with the 2026-10-11 scan-verdict amendment above is `ReleaseOrigin::permits_scan_reblock` (`crates/hort-domain/src/entities/artifact.rs`), consulted in exactly one place: the `Released` source state of `Artifact::reject_from_scan`. So a **fresh scan verdict** cannot re-block an artifact whose latest `ArtifactReleased` carries `Admin` or `Curator`, and can re-block one released by `Timer` or `PolicyReEvaluation` — or one with no release event at all. The protection is scan-axis-wide, not axis-wide: a curator's block, a retroactive curation rule, a provenance disproof and the corruption tombstone all still reach a `Released` artifact, whatever released it. Widening *who* may release widens none of that, because the partition is keyed on `released_by`, which a curator release already set.
- **`ReleaseReason::Admin` stays in the vocabulary.** The stream is append-only (ADR 0002): the releases an admin granted are on it, they must still read back as manual human releases, and the re-block partition above must still honour them. What the implementing change retires is the *minting* path and the `(Admin, AdminOverride)` pairing row — never the ability to read the reason a past event carries.

**Decision recorded ahead of the code.** This section is the standing decision. The `(Admin, AdminOverride)` pairing row, the `ReleaseCuratorWaiver` source-state table (`crates/hort-domain/src/entities/quarantine_transitions.rs`), the `Rejected` override predicate beside `is_scan_clearable`, and the admin route and CLI command the decision removes all land with the implementing change under the same issue. Until they do, the code still carries two manual paths and the narrower curator bound; this section, not the code, is what the decision says. The amendment sections *above* keep their contemporaneous wording, as every earlier amendment to this ADR has — where one of them counts five authorities or names `AdminOverride`, it is reporting the predicate as it stood on its own date.

### The predicate is only as honest as the read behind it (amended 2026-11-18)

*Built under issue #324; the two deliberate consequences below were put to
the maintainer separately and confirmed on issue #329.*

Every authority above is a claim about the artifact's **whole** event stream:
`ScanSucceeded` and `ScanRecorded` are derived from the *latest*
`ScanCompleted` plus the absence of an `ArtifactRejected` *later than it*, and
the `Required`-mode provenance conjunct from the presence of a
`ProvenanceVerified` *anywhere* on the stream. A capped `ReadFrom::Start` read
answers those questions only while the stream fits inside the per-artifact
event cap (`hort_app::use_cases::STREAM_EVENT_CAP`, 1000) — past it, the
reverse scan finds the latest verdict *among the oldest 1000* and the
suffix check runs over events that are not the suffix. A stale clean scan then
reads as the current one and the rejection that superseded it is invisible:
the predicate returns `ScanSucceeded` for an artifact the scanner condemned.
No amount of headroom removes this; a larger cap only moves the point at
which it happens.

So the cap is enforced on both sides, and both halves are load-bearing:

- **Write side.** The cap is what makes the bounded read sufficient, so no
  *repeatable* writer may breach it. Every `ExpectedVersion::Exact` writer is
  bounded by `read_expected_version`'s refusal. `ExpectedVersion::Any` gets
  *no* version check from the adapter at all, so an `Any` writer to an
  artifact stream must carry its own refusal. The exemplar is the
  retention-expiry append (`RetentionUseCase::append_expired`): it runs once
  per policy per day against an artifact it has already expired, which makes
  it repeatable, and it refuses. The rule is deliberately not a list of
  writers, because a list rots with the next one: **every production append to
  an artifact stream either calls the one cap predicate in the function that
  appends, or declares at the site why it cannot accumulate.**
  `crates/hort-app/tests/capped_stream_writes.rs` is what holds it — its
  corpus is derived from `ArtifactLifecyclePort`'s own methods rather than
  enumerated, so a new writer is in scope by construction.

  The remaining `Any` appends on that category are **terminal and
  single-shot** — `ArtifactPurged` (`PurgeUseCase`), `ArtifactDeleted`
  (`PgArtifactRepository::delete`), the `ArtifactCorrupted` +
  `ArtifactRejected` tombstone pair (`CasScrubUseCase`) — each guarded from
  re-firing by a state transition or a conditional `UPDATE`. They are
  deliberately **not** given a cap refusal: they are the last events a stream
  ever takes, the destructive work they record has already happened, and
  refusing one would strand content rather than protect a later decision. The
  purge batch is one event per distinct referenced content hash, so it is the
  one batch whose size is not a small constant; an artifact whose reference
  count plus lifecycle length crosses the cap therefore ends with a stream
  that is *unsealable* (the terminal proof cannot read to its tail and reports
  a per-stream error). That is a retention-sweep noise cost on an already-dead
  artifact, not a gate decided from a truncated read — no reader consults an
  artifact's stream after its terminal event.
- **Read side.** Every consumer of an artifact stream's history reads through
  `hort_app::use_cases::read_artifact_stream`, which reads `cap + 1` events so
  that a read returning at most `cap` has provably reached the tail, and
  refuses one that has not. Refusing is fail-closed in the release direction —
  the candidate stays quarantined — and it is reported, not silent: the sweep
  logs the artifact at `error!` and skips it, so one unreadable stream cannot
  stall the release of every other candidate. The correct idiom predated this
  amendment — one site already read `cap + 1` and refused — and
  **convention alone did not hold it** — ten capped-read sites across seven
  files got it wrong, nine of them reading the cap's then-current value as a
  bare literal with no overflow detection, and six files each carrying their
  own copy of that number. Hence
  the structural guard `crates/hort-app/tests/capped_stream_reads.rs`: a
  bounded `read_stream` in production code is permitted in exactly one file.

**Consequence, recorded deliberately: an artifact at the cap is frozen.** It
accepts no further lifecycle event and no gate can be decided from its stream,
so it can neither release nor expire nor be purged. That is the correct
fail-closed outcome for a stream far longer than any legitimate lifecycle —
a verdict-less rescan does not spend the budget, so reaching the cap at all
means something repeatable was appending — and it is *not* currently surfaced as its own operator signal — the
`error!` line and the unexplained absence from every sweep's counters are all
an operator gets. Should that state ever be observed in the field, a dedicated
signal (a counter, or a `GET /admin/quarantine` field) is the follow-on; the
predicate itself needs no change.

### Read-path bounded-await pattern (issue #65, amended 2026-07-20)

The zero-window carve-out above still leaves a **read-side** race: a cold pull-through blob GET resolves the just-ingested, still-`Quarantined` artifact and would 503 before that artifact's own async scan lands the `ScanSucceeded` that (per the carve-out) releases it almost immediately once it runs — the gap is the scan's own turnaround (~1–5s observed), not an observation window. `hort-http-oci::blobs::maybe_bounded_await_release` closes this by polling the artifact for up to a tunable bound (`HORT_OCI_PULLTHROUGH_RELEASE_WAIT_SECS`, default 10s, `0` = off) before falling through to the existing `check_quarantine` 503 decision.

**This pattern never touches the release predicate and is recorded here as the invariant future read paths adopting it must preserve:** a bounded-await helper may only ever *re-read* `quarantine_status` in a loop and return whatever it observes — it must never call `Artifact::release` or synthesize a release authority itself. It can only ever turn a would-be 503 into a 200 that the artifact's own scan pipeline had already, independently, authorized through the existing five-authority predicate; it can never turn a would-be 503 into an incorrectly-served blob. If the scan never completes, rejects, or the bound elapses first, the artifact is returned unchanged and the caller's existing 503 / hidden-404 handling runs exactly as before.

**Candidacy signal correctness matters as much as the wait mechanism.** The helper must gate the wait on the *real* effective deadline (`quarantine_window_start` anchor + the artifact's actually-matched `ScanPolicy` duration) — never on `ArtifactUseCase::hydrate_quarantine_deadline`'s approximation (`quarantine_deadline = quarantine_window_start`, used only for the `check_quarantine` `Retry-After` computation), which reads as "elapsed" for essentially every `Quarantined` artifact almost immediately because `ArtifactUseCase` holds no policy-projection port to resolve a real duration. Using that signal for the wait-candidacy gate would silently defeat the "never await a genuine, not-yet-elapsed time-quarantine" requirement — a still-running multi-minute (or longer) hold would get bounded-waited on every GET instead of 503ing immediately. `QuarantineUseCase::is_window_elapsed` (new, issue #65) resolves the real matched-policy duration via the same `resolve_active_policy_for_repo` + `effective_quarantine_deadline` computation the `record_scan_result` inline fast-path and the `release_expired` sweep already use, and is the only sanctioned source for this gate.

**Footnote (2026-11-02) — the approximation the paragraph above argues against no longer exists; the decision is unchanged.** `ArtifactUseCase::hydrate_quarantine_deadline` no longer sets `quarantine_deadline = quarantine_window_start`: it holds a `ScanPolicy` projection port and resolves the real matched-policy duration through the same `resolve_active_policy_for_repo` helper and the same `DefaultPolicy::quarantine_duration_secs` fallback this section prescribes (`crates/hort-app/src/use_cases/artifact_use_case.rs`). So the two deadlines now agree arithmetically, and the paragraph's stated *reason* — "holds no policy-projection port to resolve a real duration" — is reporting the code as it stood on its own date, per this ADR's amendment convention.

**The sanctioned source for the wait-candidacy gate is still `QuarantineUseCase::is_window_elapsed`, and the reason is now authority rather than arithmetic.** The hydration is read-path only: it appends no event and is never consulted by the release predicate, existing so an adapter-free `hort-http-<format>` crate can emit an honest `Retry-After` without resolving a policy itself (ADR 0008). Sourcing a release-side gate from it would put a read-path convenience value on the fail-closed side of this ADR's line, which is the thing to keep out regardless of whether the two numbers happen to match. **Anyone deriving `Retry-After` semantics from the paragraph above should read the current hydration instead** — "deadline == window_start" would mean the deadline is always already past, and the clamp case reads wrong under that premise.

**Amended (issue #135): a provenance-blocked release is not a wait candidate.** The pattern's premise — "window elapsed ⇒ the only thing left is the artifact's own scan" — predates the provenance release authority (ADR 0039/0041). Under `provenance_mode: Required` with the artifact's clearance still `Pending`, release additionally requires an external signature plus verify/cascade, which cannot land inside the bound, and the inline fast-path release is suppressed for exactly this state — so the await was a guaranteed full-bound stall (measured: a constant 10s per cold blob GET) in front of the same 503. The candidacy gate therefore also consults `QuarantineUseCase::release_blocked_on_provenance`, which delegates to the SAME single-sourced clearance resolution (`release_clearance::resolve_provenance_clearance`) the fast-path suppression and the release sweep use — one authority, no drift; `Pending` ⇒ skip the wait entirely and fall through to the honest `503 + Retry-After` immediately. Both invariants above are untouched: the guard only *narrows* candidacy (it can never start a wait that today would not start, and it never synthesizes a release). A scan-pending artifact whose provenance is already `Cleared` — including a late-joining constituent self-cleared at ingest (ADR 0039 §12) — remains a wait candidate; that is the case the pattern exists for. Corollary for future read paths adopting the pattern: when a NEW release authority is added to the predicate above, every bounded-await candidacy gate must be re-validated against it — an await whose premise omits an authority degrades into a fixed-latency tax on exactly the requests that authority holds.

### A reached verdict supersedes an absent one: `scan_indeterminate` is a hold (issue #419, amended 2026-11-07)

The retry-exhaustion split above gave the `quarantined` branch self-healing
— re-scanned once the scanner recovers, *"self-healing without operator
intervention"* — and left the other branch terminal. That terminality was
carried, not decided: the branch reads *"exactly as before this amendment"*,
and the only place this ADR argues about `scan_indeterminate` concludes it
is **not** the graver state. This amendment extends the same property to it.

1. **A new scan verdict is admissible from `scan_indeterminate`.** A
   `ScanCompleted` whose policy verdict blocks condemns exactly as it does
   from `quarantined`. A `ScanCompleted` whose verdict does not block
   returns the artifact to **`quarantined`** — never directly to
   `released`. The release decision is then the ordinary one, under the
   live gate, with the authority enumeration above applying unchanged.
   This mirrors `RepairProvenanceMisrejection`, whose rule is that a
   repair returns the artifact to the hold and lets the sweep make the
   release decision.
2. **The stranded-rescan selector reaches it.** `scan_indeterminate` stops
   being excluded from `select_stranded`; `rejected` and deleted rows stay
   excluded. A state nothing re-picks is terminal in practice whatever the
   transition table says, so the two halves are one decision and not a
   follow-on.
3. **`rejected` is untouched.** A positive disproof is a statement about the
   artifact and stays terminal; an absent verdict is a statement about
   hort's own coverage and does not.

**Why this is still fail-closed.** The two impossible failure modes in
*Context* are unchanged. The artifact returns to a **hold**, never to
`released`: release still requires one of the enumerated authorities, and a
`ScanCompleted` on the stream is what authority 1 reads. No authority is
added and no release path changes *(the second half no longer holds — the 2026-12-09 amendment below gives the timer release a `scan_indeterminate` candidate in a scan-waived scope; point 1 still describes what an arriving verdict does)*. What changes is that the stricter of two
restrictive outcomes stops being the one an *absence* produces — ADR 0065
D2 and D4, both of which name this ADR as a source.

**A state entered only from `None` or `quarantined`**
(`FailScanIndeterminate`) never conceals an earlier rejection, so no later
verdict can silently undo one. That is the one argument terminality would
have had, and it does not apply.

**Scope.** Read visibility is a different axis and is untouched: ADR 0055's
write-authorized hold-read exemption still does not extend to
`scan_indeterminate`, and a held artifact stays unresolvable for every
caller including its publisher. ADR 0062's closure is unchanged — a
constituent that leaves the state simply becomes deliverable again.
Re-assessment stays bounded by the scan job's existing attempt budget and
backoff: a deterministic abstention answers the same way every time and must
not become a hot loop.

### A waived scope releases its undecided holds (issue #480, amended 2026-12-09 — *wording pending maintainer approval*)

The 2026-11-07 amendment made `scan_indeterminate` a hold whose exit is a
verdict, reached through the stranded rescan. A scope whose resolved
`ScanPolicy` declares `scan_backends: []` has no such exit by design: the
rescan's policy guard correctly refuses to ask a scanner about a scope the
operator declared unscanned, and the release sweep did not select the state
at all. Such an artifact had only the curator's manual release.

**Decision.** The release sweep's candidate selection admits a
`scan_indeterminate` artifact **in a scan-waived scope only** — the resolved
policy (repository-scoped non-archived, else Global non-archived, else
`DefaultPolicy`, which scans and is never a waiver) has an empty backend
list — once its window has elapsed. The `quarantined` arm of the selection
is unchanged in every respect. No transition-table row, no authority and no
predicate changes: `Release` from `ScanIndeterminate` already admits the
timer pairing with every scan-axis authority, an indeterminate-only stream
already folds to *unobserved* so the ladder already mints `ScanWaived` for
it, and `release_expired` already releases such an artifact when handed it.
The selection was the whole gap.

**Why the waiver scoping is load-bearing — correctness, not cost.** The fold
ignores `ScanIndeterminate`, so a stream of `ScanCompleted(0)`,
`PolicyEvaluated(Pass)`, `ScanIndeterminate` reads as clearing, and the
ladder would release such an artifact on `ScanSucceeded` under a *scanning*
policy too — on a verdict older than the abstention that caused the hold.
The same is true of a clearing stream under a waiver; the difference is the
next clause. A scanning scope still **owes** the artifact a verdict, so acting
on a superseded one pre-empts an answer that is coming. Under a waiver no
newer verdict is obtainable, and the ladder honours what is known in both
directions: a clearing verdict releases, a blocking verdict under `reject`
and a superseded scan are skipped.

**The deadline falls back to `created_at`, not to no wait.** A stored NULL
`quarantine_window_start` is not evidence that no window is owed:
`fail_scan_indeterminate` is valid from `None` and writes no anchor, so the
row can carry none while its own stream records a window. The selection tests
`COALESCE(quarantine_window_start, created_at)` against the resolved duration.
That is the anchor the domain derives for this population
(`derive_for_re_entry` seeds it from the artifact's creation, and every
further input only moves it earlier), so the fallback never releases sooner
than the derived anchor would; under a zero window it is no wait at all.

**Footnote (2026-12-11) — the fallback is not specific to this status, and
the write now persists the anchor; the decision is unchanged.** Two sentences
above reported the code as it stood on their own date, per this ADR's
amendment convention, and a later unit falsified both:

- The anchor a non-blocking verdict stamps when it returns a
  `scan_indeterminate` artifact to `Quarantined` (`supersede_absent_verdict`)
  **is** now persisted. The column-scoped verdict write fills an absent
  anchor — `quarantine_window_start = COALESCE(quarantine_window_start, $n)`,
  monotone, so it can replace nothing and the scoping the write exists for is
  untouched. A row written by this path therefore no longer stays NULL.
- Consequently the population that *is* NULL is historical: rows written
  before that fill, and rows the provenance-misrejection repair left with an
  event anchor and no row write. To give them an exit, the **`quarantined`**
  arm takes the same `COALESCE(quarantine_window_start, created_at)` deadline
  as the waived arm above. The fallback is now a property of the selection on
  both held statuses rather than a clause of the `scan_indeterminate` arm,
  and the conservativeness argument above carries over unchanged — it is the
  same expression over the same derivation.

The ordering key stays the **stored** anchor, so an anchor-less row sorts
last among never-attempted rows and then rotates on its `release_attempt_at`
stamp; the anti-starvation contract is unchanged.

**A declared departure.** Release selection was by computed deadline and
never by current policy. The `scan_indeterminate` arm reads policy; it is the
only place selection does, and the correctness argument above is what
licenses it.

**Accepted and not closed here.** Two shapes are selected and still obtain no
authority. (1) A blocking verdict in a waived scope: `ScanWaived` requires an
unobserved stream, so a `scan_indeterminate` artifact whose stream carries a
blocking `ScanCompleted` is skipped under `reject` (it releases on
`ScanRecorded` under `record`), as is one whose scan a later rejection
superseded. (2) A parent-gated blob under `Required` provenance:
`cascade_provenance_clearance` is forbidden from `ScanIndeterminate`, so such
a constituent is selected every rotation, counted `held_parent_gated`, and not
released. Neither is decidable from a column, so neither is closed by a
stream read in candidate selection.

**What this amendment makes stale.** The *Terminal states … remain never
selected* sentence in the issue #115 amendment; the *no release path changes*
half of the 2026-11-07 amendment's fail-closed paragraph (its point 1 — what an
arriving verdict does — is unchanged); and the first *Consequences* bullet's
*in both cases the timer cannot release it*. Each is annotated where it
stands.

### A re-judgement the timer completes: `(Timer, PolicyReEvaluation)` (issue #484, amended 2026-12-10 — *wording pending maintainer approval*)

ADR 0041's loosen direction returns a now-passing scan-rejected artifact to
`quarantined` rather than `released` when its observation window has not yet
elapsed — *"it removes the scan block, not the time hold"* (*Consequences*,
below). It left the release to this sweep, and the sweep could not make it.
The stream then reads `ScanCompleted`, `PolicyEvaluated(Fail)`,
`ArtifactRejected(Scanner)`, `ArtifactReEvaluated`, `ArtifactQuarantined`;
the standing fold read "a rejection later than the latest scan" as
*superseded*, which mints no authority under any policy shape, and nothing
recovered the artifact on its own — no scan is enqueued at re-quarantine,
and the loosen walk reads `rejected` rows only. It was held, forever, for a
verdict no one would ever re-derive.

**Decision.** The predicate accepts a **seventh** `(reason, authority)` pair
over the **same six** authorities: `(Timer, PolicyReEvaluation)`, carrying the
same provenance AND-precondition as every other timer row. No authority, no
event, no field and no migration is added: the licensing evidence is already
on the stream, and only its interpretation changes. The authority is the one
ADR 0041 already names for the un-reject direction (item 5 above). The timer
is candidacy; the re-judgement is the authority.

**When the application layer may construct it.** The premise the token
states is *a policy re-evaluation re-derived the verdict over the stored
findings of the artifact's latest scan, found it no longer holds the artifact,
and returned the artifact from a scan-axis rejection*. The fold checks the
part of it the stream can show — not `new_status`, and not that the
re-derived verdict no longer holds the artifact, which the event does not
carry: an `ArtifactReEvaluated` with a verdict-re-deriving trigger and
`previous_status = rejected` lies later on the stream than the latest
`ScanCompleted`, every condemnation in force when it was appended was
scan-clearable, and no `ArtifactRejected` is later than it. Concretely,
`latest_scan_standing` gains a fifth answer, *re-judged*, for an
`ArtifactReEvaluated` after the latest scan where:

1. its trigger re-derives a scan verdict
   (`ReEvaluationTrigger::re_derives_scan_verdict`, exhaustive and
   wildcard-free — the provenance-misrejection repair appends the identical
   event pair and judged nothing);
2. it returned the artifact from `rejected`; and
3. at least one condemnation is **in force**, and **every** condemnation in
   force is scan-clearable (`is_scan_clearable`). A condemnation is in force
   from the `ArtifactRejected` that recorded it until an event lifts it on its
   own axis, and a later `ScanCompleted` does not end it — a rescan of a
   rejected artifact withholds its `ArtifactRejected`, so a condemnation older
   than the latest scan can be the one in force. Two events lift: a curator's
   waive (`ArtifactReleased { released_by: Curator }`) lifts what
   `is_curator_overridable` lets it lift and nothing else, and an accepted
   re-judgement lifts what it reversed — decided on the set as it stood just
   before it, so a refused one lifts nothing. No other release origin, and no
   refused `ArtifactReEvaluated`, lifts anything.

The third leg confines the clearance to the scan axis **without trusting the
producer** of the event, and it is decided from the events rather than from
any producer's read of them. That distinction is load-bearing: a tighten pass
that pairs a stale row can re-hold an artifact a curator has already blocked,
appending a scan-axis `ArtifactRejected` on top of the block (issue #491), and
an in-window loosen that reverses *that* rejection has read only the most
recent one. The curator's block is still in force, so the re-judgement does
not count and the artifact is held. A curation, provenance, corruption or
admin condemnation **recorded as an `ArtifactRejected`** is never lifted by a
re-judgement, whatever an `ArtifactReEvaluated` claims and whatever was
appended after it. The pass consults the same fold before it re-judges at all:
its eligibility check (`CondemnationsInForce::check_re_judgement`, asked by the
application's derivation and again by `Artifact::re_evaluate`) admits a
re-judgement — to the hold or straight to a release — only over a set leg 3
would accept, so the pass's direct release arm cannot release over a
condemnation the fold holds in force, and a re-judgement the fold would not
count is never committed.

That is the whole of what the fold holds: it reads condemnations from
`ArtifactRejected` events and, on one axis only, from `ArtifactCorrupted`.
Every current producer of a transition into `rejected` appends an
`ArtifactRejected` — the corruption tombstone and a disproving provenance
verification included — so on a current stream the second source adds nothing:
the corruption axis is pushed once, whichever of the two events the fold reads
first. It exists for the tombstones written before the tombstone gained its
companion, which carry `ArtifactCorrupted` alone, and it is confined to
corruption because the two axes differ in what their event proves. Corruption
is a measured fact about the stored bytes — one production transition emits it,
and its terminal effect never depended on configuration — so the event alone
establishes that a terminal condemnation was taken. A legacy
`ProvenanceRejected` establishes no such thing: it can record an **unsigned**,
point-in-time finding whose terminal effect depended on the mode and window in
force when it was written, so reconstructing a condemnation from it could
condemn an artifact that was legitimately only held. (A **positive** disproof —
a signature present and wrong — is terminal on every shape, immediately, even
mid-window; ADR 0039 D1 is explicit that it is the unsigned finding that is
time-dependent. Every positive disproof the current producer writes carries its
`ArtifactRejected{Provenance}` companion in the same append.) So a provenance
condemnation never recorded as an `ArtifactRejected` stays invisible to the
fold: a legacy stream carrying a `ProvenanceRejected` with no companion
rejection, under a later scan-axis `ArtifactRejected`, holds only the scan-axis
one in force, and an in-window loosen reversing it answers *re-judged* over a
provenance disproof. Such a stream is outside what the fold can hold. A
`rejected` status with nothing on the rejection axis at all puts nothing in
force, so leg 3 fails and the artifact is held.

**The hold lasts until the block is lifted, not until the next scan
evidence.** Only the *re-judged* answer consults the condemnations in force:
*clears* and *holds* are read off the latest scan's own verdict, and a later
`ScanCompleted` replaces whatever the previous one established. So on the
stream issue #491 describes — a scan-axis rejection on top of a curator's
block, reversed by an in-window loosen — a later scan that appends new
evidence still moves the standing to *clears*, which mints a clearing
authority, or to *holds*, on which under `enforcement: record` the ladder
answers `ScanRecorded`. Neither releases the artifact. Every release decides
through the same fold as well (`CondemnationsInForce::check_release`, read by
`Artifact::release` from every source state): an unattended release — the
sweep's or the scan path's inline one, whatever authority the ladder answered
— is refused while anything is in force, and a curator's waive is refused
while anything it does not reach is. A held row with a condemnation in force
therefore stays held until a curator's waive lifts it, and for good where the
condemnation is one the waive does not reach. The sweep counts such a
candidate as `held_rejection_in_force` rather than as a scan or provenance
backlog, and logs each one at `info` with the exit it has. The producer
defect that writes that stream is tracked as #491; this hold no longer
depends on closing it.

The release ladder answers *re-judged* with `PolicyReEvaluation` under every
policy shape, ahead of the `enforcement: record` arm and the waiver. Two paths
ask it: the release sweep, and the scan path's inline fast path, which on an
unchanged verdict asks the same ladder of the prior stream's standing — so a
re-judged artifact whose window has elapsed by its next rescan is released
inline on the same pairing.

**Why not a clearing authority — two designs that looked right and were not.**
*Dropping the supersession* when the re-evaluation appears leaves the scan's
recorded verdict at `Fail`, which holds, so it mints nothing either. *Reading
the re-evaluation as a passing verdict* and minting `ScanCleared` is wrong on
three counts: the provenance-misrejection repair commits the same event pair
and consulted no policy; `ScanCleared` asserts a real non-blocking
`PolicyEvaluated` beside the latest scan, which this stream does not carry; and
the loosen also un-rejects when a policy moves `reject → record`, where the
re-derived verdict still **blocks** and is merely no longer enforced. Both
would also have released a curator-rejected artifact whose stream carried such
an event. `PolicyReEvaluation` claims no verdict value, which is why it is
honest in all three cases.

**What it does not relax.** A later `ArtifactRejected` on any axis still
supersedes, and a later `ScanCompleted` replaces the re-judgement with that
scan's own verdict. A never-scanned artifact cannot hold the token — a
re-judgement re-derives *a scan's* verdict, so with no `ScanCompleted` the
standing is *unobserved* (quarantine invariant 2). From `rejected` the
pairing stays refused by the existing source-state conjunct: an unattended
authority never overrides a recorded rejection, and `rejected`'s unattended
exit is still `re_evaluate`. The provenance AND-precondition holds a
`Required`-mode `Pending` candidate; the curation-rule conjunct was applied by
the re-evaluation that returned the artifact to the hold, and a retroactive
curation rule landing after it appends an `ArtifactRejected`, which
supersedes. A curator's manual block is not a curation rule — that conjunct
does not see it — and is held instead by the third leg above: it stays in
force until a curator's waive lifts it, and holds the artifact until the next
scan evidence, as bounded above.

**Reach from `scan_indeterminate`.** The 2026-12-09 amendment above admits a
`scan_indeterminate` candidate in a scan-waived scope, `Release` from that
state admits every timer pairing, and the fold ignores `ScanIndeterminate` —
so a re-judged artifact whose later rescan abstained releases on this pairing
in a waived scope and is not selected in a scanning one. That is exactly the
reach every clearing authority already has from that state, confined by the
same candidacy predicate: parity, not a new hazard.

**What this amendment makes stale.** The Decision's *"exactly six
authorities"* remains true — the count is of authorities, and none is added.
The *Enforced by* line counted pairs, and is corrected in place.

## Consequences

- A missing or failed scan **fails closed**: the artifact does not leak out when its timer expires. A never-scanned (`None`-status) or already-terminal artifact lands in `scan_indeterminate`; an artifact still `quarantined` when its scan exhausts retries stays `quarantined` and is auto-rescanned once the scanner recovers (issue #6, above) — in both cases the timer cannot release it **on the strength of the missing scan**. Where the resolved policy waives scanning, the timer releases a `scan_indeterminate` artifact on the `ScanWaived` authority (or on the standing verdict its stream already carries) once its window has elapsed — the 2026-12-09 amendment; the waiver is the authority there, not the timer.
- **A held artifact is not thereby undeletable** (2026-11-09; issue #288 — *wording pending maintainer approval*). `quarantined`, `rejected` and `scan_indeterminate` remain GC-protected by default and against every policy that does not say otherwise. A retention policy may opt a state in (`spec.heldStates`), and then only with a positive age bound on **every** successful branch of its predicate, re-anchored to the artifact's entry into that state; the purge checks the authority the resulting `ArtifactExpired` carries and never the artifact's bare status. Nothing here adds a release authority, shortens an observation window, or makes a held artifact deliverable: the only new outcome is disposal, which is what retention has always been for.
- Adding any new release path means adding an authority to the enumerated predicate, with its own guard — there is no "fall through to released".
- The `scan_backends: []` waiver is an explicit, audited authority, not an accidental gap.
- Re-evaluation after an exclusion does not skip the remaining observation window: it removes the scan block, not the time hold.

## Alternatives considered

- **Release on `quarantine_until` expiry alone.** Rejected: this is precisely the hole the fail-closed predicate exists to plug — an artifact that never passed a scan would auto-release on the timer.
- **Clean scan releases immediately.** Rejected: collapses the observation window the quarantine exists to provide. This general reversal stays rejected; do not conflate it with the *narrow* referenced-tree-descendant carve-out above (issue #46) — that carve-out applies only to `content_references` targets and does not touch the release predicate.
- **A boolean "releasable" flag set by various code paths.** Rejected: a single mutable flag with many writers is exactly the ambiguity the enumerated `(reason, authority)` predicate removes.

## References

- `crates/hort-domain/src/entities/artifact.rs` (`Artifact::release`) and `crates/hort-domain/src/ports/quarantine_release.rs` — the release predicate and `ScanIndeterminate` status.
- `crates/hort-domain/src/ports/scanner.rs` (`NotAnalysable::gates_release`), `crates/hort-domain/src/events/artifact_events.rs` (`ScanAssessment`) and `ScanOrchestrationUseCase::run_scan`'s abstention partition — the 2026-09-18 "scannable surface" clarification above.
- The architect skill → Quarantine Invariants; anti-pattern *scanner clean → immediate release*.
- `docs/architecture/how-to/curator-workflow.md` — the one manual release authority in practice (§1, §2.1, §4); `docs/architecture/how-to/quarantine-patch-release.md` — the patch-release playbook that exercises it; `docs/glossary.md` ("Curator (`Permission::Curate`)") — the admin/curator split in kind.
- `deploy/ansible/files/gitops/auth/service-accounts/maintainer-curator.yaml` and `docs/adr/0055-write-authorized-hold-read-generalised.md` (rejected alternative: *"Granting `curate` to the release identity"*), with `docs/adr/0038-admin-identity-model.md` — why the manual release carries no token-kind gate and what keeps automation out of it instead.
- `crates/hort-domain/src/entities/quarantine_transitions.rs` (`ReleaseCuratorWaiver` / `ReleaseGeneral` source-state rows), `crates/hort-domain/src/entities/artifact.rs` (`is_scan_clearable`, `ReleaseOrigin::permits_scan_reblock`) and `crates/hort-http-core/src/authz/extractors.rs` (`CurateOrAdminPrincipal`) — the sites the issue #345 one-authority amendment above governs.
- `docs/architecture/how-to/recover-stranded-artifacts.md`; `ScanOrchestrationUseCase::record_outcome` and `RescanCandidatesRepository::select_stranded` — the issue #6 exhaustion-split / stranded-scan recovery amended in above (commit `55a93e40`; ratified by decision issue #32, 2026-07-14).
- `crates/hort-http-oci/src/blobs.rs` (`maybe_bounded_await_release`) and `crates/hort-app/src/use_cases/quarantine_use_case.rs` (`QuarantineUseCase::is_window_elapsed`) — the issue #65 read-path bounded-await pattern amended in above.
- `crates/hort-domain/src/entities/quarantine_transitions.rs` (`QuarantineEvent::SupersedeAbsentVerdict`, and `RejectFromScan`'s `ScanIndeterminate` cell), `crates/hort-domain/src/entities/artifact.rs` (`Artifact::supersede_absent_verdict`), `crates/hort-app/src/use_cases/quarantine_use_case.rs` (`record_scan_result`'s non-rejecting branch) and `crates/hort-adapters-postgres/src/rescan_candidates.rs` (`select_stranded`) — the sites the issue #419 "a reached verdict supersedes an absent one" amendment above governs.
- `crates/hort-domain/src/retention/held_state_entry.rs` (`HeldState`, `resolve_held_state_entry`), `crates/hort-domain/src/retention/policy.rs` (`RetentionPolicy::held_states` and its paired age-bound invariant) and `crates/hort-domain/src/events/artifact_events.rs` (`ArtifactExpired::held_state_authority`) — the held-state retention exception amended in above (issue #288). ADR 0039 D4 carries the provenance-axis half.
- `crates/hort-app/src/use_cases/ingest_use_case.rs` (`IngestUseCase::ingest_inner`) — the referenced-tree-descendant zero-window anchor-backdating (issue #46, amended above); `docs/adr/0043-oci-image-index-support.md` — the `content_references` membership graph (`oci_index_member` / `oci_subject` / `oci_config` / `oci_layer`) the target-check reads.
