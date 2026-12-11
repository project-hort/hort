//! Shared readers for the questions an artifact's **already-read** event
//! stream answers about its scan history.
//!
//! Shared so every caller that re-derives a verdict — the policy-mutation
//! re-evaluation pass, the curator-invoked single-artifact endpoint, the
//! promotion gate — asks the same question of the same evidence and
//! cannot drift on how "the latest scan" is found.
//!
//! The surface is a [`ScanCompletedSnapshot`] carrying both the cached
//! aggregate AND the `findings_blob` hash so a caller can either run
//! aggregate-summary evaluation cheaply or hydrate the per-finding
//! `Vec<Finding>` from CAS and use exact CVE-ID matching — which is the
//! only mode in which an exclusion can match anything at all, because a
//! severity count carries no vulnerability id (see
//! `crates/hort-domain/src/policy/exclusion.rs`).
//!
//! [`last_findings`] answers in a [`FindingsEvidence`] rather than an
//! `Option`, because "this scan found nothing" and "this scan's findings
//! could not be read" are different facts and no caller can be correct
//! while they share one answer.
//!
//! Beside that, [`StreamEvidence`] is the one walk over the same
//! evidence that answers both questions a release decision asks of it —
//! "does the latest scan verdict block?" ([`StreamEvidence::standing`])
//! for both the `release_expired` sweep and the scan-time inline fast
//! path, and "which rejections are in force?"
//! ([`StreamEvidence::condemnations`]) for every decision that admits a
//! release or a scan re-judgement. It folds an event *iterator* one event
//! at a time, precisely so the fast path can observe the batch it is
//! about to append on top of the prior stream's walk, which is the same
//! evidence one commit later.
//!
//! **These readers take the stream, they do not read it.** The stream a
//! decision rests on arrives from
//! [`ArtifactAtVersion`](crate::use_cases::ArtifactAtVersion), paired in
//! one observation with the `ExpectedVersion` the committing append will
//! carry — see that type's contract for why a reader that fetched the
//! stream for itself would reopen the window the pairing closes. Pure
//! scans over that slice: no I/O apart from the CAS fetch in
//! [`last_findings`], no state mutation, no metric emission.

use std::sync::Arc;

use tokio::io::AsyncReadExt;
use uuid::Uuid;

use hort_domain::entities::artifact::ReleaseOrigin;
use hort_domain::entities::condemnations::CondemnationsInForce;
use hort_domain::events::{
    DomainEvent, PersistedEvent, PolicyResult, RejectionReason, SeveritySummary,
};
use hort_domain::ports::storage::StoragePort;
use hort_domain::types::{ContentHash, Finding};

/// Snapshot of the artifact's most recent `ScanCompleted` event,
/// surfaced by [`last_scan_completed`]. Carries both the cached
/// aggregate (`summary`) and the `findings_blob` hash so callers can
/// either run aggregate-summary evaluation cheaply or
/// hydrate per-finding detail from CAS for exact CVE-ID matching.
///
/// `findings_blob` is `None` iff the latest scan was clean (no
/// findings) — the `ScanCompleted` invariant
/// (`finding_count == 0 ⇔ findings_blob.is_none()`) carries through
/// here unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScanCompletedSnapshot {
    pub summary: SeveritySummary,
    /// The complete set's size, whatever the blob holds — the scan's own
    /// `finding_count`. Carried so the degraded arm can say how much of
    /// the evidence is behind it.
    pub finding_count: u32,
    pub findings_blob: Option<ContentHash>,
    /// The scan's own `findings_blob_retained`: `Some(n)` when the blob
    /// holds only the `n` most severe of `finding_count` findings.
    ///
    /// Read through
    /// [`findings_blob_is_complete`](hort_domain::events::ScanCompleted::findings_blob_is_complete)
    /// rather than by re-stating what `None` means here.
    pub findings_blob_retained: Option<u32>,
}

/// Scan `stream` in reverse and return the most recent
/// [`ScanCompleted`](hort_domain::events::ScanCompleted)
/// payload as a [`ScanCompletedSnapshot`].
///
/// `None` means the stream carries no `ScanCompleted` (never scanned).
/// Callers treat that as a clean baseline — see
/// [`crate::use_cases::promotion_use_case::PromotionUseCase::evaluate_and_promote`]
/// for the "missing scan summary == empty findings" rule and the
/// `Rejected`-re-evaluation callers for the "skip artifact" rule.
///
/// The reverse scan is only an answer about "the latest" if `stream` is
/// the whole stream, which is exactly what
/// [`ArtifactAtVersion::evidence`](crate::use_cases::ArtifactAtVersion::evidence)
/// guarantees and refuses to fake: over an oldest-prefix of a stream
/// that breached the event cap, the first `ScanCompleted` found walking
/// back is a *superseded* one, and the rejection that superseded it is
/// past the end of the slice.
pub(crate) fn last_scan_completed(stream: &[PersistedEvent]) -> Option<ScanCompletedSnapshot> {
    // Iterate in reverse — `ScanCompleted` is typically near the end
    // (post-quarantine, pre-rejection on the same stream).
    stream.iter().rev().find_map(|event| match &event.event {
        DomainEvent::ScanCompleted(scan) => Some(ScanCompletedSnapshot {
            summary: scan.severity_summary.clone(),
            finding_count: scan.finding_count,
            findings_blob: scan.findings_blob.clone(),
            findings_blob_retained: scan.findings_blob_retained,
        }),
        _ => None,
    })
}

/// Scan `stream` in reverse and return the most recent
/// `ArtifactRejected.rejected_by` reason, `None` if the artifact has
/// never been rejected.
///
/// **Display only — never an authority decision.** The latest reason is
/// one member of the set of rejections in force, and a decision that reads
/// it alone lets a waivable rejection that landed over an unwaivable one
/// stand in for both. Every decision that admits a release or a scan
/// re-judgement reads [`condemnations_in_force`] / [`StreamEvidence`]
/// instead. What this serves is the artifact detail's "rejected by" field,
/// which the projection row does not persist.
pub(crate) fn last_rejection_reason(stream: &[PersistedEvent]) -> Option<RejectionReason> {
    stream.iter().rev().find_map(|e| match &e.event {
        DomainEvent::ArtifactRejected(r) => Some(r.rejected_by.clone()),
        _ => None,
    })
}

/// Scan `stream` in reverse and classify **who** last released the
/// artifact — the verified fact
/// [`Artifact::reject_from_scan`](hort_domain::entities::artifact::Artifact::reject_from_scan)
/// takes as its precondition for re-blocking a `Released` artifact.
///
/// The reverse scan is what makes this an answer about the LATEST
/// release: an artifact the timer released, a curation rule re-blocked
/// and an admin then released again is protected by the admin's
/// decision, and a forward scan would have found the timer's.
///
/// No `ArtifactReleased` anywhere on the stream is
/// [`ReleaseOrigin::NeverReleased`] — the ordinary answer for every
/// artifact that has never been released, and (paired with a `Released`
/// status) the release-side mirror of D6's illegal state. See
/// [`ReleaseOrigin::permits_scan_reblock`] for which way that falls.
///
/// **Completeness is load-bearing**, exactly as in
/// [`last_scan_completed`]: over an oldest-prefix of a stream that
/// breached the event cap the latest release is not necessarily in
/// view, and an `Admin` release that scrolled out of the window would
/// read as the `Timer` release that preceded it. Callers pass evidence
/// from
/// [`ArtifactAtVersion::evidence`](crate::use_cases::ArtifactAtVersion::evidence),
/// which refuses an over-cap stream rather than answering from a
/// prefix.
pub(crate) fn latest_release_origin(stream: &[PersistedEvent]) -> ReleaseOrigin {
    stream
        .iter()
        .rev()
        .find_map(|e| match &e.event {
            DomainEvent::ArtifactReleased(r) => Some(ReleaseOrigin::Released(r.released_by)),
            _ => None,
        })
        .unwrap_or(ReleaseOrigin::NeverReleased)
}

/// What the artifact's **latest** scan observation says about releasing
/// it on the scan axis of the release gate (ADR 0007). Produced by
/// [`StreamEvidence::standing`].
///
/// Five answers rather than a boolean, because the release ladder has to
/// tell "the verdict blocked" apart from the two reasons there is no
/// verdict to read at all: quarantine invariant 2 (a
/// never-successfully-scanned artifact never releases on the timer
/// alone) and the rule that a scan-axis authority never lifts a
/// rejection from another axis are both distinctions a boolean loses.
/// The fifth, [`Self::ReJudged`], is the one answer that is not about
/// the scan's own verdict at all: a policy re-evaluation has re-derived
/// it since, and that re-judgement is what the gate acts on.
///
/// The clearing answer carries one bit beside it — whether the scan
/// found anything — because the release authority it justifies depends
/// on that and on nothing else; see [`Self::Clears`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanStanding {
    /// No `ScanCompleted` in the evidence at all: the artifact has never
    /// been scanned, so there is no verdict. Deliberately NOT
    /// [`Self::Holds`] — `enforcement: record` un-gates a blocking
    /// verdict and must never un-gate a missing observation.
    Unobserved,
    /// An `ArtifactRejected` sits LATER in the evidence than the latest
    /// `ScanCompleted`, and nothing has re-judged the artifact since that
    /// rejection. Whatever that scan decided has been superseded by a
    /// rejection — scanner, curator or provenance — and no scan-axis
    /// authority may lift it.
    Superseded,
    /// A policy re-evaluation re-judged the artifact's latest scan and
    /// returned the artifact from a scan-axis rejection. What the fold
    /// establishes from the evidence, and all it establishes: an
    /// `ArtifactReEvaluated` with a verdict-re-deriving trigger
    /// ([`ReEvaluationTrigger::re_derives_scan_verdict`](hort_domain::events::ReEvaluationTrigger::re_derives_scan_verdict))
    /// and `previous_status == Rejected` lies later in the evidence than
    /// the latest `ScanCompleted`; when it was appended at least one
    /// condemnation was in force and every condemnation in force was
    /// scan-clearable (see [`StreamEvidence::standing`] for when a
    /// condemnation is in force); and no `ArtifactRejected` is later
    /// than it. That the re-derived verdict no longer holds the artifact
    /// is the producer's statement — the event does not carry it, and
    /// the fold does not read `new_status`.
    ///
    /// The release authority this justifies is
    /// `ReleaseAuthorization::PolicyReEvaluation` — the authority ADR
    /// 0041 names for the un-reject direction, completed by a timer
    /// release once the window the re-evaluation deliberately left
    /// running has elapsed. It claims no verdict value, which is why it
    /// is honest here where neither clearing authority is: the re-derived
    /// verdict may still block and merely no longer be enforced (a
    /// `reject → record` loosen), and the fold does not read the latest
    /// scan's recorded verdict when it answers this — that verdict may
    /// be the `Fail` the rejection acted on, or the `Pass` of a clean
    /// rescan that withheld the transition because the artifact was
    /// already `Rejected`.
    ///
    /// Deliberately outside [`Self::observation_stands`]: the re-judged
    /// verdict is what the gate acts on here, not the observation, so
    /// `enforcement: record`'s arm has nothing to add to it.
    ReJudged,
    /// The scan ran, the verdict reached on it does NOT block, and
    /// nothing has rejected the artifact since.
    ///
    /// `findings_present` is the latest `ScanCompleted`'s
    /// `finding_count > 0` — the one extra fact the release gate needs
    /// AFTER it knows the artifact clears, because the two authorities
    /// a clearing standing justifies claim different things:
    /// `ScanSucceeded` asserts an empty finding list, `ScanCleared`
    /// asserts a verdict that permitted what the scan found. It rides
    /// the variant rather than being re-read from the stream so the
    /// token can never disagree with the standing it was resolved
    /// alongside. `false` here is also the only shape the legacy
    /// no-verdict satisfier below can produce, which is what makes
    /// `findings_present: true` provably a recorded `Pass`.
    Clears { findings_present: bool },
    /// The scan ran, nothing has rejected the artifact since, and the
    /// verdict either BLOCKS or cannot be read.
    ///
    /// The unreadable case is the pre-verdict-event population: a
    /// `ScanCompleted` carrying findings, written before the scan path
    /// appended its verdict unconditionally. That verdict is not
    /// recoverable from the stream — `finding_count` says how many
    /// findings there were, never whether they blocked — so the gate
    /// treats it as it treats any verdict it cannot read: one it must
    /// not act on. Such an artifact clears once it is rescanned, which
    /// the rescan sweep does on the policy's `rescan_interval_hours`.
    Holds,
}

impl ScanStanding {
    /// Did a scan run, with nothing rejecting the artifact since?
    ///
    /// The `enforcement: record` arm's question, and the reason this is
    /// an enum and not a boolean: that mode un-gates the *verdict*,
    /// never the *observation*, so it needs [`Self::Clears`] and
    /// [`Self::Holds`] folded together while keeping both apart from
    /// the two no-observation answers. It is the same computation read
    /// differently, not a second derivation.
    ///
    /// [`Self::ReJudged`] is not folded in: a re-judgement already
    /// yields its own authority ahead of the `record` arm, so the
    /// observation behind it is never what decides.
    ///
    /// The scan-axis release question — "does the latest verdict clear
    /// the artifact, and under which authority?" — is the OTHER
    /// projection of the same value, and it lives in
    /// `quarantine_use_case`'s `scan_axis_release_authority` (step 1,
    /// via `clearing_scan_authority`) rather than here, because its
    /// answer is a `ReleaseAuthorization`, not a fact about the stream.
    /// Both projections of this standing are read by that one ladder,
    /// which both release paths call — this method is its step 2.
    pub(crate) fn observation_stands(self) -> bool {
        matches!(self, ScanStanding::Clears { .. } | ScanStanding::Holds)
    }
}

/// Where the latest scan in `events` leaves the scan axis of the release
/// gate — [`StreamEvidence::standing`] over a fresh walk, for tests that
/// ask the standing of a hand-built stream. Production callers keep the
/// walk ([`StreamEvidence::fold`]), because the release they decide also
/// needs its rejections in force.
#[cfg(test)]
pub(crate) fn latest_scan_standing<'a>(
    events: impl IntoIterator<Item = &'a DomainEvent>,
) -> ScanStanding {
    StreamEvidence::fold(events).standing()
}

/// The rejections **in force** at the tail of `stream`, for a decision
/// that needs no scan standing beside them — the curator's waive, the
/// bulk waive's pre-flight and apply, a re-evaluation's eligibility.
///
/// The same walk the release gate's scan axis reads —
/// [`StreamEvidence::fold`] — read for its other half, so the condemnation a re-judgement is decided
/// on and the one a waive is decided on cannot come from two derivations
/// that disagree. `stream` must be the complete stream, from
/// [`ArtifactAtVersion::evidence`](crate::use_cases::ArtifactAtVersion::evidence):
/// over an oldest-prefix the condemnation that matters can sit past the
/// end of the slice.
pub(crate) fn condemnations_in_force(stream: &[PersistedEvent]) -> CondemnationsInForce {
    StreamEvidence::fold(stream.iter().map(|e| &e.event)).into_condemnations()
}

/// What has decided the artifact since the latest scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecidedSince {
    Nothing,
    Rejection,
    ReJudgement,
}

/// The latest `ScanCompleted` seen so far by the walk, and what has landed
/// since it.
#[derive(Debug, Clone)]
struct LatestScan {
    /// `ScanCompleted.finding_count == 0` — the legacy satisfier's only
    /// input.
    clean_count: bool,
    /// The verdict reached on this scan; `None` until one is seen.
    verdict: Option<PolicyResult>,
    /// The last decision about the artifact taken after this scan.
    decided_since: DecidedSince,
}

/// **The one walk over an artifact's stream** that both the scan axis of
/// the release gate and every decision on the rejection axis read — the
/// fold [`Self::standing`] documents, holding both of its results:
/// the latest scan's [`ScanStanding`] and the domain's
/// [`CondemnationsInForce`].
///
/// Resumable on purpose. The scan path pairs the complete prior stream,
/// folds it once, and then appends a batch; the inline release decision in
/// that batch needs the evidence *of the stream as it will stand after the
/// append*. A fold over the new batch alone would lose a condemnation older
/// than it — a corruption tombstone under a later rescan — and a second
/// fold over the whole stream is the second derivation this type exists to
/// prevent. So the caller keeps this value and [`Self::observe`]s the batch
/// on top of it, in order.
#[derive(Debug, Clone)]
pub(crate) struct StreamEvidence {
    latest: Option<LatestScan>,
    condemnations: CondemnationsInForce,
}

impl StreamEvidence {
    /// Fold `events`, in stream order.
    pub(crate) fn fold<'a>(events: impl IntoIterator<Item = &'a DomainEvent>) -> Self {
        let mut evidence = Self {
            latest: None,
            condemnations: CondemnationsInForce::from_events(std::iter::empty()),
        };
        for event in events {
            evidence.observe(event);
        }
        evidence
    }

    /// Apply one more event, in stream order.
    ///
    /// Every `ScanCompleted` discards whatever the previous one
    /// established, so what survives the walk describes the LATEST scan and
    /// only the events after it — which is what makes "no rejection later
    /// than the latest scan" fall out without a second pass over a suffix.
    /// The condemnations are the one fact the walk carries ACROSS scans: a
    /// rescan of a rejected artifact appends a `ScanCompleted` and
    /// withholds the `ArtifactRejected`, so a condemnation older than the
    /// latest scan can still be in force. Whether an `ArtifactReEvaluated`
    /// is an accepted re-judgement is the domain type's answer, decided on
    /// the condemnations in force as of just before it.
    pub(crate) fn observe(&mut self, event: &DomainEvent) {
        let re_judgement = self.condemnations.observe(event);
        match event {
            DomainEvent::ScanCompleted(sc) => {
                self.latest = Some(LatestScan {
                    clean_count: sc.finding_count == 0,
                    verdict: None,
                    decided_since: DecidedSince::Nothing,
                });
            }
            DomainEvent::PolicyEvaluated(p) => {
                if let Some(scan) = self.latest.as_mut() {
                    // First verdict after the scan wins — see the
                    // promotion-gate note on `Self::standing`.
                    if scan.verdict.is_none() {
                        scan.verdict = Some(p.result);
                    }
                }
            }
            DomainEvent::ArtifactRejected(_) => {
                if let Some(scan) = self.latest.as_mut() {
                    scan.decided_since = DecidedSince::Rejection;
                }
            }
            DomainEvent::ArtifactReEvaluated(_) if re_judgement => {
                if let Some(scan) = self.latest.as_mut() {
                    scan.decided_since = DecidedSince::ReJudgement;
                }
            }
            _ => {}
        }
    }

    /// The rejections in force at the tail of what has been observed.
    pub(crate) fn condemnations(&self) -> &CondemnationsInForce {
        &self.condemnations
    }

    /// The rejections in force, taking them out of the walk.
    pub(crate) fn into_condemnations(self) -> CondemnationsInForce {
        self.condemnations
    }

    /// Where the artifact's latest scan leaves the scan axis of the release
    /// gate — **the one definition of "does the latest scan verdict block?"**
    ///
    /// Read off the walk over the artifact's domain events in stream order.
    /// Both release paths ask it, which is the whole reason it exists:
    ///
    /// - the `release_expired` sweep walks the candidate's complete persisted
    ///   stream;
    /// - `record_scan_result` walks the complete prior stream it paired,
    ///   before appending anything, and the inline fast path observes the
    ///   batch it is about to append on top of that walk — so it asks the
    ///   stream as it will stand after the commit, which is what the sweep
    ///   would read one commit later.
    ///
    /// They used to derive the answer from two different facts — the sweep
    /// from `ScanCompleted.finding_count == 0` ("did the scanner find
    /// anything?"), the fast path from its own `violations` ("did the policy
    /// block?") — so one artifact released or stayed quarantined
    /// indefinitely depending on whether its scan finished after or inside
    /// its observation window. No document described that, because it was
    /// not a rule; it was the arithmetic of a divergence.
    ///
    /// **Completeness is load-bearing**, for the same reason it is in
    /// [`last_scan_completed`]: over an oldest-prefix of a stream that
    /// breached the event cap, "the latest `ScanCompleted`" is a superseded
    /// verdict and the `ArtifactRejected` that condemned the artifact sits
    /// past the end of the slice. Callers pass evidence from
    /// [`ArtifactAtVersion::evidence`](crate::use_cases::ArtifactAtVersion::evidence),
    /// which refuses to fake it.
    ///
    /// **Which `PolicyEvaluated` is the scan's verdict:** the FIRST one
    /// after the latest `ScanCompleted`. The scan path appends its verdict
    /// in the same atomic batch as the `ScanCompleted` it was reached on, so
    /// nothing can be interposed between the two; the promotion gate — the
    /// only other producer of `PolicyEvaluated` on an artifact stream — can
    /// only land in a later append. Taking the first one is therefore what
    /// keeps a promotion verdict from being read as a scan verdict, and
    /// position is the only thing that can: the event carries no
    /// decision-point discriminator, and a promotion `Warn` /
    /// `RequireApproval` is recorded as `Pass`.
    ///
    /// On a `ScanCompleted` that recorded no verdict of its own — the
    /// pre-verdict-event population — "the first one after it" can reach a
    /// promotion verdict instead, and that borrowing is sound rather than
    /// merely harmless: **a BLOCKING scan verdict has always written its
    /// `PolicyEvaluated(Fail)` beside its own `ScanCompleted`.** The
    /// rejecting path appended that `Fail` unconditionally (and still
    /// appends it when the artifact was already terminal and the
    /// `ArtifactRejected` is withheld), and `enforcement: record` appended
    /// the identical `Fail` for the verdict it declined to act on. Only the
    /// NON-blocking verdict went unrecorded. So a legacy `ScanCompleted`
    /// with no verdict adjacent to it cannot be a blocking one, and nothing
    /// a later append says about it can open a gate that the true verdict
    /// would have held shut.
    ///
    /// On a changed verdict the batch carries the newer `ScanCompleted`, which
    /// replaces whatever the prior stream's latest scan established, so an
    /// `ArtifactRejected` already on the stream is EARLIER than that scan —
    /// exactly the case the "later than" clause excludes — and a re-judgement
    /// earlier than it is one that scan has already replaced. On an unchanged
    /// verdict the batch carries no scan evidence and the prior standing,
    /// [`ScanStanding::ReJudged`] included, stands.
    ///
    /// # A re-judgement since the latest scan
    ///
    /// A policy loosen that lands while the observation window is still
    /// open returns a scan-rejected artifact to `Quarantined` and leaves the
    /// stream reading `ScanCompleted`, `PolicyEvaluated(Fail)`,
    /// `ArtifactRejected(Scanner)`, `ArtifactReEvaluated`,
    /// `ArtifactQuarantined`. Read for the scan alone that is a rejection
    /// later than the latest scan, and the artifact would be held for a
    /// verdict no one will ever re-derive. So the walk also keeps *the
    /// condemnations in force* ([`CondemnationsInForce`], the domain's
    /// evidence type, which owns what condemns and what lifts) and *what has
    /// decided since the latest scan*: nothing, a rejection, or a
    /// re-judgement. An `ArtifactReEvaluated` counts as a re-judgement only
    /// when all three hold:
    ///
    /// 1. its trigger re-derived a scan verdict — the
    ///    provenance-misrejection repair appends the identical event pair
    ///    and judged nothing;
    /// 2. it returned the artifact from `Rejected` — a tighten, or a
    ///    re-evaluation of an artifact already held, lifted nothing;
    /// 3. at least one condemnation is in force, and **every** condemnation
    ///    in force is scan-clearable
    ///    ([`is_scan_clearable`](hort_domain::entities::artifact::is_scan_clearable)) — so a
    ///    curation, provenance, corruption or admin condemnation recorded
    ///    as an `ArtifactRejected`, that nothing entitled to lift it has
    ///    lifted, is never cleared by a re-judgement, **whatever the
    ///    producer of the event believed and whichever `ArtifactRejected`
    ///    it read**. A producer that paired a stale row can append a
    ///    scan-axis rejection on top of a curator's block and then reverse
    ///    that one; the curator's block is still in force, and leg 3 is
    ///    decided from the events, not from the producer's read of them.
    ///
    /// Condemnations are read from `ArtifactRejected` events and, on the
    /// corruption axis, from `ArtifactCorrupted` too: a legacy tombstone
    /// that carries the axis event alone holds corruption in force, so a
    /// re-judgement over it — under a later scan-axis rejection included —
    /// is refused, and this answers `Superseded` where a fold blind to the
    /// event answered `ReJudged`. (The `ArtifactCorrupted` itself does not
    /// set "a rejection since"; release stays fail-closed either way.)
    /// Corruption is a measured fact about the bytes with one production
    /// transition emitter. The provenance axis is not reconstructed: a
    /// legacy `ProvenanceRejected` can record an unsigned, point-in-time
    /// finding whose terminal effect depended on the historical mode and
    /// window, so a legacy stream carrying one with no companion
    /// `ArtifactRejected`, under a later scan-axis rejection, has only the
    /// scan-axis one in force, and a re-judgement reversing it is accepted.
    /// Such a stream is outside what this fold holds. With nothing on the
    /// rejection axis at all, nothing is in force and leg 3 fails.
    ///
    /// Only the `ReJudged` answer consults the condemnations in force. The
    /// verdict-based answers are read off the latest scan alone, so a later
    /// `ScanCompleted` carrying new evidence answers `Clears` or `Holds`
    /// whatever is still in force: the hold leg 3 adds lasts until the next
    /// scan evidence on the stream, not until the block is lifted. **That is
    /// why this standing is not the guard against releasing over a
    /// condemnation** — the release itself is: `Artifact::release` takes the
    /// rejections in force ([`StreamEvidence::condemnations`]) as a mandatory
    /// parameter and refuses every release they do not admit, from every
    /// source state.
    ///
    /// Any other `ArtifactReEvaluated` has no effect. Leg 3 is decided on
    /// the condemnations in force as of just before the event; only an
    /// accepted re-judgement then lifts them, so a refused one leaves them
    /// standing and two consecutive re-judgements each answer for the
    /// episode they close.
    ///
    /// The answer resolves in this order: no `ScanCompleted` ⇒ `Unobserved`;
    /// a rejection since ⇒ `Superseded`; a re-judgement since ⇒ `ReJudged`;
    /// otherwise the verdict-based answers. A later `ArtifactRejected`
    /// therefore still supersedes a re-judgement, a later `ScanCompleted`
    /// replaces it with that scan's own verdict, and a re-judgement since
    /// the latest scan is answered as `ReJudged` whatever that scan's
    /// verdict was — the fold reads no verdict when it answers it.
    pub(crate) fn standing(&self) -> ScanStanding {
        match &self.latest {
            None => ScanStanding::Unobserved,
            Some(LatestScan {
                decided_since: DecidedSince::Rejection,
                ..
            }) => ScanStanding::Superseded,
            Some(LatestScan {
                decided_since: DecidedSince::ReJudgement,
                ..
            }) => ScanStanding::ReJudged,
            Some(LatestScan {
                verdict: Some(PolicyResult::Pass),
                clean_count,
                ..
            }) => ScanStanding::Clears {
                findings_present: !clean_count,
            },
            Some(LatestScan {
                verdict: Some(PolicyResult::Fail),
                ..
            }) => ScanStanding::Holds,
            // SECOND SATISFIER — for the pre-verdict-event population ONLY.
            // A `ScanCompleted` with no verdict beside it was written before
            // the scan path appended one unconditionally. A zero finding
            // count is then the only evidence left that nothing blocked, and
            // it is sufficient evidence: no threshold in any policy blocks on
            // an empty finding list. There is no backfill and none is needed
            // — the leg retires itself as those artifacts are rescanned.
            //
            // Checked AFTER the verdict, deliberately, so a recorded verdict
            // always beats the count. That ordering is what keeps a
            // zero-finding `Fail` — a license rule can produce one — from
            // reading as a pass, which is how the count alone would have
            // read it.
            //
            // `findings_present: false` is not a choice here — this leg
            // fires only on a zero finding count, so the clearing authority
            // it justifies is the finding-free one by construction.
            Some(LatestScan {
                clean_count: true, ..
            }) => ScanStanding::Clears {
                findings_present: false,
            },
            Some(_) => ScanStanding::Holds,
        }
    }
}

/// What the artifact's latest scan can tell a verdict about its
/// **per-finding** evidence — surfaced by [`last_findings`].
///
/// Four variants rather than an `Option`, because the absence of a
/// usable finding list has three meanings a caller must not merge:
///
/// * [`Absent`](Self::Absent) — there are no findings. Either the stream
///   carries no `ScanCompleted` at all, or the latest one recorded no
///   `findings_blob`, which by that event's own invariant
///   (`findings_blob.is_some() == (finding_count > 0)`) means the scan
///   found nothing.
/// * [`Unreadable`](Self::Unreadable) — there ARE findings and this
///   process could not read them: the recorded `findings_blob` is absent
///   from CAS, could not be streamed, or did not deserialise.
/// * [`Truncated`](Self::Truncated) — the blob is readable and is not
///   the whole finding set: the scan found more findings than the 8 MiB
///   blob cap fits, so what was stored is the most severe of them
///   (`ScanCompleted::findings_blob_retained`).
///
/// **An unreadable blob is not an empty finding set**, and an `Option`
/// said it was. Both callers evaluate the artifact against a policy, so
/// a caller handed `None` for all four reasons either treats a corrupt
/// blob as a clean scan (fail-open) or treats an unscanned artifact as a
/// violating one (fail-closed, but wrong, and it re-holds every artifact
/// that has never been scanned). Neither reading can be right while the
/// two facts share a representation.
///
/// **A truncated blob is not a complete one**, for the same shape of
/// reason one step further in. Both callers *re-decide* a verdict from
/// `Resolved` findings, and the thing they decide that counts cannot —
/// whether an operator's exclusion list clears every finding — is
/// exactly what a subset answers wrongly: ten thousand criticals, the
/// retained prefix all excluded by a newly-added exclusion, and a
/// dropped critical with a CVE nothing in the blob mentions still
/// violating. The artifact releases. So a short blob is a separate
/// state, the compiler reaches every consumer through it, and the
/// findings themselves do not ride it — a caller that cannot reach them
/// cannot decide over a subset by accident.
///
/// `Unreadable` and `Truncated` both carry the aggregate the same
/// `ScanCompleted` recorded, so the caller has evidence to decide on
/// rather than nothing: the counts say how many findings sat in each
/// severity tier, which is exactly what a threshold walk needs
/// ([`hort_domain::policy::evaluate_scan_summary`]), and they are of the
/// **complete** set in both cases. The summary rides the variants
/// because it is only meaningful alongside them — a caller cannot read
/// the summary of a scan whose blob it could read whole and get the
/// narrowing right, and cannot be handed one for a scan that recorded no
/// findings and tell it apart from zeros.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FindingsEvidence {
    /// The latest scan's `findings_blob` resolved and deserialised, and
    /// holds every finding the scan recorded.
    Resolved(Vec<Finding>),
    /// There are no findings to read — no `ScanCompleted` on the stream,
    /// or a scan that recorded no blob because it found nothing.
    Absent,
    /// The latest scan recorded findings whose blob this process could
    /// not read. `summary` is that scan's own `severity_summary`.
    Unreadable { summary: SeveritySummary },
    /// The latest scan recorded more findings than its blob holds, so no
    /// CVE-level question can be answered from it. `summary` is that
    /// scan's own `severity_summary`, of the complete set.
    Truncated { summary: SeveritySummary },
}

/// Resolve the stream's most recent `ScanCompleted.findings_blob` to the
/// underlying `Vec<Finding>` via [`StoragePort::get`] and JSON decode.
/// The re-evaluation callers use this to enable exact CVE-ID matching via
/// [`hort_domain::policy::exclusion::filter_excluded_findings`].
///
/// The return type separates "no findings" from "findings this process
/// could not read" and from "findings whose blob is not all of them" —
/// see [`FindingsEvidence`] for why a caller cannot be correct while
/// those share one answer.
///
/// The degraded modes log a `tracing::warn!` so operators can correlate
/// a counts-only verdict with its cause — CAS rot for the unreadable
/// ones, a finding set past the blob cap for the truncated one.
/// Degrading rather than erroring is still the right trade — skipping
/// the artifact entirely leaves it in whatever state it was in with
/// nothing recorded about why — but the caller now knows the verdict it
/// is about to compute rests on counts alone.
///
/// A truncated blob is answered **without fetching it**: the decision is
/// a property of the record (`findings_blob_retained`), not of the read,
/// so the fetch could only produce findings no caller may decide over —
/// up to 8 MiB of them, on every artifact of a re-evaluation pass.
pub(crate) async fn last_findings(
    stream: &[PersistedEvent],
    storage: &Arc<dyn StoragePort>,
    artifact_id: Uuid,
) -> FindingsEvidence {
    let Some(snapshot) = last_scan_completed(stream) else {
        return FindingsEvidence::Absent;
    };
    let Some(blob_hash) = snapshot.findings_blob else {
        return FindingsEvidence::Absent;
    };
    let unreadable = || FindingsEvidence::Unreadable {
        summary: snapshot.summary.clone(),
    };
    if let Some(retained) = snapshot.findings_blob_retained {
        tracing::warn!(
            artifact_id = %artifact_id,
            findings_blob = %blob_hash,
            retained,
            finding_count = snapshot.finding_count,
            "findings_blob holds only the most severe of this scan's findings; the verdict \
             falls back to the recorded severity counts",
        );
        return FindingsEvidence::Truncated {
            summary: snapshot.summary.clone(),
        };
    }

    let mut reader = match storage.get(&blob_hash).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact_id,
                findings_blob = %blob_hash,
                error = %e,
                "findings_blob absent from CAS; the verdict falls back to the \
                 recorded severity counts",
            );
            return unreadable();
        }
    };

    let mut buf = Vec::new();
    if let Err(e) = reader.read_to_end(&mut buf).await {
        tracing::warn!(
            artifact_id = %artifact_id,
            findings_blob = %blob_hash,
            error = %e,
            "findings_blob read failed; the verdict falls back to the recorded \
             severity counts",
        );
        return unreadable();
    }

    match serde_json::from_slice::<Vec<Finding>>(&buf) {
        Ok(findings) => FindingsEvidence::Resolved(findings),
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact_id,
                findings_blob = %blob_hash,
                error = %e,
                "findings_blob malformed; the verdict falls back to the recorded \
                 severity counts",
            );
            unreadable()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use hort_domain::entities::artifact::{
        is_curator_overridable, is_scan_clearable, QuarantineStatus,
    };
    use hort_domain::entities::scan_policy::SeverityThreshold;
    use hort_domain::events::{
        Actor, ApprovalDecided, ApprovalDecision, ArtifactQuarantined, ArtifactRejected,
        ArtifactReleased, DomainEvent, PersistedEvent, ReEvaluationTrigger, RejectionReason,
        ReleaseReason, ScanAssessment, ScanCompleted, SeveritySummary, StreamId,
    };
    use hort_domain::ports::storage::StoragePort;
    use hort_domain::types::{ComponentRelation, ContentHash, Finding};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    /// Non-clean `ScanCompleted` carries a `ContentHash`
    /// referencing the per-finding blob in CAS. The placeholder used
    /// here (SHA-256 of empty input) is sufficient — these tests never
    /// dereference the hash.
    fn placeholder_findings_blob() -> ContentHash {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .parse()
            .expect("static valid SHA-256 hex")
    }

    use super::*;
    use crate::use_cases::test_support::*;

    fn persisted(stream_id: &StreamId, position: u64, event: DomainEvent) -> PersistedEvent {
        PersistedEvent {
            event_id: Uuid::new_v4(),
            stream_id: stream_id.clone(),
            stream_position: position,
            global_position: position + 1,
            event,
            correlation_id: Uuid::new_v4(),
            causation_id: None,
            actor: Actor::Api(api_actor()),
            event_version: 1,
            stored_at: Utc::now(),
        }
    }

    fn finding(vuln: &str, sev: SeverityThreshold) -> Finding {
        Finding {
            purl: "pkg:npm/lodash@4.17.20".into(),
            vulnerability_id: vuln.into(),
            severity: sev,
            cvss_score: None,
            title: "test finding".into(),
            fixed_versions: vec![],
            source_scanner: "osv".into(),
            references: vec![],
            aliases: vec![],
            informational_class: None,
            severity_basis: hort_domain::types::SeverityBasis::Assessed,
            component_relation: ComponentRelation::NotEstablished,
            statement: hort_domain::types::FindingStatement::Unstated,
            advisory_published_at: None,
        }
    }

    #[test]
    fn returns_none_when_stream_empty() {
        assert!(last_scan_completed(&[]).is_none());
    }

    #[test]
    fn returns_none_when_stream_has_no_scan_completed() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: Utc::now(),
            }),
        )];

        assert!(last_scan_completed(&stream).is_none());
    }

    // ---- latest_scan_standing ---------------------------------------------
    //
    // The one definition of "does the latest scan verdict block?", read by
    // both release paths. The cases below are the whole decision table: the
    // two verdict answers, the two no-verdict-to-read answers, the
    // positional rule that tells a scan verdict from a promotion one, and
    // the legacy satisfier that keeps pre-verdict-event clean scans
    // releasing.

    /// A `ScanCompleted` at `position` carrying `severity`. The
    /// per-tier counts are the input and `finding_count` is their sum,
    /// which is what [`ScanCompleted::validate`] requires.
    ///
    /// The tier is stated at the call site because the cases below turn
    /// on it: a scan with `High` findings and a `PolicyEvaluated(Pass)`
    /// beside it is the production shape this function has to answer
    /// `Clears { findings_present: true }` for, and a fixture that put
    /// every finding in `critical` described a stream no producer can
    /// append under a `Critical` threshold — it merely happened not to
    /// change the answer, because this function reads the count and the
    /// verdict rather than the summary.
    fn scan_completed(
        artifact_id: Uuid,
        position: u64,
        severity: SeveritySummary,
    ) -> PersistedEvent {
        let stream_id = StreamId::artifact(artifact_id);
        let finding_count = severity.critical
            + severity.high
            + severity.medium
            + severity.low
            + severity.negligible;
        persisted(
            &stream_id,
            position,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "trivy".into(),
                finding_count,
                severity_summary: severity,
                findings_blob: if finding_count > 0 {
                    Some(placeholder_findings_blob())
                } else {
                    None
                },
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )
    }

    fn standing_of(stream: &[PersistedEvent]) -> ScanStanding {
        latest_scan_standing(stream.iter().map(|e| &e.event))
    }

    #[test]
    fn unobserved_when_nothing_was_scanned() {
        assert_eq!(standing_of(&[]), ScanStanding::Unobserved);

        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: Utc::now(),
            }),
        )];
        assert_eq!(standing_of(&stream), ScanStanding::Unobserved);
    }

    /// A `PolicyEvaluated(Pass)` with no `ScanCompleted` anywhere is NOT a
    /// release authority. The promotion gate writes exactly this event to
    /// the artifact's own stream, and it says nothing about whether the
    /// artifact was ever scanned — the whole point of the `Unobserved`
    /// answer being distinct from `Clears`.
    #[test]
    fn a_verdict_without_a_scan_is_not_an_observation() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![persisted_policy_evaluated(
            artifact_id,
            PolicyResult::Pass,
            0,
        )];
        assert_eq!(standing_of(&stream), ScanStanding::Unobserved);
    }

    #[test]
    fn clears_on_a_passing_verdict_beside_the_scan() {
        let artifact_id = Uuid::new_v4();
        // Findings present — none of them blocked. This is the shape the
        // sweep used to refuse because it read the count, not the verdict.
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(13, SeverityThreshold::High),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 1),
        ];
        assert_eq!(
            standing_of(&stream),
            ScanStanding::Clears {
                findings_present: true
            }
        );
    }

    #[test]
    fn holds_on_a_blocking_verdict() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(13, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::Holds);
    }

    #[test]
    fn superseded_by_a_rejection_after_the_latest_scan() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(artifact_id, 0, no_findings()),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 1),
            persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 2),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::Superseded);
    }

    /// A rejection EARLIER than the latest scan is not a supersession: the
    /// later scan is the current observation and a clean rescan is how a
    /// rejected artifact gets its verdict re-derived.
    #[test]
    fn a_rejection_before_the_latest_scan_does_not_supersede_it() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(3, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 2),
            scan_completed(artifact_id, 3, no_findings()),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 4),
        ];
        assert_eq!(
            standing_of(&stream),
            ScanStanding::Clears {
                findings_present: false
            }
        );
    }

    /// The scan's verdict is the FIRST `PolicyEvaluated` after its
    /// `ScanCompleted`, never a later one. A promotion decision — the only
    /// other producer of this event on an artifact stream, and one that
    /// records `Warn` / `RequireApproval` as `Pass` — must not be able to
    /// overwrite a blocking scan verdict.
    #[test]
    fn the_first_verdict_after_the_scan_wins() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(3, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 2),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::Holds);
    }

    /// The legacy satisfier: a `ScanCompleted` written before the scan
    /// path appended its verdict unconditionally. A zero finding count is
    /// the only evidence left that nothing blocked, and it is enough.
    #[test]
    fn a_legacy_clean_scan_with_no_recorded_verdict_clears() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![scan_completed(artifact_id, 0, no_findings())];
        assert_eq!(
            standing_of(&stream),
            ScanStanding::Clears {
                findings_present: false
            }
        );
    }

    /// The other half of the legacy population: findings and no verdict.
    /// The count cannot say whether they blocked, so the gate holds the
    /// artifact until a rescan records one.
    ///
    /// The findings are deliberately in the `High` tier — under the
    /// `Critical` threshold a verdict would have permitted them. That
    /// is the cost of having no backfill, stated as evidence rather
    /// than as prose: this artifact is held not because anything
    /// decided against it, but because the one fact left on its stream
    /// cannot say either way.
    #[test]
    fn a_legacy_dirty_scan_with_no_recorded_verdict_holds() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![scan_completed(
            artifact_id,
            0,
            findings_in_tier(3, SeverityThreshold::High),
        )];
        assert_eq!(standing_of(&stream), ScanStanding::Holds);
    }

    /// A legacy scan that recorded no verdict of its own borrows the
    /// next `PolicyEvaluated` on the stream — which can be a promotion
    /// decision. Pinned because it is the one place the
    /// first-verdict-after rule is approximate, and because what makes
    /// it sound is a property of the WRITERS rather than of this
    /// function: a blocking scan verdict has always written its `Fail`
    /// beside its own `ScanCompleted`, on both the rejecting and the
    /// `record` path, so a legacy scan with no adjacent verdict was
    /// provably non-blocking and the borrowed `Pass` agrees with the
    /// verdict it stands in for. Should a future writer start emitting a
    /// `ScanCompleted` whose blocking verdict is NOT beside it, this
    /// test is the one that has to be revisited.
    #[test]
    fn a_later_verdict_fills_in_for_a_legacy_scan_that_recorded_none() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(artifact_id, 0, findings_in_tier(3, SeverityThreshold::High)),
            // A promotion decision, several appends later.
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 7),
        ];
        assert_eq!(
            standing_of(&stream),
            ScanStanding::Clears {
                findings_present: true
            }
        );
    }

    /// A recorded verdict beats the count, both directions. The blocking
    /// direction is the one that matters: a license rule can fail with an
    /// empty finding list, and reading the count first would have called
    /// that a pass.
    #[test]
    fn a_recorded_verdict_beats_the_finding_count() {
        let artifact_id = Uuid::new_v4();
        let blocking_but_countless = vec![
            scan_completed(artifact_id, 0, no_findings()),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
        ];
        assert_eq!(standing_of(&blocking_but_countless), ScanStanding::Holds);

        let passing_with_findings = vec![
            scan_completed(artifact_id, 0, findings_in_tier(7, SeverityThreshold::High)),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 1),
        ];
        assert_eq!(
            standing_of(&passing_with_findings),
            ScanStanding::Clears {
                findings_present: true
            }
        );
    }

    // ---- a re-judgement since the latest scan -------------------------------
    //
    // The stream a policy loosen leaves when it lands inside the
    // observation window: the scan, its blocking verdict, the rejection
    // that acted on it, and the re-evaluation that returned the artifact to
    // the hold. Each case below varies exactly one of the three legs the
    // fold checks, or one event around them.

    fn policy_updated() -> ReEvaluationTrigger {
        ReEvaluationTrigger::PolicyUpdated {
            policy_id: Uuid::new_v4(),
        }
    }

    /// A blocking scan, the scan-axis rejection that acted on it, and
    /// `condemnation` in place of that rejection's reason, followed by an
    /// in-window loosen's `ArtifactReEvaluated` + `ArtifactQuarantined`.
    fn loosened_in_window(
        artifact_id: Uuid,
        condemnation: RejectionReason,
        trigger: ReEvaluationTrigger,
        previous_status: QuarantineStatus,
    ) -> Vec<PersistedEvent> {
        vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_rejected(artifact_id, condemnation, 2),
            persisted_artifact_re_evaluated(
                artifact_id,
                trigger,
                previous_status,
                QuarantineStatus::Quarantined,
                3,
            ),
            persisted_artifact_requarantined(artifact_id, 4),
        ]
    }

    /// The defect's own stream shape. Before the re-judgement was read it
    /// folded to `Superseded`, which no policy shape turns into an
    /// authority, so an artifact a loosen returned to the hold in-window
    /// was held for a verdict no one would ever re-derive.
    ///
    /// Both scan-axis reasons are re-judgeable: a retroactive tighten's
    /// re-hold is reversed by a later loosen exactly as a fresh scan's
    /// rejection is.
    #[test]
    fn a_loosen_in_window_re_judges_the_latest_scan() {
        let artifact_id = Uuid::new_v4();
        for condemnation in [
            RejectionReason::Scanner,
            RejectionReason::ScanPolicyRetroactive,
        ] {
            let stream = loosened_in_window(
                artifact_id,
                condemnation.clone(),
                ReEvaluationTrigger::ExclusionAdded {
                    exclusion_id: Uuid::new_v4(),
                },
                QuarantineStatus::Rejected,
            );
            assert_eq!(
                standing_of(&stream),
                ScanStanding::ReJudged,
                "{condemnation:?} reversed by a loosen"
            );
        }
    }

    /// Every verdict-re-deriving trigger yields the re-judgement — the
    /// curator's single-artifact re-evaluation included, because it runs
    /// the same evaluator over the same stored findings.
    #[test]
    fn every_verdict_re_deriving_trigger_re_judges() {
        let artifact_id = Uuid::new_v4();
        for trigger in [
            ReEvaluationTrigger::ExclusionAdded {
                exclusion_id: Uuid::new_v4(),
            },
            ReEvaluationTrigger::ExclusionRemoved {
                exclusion_id: Uuid::new_v4(),
            },
            policy_updated(),
            ReEvaluationTrigger::CuratorRequested,
        ] {
            let stream = loosened_in_window(
                artifact_id,
                RejectionReason::Scanner,
                trigger,
                QuarantineStatus::Rejected,
            );
            assert_eq!(standing_of(&stream), ScanStanding::ReJudged, "{trigger:?}");
        }
    }

    /// **Leg (a).** The provenance-misrejection repair appends the
    /// identical `ArtifactReEvaluated` + `ArtifactQuarantined` pair, and
    /// consulted no policy. It is never a re-judgement, and the
    /// artifact's standing is what it was without it.
    ///
    /// Two shapes. The realistic one: the repair is reachable only where
    /// no `ArtifactRejected` stands behind the `Rejected` status at all,
    /// so the standing is the scan's own — `Clears` here, exactly as
    /// before the re-judgement was read. And the adversarial one, which
    /// satisfies the other two legs on purpose: a scan-axis condemnation
    /// on the stream and `previous_status == Rejected`, so only the
    /// trigger stands between it and `ReJudged`.
    #[test]
    fn the_provenance_misrejection_repair_is_not_a_re_judgement() {
        let artifact_id = Uuid::new_v4();
        let realistic = vec![
            scan_completed(artifact_id, 0, no_findings()),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 1),
            persisted_artifact_re_evaluated(
                artifact_id,
                ReEvaluationTrigger::ProvenanceMisrejectionRepair,
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                2,
            ),
            persisted_artifact_requarantined(artifact_id, 3),
        ];
        assert_eq!(
            standing_of(&realistic),
            ScanStanding::Clears {
                findings_present: false
            },
            "the repair leaves the scan's own standing in place"
        );

        let adversarial = loosened_in_window(
            artifact_id,
            RejectionReason::Scanner,
            ReEvaluationTrigger::ProvenanceMisrejectionRepair,
            QuarantineStatus::Rejected,
        );
        assert_eq!(standing_of(&adversarial), ScanStanding::Superseded);
    }

    /// **Leg (b).** A re-evaluation that did not return the artifact from
    /// `Rejected` lifted nothing — a tighten of an artifact already held,
    /// or one already released — so a rejection before it still
    /// supersedes the scan.
    #[test]
    fn a_re_evaluation_that_lifted_no_rejection_is_not_a_re_judgement() {
        let artifact_id = Uuid::new_v4();
        for previous_status in [
            QuarantineStatus::Quarantined,
            QuarantineStatus::Released,
            QuarantineStatus::ScanIndeterminate,
            QuarantineStatus::None,
        ] {
            let stream = loosened_in_window(
                artifact_id,
                RejectionReason::Scanner,
                policy_updated(),
                previous_status,
            );
            assert_eq!(
                standing_of(&stream),
                ScanStanding::Superseded,
                "previous_status {previous_status:?}"
            );
        }
    }

    /// **Leg (c)**, and the case both refuted repairs got wrong. A
    /// curation, provenance, corruption or admin rejection recorded as an
    /// `ArtifactRejected` is never cleared by a scan-axis re-evaluation —
    /// even one whose event claims it re-judged the verdict and lifted a
    /// rejection. The fold decides from the condemnations in force rather
    /// than trusting the producer: the standing stays `Superseded`, which
    /// no policy shape releases. A re-evaluation over a stream with no
    /// `ArtifactRejected` at all has nothing in force to reverse, and the
    /// scan's own blocking verdict holds.
    #[test]
    fn a_re_judgement_never_clears_a_rejection_from_another_axis() {
        let artifact_id = Uuid::new_v4();
        for condemnation in [
            RejectionReason::Curator {
                curator_id: Uuid::new_v4(),
            },
            RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            },
            RejectionReason::Provenance,
            RejectionReason::Corruption,
            RejectionReason::Admin,
        ] {
            let stream = loosened_in_window(
                artifact_id,
                condemnation.clone(),
                policy_updated(),
                QuarantineStatus::Rejected,
            );
            assert_eq!(
                standing_of(&stream),
                ScanStanding::Superseded,
                "{condemnation:?} is not scan-clearable"
            );
        }

        // No `ArtifactRejected` anywhere: there is no condemnation for
        // the re-judgement to have reversed, so it is not one. The scan's
        // own blocking verdict holds.
        let no_condemnation = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                2,
            ),
        ];
        assert_eq!(standing_of(&no_condemnation), ScanStanding::Holds);
    }

    /// A curator's block recorded after a scan-axis rejection joins it
    /// in force rather than replacing it, and a re-judgement cannot lift
    /// the pair: one condemnation in force is not scan-clearable.
    #[test]
    fn a_later_condemnation_from_another_axis_is_in_force() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 2),
            persisted_artifact_rejected(
                artifact_id,
                RejectionReason::Curator {
                    curator_id: Uuid::new_v4(),
                },
                3,
            ),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                4,
            ),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::Superseded);
    }

    /// A rescan of a `Rejected` artifact appends `ScanCompleted` +
    /// `PolicyEvaluated(Fail)` and withholds the `ArtifactRejected` — the
    /// artifact is already terminal. A re-judgement after it still
    /// reverses the rejection that predates the rescan, which is why the
    /// condemnations in force are the one fact a `ScanCompleted` does not
    /// reset.
    #[test]
    fn a_re_judgement_after_a_rescan_that_withheld_the_rejection_re_judges() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 2),
            // The rescan: a fresh blocking verdict, no `ArtifactRejected`.
            scan_completed(
                artifact_id,
                3,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 4),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                5,
            ),
            persisted_artifact_requarantined(artifact_id, 6),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::ReJudged);
    }

    /// Every reason that is not scan-clearable — the condemnations a
    /// scan-axis rejection appended on top of one can hide.
    fn cross_axis_condemnations() -> Vec<RejectionReason> {
        vec![
            RejectionReason::Curator {
                curator_id: Uuid::new_v4(),
            },
            RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            },
            RejectionReason::Provenance,
            RejectionReason::Corruption,
            RejectionReason::Admin,
        ]
    }

    /// **The stream the leg exists for.** A curator's block is never
    /// lifted; a tighten pass that paired a stale row re-holds the
    /// artifact anyway and appends a scan-axis rejection on top of it;
    /// an in-window loosen then reverses that one. The most recent
    /// `ArtifactRejected` is scan-clearable, and the re-judgement still
    /// does not count: the block underneath is in force, and no event on
    /// the stream lifted it.
    ///
    /// Also with a rescan between the two rejections, which withheld its
    /// own `ArtifactRejected` because the artifact was already terminal:
    /// a rule scoped to "since the latest `ScanCompleted`" would see only
    /// the scan-axis rejection there.
    #[test]
    fn a_scan_axis_rejection_on_top_of_another_axis_is_not_re_judgeable() {
        let artifact_id = Uuid::new_v4();
        for underneath in cross_axis_condemnations() {
            let stream = vec![
                scan_completed(
                    artifact_id,
                    0,
                    findings_in_tier(1, SeverityThreshold::Critical),
                ),
                persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
                persisted_artifact_rejected(artifact_id, underneath.clone(), 2),
                persisted_artifact_re_evaluated(
                    artifact_id,
                    policy_updated(),
                    QuarantineStatus::Quarantined,
                    QuarantineStatus::Rejected,
                    3,
                ),
                persisted_artifact_rejected(artifact_id, RejectionReason::ScanPolicyRetroactive, 4),
                persisted_artifact_re_evaluated(
                    artifact_id,
                    policy_updated(),
                    QuarantineStatus::Rejected,
                    QuarantineStatus::Quarantined,
                    5,
                ),
                persisted_artifact_requarantined(artifact_id, 6),
            ];
            assert_eq!(
                standing_of(&stream),
                ScanStanding::Superseded,
                "{underneath:?} under a scan-axis rejection"
            );

            let straddling_a_rescan = vec![
                scan_completed(
                    artifact_id,
                    0,
                    findings_in_tier(1, SeverityThreshold::Critical),
                ),
                persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
                persisted_artifact_rejected(artifact_id, underneath.clone(), 2),
                scan_completed(
                    artifact_id,
                    3,
                    findings_in_tier(1, SeverityThreshold::Critical),
                ),
                persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 4),
                persisted_artifact_re_evaluated(
                    artifact_id,
                    policy_updated(),
                    QuarantineStatus::Quarantined,
                    QuarantineStatus::Rejected,
                    5,
                ),
                persisted_artifact_rejected(artifact_id, RejectionReason::ScanPolicyRetroactive, 6),
                persisted_artifact_re_evaluated(
                    artifact_id,
                    policy_updated(),
                    QuarantineStatus::Rejected,
                    QuarantineStatus::Quarantined,
                    7,
                ),
                persisted_artifact_requarantined(artifact_id, 8),
            ];
            assert_eq!(
                standing_of(&straddling_a_rescan),
                ScanStanding::Superseded,
                "{underneath:?} under a scan-axis rejection, a rescan between them"
            );
        }
    }

    /// A re-judgement the fold refused leaves the condemnations in force
    /// standing: the curator's block it could not reverse is still what a
    /// later re-judgement would have to reverse, on top of the scan-axis
    /// rejection appended after it.
    #[test]
    fn a_refused_re_judgement_lifts_nothing() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_rejected(
                artifact_id,
                RejectionReason::Curator {
                    curator_id: Uuid::new_v4(),
                },
                2,
            ),
            // Refused by leg 3 — the producer claims it lifted the block.
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                3,
            ),
            persisted_artifact_requarantined(artifact_id, 4),
            persisted_artifact_rejected(artifact_id, RejectionReason::ScanPolicyRetroactive, 5),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                6,
            ),
            persisted_artifact_requarantined(artifact_id, 7),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::Superseded);
    }

    /// An accepted re-judgement lifts what it reversed, so the next
    /// episode starts with nothing in force. A later `ArtifactReEvaluated`
    /// claiming to return the artifact from `Rejected` with no
    /// `ArtifactRejected` since has nothing to have reversed, and the
    /// latest scan's own verdict answers.
    #[test]
    fn an_accepted_re_judgement_lifts_what_it_reversed() {
        let artifact_id = Uuid::new_v4();
        let mut stream = loosened_in_window(
            artifact_id,
            RejectionReason::Scanner,
            policy_updated(),
            QuarantineStatus::Rejected,
        );
        stream.extend([
            scan_completed(artifact_id, 5, no_findings()),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 6),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                7,
            ),
        ]);
        assert_eq!(
            standing_of(&stream),
            ScanStanding::Clears {
                findings_present: false
            }
        );
    }

    /// **The manual waive lifts what a curator may lift.** A curator
    /// waived the block; a retroactive tighten later re-held the released
    /// artifact on the scan axis, and a loosen reversed that. The
    /// curator's block was lifted by the authority entitled to lift it,
    /// so only the scan-axis rejection is in force and the re-judgement
    /// counts.
    #[test]
    fn a_curator_waive_lifts_what_a_curator_may_lift() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        for waived in [
            RejectionReason::Scanner,
            RejectionReason::Curator {
                curator_id: Uuid::new_v4(),
            },
            RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            },
            RejectionReason::Provenance,
        ] {
            let stream = waived_then_re_held_and_loosened(artifact_id, &stream_id, waived.clone());
            assert_eq!(
                standing_of(&stream),
                ScanStanding::ReJudged,
                "{waived:?} lifted by the waive"
            );
        }
    }

    /// **And nothing a curator may not lift.** A release event naming the
    /// curator over a corruption tombstone or an admin rejection is not
    /// evidence that either was lifted — the entity refuses that waive,
    /// and the fold does not take its admission on trust either — so the
    /// condemnation stays in force under the later scan-axis one.
    #[test]
    fn a_curator_waive_does_not_lift_what_a_curator_may_not() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        for unwaivable in [RejectionReason::Corruption, RejectionReason::Admin] {
            let stream =
                waived_then_re_held_and_loosened(artifact_id, &stream_id, unwaivable.clone());
            assert_eq!(
                standing_of(&stream),
                ScanStanding::Superseded,
                "{unwaivable:?} is beyond the waive"
            );
        }
    }

    /// **No other release lifts anything.** `Timer` and `Admin` are
    /// refused from `Rejected`; a `PolicyReEvaluation` release is the
    /// companion of an `ArtifactReEvaluated` that carries the decision
    /// itself. None of them is an authority over a curator's block, so a
    /// stream that shows one after the block leaves the block in force.
    #[test]
    fn no_release_but_the_curator_waive_lifts_a_condemnation() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        for origin in [
            ReleaseReason::Timer,
            ReleaseReason::Admin,
            ReleaseReason::PolicyReEvaluation,
        ] {
            let mut stream = waived_then_re_held_and_loosened(
                artifact_id,
                &stream_id,
                RejectionReason::Curator {
                    curator_id: Uuid::new_v4(),
                },
            );
            stream[3] = released(&stream_id, 3, origin);
            assert_eq!(
                standing_of(&stream),
                ScanStanding::Superseded,
                "a {origin:?} release lifts nothing"
            );
        }
    }

    /// A clean scan, `condemnation`, a release by the curator, a
    /// retroactive tighten of the released artifact, and an in-window
    /// loosen reversing it.
    fn waived_then_re_held_and_loosened(
        artifact_id: Uuid,
        stream_id: &StreamId,
        condemnation: RejectionReason,
    ) -> Vec<PersistedEvent> {
        vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_rejected(artifact_id, condemnation, 2),
            released(stream_id, 3, ReleaseReason::Curator),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Released,
                QuarantineStatus::Rejected,
                4,
            ),
            persisted_artifact_rejected(artifact_id, RejectionReason::ScanPolicyRetroactive, 5),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                6,
            ),
            persisted_artifact_requarantined(artifact_id, 7),
        ]
    }

    /// What a curator's waive cannot lift is treated as unclearable by a
    /// re-judgement too, without a fact of its own. That is fail-closed
    /// whatever the predicates say, and today it is also exact: pin it,
    /// so a reason that becomes scan-clearable without becoming
    /// curator-overridable is a decision someone sees.
    ///
    /// The reasons walked are the domain's own vocabulary
    /// ([`RejectionReason::ALL_KIND_SAMPLES`]) plus the reason-less
    /// `None`, and the walk proves it reached every variant: an
    /// exhaustive, wildcard-free match hands back one flag per variant,
    /// and every flag must be set by the end. A new variant fails to
    /// compile at the match until it is given a flag of its own; the
    /// flag's field must then be named in the destructuring below (it
    /// has no `..`), and a name bound there but left out of the check is
    /// an unused variable, which the gate's `-D warnings` refuses. So a
    /// variant the match names and the walk never reaches turns this
    /// test red rather than going unchecked.
    #[test]
    fn every_reason_a_curator_may_not_lift_is_one_a_re_judgement_may_not_clear() {
        /// One flag per [`RejectionReason`] variant, and one for `None`.
        #[derive(Default)]
        struct Reached {
            none: bool,
            scanner: bool,
            scan_policy_retroactive: bool,
            curator: bool,
            curation_retroactive: bool,
            provenance: bool,
            corruption: bool,
            admin: bool,
        }

        let mut reached = Reached::default();
        let reasons = std::iter::once(None)
            .chain(RejectionReason::ALL_KIND_SAMPLES.iter().cloned().map(Some));
        for reason in reasons {
            let flag = match &reason {
                None => &mut reached.none,
                Some(RejectionReason::Scanner) => &mut reached.scanner,
                Some(RejectionReason::ScanPolicyRetroactive) => {
                    &mut reached.scan_policy_retroactive
                }
                Some(RejectionReason::Curator { .. }) => &mut reached.curator,
                Some(RejectionReason::CurationRetroactive { .. }) => {
                    &mut reached.curation_retroactive
                }
                Some(RejectionReason::Provenance) => &mut reached.provenance,
                Some(RejectionReason::Corruption) => &mut reached.corruption,
                Some(RejectionReason::Admin) => &mut reached.admin,
            };
            *flag = true;
            if !is_curator_overridable(reason.as_ref()) {
                assert!(!is_scan_clearable(reason.as_ref()), "{reason:?}");
            }
        }

        let Reached {
            none,
            scanner,
            scan_policy_retroactive,
            curator,
            curation_retroactive,
            provenance,
            corruption,
            admin,
        } = reached;
        assert!(
            [
                none,
                scanner,
                scan_policy_retroactive,
                curator,
                curation_retroactive,
                provenance,
                corruption,
                admin,
            ]
            .into_iter()
            .all(|reached| reached),
            "the walk must reach every reason the match names"
        );
    }

    /// **Order: a re-judgement since the latest scan beats that scan's
    /// passing verdict.** A clean rescan of a `Rejected` artifact records
    /// `ScanCompleted` + `PolicyEvaluated(Pass)` and withholds the
    /// transition — the artifact is terminal — and the next loosen pass
    /// un-rejects it. The release that follows is the re-judgement's,
    /// and its audit token says so: not the clearing token the pass
    /// alone would have minted.
    #[test]
    fn a_re_judgement_after_a_passing_rescan_is_still_the_re_judgement() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            scan_completed(
                artifact_id,
                0,
                findings_in_tier(1, SeverityThreshold::Critical),
            ),
            persisted_policy_evaluated(artifact_id, PolicyResult::Fail, 1),
            persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 2),
            // The clean rescan, its transition withheld.
            scan_completed(artifact_id, 3, no_findings()),
            persisted_policy_evaluated(artifact_id, PolicyResult::Pass, 4),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                5,
            ),
            persisted_artifact_requarantined(artifact_id, 6),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::ReJudged);
    }

    /// A rejection after the re-judgement supersedes it, on any axis:
    /// fail-closed is untouched, and the re-judgement is not sticky.
    #[test]
    fn a_rejection_after_the_re_judgement_supersedes_it() {
        let artifact_id = Uuid::new_v4();
        for later in [
            RejectionReason::ScanPolicyRetroactive,
            RejectionReason::CurationRetroactive {
                rule_id: Uuid::new_v4(),
            },
            RejectionReason::Provenance,
        ] {
            let mut stream = loosened_in_window(
                artifact_id,
                RejectionReason::Scanner,
                policy_updated(),
                QuarantineStatus::Rejected,
            );
            stream.push(persisted_artifact_rejected(artifact_id, later.clone(), 5));
            assert_eq!(
                standing_of(&stream),
                ScanStanding::Superseded,
                "a later {later:?} rejection"
            );
        }
    }

    /// A scan later than the re-judgement replaces it: the newest
    /// observation is the evidence, and its own verdict decides — a
    /// blocking one holds, a passing one clears.
    #[test]
    fn a_later_scan_replaces_the_re_judgement() {
        let artifact_id = Uuid::new_v4();
        let mut blocking = loosened_in_window(
            artifact_id,
            RejectionReason::Scanner,
            policy_updated(),
            QuarantineStatus::Rejected,
        );
        blocking.push(scan_completed(
            artifact_id,
            5,
            findings_in_tier(1, SeverityThreshold::Critical),
        ));
        blocking.push(persisted_policy_evaluated(
            artifact_id,
            PolicyResult::Fail,
            6,
        ));
        assert_eq!(standing_of(&blocking), ScanStanding::Holds);

        let mut clean = loosened_in_window(
            artifact_id,
            RejectionReason::Scanner,
            policy_updated(),
            QuarantineStatus::Rejected,
        );
        clean.push(scan_completed(artifact_id, 5, no_findings()));
        clean.push(persisted_policy_evaluated(
            artifact_id,
            PolicyResult::Pass,
            6,
        ));
        assert_eq!(
            standing_of(&clean),
            ScanStanding::Clears {
                findings_present: false
            }
        );
    }

    /// A re-judgement re-derives a scan's verdict, so without a scan
    /// there is nothing it re-judged: the artifact is unobserved and
    /// quarantine invariant 2 holds for this authority too.
    #[test]
    fn a_re_judgement_without_a_scan_is_unobserved() {
        let artifact_id = Uuid::new_v4();
        let stream = vec![
            persisted_artifact_rejected(artifact_id, RejectionReason::Scanner, 0),
            persisted_artifact_re_evaluated(
                artifact_id,
                policy_updated(),
                QuarantineStatus::Rejected,
                QuarantineStatus::Quarantined,
                1,
            ),
            persisted_artifact_requarantined(artifact_id, 2),
        ];
        assert_eq!(standing_of(&stream), ScanStanding::Unobserved);
    }

    /// `observation_stands()` over every standing — the
    /// `enforcement: record` arm's question, which folds in a blocking
    /// verdict and nothing else. Both shapes of the clearing answer are
    /// listed: the finding bit it carries decides which release
    /// authority applies, never whether the observation stands.
    ///
    /// The standing's OTHER projection — which `ReleaseAuthorization` a
    /// clearing answer justifies — is pinned over the same five
    /// standings by
    /// `quarantine_use_case::tests::clearing_scan_authority_maps_every_standing`,
    /// beside the one ladder both release paths call.
    #[test]
    fn observation_stands_is_exhaustive_over_every_standing() {
        for (standing, stands) in [
            (ScanStanding::Unobserved, false),
            (ScanStanding::Superseded, false),
            // A re-judgement yields its own authority ahead of the
            // `record` arm; the observation behind it is never what
            // decides.
            (ScanStanding::ReJudged, false),
            (
                ScanStanding::Clears {
                    findings_present: false,
                },
                true,
            ),
            (
                ScanStanding::Clears {
                    findings_present: true,
                },
                true,
            ),
            (ScanStanding::Holds, true),
        ] {
            assert_eq!(
                standing.observation_stands(),
                stands,
                "observation_stands() on {standing:?}"
            );
        }
    }

    // -- last_rejection_reason -----------------------------------------------

    #[test]
    fn last_rejection_reason_none_when_stream_has_no_rejection() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: Utc::now(),
            }),
        )];

        assert!(last_rejection_reason(&stream).is_none());
    }

    #[test]
    fn last_rejection_reason_returns_most_recent() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![
            persisted(
                &stream_id,
                0,
                DomainEvent::ArtifactRejected(ArtifactRejected {
                    artifact_id,
                    rejected_by: RejectionReason::Curator {
                        curator_id: Uuid::new_v4(),
                    },
                    reason: "stale".into(),
                }),
            ),
            persisted(
                &stream_id,
                1,
                DomainEvent::ArtifactRejected(ArtifactRejected {
                    artifact_id,
                    rejected_by: RejectionReason::Scanner,
                    reason: "current".into(),
                }),
            ),
        ];

        assert_eq!(
            last_rejection_reason(&stream),
            Some(RejectionReason::Scanner)
        );
    }

    // -- latest_release_origin -----------------------------------------------

    fn released(stream_id: &StreamId, position: u64, reason: ReleaseReason) -> PersistedEvent {
        let operator = matches!(reason, ReleaseReason::Admin | ReleaseReason::Curator);
        persisted(
            stream_id,
            position,
            DomainEvent::ArtifactReleased(ArtifactReleased {
                artifact_id: Uuid::new_v4(),
                released_by: reason,
                // The `ArtifactReleased` variant invariant: an operator
                // release carries attribution, a system-driven one must
                // not.
                released_by_user_id: operator.then(Uuid::new_v4),
                justification: operator.then(|| "operator override".to_string()),
            }),
        )
    }

    #[test]
    fn latest_release_origin_never_released_on_a_stream_with_no_release() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ArtifactQuarantined(ArtifactQuarantined {
                artifact_id,
                quarantine_window_start: Utc::now(),
            }),
        )];

        assert_eq!(latest_release_origin(&stream), ReleaseOrigin::NeverReleased);
        assert_eq!(latest_release_origin(&[]), ReleaseOrigin::NeverReleased);
    }

    #[test]
    fn latest_release_origin_reads_the_sole_release() {
        let stream_id = StreamId::artifact(Uuid::new_v4());
        for reason in [
            ReleaseReason::Timer,
            ReleaseReason::Admin,
            ReleaseReason::PolicyReEvaluation,
            ReleaseReason::Curator,
        ] {
            let stream = vec![released(&stream_id, 0, reason)];
            assert_eq!(
                latest_release_origin(&stream),
                ReleaseOrigin::Released(reason)
            );
        }
    }

    /// The LATEST release decides, in both directions. An admin release
    /// after a timer release protects the artifact; a timer release after
    /// an admin release (the artifact was re-held and the window elapsed
    /// again) does not — the admin's decision was about the state the
    /// re-hold replaced.
    #[test]
    fn latest_release_origin_takes_the_most_recent_release() {
        let stream_id = StreamId::artifact(Uuid::new_v4());

        let timer_then_admin = vec![
            released(&stream_id, 0, ReleaseReason::Timer),
            released(&stream_id, 1, ReleaseReason::Admin),
        ];
        assert_eq!(
            latest_release_origin(&timer_then_admin),
            ReleaseOrigin::Released(ReleaseReason::Admin)
        );

        let admin_then_timer = vec![
            released(&stream_id, 0, ReleaseReason::Admin),
            released(&stream_id, 1, ReleaseReason::Timer),
        ];
        assert_eq!(
            latest_release_origin(&admin_then_timer),
            ReleaseOrigin::Released(ReleaseReason::Timer)
        );
    }

    /// Events after the release do not hide it: the reader is looking
    /// for the latest `ArtifactReleased`, not for the stream's tail.
    #[test]
    fn latest_release_origin_sees_past_later_events() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        let stream = vec![
            released(&stream_id, 0, ReleaseReason::Curator),
            persisted(
                &stream_id,
                1,
                DomainEvent::ScanCompleted(ScanCompleted {
                    artifact_id,
                    scanner: "osv".into(),
                    finding_count: 1,
                    severity_summary: findings_in_tier(1, SeverityThreshold::Critical),
                    findings_blob: Some(placeholder_findings_blob()),
                    findings_blob_retained: None,
                    assessment: ScanAssessment::Analysed,
                }),
            ),
        ];

        assert_eq!(
            latest_release_origin(&stream),
            ReleaseOrigin::Released(ReleaseReason::Curator)
        );
    }

    #[test]
    fn returns_summary_and_blob_from_only_scan_completed() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);
        let blob = placeholder_findings_blob();

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "trivy".into(),
                finding_count: 3,
                severity_summary: findings_in_tier(3, SeverityThreshold::Critical),
                findings_blob: Some(blob.clone()),
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )];

        let snapshot = last_scan_completed(&stream).expect("ScanCompleted on stream");
        assert_eq!(snapshot.summary.critical, 3);
        assert_eq!(snapshot.findings_blob, Some(blob));
    }

    #[test]
    fn returns_most_recent_scan_completed_when_multiple() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        let stream = vec![
            persisted(
                &stream_id,
                0,
                DomainEvent::ScanCompleted(ScanCompleted {
                    artifact_id,
                    scanner: "trivy".into(),
                    finding_count: 1,
                    severity_summary: findings_in_tier(1, SeverityThreshold::Critical),
                    findings_blob: Some(placeholder_findings_blob()),
                    findings_blob_retained: None,
                    assessment: ScanAssessment::Analysed,
                }),
            ),
            persisted(
                &stream_id,
                1,
                DomainEvent::ApprovalDecided(ApprovalDecided {
                    artifact_id,
                    decision: ApprovalDecision::Approved,
                    notes: None,
                }),
            ),
            persisted(
                &stream_id,
                2,
                DomainEvent::ScanCompleted(ScanCompleted {
                    artifact_id,
                    scanner: "trivy".into(),
                    finding_count: 5,
                    severity_summary: findings_in_tier(5, SeverityThreshold::Critical),
                    findings_blob: Some(placeholder_findings_blob()),
                    findings_blob_retained: None,
                    assessment: ScanAssessment::Analysed,
                }),
            ),
        ];

        let snapshot = last_scan_completed(&stream).expect("ScanCompleted on stream");
        // The reverse-scan must pick the second (latest) ScanCompleted.
        assert_eq!(snapshot.summary.critical, 5);
    }

    #[test]
    fn ignores_non_scan_events_after_a_scan_completed() {
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        let stream = vec![
            persisted(
                &stream_id,
                0,
                DomainEvent::ScanCompleted(ScanCompleted {
                    artifact_id,
                    scanner: "trivy".into(),
                    finding_count: 7,
                    severity_summary: findings_in_tier(7, SeverityThreshold::Critical),
                    findings_blob: Some(placeholder_findings_blob()),
                    findings_blob_retained: None,
                    assessment: ScanAssessment::Analysed,
                }),
            ),
            persisted(
                &stream_id,
                1,
                DomainEvent::ApprovalDecided(ApprovalDecided {
                    artifact_id,
                    decision: ApprovalDecision::Rejected,
                    notes: None,
                }),
            ),
        ];

        let snapshot = last_scan_completed(&stream).expect("ScanCompleted on stream");
        assert_eq!(snapshot.summary.critical, 7);
    }

    // ---- last_findings -----------------------------------------------------

    /// Reason (1) for an absence: no `ScanCompleted` anywhere on the
    /// stream. There are no findings, so the answer is `Absent` — not
    /// `Unreadable`, which would hold every never-scanned artifact on the
    /// tighten path.
    #[tokio::test]
    async fn last_findings_is_absent_when_no_scan_completed() {
        let storage: Arc<dyn StoragePort> = Arc::new(MockStoragePort::new());
        assert_eq!(
            last_findings(&[], &storage, Uuid::new_v4()).await,
            FindingsEvidence::Absent
        );
    }

    /// Reason (2): a scan that recorded no blob because it found
    /// nothing. Also `Absent` — the `ScanCompleted` invariant ties an
    /// absent blob to `finding_count == 0`, so there genuinely are none.
    #[tokio::test]
    async fn last_findings_is_absent_when_scan_was_clean() {
        let storage: Arc<dyn StoragePort> = Arc::new(MockStoragePort::new());
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 0,
                severity_summary: no_findings(),
                findings_blob: None,
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )];

        assert_eq!(
            last_findings(&stream, &storage, artifact_id).await,
            FindingsEvidence::Absent
        );
    }

    #[tokio::test]
    async fn last_findings_hydrates_blob_from_storage() {
        let mock_storage = Arc::new(MockStoragePort::new());
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        // Seed CAS with a serialised Vec<Finding>.
        let findings = vec![
            finding("CVE-2021-23337", SeverityThreshold::High),
            finding("CVE-OTHER", SeverityThreshold::Medium),
        ];
        let bytes = serde_json::to_vec(&findings).unwrap();
        let hash_hex = hex::encode(Sha256::digest(&bytes));
        let blob_hash: ContentHash = hash_hex.parse().unwrap();
        mock_storage.insert_content(blob_hash.clone(), bytes);

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 2,
                severity_summary: SeveritySummary {
                    critical: 0,
                    high: 1,
                    medium: 1,
                    low: 0,
                    negligible: 0,
                },
                findings_blob: Some(blob_hash),
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )];

        let storage: Arc<dyn StoragePort> = mock_storage;
        let FindingsEvidence::Resolved(hydrated) =
            last_findings(&stream, &storage, artifact_id).await
        else {
            panic!("findings hydrated from CAS");
        };
        assert_eq!(hydrated.len(), 2);
        assert_eq!(hydrated[0].vulnerability_id, "CVE-2021-23337");
        assert_eq!(hydrated[1].vulnerability_id, "CVE-OTHER");
    }

    /// A blob that holds every finding the scan recorded is
    /// `Resolved` — the snapshot carries the retained marker and the
    /// absence of one is what "complete" is spelled as, so this is the
    /// counter-assertion that keeps the arm below from swallowing
    /// everything.
    #[tokio::test]
    async fn last_findings_resolves_when_the_blob_is_complete() {
        let mock_storage = Arc::new(MockStoragePort::new());
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        let findings = vec![finding("CVE-1", SeverityThreshold::Critical)];
        let bytes = serde_json::to_vec(&findings).unwrap();
        let blob_hash: ContentHash = hex::encode(Sha256::digest(&bytes)).parse().unwrap();
        mock_storage.insert_content(blob_hash.clone(), bytes);

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 1,
                severity_summary: findings_in_tier(1, SeverityThreshold::Critical),
                findings_blob: Some(blob_hash),
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )];

        let storage: Arc<dyn StoragePort> = mock_storage;
        let evidence = last_findings(&stream, &storage, artifact_id).await;
        assert!(
            matches!(&evidence, FindingsEvidence::Resolved(f) if f.len() == 1),
            "a complete blob is the per-finding evidence; got {evidence:?}",
        );
    }

    /// Reason (5): the blob is readable and is **not the whole finding
    /// set** — the scan found more findings than the 8 MiB cap fits, so
    /// what was stored is the most severe of them.
    ///
    /// `Truncated`, not `Resolved`: both consumers re-decide a verdict
    /// from `Resolved` findings, and over a subset the CVE-level
    /// question — "does this operator's exclusion list clear every
    /// finding?" — is answered wrongly in the releasing direction.
    ///
    /// **The blob is not fetched.** The verdict is a property of the
    /// record, so the bytes could only produce findings no caller may
    /// decide over: storage here holds the blob, and the unread
    /// `get_call_count` is what says the arm did not ask for it.
    #[tokio::test]
    async fn last_findings_is_truncated_when_the_blob_holds_only_the_most_severe() {
        let mock_storage = Arc::new(MockStoragePort::new());
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        // The blob is present and perfectly readable — it is simply not
        // all of the findings the scan recorded.
        let retained = vec![finding("CVE-RETAINED", SeverityThreshold::Critical)];
        let bytes = serde_json::to_vec(&retained).unwrap();
        let blob_hash: ContentHash = hex::encode(Sha256::digest(&bytes)).parse().unwrap();
        mock_storage.insert_content(blob_hash.clone(), bytes);

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 9,
                severity_summary: findings_in_tier(9, SeverityThreshold::Critical),
                findings_blob: Some(blob_hash),
                findings_blob_retained: Some(1),
                assessment: ScanAssessment::Analysed,
            }),
        )];

        let storage: Arc<dyn StoragePort> = mock_storage.clone();
        assert_eq!(
            last_findings(&stream, &storage, artifact_id).await,
            FindingsEvidence::Truncated {
                summary: findings_in_tier(9, SeverityThreshold::Critical)
            },
            "a blob holding only the most severe findings is not the complete set, and \
             the counts that ride the variant are of the complete set",
        );
        assert_eq!(
            mock_storage.get_call_count(),
            0,
            "the truncation is answered from the record, not from an 8 MiB read",
        );
    }

    /// Reason (3): the `ScanCompleted` references a hash that is NOT in
    /// CAS. **This is `Unreadable`, not `Absent`** — the scan did find
    /// something, and the recorded counts ride the variant so the caller
    /// has evidence to judge rather than an empty list that reads clean.
    #[tokio::test]
    async fn last_findings_is_unreadable_when_blob_missing_from_storage() {
        let storage: Arc<dyn StoragePort> = Arc::new(MockStoragePort::new());
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 1,
                severity_summary: findings_in_tier(1, SeverityThreshold::Critical),
                findings_blob: Some(placeholder_findings_blob()),
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )];

        assert_eq!(
            last_findings(&stream, &storage, artifact_id).await,
            FindingsEvidence::Unreadable {
                summary: findings_in_tier(1, SeverityThreshold::Critical)
            },
            "a blob absent from CAS is evidence that could not be read, \
             never an empty finding set",
        );
    }

    /// Reason (3), second shape: the `get` succeeded and the **stream**
    /// failed partway. Also `Unreadable` — a read that stopped mid-blob
    /// says nothing about what the blob contained, so the counts are
    /// still what is left to judge.
    #[tokio::test]
    async fn last_findings_is_unreadable_when_the_blob_stream_fails() {
        let mock_storage = Arc::new(MockStoragePort::new());
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        let blob_hash = placeholder_findings_blob();
        // Delivers a prefix, then a backend I/O error.
        mock_storage.inject_read_failure(blob_hash.clone(), b"[{\"purl\":".to_vec());

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 1,
                severity_summary: findings_in_tier(1, SeverityThreshold::Critical),
                findings_blob: Some(blob_hash),
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )];

        let storage: Arc<dyn StoragePort> = mock_storage;
        assert_eq!(
            last_findings(&stream, &storage, artifact_id).await,
            FindingsEvidence::Unreadable {
                summary: findings_in_tier(1, SeverityThreshold::Critical)
            },
        );
    }

    /// Reason (4): the blob bytes are present but do not deserialise.
    /// `Unreadable` for the same reason as (3).
    #[tokio::test]
    async fn last_findings_is_unreadable_when_blob_is_malformed_json() {
        let mock_storage = Arc::new(MockStoragePort::new());
        let artifact_id = Uuid::new_v4();
        let stream_id = StreamId::artifact(artifact_id);

        // Inject garbage at a fabricated hash. We have to fabricate the
        // hash explicitly because the production path always writes
        // hash(content) → content; here we want hash X to map to
        // garbage Y. MockStoragePort's `insert_content` does not enforce
        // the CAS invariant, exactly so tests can stage this kind of
        // failure mode.
        let blob_hash = placeholder_findings_blob();
        mock_storage.insert_content(blob_hash.clone(), b"not valid JSON".to_vec());

        let stream = vec![persisted(
            &stream_id,
            0,
            DomainEvent::ScanCompleted(ScanCompleted {
                artifact_id,
                scanner: "osv".into(),
                finding_count: 1,
                severity_summary: findings_in_tier(1, SeverityThreshold::Critical),
                findings_blob: Some(blob_hash),
                findings_blob_retained: None,
                assessment: ScanAssessment::Analysed,
            }),
        )];

        let storage: Arc<dyn StoragePort> = mock_storage;
        assert_eq!(
            last_findings(&stream, &storage, artifact_id).await,
            FindingsEvidence::Unreadable {
                summary: findings_in_tier(1, SeverityThreshold::Critical)
            },
        );
    }
}
