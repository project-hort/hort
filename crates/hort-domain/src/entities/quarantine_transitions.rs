//! Declared transition table for the [`QuarantineStatus`] lifecycle
//! (backlog 090, #135 item 2).
//!
//! Representation change only. The guard methods on [`Artifact`](super::artifact::Artifact)
//! already enforce every one of these transitions by hand-written `match`
//! statements; this module lifts the *state-guard* portion of that logic
//! (which source states a given event accepts) into one declared `const`
//! table so the accept/reject set has a single, greppable source of truth
//! instead of living only inside eleven separate method bodies. The guard
//! methods still own everything a state check cannot express — the extra
//! predicates a transition also requires (an outcome enum, a window
//! comparison, a rejection-reason eligibility check, …) — documented per
//! row as `required_triggers`, enforced exactly as before.
//!
//! [`classify`] is the compile-enforced source of truth: an exhaustive
//! `match` (no wildcard arm) over every `(QuarantineEvent, QuarantineStatus)`
//! cell. Adding a variant to either enum fails to compile here until the
//! new cells are consciously classified — the same pattern
//! `retention_permitted` uses in `crates/hort-app/tests/retention_registration_guard.rs`.
//! [`QUARANTINE_TRANSITIONS`] is hand-authored data cross-checked against
//! [`classify`] by a test, so the two cannot silently drift.
//!
//! [`render_lifecycle_dot`] renders the same table as a Graphviz DOT graph
//! (deterministic — the table's declaration order — so the emitted artifact
//! at `docs/architecture/artifact-lifecycle.dot` is diff-stable). Self-loop
//! cells (a `to` set containing only the `from` state — e.g. a clean scan
//! recorded while `Quarantined`) carry no lifecycle-visible transition and
//! are omitted from the graph; only edges where `to != from` are drawn.

use super::artifact::QuarantineStatus;

// ---------------------------------------------------------------------------
// QuarantineEvent
// ---------------------------------------------------------------------------

/// One entry point into the [`QuarantineStatus`] state machine — one
/// variant per guard method on [`Artifact`](super::artifact::Artifact).
///
/// [`Self::Release`] was two variants (`ReleaseCuratorWaiver` /
/// `ReleaseGeneral`) for as long as the curator's manual release
/// accepted a narrower source-state set than every other pairing. Once
/// one authority came to own the manual release and the requirement
/// became the source state rather than a second permission tier
/// (ADR 0007, "One authority owns the manual release"), both halves
/// accepted exactly `Quarantined` and `ScanIndeterminate` — so the
/// split stated nothing a single row does not, and *which* authorities
/// may trigger the event is the row's `required_triggers`, where every
/// other event's extra predicates already live. The manual authority
/// then gained `Rejected` on the axes it reaches, so the per-pairing
/// source-state sets are no longer identical — and that is handled the
/// same way, by the `Rejected` row's `required_triggers`, rather than
/// by resurrecting the split: a reader asking "which states does a
/// curator waive reach?" reads one event's rows, not two events'.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuarantineEvent {
    /// `Artifact::quarantine`.
    Quarantine,
    /// `Artifact::record_clean_scan`.
    RecordCleanScan,
    /// `Artifact::reject_from_scan`.
    RejectFromScan,
    /// `Artifact::reject_from_retroactive_curation`.
    RejectFromRetroactiveCuration,
    /// `Artifact::reject_from_scan_policy_retroactive`.
    RejectFromScanPolicyRetroactive,
    /// `Artifact::block_by_curator`.
    BlockByCurator,
    /// `Artifact::tombstone_from_corruption`.
    TombstoneFromCorruption,
    /// `Artifact::release` — every `(reason, authz)` pairing, from
    /// `Quarantined` or `ScanIndeterminate`. The curator's manual
    /// release is one of them: a curator trusted to override findings a
    /// policy weighed is not the weaker authority for the case where no
    /// verdict was reached at all (ADR 0007, "One authority owns the
    /// manual release"). `Rejected` is a source state for the **manual**
    /// pairing alone, and only on an axis the curator's instrument
    /// reaches — the two extra conjuncts are this event's
    /// `required_triggers` on that row, not a second event variant (ADR
    /// 0007, "The axis boundary for a `Rejected` artifact").
    Release,
    /// `Artifact::cascade_provenance_clearance`.
    CascadeProvenanceClearance,
    /// `Artifact::fail_scan_indeterminate`.
    FailScanIndeterminate,
    /// `Artifact::re_evaluate`.
    ReEvaluate,
    /// `Artifact::repair_provenance_misrejection` — the operator-invoked
    /// corrective exit from the illegal state ADR 0039's 2026-09-12
    /// amendment (D6) names: `Rejected` with no `ArtifactRejected` on the
    /// stream. Narrower than [`Self::ReEvaluate`] in both directions: it
    /// admits only the rejections `ReEvaluate` structurally cannot reach
    /// (a scan re-judgement must never clear a provenance rejection —
    /// ADR 0041 invariant #6(a)), and it targets `Quarantined` only,
    /// handing the release decision back to the ordinary sweep rather
    /// than making it here.
    RepairProvenanceMisrejection,
    /// `Artifact::supersede_absent_verdict` — a scan that reached a
    /// non-blocking verdict for an artifact held because no scanner
    /// reached one at all (ADR 0007, "A reached verdict supersedes an
    /// absent one"). Same shape as [`Self::RepairProvenanceMisrejection`]
    /// — single source state, single target, the hold rather than the
    /// release — and distinct from [`Self::RecordCleanScan`] on purpose:
    /// that event is the guard for a scan observation that does **not**
    /// transition the artifact, and this one transitions it, so one event
    /// carrying both meanings would leave a reader unable to tell which
    /// is being asserted. The blocking half of the same verdict needs no
    /// variant of its own — it is [`Self::RejectFromScan`], whose
    /// `ScanIndeterminate` cell the same amendment opened.
    SupersedeAbsentVerdict,
    /// `Artifact::complete_provenance`. **Not source-state-gated** — the
    /// method carries no `match self.quarantine_status` guard at all (its
    /// caller, the provenance orchestrator, only ever invokes it against a
    /// held artifact, but the domain method itself is total over every
    /// state). Included here so the DOT artifact and the dependency
    /// registry can represent its real `Rejected` edges; `classify` marks
    /// every state `Allowed` for it, and no guard method consults this
    /// table for it — there is no state check to replace.
    CompleteProvenance,
}

impl QuarantineEvent {
    /// All variants, in declaration order — the order [`QUARANTINE_TRANSITIONS`]
    /// follows and [`render_lifecycle_dot`] iterates, so the emitted
    /// artifact stays diff-stable across runs.
    pub const ALL: &'static [QuarantineEvent] = &[
        QuarantineEvent::Quarantine,
        QuarantineEvent::RecordCleanScan,
        QuarantineEvent::RejectFromScan,
        QuarantineEvent::RejectFromRetroactiveCuration,
        QuarantineEvent::RejectFromScanPolicyRetroactive,
        QuarantineEvent::BlockByCurator,
        QuarantineEvent::TombstoneFromCorruption,
        QuarantineEvent::Release,
        QuarantineEvent::CascadeProvenanceClearance,
        QuarantineEvent::FailScanIndeterminate,
        QuarantineEvent::ReEvaluate,
        QuarantineEvent::CompleteProvenance,
        QuarantineEvent::RepairProvenanceMisrejection,
        QuarantineEvent::SupersedeAbsentVerdict,
    ];

    /// Stable, human-readable label — the DOT edge label and the name used
    /// in guard failure messages. Mirrors the method name it represents.
    pub fn label(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::RecordCleanScan => "record_clean_scan",
            Self::RejectFromScan => "reject_from_scan",
            Self::RejectFromRetroactiveCuration => "reject_from_retroactive_curation",
            Self::RejectFromScanPolicyRetroactive => "reject_from_scan_policy_retroactive",
            Self::BlockByCurator => "block_by_curator",
            Self::TombstoneFromCorruption => "tombstone_from_corruption",
            Self::Release => "release",
            Self::CascadeProvenanceClearance => "cascade_provenance_clearance",
            Self::FailScanIndeterminate => "fail_scan_indeterminate",
            Self::ReEvaluate => "re_evaluate",
            Self::CompleteProvenance => "complete_provenance",
            Self::RepairProvenanceMisrejection => "repair_provenance_misrejection",
            Self::SupersedeAbsentVerdict => "supersede_absent_verdict",
        }
    }
}

// ---------------------------------------------------------------------------
// Cell classification — the compile-enforced source of truth
// ---------------------------------------------------------------------------

/// The classification of one `(event, state)` cell: either the event
/// refuses `state` outright, or it accepts it and reaches one or more of
/// the listed target states (more than one when an additional runtime
/// predicate — documented as the row's `required_triggers` — decides
/// between them; e.g. `ReEvaluate` from `Rejected` reaches `Quarantined`
/// **or** `Released` depending on whether the observation window has
/// elapsed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cell {
    Forbidden,
    Allowed(&'static [QuarantineStatus]),
}

/// Classify every `(event, state)` cell. **Exhaustive, no wildcard arm** —
/// `QuarantineStatus` and `QuarantineEvent` are both plain (non-`#[non_exhaustive]`)
/// enums, so adding a variant to either fails this function to COMPILE
/// until every new cell is consciously classified. This is the structural
/// guard: a state × event combination cannot silently default to
/// "forbidden" (a fail-open representation bug) or "allowed" (a fail-closed
/// invariant violation) — it must be written down here.
///
/// [`QUARANTINE_TRANSITIONS`] is cross-checked against this function by
/// `quarantine_transitions_table_matches_classification` (below) so the
/// hand-authored data table and this compile-enforced match cannot drift.
#[allow(clippy::match_same_arms)]
pub fn classify(event: QuarantineEvent, state: QuarantineStatus) -> Cell {
    use Cell::{Allowed, Forbidden};
    use QuarantineStatus::{None as NoneSt, Quarantined, Rejected, Released, ScanIndeterminate};

    match event {
        QuarantineEvent::Quarantine => match state {
            NoneSt => Allowed(&[Quarantined]),
            Quarantined | Released | Rejected | ScanIndeterminate => Forbidden,
        },
        QuarantineEvent::RecordCleanScan => match state {
            NoneSt => Allowed(&[NoneSt]),
            Quarantined => Allowed(&[Quarantined]),
            Released | Rejected | ScanIndeterminate => Forbidden,
        },
        // `Released` is admissible with an extra conjunct the method
        // enforces (the row's `required_triggers`): the prior release
        // must have been automatic. An explicit Admin/Curator release
        // outweighs a later scan verdict and is refused there, not here
        // — the same shape `RepairProvenanceMisrejection` uses for its
        // two stream-derived conjuncts.
        QuarantineEvent::RejectFromScan => match state {
            NoneSt => Allowed(&[Rejected]),
            Quarantined => Allowed(&[Rejected]),
            Released => Allowed(&[Rejected]),
            ScanIndeterminate => Allowed(&[Rejected]),
            Rejected => Forbidden,
        },
        QuarantineEvent::RejectFromRetroactiveCuration => match state {
            Quarantined => Allowed(&[Rejected]),
            Released => Allowed(&[Rejected]),
            NoneSt | Rejected | ScanIndeterminate => Forbidden,
        },
        QuarantineEvent::RejectFromScanPolicyRetroactive => match state {
            Quarantined => Allowed(&[Quarantined, Rejected]),
            Released => Allowed(&[Released, Rejected]),
            NoneSt | Rejected | ScanIndeterminate => Forbidden,
        },
        QuarantineEvent::BlockByCurator => match state {
            NoneSt => Allowed(&[Rejected]),
            Quarantined => Allowed(&[Rejected]),
            Released => Allowed(&[Rejected]),
            Rejected | ScanIndeterminate => Forbidden,
        },
        QuarantineEvent::TombstoneFromCorruption => match state {
            NoneSt => Allowed(&[Rejected]),
            Quarantined => Allowed(&[Rejected]),
            Released => Allowed(&[Rejected]),
            ScanIndeterminate => Allowed(&[Rejected]),
            Rejected => Forbidden,
        },
        // `Rejected` is admissible with two extra conjuncts the method
        // enforces (the row's `required_triggers`): the pairing must be
        // the manual `(Curator, CuratorWaiver)` one — the unattended
        // timer and policy arms are refused there — and the recorded
        // rejection reason must be one `is_curator_overridable` admits.
        // Same shape `RejectFromScan` uses for its `Released` cell.
        QuarantineEvent::Release => match state {
            Quarantined => Allowed(&[Released]),
            ScanIndeterminate => Allowed(&[Released]),
            Rejected => Allowed(&[Released]),
            NoneSt | Released => Forbidden,
        },
        QuarantineEvent::CascadeProvenanceClearance => match state {
            Quarantined => Allowed(&[Quarantined]),
            NoneSt | Released | Rejected | ScanIndeterminate => Forbidden,
        },
        QuarantineEvent::FailScanIndeterminate => match state {
            NoneSt => Allowed(&[ScanIndeterminate]),
            Quarantined => Allowed(&[ScanIndeterminate]),
            Released | Rejected | ScanIndeterminate => Forbidden,
        },
        QuarantineEvent::ReEvaluate => match state {
            Rejected => Allowed(&[Quarantined, Released]),
            NoneSt | Quarantined | Released | ScanIndeterminate => Forbidden,
        },
        // Unguarded: every state is a valid entry point (see the variant
        // doc). Verified / VerifyIfPresent / Off / window-open / descendant
        // arms self-loop; the Rejected outcome and the unsigned-at-expiry
        // arm transition to Rejected — both reachable from any state.
        QuarantineEvent::CompleteProvenance => match state {
            NoneSt => Allowed(&[NoneSt, Rejected]),
            Quarantined => Allowed(&[Quarantined, Rejected]),
            Released => Allowed(&[Released, Rejected]),
            Rejected => Allowed(&[Rejected]),
            ScanIndeterminate => Allowed(&[ScanIndeterminate, Rejected]),
        },
        // Source-state guard only; the two stream-derived conjuncts
        // (no `ArtifactRejected`, and provenance evidence that the
        // rejection was never entitled to be terminal) are the
        // method's `required_triggers`, enforced in its body. Targets
        // `Quarantined` alone — never `Released`: the repair returns the
        // artifact to the hold and lets the ordinary release sweep make
        // the release decision under the live gate.
        QuarantineEvent::RepairProvenanceMisrejection => match state {
            Rejected => Allowed(&[Quarantined]),
            NoneSt | Quarantined | Released | ScanIndeterminate => Forbidden,
        },
        // Source-state guard only — the verdict's sign is the caller's
        // partition (the blocking half is `RejectFromScan`), exactly as
        // it is for `RecordCleanScan`. Targets `Quarantined` alone: the
        // artifact returns to the hold and the ordinary release sweep
        // decides under the live gate (ADR 0007, "A reached verdict
        // supersedes an absent one", clause 1). `Rejected` stays
        // `Forbidden` — a positive disproof is a statement about the
        // artifact; an absent verdict is a statement about hort's own
        // coverage, and only the second one is being withdrawn here.
        QuarantineEvent::SupersedeAbsentVerdict => match state {
            ScanIndeterminate => Allowed(&[Quarantined]),
            NoneSt | Quarantined | Released | Rejected => Forbidden,
        },
    }
}

// ---------------------------------------------------------------------------
// QUARANTINE_TRANSITIONS — the declared data table
// ---------------------------------------------------------------------------

/// One row of the declared transition table: `state × event → next +
/// required triggers`.
#[derive(Debug, Clone, Copy)]
pub struct QuarantineTransitionRow {
    pub event: QuarantineEvent,
    pub from: QuarantineStatus,
    /// Reachable target state(s). More than one entry means an additional
    /// runtime predicate — see `required_triggers` — decides which; never
    /// empty (an unreachable-but-present row is not represented — see
    /// [`classify`]'s `Forbidden` cells for that).
    pub to: &'static [QuarantineStatus],
    /// The predicates, beyond the source-state check, that the guard
    /// method still enforces in code — documentation only; the table does
    /// not execute these, the method bodies do (unchanged).
    pub required_triggers: &'static [&'static str],
}

/// The declared table. One row per `Allowed` cell in [`classify`] — see
/// `quarantine_transitions_table_matches_classification` for the
/// cross-check that keeps the two from drifting.
pub const QUARANTINE_TRANSITIONS: &[QuarantineTransitionRow] = &[
    QuarantineTransitionRow {
        event: QuarantineEvent::Quarantine,
        from: QuarantineStatus::None,
        to: &[QuarantineStatus::Quarantined],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RecordCleanScan,
        from: QuarantineStatus::None,
        to: &[QuarantineStatus::None],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RecordCleanScan,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Quarantined],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromScan,
        from: QuarantineStatus::None,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromScan,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromScan,
        from: QuarantineStatus::Released,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[
            "ReleaseOrigin::permits_scan_reblock() — the latest ArtifactReleased on the \
             artifact's stream must be Timer or PolicyReEvaluation (an automatic release, \
             which no operator reviewed); an explicit Admin or Curator release outweighs \
             every later scan verdict and is refused without mutating",
        ],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromScan,
        from: QuarantineStatus::ScanIndeterminate,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromRetroactiveCuration,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromRetroactiveCuration,
        from: QuarantineStatus::Released,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromScanPolicyRetroactive,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Quarantined, QuarantineStatus::Rejected],
        required_triggers: &[
            "ScanOutcome::Clean | ScanOutcome::FindingsRecorded(_) -> no-op \
             (stays Quarantined, no event)",
            "ScanOutcome::Reject(_) -> Rejected",
        ],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RejectFromScanPolicyRetroactive,
        from: QuarantineStatus::Released,
        to: &[QuarantineStatus::Released, QuarantineStatus::Rejected],
        required_triggers: &[
            "ScanOutcome::Clean | ScanOutcome::FindingsRecorded(_) -> no-op \
             (stays Released, no event)",
            "ScanOutcome::Reject(_) -> Rejected",
        ],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::BlockByCurator,
        from: QuarantineStatus::None,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::BlockByCurator,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::BlockByCurator,
        from: QuarantineStatus::Released,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::TombstoneFromCorruption,
        from: QuarantineStatus::None,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::TombstoneFromCorruption,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::TombstoneFromCorruption,
        from: QuarantineStatus::Released,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::TombstoneFromCorruption,
        from: QuarantineStatus::ScanIndeterminate,
        to: &[QuarantineStatus::Rejected],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::Release,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Released],
        required_triggers: RELEASE_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::Release,
        from: QuarantineStatus::ScanIndeterminate,
        to: &[QuarantineStatus::Released],
        required_triggers: RELEASE_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::Release,
        from: QuarantineStatus::Rejected,
        to: &[QuarantineStatus::Released],
        required_triggers: RELEASE_FROM_REJECTED_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::CascadeProvenanceClearance,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Quarantined],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::FailScanIndeterminate,
        from: QuarantineStatus::None,
        to: &[QuarantineStatus::ScanIndeterminate],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::FailScanIndeterminate,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::ScanIndeterminate],
        required_triggers: &[],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::ReEvaluate,
        from: QuarantineStatus::Rejected,
        to: &[QuarantineStatus::Quarantined, QuarantineStatus::Released],
        required_triggers: &[
            "the rejections in force on the stream (CondemnationsInForce, folded by the \
             caller from the stream it paired) must be non-empty and every one \
             scan-clearable (Scanner | ScanPolicyRetroactive), whichever is the latest — \
             CondemnationsInForce::check_re_judgement, ADR 0041 invariant #6(a), else Err \
             without mutating",
            "quarantine_deadline > now -> re-quarantine (Quarantined), window preserved",
            "quarantine_deadline <= now -> Released only if provenance in \
             {NotRequired, Cleared} AND curation == Cleared (ADR 0041 invariant #6(b)(c))",
        ],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::CompleteProvenance,
        from: QuarantineStatus::None,
        to: &[QuarantineStatus::None, QuarantineStatus::Rejected],
        required_triggers: COMPLETE_PROVENANCE_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::CompleteProvenance,
        from: QuarantineStatus::Quarantined,
        to: &[QuarantineStatus::Quarantined, QuarantineStatus::Rejected],
        required_triggers: COMPLETE_PROVENANCE_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::CompleteProvenance,
        from: QuarantineStatus::Released,
        to: &[QuarantineStatus::Released, QuarantineStatus::Rejected],
        required_triggers: COMPLETE_PROVENANCE_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::CompleteProvenance,
        from: QuarantineStatus::Rejected,
        to: &[QuarantineStatus::Rejected],
        required_triggers: COMPLETE_PROVENANCE_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::CompleteProvenance,
        from: QuarantineStatus::ScanIndeterminate,
        to: &[
            QuarantineStatus::ScanIndeterminate,
            QuarantineStatus::Rejected,
        ],
        required_triggers: COMPLETE_PROVENANCE_TRIGGERS,
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::RepairProvenanceMisrejection,
        from: QuarantineStatus::Rejected,
        to: &[QuarantineStatus::Quarantined],
        required_triggers: &[
            "nothing in force — CondemnationsInForce over the complete paired stream \
             holds no rejection; a rejection still in force (a legacy corruption \
             tombstone included) is a genuine condemnation and is refused, while one a \
             competent authority has since lifted no longer condemns",
            "ProvenanceRejectionEvidence::{Contradicted, NeverTerminal} — the stream's \
             provenance evidence establishes that this terminalisation was never valid: \
             either a ProvenanceVerified contradicts the rejection, or the only \
             provenance verdict on the stream is a ProvenanceRejected{Unsigned}, which \
             is a statement about a point in time and may never be terminal (ADR 0039 \
             D1). A positive disproof with no adjacent, same-correlation \
             ArtifactRejected{Provenance} companion of its own is refused whatever \
             verification the stream carries; so are a paired disproof with no \
             verification, and a stream with no provenance verdict at all",
        ],
    },
    QuarantineTransitionRow {
        event: QuarantineEvent::SupersedeAbsentVerdict,
        from: QuarantineStatus::ScanIndeterminate,
        to: &[QuarantineStatus::Quarantined],
        required_triggers: &[],
    },
];

/// Who may trigger [`QuarantineEvent::Release`] — the pairing rule every
/// source state shares, stated once so the two row sets below cannot
/// drift on it.
const RELEASE_PAIRING_TRIGGER: &str =
    "authorized only for (Timer, ScanSucceeded|ScanCleared|ScanWaived|ScanRecorded) \
     with provenance cleared/not-required, (Curator, CuratorWaiver) — the one \
     manual authority — or (PolicyReEvaluation, PolicyReEvaluation); every other \
     (reason, authz) pair is denied at the authorization step, independent of \
     source state, ReleaseReason::Admin included (no path mints it)";

/// The rejection axis, which binds a [`QuarantineEvent::Release`] from
/// every source state — a held row can carry a rejection a re-evaluation
/// did not lift — stated once for both row sets below.
const RELEASE_AXIS_TRIGGER: &str =
    "the rejections in force on the stream (CondemnationsInForce, folded by the caller \
     from the stream it paired — every reason recorded by an ArtifactRejected and not \
     since lifted, not only the latest) must admit the release, through \
     CondemnationsInForce::check_release: refused with InvalidState when a rejection no \
     waive lifts (Corruption, Admin) is in force, the message naming every such axis \
     once in a stable order; when the authority is unattended and anything is in force; \
     and when the row is Rejected and nothing is in force";

/// Who may trigger [`QuarantineEvent::Release`] from the two states every
/// pairing reaches. This list — not a second event variant — is where the
/// table states which authorities reach it.
const RELEASE_TRIGGERS: &[&str] = &[RELEASE_PAIRING_TRIGGER, RELEASE_AXIS_TRIGGER];

/// The same pairing rule, the conjunct that makes `Rejected` the manual
/// authority's own source state, and the rejection axis every source state
/// shares (ADR 0007, "The axis boundary for a `Rejected` artifact").
const RELEASE_FROM_REJECTED_TRIGGERS: &[&str] = &[
    RELEASE_PAIRING_TRIGGER,
    "only (Curator, CuratorWaiver) reaches this source state — (Timer, _) and \
     (PolicyReEvaluation, PolicyReEvaluation) are refused with InvalidState here, \
     because an override of a recorded verdict is a human decision taken with that \
     verdict in view and both of those run unattended; the unattended exit from a \
     rejection stays ReEvaluate",
    RELEASE_AXIS_TRIGGER,
];

const COMPLETE_PROVENANCE_TRIGGERS: &[&str] = &[
    "ProvenanceOutcome::Verified -> no-op (status unchanged, success record only)",
    "ProvenanceOutcome::Rejected (positive disproof) -> Rejected, ProvenanceRejected + ArtifactRejected",
    "ProvenanceOutcome::NoAttestation -> no-op in every mode (Required: held Quarantined/Pending)",
    "ProvenanceOutcome::Indeterminate (the check could not run) -> no-op in every mode, \
     identical to NoAttestation (Required: held Quarantined/Pending); our own failure \
     proves nothing about the artifact, so nothing terminalises",
];

// ---------------------------------------------------------------------------
// Lookup — what the refactored guard methods consult
// ---------------------------------------------------------------------------

/// Look up the reachable target state set for `(event, from)`. `None` means
/// the event refuses `from` outright — the guard method's existing
/// `Err(...)` branch. `Some(targets)` means the state check passes; the
/// method's own logic (unchanged) still decides which member of `targets`
/// is reached and appends the matching event, if any.
pub fn allowed_targets(
    event: QuarantineEvent,
    from: QuarantineStatus,
) -> Option<&'static [QuarantineStatus]> {
    QUARANTINE_TRANSITIONS
        .iter()
        .find(|row| row.event == event && row.from == from)
        .map(|row| row.to)
}

// ---------------------------------------------------------------------------
// DOT rendering (backlog 090 item 4)
// ---------------------------------------------------------------------------

/// Render the table as a Graphviz DOT digraph. Deterministic: iterates
/// [`QuarantineEvent::ALL`] then [`QuarantineStatus`] in a fixed order, so
/// two runs over the same table produce byte-identical output — the
/// generated-artifact drift guard (`crates/hort-domain/tests/lifecycle_dot_artifact.rs`)
/// depends on this.
///
/// Self-loop-only edges (`to == [from]`, no lifecycle-visible transition —
/// e.g. a clean scan recorded while `Quarantined`) are omitted: the graph
/// shows state CHANGES, not every guard method that can be called without
/// effect. An event with both a self-loop and a real transition in its
/// `to` set (e.g. `RejectFromScanPolicyRetroactive`) draws only the real
/// edge.
pub fn render_lifecycle_dot() -> String {
    let mut out = String::new();
    out.push_str(
        "// AUTO-GENERATED — do not hand-edit.\n\
         //\n\
         // Rendered by `hort_domain::entities::quarantine_transitions::render_lifecycle_dot`\n\
         // from the declared `QUARANTINE_TRANSITIONS` table (backlog 090, #135 item 2).\n\
         // Regenerate after any table change; the drift guard\n\
         // `crates/hort-domain/tests/lifecycle_dot_artifact.rs` fails CI if this file\n\
         // and the table disagree. Self-loop-only transitions (a guard method that\n\
         // accepts a state but leaves it unchanged) are omitted — see the render\n\
         // function's doc comment.\n",
    );
    out.push_str("digraph ArtifactQuarantineLifecycle {\n");
    out.push_str("    rankdir=LR;\n");
    out.push_str("    node [shape=box];\n");
    for state in ALL_STATUSES {
        out.push_str(&format!("    \"{}\";\n", state));
    }
    for &event in QuarantineEvent::ALL {
        for &from in ALL_STATUSES {
            let Cell::Allowed(targets) = classify(event, from) else {
                continue;
            };
            for &to in targets {
                if to == from {
                    continue;
                }
                out.push_str(&format!(
                    "    \"{from}\" -> \"{to}\" [label=\"{}\"];\n",
                    event.label()
                ));
            }
        }
    }
    out.push_str("}\n");
    out
}

const ALL_STATUSES: &[QuarantineStatus] = &[
    QuarantineStatus::None,
    QuarantineStatus::Quarantined,
    QuarantineStatus::Released,
    QuarantineStatus::Rejected,
    QuarantineStatus::ScanIndeterminate,
];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-check: [`QUARANTINE_TRANSITIONS`] and the compile-enforced
    /// [`classify`] match must agree on every `(event, state)` cell. A
    /// drift here means the hand-authored table and the exhaustive match
    /// disagree — exactly the STOP-and-report condition the directive
    /// names (a table found to diverge from the guard it represents).
    #[test]
    fn table_matches_classification_exhaustively() {
        for &event in QuarantineEvent::ALL {
            for &state in ALL_STATUSES {
                let classified = classify(event, state);
                let from_table = allowed_targets(event, state);
                match classified {
                    Cell::Forbidden => assert_eq!(
                        from_table, None,
                        "classify({event:?}, {state:?}) says Forbidden but \
                         QUARANTINE_TRANSITIONS has a row for it"
                    ),
                    Cell::Allowed(targets) => assert_eq!(
                        from_table,
                        Some(targets),
                        "classify({event:?}, {state:?}) says Allowed({targets:?}) but \
                         QUARANTINE_TRANSITIONS disagrees ({from_table:?})"
                    ),
                }
            }
        }
    }

    /// Every table row's `to` set is non-empty (a present-but-unreachable
    /// row is not a valid representation — see `classify`'s `Forbidden`
    /// for that) and every row's `(event, from)` pair is unique (no
    /// duplicate cells).
    #[test]
    fn every_row_nonempty_and_unique() {
        let mut seen: Vec<(QuarantineEvent, QuarantineStatus)> = Vec::new();
        for row in QUARANTINE_TRANSITIONS {
            assert!(
                !row.to.is_empty(),
                "row {:?}/{:?} has an empty `to` set",
                row.event,
                row.from
            );
            let key = (row.event, row.from);
            assert!(
                !seen.contains(&key),
                "duplicate row for {:?}/{:?}",
                row.event,
                row.from
            );
            seen.push(key);
        }
    }

    #[test]
    fn allowed_targets_none_for_forbidden_cell() {
        assert_eq!(
            allowed_targets(QuarantineEvent::Quarantine, QuarantineStatus::Quarantined),
            None
        );
    }

    #[test]
    fn allowed_targets_some_for_allowed_cell() {
        assert_eq!(
            allowed_targets(QuarantineEvent::Quarantine, QuarantineStatus::None),
            Some(&[QuarantineStatus::Quarantined][..])
        );
    }

    /// The new arm, stated positively and negatively in one place:
    /// `SupersedeAbsentVerdict` accepts exactly `ScanIndeterminate` and
    /// reaches exactly `Quarantined` — never `Released`, which is what
    /// keeps the release decision with the ordinary sweep's gate (ADR
    /// 0007, "A reached verdict supersedes an absent one", clause 1).
    /// **`None` is a start state, never a destination.** No event moves
    /// an artifact out of a non-`None` status back into `None`, over the
    /// whole table.
    ///
    /// That is half of "a `None`-status artifact carries no window", and
    /// the half a table can answer. The other half is that every write of
    /// `quarantine_window_start` moves the status to `Quarantined` —
    /// pinned beside the writes themselves
    /// (`artifact.rs::every_anchor_write_leaves_the_artifact_quarantined`),
    /// and structurally by the anchor-write census in
    /// `crates/hort-app/tests/quarantine_anchor_is_artifact_time.rs`.
    /// Together they are why a `None` status is already the stronger
    /// statement: the provenance orchestrator's bounded requeue used to
    /// conjoin both (`quarantine_status == None && quarantine_window_start
    /// .is_none()`), which read as two independent facts about an artifact
    /// and was one — and made `quarantine_window_start` carry a second
    /// meaning ("this artifact was never quarantined") beside its real one
    /// ("a window is in force since").
    ///
    /// A `RecordCleanScan`-from-`None` self-loop is not a hit: the status
    /// it "targets" is the one it came in with, and nothing transitioned.
    #[test]
    fn no_transition_returns_an_artifact_to_the_none_status() {
        let offenders: Vec<String> = QUARANTINE_TRANSITIONS
            .iter()
            .filter(|row| row.from != QuarantineStatus::None)
            .filter(|row| row.to.contains(&QuarantineStatus::None))
            .map(|row| format!("{:?} from {}", row.event, row.from))
            .collect();

        assert!(
            offenders.is_empty(),
            "no event may return an artifact to the `None` status: a row that already \
             carries a quarantine window would then read as one that never had one, and \
             every reader that treats a `None` status as \"never quarantined\" — the \
             provenance orchestrator's bounded requeue among them — would be answering \
             about the wrong artifact. {} offending row(s): {}",
            offenders.len(),
            offenders.join(", ")
        );

        // Counter-assertion: the filter is reading a real table, and the
        // `None` source state really is present in it — so the test
        // cannot pass by having matched nothing at all.
        assert!(
            QUARANTINE_TRANSITIONS
                .iter()
                .any(|row| row.from != QuarantineStatus::None),
            "the table holds no row with a non-`None` source state, so the assertion \
             above examined an empty set"
        );
        assert!(
            QUARANTINE_TRANSITIONS
                .iter()
                .any(|row| row.from == QuarantineStatus::None),
            "the table holds no `None`-source row, so `QuarantineStatus::None` is not \
             the variant this test thinks it is"
        );
    }

    /// Every other source state is `Forbidden`, `Rejected` included:
    /// withdrawing an absent verdict must not withdraw a recorded one.
    #[test]
    fn supersede_absent_verdict_accepts_only_scan_indeterminate() {
        assert_eq!(
            allowed_targets(
                QuarantineEvent::SupersedeAbsentVerdict,
                QuarantineStatus::ScanIndeterminate
            ),
            Some(&[QuarantineStatus::Quarantined][..])
        );
        for from in [
            QuarantineStatus::None,
            QuarantineStatus::Quarantined,
            QuarantineStatus::Released,
            QuarantineStatus::Rejected,
        ] {
            assert_eq!(
                allowed_targets(QuarantineEvent::SupersedeAbsentVerdict, from),
                None,
                "SupersedeAbsentVerdict must refuse {from}"
            );
        }
    }

    /// The blocking half of the same amendment: `RejectFromScan` now
    /// reaches `Rejected` from `ScanIndeterminate`, and `Rejected` stays
    /// `Forbidden` for it.
    #[test]
    fn reject_from_scan_reaches_rejected_from_scan_indeterminate() {
        assert_eq!(
            allowed_targets(
                QuarantineEvent::RejectFromScan,
                QuarantineStatus::ScanIndeterminate
            ),
            Some(&[QuarantineStatus::Rejected][..])
        );
        assert_eq!(
            allowed_targets(QuarantineEvent::RejectFromScan, QuarantineStatus::Rejected),
            None
        );
    }

    /// The two events stay distinct, which is the reason the new one
    /// exists: `RecordCleanScan` is the guard for a scan observation
    /// that does **not** transition the artifact, so it must keep
    /// refusing `ScanIndeterminate` rather than acquiring a second
    /// meaning.
    #[test]
    fn record_clean_scan_still_refuses_scan_indeterminate() {
        assert_eq!(
            allowed_targets(
                QuarantineEvent::RecordCleanScan,
                QuarantineStatus::ScanIndeterminate
            ),
            None
        );
    }

    #[test]
    fn event_label_is_stable_and_non_empty() {
        for &event in QuarantineEvent::ALL {
            assert!(!event.label().is_empty());
        }
    }

    #[test]
    fn render_lifecycle_dot_is_deterministic() {
        assert_eq!(render_lifecycle_dot(), render_lifecycle_dot());
    }

    #[test]
    fn render_lifecycle_dot_contains_every_state_node_and_omits_self_loops() {
        let dot = render_lifecycle_dot();
        assert!(dot.starts_with("// AUTO-GENERATED"));
        assert!(dot.contains("digraph ArtifactQuarantineLifecycle {\n"));
        for state in ALL_STATUSES {
            assert!(dot.contains(&format!("\"{state}\";")));
        }
        // record_clean_scan is a pure self-loop event — it must never
        // appear as an edge label.
        assert!(!dot.contains("record_clean_scan"));
        // reject_from_scan is a real Quarantined -> Rejected edge.
        assert!(dot.contains("\"quarantined\" -> \"rejected\" [label=\"reject_from_scan\"]"));
        // The exit from `scan_indeterminate` the ADR 0007 amendment
        // opened — a real edge, so the graph must carry it.
        assert!(dot.contains(
            "\"scan_indeterminate\" -> \"quarantined\" [label=\"supersede_absent_verdict\"]"
        ));
        assert!(dot.ends_with("}\n"));
    }
}
