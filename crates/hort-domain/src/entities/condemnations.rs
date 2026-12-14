//! The rejections **in force** on an artifact — the evidence every
//! authority decision on the rejection axis is taken from.
//!
//! # Why a set, and not the latest reason
//!
//! An artifact can carry more than one recorded rejection at once:
//! `CompleteProvenance` is admitted from `Rejected`, so a disproving
//! provenance verification lands an `ArtifactRejected(Provenance)` on top
//! of whatever condemned the artifact first — a corruption tombstone
//! included. Reading "the latest `ArtifactRejected`" collapses that set to
//! its youngest member, and an axis the system deliberately refuses to let
//! a curator waive (`Corruption`, `Admin`) stops being refused the moment a
//! waivable rejection lands over it. So the decisions that admit a release
//! or a scan re-judgement read the whole set, through this type.
//!
//! # What the type carries
//!
//! - **Every reason in force, kept distinct.** A boolean summary cannot
//!   name each axis an operator must know about, and the refusal messages
//!   name them all.
//! - **Whether an `ArtifactRejected` was ever observed.** The set alone
//!   cannot tell a coherent empty answer from an incoherent one: the same
//!   empty set accompanies an ordinary held row and a `Rejected` row whose
//!   stream records no reason in force. The entity combines this evidence
//!   with its own `quarantine_status` — a `Rejected` row with nothing in
//!   force is refused, an ordinary held row keeps its release authority.
//!
//! # How it is built
//!
//! By [`CondemnationsInForce::observe`], one event at a time, in stream
//! order. The application layer folds an artifact's complete paired stream
//! through it once and hands the one value to every decision that reads
//! it; nothing here reads a store.
//!
//! Condemnations are read from `ArtifactRejected` events and from one axis
//! event besides: an `ArtifactCorrupted` puts
//! [`RejectionReason::Corruption`] in force whether or not its stream also
//! carries the `ArtifactRejected{Corruption}` companion. Corruption is a
//! measured fact about the bytes whose terminal effect never depended on
//! configuration, and every `ArtifactCorrupted` a production path appends
//! comes from the one transition that condemns
//! (`Artifact::tombstone_from_corruption`), so the fold reconstructs a
//! condemnation that was really taken. The provenance axis is
//! deliberately **not** reconstructed: a legacy `ProvenanceRejected` can
//! record an unsigned, point-in-time finding whose terminal effect
//! depended on the historical mode and window, so the event alone cannot
//! establish that a terminal condemnation occurred, and reconstructing it
//! could condemn an artifact that was legitimately only held. A
//! historical condemnation on any axis other than corruption with no
//! `ArtifactRejected` companion stays invisible to the fold, which is why
//! a `Rejected` row with nothing in force is refused rather than
//! reconstructed.
//!
//! The axis predicates are [`is_curator_overridable`] and
//! [`is_scan_clearable`], consulted here and never restated.

use crate::entities::artifact::{is_curator_overridable, is_scan_clearable, QuarantineStatus};
use crate::error::{DomainError, DomainResult};
use crate::events::{DomainEvent, RejectionReason, ReleaseReason};

/// The condemnations in force on one artifact, and whether its stream has
/// ever recorded one. See the [module documentation](self).
///
/// A condemnation is **in force** from the `ArtifactRejected` that
/// recorded it — or, on the corruption axis, from the `ArtifactCorrupted`
/// that did — until an event lifts it on its own axis. The census of what
/// lifts one is every transition out of `Rejected` the domain has, each
/// decided from the event that records it and not from the entity guard
/// that admitted it:
///
/// - **`ArtifactReleased { released_by: Curator }`** — the manual waive.
///   It lifts every condemnation the curator's instrument reaches
///   ([`is_curator_overridable`]) and no other: a condemnation it was not
///   entitled to lift stays in force even if a release event names it,
///   because the fold does not take the entity's admission of the waive as
///   evidence that the waive was entitled.
/// - **An accepted re-judgement** — an `ArtifactReEvaluated` whose trigger
///   re-derived a scan verdict, that returned the artifact from
///   `Rejected`, decided on a set that was non-empty and entirely
///   scan-clearable ([`Self::is_re_judgeable`]). It lifts them all.
/// - **Everything else lifts nothing.** `Timer` and `Admin` releases are
///   refused from `Rejected`, a `PolicyReEvaluation` release is the
///   companion of an `ArtifactReEvaluated` that carries the decision
///   itself, and a refused `ArtifactReEvaluated` (the
///   provenance-misrejection repair's included) leaves the set standing.
///
/// Every fact is **sticky across `ScanCompleted`**: a rescan of a rejected
/// artifact appends a `ScanCompleted` and withholds the `ArtifactRejected`,
/// so a condemnation older than the latest scan can be the one in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CondemnationsInForce {
    /// Every reason recorded by an `ArtifactRejected` (or, for corruption,
    /// an `ArtifactCorrupted`) and not yet lifted, in the order the stream
    /// recorded them. Two rejections on one axis are two entries, except
    /// corruption, which is one fact however many times it is recorded
    /// (see [`Self::condemn`]); the operator-facing renderings deduplicate.
    in_force: Vec<RejectionReason>,
    /// At least one `ArtifactRejected` has been observed, lifted or not.
    ever_rejected: bool,
}

impl CondemnationsInForce {
    /// Fold `events` — an artifact's stream, in stream order — into the
    /// condemnations in force at its tail.
    ///
    /// This is the **only** constructor. There is deliberately no named
    /// empty value and no `Default`: the decisions that read this type take
    /// it as a mandatory parameter so that every one of them is handed
    /// evidence, and a ready-made "nothing observed" would be the one way
    /// to satisfy that parameter without reading a stream. The answer for
    /// a stream with nothing on the rejection axis is what this fold
    /// returns for it.
    pub fn from_events<'a>(events: impl IntoIterator<Item = &'a DomainEvent>) -> Self {
        let mut condemnations = Self {
            in_force: Vec::new(),
            ever_rejected: false,
        };
        for event in events {
            condemnations.observe(event);
        }
        condemnations
    }

    /// Apply one event, in stream order. Returns `true` exactly when the
    /// event is an **accepted re-judgement** — the one fact a fold over the
    /// same stream for the scan axis needs from this one, returned rather
    /// than re-derived so the two cannot disagree about it.
    ///
    /// An `ArtifactReEvaluated` is decided on the set as of just before it;
    /// only an accepted one then lifts it, so a refused re-judgement leaves
    /// the set standing and two consecutive re-judgements each answer for
    /// the episode they close.
    pub fn observe(&mut self, event: &DomainEvent) -> bool {
        match event {
            DomainEvent::ArtifactRejected(rejected) => {
                self.ever_rejected = true;
                self.condemn(&rejected.rejected_by);
                false
            }
            // A corruption tombstone is a condemnation on the corruption
            // axis whether or not its stream carries the companion: a
            // tombstone written before `tombstone_from_corruption` appended
            // `ArtifactRejected{Corruption}` carries this event alone.
            //
            // Safe by census, not by type. The census is of production
            // transition emitters: the variant has exactly one,
            // `Artifact::tombstone_from_corruption`, whose only target is
            // `Rejected` (reached from the CAS-mismatch arm of the scrub),
            // so every `ArtifactCorrupted` a production path put on a
            // stream marks an artifact that transition condemned. Test
            // fixtures construct the variant directly, and a persisted
            // event is replayed here without passing through any
            // constructor, so a future direct append would need a new
            // census. That is also why this arm reads the event alone and
            // does not infer the companion from what the current producer
            // writes.
            //
            // Nothing lifts it: `is_curator_overridable` and
            // `is_scan_clearable` both refuse `Corruption`, so a waive and a
            // re-judgement leave it in force — a legacy tombstone is as
            // permanently unwaivable as a current one. `ever_rejected` is
            // deliberately untouched: it records an `ArtifactRejected`, and
            // this is not one.
            DomainEvent::ArtifactCorrupted(_) => {
                self.condemn(&RejectionReason::Corruption);
                false
            }
            DomainEvent::ArtifactReleased(released) => {
                self.release(&released.released_by);
                false
            }
            DomainEvent::ArtifactReEvaluated(re)
                if re.trigger.re_derives_scan_verdict()
                    && re.previous_status == QuarantineStatus::Rejected
                    && self.is_re_judgeable() =>
            {
                self.in_force.clear();
                true
            }
            _ => false,
        }
    }

    /// Put `reason` in force.
    ///
    /// The corruption axis is pushed **idempotently**, and only it: a
    /// tombstone written since the companion existed carries
    /// `ArtifactCorrupted` **and** `ArtifactRejected{Corruption}` in one
    /// append, and the two events are one fact — these bytes disagree with
    /// the hash naming them — recorded twice, not two condemnations.
    /// Nothing lifts corruption, so a corruption entry already in force is
    /// always that same fact. Every other axis keeps one entry per
    /// recorded rejection; the operator-facing renderings deduplicate.
    fn condemn(&mut self, reason: &RejectionReason) {
        if *reason == RejectionReason::Corruption && self.in_force.contains(reason) {
            return;
        }
        self.in_force.push(reason.clone());
    }

    /// An `ArtifactReleased` with origin `released_by`. Wildcard-free, so a
    /// new [`ReleaseReason`] is a compile error here and has to be
    /// classified as lifting or not.
    fn release(&mut self, released_by: &ReleaseReason) {
        match released_by {
            // What survives a waive is exactly what it was not entitled to
            // lift.
            ReleaseReason::Curator => self
                .in_force
                .retain(|reason| !is_curator_overridable(Some(reason))),
            ReleaseReason::Timer | ReleaseReason::Admin | ReleaseReason::PolicyReEvaluation => {}
        }
    }

    /// The reasons in force, in the order the stream recorded them.
    pub fn in_force(&self) -> &[RejectionReason] {
        &self.in_force
    }

    /// Has the stream ever recorded an `ArtifactRejected`, lifted or not?
    pub fn ever_rejected(&self) -> bool {
        self.ever_rejected
    }

    /// Is anything in force?
    pub fn any_in_force(&self) -> bool {
        !self.in_force.is_empty()
    }

    /// May a re-judgement of the scan evidence clear what is in force?
    /// Something is in force, and **all** of it is scan-clearable
    /// ([`is_scan_clearable`]) — a condemnation from any other axis that
    /// nothing entitled to lift it has lifted is never cleared by a
    /// re-judgement, whichever `ArtifactRejected` is the latest.
    pub fn is_re_judgeable(&self) -> bool {
        self.any_in_force()
            && self
                .in_force
                .iter()
                .all(|reason| is_scan_clearable(Some(reason)))
    }

    /// The wire kinds of every reason in force a curator's waive may
    /// **not** lift, deduplicated, in the stable order of
    /// [`RejectionReason::ALL_KIND_SAMPLES`] — the operator-facing name of
    /// each unwaivable axis, and nothing else: no curator id, no rule id,
    /// no free-text reason.
    pub fn unwaivable_kinds(&self) -> Vec<&'static str> {
        Self::kinds_where(&self.in_force, |reason| {
            !is_curator_overridable(Some(reason))
        })
    }

    /// The wire kinds of every reason in force, deduplicated, in the same
    /// stable order as [`Self::unwaivable_kinds`].
    pub fn in_force_kinds(&self) -> Vec<&'static str> {
        Self::kinds_where(&self.in_force, |_| true)
    }

    fn kinds_where(
        in_force: &[RejectionReason],
        selected: impl Fn(&RejectionReason) -> bool,
    ) -> Vec<&'static str> {
        RejectionReason::ALL_KIND_SAMPLES
            .iter()
            .map(RejectionReason::wire_kind)
            .filter(|kind| {
                in_force
                    .iter()
                    .any(|reason| reason.wire_kind() == *kind && selected(reason))
            })
            .collect()
    }

    /// **The one answer to "does the rejection axis refuse this release?"**
    /// — read by `Artifact::release` and by every application-layer
    /// pre-flight that must agree with it in advance, so the two can never
    /// disagree about a row.
    ///
    /// `status` is the row's own status; `manual` is whether the release is
    /// the curator's waive, the one authority that lifts anything. Refused,
    /// from **every** source state, when:
    ///
    /// 1. **An unwaivable condemnation is in force.** No release lifts it,
    ///    so a release over it leaves a `Released` artifact condemned. The
    ///    message names every such axis, deduplicated, in stable order.
    /// 2. **The row is `Rejected` and nothing is in force.** A rejected row
    ///    whose stream records no reason in force is incoherent, not an
    ///    open door — whether the stream never recorded one (ADR 0039's D6
    ///    illegal state, or a historical condemnation without its
    ///    `ArtifactRejected` companion) or recorded only reasons that were
    ///    since lifted. Guessing from an absent reason would override
    ///    whatever axis actually condemned the artifact.
    /// 3. **An unattended release meets anything in force.** The timer and
    ///    the policy pass lift nothing, so a held row with a condemnation
    ///    still in force — one a re-evaluation moved into the hold without
    ///    being entitled to lift it — stays held.
    ///
    /// A held or never-rejected row with nothing in force passes, and so
    /// does one whose condemnations an earlier waive or re-judgement
    /// lifted: lifting is what returns the row to the ordinary release
    /// authority, and an earlier valid waive is not a permanent block.
    ///
    /// Every refusal is [`DomainError::InvalidState`]: an operator can POST
    /// a waive against an artifact in any state, so each is a
    /// caller-reachable state precondition (409, ADR 0025).
    pub fn check_release(&self, status: QuarantineStatus, manual: bool) -> DomainResult<()> {
        let unwaivable = self.unwaivable_kinds();
        if !unwaivable.is_empty() {
            let axes = render_axes(&unwaivable);
            return Err(DomainError::InvalidState(if manual {
                format!(
                    "cannot release artifact in state {status}: a curator's waive does not \
                     reach {axes} in force on this artifact. The waive reaches the scan, \
                     curation and provenance axes, because on each of them the curator's own \
                     comparison — this content hash against the publisher's release page — \
                     answers the question the rejection asked. It cannot reach bytes that \
                     disagree with the hash naming them (corruption: the comparison confirms \
                     nothing and the read fails verification regardless, so recovery means \
                     re-ingesting the restored blob), a rejection no production path mints \
                     (admin does not make domain verdicts), or a rejection with no recorded \
                     reason at all"
                )
            } else {
                format!(
                    "cannot release artifact in state {status}: {axes} in force on this \
                     artifact, which no release lifts"
                )
            }));
        }
        if status == QuarantineStatus::Rejected && !self.any_in_force() {
            return Err(DomainError::InvalidState(format!(
                "cannot release artifact in state {status}: {}",
                self.describe_empty_rejection()
            )));
        }
        if !manual && self.any_in_force() {
            return Err(DomainError::InvalidState(format!(
                "cannot release artifact in state {status}: {} in force on this artifact, and \
                 an unattended release lifts no rejection — only a curator's waive or a \
                 re-judgement of the scan evidence does",
                render_axes(&self.in_force_kinds())
            )));
        }
        Ok(())
    }

    /// **The one answer to "may a re-judgement of the scan evidence clear
    /// this rejected artifact?"** — read by `Artifact::re_evaluate` and by
    /// the application layer's derivation ahead of it, and the same
    /// question the scan-axis fold asks before it accepts a re-judgement
    /// ([`Self::is_re_judgeable`]).
    ///
    /// Refused with [`DomainError::Invariant`] — the shape the re-evaluation
    /// pass already treats as "ineligible, stays `Rejected`" (ADR 0041
    /// invariant #6(a)) — naming every axis in force, or the absence of
    /// one.
    pub fn check_re_judgement(&self) -> DomainResult<()> {
        if self.is_re_judgeable() {
            return Ok(());
        }
        let why = if self.any_in_force() {
            format!(
                "{} in force, and only scan-axis rejections (scanner, \
                 scan_policy_retroactive) are scan-clearable",
                render_axes(&self.in_force_kinds())
            )
        } else {
            self.describe_empty_rejection()
        };
        Err(DomainError::Invariant(format!(
            "cannot scan-re-evaluate rejected artifact: {why} (ADR 0041 invariant #6)"
        )))
    }

    /// The operator-facing description of a rejection with nothing in
    /// force. Both forms carry the phrase "no recorded reason".
    fn describe_empty_rejection(&self) -> String {
        if self.ever_rejected {
            "a rejection with no recorded reason in force — every rejection its stream \
             records has been lifted, so the row's status and its stream disagree"
                .to_string()
        } else {
            "a rejection with no recorded reason — its stream records no rejection at all"
                .to_string()
        }
    }
}

/// `"a corruption rejection"`, `"the admin and corruption rejections"`,
/// `"the admin, curator and corruption rejections"`.
fn render_axes(kinds: &[&'static str]) -> String {
    match kinds {
        [] => "no rejection".to_string(),
        [one] => format!("a {one} rejection"),
        [init @ .., last] => format!("the {} and {last} rejections", init.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use uuid::Uuid;

    use crate::events::ReEvaluationTrigger;
    use crate::events::{ArtifactReEvaluated, ArtifactRejected, ArtifactReleased};

    fn rejected(reason: RejectionReason) -> DomainEvent {
        DomainEvent::ArtifactRejected(ArtifactRejected {
            artifact_id: Uuid::nil(),
            rejected_by: reason,
            reason: "fixture".into(),
        })
    }

    fn released(by: ReleaseReason) -> DomainEvent {
        let attributed = matches!(by, ReleaseReason::Curator | ReleaseReason::Admin);
        DomainEvent::ArtifactReleased(ArtifactReleased {
            artifact_id: Uuid::nil(),
            released_by: by,
            released_by_user_id: attributed.then(|| Uuid::from_u128(7)),
            justification: attributed.then(|| "fixture".to_string()),
        })
    }

    fn re_evaluated(trigger: ReEvaluationTrigger, previous: QuarantineStatus) -> DomainEvent {
        DomainEvent::ArtifactReEvaluated(ArtifactReEvaluated {
            artifact_id: Uuid::nil(),
            policy_id: Uuid::nil(),
            trigger,
            previous_status: previous,
            new_status: QuarantineStatus::Quarantined,
        })
    }

    fn policy_updated() -> ReEvaluationTrigger {
        ReEvaluationTrigger::PolicyUpdated {
            policy_id: Uuid::from_u128(1),
        }
    }

    fn fold(events: &[DomainEvent]) -> CondemnationsInForce {
        CondemnationsInForce::from_events(events)
    }

    fn curator(id: u128) -> RejectionReason {
        RejectionReason::Curator {
            curator_id: Uuid::from_u128(id),
        }
    }

    #[test]
    fn nothing_observed_is_an_empty_never_rejected_set() {
        let c = fold(&[]);
        assert!(c.in_force().is_empty());
        assert!(!c.any_in_force());
        assert!(!c.ever_rejected());
        assert!(!c.is_re_judgeable());
    }

    #[test]
    fn every_rejection_stays_in_force_not_only_the_latest() {
        let c = fold(&[
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Provenance),
        ]);
        assert_eq!(
            c.in_force(),
            &[RejectionReason::Corruption, RejectionReason::Provenance]
        );
        assert!(c.ever_rejected());
        assert_eq!(c.unwaivable_kinds(), vec!["corruption"]);
    }

    #[test]
    fn a_curator_waive_lifts_exactly_what_it_may_lift() {
        let c = fold(&[
            rejected(RejectionReason::Admin),
            rejected(RejectionReason::Provenance),
            rejected(curator(1)),
            released(ReleaseReason::Curator),
        ]);
        assert_eq!(c.in_force(), &[RejectionReason::Admin]);
        assert!(c.ever_rejected());
    }

    #[test]
    fn no_release_but_the_curator_waive_lifts_anything() {
        for by in [
            ReleaseReason::Timer,
            ReleaseReason::Admin,
            ReleaseReason::PolicyReEvaluation,
        ] {
            let c = fold(&[rejected(RejectionReason::Scanner), released(by)]);
            assert_eq!(c.in_force(), &[RejectionReason::Scanner], "{by:?}");
        }
    }

    #[test]
    fn an_accepted_re_judgement_lifts_everything_and_reports_itself() {
        let mut c = fold(&[
            rejected(RejectionReason::Scanner),
            rejected(RejectionReason::ScanPolicyRetroactive),
        ]);
        let accepted = c.observe(&re_evaluated(policy_updated(), QuarantineStatus::Rejected));
        assert!(accepted);
        assert!(!c.any_in_force());
        assert!(c.ever_rejected(), "lifting is not forgetting");
    }

    #[test]
    fn a_re_judgement_over_another_axis_is_refused_and_lifts_nothing() {
        let mut c = fold(&[
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Scanner),
        ]);
        assert!(!c.observe(&re_evaluated(policy_updated(), QuarantineStatus::Rejected)));
        assert_eq!(
            c.in_force(),
            &[RejectionReason::Corruption, RejectionReason::Scanner]
        );
    }

    #[test]
    fn a_re_judgement_needs_a_verdict_trigger_and_a_rejected_source() {
        let mut repair = fold(&[rejected(RejectionReason::Scanner)]);
        assert!(!repair.observe(&re_evaluated(
            ReEvaluationTrigger::ProvenanceMisrejectionRepair,
            QuarantineStatus::Rejected,
        )));
        assert!(repair.any_in_force());

        let mut from_held = fold(&[rejected(RejectionReason::Scanner)]);
        assert!(!from_held.observe(&re_evaluated(
            policy_updated(),
            QuarantineStatus::Quarantined
        )));
        assert!(from_held.any_in_force());

        let mut nothing = fold(&[]);
        assert!(!nothing.observe(&re_evaluated(policy_updated(), QuarantineStatus::Rejected)));
    }

    #[test]
    fn unwaivable_kinds_are_deduplicated_and_in_a_stable_order() {
        // Corruption arrives first and twice, admin last: the rendering
        // follows `ALL_KIND_SAMPLES`, never arrival order, and names each
        // axis once.
        let c = fold(&[
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Provenance),
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Admin),
        ]);
        assert_eq!(c.unwaivable_kinds(), vec!["admin", "corruption"]);
        assert_eq!(
            c.in_force_kinds(),
            vec!["admin", "provenance", "corruption"]
        );
    }

    #[test]
    fn in_force_kinds_never_carry_a_curator_or_rule_id() {
        let c = fold(&[
            rejected(curator(0xDEAD_BEEF)),
            rejected(curator(0xFEED)),
            rejected(RejectionReason::CurationRetroactive {
                rule_id: Uuid::from_u128(0xC0FFEE),
            }),
        ]);
        assert_eq!(c.in_force_kinds(), vec!["curation_retroactive", "curator"]);
    }

    #[test]
    fn render_axes_names_each_kind() {
        assert_eq!(render_axes(&[]), "no rejection");
        assert_eq!(render_axes(&["corruption"]), "a corruption rejection");
        assert_eq!(
            render_axes(&["admin", "corruption"]),
            "the admin and corruption rejections"
        );
        assert_eq!(
            render_axes(&["admin", "curator", "corruption"]),
            "the admin, curator and corruption rejections"
        );
    }

    /// One stream of rejections and a waive, parameterised by every payload
    /// those events carry and the refusals never may: the curator id of a
    /// `Curator` rejection, the rule id of a `CurationRetroactive` one, the
    /// free-text reason of every rejection, and the waiving curator's id and
    /// justification. Two calls with different payloads produce streams
    /// identical in every kind and every position.
    struct Payload {
        curator_ids: [Uuid; 2],
        rule_id: Uuid,
        waiver_id: Uuid,
        text: &'static str,
    }

    impl Payload {
        /// Every string by which one of the payloads could surface in a
        /// message — each id in both the hyphenated form `Display` and
        /// `Debug` use and the bare form `simple()` renders.
        fn renderings(&self) -> Vec<String> {
            let mut out = vec![self.text.to_string()];
            for id in [
                self.curator_ids[0],
                self.curator_ids[1],
                self.rule_id,
                self.waiver_id,
            ] {
                out.push(id.to_string());
                out.push(id.simple().to_string());
            }
            out
        }

        fn rejected(&self, by: RejectionReason) -> DomainEvent {
            DomainEvent::ArtifactRejected(ArtifactRejected {
                artifact_id: Uuid::nil(),
                rejected_by: by,
                reason: self.text.into(),
            })
        }

        /// A curator rejection the curator then waived, followed by
        /// `beneath` (if any) and a second curator rejection and a
        /// curation-rule rejection over it — so both payload-carrying
        /// reasons are in force when a decision reads the set.
        fn stream(&self, beneath: Option<RejectionReason>) -> Vec<DomainEvent> {
            let mut events = vec![
                self.rejected(curator(self.curator_ids[0].as_u128())),
                DomainEvent::ArtifactReleased(ArtifactReleased {
                    artifact_id: Uuid::nil(),
                    released_by: ReleaseReason::Curator,
                    released_by_user_id: Some(self.waiver_id),
                    justification: Some(self.text.into()),
                }),
            ];
            events.extend(beneath.map(|by| self.rejected(by)));
            events.push(self.rejected(curator(self.curator_ids[1].as_u128())));
            events.push(self.rejected(RejectionReason::CurationRetroactive {
                rule_id: self.rule_id,
            }));
            events
        }
    }

    /// Every refusal the two answers can give over `c`, in a fixed order.
    fn every_refusal(c: &CondemnationsInForce) -> Vec<String> {
        let mut out = Vec::new();
        for status in [
            QuarantineStatus::Quarantined,
            QuarantineStatus::ScanIndeterminate,
            QuarantineStatus::Rejected,
        ] {
            for manual in [true, false] {
                out.push(match c.check_release(status, manual) {
                    Ok(()) => "admitted".to_string(),
                    Err(e) => e.to_string(),
                });
            }
        }
        out.push(match c.check_re_judgement() {
            Ok(()) => "admitted".to_string(),
            Err(e) => e.to_string(),
        });
        out
    }

    /// **A refusal names the axes and nothing else** — no curator id, no
    /// rule id, no free-text reason, no waiving curator, no justification.
    /// A 409 body is readable by every caller holding the waive privilege,
    /// so what is asserted is the payloads' absence, not the axes'
    /// presence: a refusal that names every axis correctly and then
    /// appends what it read passes any `contains` check.
    ///
    /// Two independent statements, each sufficient: the refusals over two
    /// streams differing in nothing but those payloads are byte-identical,
    /// and no rendering of any payload appears in any of them. Run over a
    /// set with an unwaivable axis beneath (the manual and unattended
    /// rule-1 refusals) and over one without (rule 3 and the re-judgement
    /// refusal naming every kind in force).
    #[test]
    fn a_refusal_carries_no_payload_of_the_rejections_it_names() {
        let a = Payload {
            curator_ids: [Uuid::from_u128(0xA11CE), Uuid::from_u128(0xB10C)],
            rule_id: Uuid::from_u128(0xC0FFEE),
            waiver_id: Uuid::from_u128(0xD00D),
            text: "the publisher's key was rotated on the 3rd",
        };
        let b = Payload {
            curator_ids: [Uuid::from_u128(0x5EED), Uuid::from_u128(0xFACE)],
            rule_id: Uuid::from_u128(0xBEEF),
            waiver_id: Uuid::from_u128(0xCAFE),
            text: "mirrored from an internal fork by the build team",
        };
        for beneath in [
            Some(RejectionReason::Corruption),
            Some(RejectionReason::Admin),
            None,
        ] {
            let from_a = every_refusal(&fold(&a.stream(beneath.clone())));
            let from_b = every_refusal(&fold(&b.stream(beneath.clone())));
            assert_eq!(
                from_a, from_b,
                "with {beneath:?} beneath, a refusal changed with the payloads of the \
                 rejections it names — it renders something other than their axes"
            );
            for msg in from_a.iter().chain(&from_b) {
                for leaked in a.renderings().iter().chain(&b.renderings()) {
                    assert!(
                        !msg.contains(leaked.as_str()),
                        "with {beneath:?} beneath, a refusal carries {leaked:?}: {msg}"
                    );
                }
            }
            // The fixture really does put both payload-carrying reasons in
            // force, so the absence above is not vacuous.
            let c = fold(&a.stream(beneath.clone()));
            assert!(c
                .in_force()
                .iter()
                .any(|r| matches!(r, RejectionReason::Curator { .. })));
            assert!(c
                .in_force()
                .iter()
                .any(|r| matches!(r, RejectionReason::CurationRetroactive { .. })));
            assert!(from_a.iter().any(|m| m.contains("curator")), "{from_a:?}");
        }
    }

    // -- check_release ----------------------------------------------------

    fn refusal(c: &CondemnationsInForce, status: QuarantineStatus, manual: bool) -> String {
        match c.check_release(status, manual) {
            Err(DomainError::InvalidState(msg)) => msg,
            other => panic!("expected an InvalidState refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_unwaivable_axis_refuses_every_release_from_every_source_state() {
        let c = fold(&[
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Provenance),
        ]);
        for status in [
            QuarantineStatus::Quarantined,
            QuarantineStatus::ScanIndeterminate,
            QuarantineStatus::Rejected,
        ] {
            for manual in [true, false] {
                let msg = refusal(&c, status, manual);
                assert!(msg.contains("a corruption rejection"), "{msg}");
            }
        }
    }

    #[test]
    fn two_unwaivable_axes_are_both_named_once_in_stable_order() {
        let c = fold(&[
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Admin),
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Provenance),
        ]);
        let msg = refusal(&c, QuarantineStatus::Rejected, true);
        assert!(
            msg.contains("the admin and corruption rejections in force"),
            "{msg}"
        );
        assert_eq!(msg.matches("corruption rejection").count(), 1, "{msg}");
        assert_eq!(msg.matches("admin and").count(), 1, "{msg}");
        assert!(
            !msg.contains("provenance rejection"),
            "a waivable axis is not why the waive is refused: {msg}"
        );
    }

    #[test]
    fn a_rejected_row_with_nothing_in_force_is_refused() {
        let never = fold(&[]);
        let msg = refusal(&never, QuarantineStatus::Rejected, true);
        assert!(msg.contains("no recorded reason"), "{msg}");
        assert!(msg.contains("records no rejection at all"), "{msg}");

        let lifted = fold(&[
            rejected(RejectionReason::Provenance),
            released(ReleaseReason::Curator),
        ]);
        let msg = refusal(&lifted, QuarantineStatus::Rejected, true);
        assert!(msg.contains("no recorded reason in force"), "{msg}");
    }

    #[test]
    fn an_unattended_release_is_refused_over_anything_in_force() {
        let c = fold(&[rejected(RejectionReason::Scanner)]);
        let msg = refusal(&c, QuarantineStatus::Quarantined, false);
        assert!(msg.contains("a scanner rejection in force"), "{msg}");
        // ...which the curator's waive lifts.
        assert!(c.check_release(QuarantineStatus::Quarantined, true).is_ok());
        assert!(c.check_release(QuarantineStatus::Rejected, true).is_ok());
    }

    #[test]
    fn a_held_or_never_rejected_row_keeps_its_release_authority() {
        let never = fold(&[]);
        for status in [
            QuarantineStatus::Quarantined,
            QuarantineStatus::ScanIndeterminate,
        ] {
            for manual in [true, false] {
                assert!(never.check_release(status, manual).is_ok());
            }
        }
    }

    /// A valid earlier waive is not a permanent block: what it lifted
    /// stays lifted, and the row returns to the ordinary release authority
    /// once a later condemnation is lifted in turn.
    #[test]
    fn a_valid_earlier_waive_is_not_a_permanent_block() {
        let stream = [
            rejected(RejectionReason::Provenance),
            released(ReleaseReason::Curator),
            rejected(RejectionReason::ScanPolicyRetroactive),
        ];
        let c = fold(&stream);
        assert!(
            c.check_re_judgement().is_ok(),
            "the waived axis does not linger"
        );
        let mut after = c.clone();
        assert!(after.observe(&re_evaluated(policy_updated(), QuarantineStatus::Rejected)));
        assert!(after
            .check_release(QuarantineStatus::Quarantined, false)
            .is_ok());
    }

    // -- check_re_judgement ------------------------------------------------

    #[test]
    fn re_judgement_admits_an_all_scan_axis_set() {
        let c = fold(&[
            rejected(RejectionReason::Scanner),
            rejected(RejectionReason::ScanPolicyRetroactive),
        ]);
        assert!(c.check_re_judgement().is_ok());
    }

    #[test]
    fn re_judgement_is_refused_by_any_other_axis_in_force_whatever_its_position() {
        for other in [
            RejectionReason::Admin,
            RejectionReason::Corruption,
            RejectionReason::Provenance,
            curator(3),
            RejectionReason::CurationRetroactive {
                rule_id: Uuid::from_u128(4),
            },
        ] {
            for stream in [
                vec![rejected(other.clone()), rejected(RejectionReason::Scanner)],
                vec![rejected(RejectionReason::Scanner), rejected(other.clone())],
            ] {
                let c = fold(&stream);
                let Err(DomainError::Invariant(msg)) = c.check_re_judgement() else {
                    panic!("{other:?} in force must refuse a re-judgement");
                };
                assert!(msg.contains(other.wire_kind()), "{msg}");
            }
        }
    }

    #[test]
    fn re_judgement_is_refused_with_nothing_in_force() {
        let Err(DomainError::Invariant(msg)) = fold(&[]).check_re_judgement() else {
            panic!("an empty set is not re-judgeable");
        };
        assert!(msg.contains("no recorded reason"), "{msg}");
    }

    // -- the corruption axis is read from `ArtifactCorrupted` too ---------

    fn corrupted() -> DomainEvent {
        DomainEvent::ArtifactCorrupted(crate::events::ArtifactCorrupted {
            artifact_id: Uuid::nil(),
            computed_hash: format!("{:064x}", 0xC0_22u32).parse().unwrap(),
            expected_hash: format!("{:064x}", 0xA1u32).parse().unwrap(),
            detected_at: chrono::Utc::now(),
        })
    }

    /// **A legacy tombstone** — `ArtifactCorrupted` with no companion, the
    /// shape every tombstone written before the companion existed carries.
    /// It puts the corruption axis in force on its own, and it records no
    /// `ArtifactRejected`, so `ever_rejected` stays what it says.
    #[test]
    fn a_legacy_corruption_tombstone_puts_the_corruption_axis_in_force() {
        let c = fold(&[corrupted()]);
        assert_eq!(c.in_force(), &[RejectionReason::Corruption]);
        assert!(
            !c.ever_rejected(),
            "an ArtifactCorrupted is not an ArtifactRejected"
        );
        assert_eq!(c.unwaivable_kinds(), vec!["corruption"]);
        assert!(!c.is_re_judgeable());
    }

    /// **A tombstone written since the companion existed** — both events,
    /// one append — holds the corruption axis **once**: the two events are
    /// one fact recorded twice. Asserted on `in_force()` itself, because
    /// every rendering deduplicates by wire kind and would hide a double
    /// entry. On its own this holds without the `ArtifactCorrupted` arm
    /// too; it is evidence for the idempotent push only beside
    /// `a_legacy_corruption_tombstone_puts_the_corruption_axis_in_force`.
    #[test]
    fn a_tombstone_with_its_companion_holds_the_corruption_axis_once() {
        let c = fold(&[corrupted(), rejected(RejectionReason::Corruption)]);
        assert_eq!(c.in_force(), &[RejectionReason::Corruption]);
        assert!(c.ever_rejected());

        // A later disproof lands on its own axis beside it; the tombstone
        // is still the one corruption entry.
        let c = fold(&[
            corrupted(),
            rejected(RejectionReason::Corruption),
            rejected(RejectionReason::Provenance),
        ]);
        assert_eq!(
            c.in_force(),
            &[RejectionReason::Corruption, RejectionReason::Provenance]
        );
    }

    /// The idempotence is the corruption axis's alone: two rejections on
    /// any other axis stay two entries, as the type has always kept them.
    #[test]
    fn only_the_corruption_axis_is_pushed_idempotently() {
        let c = fold(&[
            rejected(RejectionReason::Scanner),
            rejected(RejectionReason::Scanner),
        ]);
        assert_eq!(
            c.in_force(),
            &[RejectionReason::Scanner, RejectionReason::Scanner]
        );
    }

    /// **The waive over a legacy tombstone under a waivable rejection** is
    /// refused by rule 1, naming the corruption axis — not admitted on the
    /// later provenance reason, which is all a fold blind to
    /// `ArtifactCorrupted` holds — and the waive lifts the provenance
    /// reason only, never the tombstone.
    #[test]
    fn a_waive_over_a_legacy_tombstone_is_refused_naming_corruption() {
        let c = fold(&[corrupted(), rejected(RejectionReason::Provenance)]);
        let msg = refusal(&c, QuarantineStatus::Rejected, true);
        assert!(
            msg.contains("does not reach a corruption rejection in force"),
            "{msg}"
        );
        assert!(!msg.contains("no recorded reason in force"), "{msg}");

        // Alone, the legacy tombstone answers rule 1 too, where a fold
        // blind to it would answer rule 2's "no recorded reason".
        let msg = refusal(&fold(&[corrupted()]), QuarantineStatus::Rejected, true);
        assert!(
            msg.contains("does not reach a corruption rejection in force"),
            "{msg}"
        );

        let after_waive = fold(&[
            corrupted(),
            rejected(RejectionReason::Provenance),
            released(ReleaseReason::Curator),
        ]);
        assert_eq!(after_waive.in_force(), &[RejectionReason::Corruption]);
    }

    /// **A re-judgement over a legacy tombstone** is refused naming the
    /// corruption axis as not scan-clearable — a bare `is_err` holds for an
    /// empty set as well and would prove nothing — and an
    /// `ArtifactReEvaluated` over it is not an accepted re-judgement, so it
    /// lifts nothing, the scanner rejection above the tombstone included.
    #[test]
    fn a_re_judgement_over_a_legacy_tombstone_is_refused_naming_corruption() {
        let Err(DomainError::Invariant(msg)) = fold(&[corrupted()]).check_re_judgement() else {
            panic!("a legacy tombstone is not re-judgeable");
        };
        assert!(msg.contains("a corruption rejection in force"), "{msg}");
        assert!(msg.contains("scan-clearable"), "{msg}");
        assert!(!msg.contains("no recorded reason"), "{msg}");

        let mut c = fold(&[corrupted(), rejected(RejectionReason::Scanner)]);
        assert!(
            !c.observe(&re_evaluated(policy_updated(), QuarantineStatus::Rejected)),
            "a re-judgement over a legacy tombstone is not an accepted one"
        );
        assert_eq!(
            c.in_force(),
            &[RejectionReason::Corruption, RejectionReason::Scanner]
        );
    }
}
