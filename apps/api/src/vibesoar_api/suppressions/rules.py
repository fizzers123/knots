"""The route-level rules of the suppressions, as pure functions (FT-030 step 2b, ADR 0025).

Each function takes the facts the route read and returns ``None`` (go on) or a
:class:`Refusal`: an HTTP status and the reason codes (``SuppressionRefusalReason``), never
a value of the request. The guardrails themselves (SG1 to SG13 and the content's limits) are
``vibesoar_policy.suppressions``; four-eyes of one step is its ``may_decide``. What is here:

- **which revision waits** (a request, or a renewal while the record stays in force) and
  which steps it needs: the stricter of the steps stored at the request and the steps of
  the guardrails in force now (ADR 0017 G4 for requests in flight);
- **a decision**: the binding (revision, scope hash, preview hash: CF-T15), the step,
  four-eyes (the creator and the renewal's requester never decide, one person fills one
  step, the peer is an L2 analyst or a SOC lead of a detection or UEBA team: Q2; the SOC
  lead step a SOC lead of the ``detection`` owner team, who own the guardrails: Q1);
- **withdraw, end, review, renew and flag**: who may and from which state (Q3: only a SOC
  lead other than the creator resumes or ends a suspended suppression).
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from pydantic import JsonValue

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.suppressions import (
    SuppressionApprovalStep,
    SuppressionRefusalReason,
    SuppressionReviewDecision,
    SuppressionScope,
    SuppressionState,
)
from vibesoar_policy.config.detection.compiled import SuppressionGuardrails
from vibesoar_policy.suppressions import Approver, may_decide

R = SuppressionRefusalReason
Step = SuppressionApprovalStep

STEP_NUMBER: Final = {Step.PEER: 1, Step.SOC_LEAD: 2}
STEP_OF_NUMBER: Final = {n: s for s, n in STEP_NUMBER.items()}
STEP_ORDER: Final = (Step.PEER, Step.SOC_LEAD)
IN_FORCE: Final = frozenset({SuppressionState.ACTIVE, SuppressionState.SUSPENDED})

_STATUS_CODE: Final = {
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    409: ErrorCode.CONFLICT,
    422: ErrorCode.VALIDATION_FAILED,
}
_MESSAGE: Final = {
    403: "Not allowed for this suppression",
    404: "Not found",
    409: "The suppression's state does not allow this",
    422: "The suppression is outside the guardrails",
}


@dataclass(frozen=True)
class Refusal:
    status: int
    reasons: tuple[SuppressionRefusalReason, ...]

    @property
    def reason(self) -> SuppressionRefusalReason:
        return self.reasons[0]

    def error(self) -> ApiError:
        codes: list[JsonValue] = [r.value for r in self.reasons]
        return ApiError(
            self.status,
            _STATUS_CODE[self.status],
            _MESSAGE[self.status],
            {"reason": self.reason.value, "reasons": codes},
        )


def refuse(status: int, *reasons: SuppressionRefusalReason) -> Refusal:
    return Refusal(status, tuple(reasons))


def guardrail_refusal(reasons: Sequence[SuppressionRefusalReason]) -> Refusal | None:
    """422 with every reason of a guardrail check, or ``None`` when it fits."""
    return Refusal(422, tuple(reasons)) if reasons else None


def subject_id(suppression_id: str, revision: int) -> str:
    """``approvals.subject_id`` of one revision: ``SUP-<n>:<revision>``."""
    return f"{suppression_id}:{revision}"


def days_between(start: datetime, end: datetime) -> int:
    """Whole days, rounded up, at least 1 (the notes and the inbox show days)."""
    return max(1, -(-(end - start) // timedelta(days=1)))


def ordered(steps: Collection[SuppressionApprovalStep]) -> tuple[SuppressionApprovalStep, ...]:
    return tuple(s for s in STEP_ORDER if s in steps)


def required_steps(
    stored: Collection[SuppressionApprovalStep], now: Collection[SuppressionApprovalStep]
) -> tuple[SuppressionApprovalStep, ...]:
    """The stricter of the steps of the request's guardrails and of the ones in force."""
    return ordered({Step.PEER, *stored, *now})


@dataclass(frozen=True)
class Waiting:
    """The revision that waits for its approvals."""

    revision: int
    renewal: bool


def waiting(state: SuppressionState, revision: int, pending_revision: int | None) -> Waiting | None:
    if state is SuppressionState.REQUESTED:
        return Waiting(revision, renewal=False)
    if state in IN_FORCE and pending_revision is not None:
        return Waiting(pending_revision, renewal=True)
    return None


@dataclass(frozen=True)
class DecisionFacts:
    """What a decision is checked against (one revision, one step, one approver)."""

    waiting: Waiting | None
    revision: int
    step: SuppressionApprovalStep
    scope_sha256: str
    preview_sha256: str
    expected_scope_sha256: str
    expected_preview_sha256: str | None
    required: tuple[SuppressionApprovalStep, ...]
    done: Mapping[str, SuppressionApprovalStep]
    """Who approved which step of this revision so far (user id -> step)."""
    creator_id: str
    requester_id: str
    """Who requested this revision (the creator, or the renewal's requester)."""
    approver: Approver
    may_approve: bool
    """``suppression.approve`` on the creating ticket (RBAC: ``analyst_l2``, ``soc_lead``)."""
    in_detection_team: bool
    """The approver is a member of a team of capability ``detection`` or ``ueba`` (Q2): the
    peer step."""
    in_owner_team: bool
    """The approver is a member of the ``detection`` owner team with its owner role
    (``owner_for``, ``DOMAIN_OWNER_ROLES``; the SOC leads, Q1): the SOC lead step."""
    scope: SuppressionScope


def decision_refusal(
    facts: DecisionFacts, guardrails: SuppressionGuardrails | None
) -> Refusal | None:
    """Whether this person may decide this step of the waiting revision now. The SOC leads own
    ``detection`` (Q1): a SOC lead of another team does not decide the SOC lead step."""
    if guardrails is None:
        return refuse(422, R.GUARDRAILS_UNAVAILABLE)
    if facts.waiting is None:
        return refuse(409, R.STATE_NOT_ALLOWED)
    if (
        facts.revision != facts.waiting.revision
        or facts.scope_sha256 != facts.expected_scope_sha256
        or facts.preview_sha256 != facts.expected_preview_sha256
    ):
        return refuse(409, R.BINDING_MISMATCH)
    if facts.step not in facts.required or facts.step in facts.done.values():
        return refuse(409, R.STATE_NOT_ALLOWED)
    approver = facts.approver
    if approver.user_id in (facts.creator_id, facts.requester_id):
        return refuse(403, R.APPROVER_IS_CREATOR)
    if not facts.may_approve or (facts.step is Step.PEER and not facts.in_detection_team):
        return refuse(403, R.APPROVER_LACKS_ROLE)
    found = may_decide(facts.step, approver, facts.creator_id, facts.scope, guardrails)
    if found is not None:
        return refuse(422 if found is R.GUARDRAILS_UNAVAILABLE else 403, found)
    if facts.step is Step.SOC_LEAD and not facts.in_owner_team:
        return refuse(403, R.APPROVER_LACKS_ROLE)
    return None


def activates(
    required: Sequence[SuppressionApprovalStep], approved: Collection[SuppressionApprovalStep]
) -> bool:
    """The last required approval: only then does the revision take effect (Q2)."""
    return all(s in approved for s in required)


def withdraw_refusal(
    state: SuppressionState,
    pending_revision: int | None,
    caller_id: str,
    may_withdraw: Collection[str],
) -> Refusal | None:
    """A request, or a waiting renewal, is withdrawn by its creator (or the renewal's
    requester); nothing else can be withdrawn."""
    if waiting(state, 1, pending_revision) is None:
        return refuse(409, R.STATE_NOT_ALLOWED)
    if caller_id not in may_withdraw:
        return refuse(403, R.NOT_THE_CREATOR)
    return None


def end_refusal(
    state: SuppressionState,
    caller_id: str,
    creator_id: str,
    *,
    may_end: bool,
    soc_lead: bool,
) -> Refusal | None:
    """The creator ends their own suppression; a SOC lead ends any (S5)."""
    if not may_end or (caller_id != creator_id and not soc_lead):
        return refuse(403, R.END_NOT_ALLOWED)
    if state not in IN_FORCE:
        return refuse(409, R.STATE_NOT_ALLOWED)
    return None


def reviewer_refusal(
    caller_id: str, creator_ids: Collection[str], *, may_review: bool, soc_lead: bool
) -> Refusal | None:
    """Q3: a SOC lead, never the creator (nor a renewal's requester)."""
    if not may_review or not soc_lead:
        return refuse(403, R.REVIEWER_LACKS_ROLE)
    if caller_id in creator_ids:
        return refuse(403, R.REVIEWER_IS_CREATOR)
    return None


def review_refusal(
    state: SuppressionState,
    decision: SuppressionReviewDecision,
    expires_at: datetime,
    now: datetime,
    outside: Sequence[SuppressionRefusalReason],
) -> Refusal | None:
    """Only a suspended suppression is reviewed. Resuming keeps the expiry, so an expired
    one is not resumed, and it needs the guardrails in force (``outside`` empty)."""
    if state is not SuppressionState.SUSPENDED:
        return refuse(409, R.STATE_NOT_ALLOWED)
    if decision is SuppressionReviewDecision.RESUME:
        if now >= expires_at:
            return refuse(409, R.STATE_NOT_ALLOWED)
        return guardrail_refusal(outside)
    return None


def renew_refusal(
    state: SuppressionState,
    pending_revision: int | None,
    renewal: SuppressionRefusalReason | None,
) -> Refusal | None:
    """A renewal of an active or suspended suppression, one at a time, within the window
    and the number of renewals (``check_renewal``)."""
    if state not in IN_FORCE:
        return refuse(409, R.STATE_NOT_ALLOWED)
    if pending_revision is not None:
        return refuse(409, R.RENEWAL_PENDING)
    if renewal is R.EXPIRY_MISSING:
        return refuse(409, R.STATE_NOT_ALLOWED)
    if renewal is not None:
        return refuse(422, renewal)
    return None


def renewal_steps(
    state: SuppressionState, steps: Collection[SuppressionApprovalStep]
) -> tuple[SuppressionApprovalStep, ...]:
    """A renewal from ``suspended`` resumes the suppression when it is approved, so it needs
    the SOC lead step as a review would (Q3: a SOC lead other than the creator)."""
    extra = {Step.SOC_LEAD} if state is SuppressionState.SUSPENDED else set()
    return ordered({Step.PEER, *steps, *extra})


def flag_refusal(
    state: SuppressionState, *, may_flag: bool, already_flagged: bool
) -> Refusal | None:
    """Any reader of the match with ``suppression.flag_match``, once per match, while the
    suppression is active (a suspended one is under review already)."""
    if not may_flag:
        return refuse(403, R.APPROVER_LACKS_ROLE)
    if already_flagged:
        return refuse(409, R.ALREADY_FLAGGED)
    if state is not SuppressionState.ACTIVE:
        return refuse(409, R.STATE_NOT_ALLOWED)
    return None
