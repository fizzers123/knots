"""The content lint's gate rule and its waiver rules (AN-071).

Pure functions over plain values, like :mod:`vibesoar_policy.notebooks`: no database, the
clock is passed in (``LintFacts.evaluated_at``).

**The gate rule** (:func:`lint_outcome`) is the one rule of the ``lint`` check of every
promotion gate (:func:`vibesoar_policy.content_tests.promotion_allowed`,
:func:`vibesoar_policy.connectors.connector_promotion_allowed`,
:func:`vibesoar_policy.notebooks.notebook_promotion_allowed`): severity decides.

- A **warning** never blocks; it is counted and shown.
- A **blocking** finding refuses (``lint_blocking``) unless an approved waiver counts for it
  (:func:`waiver_counts`): of exactly this version row, this content hash, this rule and this
  location; decided by someone who is neither its requester nor the author, a contributor
  or the deployer; and not expired at the evaluation. An expired waiver lifts nothing at
  the next promotion; content already in PROD stays there (an expiry never demotes).
- A finding of a rule that is not waivable (the engine's flag: the structural floor of
  ``Notebook.lint``, KL-22, KL-31) is never lifted, whatever the rows say.
- A bank's rule (``BL-<n>``, AN-074) enters the same way as a KNOTS rule.
- No facts, or facts that say the content could not be read, refuse (``lint_unavailable``,
  fail closed); facts that say the bank's own rules (AN-074) could not load refuse
  ``lint_config_unavailable``: an unreadable bank rule set refuses every promotion.
- The promoter never promotes on a waiver they requested (``own_waiver_request``, NFR-05).

**The waiver rules** (:func:`waiver_request_refusal`, :func:`waiver_decision_refusal`)
follow the read shadow waiver of AN-048: requested by a holder of the deploy right of a
version in TEST with a reason, for one blocking, waivable finding, with an expiry after now
and at most :data:`~vibesoar_contracts.lint.MAX_WAIVER_DAYS` days ahead; decided by a holder
of the promotion's four eyes who is not the requester, with a note. A new content hash
drops every waiver: a waiver binds only while its content hash is one the version is made
of now and the finding is still there.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final

from vibesoar_contracts.lint import MAX_WAIVER_DAYS, LintRefusal
from vibesoar_contracts.lint_gate import LintCheckEvidence
from vibesoar_contracts.notebooks import ShadowWaiverStatus, waiver_text_valid

MAX_WAIVER_AGE: Final = timedelta(days=MAX_WAIVER_DAYS)
L = LintRefusal


class LintGateRefusal(StrEnum):
    """Why a ``lint`` check refused; each gate's refusal catalog holds the same values."""

    LINT_BLOCKING = "lint_blocking"
    LINT_UNAVAILABLE = "lint_unavailable"
    LINT_CONFIG_UNAVAILABLE = "lint_config_unavailable"
    OWN_WAIVER_REQUEST = "own_waiver_request"


@dataclass(frozen=True)
class LintFindingFacts:
    """One finding of one content item of the version (the engine's, stored per hash)."""

    content_sha256: str
    rule_id: str
    location: str
    blocking: bool
    waivable: bool

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.content_sha256, self.rule_id, self.location)


@dataclass(frozen=True)
class LintWaiverFacts:
    """One row of ``lint_waivers`` (migration 0066)."""

    waiver_id: str
    status: ShadowWaiverStatus
    version_ref: str
    content_sha256: str
    rule_id: str
    location: str
    requested_by: str
    requested_at: datetime
    expires_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.content_sha256, self.rule_id, self.location)


@dataclass(frozen=True)
class LintFacts:
    """What the ``lint`` check of one version needs: the findings of every content item
    the version is made of now (``content_hashes``), the version's waivers, and the clock.
    ``available`` is ``False`` when the rules or a content item could not be read."""

    version_ref: str
    evaluated_at: datetime
    content_hashes: frozenset[str] = frozenset()
    findings: tuple[LintFindingFacts, ...] = ()
    waivers: tuple[LintWaiverFacts, ...] = ()
    available: bool = True
    bank_rules_unavailable: bool = False
    """The bank's own rules (AN-074) could not load: ``available`` is ``False`` too, and
    the refusal says which (``lint_config_unavailable``)."""

    @property
    def refusal(self) -> "LintGateRefusal | None":
        """Why nothing can be evaluated, or ``None``."""
        if self.bank_rules_unavailable:
            return LintGateRefusal.LINT_CONFIG_UNAVAILABLE
        return None if self.available else LintGateRefusal.LINT_UNAVAILABLE

    def finding(self, key: tuple[str, str, str]) -> LintFindingFacts | None:
        if key[0] not in self.content_hashes:
            return None
        return next((f for f in self.findings if f.key == key), None)


@dataclass(frozen=True)
class LintOutcome:
    refusal: LintGateRefusal | None
    blocking: int
    """Blocking findings no waiver lifts now."""
    warnings: int
    waived: int
    waiver_ids: tuple[str, ...] = ()

    @property
    def passed(self) -> bool:
        return self.refusal is None

    def evidence(self) -> LintCheckEvidence:
        return LintCheckEvidence(
            blocking=self.blocking,
            warnings=self.warnings,
            waived=self.waived,
            waiver_ids=list(self.waiver_ids),
        )


UNAVAILABLE: Final = LintOutcome(LintGateRefusal.LINT_UNAVAILABLE, 0, 0, 0)
CONFIG_UNAVAILABLE: Final = LintOutcome(LintGateRefusal.LINT_CONFIG_UNAVAILABLE, 0, 0, 0)


def waiver_binds(facts: LintFacts, waiver: LintWaiverFacts) -> bool:
    """The waiver is of this version row and of a blocking, waivable finding the version
    has now (the same content hash, rule and location). A new hash drops it."""
    finding = facts.finding(waiver.key)
    return (
        waiver.version_ref == facts.version_ref
        and finding is not None
        and finding.blocking
        and finding.waivable
    )


def waiver_expired(waiver: LintWaiverFacts, now: datetime) -> bool:
    return now >= waiver.expires_at


def waiver_counts(facts: LintFacts, waiver: LintWaiverFacts, excluded: frozenset[str]) -> bool:
    """An approved waiver that binds and has not expired, decided by someone who is neither
    its requester nor in ``excluded`` (the author, the contributors, the deployer)."""
    decided_by = waiver.decided_by
    return (
        waiver.status is ShadowWaiverStatus.APPROVED
        and decided_by is not None
        and waiver.decided_at is not None
        and waiver.decided_at < waiver.expires_at
        and decided_by != waiver.requested_by
        and decided_by not in excluded
        and not waiver_expired(waiver, facts.evaluated_at)
        and waiver_binds(facts, waiver)
    )


def lint_outcome(
    facts: LintFacts | None, *, excluded: frozenset[str], subject_id: str
) -> LintOutcome:
    """The ``lint`` check of a gate. ``excluded``: who never approves a waiver of this
    version (the author, the contributors, the deployer); ``subject_id``: the caller, who
    never promotes on a waiver they requested."""
    if facts is None:
        return UNAVAILABLE
    if facts.refusal is not None:
        return CONFIG_UNAVAILABLE if facts.bank_rules_unavailable else UNAVAILABLE
    open_blocking = warnings = 0
    used: list[LintWaiverFacts] = []
    approved = sorted(
        (w for w in facts.waivers if waiver_counts(facts, w, excluded)),
        key=lambda w: (w.decided_at, w.waiver_id),
        reverse=True,
    )
    for finding in facts.findings:
        if finding.content_sha256 not in facts.content_hashes:
            continue
        if not finding.blocking:
            warnings += 1
            continue
        waiver = (
            next((w for w in approved if w.key == finding.key), None) if finding.waivable else None
        )
        if waiver is None:
            open_blocking += 1
        else:
            used.append(waiver)
    ids = tuple(sorted({w.waiver_id for w in used}))
    refusal: LintGateRefusal | None = None
    if open_blocking:
        refusal = LintGateRefusal.LINT_BLOCKING
    elif any(w.requested_by == subject_id for w in used):
        refusal = LintGateRefusal.OWN_WAIVER_REQUEST
    return LintOutcome(refusal, open_blocking, warnings, len(used), ids)


def _open_or_lifting(facts: LintFacts, key: tuple[str, str, str]) -> bool:
    now = facts.evaluated_at
    return any(
        w.key == key
        and w.version_ref == facts.version_ref
        and (
            w.status is ShadowWaiverStatus.REQUESTED
            or (w.status is ShadowWaiverStatus.APPROVED and not waiver_expired(w, now))
        )
        for w in facts.waivers
    )


def waiver_request_refusal(
    facts: LintFacts | None,
    *,
    content_sha256: str,
    rule_id: str,
    location: str,
    reason: str,
    expires_at: datetime,
) -> LintRefusal | None:
    """Why a waiver of this finding may not be requested now, or ``None``. The caller has
    checked the deploy right and that the version is in TEST."""
    if facts is None:
        return L.LINT_UNAVAILABLE
    if facts.refusal is not None:
        return L(facts.refusal.value)
    key = (content_sha256, rule_id, location)
    finding = facts.finding(key)
    if finding is None:
        return L.LINT_FINDING_MISSING
    if not finding.blocking:
        return L.LINT_NOT_BLOCKING
    if not finding.waivable:
        return L.LINT_NOT_WAIVABLE
    if not waiver_text_valid(reason):
        return L.JUSTIFICATION_MISSING
    now = facts.evaluated_at
    if expires_at <= now or expires_at > now + MAX_WAIVER_AGE:
        return L.LINT_EXPIRY_INVALID
    if _open_or_lifting(facts, key):
        return L.WAIVER_EXISTS
    return None


def waiver_decision_refusal(
    facts: LintFacts | None,
    waiver: LintWaiverFacts,
    *,
    decider: str,
    approve: bool,
    note: str,
    four_eyes: LintRefusal | None,
) -> LintRefusal | None:
    """Why ``decider`` may not decide ``waiver`` now, or ``None``. ``four_eyes`` is the
    gate's own four-eyes refusal for the decider (as a lint refusal): approved or rejected
    alike, only who could promote the version decides its waivers."""
    if facts is None or waiver.version_ref != facts.version_ref:
        return L.WRONG_RESOURCE
    if waiver.status is not ShadowWaiverStatus.REQUESTED:
        return L.WAIVER_DECIDED
    if decider == waiver.requested_by:
        return L.OWN_WAIVER_REQUEST
    if four_eyes is not None:
        return four_eyes
    if not waiver_text_valid(note):
        return L.JUSTIFICATION_MISSING
    if not approve:
        return None
    if facts.refusal is not None:
        return L(facts.refusal.value)
    if not waiver_binds(facts, waiver):
        return L.WAIVER_STALE
    if waiver_expired(waiver, facts.evaluated_at):
        return L.WAIVER_EXPIRED
    return None


def four_eyes_refusal(value: str) -> LintRefusal:
    """A gate's four-eyes code as the waiver route answers it (the same value); an unknown
    one is ``no_rule`` (deny by default)."""
    try:
        return LintRefusal(value)
    except ValueError:
        return L.NO_RULE


__all__ = [
    "CONFIG_UNAVAILABLE",
    "MAX_WAIVER_AGE",
    "UNAVAILABLE",
    "LintFacts",
    "LintFindingFacts",
    "LintGateRefusal",
    "LintOutcome",
    "LintWaiverFacts",
    "four_eyes_refusal",
    "lint_outcome",
    "waiver_binds",
    "waiver_counts",
    "waiver_decision_refusal",
    "waiver_expired",
    "waiver_request_refusal",
]
