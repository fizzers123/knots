"""The times of a breach whose dates are masked for the reader (NFR-07, AN-107).

Where a breach's ``updatedAt`` or ``closedAt`` is masked for the reader
(``vibesoar_policy.masks_dates`` on ``tickets.service.masked_for``), the times that equal
them are withheld with the ticket's own ``vibesoar_policy.mask_fields`` and named in the
answer's ``maskedFields``:

- the register's ``closedAt``, a copy of the ticket's;
- the sign-off's time (the register's ``signedOffAt``, the assessment's
  ``signOff.decidedAt``, the dispensations' ``notRequired.decidedAt``, also in the
  compliance obligations and overview through :func:`dispensation_time_withheld`, AN-110)
  and the
  assessment's ``assessedAt``: signing off and saving a revision move the breach's
  ``updatedAt`` in the same instant;
- the discovery's ``requests.decidedAt`` and ``corrections.appliedAt``: deciding a
  correction moves the breach's ``updatedAt`` in the same instant.

- a draft's and a notice's ``decidedAt``: a decision can be the breach's last change (the
  demo's history counts it as one), so its time can be the masked ``updatedAt``.

The reader's own decision keeps its time: their own act, which they account for. The times
the register keeps (submissions, notices sent, clocks met and due) are declared, never move
the breach and bound its dates from below only (module README).
Every time is replaced before the answer is validated again, so no error can carry one.
"""

from collections.abc import Sequence
from typing import Final

from pydantic import JsonValue

from vibesoar_api.breaches.records import Breach
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets
from vibesoar_contracts.breaches import (
    BreachAssessment,
    BreachAssessmentMaskedField,
    BreachDiscovery,
    BreachDiscoveryMaskedField,
    BreachDraft,
    BreachDraftMaskedField,
    BreachNotice,
    BreachNoticeMaskedField,
    BreachRegisterEntry,
    BreachRegisterMaskedField,
)
from vibesoar_contracts.compliance import DeadlineDispensation
from vibesoar_policy import mask_fields
from vibesoar_policy.masking import masks_dates

CLOSED_AT: Final = "closedAt"
SIGNED_OFF_AT: Final = "signedOffAt"
DECIDED_AT: Final = "decidedAt"
APPLIED_AT: Final = "appliedAt"
ASSESSED_AT: Final = "assessedAt"


def ticket_dates_masked(principal: Principal, ticket: tickets.LoadedTicket) -> bool:
    """The breach's ticket masks one of its dates for ``principal``."""
    return masks_dates(tickets.masked_for(principal, ticket))


def dates_masked(principal: Principal, breach: Breach) -> bool:
    """The breach masks one of its dates for ``principal``."""
    return ticket_dates_masked(principal, breach.ticket)


def dispensation_time_withheld(
    principal: Principal, ticket: tickets.LoadedTicket, dispensation: DeadlineDispensation
) -> bool:
    """The dispensation's ``decidedAt``, the breach's sign-off time, is withheld from
    ``principal`` in the compliance answers (AN-110), as in the register: the breach masks
    its dates for them, and they did not sign it off (their own act keeps its time)."""
    return ticket_dates_masked(principal, ticket) and dispensation.decided_by != principal.user_id


def _without(value: JsonValue, names: Sequence[str]) -> JsonValue:
    if isinstance(value, dict):
        return mask_fields(value, names, reveal=False)
    return value


def _dispensations_without_time(obligations: JsonValue) -> JsonValue:
    if not isinstance(obligations, list):
        return obligations
    for obligation in obligations:
        deadlines = obligation.get("deadlines") if isinstance(obligation, dict) else None
        if not isinstance(deadlines, list):
            continue
        for deadline in deadlines:
            if isinstance(deadline, dict):
                deadline["notRequired"] = _without(deadline.get("notRequired"), [DECIDED_AT])
    return obligations


def register_entry(principal: Principal, entry: BreachRegisterEntry) -> BreachRegisterEntry:
    """The register entry without ``closedAt`` and, unless the reader signed it off, without
    the sign-off's time and the dispensations' (AN-107)."""
    payload: dict[str, JsonValue] = entry.model_dump(mode="json", by_alias=True)
    named = list(entry.masked_fields)
    if entry.closed_at is not None:
        payload = mask_fields(payload, [CLOSED_AT], reveal=False)
        named.append(BreachRegisterMaskedField.CLOSED_AT)
    if entry.signed_off_at is not None and entry.signed_off_by != principal.user_id:
        payload = mask_fields(payload, [SIGNED_OFF_AT], reveal=False)
        named.append(BreachRegisterMaskedField.SIGNED_OFF_AT)
    dispensations = [
        d.not_required
        for o in entry.obligations
        for d in o.deadlines
        if d.not_required is not None and d.not_required.decided_at is not None
    ]
    if dispensations and any(d.decided_by != principal.user_id for d in dispensations):
        payload["obligations"] = _dispensations_without_time(payload.get("obligations"))
        named.append(BreachRegisterMaskedField.OBLIGATIONS_DEADLINES_NOT_REQUIRED_DECIDED_AT)
    payload["maskedFields"] = [str(name) for name in named]
    return BreachRegisterEntry.model_validate(payload)


def _list_without(items: JsonValue, field: str) -> JsonValue:
    if not isinstance(items, list):
        return items
    return [_without(item, [field]) for item in items]


def discovery(principal: Principal, found: BreachDiscovery) -> BreachDiscovery:
    """The discovery without when its requests were decided and its corrections applied
    (AN-107). Each list goes as a whole, so ``maskedFields`` names every item; it keeps its
    times only where the reader decided every one of them (their own acts)."""
    payload: dict[str, JsonValue] = found.model_dump(mode="json", by_alias=True)
    named = list(found.masked_fields)
    decided = [r for r in found.requests if r.decided_by is not None]
    if decided and any(r.decided_by != principal.user_id for r in decided):
        payload["requests"] = _list_without(payload.get("requests"), DECIDED_AT)
        named.append(BreachDiscoveryMaskedField.REQUESTS_DECIDED_AT)
    if found.corrections and any(c.approved_by != principal.user_id for c in found.corrections):
        payload["corrections"] = _list_without(payload.get("corrections"), APPLIED_AT)
        named.append(BreachDiscoveryMaskedField.CORRECTIONS_APPLIED_AT)
    payload["maskedFields"] = [str(name) for name in named]
    return BreachDiscovery.model_validate(payload)


def assessment(principal: Principal, found: BreachAssessment) -> BreachAssessment:
    """The assessment without when its revision was saved and its sign-off decided, except
    where the reader saved or signed it (AN-107)."""
    payload: dict[str, JsonValue] = found.model_dump(mode="json", by_alias=True)
    named = list(found.masked_fields)
    if found.assessed_at is not None and found.assessed_by != principal.user_id:
        payload = mask_fields(payload, [ASSESSED_AT], reveal=False)
        named.append(BreachAssessmentMaskedField.ASSESSED_AT)
    sign_off = found.sign_off
    if (
        sign_off is not None
        and sign_off.decided_at is not None
        and sign_off.decided_by != principal.user_id
    ):
        payload["signOff"] = _without(payload.get("signOff"), [DECIDED_AT])
        named.append(BreachAssessmentMaskedField.SIGN_OFF_DECIDED_AT)
    if len(named) == len(found.masked_fields):
        return found
    payload["maskedFields"] = [str(name) for name in named]
    return BreachAssessment.model_validate(payload)


def draft(principal: Principal, found: BreachDraft) -> BreachDraft:
    """The draft without when it was decided, unless the reader decided it (AN-107)."""
    if found.decided_at is None or found.decided_by == principal.user_id:
        return found
    payload = mask_fields(found.model_dump(mode="json", by_alias=True), [DECIDED_AT], reveal=False)
    payload["maskedFields"] = [
        *(str(name) for name in found.masked_fields),
        str(BreachDraftMaskedField.DECIDED_AT),
    ]
    return BreachDraft.model_validate(payload)


def notice(principal: Principal, found: BreachNotice) -> BreachNotice:
    """The notice without when it was decided, unless the reader decided it (AN-107)."""
    if found.decided_at is None or found.decided_by == principal.user_id:
        return found
    payload = mask_fields(found.model_dump(mode="json", by_alias=True), [DECIDED_AT], reveal=False)
    payload["maskedFields"] = [
        *(str(name) for name in found.masked_fields),
        str(BreachNoticeMaskedField.DECIDED_AT),
    ]
    return BreachNotice.model_validate(payload)
