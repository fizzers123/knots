"""Serializers that mask CID unless the caller has need-to-know (NFR-07).

Use them for every API response that carries a ticket or an activity entry. They assume
the read itself was authorized; they only decide what is shown. They fail closed: on a
``cid`` ticket the free text is masked even when ``cidFields`` is empty, and every
activity entry of a ``cid`` ticket is masked whatever ``containsCid`` says.
"""

from pydantic import JsonValue

from vibesoar_api.authz.resources import ticket_resource
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.tickets import Ticket, TicketMaskedField
from vibesoar_markdown import render
from vibesoar_policy import (
    Action,
    Resource,
    can,
    mask_activity,
    mask_fields,
    ticket_fields_to_mask,
)


def may_reveal_cid(principal: Principal, resource: Resource) -> bool:
    return bool(can(principal, Action.CID_REVEAL, resource))


def serialize_ticket(
    ticket: Ticket,
    principal: Principal,
    *,
    created_by: str | None,
    data_owner_id: str | None = None,
) -> dict[str, JsonValue]:
    """The ticket as JSON (camelCase) with CID masked when required, and
    ``descriptionHtml`` rendered from the description as shown (:func:`with_html`).

    ``maskedFields`` (AN-079) names the fields replaced for this reader: the non-null ones
    ``mask_fields`` masks, read before masking, so a real text that equals the marker is
    never named and a cleared reader always gets an empty list."""
    payload: dict[str, JsonValue] = ticket.model_dump(mode="json", by_alias=True)
    fields = ticket_fields_to_mask(ticket.classification, ticket.cid_fields)
    masked: list[JsonValue] = []
    if fields:
        resource = ticket_resource(ticket, created_by=created_by, data_owner_id=data_owner_id)
        if not may_reveal_cid(principal, resource):
            masked = [str(TicketMaskedField(n)) for n in fields if payload.get(n) is not None]
            payload = mask_fields(payload, fields, reveal=False)
    payload["maskedFields"] = masked
    return with_html(payload)


def with_html(payload: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """``descriptionHtml`` from the payload's ``descriptionMd`` after masking: markdown-it
    with HTML disabled, sanitized with nh3 (``vibesoar_markdown.render``), references not
    linked. The CID mask renders as the mask; no description, no HTML."""
    description = payload.get("descriptionMd")
    payload["descriptionHtml"] = render(description) if isinstance(description, str) else None
    return payload


def serialize_activity(
    entry: ActivityEntry, principal: Principal, ticket: Resource
) -> dict[str, JsonValue]:
    """An activity entry as JSON. ``ticket`` is the policy resource of its ticket."""
    payload: dict[str, JsonValue] = entry.model_dump(mode="json", by_alias=True)
    cid_context = Classification.CID in {ticket.classification, entry.classification}
    if not (cid_context or entry.contains_cid):
        return payload
    return mask_activity(
        payload,
        cid_context=cid_context,
        contains_cid=entry.contains_cid,
        reveal=may_reveal_cid(principal, ticket),
    )
