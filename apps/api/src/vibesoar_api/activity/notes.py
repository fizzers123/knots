"""System note sentences: actor, verb, object, tool.

"R. Keller ran Reset password and revoke sessions via Identity"

Producers describe their event in the payload (all optional, camelCase):

- ``ticketId``: the ticket, unless the event's aggregate is the ticket itself
- ``verb`` and ``object``: the sentence, for example ``ran`` and ``Reset password ...``
- ``via`` (connector or module slug) and ``viaLabel``: the tool used
- ``entityRef``: the entity the action touched, ``containsCid``: true if the text holds CID

Known event types (below) get a sentence without ``verb``. Unknown ones still get a note.
"""

import re
from collections.abc import Callable

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from pydantic.alias_generators import to_camel

from vibesoar_contracts.ids import EntityId, Slug, TicketId, UserId

SYSTEM_NAME = "KNOTS"
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|~!])")


class NotePayload(BaseModel):
    """The parts of an outbox payload a note uses. Everything else is ignored."""

    model_config = ConfigDict(alias_generator=to_camel, validate_by_name=True, extra="ignore")

    ticket_id: TicketId | None = None
    verb: str | None = Field(default=None, min_length=1, max_length=200)
    object: str | None = Field(default=None, min_length=1, max_length=500)
    via: Slug | None = None
    via_label: str | None = Field(default=None, min_length=1, max_length=100)
    entity_ref: EntityId | None = None
    contains_cid: bool = False
    from_state: str | None = Field(default=None, max_length=64)
    to_state: str | None = Field(default=None, max_length=64)
    assignee_id: UserId | None = None
    fields: list[str] = Field(default_factory=list, max_length=50)
    action_title: str | None = Field(default=None, max_length=200)


def parse_payload(payload: dict[str, object]) -> NotePayload:
    """Validate the queue input. A malformed payload still yields a (generic) note."""
    try:
        return NotePayload.model_validate(payload)
    except ValidationError:
        return NotePayload()


def escape(text: str) -> str:
    """Interpolated values are plain text: no links, emphasis or HTML from producers."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(text.split()))


def short_name(display_name: str) -> str:
    """``Reto Keller`` becomes ``R. Keller``; single names stay as they are."""
    parts = display_name.split()
    if len(parts) < 2:
        return display_name
    return f"{parts[0][0]}. {parts[-1]}"


def tool_label(via: str) -> str:
    return " ".join(word.capitalize() for word in re.split(r"[-_]", via) if word)


def humanize_state(state: str) -> str:
    return state.replace("_", " ")


NameLookup = Callable[[str], str]
"""User id to the short display name used in sentences."""


def _transitioned(p: NotePayload, _: NameLookup) -> str:
    if p.from_state and p.to_state:
        return (
            f"changed the state from {escape(humanize_state(p.from_state))} "
            f"to {escape(humanize_state(p.to_state))}"
        )
    if p.to_state:
        return f"changed the state to {escape(humanize_state(p.to_state))}"
    return "changed the state"


def _assigned(p: NotePayload, name: NameLookup) -> str:
    if p.assignee_id is None:
        return "removed the assignee"
    return f"assigned this ticket to {escape(name(p.assignee_id))}"


def _updated(p: NotePayload, _: NameLookup) -> str:
    if p.fields:
        return "updated " + ", ".join(escape(f) for f in p.fields)
    return "updated this ticket"


def _ran(p: NotePayload, _: NameLookup) -> str:
    return f"ran {escape(p.action_title)}" if p.action_title else "ran an action"


KNOWN: dict[str, Callable[[NotePayload, NameLookup], str]] = {
    "ticket.created": lambda _p, _n: "created this ticket",
    "ticket.updated": _updated,
    "ticket.transitioned": _transitioned,
    "ticket.assigned": _assigned,
    "action.completed": _ran,
}


def sentence(event_type: str, actor: str, payload: NotePayload, name: NameLookup) -> str:
    if payload.verb is not None:
        phrase = escape(payload.verb)
        if payload.object is not None:
            phrase += " " + escape(payload.object)
    elif event_type in KNOWN:
        phrase = KNOWN[event_type](payload, name)
    else:
        phrase = f"recorded {escape(event_type)}"
    text = f"{escape(actor)} {phrase}"
    if payload.via is not None:
        text += " via " + escape(payload.via_label or tool_label(payload.via))
    return text
