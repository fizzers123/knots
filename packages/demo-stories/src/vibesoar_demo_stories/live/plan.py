"""The live demo plan (``var/live-plan.json``): what the reset creates, in which order.

Pure: no database, no network. ``build_plan`` orders every work item from the history
stories up:

- ``history``: a story below the live start (SEC-VUL-45518, SEC-INC-48180,
  SEC-INC-48198). The seed keeps the work item; the reset plants its world only.
- ``ingest``: a story whose work item KNOTS creates (``creation.by`` ``signal`` or
  ``detection``). The reset sets the number sequence to it, plants it and waits until
  the worker has created, correlated and enriched it.
- ``operator``: a story whose work item a person creates (LV-022's Playwright operators).
  The reset plants its world; the operators create the work item (``creates``, in that
  order: a portal report before its conversion).
- ``operator-extra``: a work item of the old seed that is no story (reports, advisories,
  changes, requests, exceptions numbered 48213 and up). Operators create it from its
  seed ``definition``. They come after the stories (their numbers follow the stories);
  only an extra that a story needs as its parent (SEC-ADV-48251) keeps its place.
"""

from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind
from vibesoar_demo_stories.catalog import LIVE_START, live, schedule
from vibesoar_demo_stories.live import jsonfmt
from vibesoar_demo_stories.model import Story
from vibesoar_demo_stories.plant import planter_name

PLAN_VERSION: Final = 1

ItemKind = Literal["history", "ingest", "operator", "operator-extra"]
ItemStatus = Literal[
    "planned",
    "planted",
    "verified",
    "operator-turn",
    "waiting-operator",
    "failed",
]
"""``planned``: nothing done yet. ``planted``: the world is in the mock world.
``verified``: the work item exists with its number and every declared section is ``ok``
and non-empty. ``operator-turn``: the reset waits for an operator to create it now.
``waiting-operator``: the reset went on without it (no operators; its number is gone).
``failed``: see ``problem``."""
OperatorMode = Literal["none", "wait", "command"]
Background = Literal["live", "off"]


class PlanModel(BaseModel):
    """camelCase JSON like the contracts, but mutable: the driver records progress."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="forbid",
    )


class PlanItem(PlanModel):
    position: int = Field(ge=1)
    kind: ItemKind
    seed_ticket_id: str
    """The work item's ID in the old seed (and the story catalog)."""
    ticket_id: str | None
    """The ID it must get: the seed's, or ``None`` for an extra after the stories (the
    next free number); ``createdTicketId`` holds the one it got."""
    story_id: str | None = None
    created_by: Literal["seed", "detection", "signal", "operator"]
    creates: list[str] = Field(default_factory=list)
    """Work items an operator creates for this item, in order (seed IDs)."""
    operators: list[str] = Field(default_factory=list)
    """The demo people who act, in order of their first step."""
    missing_logins: list[str] = Field(default_factory=list)
    """Operators without a realm login (``bfrei`` until LV-022 adds it)."""
    start: datetime | None = None
    """When the story begins in the mock world (its timeline is relative to it)."""
    planters: list[str] = Field(default_factory=list)
    """Mock-world planters used, in order."""
    sections: list[ContextSectionKind] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    """Entity ids a system note of the work item must reference (``Story.references``)."""
    stage: str
    """The target state the operators stop at."""
    target: dict[str, JsonValue]
    """The work item at its stage, as the seed shows it (title, type, priority,
    classification, team, assignee, parentId, requester)."""
    routed: dict[str, JsonValue] | None = None
    """``ingest``: what KNOTS gives it (title, team, priority, source, classification),
    before the operators' update and assign steps."""
    steps: list[dict[str, JsonValue]] = Field(default_factory=list)
    """The story's operator steps (camelCase, ``afterSeconds`` for pacing)."""
    definition: dict[str, JsonValue] | None = None
    """``operator-extra``: the old seed's definition (type, title, people, stage, history)."""
    status: ItemStatus = "planned"
    created_ticket_id: str | None = None
    checked_sections: dict[str, str] = Field(default_factory=dict)
    """Section kind to the status seen at verification."""
    checked_references: list[str] = Field(default_factory=list)
    """The ``references`` seen in system notes at verification."""
    problem: str | None = None
    """Why the item failed (IDs, field and section names only, never record values)."""


class LivePlan(PlanModel):
    version: int = PLAN_VERSION
    generated_at: datetime
    finished_at: datetime | None = None
    live_start: int = LIVE_START
    operator_mode: OperatorMode = "none"
    background: Background = "live"
    realm_logins: list[str] = Field(default_factory=list)
    missing_logins: list[str] = Field(default_factory=list)
    items: list[PlanItem]
    handovers: list[dict[str, JsonValue]] = Field(default_factory=list)
    """Shift handovers of the old seed that name live work items (for the operators)."""

    def item(self, seed_ticket_id: str) -> PlanItem:
        for item in self.items:
            if item.seed_ticket_id == seed_ticket_id:
                return item
        msg = f"no plan item {seed_ticket_id}"
        raise KeyError(msg)


def plan_json(plan: LivePlan) -> str:
    """The plan file's text: camelCase, laid out as Prettier would (``jsonfmt``)."""
    raw: JsonValue = plan.model_dump(mode="json", by_alias=True)
    return jsonfmt.dumps(raw)


def number_of(ticket_id: str) -> int:
    return int(ticket_id.rsplit("-", 1)[1])


def _step_json(story: Story) -> list[dict[str, JsonValue]]:
    steps: list[dict[str, JsonValue]] = []
    for step in story.steps:
        dumped: dict[str, JsonValue] = step.model_dump(
            mode="json", by_alias=True, exclude_none=True
        )
        dumped.pop("after", None)
        dumped["afterSeconds"] = int(step.after.total_seconds())
        steps.append(dumped)
    return steps


def _target(story: Story) -> dict[str, JsonValue]:
    ticket = story.ticket
    return {
        "type": ticket.type.value,
        "title": ticket.title,
        "priority": ticket.priority.value,
        "classification": ticket.classification.value,
        "team": ticket.team,
        "assignee": ticket.assignee,
        "parentId": ticket.parent_id,
        "requester": ticket.requester,
        "source": ticket.source,
    }


def _creates(story: Story) -> list[str]:
    created = [s.ticket_id for s in story.steps if s.action == "portal_report" and s.ticket_id]
    return [*created, story.ticket_id]


def _kind(story: Story) -> ItemKind:
    if not live(story):
        return "history"
    return "operator" if story.creation.by == "operator" else "ingest"


def story_item(story: Story, start: datetime, logins: frozenset[str] | None) -> PlanItem:
    kind = _kind(story)
    operators = story.operators
    routed: dict[str, JsonValue] | None = None
    planters: list[str]
    if kind == "history":
        planters = [planter_name(story.id, "world")]
    elif kind == "ingest" and story.creation.by == "detection":
        planters = [planter_name(story.id, "world"), planter_name(story.id, "signals")]
    else:
        planters = [planter_name(story.id)]
    if kind == "ingest":
        routed = {
            "title": story.creation.title or story.ticket.title,
            "team": story.creation.routed_team or story.ticket.team,
            "priority": (story.creation.routed_priority or story.ticket.priority).value,
            "source": story.ticket.source,
            "classification": story.ticket.classification.value,
        }
    return PlanItem(
        position=1,
        kind=kind,
        seed_ticket_id=story.ticket_id,
        ticket_id=story.ticket_id,
        story_id=story.id,
        created_by="seed" if kind == "history" else story.creation.by,
        creates=_creates(story) if kind == "operator" else [],
        operators=list(operators),
        missing_logins=(
            [] if logins is None or kind == "history" else [o for o in operators if o not in logins]
        ),
        start=start,
        planters=planters,
        sections=list(story.sections),
        references=list(story.references),
        stage=story.stage,
        target=_target(story),
        routed=routed,
        steps=_step_json(story) if kind != "history" else [],
    )


def _people(definition: Mapping[str, JsonValue]) -> list[str]:
    people = definition.get("people")
    return [str(p) for p in people] if isinstance(people, list) else []


def extra_item(
    definition: Mapping[str, JsonValue], logins: frozenset[str] | None, *, inline: bool
) -> PlanItem:
    seed_id = str(definition["ticketId"])
    people = _people(definition)
    target: dict[str, JsonValue] = {
        key: definition.get(key)
        for key in ("type", "title", "priority", "classification", "team", "assignee")
    }
    target.update(
        parentId=definition.get("parentId"),
        requester=definition.get("requester"),
        source=definition.get("source"),
    )
    return PlanItem(
        position=1,
        kind="operator-extra",
        seed_ticket_id=seed_id,
        ticket_id=seed_id if inline else None,
        created_by="operator",
        creates=[seed_id],
        operators=people,
        missing_logins=[] if logins is None else [p for p in people if p not in logins],
        stage=str(definition.get("stage") or ""),
        target=target,
        definition=dict(definition),
    )


def build_plan(
    stories: Sequence[Story],
    extras: Iterable[Mapping[str, JsonValue]],
    *,
    end: datetime,
    now: datetime,
    logins: frozenset[str] | None = None,
    starts: Mapping[str, datetime] | None = None,
    gap: timedelta = timedelta(minutes=31),
    handovers: Sequence[dict[str, JsonValue]] = (),
    operator_mode: OperatorMode = "none",
    background: Background = "live",
) -> LivePlan:
    """Every story in planting order, the extras after them (an extra a story names as its
    parent keeps its place before that story). ``starts`` reuses the start times of an
    earlier plan (a re-run plants the same world at the same times); otherwise the stories
    are scheduled to end at ``end`` (``catalog.schedule``)."""
    ordered = list(stories)
    scheduled = dict((s.id, start) for s, start in schedule(end, ordered, gap=gap))
    if starts:
        scheduled.update({k: v for k, v in starts.items() if k in scheduled})
    story_ids = {s.ticket_id for s in ordered}
    portal_reports = {t for s in ordered for t in _creates(s)[:-1]}
    parents = {s.ticket.parent_id for s in ordered if s.ticket.parent_id is not None}
    definitions = [
        d
        for d in extras
        if str(d["ticketId"]) not in story_ids and str(d["ticketId"]) not in portal_reports
    ]
    inline = [d for d in definitions if str(d["ticketId"]) in parents]
    after = [d for d in definitions if str(d["ticketId"]) not in parents]
    items: list[PlanItem] = [story_item(s, scheduled[s.id], logins) for s in ordered]
    items.extend(extra_item(d, logins, inline=True) for d in inline)
    items.sort(key=lambda i: number_of(i.seed_ticket_id))
    items.extend(extra_item(d, logins, inline=False) for d in after)
    for position, item in enumerate(items, start=1):
        item.position = position
    missing = sorted({login for item in items for login in item.missing_logins})
    return LivePlan(
        generated_at=now,
        operator_mode=operator_mode,
        background=background,
        realm_logins=sorted(logins) if logins is not None else [],
        missing_logins=missing,
        items=items,
        handovers=list(handovers),
    )
