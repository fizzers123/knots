"""The live reset: plant the stories in order and wait until KNOTS has done its part.

For each plan item, in order (``plan.build_plan``):

- ``history``: plant its world (``<story>.world``), ask the worker to enrich the seeded
  work item (with the entities of the story's signals, ``history_subjects``), wait until
  every declared section is ``ok`` and non-empty.
- After the sections of any item: wait until a system note of the work item references
  each of the story's ``references`` (GP-001: rule #88 on SEC-INC-48213, noted by the
  network enrichment).
- ``ingest``: set the number sequence to the story's number (owner,
  ``START_TICKET_NUMBERS_AT``), plant the story, wait until the worker has created the
  work item with that number, routed as KNOTS routes it (title, team, priority, source,
  classification), every signal has its expected disposition and every declared section
  is filled. A detection-created case (SEC-INC-48213) is planted in two steps: its world
  with the Defender alert first, its source items after the case exists, so its medium
  signals join it instead of staying ``new``.
- ``operator`` / ``operator-extra``: plant the story's world (extras have none). Then,
  by ``operator_mode``: ``none`` goes on (``waiting-operator``; the number is lost);
  ``wait`` sets the sequence, marks the item ``operator-turn`` in the plan file and
  waits for the work item to appear; ``command`` does the same after running the
  operator command (LV-022's Playwright operator).

At the end, with ``background="live"``, the mock world's PROD tenant is reset with its
generated signals on and every story's world is planted again at the same times (the
source items stay read: the cursors are past them).

An extra that takes the next free number is found by its type, the one its requester
raised first (``Store.find_created``), not by its seed title: the portal names reports
and requests itself, and a SOC lead may open an item for an employee.

Re-running on the same database is safe: an item whose work item exists is not planted
again as a signal source and its number is not set; its world is planted (the run
begins with a fresh mock world) and it is verified again, its sections and signals but
not its routed values, which people have changed since (``FROM=live`` after the
operators). Anything missing fails loudly,
naming the story, and the plan file says which item and why. Output and the plan name
IDs, statuses, field and section names only, never record values.
"""

import asyncio
import os
import shlex
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind
from vibesoar_demo_stories.checks import has_data
from vibesoar_demo_stories.live.plan import (
    LivePlan,
    OperatorMode,
    PlanItem,
    number_of,
    plan_json,
)
from vibesoar_demo_stories.model import Story
from vibesoar_demo_stories.plant import planter_name

WorldSignals = Literal["off", "live"]
DISPOSITIONS: Mapping[str, str] = {
    "creates": "correlated",
    "joins": "correlated",
    "new": "new",
    "suppressed": "suppressed",
    "false_positive": "false_positive",
}
"""Story ``expect.disposition`` to the stored signal disposition."""


class LiveError(Exception):
    """The reset cannot go on; the message names the story or work item (no values)."""


@dataclass(frozen=True)
class TicketFacts:
    id: str
    type: str
    title: str
    priority: str
    team: str
    classification: str
    source: str | None
    state: str
    requester: str | None = None


@dataclass(frozen=True)
class SignalFacts:
    external_id: str
    disposition: str
    ticket_id: str | None


@dataclass(frozen=True)
class SectionFacts:
    status: str
    data: Mapping[str, JsonValue]


class World(Protocol):
    """The mock world's admin API (``WorldAdmin``), as far as the reset needs it."""

    async def reset(self, signals: WorldSignals) -> None: ...

    async def plant(self, planter: str, start: datetime) -> None: ...


class Store(Protocol):
    """What the reset reads and the one thing it sets in the database."""

    async def start_numbers_at(self, number: int) -> None: ...

    async def ticket(self, ticket_id: str) -> TicketFacts | None: ...

    async def sections(self, ticket_id: str) -> dict[ContextSectionKind, SectionFacts]: ...

    async def story_signals(self, story_id: str) -> list[SignalFacts]: ...

    async def highest_number(self) -> int: ...

    async def find_created(self, above: int, ticket_type: str, requester: str | None) -> str | None:
        """The lowest-numbered work item above ``above`` of this type, the one raised by
        ``requester`` first, else any (someone may open it for the requester). Not by
        title: the portal names reports and requests itself, and people rename items.
        Unambiguous because the reset creates one item at a time, canaries off."""
        ...

    async def request_enrichment(self, ticket_id: str, entity_ids: list[str]) -> None: ...

    async def system_refs(self, ticket_id: str) -> set[str]:
        """The ``entityRef`` of every system note of the work item (not comments)."""
        ...


class Operators(Protocol):
    mode: OperatorMode

    async def turn(self, item: PlanItem, plan_path: Path) -> None:
        """Create the work items of ``item`` (``creates``) through the UI, now."""
        ...


class NoOperators:
    mode: OperatorMode = "none"

    async def turn(self, item: PlanItem, plan_path: Path) -> None:
        del item, plan_path


class WaitingOperators:
    """Someone else (a Playwright process watching the plan file) creates the item."""

    mode: OperatorMode = "wait"

    async def turn(self, item: PlanItem, plan_path: Path) -> None:
        del item, plan_path


class CommandOperators:
    """Runs the operator command for each item, without a shell.

    ``template`` is split like a shell line; ``{story}``, ``{ticket}``, ``{position}``,
    ``{kind}`` and ``{plan}`` are replaced in each argument. The command also gets
    ``KNOTS_PLAN_FILE``, ``KNOTS_PLAN_POSITION``, ``KNOTS_STORY``, ``KNOTS_TICKET`` and
    ``KNOTS_ITEM_KIND`` in its environment. A non-zero exit fails the reset."""

    mode: OperatorMode = "command"

    def __init__(self, template: str) -> None:
        self.argv = shlex.split(template)
        if not self.argv:
            msg = "the operator command is empty"
            raise ValueError(msg)

    async def turn(self, item: PlanItem, plan_path: Path) -> None:
        values = {
            "story": item.story_id or "",
            "ticket": item.ticket_id or item.seed_ticket_id,
            "position": str(item.position),
            "kind": item.kind,
            "plan": str(plan_path),
        }
        argv = [arg.format(**values) for arg in self.argv]
        env = {
            **os.environ,
            "KNOTS_PLAN_FILE": str(plan_path),
            "KNOTS_PLAN_POSITION": str(item.position),
            "KNOTS_STORY": item.story_id or "",
            "KNOTS_TICKET": item.ticket_id or "",
            "KNOTS_ITEM_KIND": item.kind,
        }
        process = await asyncio.create_subprocess_exec(*argv, env=env)
        code = await process.wait()
        if code != 0:
            name = item.story_id or item.seed_ticket_id
            msg = f"{name}: the operator command exited with {code}"
            raise LiveError(msg)


@dataclass(frozen=True)
class DriverSettings:
    ticket_timeout: float = 180.0
    """How long to wait for the worker to create an ingested work item."""
    section_timeout: float = 240.0
    """How long to wait for enrichment to fill the declared sections."""
    operator_timeout: float = 900.0
    """How long an operator may take to create a work item."""
    poll_seconds: float = 2.0


def expected_signals(story: Story) -> list[tuple[str, str]]:
    """(event key, stored disposition) of each source item the intake must store.
    Reported mails are left out: their transport id is a hash (the Message-ID carries the
    story key)."""
    return [
        (event.key, DISPOSITIONS[event.expect.disposition])
        for event in story.signal_events
        if event.kind != "reported_mail"
    ]


def history_subjects(story: Story) -> list[str]:
    """What a seeded work item is about, for its enrichment: the entities of the signals
    that opened or joined it live (the seed's work item has no alert of its own), in
    order, at most 50. Empty for a story a person opened (its text names its hosts)."""
    refs = [
        ref
        for event in story.signal_events
        if event.expect.disposition in ("creates", "joins")
        for ref in event.expect.entity_refs
    ]
    return list(dict.fromkeys(refs))[:50]


Writer = Callable[[str], None]


def _stdout(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


@dataclass
class Driver:
    plan: LivePlan
    plan_path: Path
    world: World
    store: Store
    stories: Mapping[str, Story]
    operators: Operators = field(default_factory=NoOperators)
    settings: DriverSettings = field(default_factory=DriverSettings)
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    out: Writer = _stdout

    def save(self) -> None:
        """Write the plan atomically (an operator process may read it at any time)."""
        self.plan_path.parent.mkdir(parents=True, exist_ok=True)
        partial = self.plan_path.with_suffix(self.plan_path.suffix + ".partial")
        partial.write_text(plan_json(self.plan), encoding="utf-8")
        partial.replace(self.plan_path)

    def _say(self, item: PlanItem, text: str) -> None:
        total = len(self.plan.items)
        name = item.ticket_id or item.created_ticket_id or f"{item.seed_ticket_id} (seed)"
        self.out(f"[{item.position:>2}/{total}] {name:<15} {item.kind:<14} {text}")

    async def _until[T](
        self, check: Callable[[], Awaitable[T | None]], limit: float, what: str
    ) -> T:
        waited = 0.0
        while True:
            found = await check()
            if found is not None:
                return found
            if waited >= limit:
                raise LiveError(what)
            await self.sleep(self.settings.poll_seconds)
            waited += self.settings.poll_seconds

    async def _ticket(self, ticket_id: str, limit: float, name: str) -> TicketFacts:
        return await self._until(
            lambda: self.store.ticket(ticket_id),
            limit,
            f"{name}: work item {ticket_id} did not appear within {limit:.0f} s",
        )

    async def _sections(
        self,
        item: PlanItem,
        ticket_id: str,
        again: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        """Wait for the declared sections; ``again`` asks once more every ten polls (a
        sweep without subjects may have run in between)."""
        name = item.story_id or item.seed_ticket_id
        wanted = list(item.sections)
        last: dict[ContextSectionKind, SectionFacts] = {}
        polls = 0

        async def filled() -> bool | None:
            nonlocal last, polls
            polls += 1
            if again is not None and polls % 10 == 0:
                await again()
            last = await self.store.sections(ticket_id)
            ready = all(
                kind in last and last[kind].status == "ok" and has_data(kind, last[kind].data)
                for kind in wanted
            )
            return True if ready else None

        try:
            await self._until(filled, self.settings.section_timeout, "")
        except LiveError:
            missing = [
                f"{k.value} ({last[k].status if k in last else 'missing'})"
                for k in wanted
                if k not in last or last[k].status != "ok" or not has_data(k, last[k].data)
            ]
            msg = f"{name}: sections of {ticket_id} not filled: {', '.join(missing)}"
            raise LiveError(msg) from None
        item.checked_sections = {k.value: last[k].status for k in wanted}
        await self._references(item, ticket_id)

    async def _references(self, item: PlanItem, ticket_id: str) -> None:
        """Wait for the system notes the story declares (``references``): KNOTS writes
        them while it enriches, the activity writer turns them into notes."""
        wanted = list(item.references)
        if not wanted:
            return
        seen: set[str] = set()

        async def noted() -> bool | None:
            nonlocal seen
            seen = await self.store.system_refs(ticket_id)
            return True if all(ref in seen for ref in wanted) else None

        try:
            await self._until(noted, self.settings.section_timeout, "")
        except LiveError:
            name = item.story_id or item.seed_ticket_id
            missing = ", ".join(ref for ref in wanted if ref not in seen)
            msg = f"{name}: no system note of {ticket_id} references {missing}"
            raise LiveError(msg) from None
        item.checked_references = wanted

    async def _signals(self, story: Story, ticket_id: str) -> None:
        expected = expected_signals(story)
        if not expected:
            return
        last: list[SignalFacts] = []

        async def settled() -> bool | None:
            nonlocal last
            last = await self.store.story_signals(story.id)
            return True if not _signal_problems(expected, last, ticket_id) else None

        try:
            await self._until(settled, self.settings.ticket_timeout, "")
        except LiveError:
            problems = _signal_problems(expected, last, ticket_id)
            msg = f"{story.id}: signals not as expected: {', '.join(problems)}"
            raise LiveError(msg) from None

    async def _plant(self, item: PlanItem, planter: str) -> None:
        if item.start is None:
            msg = f"{item.story_id}: no start time"
            raise LiveError(msg)
        await self.world.plant(planter, item.start)

    async def _start_numbers_at(self, item: PlanItem, ticket_id: str) -> None:
        number = number_of(ticket_id)
        highest = await self.store.highest_number()
        if highest >= number:
            name = item.story_id or item.seed_ticket_id
            msg = f"{name}: number {number} is taken (highest work item {highest})"
            raise LiveError(msg)
        await self.store.start_numbers_at(number)

    async def _history(self, item: PlanItem) -> None:
        ticket_id = item.seed_ticket_id
        if await self.store.ticket(ticket_id) is None:
            msg = f"{item.story_id}: the seeded work item {ticket_id} is missing (vs-db seed demo)"
            raise LiveError(msg)
        for planter in item.planters:
            await self._plant(item, planter)
        item.status = "planted"
        subjects = history_subjects(self._story(item))

        async def enrich() -> None:
            await self.store.request_enrichment(ticket_id, subjects)

        await enrich()
        await self._sections(item, ticket_id, again=enrich)
        item.created_ticket_id = ticket_id

    def _story(self, item: PlanItem) -> Story:
        if item.story_id is None or item.story_id not in self.stories:
            msg = f"{item.seed_ticket_id}: no story {item.story_id}"
            raise LiveError(msg)
        return self.stories[item.story_id]

    async def _ingest(self, item: PlanItem) -> None:
        """Only a new item still has KNOTS' routed values to check: after the operators
        (FROM=live) people have renamed, reassigned and reprioritised it."""
        story = self._story(item)
        ticket_id = story.ticket_id
        exists = await self.store.ticket(ticket_id) is not None
        if exists:
            await self._plant(item, planter_name(story.id, "world"))
        else:
            await self._start_numbers_at(item, ticket_id)
            await self._plant(item, item.planters[0])
        item.status = "planted"
        self.save()
        ticket = await self._ticket(ticket_id, self.settings.ticket_timeout, story.id)
        if not exists and len(item.planters) > 1:
            for planter in item.planters[1:]:
                await self._plant(item, planter)
        if not exists:
            self._check_routed(item, story, ticket)
        await self._signals(story, ticket_id)
        await self._sections(item, ticket_id)
        item.created_ticket_id = ticket_id

    def _check_routed(self, item: PlanItem, story: Story, ticket: TicketFacts) -> None:
        routed = item.routed or {}
        seen = {
            "title": ticket.title,
            "team": ticket.team,
            "priority": ticket.priority,
            "source": ticket.source,
            "classification": ticket.classification,
            "type": ticket.type,
        }
        wanted: dict[str, JsonValue] = {**routed, "type": story.ticket.type.value}
        wrong = sorted(k for k, v in wanted.items() if seen.get(k) != v)
        if wrong:
            msg = f"{story.id}: {ticket.id} differs in {', '.join(wrong)}"
            raise LiveError(msg)

    async def _operator(self, item: PlanItem) -> None:
        story = self._story(item)
        existing = [t for t in item.creates if await self.store.ticket(t) is not None]
        if existing:
            await self._plant(item, planter_name(story.id, "world"))
        else:
            await self._plant(item, item.planters[0])
        item.status = "planted"
        missing = [t for t in item.creates if t not in existing]
        if missing and self.operators.mode == "none":
            item.status = "waiting-operator"
            return
        if missing:
            await self._start_numbers_at(item, missing[0])
            item.status = "operator-turn"
            self.save()
            await self.operators.turn(item, self.plan_path)
            for ticket_id in missing:
                await self._ticket(ticket_id, self.settings.operator_timeout, story.id)
        await self._sections(item, story.ticket_id)
        item.created_ticket_id = story.ticket_id

    async def _extra(self, item: PlanItem) -> None:
        definition = item.definition or {}
        ticket_type = str(definition.get("type"))
        raised_by = definition.get("requester")
        requester = raised_by if isinstance(raised_by, str) and raised_by else None
        if item.ticket_id is not None:
            if await self.store.ticket(item.ticket_id) is not None:
                item.created_ticket_id = item.ticket_id
                return
        elif item.created_ticket_id is not None:
            if await self.store.ticket(item.created_ticket_id) is not None:
                return
            item.created_ticket_id = None
        if self.operators.mode == "none":
            item.status = "waiting-operator"
            return
        highest = await self.store.highest_number()
        if item.ticket_id is not None:
            await self._start_numbers_at(item, item.ticket_id)
        item.status = "operator-turn"
        self.save()
        await self.operators.turn(item, self.plan_path)
        if item.ticket_id is not None:
            await self._ticket(item.ticket_id, self.settings.operator_timeout, item.seed_ticket_id)
            item.created_ticket_id = item.ticket_id
            return
        item.created_ticket_id = await self._until(
            lambda: self.store.find_created(highest, ticket_type, requester),
            self.settings.operator_timeout,
            f"{item.seed_ticket_id}: no new {ticket_type} appeared",
        )

    async def _item(self, item: PlanItem) -> None:
        match item.kind:
            case "history":
                await self._history(item)
            case "ingest":
                await self._ingest(item)
            case "operator":
                await self._operator(item)
            case "operator-extra":
                await self._extra(item)
        if item.status not in ("waiting-operator",):
            item.status = "verified"

    async def run(self) -> LivePlan:
        self.plan.operator_mode = self.operators.mode
        self.save()
        await self.world.reset("off")
        self.out(f"Mock world reset (signals off); {len(self.plan.items)} items in the plan")
        for item in self.plan.items:
            item.problem = None
            try:
                await self._item(item)
            except LiveError as error:
                item.status = "failed"
                item.problem = str(error)
                self.save()
                self._say(item, f"FAILED: {error}")
                raise
            self.save()
            sections = ", ".join(f"{k} {v}" for k, v in item.checked_sections.items())
            self._say(item, item.status + (f" ({sections})" if sections else ""))
        if self.plan.background == "live":
            await self.world.reset("live")
            for item in self.plan.items:
                if item.story_id is not None and item.start is not None:
                    await self.world.plant(planter_name(item.story_id, "world"), item.start)
            self.out("Mock world reset with live signals; every story's world planted again")
        self.plan.finished_at = self.clock()
        self.save()
        return self.plan


def _signal_problems(
    expected: Sequence[tuple[str, str]], stored: Sequence[SignalFacts], ticket_id: str
) -> list[str]:
    problems: list[str] = []
    for key, disposition in expected:
        found = [s for s in stored if s.external_id.endswith(f"-{key}")]
        if not found:
            problems.append(f"{key} missing")
            continue
        signal = found[0]
        if signal.disposition != disposition:
            problems.append(f"{key} {signal.disposition} (want {disposition})")
        elif disposition == "correlated" and signal.ticket_id != ticket_id:
            problems.append(f"{key} on another work item")
    return problems
