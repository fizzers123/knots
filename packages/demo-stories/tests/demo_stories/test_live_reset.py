"""LV-020: the live plan and its driver, against a fake mock world and a fake worker.

The fake world records what is planted; the fake store plays the worker: when a story
that KNOTS creates is planted, it opens the work item with the next number of the
sequence (a detection case from its ``.world`` part, its signals join after
``.signals``) and fills its sections; operators create theirs when it is their turn.
"""

import asyncio
import json
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind
from vibesoar_db.seed.demo.live import LIVE, handover_definitions, live_items
from vibesoar_demo_stories import Story, load_stories
from vibesoar_demo_stories.live import jsonfmt
from vibesoar_demo_stories.live.driver import (
    CommandOperators,
    Driver,
    DriverSettings,
    LiveError,
    SectionFacts,
    SignalFacts,
    TicketFacts,
    WaitingOperators,
    WorldSignals,
    expected_signals,
)
from vibesoar_demo_stories.live.plan import (
    Background,
    LivePlan,
    PlanItem,
    build_plan,
    number_of,
    plan_json,
)

NOW = datetime(2026, 10, 31, 12, 0, tzinfo=UTC)
STORIES = load_stories()
BY_ID = {s.id: s for s in STORIES}
LOGINS = frozenset(
    {"rkeller", "avogel", "pfrei", "kzimmermann", "msteiner", "jmeier", "droth", "rhuber"}
)
FILLED: dict[ContextSectionKind, dict[str, JsonValue]] = {
    ContextSectionKind.ENDPOINT: {"devices": [{"deviceId": "device:x"}]},
    ContextSectionKind.NETWORK: {"nac": [{"deviceId": "device:x"}]},
    ContextSectionKind.EMAIL: {"messages": [{"id": "m"}]},
    ContextSectionKind.SANDBOX: {"reports": [{"id": "r"}]},
    ContextSectionKind.IDENTITY_RISK: {"users": [{"id": "u"}]},
    ContextSectionKind.ACCESS: {"users": [{"id": "u"}]},
    ContextSectionKind.VULNERABILITIES: {"devices": [{"findings": [{"id": "f"}]}]},
}
SEEDED = {"SEC-VUL-45518", "SEC-INC-48180", "SEC-INC-48198"}


def make_plan(background: Background = "live") -> LivePlan:
    return build_plan(
        STORIES,
        live_items(),
        end=NOW,
        now=NOW,
        logins=LOGINS,
        handovers=handover_definitions(),
        background=background,
    )


def test_the_plan_orders_every_live_work_item() -> None:
    """Every work item the old seed had from 48213 on is planned once (the portal report of
    SEC-INC-48249 is created by its story)."""
    plan = make_plan()
    kinds = {i.seed_ticket_id: i.kind for i in plan.items}
    assert [i.position for i in plan.items] == list(range(1, len(plan.items) + 1))
    assert {k for k, v in kinds.items() if v == "history"} == SEEDED
    assert {k for k, v in kinds.items() if v == "ingest"} == {
        s.ticket_id for s in STORIES if s.creation.by != "operator" and s.ticket.number >= 48213
    }
    planned = {t for i in plan.items for t in (i.creates or [i.seed_ticket_id])}
    assert planned >= {t.id for t in LIVE}
    assert kinds["SEC-ADV-48251"] == "operator-extra"
    assert "SEC-RPT-48248" not in kinds
    assert plan.item("SEC-INC-48249").creates == ["SEC-RPT-48248", "SEC-INC-48249"]
    assert plan.handovers


def test_stories_in_number_order_then_the_extras() -> None:
    """An extra that a story names as its parent keeps its place (and its number); the other
    extras come after the last story and take the next free numbers."""
    plan = make_plan()
    stories = [i for i in plan.items if i.kind != "operator-extra"]
    assert [number_of(i.seed_ticket_id) for i in stories] == sorted(
        number_of(i.seed_ticket_id) for i in stories
    )
    assert stories[3].seed_ticket_id == "SEC-INC-48213"
    extra_named_as_a_parent = plan.item("SEC-ADV-48251")
    assert extra_named_as_a_parent.ticket_id == "SEC-ADV-48251"
    assert extra_named_as_a_parent.position < plan.item("SEC-VUL-48254").position
    last_story = max(i.position for i in stories)
    other_extras = [i for i in plan.items if i.position > last_story]
    assert other_extras
    assert all(i.kind == "operator-extra" and i.ticket_id is None for i in other_extras)
    assert [number_of(i.seed_ticket_id) for i in other_extras] == sorted(
        number_of(i.seed_ticket_id) for i in other_extras
    )


def test_the_plan_says_how_each_item_is_created() -> None:
    plan = make_plan()
    first = plan.item("SEC-INC-48213")
    assert first.created_by == "detection"
    assert first.planters == ["sec-inc-48213.world", "sec-inc-48213.signals"]
    assert first.routed == {
        "title": BY_ID["sec-inc-48213"].creation.title,
        "team": "soc-l1",
        "priority": BY_ID["sec-inc-48213"].ticket.priority.value,
        "source": "defender-endpoint",
        "classification": "confidential",
    }
    assert first.target["team"] == "soc-l2"
    assert first.stage == "contained"
    beacon = plan.item("SEC-INC-48240")
    assert beacon.planters == ["sec-inc-48240"]
    assert [k.value for k in beacon.sections] == ["endpoint", "network", "vulnerabilities"]
    assert plan.item("SEC-VUL-45518").planters == ["sec-vul-45518.world"]
    operator = plan.item("SEC-INC-48219")
    assert operator.created_by == "operator"
    assert operator.operators == ["msteiner", "avogel"]
    assert operator.steps[0]["action"] == "create"
    assert "afterSeconds" in operator.steps[0]
    extra = plan.item("SEC-RPT-48216")
    assert extra.definition is not None
    assert extra.definition["title"] == "Lost badge"
    assert extra.target["type"] == "security_report"


def test_missing_logins_are_named() -> None:
    plan = make_plan()
    assert "bfrei" in plan.missing_logins
    for ticket in ("SEC-VUL-48254", "SEC-VUL-48260", "SEC-VUL-48261"):
        assert plan.item(ticket).missing_logins == ["bfrei"], ticket
    history_where_nobody_acts = plan.item("SEC-VUL-45518")
    assert history_where_nobody_acts.missing_logins == []


def test_starts_are_scheduled_in_the_past_and_can_be_reused() -> None:
    plan = make_plan()
    starts = [i.start for i in plan.items if i.start is not None]
    first_signal_of_each_story = [
        i.start + BY_ID[i.story_id].signals_from
        for i in plan.items
        if i.start is not None and i.story_id is not None
    ]
    assert first_signal_of_each_story == sorted(first_signal_of_each_story)
    assert all(s < NOW for s in starts)
    assert NOW - starts[0] < timedelta(hours=24)
    earlier = {i.story_id: i.start for i in plan.items if i.story_id and i.start}
    again = build_plan(STORIES, live_items(), end=NOW.replace(day=30), now=NOW, starts=earlier)
    assert [i.start for i in again.items] == [i.start for i in plan.items]


def test_the_plan_is_camel_case_json() -> None:
    raw = json.loads(make_plan().model_dump_json(by_alias=True))
    item = raw["items"][3]
    assert {"seedTicketId", "ticketId", "createdBy", "missingLogins", "checkedSections"} <= set(
        item
    )
    assert LivePlan.model_validate(raw).items[3].seed_ticket_id == "SEC-INC-48213"


@dataclass
class FakeWorld:
    planted: list[str] = field(default_factory=list)
    resets: list[WorldSignals] = field(default_factory=list)
    on_plant: list["FakeWorker"] = field(default_factory=list)

    async def reset(self, signals: WorldSignals) -> None:
        self.resets.append(signals)

    async def plant(self, planter: str, start: datetime) -> None:
        del start
        self.planted.append(planter)
        for worker in self.on_plant:
            worker.planted(planter)


@dataclass
class FakeWorker:
    """The fake database, and the worker that fills it."""

    next_number: int = 48213
    tickets: dict[str, TicketFacts] = field(default_factory=dict)
    sections_of: dict[str, dict[ContextSectionKind, SectionFacts]] = field(default_factory=dict)
    signals: dict[str, list[SignalFacts]] = field(default_factory=dict)
    starts: list[int] = field(default_factory=list)
    enrichments: list[str] = field(default_factory=list)
    subjects: dict[str, list[str]] = field(default_factory=dict)
    wrong_number_for: str | None = None
    empty_section_for: str | None = None
    unnoted_for: str | None = None
    """A story whose declared references the fake enrichment never notes."""
    notes: dict[str, set[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for ticket_id in SEEDED:
            story = BY_ID[ticket_id.lower()]
            self.tickets[ticket_id] = self._facts(story, ticket_id)

    @staticmethod
    def _facts(story: Story, ticket_id: str) -> TicketFacts:
        creation = story.creation
        return TicketFacts(
            id=ticket_id,
            type=story.ticket.type.value,
            title=creation.title or story.ticket.title,
            priority=(creation.routed_priority or story.ticket.priority).value,
            team=creation.routed_team or story.ticket.team,
            classification=story.ticket.classification.value,
            source=story.ticket.source,
            state="new",
        )

    def fill(self, story: Story, ticket_id: str) -> None:
        data = FILLED
        self.sections_of[ticket_id] = {
            kind: SectionFacts("ok", {} if story.id == self.empty_section_for else data[kind])
            for kind in story.sections
        }
        if story.id != self.unnoted_for:
            self.notes[ticket_id] = set(story.references)

    def create(self, story: Story, ticket_id: str | None = None) -> str:
        prefix = story.ticket_id.rsplit("-", 1)[0]
        number = self.next_number + (1 if story.id == self.wrong_number_for else 0)
        made = ticket_id or f"{prefix}-{number}"
        self.next_number = number_of(made) + 1
        self.tickets[made] = self._facts(story, made)
        self.fill(story, made)
        return made

    def _signals(self, story: Story, ticket_id: str) -> None:
        self.signals[story.id] = [
            SignalFacts(
                f"src-story-{story.id}-{key}",
                disposition,
                ticket_id if disposition == "correlated" else None,
            )
            for key, disposition in expected_signals(story)
        ]

    def planted(self, planter: str) -> None:
        story_id, _, part = planter.partition(".")
        story = BY_ID[story_id]
        if story.ticket.number < 48213 or story.creation.by == "operator":
            if story.ticket_id in self.tickets:
                self.fill(story, story.ticket_id)
            return
        if story.ticket_id in self.tickets and part == "world":
            return
        if story.creation.by == "detection" and part == "world":
            self.create(story)
            return
        if story.creation.by == "detection" and part == "signals":
            self._signals(story, story.ticket_id)
            return
        made = self.create(story)
        self._signals(story, made)

    async def start_numbers_at(self, number: int) -> None:
        self.starts.append(number)
        self.next_number = number

    async def ticket(self, ticket_id: str) -> TicketFacts | None:
        return self.tickets.get(ticket_id)

    async def sections(self, ticket_id: str) -> dict[ContextSectionKind, SectionFacts]:
        return self.sections_of.get(ticket_id, {})

    async def story_signals(self, story_id: str) -> list[SignalFacts]:
        return self.signals.get(story_id, [])

    async def highest_number(self) -> int:
        return max((number_of(t) for t in self.tickets), default=0)

    async def find_created(self, above: int, ticket_type: str, requester: str | None) -> str | None:
        found = sorted(
            (requester is not None and t.requester != requester, number_of(t.id), t.id)
            for t in self.tickets.values()
            if number_of(t.id) > above and t.type == ticket_type
        )
        return found[0][2] if found else None

    async def request_enrichment(self, ticket_id: str, entity_ids: list[str]) -> None:
        self.enrichments.append(ticket_id)
        self.subjects[ticket_id] = entity_ids

    async def system_refs(self, ticket_id: str) -> set[str]:
        return self.notes.get(ticket_id, set())


class FakeOperators(WaitingOperators):
    """Creates the item's work items, as LV-022's operators would through the UI. With
    ``titles="portal"`` the extras get the titles the portal gives them, not the seed's."""

    def __init__(self, worker: FakeWorker, titles: str = "seed") -> None:
        self.worker = worker
        self.turns: list[str] = []
        self.titles = titles

    async def turn(self, item: PlanItem, plan_path: Path) -> None:
        saved = LivePlan.model_validate_json(await asyncio.to_thread(plan_path.read_text))
        assert saved.items[item.position - 1].status == "operator-turn"
        self.turns.append(item.seed_ticket_id)
        if item.story_id is not None:
            story = BY_ID[item.story_id]
            for ticket_id in item.creates:
                self.worker.create(story, ticket_id)
            return
        definition = item.definition or {}
        number = self.worker.next_number
        made = f"{item.seed_ticket_id.rsplit('-', 1)[0]}-{number}"
        self.worker.next_number = number + 1
        self.worker.tickets[made] = TicketFacts(
            id=made,
            type=str(definition["type"]),
            title=(
                f"Named by the portal {number}"
                if self.titles == "portal"
                else str(definition["title"])
            ),
            priority=str(definition["priority"]),
            team=str(definition["team"]),
            classification=str(definition["classification"]),
            source=None,
            state="new",
            requester=(
                "kzimmermann"
                if self.titles == "portal" and definition["type"] == "security_exception"
                else str(definition["requester"])
                if definition.get("requester")
                else None
            ),
        )


async def _no_sleep(_seconds: float) -> None:
    return None


def driver(
    tmp_path: Path, worker: FakeWorker, world: FakeWorld, plan: LivePlan | None = None
) -> Driver:
    world.on_plant.append(worker)
    return Driver(
        plan=plan or make_plan(),
        plan_path=tmp_path / "var" / "live-plan.json",
        world=world,
        store=worker,
        stories=BY_ID,
        settings=DriverSettings(ticket_timeout=4, section_timeout=4, operator_timeout=4),
        sleep=_no_sleep,
        clock=lambda: NOW,
        out=lambda _line: None,
    )


async def test_ingest_stories_get_their_numbers_operators_wait(tmp_path: Path) -> None:
    """SEC-INC-48213 is planted in two steps, and every story's world again after the live
    reset."""
    worker, world = FakeWorker(), FakeWorld()
    done = await driver(tmp_path, worker, world).run()
    status = {i.seed_ticket_id: i.status for i in done.items}
    for item in done.items:
        if item.kind in ("history", "ingest"):
            assert status[item.seed_ticket_id] == "verified", item.seed_ticket_id
        else:
            assert status[item.seed_ticket_id] == "waiting-operator", item.seed_ticket_id
    ingest = [i.seed_ticket_id for i in done.items if i.kind == "ingest"]
    assert worker.starts == [number_of(t) for t in ingest]
    assert set(ingest) <= set(worker.tickets)
    assert worker.enrichments == sorted(SEEDED, key=number_of)
    assert worker.subjects["SEC-INC-48198"] == ["user:u10227", "device:laptop-zh-0322"]
    assert worker.subjects["SEC-VUL-45518"] == []
    assert world.resets == ["off", "live"]
    assert world.planted.index("sec-inc-48213.world") < world.planted.index("sec-inc-48213.signals")
    assert world.planted[-len(STORIES) :] == [f"{s.id}.world" for s in STORIES]
    saved = LivePlan.model_validate_json((tmp_path / "var" / "live-plan.json").read_text())
    assert saved.finished_at == NOW
    assert saved.item("SEC-INC-48240").checked_sections == {
        "endpoint": "ok",
        "network": "ok",
        "vulnerabilities": "ok",
    }
    assert saved.item("SEC-INC-48213").checked_references == ["firewall_rule:fw-zh-01-88"]


async def test_operators_create_their_items_in_number_order(tmp_path: Path) -> None:
    worker, world = FakeWorker(), FakeWorld()
    operators = FakeOperators(worker)
    run = driver(tmp_path, worker, world, make_plan(background="off"))
    run.operators = operators
    done = await run.run()
    assert all(i.status == "verified" for i in done.items), [
        (i.seed_ticket_id, i.status, i.problem) for i in done.items if i.status != "verified"
    ]
    stories = [i for i in done.items if i.kind != "operator-extra" or i.ticket_id]
    for item in stories:
        assert item.created_ticket_id == item.seed_ticket_id
    assert worker.starts[:3] == [48213, 48219, 48222]
    extras = [i for i in done.items if i.kind == "operator-extra" and i.ticket_id is None]
    assert [number_of(i.created_ticket_id or "") for i in extras] == list(
        range(48268, 48268 + len(extras))
    )
    assert world.resets == ["off"]
    assert done.operator_mode == "wait"


async def test_a_second_run_ends_in_the_same_state(tmp_path: Path) -> None:
    worker, world = FakeWorker(), FakeWorld()
    first = await driver(tmp_path, worker, world).run()
    tickets = dict(worker.tickets)
    starts = list(worker.starts)
    again = await driver(tmp_path, worker, FakeWorld()).run()
    assert worker.tickets == tickets
    assert worker.starts == starts, "no number is set twice"
    assert [(i.seed_ticket_id, i.status) for i in again.items] == [
        (i.seed_ticket_id, i.status) for i in first.items
    ]


async def test_extras_are_found_by_type_and_requester_not_title(tmp_path: Path) -> None:
    worker, world = FakeWorker(), FakeWorld()
    run = driver(tmp_path, worker, world, make_plan(background="off"))
    run.operators = FakeOperators(worker, titles="portal")
    done = await run.run()
    extras = [i for i in done.items if i.kind == "operator-extra" and i.ticket_id is None]
    assert extras
    for item in extras:
        assert item.status == "verified", (item.seed_ticket_id, item.problem)
        made = worker.tickets[item.created_ticket_id or ""]
        definition = item.definition or {}
        assert made.type == definition["type"]
        if definition["type"] != "security_exception":
            assert made.requester == (definition.get("requester") or None)
    opened_by_a_soc_lead_for_an_employee = [
        i for i in extras if (i.definition or {})["type"] == "security_exception"
    ]
    assert opened_by_a_soc_lead_for_an_employee
    assert all(
        worker.tickets[i.created_ticket_id or ""].requester == "kzimmermann"
        for i in opened_by_a_soc_lead_for_an_employee
    )


async def test_a_rerun_after_the_operators_keeps_their_changes(tmp_path: Path) -> None:
    """People renamed, reassigned and reprioritised the ingested items (FROM=live)."""
    worker, world = FakeWorker(), FakeWorld()
    await driver(tmp_path, worker, world).run()
    ingest = [i.seed_ticket_id for i in make_plan().items if i.kind == "ingest"]
    for ticket_id in ingest:
        facts = worker.tickets[ticket_id]
        worker.tickets[ticket_id] = replace(
            facts, title=f"{facts.title} (renamed)", team="soc-leads", priority="critical"
        )
    again = await driver(tmp_path, worker, FakeWorld()).run()
    status = {i.seed_ticket_id: i.status for i in again.items}
    assert all(status[t] == "verified" for t in ingest), status
    assert worker.tickets[ingest[0]].team == "soc-leads"


async def test_a_wrong_number_fails_naming_the_story(tmp_path: Path) -> None:
    worker, world = FakeWorker(wrong_number_for="sec-inc-48240"), FakeWorld()
    with pytest.raises(LiveError, match=r"sec-inc-48240: work item SEC-INC-48240 did not appear"):
        await driver(tmp_path, worker, world).run()
    saved = LivePlan.model_validate_json((tmp_path / "var" / "live-plan.json").read_text())
    failed = saved.item("SEC-INC-48240")
    assert failed.status == "failed"
    assert failed.problem is not None
    assert "sec-inc-48240" in failed.problem


async def test_an_empty_section_fails_naming_the_story_and_section(tmp_path: Path) -> None:
    worker, world = FakeWorker(empty_section_for="sec-inc-48240"), FakeWorld()
    with pytest.raises(LiveError, match=r"sec-inc-48240: sections of SEC-INC-48240 not filled"):
        await driver(tmp_path, worker, world).run()


def test_sec_inc_48213_expects_the_note_on_rule_88() -> None:
    """GP-001: the live comments carry no entityRef, KNOTS' network enrichment notes it."""
    assert BY_ID["sec-inc-48213"].references == ["firewall_rule:fw-zh-01-88"]
    item = make_plan().item("SEC-INC-48213")
    assert item.references == ["firewall_rule:fw-zh-01-88"]
    assert item.checked_references == []


async def test_a_missing_rule_note_fails_naming_the_story_and_rule(tmp_path: Path) -> None:
    worker, world = FakeWorker(unnoted_for="sec-inc-48213"), FakeWorld()
    with pytest.raises(
        LiveError,
        match=r"sec-inc-48213: no system note of SEC-INC-48213 references firewall_rule:fw-zh-01-8",
    ):
        await driver(tmp_path, worker, world).run()
    saved = LivePlan.model_validate_json((tmp_path / "var" / "live-plan.json").read_text())
    assert saved.item("SEC-INC-48213").status == "failed"


class EarlyReader(FakeWorker):
    """Reads the medium signals of SEC-INC-48213 as if before the case existed."""

    def planted(self, planter: str) -> None:
        super().planted(planter)
        if planter == "sec-inc-48213.signals":
            self.signals["sec-inc-48213"] = [
                SignalFacts(s.external_id, "new", None) for s in self.signals["sec-inc-48213"]
            ]


async def test_a_signal_that_did_not_join_fails(tmp_path: Path) -> None:
    worker, world = EarlyReader(), FakeWorld()
    with pytest.raises(LiveError, match=r"sec-inc-48213: signals not as expected"):
        await driver(tmp_path, worker, world).run()


async def test_a_number_already_taken_is_refused(tmp_path: Path) -> None:
    worker, world = FakeWorker(), FakeWorld()
    worker.tickets["SEC-INC-48300"] = TicketFacts(
        "SEC-INC-48300", "incident", "x", "low", "soc-l1", "internal", None, "new"
    )
    with pytest.raises(LiveError, match=r"sec-inc-48213: number 48213 is taken"):
        await driver(tmp_path, worker, world).run()


async def test_a_missing_history_item_needs_the_seed(tmp_path: Path) -> None:
    worker, world = FakeWorker(), FakeWorld()
    del worker.tickets["SEC-VUL-45518"]
    with pytest.raises(LiveError, match="vs-db seed demo"):
        await driver(tmp_path, worker, world).run()


async def test_the_operator_command_gets_the_item(tmp_path: Path) -> None:
    out = tmp_path / "turn.txt"
    command = CommandOperators(
        f'sh -c \'echo "$KNOTS_TICKET $KNOTS_ITEM_KIND {{story}} {{position}}" > "{out}"\''
    )
    item = make_plan().item("SEC-INC-48219")
    await command.turn(item, tmp_path / "plan.json")
    assert out.read_text().split() == ["SEC-INC-48219", "operator", "sec-inc-48219", "5"]
    failing = CommandOperators("false")
    with pytest.raises(LiveError, match="sec-inc-48219: the operator command exited with 1"):
        await failing.turn(item, tmp_path / "plan.json")
    with pytest.raises(ValueError, match="empty"):
        CommandOperators("  ")


def test_the_plan_file_is_laid_out_like_prettier() -> None:
    """``prettier --check`` covers ``var/``, where the plan file lives."""
    assert jsonfmt.dumps({"a": [], "b": {}, "c": ["x", 1, None, True]}) == (
        '{\n  "a": [],\n  "b": {},\n  "c": ["x", 1, null, true]\n}\n'
    )
    long: list[JsonValue] = [f"item-{n:04d}" for n in range(12)]
    one_line_per_item_and_four_more = len(long) + 4
    assert jsonfmt.dumps({"k": long}).count("\n") == one_line_per_item_and_four_more
    assert jsonfmt.dumps([{"a": 1}]) == '[\n  {\n    "a": 1\n  }\n]\n'
    text = plan_json(make_plan())
    assert all(len(line) <= jsonfmt.WIDTH for line in text.splitlines() if "[" in line)
    assert LivePlan.model_validate_json(text) == make_plan()
