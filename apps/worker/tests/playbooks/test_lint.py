"""AN-073: the playbook loader lints what it loads, refuses only what the validator refuses,
and the shipped library passes. ``test_kl32_*`` is the proof of KL-32, the rule that is
guaranteed by design: no step of a playbook, destructive or not, is requested before the
dry run of the whole playbook is ready."""

from importlib import resources
from pathlib import Path

import pytest
from knots._json import Json
from knots.lint import KNOTS_RULES, MAX_YAML_BYTES, Severity, yaml_documents
from sqlalchemy import func, select

from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_contracts.playbooks import PlaybookStart
from vibesoar_db import models as db
from vibesoar_policy.config.response.active import use_response
from vibesoar_policy.config.response.compiled import PlaybookValues
from vibesoar_policy.config.response.compiler import compile_baseline
from vibesoar_worker.playbooks import PlaybookLibrary, PlaybookLoadError, PlaybookNotReadyError
from vibesoar_worker.playbooks.engine import PlaybookEngine
from vibesoar_worker.playbooks.loader import (
    ACTION_FACTS,
    LIBRARY_PACKAGE,
    MAX_BYTES,
    lint_playbook,
    parse_yaml,
    read_playbook,
)

from .conftest import INCIDENT, STARTER, World

ROOT = Path(__file__).resolve().parents[4]
PLAYBOOK_EXAMPLE = (
    "apps/worker/src/vibesoar_worker/playbooks/library/credential-stealer-response.yaml"
)
UNGATED_RISK = "KL-21"
BLAST_RADIUS = "KL-22"
DRY_RUN = "KL-32"
SUITE = ROOT / "config/response/tests"

DRY_RUN_FIRST = """id: dry-run-first
version: 1
title: Isolate, then isolate more
appliesTo: [incident]
steps:
  - id: isolate
    type: action
    title: Isolate the device
    actionId: fake.isolate_device
    params: {deviceIds: ["device:laptop-zh-0412"]}
  - id: isolate-more
    type: action
    title: Isolate further devices
    actionId: fake.isolate_device
    params: {}
"""

UNGATED = """id: ungated
version: 1
title: Ungated isolation
appliesTo: [incident]
steps:
  - id: isolate
    type: action
    title: Isolate the device
    actionId: endpoint.isolate
    params: {deviceIds: ["device:laptop-zh-0412"]}
"""


def suite() -> tuple[Json, ...]:
    return yaml_documents(p.read_bytes() for p in sorted(SUITE.glob("*.yaml")))


def test_the_lint_reads_files_as_the_loader_does() -> None:
    assert MAX_YAML_BYTES == MAX_BYTES


def test_the_action_facts_are_the_kinds() -> None:
    assert set(ACTION_FACTS) == set(ACTION_KINDS)
    isolate = ACTION_FACTS["endpoint.isolate"]
    assert isolate.risk == ACTION_KINDS["endpoint.isolate"].risk_floor.value == "high"
    assert isolate.destructive


def test_the_shipped_library_passes() -> None:
    files = sorted(
        (f for f in resources.files(LIBRARY_PACKAGE).iterdir() if f.name.endswith(".yaml")),
        key=lambda f: f.name,
    )
    assert len(files) == 3
    for file in files:
        text = file.read_text(encoding="utf-8")
        assert lint_playbook(parse_yaml(text), suite(), source=text) == [], file.name


def test_the_loader_lints_the_comments_of_the_text() -> None:
    """AN-082: the parser drops comments, so the loader passes the text for KL-33."""
    text = resources.files(LIBRARY_PACKAGE).joinpath("ioc-block.yaml").read_text("utf-8")
    loaded = read_playbook(text + "# a note\n")
    assert [(f.rule_id, f.severity) for f in loaded.findings] == [("KL-33", Severity.WARNING)]
    assert read_playbook(text).findings == ()


def test_the_library_keeps_the_findings_of_what_it_loaded() -> None:
    library = PlaybookLibrary.builtin()
    assert all(f.severity is Severity.WARNING for d in library for f in library.findings(d.id))
    loaded = read_playbook(UNGATED)
    assert [f.rule_id for f in loaded.findings] == [UNGATED_RISK]
    with_it = PlaybookLibrary([loaded])
    assert [f.rule_id for f in with_it.findings("ungated")] == [UNGATED_RISK]
    with pytest.raises(LookupError):
        with_it.findings("no-such-playbook")


def test_a_waivable_finding_never_refuses_a_load() -> None:
    """KL-21 is blocking for the promotion (AN-071's gate), never for the loader."""
    assert KNOTS_RULES.rule(UNGATED_RISK).waivable
    assert read_playbook(UNGATED).definition.id == "ungated"


def test_a_refusal_the_lint_mirrors_names_the_rule_and_its_fix() -> None:
    literal = (ROOT / PLAYBOOK_EXAMPLE).read_text(encoding="utf-8")
    literal = literal.replace('"{{ config.furtherDevicesLimit }}"', '"5"')
    fix = KNOTS_RULES.rule(BLAST_RADIUS).fix
    with pytest.raises(PlaybookLoadError, match="blastRadius is") as refused:
        read_playbook(literal)
    assert str(refused.value).endswith(f"; {BLAST_RADIUS}: {fix}")


async def run_count(world: World) -> int:
    async with world.sessions() as session:
        return await session.scalar(select(func.count()).select_from(db.ActionRun)) or 0


async def outbox_count(world: World) -> int:
    async with world.sessions() as session:
        return await session.scalar(select(func.count()).select_from(db.OutboxEvent)) or 0


async def test_kl32_no_destructive_step_runs_before_the_whole_run_is_previewed(
    world: World,
) -> None:
    """The first step is a valid destructive action (``fake.isolate_device`` supports a
    dry run); the second cannot be previewed. ``start`` refuses before the first runs."""
    assert DRY_RUN in {rule.id for rule in KNOTS_RULES.designed}
    definition = read_playbook(DRY_RUN_FIRST).definition
    engine = PlaybookEngine(world.service, world.sessions, PlaybookLibrary([definition]))
    values = compile_baseline().with_values(PlaybookValues(definition.id, definition.version, {}))
    with use_response(values):
        preview = await engine.preview(definition.id, INCIDENT, {}, requested_by=STARTER)
        assert [item.error is None for item in preview.items] == [True, False]
        assert not preview.ready
        before = (await outbox_count(world), await run_count(world))
        start = PlaybookStart(playbook_id=definition.id, inputs={}, idempotency_key="kl32-proof")
        with pytest.raises(PlaybookNotReadyError, match="isolate-more"):
            await engine.start(INCIDENT, start, started_by=STARTER)
    assert (await outbox_count(world), await run_count(world)) == before
    assert world.fake.calls == []
    assert world.deferred == []
