"""What a ``response`` version would do differently over the stored runs (FT-093).

The configuration pipeline adds these lines to the impact report of a ``response``
version, after its structural diff (``diff_report(..., extra_lines=...)``), as the
``detection`` report adds the 30-day replay of its standing rules (FT-030 2b): every
action step of every playbook run of the last 30 days (``action_runs`` whose key is
``pb:<run>:<step>``, at most :data:`MAX_STEPS`, newest first; the run's playbook and
version from its ``playbook.started`` event), decided once with PROD's values and once
with the candidate's. One line per playbook, step and effect where the two differ, area
``playbook_config``, path ``runs.<playbook>.<step>.<effect>``, counts only:

- ``gate``: the configured approval gate (``approvalFromRisk``) stops the step; more
  stops are ``narrower``, fewer ``wider``. The step's risk is its action kind's floor
  (code), so a definition that rates an action higher is gated at least as often;
- ``limit``: the step's targets exceed its configured blast radius (the smallest of the
  value and the action kind's ceiling), so a person must approve; more is ``narrower``;
- ``refused``: the run could not start (no values for its playbook, or values for
  another playbook version); more is ``narrower``;
- ``params``: a value the step renders (``{{ config.<name> }}``) differs; ``both``.

The playbooks are the library the worker runs (``connector_content.dependencies``); a
library that cannot be read adds no line and is logged (the structural diff still lists
every change). ``excludedServiceTiers`` is not replayed: the inventory tiers of a target
are the worker's to read (``host_services``); the structural diff lists the change. Read in
KNOTS' system scope: the report shows ids of playbooks and steps and counts, never a
target, a ticket or a value of a run.
"""

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Final

import structlog
import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_contracts.connector_content import risk_rank
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.playbooks import ActionStep, PlaybookDefinition, walk_steps
from vibesoar_contracts.playbooks.models import template_refs
from vibesoar_db import models as db
from vibesoar_db.rls import system_writes
from vibesoar_policy.config.response.compiled import CompiledResponse, PlaybookValues

log = structlog.get_logger("vibesoar.config")

REPLAY_DAYS: Final = 30
MAX_STEPS: Final = 20_000
KEY_PREFIX: Final = "pb:"
STARTED: Final = "playbook.started"
CONFIG_PREFIX: Final = "config."
MAX_PLAYBOOK_BYTES: Final = 256 * 1024
APPROVAL_FROM_RISK: Final = "approvalFromRisk"

W = ImpactDirection.WIDER
N = ImpactDirection.NARROWER
B = ImpactDirection.BOTH


@dataclass(frozen=True)
class StoredStep:
    """One action step of a stored playbook run: ids and a count, never a target."""

    playbook_id: str
    playbook_version: int
    step_id: str
    action_id: str
    targets: int


def _risk(action_id: str) -> RiskClass:
    kind = ACTION_KINDS.get(action_id)
    return RiskClass.CRITICAL if kind is None else kind.risk_floor


def refused(values: PlaybookValues | None, stored: StoredStep) -> bool:
    """The run could not start: no values, or values for another playbook version."""
    return values is None or values.playbook_version != stored.playbook_version


def gated(values: PlaybookValues | None, stored: StoredStep) -> bool:
    floor = None if values is None else values.values.get(APPROVAL_FROM_RISK)
    if not isinstance(floor, str) or floor not in set(RiskClass):
        return False
    return risk_rank(_risk(stored.action_id)) >= risk_rank(RiskClass(floor))


def exceeds(
    values: PlaybookValues | None, stored: StoredStep, definition: PlaybookDefinition
) -> bool:
    step = _step(definition, stored.step_id)
    key = None if step is None else definition.blast_radius_key(step)
    value = None if values is None or key is None else values.values.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        return False
    kind = ACTION_KINDS.get(stored.action_id)
    ceiling = None if kind is None else kind.blast_radius_ceiling
    limit = value if ceiling is None else min(value, ceiling)
    return stored.targets > limit


def rendered(
    values: PlaybookValues | None, definition: PlaybookDefinition, step_id: str
) -> tuple[str, ...]:
    """The configured values a step renders, as text, in the order of their names."""
    step = _step(definition, step_id)
    if step is None:
        return ()
    names = sorted(
        {
            r.removeprefix(CONFIG_PREFIX)
            for r in template_refs(step.params)
            if r.startswith(CONFIG_PREFIX)
        }
    )
    found = {} if values is None else values.json_values()
    return tuple(f"{n}={found.get(n)!r}" for n in names)


def _step(definition: PlaybookDefinition, step_id: str) -> ActionStep | None:
    return next(
        (
            s
            for s, _ in walk_steps(definition.steps)
            if isinstance(s, ActionStep) and s.id == step_id
        ),
        None,
    )


def _direction(before: int, after: int) -> ImpactDirection:
    return N if after > before else W


def replay_lines(
    steps: Sequence[StoredStep],
    definitions: Mapping[str, PlaybookDefinition],
    before: CompiledResponse,
    after: CompiledResponse,
) -> list[ImpactDiffLine]:
    """One line per playbook, step and effect whose counts differ (pure)."""
    total: Counter[tuple[str, str]] = Counter()
    counts: dict[str, tuple[Counter[tuple[str, str]], Counter[tuple[str, str]]]] = {
        e: (Counter(), Counter()) for e in ("refused", "gate", "limit")
    }
    differs: Counter[tuple[str, str]] = Counter()
    for stored in steps:
        definition = definitions.get(stored.playbook_id)
        if definition is None or _step(definition, stored.step_id) is None:
            continue
        key = (stored.playbook_id, stored.step_id)
        total[key] += 1
        prod, candidate = (
            before.values_for(stored.playbook_id),
            after.values_for(stored.playbook_id),
        )
        decided = {
            "refused": (refused(prod, stored), refused(candidate, stored)),
            "gate": (gated(prod, stored), gated(candidate, stored)),
            "limit": (exceeds(prod, stored, definition), exceeds(candidate, stored, definition)),
        }
        for effect, (then, now) in decided.items():
            counts[effect][0][key] += then
            counts[effect][1][key] += now
        differs[key] += rendered(prod, definition, stored.step_id) != rendered(
            candidate, definition, stored.step_id
        )
    labels = {"refused": "refused", "gate": "gated", "limit": "over the limit"}
    lines: list[ImpactDiffLine] = []
    for key in sorted(total):
        playbook_id, step_id = key
        runs = total[key]
        for effect, (under_prod, under_candidate) in counts.items():
            was, would = under_prod[key], under_candidate[key]
            if was != would:
                lines.append(
                    ImpactDiffLine(
                        area=ImpactArea.PLAYBOOK_CONFIG,
                        path=f"runs.{playbook_id}.{step_id}.{effect}",
                        before=f"{labels[effect]} {was} of {runs} runs",
                        after=f"{labels[effect]} {would} of {runs} runs",
                        direction=_direction(was, would),
                    )
                )
        if differs[key]:
            lines.append(
                ImpactDiffLine(
                    area=ImpactArea.PLAYBOOK_CONFIG,
                    path=f"runs.{playbook_id}.{step_id}.params",
                    before=f"as run in {runs} runs",
                    after=f"other values in {differs[key]} of {runs} runs",
                    direction=B,
                )
            )
    return lines


def _parse_key(key: str) -> tuple[str, str] | None:
    """``pb:<run>:<step>`` → (run, step); the configured gate ``...:gate`` is not a step."""
    parts = key.split(":")
    if len(parts) != 3 or parts[0] != KEY_PREFIX.rstrip(":"):
        return None
    return parts[1], parts[2]


async def stored_steps(
    session: AsyncSession, now: datetime, max_rows: int = MAX_STEPS
) -> list[StoredStep]:
    since = now - timedelta(days=REPLAY_DAYS)
    rows = (
        await session.execute(
            select(db.ActionRun.idempotency_key, db.ActionRun.action_id, db.ActionRun.targets)
            .where(
                db.ActionRun.idempotency_key.startswith(KEY_PREFIX),
                db.ActionRun.created_at >= since,
                db.ActionRun.created_at <= now,
                db.ActionRun.dry_run.is_(False),
            )
            .order_by(db.ActionRun.created_at.desc())
            .limit(max_rows)
        )
    ).all()
    parsed = [
        (p, action_id, len(targets)) for key, action_id, targets in rows if (p := _parse_key(key))
    ]
    run_ids = sorted({run for (run, _), _, _ in parsed})
    runs: dict[str, tuple[str, int]] = {}
    if run_ids:
        for aggregate_id, payload in await session.execute(
            select(db.OutboxEvent.aggregate_id, db.OutboxEvent.payload).where(
                db.OutboxEvent.event_type == STARTED,
                db.OutboxEvent.aggregate_type == "playbook_run",
                db.OutboxEvent.aggregate_id.in_(run_ids),
            )
        ):
            playbook, version = payload.get("playbookId"), payload.get("playbookVersion")
            if isinstance(playbook, str) and isinstance(version, int):
                runs[str(aggregate_id)] = (playbook, version)
    return [
        StoredStep(runs[run][0], runs[run][1], step, action_id, targets)
        for (run, step), action_id, targets in parsed
        if run in runs
    ]


@cache
def _read_library(path: Path) -> Mapping[str, PlaybookDefinition]:
    found: dict[str, PlaybookDefinition] = {}
    for file in sorted(path.glob("*.yaml")):
        raw = file.read_bytes()
        if len(raw) > MAX_PLAYBOOK_BYTES:
            raise ValueError("too_large")
        definition = PlaybookDefinition.model_validate(yaml.safe_load(raw))
        found[definition.id] = definition
    return found


def library(path: Path | None = None) -> Mapping[str, PlaybookDefinition]:
    """The playbooks the worker runs, by id; empty when they cannot be read."""
    from vibesoar_api.connector_content.dependencies import shipped_library

    found = path if path is not None else shipped_library()
    if found is None or not found.is_dir():
        log.warning("config.response_replay_skipped", reason="library_missing")
        return {}
    try:
        return _read_library(found)
    except (OSError, ValueError, yaml.YAMLError, ValidationError):
        log.warning("config.response_replay_skipped", reason="library_unreadable")
        return {}


async def response_lines(
    session: AsyncSession,
    before: CompiledResponse,
    after: CompiledResponse,
    now: datetime,
    *,
    definitions: Mapping[str, PlaybookDefinition] | None = None,
) -> list[ImpactDiffLine]:
    """The replay of the stored runs, read in KNOTS' system scope."""
    async with system_writes(session):
        steps = await stored_steps(session, now)
    found = library() if definitions is None else definitions
    return replay_lines(steps, found, before, after)


__all__ = [
    "MAX_STEPS",
    "REPLAY_DAYS",
    "StoredStep",
    "exceeds",
    "gated",
    "library",
    "refused",
    "rendered",
    "replay_lines",
    "response_lines",
    "stored_steps",
]
