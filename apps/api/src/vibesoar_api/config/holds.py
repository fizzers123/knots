"""Sources of before configuration that a domain's first activation must not overrule.

A domain's shipped baseline becomes version 1 on its own (``activation.ensure_baseline``)
only when it is byte-identical to what decided before. For RBAC that was code, so it
always is. For ``sla`` (FT-040) it was the ``sla_policies`` table, which an installation
could change: when its valid rows decide anything else than the shipped baseline (or
there are none, so no work item had a clock), the activation is **held**
(``legacy_values_differ``) and the table keeps deciding, until the
installation adopts its own values as version 1 (``vs-config sla-export``, commit,
``vs-config adopt``: runbook, "SLA policies as configuration").
"""

from collections.abc import Awaitable, Callable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.compliance.catalog import ComplianceSettings
from vibesoar_api.tickets.sla import parse_targets
from vibesoar_compliance.config import compiler as compliance_compiler
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_db import models as db
from vibesoar_policy.config.connectors.compiler import (
    compile_baseline as compile_connectors_baseline,
)
from vibesoar_policy.config.sla.compiled import Target
from vibesoar_policy.config.sla.legacy import TableRow, matches_baseline

LEGACY_VALUES_DIFFER = "legacy_values_differ"

type Hold = Callable[[AsyncSession], Awaitable[str | None]]


async def table_rows(session: AsyncSession) -> list[TableRow]:
    """The valid rows of ``sla_policies`` (a row whose targets do not parse never decided)."""
    rows: list[TableRow] = []
    for row in await session.scalars(select(db.SlaPolicy).order_by(db.SlaPolicy.id)):
        try:
            targets = parse_targets(row.targets)
        except ValueError:
            continue
        rows.append(
            TableRow(
                id=row.id,
                name=row.name,
                priority=row.priority,
                targets=tuple(Target(t.name, t.minutes, t.business_hours) for t in targets),
            )
        )
    return rows


async def _sla_hold(session: AsyncSession) -> str | None:
    return None if matches_baseline(await table_rows(session)) else LEGACY_VALUES_DIFFER


async def _compliance_hold(_session: AsyncSession) -> str | None:
    """FT-050: before the domain, ``VIBESOAR_COMPLIANCE_DATA_DIR`` decided. An installation
    whose directory decides anything else than the shipped data keeps it deciding."""
    directory = ComplianceSettings().data_dir
    return None if compliance_compiler.matches_baseline(directory) else LEGACY_VALUES_DIFFER


async def _connectors_hold(session: AsyncSession) -> str | None:
    """FT-061: the step providers decided from ``step_providers`` before. The baseline is
    activated on its own only when the table's rows are exactly its providers. The
    instances need no check: version 1 names the deployment's own mock world endpoint
    (``VIBESOAR_MOCK_WORLD_URL``), so it is the environment's instance on every
    installation."""
    rows = {
        (row.capability, row.step): row.provider
        for row in await session.scalars(select(db.StepProvider))
    }
    baseline = compile_connectors_baseline()
    expected = {
        (capability, step): provider
        for capability, steps in baseline.providers.items()
        for step, provider in steps.items()
    }
    return None if rows == expected else LEGACY_VALUES_DIFFER


HOLDS: dict[ConfigDomainId, Hold] = {
    ConfigDomainId.SLA: _sla_hold,
    ConfigDomainId.COMPLIANCE: _compliance_hold,
    ConfigDomainId.CONNECTORS: _connectors_hold,
}
"""Per domain, what must hold before its baseline is activated on its own (FT-050:
``compliance``, an installation's own data directory; FT-061: ``connectors``, the
``step_providers`` rows)."""


async def baseline_hold(session: AsyncSession, domain: ConfigDomainId) -> str | None:
    """Why the domain's baseline must not be activated on its own, or ``None``."""
    hold = HOLDS.get(domain)
    return None if hold is None else await hold(session)
