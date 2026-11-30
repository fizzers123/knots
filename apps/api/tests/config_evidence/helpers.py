"""Steps of the life cycle as the tests drive it, through the API (copied from the CF-020
tests: test packages cannot import each other)."""

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.config import ConfigDomainId, ConfigVersionStatus, ShadowEvaluationStatus
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, PROMOTION, Caller, Repo

HR_BEFORE = "grantedToTeams: []"
HR_AFTER = "grantedToTeams: [insider-risk]"
"""The demo change v2 (C14): ``pfrei`` and everyone eligible in ``insider-risk`` gain
``need-to-know:hr``."""
STATS_LINE = "layers.reprocess_allowed)\n      source_stats.read: global\n"
STATS_GONE = "layers.reprocess_allowed)\n"
"""A narrowing: SOC leads lose ``source_stats.read``."""

PINNED_STATS_SUITE = b"""suite: soc-lead-stats
why: After the incident review, source statistics are for platform admins only
people:
  lead: { roles: [soc_lead], teams: [soc-l1], clearance: confidential }
resources:
  stats: { kind: source_stats }
cases:
  - id: soc-lead-no-source-stats
    who: lead
    do: source_stats.read
    on: stats
    expect: deny
    pinned: true
"""


async def sync(client: httpx.AsyncClient) -> list[dict[str, object]]:
    response = await client.post("/config/rbac/sync")
    assert response.status_code == 200, response.text
    registered: list[dict[str, object]] = response.json()["registered"]
    return registered


async def version(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    response = await client.get(f"/config/rbac/versions/{number}")
    assert response.status_code == 200, response.text
    found: dict[str, object] = response.json()
    return found


async def deploy(
    client: httpx.AsyncClient, number: int, justification: str = JUSTIFICATION
) -> httpx.Response:
    detail = await version(client, number)
    commit = detail["version"]
    assert isinstance(commit, dict)
    return await client.post(
        f"/config/rbac/versions/{number}/deploy-test",
        json={"commitSha": commit["commitSha"], "justification": justification, "note": "change"},
    )


async def impact(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    response = await client.get(f"/config/rbac/versions/{number}/impact")
    assert response.status_code == 200, response.text
    found: dict[str, object] = response.json()
    return found


async def row(session: AsyncSession, number: int) -> db.ConfigVersion:
    found = await session.scalar(
        select(db.ConfigVersion)
        .where(db.ConfigVersion.domain == ConfigDomainId.RBAC, db.ConfigVersion.version == number)
        .execution_options(populate_existing=True)
    )
    assert found is not None
    return found


async def prod(session: AsyncSession) -> db.ConfigVersion:
    found = await session.scalar(
        select(db.ConfigVersion)
        .where(
            db.ConfigVersion.domain == ConfigDomainId.RBAC,
            db.ConfigVersion.status.in_(
                [ConfigVersionStatus.IN_PROD, ConfigVersionStatus.DEGRADED]
            ),
        )
        .execution_options(populate_existing=True)
    )
    assert found is not None
    return found


async def complete_shadow(
    session: AsyncSession,
    number: int,
    now: datetime,
    *,
    hours: float = 25,
    decisions: int = 1200,
) -> str:
    """A completed shadow evaluation of ``number`` against PROD, as the loaders of every
    process (CF-021) leave it after a window."""
    candidate = await row(session, number)
    running = await prod(session)
    evaluation = db.ConfigShadowEvaluation(
        id=uuid.uuid4(),
        version_id=candidate.id,
        prod_version_id=running.id,
        status=ShadowEvaluationStatus.COMPLETED,
        started_at=now - timedelta(hours=hours),
        ended_at=now,
        same=decisions,
        newly_allowed=0,
        newly_denied=0,
        breakdown=[],
    )
    session.add(evaluation)
    await session.flush()
    return str(evaluation.id)


async def promote_body(
    client: httpx.AsyncClient, number: int, shadow: list[str], **overrides: object
) -> dict[str, object]:
    detail = await version(client, number)
    current = detail["version"]
    assert isinstance(current, dict)
    report = await impact(client, number)
    body: dict[str, object] = {
        "commitSha": current["commitSha"],
        "compiledSha256": current["compiledSha256"],
        "impactSha256": report["reportSha256"],
        "reviewedShadowEvaluationIds": shadow,
        "justification": PROMOTION,
        "restorePrevious": "allowed",
        "note": "reviewed the diff, the impact and the shadow evaluation",
    }
    body.update(overrides)
    return body


async def promote(
    client: httpx.AsyncClient, number: int, shadow: list[str], **overrides: object
) -> httpx.Response:
    body = await promote_body(client, number, shadow, **overrides)
    return await client.post(f"/config/rbac/versions/{number}/promote-prod", json=body)


async def approve_owner(client: httpx.AsyncClient, number: int) -> httpx.Response:
    detail = await version(client, number)
    current = detail["version"]
    assert isinstance(current, dict)
    report = await impact(client, number)
    return await client.post(
        f"/config/rbac/versions/{number}/approve-owner",
        json={
            "compiledSha256": current["compiledSha256"],
            "impactSha256": report["reportSha256"],
            "note": "the CISO office agrees: insider risk holds HR need-to-know",
        },
    )


async def to_prod(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    *,
    message: str = "rbac",
    author: str = "admin1",
    promoter: str = "admin2",
    owner: bool = False,
    **overrides: object,
) -> int:
    """Commit what ``repo`` holds, sync, deploy and promote it; returns its number."""
    repo.commit(message, email=f"{author}@privatbank.example")
    caller.use(author)
    [registered] = await sync(client)
    number = registered["version"]
    assert isinstance(number, int)
    assert registered["status"] == "validated", await version(client, number)
    response = await deploy(client, number)
    assert response.status_code == 200, response.text
    if owner:
        caller.use("sbrunner")
        approved = await approve_owner(client, number)
        assert approved.status_code == 200, approved.text
    shadow = await complete_shadow(session, number, caller.now)
    caller.use(promoter)
    response = await promote(client, number, [shadow], **overrides)
    assert response.status_code == 200, response.text
    return number


GP009_LINE = "      firewall_request: global # GP-009"
GP009_GONE = "      # firewall_request: global"
"""Without GP-009, an L1 analyst no longer reads every firewall request (a narrowing)."""


@dataclass(frozen=True)
class History:
    """A history of PROD to look back on (CF-024). v1 (baseline) from ``NOW - 30 d``; v2 (the
    baseline, one comment changed) from ``promoted``; v3 (GP-009 removed) from ``narrowed``;
    marked degraded and rolled back to v2 at ``rolled_back``."""

    v2: int
    v3: int
    promoted: datetime
    narrowed: datetime
    rolled_back: datetime


async def history(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> History:
    """A leading commit equal to the shipped baseline is version 1 itself and is never
    registered (CF-023); v2 is the same rules with one comment changed."""
    repo.baseline(suites=False)
    repo.commit("the shipped baseline")
    repo.edit("roles", GP009_LINE, f"{GP009_LINE} (kept in v2)")
    promoted = caller.now
    v2 = await to_prod(client, session, caller, repo, message="v2")
    caller.later(hours=1)
    narrowed = caller.now
    repo.edit("roles", GP009_LINE, GP009_GONE)
    v3 = await to_prod(client, session, caller, repo, message="v3 without GP-009")
    caller.later(hours=1)
    rolled_back = caller.now
    caller.use("pfrei")
    response = await client.post(
        f"/config/rbac/versions/{v3}/mark-degraded",
        json={"reason": "SOC L1 lost the firewall requests"},
    )
    assert response.status_code == 200, response.text
    caller.use("admin1")
    response = await client.post(
        "/config/rbac/rollback",
        json={"fromVersion": v3, "toVersion": v2, "reason": "restore GP-009"},
    )
    assert response.status_code == 200, response.text
    caller.later(hours=1)
    return History(v2, v3, promoted, narrowed, rolled_back)
