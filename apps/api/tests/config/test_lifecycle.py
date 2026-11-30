"""The whole life cycle of the demo change v2 (C14) and its controls (CF-020)."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.config import (
    AccessImpact,
    ConfigActivationKind,
    ConfigDomain,
    ConfigDomainId,
    ConfigPromotionGate,
    ConfigVersion,
    ConfigVersionStatus,
)
from vibesoar_db import models as db

from .conftest import JUSTIFICATION, Caller, Repo
from .helpers import (
    HR_AFTER,
    HR_BEFORE,
    approve_owner,
    complete_shadow,
    deploy,
    impact,
    promote,
    row,
    sync,
    version,
)


async def _v2(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> int:
    """Demo v2 by admin1: the baseline with the sample suites and HR for insider-risk."""
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    repo.commit("RBAC v2: HR need-to-know for insider risk (C14)")
    caller.use("admin1")
    [registered] = await sync(client)
    assert registered["status"] == "validated", registered
    number = registered["version"]
    assert isinstance(number, int)
    response = await deploy(client, number)
    assert response.status_code == 200, response.text
    return number


async def test_the_baseline_is_version_one_in_prod(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """Every domain has its baseline as version 1 next to RBAC's: compliance (FT-050),
    detection (FT-030: the standing rules were code in the release, so nothing holds it),
    response (FT-031: the playbooks' values of today, nothing an installation could have
    set before), privacy (AN-012) and insider (AN-021), before which nothing decided, so
    nothing holds them, and lint (AN-074), before which no bank rule decided anything."""
    response = await client.get("/config/domains")
    assert response.status_code == 200, response.text
    domains = {d.domain: d for d in (ConfigDomain.model_validate(d) for d in response.json())}
    assert set(domains) == {
        ConfigDomainId.RBAC,
        ConfigDomainId.COMPLIANCE,
        ConfigDomainId.DETECTION,
        ConfigDomainId.RESPONSE,
        ConfigDomainId.PRIVACY,
        ConfigDomainId.INSIDER,
        ConfigDomainId.LINT,
    }
    domain = domains[ConfigDomainId.RBAC]
    assert domain.prod is not None
    assert (domain.prod.version, domain.prod.status) == (1, ConfigVersionStatus.IN_PROD)
    assert domain.test is None
    v1 = await row(session, 1)
    assert v1.origin.value == "baseline"
    assert v1.commit_sha is None
    activation = await session.scalar(
        select(db.ConfigActivation).where(db.ConfigActivation.domain == ConfigDomainId.RBAC)
    )
    assert activation is not None
    assert activation.kind is ConfigActivationKind.BASELINE


async def test_demo_v2_goes_through_owner_approval_and_four_eyes(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The author never promotes. A gain without the owner approval is refused. An
    approver outside the owner team has no rule, and an owner approver who gains is
    refused. A platform admin who gains never promotes (no self-escalation)."""
    number = await _v2(client, caller, repo)
    deployed = ConfigVersion.model_validate((await version(client, number))["version"])
    assert deployed.status is ConfigVersionStatus.IN_TEST
    assert (deployed.justification, deployed.deployed_by) == (JUSTIFICATION, "admin1")
    assert (deployed.wider, deployed.narrower) == (True, False)

    report = AccessImpact.model_validate(await impact(client, number))
    gainers = {p.user_id for p in report.people if p.gained}
    assert gainers == {"pfrei", "admin4", "owner2"}
    assert not [p for p in report.people if p.lost]
    [line] = [d for d in report.diff if d.path.startswith("attributes.needToKnow.hr")]
    assert (line.path, line.after, line.direction.value) == (
        "attributes.needToKnow.hr.grantedToTeams",
        "insider-risk",
        "wider",
    )
    for person in report.people:
        assert all(g.need_to_know == "hr" for g in person.gained)

    shadow = await complete_shadow(session, number, caller.now)

    response = await promote(client, number, [shadow])
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "own_commit"

    caller.use("admin2")
    response = await promote(client, number, [shadow])
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "owner_approval_missing"

    caller.use("approver2")
    outsider = await client.post(
        f"/config/rbac/versions/{number}/approve-owner",
        json={"compiledSha256": "0" * 64, "impactSha256": "0" * 64, "note": "yes"},
    )
    assert outsider.status_code == 403
    assert outsider.json()["details"]["reason"] == "no_rule"
    caller.use("owner2")
    response = await approve_owner(client, number)
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "owner_is_gainer"
    caller.use("sbrunner")
    response = await approve_owner(client, number)
    assert response.status_code == 200, response.text

    caller.use("admin4")
    response = await promote(client, number, [shadow])
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "promoter_is_gainer"

    caller.use("admin2")
    gate = ConfigPromotionGate.model_validate(
        (await client.get(f"/config/rbac/versions/{number}/promotion-gate")).json()
    )
    assert gate.allowed, [c for c in gate.checks if not c.passed]
    response = await promote(client, number, [shadow])
    assert response.status_code == 200, response.text
    promoted = ConfigVersion.model_validate(response.json())
    assert (promoted.status, promoted.promoted_by) == (ConfigVersionStatus.IN_PROD, "admin2")
    assert (await row(session, 1)).status is ConfigVersionStatus.RETIRED
    activations = list(
        await session.scalars(
            select(db.ConfigActivation)
            .where(db.ConfigActivation.domain == ConfigDomainId.RBAC)
            .order_by(db.ConfigActivation.activated_at)
        )
    )
    assert [a.kind for a in activations] == [
        ConfigActivationKind.BASELINE,
        ConfigActivationKind.PROMOTE,
    ]
    assert activations[-1].activated_by == "admin2"
