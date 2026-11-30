"""FT-093: SLA3's 24 h ceiling against a shorter reporting deadline.

A ``compliance`` version may shorten a reporting clock below what an ``sla`` version gives
the assessment of a critical or high incident; each is valid alone. The pair is refused,
``sla_exceeds_reporting_clock``, whichever domain is activated second: a promotion, an
adoption or a break-glass of either checks the other's PROD version
(``vibesoar_api.config.crossdomain``).
"""

import uuid
from collections.abc import Mapping
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import activation, crossdomain, store
from vibesoar_api.kernel.errors import ApiError
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import baseline_documents as compliance_documents
from vibesoar_compliance.config.compiler import compile_compliance
from vibesoar_contracts.config import (
    ConfigActivationKind,
    ConfigDomainId,
    ConfigVersionOrigin,
    ConfigVersionStatus,
    RestorePrevious,
)
from vibesoar_db import models as db
from vibesoar_policy.config.domains import CompiledValue
from vibesoar_policy.config.sla.compiled import CompiledSla
from vibesoar_policy.config.sla.compiler import baseline_documents as sla_documents
from vibesoar_policy.config.sla.compiler import compile_sla

from .conftest import JUSTIFICATION, NOW, PROMOTION, Caller, Repo

SLA, COMPLIANCE = ConfigDomainId.SLA, ConfigDomainId.COMPLIANCE
ISG_24 = b"- { anchor: discovered, amount: 24, unit: hours }"
ISG_2 = b"- { anchor: discovered, amount: 2, unit: hours }"
HIGH_240 = b"      - { name: analyst-review, minutes: 240 }"
HIGH_1440 = b"      - { name: analyst-review, minutes: 1440 }"
MEDIUM_480 = b"      - { name: analyst-review, minutes: 480 }"
HIGH_120 = b"      - { name: analyst-review, minutes: 120 }"


def _replace(documents: Mapping[str, bytes], name: str, old: bytes, new: bytes) -> dict[str, bytes]:
    changed = dict(documents)
    assert old in changed[name], (name, old)
    changed[name] = changed[name].replace(old, new, 1)
    return changed


def isg_documents(new: bytes = ISG_2) -> dict[str, bytes]:
    """The shipped compliance data with ISG's initial report ``new`` after discovery."""
    return _replace(compliance_documents(), "regime-ch-isg", ISG_24, new)


def sla_slow_documents() -> dict[str, bytes]:
    """The shipped SLA with 24 h (SLA3's ceiling) to assess a high or medium incident (a
    medium one never gets less time than a high one, SLA4)."""
    slower = _replace(sla_documents(), "policies", MEDIUM_480, HIGH_1440)
    return _replace(slower, "policies", HIGH_240, HIGH_1440)


def sla_fast() -> CompiledSla:
    """The shipped SLA with 2 h to assess a high incident."""
    return compile_sla(_replace(sla_documents(), "policies", HIGH_240, HIGH_120))


def sla_slow() -> CompiledSla:
    return compile_sla(sla_slow_documents())


def isg_fast() -> CompiledCompliance:
    return compile_compliance(isg_documents())


def test_each_side_is_valid_alone() -> None:
    """Neither guardrail suite sees the other domain: SLA3 allows 24 h, CMP3 a 2 h clock."""
    assert sla_slow().sha256()
    assert isg_fast().sha256()


def test_the_shortest_clock_is_the_earliest_discovered_offset() -> None:
    shipped = compile_compliance(compliance_documents())
    assert crossdomain.shortest_clock(shipped, "incident") == (
        24 * 60,
        "regime-ch-isg.regime.deadlines.initial",
    )
    assert crossdomain.shortest_clock(isg_fast(), "incident") == (
        120,
        "regime-ch-isg.regime.deadlines.initial",
    )
    assert crossdomain.shortest_clock(shipped, "firewall_request") is None


def test_the_shipped_pair_does_not_conflict() -> None:
    shipped_sla = compile_sla(sla_documents())
    shipped = compile_compliance(compliance_documents())
    assert crossdomain.conflicts(shipped_sla, shipped) == []
    assert crossdomain.conflicts(sla_slow(), shipped) == [], "24 h against 24 h is within"


def test_a_shorter_clock_conflicts_with_every_slower_assessment() -> None:
    """Against a 2 h clock, critical (60 min) is within and high (now 24 h) is not; the
    shipped SLA's high (4 h) exceeds it too."""
    found = crossdomain.conflicts(sla_slow(), isg_fast())
    assert found == [
        crossdomain.Conflict(
            "assignments.ticketTypes.incident.high.analyst-review",
            "regime-ch-isg.regime.deadlines.initial",
        )
    ]
    assert [
        c.sla_path for c in crossdomain.conflicts(compile_sla(sla_documents()), isg_fast())
    ] == ["assignments.ticketTypes.incident.high.analyst-review"]


def test_the_pair_is_read_from_either_side() -> None:
    assert crossdomain.pair_conflicts(SLA, sla_slow(), isg_fast())
    assert crossdomain.pair_conflicts(COMPLIANCE, isg_fast(), sla_slow())
    assert crossdomain.pair_conflicts(ConfigDomainId.RBAC, sla_slow(), isg_fast()) == []


async def _prod_row(session: AsyncSession, domain: ConfigDomainId, value: CompiledValue) -> None:
    """``value`` as the version ``domain`` runs in PROD (the one before is retired)."""
    before = await store.prod_row(session, domain)
    if before is not None:
        before.status = ConfigVersionStatus.RETIRED
        await session.flush()
    number = await store.last_number(session, domain) + 1
    session.add(
        db.ConfigVersion(
            id=uuid.uuid4(),
            domain=domain,
            version=number,
            origin=ConfigVersionOrigin.COMMIT,
            commit_sha=f"{number:040x}",
            content_sha256="c" * 64,
            compiled=store.stored(value),
            compiled_sha256=value.sha256(),
            schema_version=1,
            status=ConfigVersionStatus.VALIDATED,
            author_id="admin1",
            contributor_ids=[],
            committed_at=NOW - timedelta(days=1),
            synced_at=NOW - timedelta(days=1),
            emergency=False,
        )
    )
    await session.flush()
    row = await store.version_row(session, domain, number, lock=True)
    row.status = ConfigVersionStatus.IN_TEST
    row.deployed_by, row.deployed_at, row.justification = "admin1", NOW, JUSTIFICATION
    await session.flush()
    row.status = ConfigVersionStatus.IN_PROD
    row.promoted_by, row.promoted_at = "admin2", NOW
    row.restore_previous = RestorePrevious.ALLOWED
    await session.flush()


async def test_an_sla_version_activated_second_is_refused(session: AsyncSession) -> None:
    """A slower SLA is refused against the faster clock in PROD; a faster SLA passes."""
    await _prod_row(session, COMPLIANCE, isg_fast())
    with pytest.raises(ApiError) as refused:
        await crossdomain.refuse_conflicts(session, SLA, sla_slow())
    assert refused.value.status == 409
    assert refused.value.details == {
        "reason": "sla_exceeds_reporting_clock",
        "slaPaths": ["assignments.ticketTypes.incident.high.analyst-review"],
        "compliancePaths": ["regime-ch-isg.regime.deadlines.initial"],
    }
    await crossdomain.refuse_conflicts(session, SLA, sla_fast())


async def test_a_compliance_version_activated_second_is_refused(session: AsyncSession) -> None:
    await _prod_row(session, SLA, sla_slow())
    with pytest.raises(ApiError) as refused:
        await crossdomain.refuse_conflicts(session, COMPLIANCE, isg_fast())
    assert refused.value.details["reason"] == "sla_exceeds_reporting_clock"
    await crossdomain.refuse_conflicts(
        session, COMPLIANCE, compile_compliance(compliance_documents())
    )


async def test_without_the_other_domain_in_prod_nothing_is_compared(
    session: AsyncSession,
) -> None:
    """The SLA baseline is held in this world (no ``sla_policies`` rows): the pair is
    checked when the SLA domain is activated, against the compliance version then."""
    assert await store.prod_row(session, SLA) is None
    assert await crossdomain.conflicts_in_prod(session, COMPLIANCE, isg_fast()) == []


async def test_a_break_glass_into_a_conflicting_pair_is_refused(session: AsyncSession) -> None:
    """v1 is the slow SLA, retired when v2, the shipped SLA, goes to PROD."""
    await _prod_row(session, SLA, sla_slow())
    retired = await store.prod_row(session, SLA)
    assert retired is not None
    await _prod_row(session, SLA, compile_sla(sla_documents()))
    await _prod_row(session, COMPLIANCE, isg_fast())
    with pytest.raises(activation.ActivationError) as refused:
        await activation.break_glass(
            session,
            domain=SLA,
            number=retired.version,
            reason="FT-093 test",
            operator="os:t",
            now=NOW,
        )
    assert refused.value.reason == "sla_exceeds_reporting_clock"


async def test_a_rollback_into_a_conflicting_pair_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The fast compliance clock was promoted while the SLA was fast: returning to the
    slow SLA is refused."""
    await _prod_row(session, SLA, sla_slow())
    previous = await store.prod_row(session, SLA)
    await _prod_row(session, SLA, sla_fast())
    current = await store.prod_row(session, SLA)
    assert previous is not None
    assert current is not None
    session.add(
        db.ConfigActivation(
            id=uuid.uuid4(),
            domain=SLA,
            version_id=current.id,
            from_version_id=previous.id,
            kind=ConfigActivationKind.PROMOTE,
            activated_by="admin2",
            activated_at=NOW,
        )
    )
    current.status, current.degraded_at = ConfigVersionStatus.DEGRADED, NOW
    await session.flush()
    await _prod_row(session, COMPLIANCE, isg_fast())
    caller.use("admin1")
    refused = await client.post(
        "/config/sla/rollback",
        json={
            "fromVersion": current.version,
            "toVersion": previous.version,
            "reason": "FT-093 test: back to 24 h",
        },
    )
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "sla_exceeds_reporting_clock"
    still = await store.prod_row(session, SLA)
    assert still is not None
    assert still.id == current.id, "nothing changed"


def _commit_compliance(repo: Repo, documents: Mapping[str, bytes], message: str) -> str:
    for path in sorted((repo.path / "config/compliance").glob("*.yaml")):
        path.unlink()
    for name, data in documents.items():
        repo.write(f"config/compliance/{name}.yaml", data)
    return repo.commit(message)


async def _version(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/compliance/versions/{number}")
    assert found.status_code == 200, found.text
    version = found.json()["version"]
    assert isinstance(version, dict)
    return version


async def _impact(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/compliance/versions/{number}/impact")
    assert found.status_code == 200, found.text
    report = found.json()
    assert isinstance(report, dict)
    return report


async def _to_gate(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> int:
    """The shorter ISG clock committed, synced, in TEST and owner-approved."""
    _commit_compliance(repo, compliance_documents(), "config/compliance: version 1")
    _commit_compliance(repo, isg_documents(), "config/compliance: ISG initial report within 2 h")
    caller.use("admin1")
    synced = await client.post("/config/compliance/sync")
    assert synced.status_code == 200, synced.text
    [registered] = synced.json()["registered"]
    number = registered["version"]
    assert registered["status"] == "validated", await _version(client, number)
    version = await _version(client, number)
    deployed = await client.post(
        f"/config/compliance/versions/{number}/deploy-test",
        json={"commitSha": version["commitSha"], "justification": JUSTIFICATION, "note": "t"},
    )
    assert deployed.status_code == 200, deployed.text
    report = await _impact(client, number)
    caller.use("sbrunner")
    approved = await client.post(
        f"/config/compliance/versions/{number}/approve-owner",
        json={
            "compiledSha256": version["compiledSha256"],
            "impactSha256": report["reportSha256"],
            "note": "compliance agrees: the ISG report within 2 h",
        },
    )
    assert approved.status_code == 200, approved.text
    return int(number)


async def _promote(client: httpx.AsyncClient, caller: Caller, number: int) -> httpx.Response:
    version = await _version(client, number)
    report = await _impact(client, number)
    caller.use("admin2")
    return await client.post(
        f"/config/compliance/versions/{number}/promote-prod",
        json={
            "commitSha": version["commitSha"],
            "compiledSha256": version["compiledSha256"],
            "impactSha256": report["reportSha256"],
            "reviewedShadowEvaluationIds": [],
            "justification": PROMOTION,
            "restorePrevious": "allowed",
            "note": "reviewed the diff",
        },
    )


async def test_the_promotion_of_a_shorter_clock_is_refused_while_the_sla_is_slower(
    client: httpx.AsyncClient, caller: Caller, repo: Repo, session: AsyncSession
) -> None:
    await _prod_row(session, SLA, sla_slow())
    number = await _to_gate(client, caller, repo)
    refused = await _promote(client, caller, number)
    assert refused.status_code == 409, refused.text
    details = refused.json()["details"]
    assert details["reason"] == "sla_exceeds_reporting_clock"
    assert details["compliancePaths"] == ["regime-ch-isg.regime.deadlines.initial"]
    found = await session.scalar(
        select(db.ConfigVersion.status).where(
            db.ConfigVersion.domain == COMPLIANCE, db.ConfigVersion.version == number
        )
    )
    assert found is ConfigVersionStatus.IN_TEST, "nothing changed"


async def test_the_same_promotion_passes_once_the_sla_is_faster(
    client: httpx.AsyncClient, caller: Caller, repo: Repo, session: AsyncSession
) -> None:
    await _prod_row(session, SLA, sla_fast())
    number = await _to_gate(client, caller, repo)
    promoted = await _promote(client, caller, number)
    assert promoted.status_code == 200, promoted.text
