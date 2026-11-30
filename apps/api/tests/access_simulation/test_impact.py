"""The impact report with read counts (``access_simulation.compute_impact``, CF-022): the
function ``vibesoar_api.config`` computes its report with, on the test world and on the
whole demo directory."""

import time
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from vibesoar_api.access_simulation import compute_impact, impact_for
from vibesoar_contracts.config import AccessImpact, AccessScope, ConfigDomainId, PermissionRef
from vibesoar_contracts.enums import Classification, TicketType
from vibesoar_db.engine import sync_engine
from vibesoar_db.models import GroupMember, User
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import sqlalchemy_url
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import baseline_documents, compile_baseline, compile_rbac
from vibesoar_policy.config.impact import gainers, losers

from .conftest import GP_009, NOW, PEOPLE, scratch_database

BASE = compile_baseline()


def _changed(document: str, old: str, new: str) -> CompiledRbac:
    files = baseline_documents()
    raw = files[document].decode()
    assert old in raw
    files[document] = raw.replace(old, new, 1).encode()
    return compile_rbac(files)


WITHOUT_GP_009 = _changed("roles", GP_009, "")
DEMO_V2 = _changed("attributes", "grantedToTeams: []", "grantedToTeams: [insider-risk]")


async def _report(session: AsyncSession, after: CompiledRbac) -> AccessImpact:
    return await compute_impact(
        session,
        impact_id=str(uuid.uuid4()),
        domain=ConfigDomainId.RBAC,
        version=2,
        against_version=1,
        before=BASE,
        after=after,
        directory_synced_at=NOW,
        now=NOW,
    )


async def test_gp_009_removed_shows_the_firewall_reads_each_soc_person_loses(
    session: AsyncSession,
) -> None:
    """Each loses the internal and confidential firewall requests; never the cid change,
    which they had no clearance for."""
    report = await _report(session, WITHOUT_GP_009)
    assert gainers(report) == frozenset()
    assert losers(report) == {"lmeier", "avogel", "pfrei"}
    for user_id in ("lmeier", "avogel", "pfrei"):
        [entry] = [p for p in report.people if p.user_id == user_id]
        changes = {
            (c.ticket_type, c.classification): (c.before, c.after) for c in entry.read_changes or ()
        }
        assert changes == {
            (TicketType.FIREWALL_REQUEST, Classification.INTERNAL): (1, 0),
            (TicketType.FIREWALL_REQUEST, Classification.CONFIDENTIAL): (1, 0),
        }
        assert (
            PermissionRef(
                action="ticket.read",
                ticket_type=TicketType.FIREWALL_REQUEST,
                scope=AccessScope.GLOBAL,
            )
            in entry.lost
        )
    assert report.totals.largest_read_change == 1


async def test_an_unchanged_version_counts_nothing(session: AsyncSession) -> None:
    report = await _report(session, BASE)
    assert report.people == []
    assert report.totals.largest_read_change == 0


async def test_a_platform_admin_reads_the_report_without_read_counts(
    session: AsyncSession,
) -> None:
    report = await _report(session, WITHOUT_GP_009)
    admin = impact_for(PEOPLE["admin1"].principal, report)
    assert admin.report_sha256 == report.report_sha256
    assert admin.totals.largest_read_change is None
    assert all(p.read_changes is None for p in admin.people)
    assert impact_for(PEOPLE["pfrei"].principal, report) == report
    assert impact_for(PEOPLE["aweber"].principal, report) == report


@pytest.fixture(scope="module")
def demo_url() -> Iterator[str]:
    """The demo scenario seeded, and every login having signed in once: ``users.group_ids``
    and ``users.clearance`` as validated tokens write them (C12; the realm's groups are the
    seeded memberships, CF-001)."""
    for url in scratch_database("cf022demo"):
        engine = sync_engine(url)
        try:
            with Session(engine) as s, s.begin():
                run_scenario("demo", s)
            with Session(engine) as s, s.begin():
                members: dict[str, list[str]] = {}
                for member in s.query(GroupMember).all():
                    members.setdefault(member.user_id, []).append(member.group_id)
                for user_id, groups in members.items():
                    s.execute(
                        update(User)
                        .where(User.id == user_id)
                        .values(group_ids=sorted(groups), clearance=Classification.CONFIDENTIAL)
                    )
        finally:
            engine.dispose()
        yield url


@pytest.mark.serial
@pytest.mark.parametrize("change", ["demo_v2", "without_gp_009"])
async def test_the_demo_directory_is_computed_in_under_10_seconds(
    demo_url: str, change: str
) -> None:
    """C14 grants Insider Risk the topic hr: its two SOC people, P. Frei and AN-047's
    investigator E. Sutter, gain it."""
    after = DEMO_V2 if change == "demo_v2" else WITHOUT_GP_009
    engine = create_async_engine(sqlalchemy_url(demo_url), poolclass=NullPool)
    try:
        async with AsyncSession(engine) as session, session.begin():
            await session.execute(text("SET LOCAL ROLE app_rw"))
            started = time.monotonic()
            report = await _report(session, after)
            elapsed = time.monotonic() - started
            await session.rollback()
    finally:
        await engine.dispose()
    assert elapsed < 10, elapsed
    if change == "demo_v2":
        assert gainers(report) == {"pfrei", "esutter"}
        assert losers(report) == frozenset()
        assert report.totals.people_gaining == 2
    else:
        assert gainers(report) == frozenset()
        assert {"avogel", "rkeller", "pfrei", "kzimmermann"} <= losers(report)
        assert report.totals.largest_read_change is not None
        assert report.totals.largest_read_change > 0
