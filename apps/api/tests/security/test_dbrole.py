"""Database role check at startup and in ``/readyz`` (VS-011 review M6), with fakes."""

import pytest
import structlog
from fastapi.testclient import TestClient

from vibesoar_api.main import create_app
from vibesoar_api.security import UnsafeDatabaseRoleError, Violation
from vibesoar_api.security.dbrole import DbRolePosture, database_probe, violations_of

from .conftest import (
    OWNER,
    PRODUCTION,
    SAFE,
    UNREACHABLE,
    FakeClock,
    FakeProbe,
    build_app,
    settings,
)


def test_strict_refuses_to_start_with_an_unsafe_role() -> None:
    probe = FakeProbe(OWNER)
    app = build_app(settings(**PRODUCTION), probe=probe)
    with (
        pytest.raises(UnsafeDatabaseRoleError, match="superuser, table_owner"),
        TestClient(app),
    ):
        pass
    assert probe.calls == 1


def test_strict_starts_ready_with_a_safe_role() -> None:
    app = build_app(settings(**PRODUCTION), probe=FakeProbe(SAFE))
    with TestClient(app) as client:
        response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "checks": {"dbRole": "ok"}}


def test_strict_starts_but_stays_unready_while_the_role_is_unknown() -> None:
    """When the database comes up with a safe role, it is ready after the cache expires."""
    probe = FakeProbe(UNREACHABLE)
    clock = FakeClock()
    app = build_app(settings(**PRODUCTION), probe=probe, clock=clock)
    with TestClient(app) as client:
        response = client.get("/readyz")
        assert response.status_code == 503
        assert response.json() == {"status": "unready", "checks": {"dbRole": "unknown"}}
        probe.posture = SAFE
        assert client.get("/readyz").status_code == 503
        clock.advance(61)
        assert client.get("/readyz").status_code == 200


def test_strict_readyz_fails_when_the_role_turns_unsafe_later() -> None:
    probe = FakeProbe(SAFE)
    clock = FakeClock()
    app = build_app(settings(**PRODUCTION), probe=probe, clock=clock)
    with TestClient(app) as client:
        assert client.get("/readyz").status_code == 200
        probe.posture = DbRolePosture(role="api", violations=frozenset({Violation.BYPASS_RLS}))
        clock.advance(61)
        response = client.get("/readyz")
    assert response.status_code == 503
    assert response.json()["checks"]["dbRole"] == "fail"


def test_readyz_never_discloses_role_details() -> None:
    app = build_app(settings(**PRODUCTION), probe=FakeProbe(OWNER))
    body = TestClient(app).get("/readyz").text
    for detail in ("vibesoar", "superuser", "table_owner"):
        assert detail not in body


def test_warn_starts_and_reports_warn() -> None:
    with structlog.testing.capture_logs() as logs:
        app = build_app(settings(), probe=FakeProbe(OWNER))
        with TestClient(app) as client:
            response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "checks": {"dbRole": "warn"}}
    warnings = [e for e in logs if e["log_level"] == "warning"]
    assert warnings
    assert warnings[0]["violations"] == ["superuser", "table_owner"]


def test_warn_reports_unknown_as_warn() -> None:
    app = build_app(settings(), probe=FakeProbe(UNREACHABLE))
    response = TestClient(app).get("/readyz")
    assert response.status_code == 200
    assert response.json()["checks"]["dbRole"] == "warn"


def test_off_never_probes() -> None:
    probe = FakeProbe(OWNER)
    app = build_app(settings(security_db_role_check="off"), probe=probe)
    with TestClient(app) as client:
        response = client.get("/readyz")
    assert response.json() == {"status": "ok", "checks": {}}
    assert probe.calls == 0


def test_probe_results_are_cached() -> None:
    probe = FakeProbe(SAFE)
    clock = FakeClock()
    app = build_app(settings(), probe=probe, clock=clock)
    client = TestClient(app)
    for _ in range(5):
        client.get("/readyz")
    assert probe.calls == 1
    clock.advance(60)
    client.get("/readyz")
    assert probe.calls == 2


def test_other_paths_do_not_probe() -> None:
    probe = FakeProbe(SAFE)
    client = TestClient(build_app(settings(), probe=probe))
    client.get("/healthz")
    client.post("/readyz")
    client.get("/readyz/extra")
    assert probe.calls == 0


def test_the_real_app_has_the_check() -> None:
    response = TestClient(create_app()).get("/readyz")
    assert response.status_code == 200
    assert response.json()["checks"]["dbRole"] in {"ok", "warn"}


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        ({"expected_member": True}, set()),
        ({"expected_member": False}, {Violation.MISSING_SERVICE_ROLE}),
        ({"expected_member": True, "rolsuper": True}, {Violation.SUPERUSER}),
        ({"expected_member": True, "rolbypassrls": True}, {Violation.BYPASS_RLS}),
        ({"expected_member": True, "rolcreaterole": True}, {Violation.CREATEROLE}),
        ({"expected_member": True, "table_owner": True}, {Violation.TABLE_OWNER}),
        ({"expected_member": True, "schema_owner": True}, {Violation.SCHEMA_OWNER}),
        ({"expected_member": True, "database_owner": True}, {Violation.DATABASE_OWNER}),
        ({"expected_member": True, "schema_create": True}, {Violation.SCHEMA_CREATE}),
        (
            {"expected_member": True, "privileged_membership": True},
            {Violation.PRIVILEGED_MEMBERSHIP},
        ),
        ({}, {Violation.MISSING_SERVICE_ROLE}),
        ({"expected_member": True, "rolreplication": True}, {Violation.REPLICATION}),
        ({"expected_member": True, "predefined_role": True}, {Violation.PREDEFINED_ROLE}),
        (
            {"expected_member": True, "forbidden_member": True},
            {Violation.FOREIGN_SERVICE_ROLE},
        ),
    ],
)
def test_violations_of(row: dict[str, object], expected: set[Violation]) -> None:
    assert violations_of(row) == expected


async def test_an_unreachable_database_is_unknown_and_leaks_no_credentials() -> None:
    probe = database_probe(
        "postgresql://someone:topsecretpw@127.0.0.1:1/nowhere", timeout_seconds=2
    )
    posture = await probe()
    assert posture.status == "unknown"
    assert posture.error is not None
    assert "topsecretpw" not in repr(posture)


async def test_concurrent_readiness_checks_share_one_probe() -> None:
    import asyncio

    from vibesoar_api.security import PostureCache

    calls = 0
    release = asyncio.Event()

    async def slow_probe() -> DbRolePosture:
        nonlocal calls
        calls += 1
        await release.wait()
        return SAFE

    clock = FakeClock()
    cache = PostureCache(probe=slow_probe, ttl_seconds=60, clock=clock)
    tasks = [asyncio.create_task(cache.current()) for _ in range(20)]
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(*tasks)
    assert calls == 1
    assert all(r is SAFE for r in results)
