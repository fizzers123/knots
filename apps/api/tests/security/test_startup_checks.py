"""Role check at the startup of every service (review M4), trusted hosts (L3), no-store (L5)."""

import pytest
import structlog
from fastapi.testclient import TestClient

from vibesoar_api.auth.runtime import SESSION_COOKIE as AUTH_SESSION_COOKIE
from vibesoar_api.security import Service, UnsafeDatabaseRoleError, enforce_startup
from vibesoar_api.security.dbrole import DbRolePosture, Probe
from vibesoar_api.security.headers import SESSION_COOKIE

from .conftest import OWNER, PRODUCTION, SAFE, UNREACHABLE, FakeProbe, build_app, settings

UNREACHABLE_URL = "postgresql://nobody:not-a-password@127.0.0.1:1/nowhere"


@pytest.mark.parametrize("posture", [OWNER, UNREACHABLE])
async def test_strict_refuses_unsafe_or_unknown_roles(posture: DbRolePosture) -> None:
    with pytest.raises(UnsafeDatabaseRoleError, match="worker"):
        await enforce_startup(
            Service.WORKER, settings=settings(**PRODUCTION), probe=FakeProbe(posture)
        )


async def test_strict_passes_a_safe_role() -> None:
    posture = await enforce_startup(
        Service.AUDIT, settings=settings(**PRODUCTION), probe=FakeProbe(SAFE)
    )
    assert posture == SAFE


async def test_warn_logs_and_continues() -> None:
    with structlog.testing.capture_logs() as logs:
        posture = await enforce_startup(
            Service.ACTIVITY, settings=settings(), probe=FakeProbe(OWNER)
        )
    assert posture == OWNER
    assert any(e["log_level"] == "warning" and e["service"] == "activity" for e in logs)


async def test_off_does_not_probe() -> None:
    probe = FakeProbe(OWNER)
    result = await enforce_startup(
        Service.IDENTITY, settings=settings(security_db_role_check="off"), probe=probe
    )
    assert result is None
    assert probe.calls == 0


def _refusing_check(calls: list[Service]) -> object:
    async def check(service: Service, **_: object) -> None:
        calls.append(service)
        raise UnsafeDatabaseRoleError("refused")

    return check


@pytest.mark.parametrize(
    ("module", "service"),
    [
        ("vibesoar_api.activity.__main__", Service.ACTIVITY),
        ("vibesoar_api.identity.__main__", Service.IDENTITY),
    ],
)
async def test_consumers_check_before_they_run(
    monkeypatch: pytest.MonkeyPatch, module: str, service: Service
) -> None:
    import importlib

    entry = importlib.import_module(module)
    calls: list[Service] = []
    started: list[bool] = []

    async def run_forever(*_: object) -> None:
        started.append(True)

    monkeypatch.setattr(entry, "enforce_startup", _refusing_check(calls))
    monkeypatch.setattr(entry, "run_forever", run_forever)
    with pytest.raises(UnsafeDatabaseRoleError):
        await entry.run()
    assert calls == [service]
    assert started == []


async def test_the_worker_checks_before_it_takes_jobs(monkeypatch: pytest.MonkeyPatch) -> None:
    from collections.abc import AsyncIterator
    from contextlib import asynccontextmanager

    import vibesoar_worker.__main__ as entry
    from vibesoar_worker.app import app as worker_app

    calls: list[Service] = []
    took_jobs: list[bool] = []

    @asynccontextmanager
    async def nothing() -> AsyncIterator[None]:
        yield

    async def serve_health(*_: object) -> object:
        return nothing()

    async def wait_for_schema(_: float) -> None:
        return None

    async def run_worker_async() -> None:
        took_jobs.append(True)

    monkeypatch.setattr(entry, "enforce_startup", _refusing_check(calls))
    monkeypatch.setattr(entry, "serve_health", serve_health)
    monkeypatch.setattr(entry, "wait_for_schema", wait_for_schema)
    monkeypatch.setattr(worker_app, "open_async", nothing)
    monkeypatch.setattr(worker_app, "run_worker_async", run_worker_async)
    with pytest.raises(UnsafeDatabaseRoleError):
        await entry.run()
    assert calls == [Service.WORKER]
    assert took_jobs == []


def test_the_audit_writer_refuses_in_production(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from vibesoar_audit import cli

    appended: list[bool] = []

    def append_all(*_: object, **__: object) -> int:
        appended.append(True)
        return 0

    monkeypatch.setattr(cli, "append_all", append_all)
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "production")
    monkeypatch.setenv("VIBESOAR_AUTH_WEB_BASE_URL", "https://soar.bank.example")
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--database-url", UNREACHABLE_URL, "append"])
    assert exit_info.value.code == 2
    err = capsys.readouterr().err
    assert "audit: unsafe or unknown database role" in err
    assert "not-a-password" not in err
    assert appended == []


async def test_the_audit_probe_expects_audit_append() -> None:
    from vibesoar_api.security.dbrole import AUDIT_ROLE, database_probe

    assert Service.AUDIT.expected_role == AUDIT_ROLE
    assert Service.AUDIT.forbidden_role == "app_rw"
    for service in (Service.API, Service.WORKER, Service.ACTIVITY, Service.IDENTITY):
        assert service.expected_role == "app_rw"
        assert service.forbidden_role == AUDIT_ROLE
    probe: Probe = database_probe(UNREACHABLE_URL, service=Service.AUDIT, timeout_seconds=1)
    assert (await probe()).status == "unknown"


def test_production_answers_only_allowed_hosts() -> None:
    """``Host: testserver`` is allowed."""
    client = TestClient(build_app(settings(**PRODUCTION)))
    assert client.get("/healthz").status_code == 200
    for host in ("evil.example", "soar.bank.example.evil.example", "127.0.0.1"):
        response = client.get("/healthz", headers={"Host": host})
        assert response.status_code == 400, host
        assert response.headers["x-frame-options"] == "DENY"


def test_production_default_host_is_the_web_host() -> None:
    config = settings(environment="production", auth_web_base_url="https://soar.bank.example")
    client = TestClient(build_app(config))
    assert client.get("/healthz", headers={"Host": "soar.bank.example"}).status_code == 200
    assert client.get("/healthz").status_code == 400


def test_local_answers_any_host() -> None:
    client = TestClient(build_app(settings()))
    assert client.get("/healthz", headers={"Host": "anything.example"}).status_code == 200


def test_cookie_name_matches_the_auth_module() -> None:
    assert SESSION_COOKIE == AUTH_SESSION_COOKIE


@pytest.mark.parametrize(
    "headers",
    [
        {"Cookie": f"{SESSION_COOKIE}=abc"},
        {"Cookie": f"theme=dark; {SESSION_COOKIE}=abc"},
        {"Authorization": "Bearer abc"},
    ],
)
def test_credentialed_answers_are_never_cacheable(headers: dict[str, str]) -> None:
    response = TestClient(build_app()).get("/api/v1/cached", headers=headers)
    assert response.headers["cache-control"] == "no-store"


def test_anonymous_answers_keep_the_route_choice() -> None:
    response = TestClient(build_app()).get("/api/v1/cached", headers={"Cookie": "theme=dark"})
    assert response.headers["cache-control"] == "private, max-age=5"
