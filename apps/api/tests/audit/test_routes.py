"""Auditor search, export and verify endpoints (NFR-04, NFR-06)."""

import asyncio
import json
import secrets
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

import vibesoar_api.audit.routes as routes
import vibesoar_audit.cli as audit_cli
from vibesoar_api.audit import router
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_db.engine import sync_engine
from vibesoar_db.models import OutboxEvent
from vibesoar_db.settings import sqlalchemy_url

AUDITOR = Principal(user_id="auditor1", display_name="A. Auditor", roles=frozenset({Role.AUDITOR}))

RECORDS = "/api/v1/audit/records"
EXPORT = "/api/v1/audit/export"
VERIFY = "/api/v1/audit/verify"


@dataclass
class AuditApi:
    """A client for one database, with a switchable caller."""

    client: TestClient
    engine: Engine
    principal: Principal | None = AUDITOR
    fail_final_commit: bool = False
    """Simulate the dependency's closing commit failing after the response (review M2)."""

    def emit(self, count: int = 1, *, actor_id: str = "rkeller", prefix: str = "ticket") -> None:
        """Commit ``count`` outbox events and chain them."""
        with Session(self.engine) as s, s.begin():
            s.add_all(
                OutboxEvent(
                    event_type=f"{prefix}.updated",
                    aggregate_type=prefix,
                    aggregate_id=f"SEC-INC-{48213 + i}",
                    actor_id=actor_id,
                    payload={},
                )
                for i in range(count)
            )
        self.drain()

    def drain(self) -> int:
        with Session(self.engine) as s, s.begin():
            return append_all(s)

    def tamper(self, statement: str) -> None:
        with Session(self.engine) as s, s.begin():
            s.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only"))
            s.execute(text(statement))
            s.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only"))


def _build(url: str) -> Iterator[AuditApi]:
    engine = sync_engine(url)
    async_engine = create_async_engine(sqlalchemy_url(url), poolclass=NullPool)
    app: FastAPI = create_app()
    api = AuditApi(client=TestClient(app, raise_server_exceptions=False), engine=engine)

    async def session_override() -> AsyncIterator[AsyncSession]:
        """Mirrors ``kernel.db.get_session``: explicit commits allowed, closing commit."""
        async with AsyncSession(async_engine, expire_on_commit=False) as s:
            try:
                yield s
                if api.fail_final_commit:
                    msg = "closing commit failed"
                    raise RuntimeError(msg)
                await s.commit()
            except BaseException:
                await s.rollback()
                raise

    def principal_override() -> Principal:
        if api.principal is None:
            raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Authentication required")
        return api.principal

    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[get_principal] = principal_override
    try:
        yield api
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def api(module_database_url: str) -> Iterator[AuditApi]:
    """Shared by a module's tests. Records are committed, so tests use distinct actors."""
    yield from _build(module_database_url)


@pytest.fixture
def fresh_api(fresh_database_url: str) -> Iterator[AuditApi]:
    """A database of its own, for tests that break the chain."""
    yield from _build(fresh_database_url)


@pytest.fixture(autouse=True)
def _reset_principal(request: pytest.FixtureRequest) -> None:
    if "api" in request.fixturenames:
        api: AuditApi = request.getfixturevalue("api")
        api.principal = AUDITOR
        api.fail_final_commit = False


def principal(*roles: Role, user_id: str = "someone") -> Principal:
    return Principal(user_id=user_id, display_name=user_id, roles=frozenset(roles))


def test_auditor_searches_newest_first_with_cursor(api: AuditApi) -> None:
    api.emit(5, actor_id="search1")

    first = api.client.get(RECORDS, params={"actorId": "search1", "limit": 3})
    assert first.status_code == 200, first.text
    page = first.json()
    seqs = [item["seq"] for item in page["items"]]
    assert seqs == sorted(seqs, reverse=True)
    assert len(seqs) == 3
    assert page["nextCursor"] == str(seqs[-1])

    second = api.client.get(
        RECORDS, params={"actorId": "search1", "limit": 3, "cursor": page["nextCursor"]}
    ).json()
    assert len(second["items"]) == 2
    assert second["nextCursor"] is None
    assert all(item["seq"] < seqs[-1] for item in second["items"])


def test_records_carry_the_chain_fields(api: AuditApi) -> None:
    api.emit(1, actor_id="fields1")
    item = api.client.get(RECORDS, params={"actorId": "fields1"}).json()["items"][0]
    assert set(item) == {
        "seq",
        "at",
        "actorId",
        "action",
        "resource",
        "outcome",
        "sourceIp",
        "details",
        "prevHash",
        "hash",
    }
    assert item["action"] == "ticket.updated"
    assert item["resource"] == "ticket:SEC-INC-48213"


def test_search_filters(api: AuditApi) -> None:
    api.emit(2, actor_id="filter1", prefix="firewall_rule")
    api.emit(1, actor_id="filter1", prefix="ticket")

    def count(**params: str) -> int:
        response = api.client.get(RECORDS, params={"actorId": "filter1", **params})
        assert response.status_code == 200, response.text
        return len(response.json()["items"])

    assert count() == 3
    assert count(action="firewall_rule.updated") == 2
    assert count(resourcePrefix="ticket:") == 1
    assert count(resource="firewall_rule:SEC-INC-48214") == 1
    assert count(outcome="denied") == 0
    assert count(since=(datetime.now(UTC) + timedelta(hours=1)).isoformat()) == 0
    assert count(until=(datetime.now(UTC) + timedelta(hours=1)).isoformat()) == 3


def test_resource_prefix_is_not_a_like_pattern(api: AuditApi) -> None:
    api.emit(1, actor_id="like1")
    response = api.client.get(RECORDS, params={"actorId": "like1", "resourcePrefix": "%"})
    assert response.json()["items"] == []


@pytest.mark.parametrize(
    "params",
    [
        {"cursor": "abc"},
        {"cursor": "0"},
        {"limit": "0"},
        {"limit": "201"},
        {"outcome": "approved"},
        {"since": "2026-10-29T08:00:00"},
        {"unknown": "x"},
    ],
)
def test_invalid_search_parameters_are_rejected(api: AuditApi, params: dict[str, str]) -> None:
    response = api.client.get(RECORDS, params=params)
    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"


def test_auditor_exports_json_lines(api: AuditApi) -> None:
    api.emit(3, actor_id="export1")
    response = api.client.get(EXPORT, params={"fromSeq": 1, "limit": 2})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/x-ndjson")
    lines = [json.loads(line) for line in response.text.splitlines()]
    assert [line["seq"] for line in lines] == [1, 2]
    assert lines[1]["prevHash"] == lines[0]["hash"]
    assert response.headers["x-audit-next-seq"] == "3"


def test_auditor_exports_syslog(api: AuditApi) -> None:
    api.emit(1, actor_id="export2")
    response = api.client.get(EXPORT, params={"format": "syslog", "fromSeq": 1, "toSeq": 1})
    assert response.status_code == 200
    assert response.text.startswith("<110>1 ")
    assert '[vibesoar@32473 seq="1"' in response.text
    assert "x-audit-next-seq" not in response.headers


def test_export_rejects_an_inverted_range(api: AuditApi) -> None:
    response = api.client.get(EXPORT, params={"fromSeq": 5, "toSeq": 2})
    assert response.status_code == 422


def test_auditor_verifies_the_chain(api: AuditApi) -> None:
    api.emit(2, actor_id="verify1")
    report = api.client.get(VERIFY).json()
    assert report["ok"] is True
    assert report["broken"] is None
    assert report["checked"] == report["headSeq"] >= 2


def test_verify_reports_the_first_broken_link(fresh_api: AuditApi) -> None:
    fresh_api.emit(4)
    fresh_api.tamper("UPDATE audit_log SET actor_id = 'mallory' WHERE seq = 2")

    report = fresh_api.client.get(VERIFY).json()

    assert report["ok"] is False
    assert report["broken"]["seq"] == 2
    assert report["broken"]["reason"] == "hash_mismatch"
    assert report["headSeq"] == 1


def test_auditor_reads_are_audited(api: AuditApi) -> None:
    """The source IP stays empty: TestClient's host ``testclient`` is not an address."""
    api.principal = principal(Role.AUDITOR, user_id="watcher1")
    api.client.get(RECORDS, params={"action": "nothing.matches"})
    api.client.get(EXPORT, params={"toSeq": 1})
    api.client.get(VERIFY)
    api.drain()

    api.principal = principal(Role.AUDITOR, user_id="other1")
    items = api.client.get(RECORDS, params={"actorId": "watcher1"}).json()["items"]
    assert [item["action"] for item in items] == [
        "audit_log.verified",
        "audit_log.exported",
        "audit_log.searched",
    ]
    assert all(item["resource"] == "audit_log:audit_log" for item in items)
    assert all(item["outcome"] == "success" for item in items)
    assert items[2]["details"]["payload"]["filters"] == {"action": "nothing.matches"}
    assert items[0]["sourceIp"] is None


@pytest.mark.parametrize(
    "roles",
    [
        {Role.ANALYST_L1},
        {Role.ANALYST_L2},
        {Role.INCIDENT_RESPONDER},
        {Role.APPROVER},
        {Role.PLATFORM_ADMIN},
        set(),
    ],
)
@pytest.mark.parametrize("path", [RECORDS, EXPORT, VERIFY])
def test_only_auditors_may_read_the_log(api: AuditApi, roles: set[Role], path: str) -> None:
    api.principal = principal(*roles)
    response = api.client.get(path)
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"


def test_denied_attempts_are_audited(api: AuditApi) -> None:
    api.principal = principal(Role.PLATFORM_ADMIN, user_id="admin1")
    assert api.client.get(EXPORT).status_code == 403
    api.drain()

    api.principal = principal(Role.AUDITOR, user_id="auditor2")
    items = api.client.get(RECORDS, params={"actorId": "admin1"}).json()["items"]
    assert [(i["action"], i["outcome"]) for i in items] == [("audit_log.exported", "denied")]


@pytest.mark.parametrize("path", [RECORDS, EXPORT, VERIFY])
def test_unauthenticated_is_401(api: AuditApi, path: str) -> None:
    api.principal = None
    assert api.client.get(path).status_code == 401


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("path", [RECORDS, f"{RECORDS}/1", EXPORT, VERIFY])
def test_nobody_can_edit_through_the_api(api: AuditApi, method: str, path: str) -> None:
    """Not even an auditor: there is no mutating audit route."""
    api.emit(1, actor_id="edit1")
    response = api.client.request(method, path, json={"actorId": "mallory"})
    assert response.status_code in {404, 405}
    assert api.client.get(VERIFY).json()["ok"] is True


def test_router_only_has_read_routes() -> None:
    methods = {m for route in router.routes for m in getattr(route, "methods", set())}
    assert methods == {"GET"}


@pytest.mark.parametrize(
    ("roles", "path", "action", "outcome"),
    [
        ({Role.AUDITOR}, RECORDS, "audit_log.searched", "success"),
        ({Role.AUDITOR}, EXPORT, "audit_log.exported", "success"),
        ({Role.AUDITOR}, VERIFY, "audit_log.verified", "success"),
        ({Role.ANALYST_L1}, RECORDS, "audit_log.searched", "denied"),
    ],
)
def test_read_audit_is_committed_before_the_response(
    api: AuditApi, roles: set[Role], path: str, action: str, outcome: str
) -> None:
    """M2: even if the closing commit fails, the audit record of the read survives."""
    actor = f"m2-{secrets.token_hex(3)}"
    api.principal = principal(*roles, user_id=actor)
    api.fail_final_commit = True
    api.client.get(path)
    api.fail_final_commit = False
    api.drain()

    api.principal = AUDITOR
    items = api.client.get(RECORDS, params={"actorId": actor}).json()["items"]
    assert [(i["action"], i["outcome"]) for i in items] == [(action, outcome)]


def test_verify_runs_in_chunks_off_the_event_loop(
    fresh_api: AuditApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M6: hashing happens in worker threads, a chunk at a time."""
    fresh_api.emit(7)
    calls: list[str] = []
    real = asyncio.to_thread

    async def counting(func: object, /, *args: object) -> object:
        assert callable(func)
        calls.append(getattr(func, "__name__", "?"))
        return await real(func, *args)

    monkeypatch.setattr(routes, "VERIFY_CHUNK", 2)
    monkeypatch.setattr(asyncio, "to_thread", counting)

    report = fresh_api.client.get(VERIFY).json()

    assert report["ok"] is True
    assert report["checked"] == 7
    assert calls == ["feed"] * 4


def test_chunked_verify_finds_a_break_in_a_later_chunk(
    fresh_api: AuditApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh_api.emit(7)
    fresh_api.tamper("UPDATE audit_log SET action = 'x' WHERE seq = 6")
    monkeypatch.setattr(routes, "VERIFY_CHUNK", 2)

    report = fresh_api.client.get(VERIFY).json()

    assert report["broken"] == {
        "seq": 6,
        "reason": "hash_mismatch",
        "expected": report["broken"]["expected"],
        "found": report["broken"]["found"],
    }
    assert report["headSeq"] == 5


def test_malformed_row_is_reported_by_the_api(fresh_api: AuditApi) -> None:
    fresh_api.emit(3)
    fresh_api.tamper("UPDATE audit_log SET details = '[1]'::jsonb WHERE seq = 2")
    report = fresh_api.client.get(VERIFY).json()
    assert (report["broken"]["seq"], report["broken"]["reason"]) == (2, "malformed")


def test_export_is_capped_in_bytes(fresh_api: AuditApi, monkeypatch: pytest.MonkeyPatch) -> None:
    fresh_api.emit(5)
    one_line = len(fresh_api.client.get(EXPORT, params={"toSeq": 1}).text.encode())
    monkeypatch.setattr(routes, "EXPORT_MAX_BYTES", one_line * 2 + 10)

    response = fresh_api.client.get(EXPORT)

    assert len(response.text.splitlines()) == 2
    assert response.headers["x-audit-next-seq"] == "3"
    assert len(response.content) <= one_line * 2 + 10


def test_export_returns_at_least_one_record_even_if_it_is_large(
    fresh_api: AuditApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    fresh_api.emit(2)
    monkeypatch.setattr(routes, "EXPORT_MAX_BYTES", 10)
    response = fresh_api.client.get(EXPORT)
    assert len(response.text.splitlines()) == 1
    assert response.headers["x-audit-next-seq"] == "2"


def _emit_reads(api: AuditApi) -> None:
    """Sensitive reads (the generic ``_read`` convention) between ordinary writes."""
    with Session(api.engine) as s, s.begin():
        s.add_all(
            OutboxEvent(
                event_type=action,
                aggregate_type=kind,
                aggregate_id=key,
                actor_id="reader1",
                payload={},
            )
            for action, kind, key in [
                ("ticket.updated", "ticket", "SEC-INC-48213"),
                ("signal.read", "signal", "SIG-1"),
                ("insider.file_read", "insider_case", "SEC-ITP-1001"),
                ("insider.file_hash_mismatch", "insider_case", "SEC-ITP-1001"),
                ("ticket.breach_assessment_read", "ticket", "SEC-PDB-1001"),
                ("ticket.reread", "ticket", "SEC-INC-48214"),
            ]
        )
    api.drain()


def _lines(response_text: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in response_text.splitlines()]


def test_a_read_export_holds_exactly_the_sensitive_reads(fresh_api: AuditApi) -> None:
    _emit_reads(fresh_api)
    everything = _lines(fresh_api.client.get(EXPORT).text)

    response = fresh_api.client.get(EXPORT, params={"kind": "read"})

    assert response.status_code == 200
    exported = _lines(response.text)
    assert [line["action"] for line in exported] == [
        "signal.read",
        "insider.file_read",
        "ticket.breach_assessment_read",
    ]
    by_seq = {line["seq"]: line for line in everything}
    assert all(by_seq[line["seq"]] == line for line in exported if line["seq"] in by_seq)


@pytest.mark.parametrize(
    ("params", "actions"),
    [
        ({"action": "insider.file_read"}, ["insider.file_read"]),
        (
            {"resourcePrefix": "insider_case:"},
            ["insider.file_read", "insider.file_hash_mismatch"],
        ),
        ({"resource": "signal:SIG-1"}, ["signal.read"]),
        ({"kind": "read", "resourcePrefix": "ticket:"}, ["ticket.breach_assessment_read"]),
    ],
)
def test_action_resource_and_prefix_narrow_the_export(
    fresh_api: AuditApi, params: dict[str, str], actions: list[str]
) -> None:
    _emit_reads(fresh_api)
    response = fresh_api.client.get(EXPORT, params=params)
    assert [line["action"] for line in _lines(response.text)] == actions


def test_the_period_narrows_the_export(fresh_api: AuditApi) -> None:
    fresh_api.emit(1, actor_id="before1")
    _emit_reads(fresh_api)
    reads_at = next(
        line["at"]
        for line in _lines(fresh_api.client.get(EXPORT).text)
        if line["action"] == "signal.read"
    )
    assert isinstance(reads_at, str)

    since = fresh_api.client.get(EXPORT, params={"since": reads_at})
    until = fresh_api.client.get(EXPORT, params={"until": reads_at})

    assert "ticket.updated" in [line["action"] for line in _lines(until.text)]
    assert "signal.read" not in [line["action"] for line in _lines(until.text)]
    assert [line["action"] for line in _lines(since.text)][:2] == [
        "ticket.updated",
        "signal.read",
    ]
    assert all(str(line["at"]) >= reads_at for line in _lines(since.text))


def test_a_filtered_export_pages_by_the_next_matching_seq(fresh_api: AuditApi) -> None:
    _emit_reads(fresh_api)
    first = fresh_api.client.get(EXPORT, params={"kind": "read", "limit": 1})
    [line] = _lines(first.text)
    assert line["action"] == "signal.read"
    next_seq = first.headers["x-audit-next-seq"]

    second = fresh_api.client.get(EXPORT, params={"kind": "read", "limit": 1, "fromSeq": next_seq})
    [line] = _lines(second.text)
    assert line["action"] == "insider.file_read"
    assert str(line["seq"]) == next_seq


def test_the_exports_audit_record_names_the_filter(fresh_api: AuditApi) -> None:
    fresh_api.principal = principal(Role.AUDITOR, user_id="reviewer1")
    params = {"kind": "read", "action": "nothing.matches", "since": "2026-11-01T00:00:00Z"}
    response = fresh_api.client.get(EXPORT, params=params)
    assert (response.status_code, response.text) == (200, "")
    fresh_api.drain()

    fresh_api.principal = AUDITOR
    items = fresh_api.client.get(RECORDS, params={"actorId": "reviewer1"}).json()["items"]
    [item] = items
    assert item["action"] == "audit_log.exported"
    payload = item["details"]["payload"]
    assert payload["filter"] == {
        "kind": "read",
        "action": "nothing.matches",
        "since": "2026-11-01T00:00:00.000000Z",
    }
    assert payload["count"] == 0


@pytest.mark.parametrize(
    "params",
    [
        {"kind": "write"},
        {"since": "2026-11-01T00:00:00"},
        {"since": "2026-11-02T00:00:00Z", "until": "2026-11-01T00:00:00Z"},
        {"action": ""},
        {"resourcePrefix": "x" * 257},
    ],
)
def test_an_invalid_export_filter_is_rejected(api: AuditApi, params: dict[str, str]) -> None:
    response = api.client.get(EXPORT, params=params)
    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"


def test_a_filtered_api_page_is_proven_against_the_database(
    fresh_api: AuditApi,
    fresh_database_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An API page has no signed trailer: offline it is unverified, with the chain proven."""
    _emit_reads(fresh_api)
    page = tmp_path / "reads.jsonl"
    page.write_text(fresh_api.client.get(EXPORT, params={"kind": "read"}).text)
    fresh_api.drain()
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text(json.dumps({"audit/checkpoint-hmac-key": "k" * 40}))
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(secrets_file))

    def vs_audit(*args: str) -> int:
        try:
            audit_cli.main(list(args))
        except SystemExit as exit_:
            return int(exit_.code or 0)
        return 0

    assert vs_audit("verify-export", str(page)) == 1
    assert capsys.readouterr().out.startswith("UNVERIFIED: ")
    assert (
        vs_audit("--database-url", fresh_database_url, "verify-export", str(page), "--database")
        == 0
    )
    assert capsys.readouterr().out.startswith("OK: 3 records")

    lines = page.read_text().splitlines()
    page.write_text(lines[0].replace('"actorId":"reader1"', '"actorId":"mallory"') + "\n")
    assert (
        vs_audit("--database-url", fresh_database_url, "verify-export", str(page), "--database")
        == 1
    )
    assert "hash_mismatch" in capsys.readouterr().out
