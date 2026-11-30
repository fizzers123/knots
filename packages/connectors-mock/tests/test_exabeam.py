"""The mock world's Exabeam (FT-021): authentication, the Threat Center's alert search,
alert details and threat timeline, the published rate limits, as the public API reference
documents them; and the alerts are fictional."""

import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest

from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.exabeam import (
    ALERT_FIELDS,
    CLIENT_ID,
    HEALTH_PATH,
    SEARCH_ALERTS_PATH,
    TOKEN_LIFETIME_SECONDS,
    TOKEN_PATH,
    Answer,
    ExabeamService,
    SearchError,
    iso,
    parse_filter,
    search_body,
    seed_alerts,
    tenant_token_path,
    token_tenant,
)
from vibesoar_contracts.base import JsonValue

NOW: Final = datetime(2026, 11, 12, 9, 0, tzinfo=UTC)
SECRET: Final = "synthetic-exabeam-secret-0001"  # noqa: S105 - an obviously fake test value
JSON: Final = {"Content-Type": "application/json"}
FORM: Final = {"Content-Type": "application/x-www-form-urlencoded"}
FIELDS: Final = ("alertId", "riskScore", "users", "groupedbyKey", "groupedbyValue", "rules")


class Ticks:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


async def secret_of(tenant: str) -> str | None:
    return SECRET if tenant in {"prod", "t-1"} else None


def service(ticks: Ticks | None = None) -> ExabeamService:
    return ExabeamService(secret_of, clock=lambda: NOW, monotonic=ticks or Ticks())


def grant(secret: str = SECRET, **extra: str) -> bytes:
    body = {
        "client_id": CLIENT_ID,
        "client_secret": secret,
        "grant_type": "client_credentials",
        **extra,
    }
    return json.dumps(body).encode()


async def token(exabeam: ExabeamService, tenant: str = "prod") -> str:
    answer = await exabeam.handle(
        "POST", tenant_token_path(tenant), JSON, grant(), client="192.0.2.10"
    )
    assert answer.status == 200
    assert isinstance(answer.body, dict)
    value = answer.body["access_token"]
    assert isinstance(value, str)
    return value


async def search(
    exabeam: ExabeamService, body: bytes, *, bearer: str, tenant: str = "prod"
) -> Answer:
    headers = {**JSON, "Authorization": f"Bearer {bearer}", "X-Mock-World-Tenant": tenant}
    return await exabeam.handle("POST", SEARCH_ALERTS_PATH, headers, body, client="192.0.2.10")


def rows(answer: Answer) -> list[dict[str, JsonValue]]:
    assert answer.status == 200, answer.body
    assert isinstance(answer.body, dict)
    found = answer.body["rows"]
    assert isinstance(found, list)
    return [row for row in found if isinstance(row, dict)]


def window(hours: int = 24 * 7) -> tuple[datetime, datetime]:
    return NOW - timedelta(hours=hours), NOW


async def test_the_token_is_a_json_grant_and_good_for_four_hours() -> None:
    exabeam = service()
    answer = await exabeam.handle("POST", TOKEN_PATH, JSON, grant(), client="192.0.2.10")
    assert answer.status == 200
    assert isinstance(answer.body, dict)
    assert answer.body["token_type"] == "Bearer"  # noqa: S105 - the scheme name
    assert answer.body["expires_in"] == TOKEN_LIFETIME_SECONDS == 4 * 3600
    assert SECRET not in json.dumps(answer.body)


@pytest.mark.parametrize(
    ("headers", "body", "status", "error"),
    [
        (FORM, b"grant_type=client_credentials", 400, "invalid_request"),
        (JSON, b"{}", 400, "invalid_request"),
        (JSON, grant(scope="x"), 400, "invalid_request"),
        (JSON, grant(grant_type="password"), 400, "invalid_request"),
        (JSON, grant(secret="synthetic-wrong-secret"), 401, "invalid_client"),  # noqa: S106 a synthetic wrong secret, not a password
    ],
)
async def test_a_wrong_grant_is_refused_without_echo(
    headers: dict[str, str], body: bytes, status: int, error: str
) -> None:
    answer = await service().handle("POST", TOKEN_PATH, headers, body, client="192.0.2.10")
    assert answer.status == status
    assert isinstance(answer.body, dict)
    assert answer.body["error"] == error
    assert SECRET not in json.dumps(answer.body)


async def test_a_token_opens_its_own_tenant_only() -> None:
    exabeam = service()
    bearer = await token(exabeam, "t-1")
    since, until = window()
    body = search_body(since, until, limit=10, fields=FIELDS)
    assert (await search(exabeam, body, bearer=bearer, tenant="t-1")).status == 200
    assert (await search(exabeam, body, bearer=bearer, tenant="prod")).status == 401
    assert (await search(exabeam, body, bearer="synthetic-not-a-token")).status == 401
    unknown = await exabeam.handle(
        "POST", tenant_token_path("t-2"), JSON, grant(), client="192.0.2.10"
    )
    assert unknown.status == 401


async def test_a_token_expires_after_four_hours() -> None:
    clock = [NOW]
    exabeam = ExabeamService(secret_of, clock=lambda: clock[0], monotonic=Ticks())
    bearer = await token(exabeam)
    since, until = window()
    body = search_body(since, until, limit=10, fields=FIELDS)
    clock[0] = NOW + timedelta(seconds=TOKEN_LIFETIME_SECONDS - 1)
    assert (await search(exabeam, body, bearer=bearer)).status == 200
    clock[0] = NOW + timedelta(seconds=TOKEN_LIFETIME_SECONDS)
    assert (await search(exabeam, body, bearer=bearer)).status == 401


def test_the_tenant_token_path_round_trips() -> None:
    assert token_tenant(tenant_token_path("t-1")) == "t-1"
    assert token_tenant(TOKEN_PATH) is None
    assert token_tenant("/exabeam/tenants/BAD/auth/v1/token") is None
    with pytest.raises(ValueError, match="tenant"):
        tenant_token_path("BAD")


async def test_a_user_search_gives_scores_and_the_rules_behind_them() -> None:
    exabeam = service()
    bearer = await token(exabeam)
    since, until = window()
    found = rows(
        await search(exabeam, search_body(since, until, limit=100, fields=FIELDS), bearer=bearer)
    )
    assert [row["groupedbyValue"] for row in found] == ["msteiner", "rhuber", "jmeier"]
    assert all(set(row) == set(FIELDS) for row in found)
    jmeier = found[-1]
    assert jmeier["users"] == ["jmeier"]
    assert jmeier["riskScore"] == 61
    rules = jmeier["rules"]
    assert isinstance(rules, list)
    assert [r["riskScore"] for r in rules if isinstance(r, dict)] == [20, 15, 26]


async def test_the_answer_is_the_search_result_details() -> None:
    """The limit cuts the rows, and nothing in the answer says so."""
    exabeam = service()
    bearer = await token(exabeam)
    since, until = window()
    answer = await search(exabeam, search_body(since, until, limit=2, fields=["*"]), bearer=bearer)
    assert isinstance(answer.body, dict)
    assert set(answer.body) == {"timeStartedMillis", "timeCompletedMillis", "rows", "totalRows"}
    found = rows(answer)
    assert answer.body["totalRows"] == len(found) == 2
    assert set(found[0]) == set(ALERT_FIELDS)


async def test_the_window_is_the_creation_time() -> None:
    exabeam = service()
    bearer = await token(exabeam)
    since, until = window(31)
    found = rows(
        await search(exabeam, search_body(since, until, limit=10, fields=FIELDS), bearer=bearer)
    )
    assert [row["groupedbyValue"] for row in found] == ["jmeier"]
    alert = seed_alerts(NOW)[0]
    exact = search_body(alert.created_at, NOW, limit=10, fields=FIELDS)
    assert len(rows(await search(exabeam, exact, bearer=bearer))) == 1
    before = search_body(since, alert.created_at, limit=10, fields=FIELDS)
    assert rows(await search(exabeam, before, bearer=bearer)) == []


async def test_order_by_and_an_open_filter() -> None:
    exabeam = service()
    bearer = await token(exabeam)
    since, until = window()
    body = {
        "filter": "caseId:null",
        "fields": ["alertId", "riskScore", "groupedbyKey"],
        "startTime": iso(since),
        "endTime": iso(until),
        "orderBy": ["riskScore DESC"],
    }
    found = rows(await search(exabeam, json.dumps(body).encode(), bearer=bearer))
    assert [row["riskScore"] for row in found] == [61, 40, 35, 12]
    assert {row["groupedbyKey"] for row in found} == {"User", "Asset"}


@pytest.mark.parametrize(
    "change",
    [
        {"filter": "riskScore>50"},
        {"filter": "nosuchField:x"},
        {"fields": ["alertId", "password"]},
        {"orderBy": ["riskScore DOWN"]},
        {"limit": 0},
        {"limit": 3001},
        {"startTime": "2026-11-12T09:00:00"},
        {"endTime": "2026-01-01T00:00:00Z"},
        {"unknown": 1},
    ],
)
async def test_a_wrong_search_is_400_without_echo(change: dict[str, JsonValue]) -> None:
    exabeam = service()
    bearer = await token(exabeam)
    since, until = window()
    body = json.loads(search_body(since, until, limit=10, fields=FIELDS))
    body.update(change)
    answer = await search(exabeam, json.dumps(body).encode(), bearer=bearer)
    assert answer.status == 400
    assert isinstance(answer.body, dict)
    assert set(answer.body) == {"errors"}
    assert "password" not in json.dumps(answer.body)
    assert "riskScore>50" not in json.dumps(answer.body)


async def test_a_missing_required_field_is_400() -> None:
    exabeam = service()
    bearer = await token(exabeam)
    for name in ("filter", "fields", "startTime", "endTime"):
        body = json.loads(search_body(*window(), limit=10, fields=FIELDS))
        del body[name]
        assert (await search(exabeam, json.dumps(body).encode(), bearer=bearer)).status == 400


async def test_an_injected_alert_is_searched_like_the_seeded_ones() -> None:
    exabeam = service()
    bearer = await token(exabeam)
    tenant = exabeam.tenant("prod")
    planted: dict[str, JsonValue] = {
        "groupedbyKey": "User",
        "groupedbyValue": "avogel",
        "riskScore": 0,
    }
    tenant.inject("canary-1", NOW - timedelta(minutes=5), planted)
    found = rows(
        await search(exabeam, search_body(*window(), limit=10, fields=FIELDS), bearer=bearer)
    )
    [mine] = [row for row in found if row["alertId"] == "canary-1"]
    assert (mine["groupedbyValue"], mine["riskScore"], mine["rules"]) == ("avogel", 0, [])
    with pytest.raises(ValueError, match="exists"):
        tenant.inject("canary-1", NOW, planted)
    with pytest.raises(ValueError, match="AlertDto"):
        tenant.inject("canary-2", NOW, {"password": "x"})


def test_the_filter_grammar() -> None:
    assert parse_filter('groupedbyKey:"User" AND caseId:null') == [
        ("groupedbyKey", "User"),
        ("caseId", None),
    ]
    for wrong in ("", "groupedbyKey", 'a:"x', "riskScore:1 OR riskScore:2"):
        with pytest.raises(SearchError):
            parse_filter(wrong)


async def test_an_alert_and_its_timeline_pages_by_offset() -> None:
    exabeam = service()
    bearer = await token(exabeam)
    headers = {"Authorization": f"Bearer {bearer}"}
    alert = seed_alerts(NOW)[0]
    found = await exabeam.handle(
        "GET", f"/exabeam/threat-center/v1/alerts/{alert.alert_id}", headers, b"", client="c"
    )
    assert found.status == 200
    assert isinstance(found.body, dict)
    assert found.body["alertName"] == "Multiple Anomalies"
    path = f"/exabeam/threat-center/v1/threat-timeline/alerts/{alert.alert_id}"
    pages: list[dict[str, JsonValue]] = []
    offset = 0
    while True:
        page = await exabeam.handle(
            "GET", path, headers, b"", client="c", query={"offset": str(offset), "limit": "3"}
        )
        assert page.status == 200
        assert isinstance(page.body, dict)
        paging = page.body["paging"]
        assert isinstance(paging, dict)
        elements = page.body["threatTimelines"]
        assert isinstance(elements, list)
        pages.extend(e for e in elements if isinstance(e, dict))
        if not paging["next"]:
            break
        offset += 3
    assert [p["type"] for p in pages] == ["ALERT", "DETECTION", "DETECTION", "DETECTION"]
    assert paging["count"] == 4
    missing = await exabeam.handle(
        "GET",
        "/exabeam/threat-center/v1/alerts/00000000-0000-0000-0000-000000000000",
        headers,
        b"",
        client="c",
    )
    assert missing.status == 404
    wrong = await exabeam.handle("GET", path, headers, b"", client="c", query={"limit": "0"})
    assert wrong.status == 400
    other = await exabeam.handle("GET", "/exabeam/nothing", headers, b"", client="c")
    assert other.status == 404


async def test_the_application_health_status_is_daily_up_to_yesterday() -> None:
    exabeam = service()
    bearer = await token(exabeam)
    headers = {"Authorization": f"Bearer {bearer}"}
    answer = await exabeam.handle("GET", HEALTH_PATH, headers, b"", client="c")
    assert answer.status == 200
    assert isinstance(answer.body, list)
    days = {row["date"] for row in answer.body if isinstance(row, dict)}
    assert len(days) == 30
    assert "2026-11-12 00:00:00 UTC" not in days
    wide = {"startDate": "2026-01-01", "endDate": "2026-11-12"}
    assert (
        await exabeam.handle("GET", HEALTH_PATH, headers, b"", client="c", query=wide)
    ).status == 400
    bad = {"startDate": "yesterday"}
    assert (
        await exabeam.handle("GET", HEALTH_PATH, headers, b"", client="c", query=bad)
    ).status == 400
    assert (await exabeam.handle("GET", HEALTH_PATH, {}, b"", client="c")).status == 401


async def test_the_public_apis_take_100_calls_a_minute_per_client_address() -> None:
    ticks = Ticks()
    exabeam = service(ticks)
    bearer = await token(exabeam)
    headers = {"Authorization": f"Bearer {bearer}"}
    for _ in range(100):
        assert (await exabeam.handle("GET", "/exabeam/x", headers, b"", client="a")).status == 404
    limited = await exabeam.handle("GET", "/exabeam/x", headers, b"", client="a")
    assert limited.status == 429
    assert limited.headers["Retry-After"] == "60"
    assert (await exabeam.handle("GET", "/exabeam/x", headers, b"", client="b")).status == 404
    ticks.now += 60
    assert (await exabeam.handle("GET", "/exabeam/x", headers, b"", client="a")).status == 404


async def test_the_authentication_api_takes_50_calls_in_5_minutes() -> None:
    ticks = Ticks()
    exabeam = service(ticks)
    for _ in range(50):
        answer = await exabeam.handle("POST", TOKEN_PATH, JSON, grant(), client="a")
        assert answer.status == 200
    limited = await exabeam.handle("POST", TOKEN_PATH, JSON, grant(), client="a")
    assert (limited.status, limited.headers["Retry-After"]) == (429, "300")
    ticks.now += 300
    assert (await exabeam.handle("POST", TOKEN_PATH, JSON, grant(), client="a")).status == 200


_DOCUMENTATION = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def test_the_alerts_are_fictional() -> None:
    text = json.dumps([a.dto() for a in seed_alerts(NOW)])
    for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert any(ipaddress.ip_address(address) in n for n in _DOCUMENTATION), address
    for domain in re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", text.lower()):
        assert domain.endswith(".example"), domain
    users = {u for a in seed_alerts(NOW) for u in a.users}
    assert users <= set(demo.USERS)
