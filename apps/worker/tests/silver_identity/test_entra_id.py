"""NB-032: ``silver-entra-id`` on the demo world equals today's reads and parsers.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.cloud_sign_ins``: the sign-ins UEBA's reader accepts (``ueba.payloads.
  EntraSignIn``), on the user the record mapping found, with the identity section's address
  and risk as they pass through; the sign-ins it refuses are rejected;
- ``silver.cloud_accounts``: the users UEBA's account match accepts (``ueba.payloads.
  EntraUser``), with the identity section's state and risk; the others rejected.

Malformed items are added to the world's pages (synthetic, fictional), so both sides read
the same bytes.
"""

import re
from pathlib import Path
from typing import Final

from knots.normalise import ip_ref
from pydantic import JsonValue, ValidationError

from vibesoar_contracts.silver import AccountKind, AccountRecord, RiskLevel, SignInRecord
from vibesoar_worker.detection.normalize import known_entities
from vibesoar_worker.ueba.payloads import EntraSignIn, EntraUser

from .support import Extra, Silver, Today, assert_generic, assert_storable, read_today, run_silver

SOURCE: Final = "entra-id"
Json = dict[str, JsonValue]
LEVELS: Final = {level.value for level in RiskLevel}
LOGIN_RE: Final = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
"""A KNOTS login (``vibesoar_contracts.ids.UserId``)."""


def _sign_in(event_id: str, user: str, refs: list[JsonValue], **fields: JsonValue) -> Json:
    return {
        "id": event_id,
        "createdDateTime": "2026-10-28T08:30:00Z",
        "userPrincipalName": f"{user}@privatbank.example",
        "appDisplayName": "Office 365 Exchange Online",
        "ipAddress": "192.0.2.45",
        "location": {"city": "Zurich"},
        "status": {"errorCode": 0},
        "riskLevelDuringSignIn": "none",
        **fields,
        "@knots.event": {
            "id": event_id,
            "kind": "sign_in",
            "occurredAt": "2026-10-28T08:30:00Z",
            "entityIds": refs,
        },
    }


def _user(login: str, **fields: JsonValue) -> Json:
    return {
        "id": "0d99c3f1-6a2e-4b7d-9e15-3c8a00000099",
        "userPrincipalName": f"{login}@privatbank.example",
        "displayName": "NB-032 synthetic user",
        "accountEnabled": True,
        "riskLevel": "low",
        "riskState": "remediated",
        **fields,
        "@knots.entity": {
            "entityId": f"user:{login}",
            "kind": "user",
            "displayName": "NB-032 synthetic user",
        },
    }


SIGN_INS: Final = Extra(
    "/auditLogs/signIns",
    "value",
    after=(
        _sign_in("entra-nb032-ok", "rkeller", ["user:rkeller", "ip:192.0.2.45"]),
        _sign_in(
            "entra-nb032-hidden",
            "msteiner",
            ["user:MSteiner"],
            riskLevelDuringSignIn="hidden",
            ipAddress="not an address",
            location={},
            status={"errorCode": 50126},
        ),
        _sign_in("entra-nb032-status", "rkeller", ["user:rkeller"], status={"code": 0}),
        _sign_in(
            "entra-nb032-time", "rkeller", ["user:rkeller"], createdDateTime="2026-10-28T08:30:00"
        ),
        _sign_in("entra-nb032-city", "rkeller", ["user:rkeller"], location={"city": "c" * 201}),
        _sign_in("entra-nb032-far", "avogel", ["user:avogel"], location={"city": "c" * 150}),
    ),
)
USERS: Final = Extra(
    "/users",
    "value",
    after=(
        _user("nb032ok", riskLevel="hidden", riskState="s" * 51, accountEnabled="true"),
        _user("nb032noupn", userPrincipalName=""),
        _user("nb032plain", department=7),
        {
            **_user("guest", userPrincipalName="guest_partner.example#EXT#@privatbank.example"),
            "@knots.entity": {
                "entityId": "user:guest@partner.example",
                "kind": "user",
                "displayName": "NB-032 guest",
            },
        },
    ),
)


def _text(value: JsonValue, limit: int) -> str | None:
    return value if isinstance(value, str) and len(value) <= limit else None


def _risk(value: JsonValue) -> RiskLevel | None:
    return RiskLevel(value) if isinstance(value, str) and value in LEVELS else None


def _ip(value: JsonValue) -> str | None:
    return ip_ref(_text(value, 64))


def expected_sign_ins(today: Today) -> tuple[list[SignInRecord], set[str]]:
    """The sign-ins UEBA's reader accepts, and the ids of the others."""
    found: list[SignInRecord] = []
    rejected: set[str] = set()
    for event in today.events:
        try:
            sign_in = EntraSignIn.model_validate(event.payload)
        except ValidationError:
            rejected.add(event.id)
            continue
        [user, *_] = [e for e in known_entities(event.entity_ids) if e.startswith("user:")]
        found.append(
            SignInRecord(
                source_id=SOURCE,
                sign_in_id=event.id,
                user_id=user,
                user_principal_name=sign_in.user_principal_name,
                at=sign_in.created_date_time,
                success=sign_in.status.error_code == 0,
                city=sign_in.location.city,
                ip_id=_ip(event.payload.get("ipAddress")),
                risk_level=_risk(event.payload.get("riskLevelDuringSignIn")),
            )
        )
    return found, rejected


def expected_accounts(today: Today) -> tuple[list[AccountRecord], set[str]]:
    """The users UEBA's account match accepts, as accounts, and the entity ids of the
    others."""
    accounts: list[AccountRecord] = []
    rejected: set[str] = set()
    for item in today.inventory:
        if item.kind.value != "user":
            continue
        try:
            user = EntraUser.model_validate(item.attributes)
        except ValidationError:
            rejected.add(item.entity_id)
            continue
        a = item.attributes
        enabled = a.get("accountEnabled")
        key = item.entity_id.partition(":")[2]
        accounts.append(
            AccountRecord(
                source_id=SOURCE,
                user_id=item.entity_id,
                login=key if LOGIN_RE.match(key) else None,
                account_kind=AccountKind.CLOUD,
                display_name=item.display_name,
                user_principal_name=user.user_principal_name,
                department=_text(a.get("department"), 200),
                enabled=enabled if isinstance(enabled, bool) else None,
                risk_level=_risk(a.get("riskLevel")),
                risk_state=_text(a.get("riskState"), 50),
            )
        )
    return accounts, rejected


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    today = await read_today(SOURCE, tmp_path, [SIGN_INS, USERS])
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.events) == 7
    assert len(today.inventory) == 11
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_sign_ins_are_what_uebas_reader_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    sign_ins, rejected = expected_sign_ins(today)
    found = [SignInRecord.model_validate(r) for r in silver.records("cloud_sign_ins")]
    assert found == sign_ins
    assert [(s.sign_in_id, s.user_id, s.success, s.risk_level) for s in sign_ins] == [
        ("entra-signin-00001", "user:jmeier", False, RiskLevel.HIGH),
        ("entra-nb032-ok", "user:rkeller", True, RiskLevel.NONE),
        ("entra-nb032-hidden", "user:msteiner", False, None),
        ("entra-nb032-far", "user:avogel", True, RiskLevel.NONE),
    ]
    assert sign_ins[-1].city == "c" * 150
    assert sign_ins[0].user_principal_name == "jmeier@privatbank.example"
    assert (sign_ins[1].city, sign_ins[1].ip_id) == ("Zurich", "ip:192.0.2.45")
    assert (sign_ins[2].city, sign_ins[2].ip_id) == (None, None)
    assert rejected == {"entra-nb032-status", "entra-nb032-time", "entra-nb032-city"}
    sign_in_rejects = {silver.by_event[e] for e in rejected}
    assert silver.rejected_items() >= sign_in_rejects
    assert silver.items_of("cloud_sign_ins") == [silver.by_event[s.sign_in_id] for s in sign_ins]


async def test_accounts_are_the_users_uebas_match_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    accounts, rejected = expected_accounts(today)
    found = [AccountRecord.model_validate(r) for r in silver.records("cloud_accounts")]
    assert found == accounts
    assert [a.login for a in accounts] == [
        "jmeier",
        "rkeller",
        "avogel",
        "msteiner",
        "rhuber",
        "nb032ok",
        "nb032plain",
        None,
    ]
    assert accounts[-1].user_id == "user:guest@partner.example"
    assert (accounts[0].risk_level, accounts[0].risk_state) == (RiskLevel.HIGH, "atRisk")
    ok, plain = accounts[-3:-1]
    assert (ok.risk_level, ok.risk_state, ok.enabled) == (None, None, None)
    assert (plain.department, plain.risk_level) == (None, RiskLevel.LOW)
    assert rejected == {"user:nb032noupn"}
    sign_in_rejects = {silver.by_event[e] for e in expected_sign_ins(today)[1]}
    assert set(silver.result.rejected) == silver.of_entities(sorted(rejected)) | sign_in_rejects
    assert silver.result.ignored == []
