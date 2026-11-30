"""NB-032: ``silver-active-directory`` on the demo world equals today's reads and parsers.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``); the shares in it are what the
  access section's ``_shares`` reads, run on the same world;
- ``silver.directory_accounts``: the users UEBA's directory reader accepts
  (``ueba.payloads.AdUser``, item by item), with the access section's account fields as
  they pass through; the users it refuses are rejected.

Malformed items are added to the world's pages (synthetic, fictional), so both sides read
the same bytes.
"""

from pathlib import Path
from typing import Final

from pydantic import AwareDatetime, JsonValue, TypeAdapter, ValidationError

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.silver import AccountKind, AccountRecord
from vibesoar_worker.enrichment.sections import _shares
from vibesoar_worker.ueba.payloads import AdUser

from .support import (
    Extra,
    Silver,
    Today,
    assert_generic,
    assert_storable,
    consume,
    read_today,
    run_silver,
)

SOURCE: Final = "active-directory"
Json = dict[str, JsonValue]
MOMENT: Final = TypeAdapter(AwareDatetime)


def _entry(entity_id: str, kind: str, name: str, attributes: Json) -> Json:
    return {
        **attributes,
        "@knots.entity": {"entityId": entity_id, "kind": kind, "displayName": name},
    }


def _user(login: str, **fields: JsonValue) -> Json:
    attributes: Json = {
        "sAMAccountName": login,
        "userPrincipalName": f"{login}@privatbank.example",
        "displayName": "NB-032 synthetic user",
        "department": "IT Workplace Services",
        "office": "Zurich",
        **fields,
    }
    return _entry(f"user:{login.lower()}", "user", "NB-032 synthetic user", attributes)


ENTRIES: Final = Extra(
    "/entries",
    "entries",
    after=(
        _user("nb032ok", title="x" * 201, enabled="yes", pwdLastSet="not a time"),
        _user("nb032plain", mustChangePasswordAtNextLogon=1, pwdLastSet=5),
        _user("nb032longupn", userPrincipalName="u" * 400 + "@privatbank.example"),
        _user("NB032-Upper"),
        _user("nb032dept", department="d" * 201),
        _entry(
            "user:nb032nameless", "user", "NB-032 nameless", {"sAMAccountName": "nb032nameless"}
        ),
        _entry(
            "share:nb032-share",
            "share",
            "\\\\FS-ZH01\\NB032$",
            {"acl": [{"group": "GG-ZH-Finance", "rights": "Read"}], "dataOwnerId": "rhuber"},
        ),
    ),
)
CHANGES: Final = Extra(
    "/changes",
    "entries",
    after=(
        {
            "attribute": "department",
            "@knots.event": {
                "id": "ad-nb032-change",
                "kind": "user_changed",
                "occurredAt": "2026-10-28T08:50:00Z",
                "entityIds": ["user:jmeier"],
            },
        },
    ),
)


def _text(value: JsonValue, limit: int) -> str | None:
    return value if isinstance(value, str) and len(value) <= limit else None


def _flag(value: JsonValue) -> bool | None:
    return value if isinstance(value, bool) else None


def _moment(value: JsonValue) -> AwareDatetime | None:
    if not isinstance(value, str):
        return None
    try:
        return MOMENT.validate_python(value)
    except ValidationError:
        return None


def expected_accounts(today: Today) -> tuple[list[AccountRecord], set[str]]:
    """The users UEBA's reader accepts, as accounts, and the entity ids of the others."""
    accounts: list[AccountRecord] = []
    rejected: set[str] = set()
    for item in today.inventory:
        if item.kind.value != "user":
            continue
        try:
            user = AdUser.model_validate(item.attributes)
        except ValidationError:
            rejected.add(item.entity_id)
            continue
        a = item.attributes
        accounts.append(
            AccountRecord(
                source_id=SOURCE,
                user_id=f"user:{user.sam_account_name}",
                login=user.sam_account_name,
                account_kind=AccountKind.DIRECTORY,
                display_name=user.display_name,
                user_principal_name=user.user_principal_name,
                department=user.department,
                office=user.office,
                title=_text(a.get("title"), 200),
                enabled=_flag(a.get("enabled")),
                password_last_set_at=_moment(a.get("pwdLastSet")),
                must_change_password=_flag(a.get("mustChangePasswordAtNextLogon")),
            )
        )
    return accounts, rejected


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    today = await read_today(SOURCE, tmp_path, [ENTRIES, CHANGES])
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.events) == 1
    assert len(today.inventory) == 19
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_the_shares_are_what_the_access_section_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)

    async def shares(registry: ConnectorRegistry) -> list[dict[str, JsonValue]]:
        return await _shares(registry.runner(SOURCE))

    found = [
        {"resourceId": r["entityId"], "name": r["displayName"], **_attributes(r)}
        for r in silver.records("inventory")
        if r["kind"] == "share"
    ]
    assert found == await consume(today, shares)
    assert [s["resourceId"] for s in found] == ["share:fs-zh01-finance", "share:nb032-share"]


def _attributes(record: Json) -> Json:
    attributes = record["attributes"]
    assert isinstance(attributes, dict)
    return attributes


async def test_accounts_are_the_users_uebas_reader_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    accounts, rejected = expected_accounts(today)
    found = [AccountRecord.model_validate(r) for r in silver.records("directory_accounts")]
    assert found == accounts
    assert [a.login for a in accounts] == [
        "jmeier",
        "rkeller",
        "avogel",
        "msteiner",
        "rhuber",
        "nb032ok",
        "nb032plain",
        "nb032longupn",
    ]
    jmeier, *_, ok, plain, long = accounts
    assert long.user_principal_name == "u" * 400 + "@privatbank.example"
    assert (jmeier.title, jmeier.enabled) == ("Accountant", True)
    assert jmeier.must_change_password is False
    assert (ok.title, ok.enabled, ok.password_last_set_at) == (None, None, None)
    assert (plain.must_change_password, plain.password_last_set_at) == (None, None)
    assert rejected == {"user:nb032-upper", "user:nb032dept", "user:nb032nameless"}
    assert set(silver.result.rejected) == silver.of_entities(sorted(rejected))
    assert silver.items_of("directory_accounts") == [
        silver.by_entity[a.user_id][0] for a in accounts
    ]
    assert silver.result.ignored == []
