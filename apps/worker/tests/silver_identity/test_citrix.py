"""NB-032: ``silver-citrix`` on the demo world equals today's reads and the sessions answer.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.vdi_sessions``: every session event whose payload the contract's
  ``SessionRecord`` accepts. The demo world publishes no session events, so the test adds
  today's ``sessions`` query answers as events (the shape the Gold sessions are made of),
  a logged-off session and malformed ones; the others are rejected.

Synthetic items only (fictional).
"""

import re
from pathlib import Path
from typing import Final

from knots.normalise import device_ref, ip_ref
from pydantic import JsonValue, ValidationError

from vibesoar_contracts.silver import SessionRecord

from .support import Extra, Silver, Today, assert_generic, assert_storable, read_today, run_silver

SOURCE: Final = "citrix"
Json = dict[str, JsonValue]
LOGIN_RE: Final = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
"""A KNOTS login (``vibesoar_contracts.ids.UserId``)."""
STATES: Final = {"Active": "active", "Disconnected": "disconnected", "LoggedOff": "ended"}


def _session(key: str, login: str, client: str, client_ip: str, start: str) -> Json:
    """A session as the ``sessions`` query kind answers it (the mock's shape)."""
    return {
        "sessionKey": key,
        "userName": f"PRIVATBANK\\{login}",
        "machineName": "PRIVATBANK\\CTX-ZH-VDA-07",
        "deliveryGroup": "DG-ZH-Office",
        "clientName": client,
        "clientAddress": client_ip,
        "applicationsInUse": ["Core Banking Workspace", "Microsoft Outlook"],
        "startTime": start,
        "protocol": "HDX",
        "sessionState": "Active",
        "endTime": None,
    }


DEMO: Final = (
    _session(
        "e1c4a7f2-5b8d-4e3a-9f60-2d7c1b4e8a95",
        "jmeier",
        "LAPTOP-ZH-0412",
        "192.0.2.45",
        "2026-10-27T07:02:11Z",
    ),
    _session(
        "f2d5b8a3-6c9e-4f4b-8a71-3e8d2c5f9b06",
        "msteiner",
        "LAPTOP-ZH-0388",
        "192.0.2.61",
        "2026-10-27T06:48:40Z",
    ),
)
SYNTHETIC: Final = _session(
    "nb032-0000-0001", "rkeller", "LAPTOP-ZH-0501", "192.0.2.70", "2026-10-28T06:00:00Z"
)


def _event(event_id: str, payload: Json) -> Json:
    return {
        **payload,
        "@knots.event": {
            "id": event_id,
            "kind": "session",
            "occurredAt": "2026-10-28T08:00:00Z",
            "entityIds": [],
        },
    }


SESSIONS: Final = Extra(
    "/Sessions/events",
    "Items",
    after=(
        _event("ctx-nb032-jmeier", DEMO[0]),
        _event("ctx-nb032-msteiner", DEMO[1]),
        _event(
            "ctx-nb032-ended",
            {
                **SYNTHETIC,
                "sessionState": "LoggedOff",
                "endTime": "2026-10-28T07:00:00Z",
                "userName": "rkeller@privatbank.example",
            },
        ),
        _event("ctx-nb032-open-end", {**SYNTHETIC, "sessionState": "LoggedOff"}),
        _event("ctx-nb032-state", {**SYNTHETIC, "sessionState": "Reconnecting"}),
        _event("ctx-nb032-user", {**SYNTHETIC, "userName": "PRIVATBANK\\Not Valid"}),
        _event("ctx-nb032-start", {**SYNTHETIC, "startTime": None}),
    ),
)


def project(payload: Json) -> SessionRecord | None:
    """The contract's record of one session, or ``None`` when it refuses it."""
    user = payload.get("userName")
    login = str(user).rpartition("\\")[2].partition("@")[0].strip().lower()
    machine, client = payload.get("machineName"), payload.get("clientName")
    address = payload.get("clientAddress")
    state = payload.get("sessionState")
    try:
        return SessionRecord.model_validate(
            {
                "sourceId": SOURCE,
                "sessionId": payload.get("sessionKey"),
                "userId": f"user:{login}" if LOGIN_RE.match(login) else None,
                "hostId": device_ref(str(machine).rpartition("\\")[2]) if machine else None,
                "clientDeviceId": device_ref(str(client)) if client else None,
                "clientIpId": ip_ref(str(address)) if address else None,
                "applications": payload.get("applicationsInUse"),
                "state": STATES.get(str(state)),
                "protocol": payload.get("protocol"),
                "startedAt": payload.get("startTime"),
                "endedAt": payload.get("endTime"),
            }
        )
    except ValidationError:
        return None


def expected(today: Today) -> tuple[list[SessionRecord], set[str]]:
    records: list[SessionRecord] = []
    rejected: set[str] = set()
    for event in today.events:
        found = project(event.payload)
        if found is None:
            rejected.add(event.id)
        else:
            records.append(found)
    return records, rejected


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    queries: dict[str, tuple[str, Json]] = {"all": ("sessions", {})}
    today = await read_today(SOURCE, tmp_path, [SESSIONS], queries)
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.events) == 7
    assert len(today.inventory) == 2
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_the_demo_payloads_are_todays_sessions_answer(tmp_path: Path) -> None:
    today, _ = await _run(tmp_path)
    assert today.queries["all"].items == list(DEMO)


async def test_sessions_are_the_session_events_the_contract_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    records, rejected = expected(today)
    found = [SessionRecord.model_validate(r) for r in silver.records("vdi_sessions")]
    assert found == records
    jmeier, msteiner, ended = records
    assert (jmeier.user_id, jmeier.host_id, jmeier.client_device_id, jmeier.client_ip_id) == (
        "user:jmeier",
        "device:ctx-zh-vda-07",
        "device:laptop-zh-0412",
        "ip:192.0.2.45",
    )
    assert (msteiner.state, msteiner.ended_at) == ("active", None)
    assert (ended.user_id, ended.state) == ("user:rkeller", "ended")
    assert rejected == {
        "ctx-nb032-open-end",
        "ctx-nb032-state",
        "ctx-nb032-user",
        "ctx-nb032-start",
    }
    assert set(silver.result.rejected) == {silver.by_event[e] for e in rejected}
    assert silver.items_of("vdi_sessions") == [
        silver.by_event[e] for e in ("ctx-nb032-jmeier", "ctx-nb032-msteiner", "ctx-nb032-ended")
    ]
