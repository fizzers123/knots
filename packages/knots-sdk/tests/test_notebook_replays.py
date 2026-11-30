"""``knots.testing`` for the notebook kinds of ADR 0021 (NB-010): the intake, requests and
Act replays, ``Flow`` for Silver and Gold, sealed items that cannot change, and errors
that carry no value."""

import json
from pathlib import Path

import knots
import pytest
from knots import Json, NotebookRefused, SealedItem
from knots.connector import Refused, Unavailable
from knots.connector.testing import ReplayExhausted, ReplayRefused
from knots.items import FrozenList, FrozenMap, thaw
from knots.notebook import NotebookError
from knots.protocol import TICK_BUDGETS, Op
from knots.testing import (
    ActReplay,
    BronzeReplay,
    Flow,
    RequestsReplay,
    capability_folder,
    sealed_item,
)

MARKER = "ZH-MARKER-4711"
"""A value that must never appear in an error message."""
LIST = {"envelope": {"list": "value", "next": "@odata.nextLink"}}
ALERTS = {
    "effect": "read",
    "method": "GET",
    "path": "/alerts",
    "query": {"since": "{{ cursor.since | iso8601 }}"},
    "response": LIST,
    "paging": {"strategy": "next_link"},
    "record": {
        "id": "/id",
        "kind": {"const": "alert"},
        "occurredAt": "/createdDateTime",
        "entityIds": "/entityIds",
        "payload": {"from": "", "drop": ["/entityIds"]},
    },
}
EVIDENCE = {
    "effect": "read",
    "method": "GET",
    "path": "/alerts/{{ params.alertId | segment }}/evidence",
    "params": {"alertId": {"type": "string", "pattern": "^[a-z0-9-]{1,40}$"}},
    "response": {"envelope": {"list": "value"}, "truncated": "/truncated"},
}
WRITE = {"effect": "write", "method": "POST", "path": "/isolate"}
INTAKE = {
    "kind": "bronze_intake",
    "capability": "detection",
    "source": "defender-xdr",
    "outputs": ["bronze.defender-xdr"],
    "requests": {"alerts": ALERTS, "evidence": EVIDENCE, "isolate": WRITE},
}
REQUESTS = {
    "kind": "bronze_requests",
    "capability": "detection",
    "source": "defender-xdr",
    "outputs": ["bronze.defender-xdr"],
    "queryKinds": ["alerts"],
    "requests": {"alerts": ALERTS, "evidence": EVIDENCE},
}


def alert(number: int, severity: str = "high") -> dict[str, Json]:
    return {
        "id": f"da-{number}",
        "createdDateTime": f"2026-11-06T09:0{number}:00+00:00",
        "severity": severity,
        "entityIds": ["device:laptop-zh-0412"],
        "title": MARKER,
    }


def write(tmp_path: Path, stem: str, knots_meta: object, *sources: str) -> Path:
    cells = [{"cell_type": "code", "source": s, "metadata": {}, "outputs": []} for s in sources]
    path = tmp_path / f"{stem}.ipynb"
    path.write_text(json.dumps({"cells": cells, "metadata": {"knots": knots_meta}, "nbformat": 4}))
    return path


INTAKE_CODE = """import knots

tick = knots.tick()
alerts = knots.fetch("alerts", since=knots.cursor())
for alert in alerts:
    if alert["data"]["severity"] == "high":
        knots.fetch("evidence", alertId=alert["data"]["id"])
newest = max((a.record["occurredAt"] for a in alerts), default=None)
if newest is not None:
    knots.advance(newest)
"""


def test_an_intake_tick_fetches_pages_seals_items_and_proposes_the_cursor(
    tmp_path: Path,
) -> None:
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, INTAKE_CODE))
    replay.answer("alerts", {"value": [alert(1), alert(2, "low")], "@odata.nextLink": "p2"})
    replay.answer("alerts", {"value": [alert(3)]})
    replay.answer("evidence", {"value": [{"sha1": "ab"}]})
    replay.answer("evidence", {"value": []})
    result = replay.tick(since="2026-11-06T09:00:00+00:00")
    assert [c.name for c in result.calls] == ["alerts", "evidence", "evidence"]
    assert result.calls[0].params == {"since": "2026-11-06T09:00:00+00:00"}
    assert result.calls[1].params == {"alertId": "da-1"}
    assert len(result.items) == 4
    first = result.items[0]
    assert isinstance(first, SealedItem)
    assert first.request == "alerts"
    assert len(first.sha256) == 64
    assert first.record == {
        "id": "da-1",
        "kind": "alert",
        "occurredAt": "2026-11-06T09:01:00+00:00",
        "entityIds": ["device:laptop-zh-0412"],
        "payload": {
            "id": "da-1",
            "createdDateTime": "2026-11-06T09:01:00+00:00",
            "severity": "high",
            "title": MARKER,
        },
    }
    assert result.items[3].record is None
    assert result.advanced == "2026-11-06T09:03:00+00:00"


def test_the_first_tick_has_no_cursor_and_sends_no_since(tmp_path: Path) -> None:
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, INTAKE_CODE))
    replay.answer("alerts", {"value": []})
    result = replay.tick()
    assert result.calls[0].params == {}
    assert result.advanced is None
    assert result.items == []


def test_fixtures_answer_by_default(tmp_path: Path) -> None:
    path = write(tmp_path, "bronze-defender-xdr", INTAKE, INTAKE_CODE)
    fixtures = tmp_path / "fixtures" / "defender-xdr"
    fixtures.mkdir(parents=True)
    (fixtures / "alerts.json").write_text(json.dumps({"value": [alert(1, "low")]}))
    result = BronzeReplay.load(path).tick()
    assert [c.name for c in result.calls] == ["alerts"]
    assert result.advanced == "2026-11-06T09:01:00+00:00"


def test_fixtures_of_a_notebook_in_its_kinds_folder_are_at_the_capability_root(
    tmp_path: Path,
) -> None:
    """FT-012: ``<capability>/bronze/bronze-x.ipynb`` reads ``<capability>/fixtures/``."""
    capability = tmp_path / "detection"
    (capability / "bronze").mkdir(parents=True)
    (capability / "capability.yaml").write_text("schemaVersion: 1\n")
    path = write(capability / "bronze", "bronze-defender-xdr", INTAKE, INTAKE_CODE)
    fixtures = capability / "fixtures" / "defender-xdr"
    fixtures.mkdir(parents=True)
    (fixtures / "alerts.json").write_text(json.dumps({"value": [alert(1, "low")]}))
    result = BronzeReplay.load(path).tick()
    assert result.advanced == "2026-11-06T09:01:00+00:00"
    assert capability_folder(path) == capability
    flat_copy = tmp_path / "x.ipynb"
    assert capability_folder(flat_copy) == tmp_path


def test_a_page_with_a_next_link_needs_the_following_page(tmp_path: Path) -> None:
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, INTAKE_CODE))
    replay.answer("alerts", {"value": [], "@odata.nextLink": "p2"})
    with pytest.raises(ReplayExhausted):
        replay.tick()


def test_items_from_fetch_are_read_only(tmp_path: Path) -> None:
    attempts = [
        "item['data'] = {}",
        "item['data']['severity'] = 'low'",
        "del item['id']",
        "item.id = 'x'",
        "item['data']['entityIds'].append('user:x')",
        "item['record']['entityIds'][0] = 'user:x'",
        "items.items = ()",
        "item._data['id'] = 'x'",
        "item.__reduce__()",
    ]
    for attempt in attempts:
        code = (
            "import knots\nitems = knots.fetch('alerts')\nitem = items[0]\n"
            f"try:\n    {attempt.replace(chr(10), chr(10) + '    ')}\n"
            "    raise AssertionError('changed')\n"
            "except (TypeError, AttributeError) as error:\n"
            f"    assert {MARKER!r} not in str(error)\n"
        )
        replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, code))
        replay.answer("alerts", {"value": [{**alert(1), "entityIds": ["device:a"]}]})
        replay.tick()


def test_a_copy_can_be_changed_and_the_item_stays(tmp_path: Path) -> None:
    code = (
        "import knots\nitem = knots.fetch('alerts')[0]\nrow = knots.thaw(item['data'])\n"
        "row['severity'] = 'low'\nassert item['data']['severity'] == 'high'\n"
        "assert row['severity'] == 'low'\n"
    )
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, code))
    replay.answer("alerts", {"value": [alert(1)]}).tick()


def test_a_name_that_is_not_a_literal_is_refused_before_the_run(tmp_path: Path) -> None:
    code = (
        "import knots\nname = 'mach' + 'ines'\n"
        "try:\n    knots.fetch(name)\nexcept Exception:\n    pass\n"
    )
    with pytest.raises(NotebookError, match=r"cell 0: line 4: .*\(request_name_not_literal\)"):
        BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, code))


@pytest.mark.parametrize(
    ("call", "code"),
    [
        ("knots.fetch('isolate')", "write_in_read_mode"),
        ("knots.fetch('evidence', alertId='Not Valid!')", "input_refused"),
        ("knots.fetch('evidence', machine='m1')", "input_refused"),
        ("knots.advance('2026-11-07T00:00:00+00:00')", "cursor_ahead"),
        ("knots.answer([], [])", "not_in_this_kind"),
        ("knots.read(DATASET)", "not_in_this_kind"),
        ("action()", "not_in_this_kind"),
        ("knots.request()", "not_in_this_kind"),
    ],
)
def test_refusals_fail_the_tick_with_a_code(tmp_path: Path, call: str, code: str) -> None:
    source = (
        "import knots\nfrom knots.act import action\nDATASET = 'silver.signals'\n"
        f"try:\n    {call}\nexcept Exception:\n    pass\n"
    )
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, source))
    with pytest.raises(NotebookRefused) as refused:
        replay.tick(since="2026-11-06T09:00:00+00:00")
    assert refused.value.code == code
    assert str(refused.value) == code


def test_an_advance_within_the_sealed_items_passes_and_beyond_them_is_refused(
    tmp_path: Path,
) -> None:
    source = "import knots\nknots.fetch('alerts')\nknots.advance(TO)\n"
    for to, ok in (("2026-11-06T09:01:00+00:00", True), ("2026-11-06T09:01:01+00:00", False)):
        path = write(tmp_path, "bronze-defender-xdr", INTAKE, f"TO = {to!r}\n", source)
        replay = BronzeReplay.load(path).answer("alerts", {"value": [alert(1)]})
        if ok:
            assert replay.tick().advanced == to
        else:
            with pytest.raises(NotebookRefused, match="cursor_ahead"):
                replay.tick()


def test_an_advance_in_an_inventory_tick_is_not_in_this_kind(tmp_path: Path) -> None:
    source = "import knots\nknots.advance('2026-11-06T09:00:00+00:00')\n"
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, source))
    with pytest.raises(NotebookRefused, match="not_in_this_kind"):
        replay.tick(operation="inventory")
    with pytest.raises(ValueError, match="events or inventory"):
        replay.tick(operation="query")


def test_the_fetch_budget_per_tick(tmp_path: Path) -> None:
    budget = TICK_BUDGETS[Op.FETCH]
    source = f"import knots\nfor _ in range({budget + 1}):\n    knots.fetch('alerts')\n"
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, source))
    for _ in range(budget):
        replay.answer("alerts", {"value": []})
    with pytest.raises(NotebookRefused, match="budget_exhausted"):
        replay.tick()


@pytest.mark.parametrize(
    ("code", "error"), [("timeout", Unavailable), ("product_refused", Refused), ("bad", Refused)]
)
def test_a_product_failure_is_the_broker_code(
    tmp_path: Path, code: str, error: type[Exception]
) -> None:
    source = "import knots\nknots.fetch('alerts')\n"
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, source))
    replay.fail("alerts", code)
    with pytest.raises(error) as raised:
        replay.tick()
    assert str(raised.value) in {code, "invalid_response"}


BROKEN: list[Json] = [{"value": "x"}, {"value": [1]}, [1], {"value": [{"id": "x"}]}]


@pytest.mark.parametrize("body", BROKEN)
def test_a_broken_page_or_mapping_fails_the_fetch(tmp_path: Path, body: Json) -> None:
    source = "import knots\nknots.fetch('alerts')\n"
    replay = BronzeReplay.load(write(tmp_path, "bronze-defender-xdr", INTAKE, source))
    replay.answer("alerts", body)
    with pytest.raises(Refused) as raised:
        replay.tick()
    assert raised.value.code in {"envelope_invalid", "record_invalid"}


def test_a_replay_needs_its_kind(tmp_path: Path) -> None:
    with pytest.raises(NotebookError, match="not a bronze_intake notebook"):
        BronzeReplay.load(write(tmp_path, "bronze-defender-xdr-requests", REQUESTS, "x = 1\n"))


REQUESTS_CODE = """import knots

query = knots.request()
alerts = knots.fetch("alerts", since=query.params["since"])
chosen = [a for a in alerts if a["data"]["severity"] == "high"]
knots.answer([{"id": a["data"]["id"]} for a in chosen], chosen, truncated=alerts.truncated)
"""


def test_a_query_is_answered_citing_its_sealed_items(tmp_path: Path) -> None:
    path = write(tmp_path, "bronze-defender-xdr-requests", REQUESTS, REQUESTS_CODE)
    replay = RequestsReplay.load(path)
    replay.answer("alerts", {"value": [alert(1), alert(2, "low")]})
    result = replay.call("alerts", {"since": "2026-11-06T09:00:00+00:00"})
    assert result.records == [{"id": "da-1"}]
    assert result.refs == [result.items[0].id]
    assert result.truncated is False
    with pytest.raises(ValueError, match="not a query kind"):
        replay.call("device")


@pytest.mark.parametrize(
    ("source", "code"),
    [
        ("import knots\nknots.request()\n", "answer_missing"),
        ("import knots\nknots.answer([], [])\nknots.answer([], [])\n", "answer_repeated"),
        (
            "import knots\nknots.answer([], ['00000000-0000-4000-8000-000000000000'])\n",
            "answer_ref_unknown",
        ),
        ("import knots\nknots.answer([{'x': 'y' * 1100000}], [])\n", "answer_too_large"),
        ("import knots\nknots.advance('2026-11-06T09:00:00+00:00')\n", "not_in_this_kind"),
    ],
)
def test_the_answer_rules(tmp_path: Path, source: str, code: str) -> None:
    path = write(tmp_path, "bronze-defender-xdr-requests", REQUESTS, source)
    with pytest.raises(NotebookRefused) as refused:
        RequestsReplay.load(path).call("alerts")
    assert refused.value.code == code


def test_an_answer_cites_at_most_64_items(tmp_path: Path) -> None:
    source = "import knots\nitems = knots.fetch('alerts')\nknots.answer([], items)\n"
    replay = RequestsReplay.load(write(tmp_path, "bronze-defender-xdr-requests", REQUESTS, source))
    replay.answer("alerts", {"value": [{**alert(1), "id": f"da-{n}"} for n in range(65)]})
    with pytest.raises(NotebookRefused, match="too_many_refs"):
        replay.call("alerts")


def test_truncated_is_read_from_the_declared_pointer(tmp_path: Path) -> None:
    source = (
        "import knots\nfound = knots.fetch('evidence', alertId='da-1')\n"
        "knots.answer([], found, truncated=found.truncated)\n"
    )
    replay = RequestsReplay.load(write(tmp_path, "bronze-defender-xdr-requests", REQUESTS, source))
    replay.answer("evidence", {"value": [{"sha1": "ab"}], "truncated": True})
    assert replay.call("alerts").truncated is True


SILVER = {
    "kind": "silver",
    "capability": "detection",
    "source": "defender-xdr",
    "inputs": [{"dataset": "bronze.defender-xdr"}],
    "outputs": ["silver.entity_observations"],
}
GOLD = {
    "kind": "gold",
    "capability": "firewall_policy",
    "inputs": [{"dataset": "silver.firewall_policies", "source": "fortigate"}],
    "outputs": ["gold.firewall_policy.zones"],
}


def test_a_silver_notebook_reads_sealed_bronze_and_emits_checked_records(
    tmp_path: Path,
) -> None:
    source = (
        "import knots\n"
        "for item in knots.read('bronze.defender-xdr'):\n"
        "    for device in item['data']['entityIds']:\n"
        "        knots.emit('silver.entity_observations', {'id': device, 'kind': 'device',"
        " 'displayName': 'LAPTOP-ZH-0412'}, item=item)\n"
    )
    flow = Flow.load(write(tmp_path, "silver-defender-xdr", SILVER, source))
    item = sealed_item(alert(1), request="alerts", source="defender-xdr")
    result = flow.run(inputs={"bronze.defender-xdr": [item, alert(2)]})
    assert (
        result.records("silver.entity_observations")
        == [{"id": "device:laptop-zh-0412", "kind": "device", "displayName": "LAPTOP-ZH-0412"}] * 2
    )
    assert result.written[0].item == item.id


def test_a_broken_record_names_fields_never_values(tmp_path: Path) -> None:
    source = (
        "import knots\nknots.emit('silver.entity_observations',"
        f" {{'id': 'device:x', 'kind': 'device', 'displayName': {MARKER!r},"
        f" 'extra': {MARKER!r}}})\n"
    )
    flow = Flow.load(write(tmp_path, "silver-defender-xdr", SILVER, source))
    result = flow.run()
    assert result.written == []
    [refused] = result.refused
    assert (refused.dataset, refused.fields, refused.item) == (
        "silver.entity_observations",
        ("extra",),
        None,
    )
    assert MARKER not in repr(result.refused)


def test_a_refused_record_skips_its_item_with_reason_contract_and_the_run_goes_on(
    tmp_path: Path,
) -> None:
    source = (
        "import knots\n"
        "for item in knots.read('bronze.defender-xdr'):\n"
        "    ok = knots.emit('silver.entity_observations', {'id': 'device:x', 'kind': 'device',"
        " 'displayName': 'x' * 301}, item=item)\n"
        "    assert ok is False\n"
        "knots.emit('silver.entity_observations', {'id': 'device:y', 'kind': 'device',"
        " 'displayName': 'Y'})\n"
    )
    flow = Flow.load(write(tmp_path, "silver-defender-xdr", SILVER, source))
    item = sealed_item(alert(1), request="alerts", source="defender-xdr")
    result = flow.run(inputs={"bronze.defender-xdr": [item]})
    assert result.rejected == {item.id: "contract"}
    assert result.skipped[0].fields == ("displayName",)
    assert len(result.records("silver.entity_observations")) == 1


def test_a_gold_notebook_reads_a_narrowed_input_in_one_tick(tmp_path: Path) -> None:
    source = (
        "import knots\nassert knots.tick().operation == 'schedule'\n"
        "for policy in knots.read('silver.firewall_policies', source='fortigate'):\n"
        "    knots.emit('gold.firewall_policy.zones', {'sourceId': 'fortigate',"
        " 'zoneId': policy['zone'], 'displayName': 'Office clients',"
        " 'network': '192.0.2.0/24'})\n"
        "try:\n    knots.read('silver.firewall_policies', source='fortinac')\n"
        "except BaseException as error:\n    assert error.code == 'input_undeclared'\n"
    )
    flow = Flow.load(write(tmp_path, "gold", GOLD, source))
    result = flow.run(
        inputs={"silver.firewall_policies@fortigate": [{"zone": "zone:office-clients"}]}
    )
    assert result.records("gold.firewall_policy.zones")[0]["zoneId"] == "zone:office-clients"


def test_read_records_are_frozen(tmp_path: Path) -> None:
    source = (
        "import knots\nrow = knots.read('silver.firewall_policies')[0]\n"
        "assert isinstance(row, knots.FrozenMap)\n"
        "try:\n    row['zone'] = 'x'\nexcept TypeError:\n    pass\n"
        "else:\n    raise AssertionError('changed')\n"
    )
    Flow.load(write(tmp_path, "gold", GOLD, source)).run(
        inputs={"silver.firewall_policies": [{"zone": "zone:a"}]}
    )


ACT = {
    "kind": "act",
    "capability": "detection",
    "source": "defender-endpoint",
    "action": "endpoint.isolate",
    "requests": {
        "machines_by_name": {
            "effect": "read",
            "method": "GET",
            "path": "/machines",
            "params": {"name": "hostname"},
            "response": {"envelope": {"list": "value"}},
        },
        "machine_isolate": {
            "effect": "write",
            "method": "POST",
            "path": "/machines/{{ params.machineId | segment }}/isolate",
            "params": {"machineId": {"type": "string", "pattern": "^[0-9a-f]{8}$"}},
        },
    },
}
ACT_CODE = """from knots.act import action
from knots.connector import Refused

ctx = action()
done = []
for device in ctx.params["deviceIds"]:
    found = ctx.request("machines_by_name", name=ctx.entity_key(device))
    if len(found.items) != 1:
        raise Refused("device_not_unique")
    if not ctx.dry_run:
        ctx.request("machine_isolate", machineId=found.items[0]["id"])
    done.append(device)
ctx.result(targets=done, message="would isolate" if ctx.dry_run else "isolated")
"""
STEM = "act-defender-endpoint-endpoint-isolate"
PARAMS: dict[str, Json] = {"deviceIds": ["device:laptop-zh-0412"]}


def test_an_act_notebook_runs_through_the_replay_broker(tmp_path: Path) -> None:
    path = write(tmp_path, STEM, ACT, ACT_CODE)
    fixtures = tmp_path / "fixtures" / "defender-endpoint"
    fixtures.mkdir(parents=True)
    (fixtures / "machines_by_name.json").write_text(json.dumps({"value": [{"id": "0a1b2c3d"}]}))
    replay = ActReplay.load(path)
    replay.answer("machine_isolate", {"status": "ok"})
    result = replay.run(PARAMS)
    assert result.targets == ["device:laptop-zh-0412"]
    assert [c.name for c in replay.calls] == ["machines_by_name", "machine_isolate"]
    assert repr(replay) == "ActReplay(calls=2)"
    dry = ActReplay.load(path).run(PARAMS, dry_run=True)
    assert dry.message == "would isolate"


def test_an_act_notebook_keeps_the_guardrails(tmp_path: Path) -> None:
    path = write(tmp_path, STEM, ACT, ACT_CODE)
    replay = ActReplay.load(path)
    replay.answer("machines_by_name", {"value": [{"id": "0a1b2c3d"}]})
    with pytest.raises(ReplayRefused, match="testing_dry_run_only"):
        replay.run(PARAMS, testing=True)
    with pytest.raises(ReplayExhausted):
        ActReplay.load(path).run(PARAMS)


@pytest.mark.parametrize(
    "source",
    [
        "import knots\nknots.emit_signal({}, item='x')\n",
        "import knots\nknots.fetch('machines_by_name')\n",
    ],
)
def test_an_act_notebook_has_only_the_action(tmp_path: Path, source: str) -> None:
    replay = ActReplay.load(write(tmp_path, STEM, ACT, source))
    with pytest.raises((ImportError, NotebookRefused)):
        replay.run(PARAMS)


def test_an_act_notebook_imports_only_the_allowed_modules(tmp_path: Path) -> None:
    with pytest.raises(NotebookError, match="import outside the allowed modules"):
        ActReplay.load(write(tmp_path, STEM, ACT, "import os\n"))


def test_an_act_replay_needs_an_act_notebook(tmp_path: Path) -> None:
    with pytest.raises(NotebookError, match="not an act notebook"):
        ActReplay.load(write(tmp_path, "gold", GOLD, "x = 1\n"))


def test_frozen_values_compare_as_json_and_hide_their_values() -> None:
    frozen = FrozenMap({"a": [1, {"b": MARKER}], "c": None})
    assert frozen == {"a": [1, {"b": MARKER}], "c": None}
    assert frozen["a"] == [1, {"b": MARKER}]
    assert isinstance(frozen["a"], FrozenList)
    assert frozen["a"] == [1, {"b": MARKER}]
    plain = thaw(frozen)
    assert isinstance(plain, dict)
    assert plain == {"a": [1, {"b": MARKER}], "c": None}
    assert MARKER not in repr(frozen) + repr(frozen["a"])
    item = sealed_item({"x": MARKER}, request="alerts")
    assert repr(item) == f"SealedItem(id={item.id})"
    assert knots.emit is not None
    with pytest.raises(TypeError):
        hash(frozen)


def test_an_oversize_record_skips_its_item_with_its_size_and_the_run_goes_on(
    tmp_path: Path,
) -> None:
    """NB-036: a record over MAX_RECORD_BYTES (an item near the Bronze cap, wrapped) never
    fails the run: its item is skipped as ``oversize`` with the size, never the content."""
    source = (
        "import knots\n"
        "for item in knots.read('bronze.defender-xdr'):\n"
        "    big = item['data']['blob']\n"
        "    ok = knots.emit('silver.entity_observations', {'id': 'device:x', 'kind': 'device',"
        " 'displayName': 'X', 'attributes': {'blob': big}}, item=item)\n"
        "    assert ok is False\n"
        "knots.emit('silver.entity_observations', {'id': 'device:y', 'kind': 'device',"
        " 'displayName': 'Y'})\n"
    )
    flow = Flow.load(write(tmp_path, "silver-defender-xdr", SILVER, source))
    blob = MARKER + "x" * (64 * 1024 - 40)
    item = sealed_item({"blob": blob}, request="alerts", source="defender-xdr")
    result = flow.run(inputs={"bronze.defender-xdr": [item]})
    assert result.rejected == {item.id: "oversize"}
    [skipped] = result.skipped
    assert skipped.fields[0] == "(record)"
    assert skipped.fields[1].startswith("bytes=")
    assert int(skipped.fields[1].removeprefix("bytes=")) > 64 * 1024
    [refused] = result.refused
    assert (refused.reason, refused.item) == ("oversize", item.id)
    assert MARKER not in repr(result.refused) + repr(result.skipped)
    assert len(result.records("silver.entity_observations")) == 1
