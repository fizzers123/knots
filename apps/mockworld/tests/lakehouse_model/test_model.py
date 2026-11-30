"""LY-030: the registered statements, the grants, the hunting views, the digest of the new
tables, the principals' dev secrets, and no value in any log line."""

import json
import re
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from structlog.testing import capture_logs

from vibesoar_connectors_mock.databricks import (
    BRONZE_COLUMNS,
    GRANTS,
    REGISTRY,
    STATEMENT_NAMES,
    DatabricksModel,
    build_hunting,
    normalise,
    registered,
    root_hash,
    statement_text,
)
from vibesoar_connectors_mock.remote.admin import TenantDigest
from vibesoar_connectors_mock.remote.wire import (
    DATABRICKS,
    HUNTER,
    LAKEHOUSE_CATALOGS,
    LAKEHOUSE_CREDENTIALS,
    SHIPPER,
    TenantCreated,
    token_ref,
)
from vibesoar_layers import bronze
from vibesoar_layers.conformance.key import REPORT_KEY_REF as LAYERS_REPORT_KEY_REF
from vibesoar_layers.export import EXPORT_FIELDS
from vibesoar_mockworld.cli import main
from vibesoar_mockworld.devsecrets import (
    REPORT_KEY_REF,
    ensure_lakehouse_secrets,
    ensure_report_key,
)
from vibesoar_mockworld.digest import lakehouse_digest, world_digest
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld
from vibesoar_mockworld.world import tenant_tokens

from .conftest import MARKER, START, bearer, rows_at, rows_of, ship

HOUR = START.replace(minute=0) - timedelta(hours=2)
_PARAM = re.compile(r":([a-z][a-z0-9_]*)")


def test_the_bronze_table_is_exactly_the_export_schema() -> None:
    assert BRONZE_COLUMNS == EXPORT_FIELDS
    columns = registered("bronze.read_window", "knots_prod").columns
    assert tuple(c.name for c in columns) == EXPORT_FIELDS


def test_the_registered_statements() -> None:
    """Each statement is exactly one SELECT, without ';', with only named parameters, and
    reads only the tables it declares."""
    assert STATEMENT_NAMES == (
        "bronze.count_all",
        "bronze.count_before",
        "bronze.held",
        "bronze.read_window",
        "bronze.reconcile_hour",
        "hunt.proxy_hits_to_ip",
        "hunt.sign_ins_of_user",
        "silver.entities_daily_count",
        "silver.signals_count",
        "ueba.peer_baseline",
    )
    assert len(REGISTRY) == 7 * len(LAKEHOUSE_CATALOGS) + 3
    for key, statement in REGISTRY.items():
        assert key == normalise(statement.text)
        assert key.startswith("SELECT ")
        assert ";" not in key
        assert key.count("SELECT") == 1
        assert set(_PARAM.findall(key)) == {p.name for p in statement.params}, statement.name
        for table in statement.reads:
            assert f"FROM {table}" in key
        found = set(re.findall(r"\b(?:knots_prod|knots_test|sec_lake)\.[a-z_]+\.[a-z_]+", key))
        assert found == set(statement.reads), statement.name
        if statement.name.startswith(("hunt.", "ueba.")):
            assert statement.catalog == "sec_lake"
            assert all(t.startswith("sec_lake.hunting.") for t in statement.reads)
    assert statement_text("bronze.count_all", "knots_test").endswith("knots_test.bronze.events")


def test_the_reconciliation_hash_is_the_seal_root() -> None:
    rows = rows_at(HOUR, 6)
    pairs = [(str(r.id), r.payload_sha256) for r in rows]
    assert root_hash(pairs) == bronze.root_hash((r.id, r.payload_sha256) for r in rows)
    assert root_hash([]) == bronze.root_hash([])
    assert "'\\n'" in registered("bronze.reconcile_hour", "knots_prod").text


def test_the_grants_are_least_privilege() -> None:
    """Every statement belongs to one role: the shipper (also as LY-033's per-environment
    principals of its catalog) or the hunter."""
    shipper, hunter = GRANTS[SHIPPER.client_id], GRANTS[HUNTER.client_id]
    assert {p for p, _ in shipper} == {"READ VOLUME", "WRITE VOLUME", "SELECT", "CAN USE"}
    assert {s for p, s in shipper if p == "SELECT"} == {
        f"{c}.{t}"
        for c in LAKEHOUSE_CATALOGS
        for t in ("bronze.events", "silver.signals", "silver.entities_daily")
    }
    assert {s for p, s in shipper if "VOLUME" in p} == {
        f"{c}.bronze.landing" for c in LAKEHOUSE_CATALOGS
    }
    assert {s for p, s in hunter if p == "SELECT"} == {
        "sec_lake.hunting.sign_ins",
        "sec_lake.hunting.proxy_hits",
        "sec_lake.hunting.peer_activity",
    }
    assert not any("VOLUME" in p for p, _ in hunter)
    role = {p.client_id: p.credential for p in DATABRICKS.principals}
    for statement in REGISTRY.values():
        readers = {
            role[pid]
            for pid, grants in GRANTS.items()
            if all(("SELECT", t) in grants for t in statement.reads)
        }
        assert len(readers) == 1, statement.name


async def test_the_hunt_templates_return_ids_times_and_counts(lakehouse: LakehouseWorld) -> None:
    window = {
        "since": ("TIMESTAMP", (START - timedelta(days=180)).isoformat()),
        "until": ("TIMESTAMP", START.isoformat()),
    }
    sign_ins = rows_of(
        await lakehouse.execute(
            "hunt.sign_ins_of_user", {"user": ("STRING", "user:jmeier"), **window}, principal=HUNTER
        )
    )
    assert sign_ins
    assert {r[0] for r in sign_ins} == {"user:jmeier"}
    assert all(str(r[1]).startswith(("ip:198.51.100.", "ip:192.0.2.")) for r in sign_ins)
    assert sum(int(str(r[4])) for r in sign_ins) > 180
    hits = rows_of(
        await lakehouse.execute(
            "hunt.proxy_hits_to_ip",
            {"ip": ("STRING", "ip:203.0.113.47"), **window},
            principal=HUNTER,
        )
    )
    assert [(r[1], r[2], r[5]) for r in hits] == [("device:laptop-zh-0412", "user:jmeier", "8")]
    baseline = rows_of(
        await lakehouse.execute(
            "ueba.peer_baseline",
            {
                "peer_group": ("STRING", "group:gg-zh-finance"),
                "since": ("DATE", (START.date() - timedelta(days=90)).isoformat()),
                "until": ("DATE", START.date().isoformat()),
            },
            principal=HUNTER,
        )
    )
    assert [r[:4] for r in baseline] == [
        ["group:gg-zh-finance", "proxy_hits", "3", "270"],
        ["group:gg-zh-finance", "sign_ins", "3", "270"],
    ]
    for row in baseline:
        p50, p90, p99 = (int(str(v)) for v in row[4:])
        assert 0 <= p50 <= p90 <= p99


def test_the_hunting_history_is_deterministic_and_fictional() -> None:
    first, second = build_hunting(date(2026, 11, 3)), build_hunting(date(2026, 11, 3))
    assert first == second
    addresses = {s.ip_id for s in first.sign_ins} | {h.ip_id for h in first.proxy_hits}
    assert all(a.startswith(("ip:198.51.100.", "ip:192.0.2.", "ip:203.0.113.")) for a in addresses)


async def test_the_digest_has_the_new_tables_and_never_a_value(lakehouse: LakehouseWorld) -> None:
    """A read (a statement, a token, a GET) leaves the digest as it was; the fault changes
    exactly one object, and the digest carries no value."""
    empty = await world_digest(lakehouse.world)
    [product] = [p for p in empty.products if p.product == "databricks-lakehouse"]
    assert product.objects == []
    rows = rows_at(HOUR, 3)
    await ship(lakehouse, rows)
    landed = await world_digest(lakehouse.world)
    changed = empty.changed(landed)
    assert [(c.product, c.change, c.object_id.split("/")[0]) for c in changed] == [
        ("databricks-lakehouse", "added", "files")
    ]
    lakehouse.run_ingest()
    loaded = await world_digest(lakehouse.world)
    kinds = sorted((c.change, c.object_id.split("/")[0]) for c in landed.changed(loaded))
    assert kinds == [("added", "bronze_events")] * 3 + [("changed", "files")]
    events = [c for c in landed.changed(loaded) if c.object_id.startswith("bronze_events/")]
    assert all({"device:laptop-zh-0412", "ip:203.0.113.47"} <= c.entity_ids for c in events)
    assert (await lakehouse.execute("bronze.count_all", {})).status_code == 200
    assert loaded.changed(await world_digest(lakehouse.world)) == []
    lakehouse.alter_one_row()
    after = await world_digest(lakehouse.world)
    [altered] = loaded.changed(after)
    assert altered.change == "changed"
    text = json.dumps(after.model_dump(mode="json"))
    for value in (MARKER, "billing.example", "alerts.list", rows[0].payload_sha256):
        assert value not in text
    TenantDigest.model_validate(after.model_dump(mode="json", by_alias=True))


def test_an_empty_lakehouse_has_an_empty_digest() -> None:
    model = DatabricksModel(clock=lambda: START)
    digest = lakehouse_digest(model)
    assert digest.objects == []
    assert digest.product == "databricks-lakehouse"


async def test_the_digest_route_shows_a_tenants_lakehouse(lakehouse: LakehouseWorld) -> None:
    scenario = (await lakehouse.secrets.get("mock-world/scenario-token")).get_secret_value()
    async with lakehouse.client() as http:
        created = (await http.post("/_world/tenants", json={}, headers=bearer(scenario))).json()
        digest = await http.get(
            f"/_world/tenants/{created['tenantId']}/digest", headers=bearer(scenario)
        )
    products = {p["product"] for p in digest.json()["products"]}
    assert "databricks-lakehouse" in products


def test_tenant_tokens_carry_the_lakehouse_principals() -> None:
    tokens = tenant_tokens()
    assert set(tokens) >= LAKEHOUSE_CREDENTIALS
    created = TenantCreated.model_validate(
        {
            "tenantId": "t-000000000000",
            "kind": "test",
            "baseline": "inventory",
            "signals": "off",
            "createdAt": START.isoformat(),
            "tokens": tokens,
        }
    )
    assert set(created.tokens) == set(tokens)


def test_the_principals_secrets_are_added_once_and_never_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, admin = tmp_path / "dev-secrets.json", tmp_path / "admin.json"
    assert main(["dev-secrets", "--file", str(path), "--admin-file", str(admin)]) == 0
    values = json.loads(path.read_text(encoding="utf-8"))
    secrets = {values[token_ref(c)] for c in LAKEHOUSE_CREDENTIALS}
    assert len(secrets) == 2
    assert all(len(s) >= 40 for s in secrets)
    out = capsys.readouterr().out
    assert "lakehouse client secrets added" in out
    assert not any(s in out for s in secrets)
    assert ensure_lakehouse_secrets(path) == []
    assert {json.loads(path.read_text())[token_ref(c)] for c in LAKEHOUSE_CREDENTIALS} == secrets


def test_the_report_key_is_added_once_never_printed_and_never_the_checkpoint_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, admin = tmp_path / "dev-secrets.json", tmp_path / "admin.json"
    path.write_text(json.dumps({"audit/checkpoint-hmac-key": "c" * 64}), encoding="utf-8")
    assert main(["dev-secrets", "--file", str(path), "--admin-file", str(admin)]) == 0
    assert REPORT_KEY_REF == LAYERS_REPORT_KEY_REF
    values = json.loads(path.read_text(encoding="utf-8"))
    key = values[REPORT_KEY_REF]
    assert len(key.encode()) >= 32
    assert key != values["audit/checkpoint-hmac-key"]
    out = capsys.readouterr().out
    assert "report key added" in out
    assert key not in out
    assert ensure_report_key(path) is False
    assert json.loads(path.read_text(encoding="utf-8"))[REPORT_KEY_REF] == key


async def test_no_value_reaches_a_log_line(lakehouse: LakehouseWorld) -> None:
    rows = rows_at(HOUR, 2)
    with capture_logs() as logs:
        await ship(lakehouse, rows)
        lakehouse.run_ingest()
        await lakehouse.execute(
            "bronze.held", {"ids": ("STRING", ",".join(str(r.id) for r in rows))}
        )
        lakehouse.alter_one_row()
        await lakehouse.execute("bronze.count_all", {}, extra={"statement": f"SELECT '{MARKER}'"})
    text = json.dumps(logs, default=str)
    assert logs
    secret = await lakehouse.client_secret(SHIPPER)
    for value in (MARKER, "billing.example", str(rows[0].id), secret, "Volumes", "SELECT"):
        assert value not in text


def test_the_model_clock_drives_the_schedule() -> None:
    now = [datetime(2026, 11, 3, tzinfo=UTC)]
    model = DatabricksModel(clock=lambda: now[0])
    first = model.next_ingest_at
    now[0] += timedelta(seconds=301)
    model.tick()
    assert model.next_ingest_at > first
