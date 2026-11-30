"""LY-030: the modelled ingest job on the world clock, reconciliation against KNOTS' seal,
and the fault switch (delay, drop a file, alter exactly one row) that LY-031's
reconciliation must catch, through the shared fixture."""

import gzip
from datetime import timedelta
from pathlib import Path

import pytest

from vibesoar_layers.backend import BronzeRow
from vibesoar_layers.bronze import hour_of, root_hash, sha256_hex
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world
from vibesoar_mockworld.settings import MockWorldSettings

from .conftest import START, admin_token, bearer, ndjson_gz, put, rows_at, rows_of, ship

HOUR = START.replace(minute=0) - timedelta(hours=2)


async def _reconcile(lakehouse: LakehouseWorld, hour_rows: list[BronzeRow]) -> tuple[int, str]:
    first = hour_rows[0]
    answer = await lakehouse.execute(
        "bronze.reconcile_hour",
        {
            "source_id": ("STRING", first.source_id),
            "seal_hour": ("TIMESTAMP", hour_of(first.received_at).isoformat()),
        },
    )
    [[count, root]] = rows_of(answer)
    assert count is not None
    assert root is not None
    return int(count), root


def _seal(rows: list[BronzeRow]) -> tuple[int, str]:
    """What KNOTS' seal of the hour holds (``vibesoar_layers.seals``): canary rows left out."""
    sealed = [r for r in rows if not r.testing]
    return len(sealed), root_hash((r.id, r.payload_sha256) for r in sealed)


async def test_the_ingest_job_runs_on_the_world_clock(lakehouse: LakehouseWorld) -> None:
    """A shipped file lands without loading; once the 5-minute schedule is due, the next
    statement runs the job."""
    rows = rows_at(HOUR, 3)
    await ship(lakehouse, rows)
    nothing_loaded = (0, root_hash([]))
    assert await _reconcile(lakehouse, rows) == nothing_loaded
    assert [f.state for f in lakehouse.files()] == ["waiting"]
    lakehouse.clock.advance(299)
    assert (await _reconcile(lakehouse, rows))[0] == 0
    lakehouse.clock.advance(2)
    assert await _reconcile(lakehouse, rows) == _seal(rows)
    [landed] = lakehouse.files()
    assert (landed.state, landed.rows) == ("loaded", 3)
    [shipment] = lakehouse.model.shipments("knots_prod")
    assert (shipment.rows, shipment.state) == (3, "loaded")


async def test_reconciliation_and_replay_read_back_what_was_shipped(
    lakehouse: LakehouseWorld,
) -> None:
    rows = [*rows_at(HOUR, 4), *rows_at(HOUR + timedelta(minutes=30), 1, testing=True)]
    await ship(lakehouse, rows)
    report = lakehouse.run_ingest()
    assert (report.files_loaded, report.rows_loaded) == (1, 5)
    assert await _reconcile(lakehouse, rows) == _seal(rows)
    window = {
        "source_id": ("STRING", "defender-xdr"),
        "window_start": ("TIMESTAMP", HOUR.isoformat()),
        "window_end": ("TIMESTAMP", (HOUR + timedelta(hours=1)).isoformat()),
        "include_testing": ("BOOLEAN", "false"),
        "after_received_at": ("TIMESTAMP", HOUR.isoformat()),
        "after_id": ("STRING", ""),
        "row_limit": ("INT", "2"),
    }
    first = rows_of(await lakehouse.execute("bronze.read_window", window))
    last = first[-1]
    window["after_received_at"] = ("TIMESTAMP", str(last[6]))
    window["after_id"] = ("STRING", str(last[0]))
    rest = rows_of(await lakehouse.execute("bronze.read_window", window))
    read = first + rest
    sealed = sorted((r for r in rows if not r.testing), key=lambda r: (r.received_at, str(r.id)))
    assert [r[0] for r in read] == [str(r.id) for r in sealed]
    assert [r[10] for r in read] == [r.payload_sha256 for r in sealed]
    assert all(r[12] == "false" for r in read)
    window.update(
        include_testing=("BOOLEAN", "true"),
        after_received_at=("TIMESTAMP", HOUR.isoformat()),
        after_id=("STRING", ""),
        row_limit=("INT", "10"),
    )
    assert len(rows_of(await lakehouse.execute("bronze.read_window", window))) == 5
    held = lakehouse.held(str(r.id) for r in rows)
    assert {h.copies for h in held.values()} == {1}
    assert sum(h.testing for h in held.values()) == 1


async def test_ingest_is_idempotent_by_file_and_a_second_file_is_a_second_copy(
    lakehouse: LakehouseWorld,
) -> None:
    """An overwritten file is not loaded again (COPY INTO's load history); a second file
    is a second copy, and the reconciliation sees the duplicate."""
    rows = rows_at(HOUR, 2)
    path = await ship(lakehouse, rows)
    lakehouse.run_ingest()
    assert (await put(lakehouse, path, ndjson_gz(rows), overwrite=True)).status_code == 204
    assert lakehouse.run_ingest().rows_loaded == 0
    await ship(lakehouse, rows, name="again.ndjson.gz")
    lakehouse.run_ingest()
    held = await lakehouse.execute(
        "bronze.held", {"ids": ("STRING", ",".join(str(r.id) for r in rows))}
    )
    assert [r[3] for r in rows_of(held)] == ["2", "2"]
    count_with_the_duplicate, _ = await _reconcile(lakehouse, rows)
    assert count_with_the_duplicate == 4


async def test_a_file_off_the_export_schema_fails_as_a_whole(lakehouse: LakehouseWorld) -> None:
    rows = rows_at(HOUR, 2)
    good = ndjson_gz(rows).decode("latin-1")
    extra = gzip.compress(
        gzip.decompress(good.encode("latin-1")).replace(
            b'"testing"', b'"transport_id":"t","testing"', 1
        )
    )
    day = f"/Volumes/knots_prod/bronze/landing/defender-xdr/{HOUR.date()}"
    for name, data in (
        ("extra.ndjson.gz", extra),
        ("plain.ndjson.gz", gzip.decompress(ndjson_gz(rows))),
    ):
        assert (await put(lakehouse, f"{day}/{name}", data)).status_code == 204
    assert (await put(lakehouse, f"{day}/notes.txt", b"x")).status_code == 204
    report = lakehouse.run_ingest()
    assert (report.files_failed, report.files_skipped, report.rows_loaded) == (2, 1, 0)
    codes = {f.path[-1]: f.code for f in lakehouse.files()}
    assert codes == {
        "extra.ndjson.gz": "schema_mismatch",
        "plain.ndjson.gz": "not_gzip",
        "notes.txt": "unexpected_path",
    }
    assert lakehouse.events() == ()


async def test_a_file_that_inflates_beyond_the_cap_fails(tmp_path: Path) -> None:
    settings = MockWorldSettings(lakehouse_max_file_bytes=4096)
    lakehouse = lakehouse_world(tmp_path, start=START, settings=settings)
    sixty_four_times_the_cap = b"\n" * (256 * 1024)
    bomb = gzip.compress(sixty_four_times_the_cap)
    assert len(bomb) < 4096
    path = f"/Volumes/knots_prod/bronze/landing/defender-xdr/{HOUR.date()}/bomb.ndjson.gz"
    assert (await put(lakehouse, path, bomb)).status_code == 204
    assert lakehouse.run_ingest().files_failed == 1
    assert [f.code for f in lakehouse.files()] == ["not_gzip"]


async def test_silver_files_load_and_gold_columns_are_refused(lakehouse: LakehouseWorld) -> None:
    base = f"/Volumes/knots_test/bronze/landing/_silver/signals/{HOUR.date()}"
    ok = gzip.compress(b'{"id":"sig-1","entity_ids":["user:jmeier"],"kind":"alert"}\n')
    gold = gzip.compress(b'{"id":"sig-2","ticket_id":"SEC-INC-48213"}\n')
    assert (await put(lakehouse, f"{base}/a.ndjson.gz", ok)).status_code == 204
    assert (await put(lakehouse, f"{base}/b.ndjson.gz", gold)).status_code == 204
    report = lakehouse.run_ingest()
    assert (report.files_loaded, report.files_failed) == (1, 1)
    answer = await lakehouse.execute("silver.signals_count", {}, catalog="knots_test")
    assert rows_of(answer) == [["1"]]


async def test_alter_one_row_alters_exactly_one_row_and_reconciliation_catches_it(
    lakehouse: LakehouseWorld,
) -> None:
    """The altered row itself re-hashes clean: only the seal shows it, and the other hour
    is untouched."""
    rows = rows_at(HOUR, 4)
    other_hour = rows_at(HOUR + timedelta(hours=1), 2)
    await ship(lakehouse, rows)
    await ship(lakehouse, other_hour)
    lakehouse.run_ingest()
    assert await _reconcile(lakehouse, rows) == _seal(rows)
    before = lakehouse.events()

    altered = lakehouse.alter_one_row()

    after = lakehouse.events()
    assert sum(1 for a, b in zip(before, after, strict=True) if a != b) == 1
    assert altered.seal_hour == HOUR
    assert altered.source_id == "defender-xdr"
    assert altered.sha256_before != altered.sha256_after
    [changed] = [r for r in after if r.id == altered.row_id]
    assert changed.payload is not None
    assert sha256_hex(changed.payload.encode("utf-8")) == changed.payload_sha256
    count, root = await _reconcile(lakehouse, rows)
    seal_count, seal_root = _seal(rows)
    assert count == seal_count
    assert root != seal_root
    assert await _reconcile(lakehouse, other_hour) == _seal(other_hour)


async def test_alter_one_row_targets_a_row_or_waits_for_one(lakehouse: LakehouseWorld) -> None:
    with pytest.raises(LookupError):
        lakehouse.alter_one_row()
    outcome = lakehouse.model.set_fault("alter_row")
    assert outcome.pending
    rows = rows_at(HOUR, 3)
    await ship(lakehouse, rows)
    report = lakehouse.run_ingest()
    assert report.rows_altered == 1
    assert (await _reconcile(lakehouse, rows))[1] != _seal(rows)[1]
    target = str(rows[2].id)
    again = lakehouse.alter_one_row(row_id=target)
    assert again.row_id == target
    assert lakehouse.model.alter_one_row("knots_prod", source_id="sentinel") is None


async def test_a_dropped_file_and_a_delay(lakehouse: LakehouseWorld) -> None:
    """A dropped file is lost silently on the lakehouse's side, and the seal (2 rows)
    catches it."""
    lost, kept = rows_at(HOUR, 2), rows_at(HOUR + timedelta(hours=1), 2)
    lakehouse.drop_next_files(1)
    await ship(lakehouse, lost)
    await ship(lakehouse, kept)
    report = lakehouse.run_ingest()
    assert (report.files_dropped, report.files_loaded) == (1, 1)
    assert (await _reconcile(lakehouse, lost))[0] == 0
    assert await _reconcile(lakehouse, kept) == _seal(kept)
    assert [s.rows for s in lakehouse.model.shipments("knots_prod")] == [2]

    lakehouse.delay_ingest(600)
    late = rows_at(HOUR + timedelta(hours=2), 1)
    await ship(lakehouse, late)
    assert lakehouse.run_ingest().files_waiting == 1
    lakehouse.clock.advance(601)
    assert lakehouse.run_ingest().files_loaded == 1
    lakehouse.clear_faults()
    assert lakehouse.model.faults.delay_seconds == 0


async def test_an_outage_answers_503_everywhere(lakehouse: LakehouseWorld) -> None:
    token = await lakehouse.access_token()
    with lakehouse.outage():
        async with lakehouse.client() as http:
            for method, path in (
                ("POST", "/databricks/oidc/v1/token"),
                ("POST", "/databricks/api/2.0/sql/statements"),
                ("GET", "/databricks/api/2.0/fs/files/Volumes/knots_prod/bronze/landing/a"),
            ):
                answer = await http.request(method, path, json={}, headers=bearer(token))
                assert answer.status_code == 503, path
                assert answer.json()["error_code"] == "TEMPORARILY_UNAVAILABLE"
    assert (await lakehouse.execute("bronze.count_all", {})).status_code == 200


async def test_the_retention_job_deletes_and_nothing_is_readable_after(
    lakehouse: LakehouseWorld,
) -> None:
    old, new = rows_at(HOUR - timedelta(days=30), 2), rows_at(HOUR, 1)
    await ship(lakehouse, old)
    await ship(lakehouse, new)
    lakehouse.run_ingest()
    horizon = HOUR - timedelta(days=14)
    before = {"before": ("TIMESTAMP", horizon.isoformat())}
    assert rows_of(await lakehouse.execute("bronze.count_before", before)) == [["2"]]
    assert lakehouse.run_retention(horizon).rows_deleted == 2
    assert rows_of(await lakehouse.execute("bronze.count_before", before)) == [["0"]]
    assert rows_of(await lakehouse.execute("bronze.count_all", {})) == [["1"]]
    assert lakehouse.held(str(r.id) for r in old) == {}


async def test_the_switch_and_the_jobs_over_http(lakehouse: LakehouseWorld) -> None:
    """On an isolated stack: the admin token on PROD; the scenario token on its own TEST
    tenants only."""
    admin = await admin_token(lakehouse)
    rows = rows_at(HOUR, 2)
    await ship(lakehouse, rows)
    async with lakehouse.client() as http:
        run = await http.post(
            "/_world/prod/lakehouse/jobs/knots-bronze-ingest/run", json={}, headers=bearer(admin)
        )
        assert run.status_code == 200
        assert run.json()["rowsLoaded"] == 2
        fault = await http.post(
            "/_world/prod/lakehouse/faults", json={"mode": "alter_row"}, headers=bearer(admin)
        )
        body = fault.json()
        assert body["alteredRowId"] in {str(r.id) for r in rows}
        assert body["sealHour"].startswith(HOUR.strftime("%Y-%m-%dT%H"))
        status = (await http.get("/_world/prod/lakehouse", headers=bearer(admin))).json()
        prod = status["catalogs"][0]
        assert (prod["catalog"], prod["bronzeEvents"], prod["files"]["loaded"]) == (
            "knots_prod",
            2,
            1,
        )
        assert "MARKER" not in str(status)
        retention = await http.post(
            "/_world/prod/lakehouse/jobs/knots-retention/run",
            json={"before": (HOUR + timedelta(days=1)).isoformat()},
            headers=bearer(admin),
        )
        assert retention.json()["rowsDeleted"] == 2
        unknown = await http.post(
            "/_world/prod/lakehouse/jobs/knots-optimize/run", json={}, headers=bearer(admin)
        )
        assert unknown.status_code == 400
        bad = await http.post(
            "/_world/prod/lakehouse/faults", json={"mode": "melt"}, headers=bearer(admin)
        )
        assert bad.status_code == 400

        scenario = (await lakehouse.secrets.get("mock-world/scenario-token")).get_secret_value()
        assert (
            await http.post(
                "/_world/prod/lakehouse/faults", json={"mode": "none"}, headers=bearer(scenario)
            )
        ).status_code == 403
        admins = (await http.post("/_world/tenants", json={}, headers=bearer(admin))).json()[
            "tenantId"
        ]
        own = (await http.post("/_world/tenants", json={}, headers=bearer(scenario))).json()[
            "tenantId"
        ]
        for tenant, status_code in ((admins, 404), (own, 200)):
            answer = await http.post(
                f"/_world/{tenant}/lakehouse/faults",
                json={"mode": "delay", "seconds": 5},
                headers=bearer(scenario),
            )
            assert answer.status_code == status_code, tenant
        product = (await lakehouse.secrets.get("defender-endpoint/api-token")).get_secret_value()
        assert (
            await http.get("/_world/prod/lakehouse", headers=bearer(product))
        ).status_code == 401
