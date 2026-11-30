"""The Silver and Gold stores (NB-013): strict writers, typed readers under row level
security, ``input_undeclared``. Database tests run as ``app_rw``: writes in system scope,
reads in a person's scope (clearance and need-to-know) or in system scope."""

import secrets
from datetime import UTC, date, datetime, timedelta
from typing import Final

import pytest
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from vibesoar_contracts.capability_data import UserActivityRecord, ZoneRecord
from vibesoar_contracts.enums import Capability, Classification
from vibesoar_contracts.notebooks import DatasetInput, NotebookMeta, NotebookRefusal
from vibesoar_contracts.silver import SignInRecord, SilverSignal
from vibesoar_layers.datasets import (
    DatasetReader,
    DatasetRefusedError,
    RecordRefusal,
    RecordWrite,
    RecordWriter,
    resolve,
)

from .conftest import Sessions, person_scope

SIGN_INS: Final = "silver.cloud_sign_ins"
SIGNALS: Final = "silver.signals"
ACTIVITY: Final = "gold.ueba.user_activity"
ZONES: Final = "gold.firewall_policy.zones"
NOW: Final = datetime.now(UTC).replace(microsecond=0)


def entra() -> RecordWriter:
    return RecordWriter.silver(
        source="entra-id",
        notebook_id="identity/silver-entra-id",
        notebook_version=3,
        outputs=[SIGN_INS, "silver.cloud_accounts", SIGNALS],
    )


def ueba_gold() -> RecordWriter:
    return RecordWriter.gold(
        capability=Capability.UEBA,
        notebook_id="ueba/gold",
        notebook_version=1,
        outputs=[ACTIVITY],
    )


def sign_in(key: str | None = None, **extra: JsonValue) -> dict[str, JsonValue]:
    record: dict[str, JsonValue] = {
        "sourceId": "entra-id",
        "signInId": key or f"si-{secrets.token_hex(4)}",
        "userId": "user:marker.person@corp.example",
        "at": "2026-11-05T08:15:00Z",
        "success": True,
        "city": "MARKER-CITY Zurich",
        "ipId": "ip:203.0.113.47",
    }
    record.update(extra)
    return record


def hr_signal(activity_id: str) -> dict[str, JsonValue]:
    return {
        "sourceId": "databricks-lakehouse",
        "activityId": activity_id,
        "userId": "user:marker.person@corp.example",
        "kind": "hr_signal",
        "hrSignal": "notice_period",
        "effectiveFrom": "2026-11-01",
    }


def malware(activity_id: str) -> dict[str, JsonValue]:
    return {
        "sourceId": "databricks-lakehouse",
        "activityId": activity_id,
        "userId": "user:marker.person@corp.example",
        "kind": "malware_alert",
        "at": "2026-11-05T09:00:00Z",
        "alertId": "da-1",
        "deviceId": "device:laptop-zh-0412",
        "threat": "MARKER-THREAT stealer",
    }


def refused(code: RecordRefusal, error: pytest.ExceptionInfo[DatasetRefusedError]) -> None:
    assert error.value.code is code
    for marker in ("MARKER", "marker.person", "203.0.113"):
        assert marker not in str(error.value)


def test_the_refusal_codes_are_the_notebook_codes() -> None:
    for code in ("input_undeclared", "output_undeclared", "gold_output_outside_contract"):
        assert RecordRefusal(code).value == NotebookRefusal(code).value


@pytest.mark.parametrize(
    ("change", "fields", "unknown"),
    [
        ({"riskScore": 3}, (), 1),
        ({"MARKER-CITY": "x"}, (), 1),
        pytest.param({"sign_in_id": "x"}, (), 1, id="a Python name, not the JSON name"),
        pytest.param({"success": "true"}, ("success",), 0, id="strict: no coercion"),
        pytest.param({"at": "2026-11-05T08:15:00"}, ("at",), 0, id="a naive time"),
        pytest.param({"userId": "ip:203.0.113.47"}, ("(record)",), 0, id="the model's own rule"),
        pytest.param({"city": "x" * 201}, ("city",), 0, id="SignInRecord.city is 200 (NB-032)"),
    ],
)
def test_a_record_is_validated_strictly_against_its_contract(
    change: dict[str, JsonValue], fields: tuple[str, ...], unknown: int
) -> None:
    with pytest.raises(DatasetRefusedError) as error:
        entra().prepare(SIGN_INS, {**sign_in(), **change})
    refused(RecordRefusal.RECORD_INVALID, error)
    assert error.value.fields == fields
    assert error.value.unknown_fields == unknown


def test_a_missing_field_and_a_non_json_value_are_refused() -> None:
    record = sign_in()
    del record["success"]
    with pytest.raises(DatasetRefusedError) as error:
        entra().prepare(SIGN_INS, record)
    assert error.value.fields == ("success",)
    with pytest.raises(DatasetRefusedError) as error:
        entra().prepare(SIGN_INS, sign_in(city=float("nan")))
    refused(RecordRefusal.RECORD_INVALID, error)


def test_the_stored_record_is_the_contract_shape_with_the_ceiling() -> None:
    prepared = entra().prepare(SIGN_INS, sign_in("si-1", city="  MARKER-CITY Zurich "))
    assert isinstance(prepared.valid.record, SignInRecord)
    assert prepared.valid.document["city"] == "MARKER-CITY Zurich"
    assert prepared.valid.document["riskLevel"] is None
    assert prepared.valid.classification is Classification.CONFIDENTIAL
    assert prepared.valid.need_to_know is None
    assert prepared.key == '["entra-id","si-1"]'
    internal = RecordWriter.gold(
        capability=Capability.FIREWALL_POLICY,
        notebook_id="firewall_policy/gold",
        notebook_version=1,
        outputs=[ZONES],
    ).prepare(ZONES, {"sourceId": "fortigate", "zoneId": "zone:office-clients", "displayName": "x"})
    assert internal.valid.classification is Classification.INTERNAL
    assert internal.key == '["fortigate","zone:office-clients"]'


def test_the_need_to_know_topic_follows_the_fields_a_record_carries() -> None:
    writer = ueba_gold()
    assert writer.prepare(ACTIVITY, hr_signal("hr-1")).valid.need_to_know == "hr"
    assert writer.prepare(ACTIVITY, malware("m-1")).valid.need_to_know is None
    assert writer.prepare(ACTIVITY, malware("m-1")).valid.classification is (
        Classification.CONFIDENTIAL
    )


def test_a_writer_writes_only_its_declared_outputs_of_its_reach() -> None:
    with pytest.raises(DatasetRefusedError) as error:
        entra().prepare("silver.vdi_sessions", {})
    refused(RecordRefusal.OUTPUT_UNDECLARED, error)
    with pytest.raises(DatasetRefusedError) as error:
        entra().prepare("bronze.entra-id", {})
    refused(RecordRefusal.DATASET_UNKNOWN, error)
    with pytest.raises(DatasetRefusedError) as error:
        ueba_gold().prepare("gold.detection.alerts", {})
    refused(RecordRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT, error)
    with pytest.raises(DatasetRefusedError) as error:
        ueba_gold().prepare("gold.ueba.peer_baselines", {})
    refused(RecordRefusal.OUTPUT_UNDECLARED, error)
    with pytest.raises(DatasetRefusedError) as error:
        RecordWriter.silver(
            source="entra-id",
            notebook_id="identity/silver-entra-id",
            notebook_version=1,
            outputs=["silver.vdi_sessions"],
        )
    refused(RecordRefusal.DATASET_NOT_OF_SOURCE, error)
    with pytest.raises(DatasetRefusedError) as error:
        RecordWriter.gold(
            capability=Capability.UEBA,
            notebook_id="ueba/gold",
            notebook_version=1,
            outputs=["gold.identity.identities"],
        )
    refused(RecordRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT, error)
    with pytest.raises(ValueError, match="Gold notebook is of its capability"):
        RecordWriter.gold(
            capability=Capability.UEBA, notebook_id="identity/gold", notebook_version=1, outputs=[]
        )


def test_a_silver_record_names_its_own_source_and_a_key_fits() -> None:
    with pytest.raises(DatasetRefusedError) as error:
        entra().prepare(SIGN_INS, sign_in(sourceId="active-directory"))
    refused(RecordRefusal.SOURCE_MISMATCH, error)
    tenable = RecordWriter.silver(
        source="tenable",
        notebook_id="ticketing/silver-tenable",
        notebook_version=1,
        outputs=["silver.vulnerability_findings"],
    )
    finding: dict[str, JsonValue] = {
        "sourceId": "tenable",
        "deviceId": "device:" + "d" * 250,
        "vulnerabilityId": "vulnerability:" + "v" * 250,
        "pluginId": 1,
        "name": "7-Zip",
        "severity": "high",
    }
    with pytest.raises(DatasetRefusedError) as error:
        tenable.prepare("silver.vulnerability_findings", finding)
    refused(RecordRefusal.KEY_TOO_LONG, error)
    assert error.value.fields == ("sourceId", "deviceId", "vulnerabilityId")
    finding["deviceId"] = "device:laptop-zh-0412"
    assert len(tenable.prepare("silver.vulnerability_findings", finding).key) < 500
    with pytest.raises(DatasetRefusedError) as error:
        entra().prepare(SIGN_INS, sign_in(), observed_at=datetime.now(UTC) + timedelta(hours=1))
    refused(RecordRefusal.OBSERVED_IN_FUTURE, error)


def test_prepare_all_keeps_the_valid_records_and_counts_the_refused() -> None:
    prepared, refusals = entra().prepare_all(
        [
            RecordWrite(SIGN_INS, sign_in()),
            RecordWrite(SIGN_INS, sign_in(extra="x")),
            RecordWrite("silver.unknown_set", {}),
        ]
    )
    assert len(prepared) == 1
    assert [(r.index, r.error.code) for r in refusals] == [
        (1, RecordRefusal.RECORD_INVALID),
        (2, RecordRefusal.DATASET_UNKNOWN),
    ]


def test_the_writer_of_a_notebook_comes_from_its_metadata() -> None:
    meta = NotebookMeta.model_validate(
        {
            "kind": "silver",
            "capability": "identity",
            "source": "entra-id",
            "inputs": [{"dataset": "bronze.entra-id"}],
            "outputs": [SIGN_INS],
        }
    )
    writer = RecordWriter.for_notebook("identity/silver-entra-id", 2, meta)
    assert writer.source == "entra-id"
    assert set(writer.outputs) == {SIGN_INS}
    assert resolve(ACTIVITY).capability is Capability.UEBA


def ueba_reader() -> DatasetReader:
    return DatasetReader(
        Capability.UEBA,
        [
            DatasetInput(dataset=SIGN_INS, source="entra-id"),
            DatasetInput(dataset=ACTIVITY),
        ],
    )


@pytest.mark.parametrize(
    ("dataset", "source"),
    [
        pytest.param("silver.cloud_accounts", "entra-id", id="a contract input, but not declared"),
        pytest.param(SIGN_INS, None, id="a Silver read names its source"),
        pytest.param(SIGN_INS, "active-directory", id="declared for entra-id only"),
        pytest.param("gold.ueba.peer_baselines", None, id="Gold, not declared"),
        pytest.param(ACTIVITY, "entra-id", id="Gold names no source"),
    ],
)
def test_a_read_outside_the_declared_inputs_is_refused(dataset: str, source: str | None) -> None:
    with pytest.raises(DatasetRefusedError) as error:
        ueba_reader().check(dataset, source)
    refused(RecordRefusal.INPUT_UNDECLARED, error)


def test_a_declared_input_outside_the_capability_is_refused() -> None:
    """UEBA may read entra-id's sign-ins (its contract's Silver input), not its accounts through
    a declaration without a source, nor another capability's home source. ``vdi_sessions`` is
    not a dataset of entra-id."""
    reader = DatasetReader(
        Capability.UEBA,
        [DatasetInput(dataset="silver.signals"), DatasetInput(dataset=SIGN_INS)],
    )
    assert reader.check(SIGN_INS, "entra-id").name == "cloud_sign_ins"
    for dataset, source in (("silver.signals", "sentinel"), (SIGN_INS, "citrix")):
        with pytest.raises(DatasetRefusedError) as error:
            reader.check(dataset, source)
        refused(RecordRefusal.INPUT_UNDECLARED, error)
    identity = DatasetReader(Capability.IDENTITY, [DatasetInput(dataset="silver.vdi_sessions")])
    assert identity.check("silver.vdi_sessions", "citrix").name == "vdi_sessions"
    with pytest.raises(DatasetRefusedError) as error:
        identity.check("silver.vdi_sessions", "entra-id")
    refused(RecordRefusal.INPUT_UNDECLARED, error)
    with pytest.raises(DatasetRefusedError) as error:
        identity.check("bronze.citrix")
    refused(RecordRefusal.DATASET_UNKNOWN, error)


@pytest.fixture
async def clean(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        await session.execute(text("DELETE FROM silver_records"))
        await session.execute(text("DELETE FROM gold_records"))


async def write(system: Sessions, writer: RecordWriter, *writes: RecordWrite) -> tuple[int, ...]:
    prepared, refusals = writer.prepare_all(writes)
    assert not refusals
    async with system() as session, session.begin():
        report = await writer.write(session, prepared)
    return report.inserted, report.updated, report.kept


async def stored(owner: Sessions, table: str, key: str) -> tuple[int, str, str | None]:
    async with owner() as session:
        row = (
            await session.execute(
                text(
                    f"SELECT version, classification, need_to_know FROM {table} "  # noqa: S608 - a fixed table name
                    "WHERE record_key = :key"
                ),
                {"key": key},
            )
        ).one()
    return row[0], row[1], row[2]


@pytest.mark.usefixtures("clean")
async def test_an_upsert_writes_the_next_version_of_newer_observations_only(
    system: Sessions, owner: Sessions
) -> None:
    """An identical record is kept, an older one never overwrites. One statement updates a key
    once: the newest of a batch wins, the rest are kept."""
    writer = entra()
    first = RecordWrite(SIGN_INS, sign_in("si-up"), NOW - timedelta(minutes=10))
    assert await write(system, writer, first) == (1, 0, 0)
    assert await write(system, writer, first) == (0, 0, 1)
    older = RecordWrite(SIGN_INS, sign_in("si-up", success=False), NOW - timedelta(hours=1))
    assert await write(system, writer, older) == (0, 0, 1)
    newer = RecordWrite(SIGN_INS, sign_in("si-up", success=False), NOW)
    assert await write(system, writer, newer) == (0, 1, 0)
    assert await stored(owner, "silver_records", '["entra-id","si-up"]') == (
        2,
        "confidential",
        None,
    )
    batch = [
        RecordWrite(SIGN_INS, sign_in("si-up", city="Bern"), NOW + timedelta(seconds=2)),
        RecordWrite(SIGN_INS, sign_in("si-up", city="Basel"), NOW + timedelta(seconds=1)),
        RecordWrite(SIGN_INS, sign_in("si-new")),
    ]
    assert await write(system, writer, *batch) == (1, 1, 1)
    reader = DatasetReader(Capability.IDENTITY, [DatasetInput(dataset=SIGN_INS)])
    async with system() as session:
        found = await reader.get(
            session, SIGN_INS, SignInRecord, {"signInId": "si-up"}, source="entra-id"
        )
    assert found is not None
    assert (found.record.city, found.version, found.notebook_version) == ("Bern", 3, 3)


@pytest.mark.usefixtures("clean")
async def test_a_record_above_the_callers_clearance_or_topic_is_invisible(
    system: Sessions, person: Sessions
) -> None:
    await write(system, entra(), RecordWrite(SIGN_INS, sign_in("si-conf")))
    await write(
        system,
        ueba_gold(),
        RecordWrite(ACTIVITY, hr_signal("hr-1")),
        RecordWrite(ACTIVITY, malware("m-1")),
    )
    reader = ueba_reader()

    async def visible(clearance: str, topics: str = "") -> tuple[list[str], list[str]]:
        async with person() as session, session.begin():
            await person_scope(clearance, topics)(session)
            sign_ins = await reader.read_as(session, SIGN_INS, SignInRecord, source="entra-id")
            activity = await reader.read_as(session, ACTIVITY, UserActivityRecord)
        return (
            [r.record.sign_in_id for r in sign_ins.records],
            sorted(r.record.activity_id for r in activity.records),
        )

    assert await visible("internal", "hr") == ([], [])
    assert await visible("confidential") == (["si-conf"], ["m-1"])
    assert await visible("confidential", "finance,hr") == (["si-conf"], ["hr-1", "m-1"])
    assert await visible("cid", "hr") == (["si-conf"], ["hr-1", "m-1"])


@pytest.mark.usefixtures("clean")
async def test_a_person_never_writes_the_stores(person: Sessions) -> None:
    writer = entra()
    prepared = writer.prepare(SIGN_INS, sign_in())
    async with person() as session:
        await person_scope("cid")(session)
        with pytest.raises(DBAPIError):
            await writer.write(session, [prepared])
    with pytest.raises(ValueError, match="writer that prepared it"):
        async with person() as session:
            await entra().write(session, [prepared])


@pytest.mark.usefixtures("clean")
async def test_the_classification_and_the_topic_are_never_lowered(
    system: Sessions, owner: Sessions
) -> None:
    """The classification is raised by hand, as a reclassification would. A topic stays when a
    later record of the key carries no topic field."""
    writer = ueba_gold()
    await write(system, writer, RecordWrite(ACTIVITY, malware("a-1"), NOW - timedelta(hours=1)))
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "UPDATE gold_records SET classification = 'cid', version = version + 1, "
                "written_at = now() WHERE record_key = :key"
            ),
            {"key": '["databricks-lakehouse","a-1"]'},
        )
    await write(system, writer, RecordWrite(ACTIVITY, malware("a-1"), NOW - timedelta(minutes=1)))
    assert await stored(owner, "gold_records", '["databricks-lakehouse","a-1"]') == (
        3,
        "cid",
        None,
    )
    await write(system, writer, RecordWrite(ACTIVITY, hr_signal("a-2"), NOW - timedelta(hours=1)))
    await write(system, writer, RecordWrite(ACTIVITY, malware("a-2"), NOW))
    assert await stored(owner, "gold_records", '["databricks-lakehouse","a-2"]') == (
        2,
        "confidential",
        "hr",
    )


@pytest.mark.usefixtures("clean")
async def test_a_tampered_record_is_refused_on_read(system: Sessions, owner: Sessions) -> None:
    await write(system, entra(), RecordWrite(SIGN_INS, sign_in("si-t")))
    reader = DatasetReader(Capability.IDENTITY, [DatasetInput(dataset=SIGN_INS)])
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "UPDATE silver_records SET record = record || '{\"success\": false}', "
                "version = version + 1, written_at = now()"
            )
        )
    async with system() as session:
        with pytest.raises(DatasetRefusedError) as error:
            await reader.read(session, SIGN_INS, source="entra-id")
    refused(RecordRefusal.RECORD_INTEGRITY, error)


@pytest.mark.usefixtures("clean")
async def test_sources_never_share_a_key_and_pages_follow_each_other(system: Sessions) -> None:
    """The same external id from another source is another key."""

    def signal(external_id: str, minute: int) -> RecordWrite:
        record: dict[str, JsonValue] = {
            "externalId": external_id,
            "kind": "alert",
            "severity": "high",
            "title": "credential stealer",
            "observedAt": "2026-11-05T08:00:00Z",
        }
        return RecordWrite(SIGNALS, record, NOW - timedelta(minutes=60 - minute))

    citrix = RecordWriter.silver(
        source="citrix",
        notebook_id="identity/silver-citrix",
        notebook_version=1,
        outputs=[SIGNALS],
    )
    assert await write(system, entra(), *(signal(f"e-{i}", i) for i in range(5))) == (5, 0, 0)
    assert await write(system, citrix, signal("e-1", 9)) == (1, 0, 0)
    reader = DatasetReader(Capability.IDENTITY, [DatasetInput(dataset=SIGNALS)])
    seen: list[str] = []
    after = None
    async with system() as session:
        for _ in range(4):
            page = await reader.read_as(
                session, SIGNALS, SilverSignal, source="entra-id", limit=2, after=after
            )
            seen.extend(r.record.external_id for r in page.records)
            if page.next is None:
                break
            after = page.next
        others = await reader.read(session, SIGNALS, source="citrix")
        since = await reader.read(
            session, SIGNALS, source="entra-id", since=NOW - timedelta(minutes=57)
        )
    assert seen == ["e-0", "e-1", "e-2", "e-3", "e-4"]
    assert [r.key for r in others.records] == ['["citrix","e-1"]']
    assert len(since.records) == 2
    with pytest.raises(TypeError):
        async with system() as session:
            await reader.read_as(session, SIGNALS, ZoneRecord, source="entra-id")


@pytest.mark.usefixtures("clean")
async def test_a_gold_record_is_read_back_typed_by_key(system: Sessions) -> None:
    await write(system, ueba_gold(), RecordWrite(ACTIVITY, hr_signal("hr-k")))
    reader = ueba_reader()
    async with system() as session:
        found = await reader.get(
            session,
            ACTIVITY,
            UserActivityRecord,
            {"sourceId": "databricks-lakehouse", "activityId": "hr-k"},
        )
        missing = await reader.get(
            session,
            ACTIVITY,
            UserActivityRecord,
            {"sourceId": "databricks-lakehouse", "activityId": "nope"},
        )
        with pytest.raises(ValueError, match="key fields"):
            await reader.get(session, ACTIVITY, UserActivityRecord, {"activityId": "hr-k"})
    assert missing is None
    assert found is not None
    assert found.record.effective_from == date(2026, 11, 1)
    assert (found.classification, found.need_to_know, found.dataset) == (
        Classification.CONFIDENTIAL,
        "hr",
        ACTIVITY,
    )


def test_free_json_objects_keep_their_keys_and_nested_python_names_are_refused() -> None:
    writer = RecordWriter.silver(
        source="sentinel",
        notebook_id="detection/silver-sentinel",
        notebook_version=1,
        outputs=["silver.events", "silver.entity_observations"],
    )
    event: dict[str, JsonValue] = {
        "sourceId": "sentinel",
        "kind": "process",
        "eventId": "ev-1",
        "occurredAt": "2026-11-05T08:00:00Z",
        "payload": {"process_name": "7zFM.exe", "parent": {"command_line": "x"}},
    }
    prepared = writer.prepare("silver.events", event)
    assert prepared.valid.classification is Classification.CID
    assert prepared.key == '["sentinel","ev-1"]'
    entity: dict[str, JsonValue] = {
        "id": "device:laptop-zh-0412",
        "kind": "device",
        "displayName": "LAPTOP-ZH-0412",
        "attributes": {"os_version": "11"},
    }
    assert writer.prepare("silver.entity_observations", entity).key == (
        '["sentinel","device:laptop-zh-0412"]'
    )
    with pytest.raises(DatasetRefusedError) as error:
        writer.prepare("silver.entity_observations", {**entity, "display_name": "x"})
    assert error.value.unknown_fields == 1
