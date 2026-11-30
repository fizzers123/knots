"""The Gold reads of the ``sandbox`` and ``vulnerabilities`` sections (NB-092).

Two parts of the enrichment read a capability's Gold instead of asking the product, each
behind its capability's switch (``capability_switches``, ND11; ``legacy`` is the default
and the rollback):

- ``fetch_sandbox`` (ANY.RUN): Sandbox's ``sample_verdicts``, one record per analysed
  file (``capabilities/sandbox/gold.ipynb``), instead of the ``analysis`` query;
- ``fetch_vulnerabilities`` (Tenable): Ticketing's ``vulnerabilities``, one record per
  finding on a device (``capabilities/ticketing/gold.ipynb``), instead of the
  ``asset_vulnerabilities`` query. Which devices Tenable lists, and which findings are
  still listed, come from Tenable's newest inventory read in Silver (``silver.inventory``):
  devices and findings are entities, resolved by KNOTS code from their Silver
  observations (ADR 0021 section 1), as the inventory sync does for the CMDB (NB-043).
  Gold never deletes, so a finding the scanner no longer lists is left out by that read.

**When a part reads Gold.** Only where this process runs a Gold runtime
(``capability_data.runtime.consumer_sessions``), and only while the capability's latest
switch is ``gold`` **and its evidence compared this consumer**: the switch's equivalence
run (``gold_equivalence_runs.consumers``) names :data:`SANDBOX_CONSUMER` or
:data:`VULNERABILITIES_CONSUMER`. A switch made before a consumer existed is evidence for
the consumers it compared, not for this one, so this part stays on today's read until a
new run compares it and a second admin switches again (the same switch, the same evidence,
the same rollback). A switch that cannot be read is today's read.

**On Gold** (each rule is "nothing changes compared with today", NFR-12):

- a subject Gold has no record of (a file never analysed, or analysed after the sandbox's
  latest scheduled read; a device Tenable's newest read does not list) is asked as today,
  through the same runner: an empty Gold answer is today's answer;
- the source as Gold's consumers judge it (``vibesoar_db.scheduled_reads.source_degraded``:
  no successful scheduled read yet, the latest one failed, the last success older than
  three intervals, or a schema reject in the latest read) fails the part as today's failed
  or malformed answer does: the section is ``degraded``, the others never notice;
- a store that cannot be read fails the part the same way (``ConnectorUnavailableError``);
- what a part shows is what Gold holds, in the product's names (``report_item``,
  ``finding_item``): a record's ``None`` fields are left out, and a device's findings are
  in plugin order (Gold records carry no product order).

**Classification and access** (NFR-04, NFR-07). The reads run in the worker's system
scope, as today's enrichment does, through the typed readers: only the declared datasets
of the part's capability, under the stores' row level security, every record validated
and its hash checked. A part reads only its subjects' records: a file's verdict by key, a
device's findings by key (never another device's finding); Tenable's inventory read is
used for its device and finding ids and each listed device's asset id only. The section
stays the ticket's, with the ticket's classification, as today.

**The evidence** (``vibesoar_worker.capability_data``, NB-034). :func:`register_consumers`
registers both consumers with the equivalence shadow: their outputs, legacy against gold,
on PROD (every file Gold has a verdict of; every device of Tenable's newest read), as the
section's readers read them (:func:`sandbox_outputs`, :func:`vulnerability_outputs`).
They register late (``capability_data.tasks.REGISTRATIONS``): the enrichment is imported
by ``capability_data`` through the kernel host and the flows.

Logs carry consumer names, counts and error class names, never a value.
"""

import json
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Final

import structlog
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from vibesoar_connector_sdk import ConnectorRunner, ConnectorUnavailableError
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, EntityKind
from vibesoar_contracts.notebooks import CapabilitySwitchMode, DatasetInput, EquivalenceRunStatus
from vibesoar_contracts.silver import (
    InventoryObservation,
    SampleVerdictRecord,
    VulnerabilityRecord,
)
from vibesoar_db import models as db
from vibesoar_db.scheduled_reads import Sessions, source_degraded
from vibesoar_layers.datasets import DatasetReader, DatasetRefusedError, PageCursor
from vibesoar_layers.datasets.reader import MAX_PAGE

if TYPE_CHECKING:
    from vibesoar_worker.capability_data import EquivalenceContext

log = structlog.get_logger("vibesoar.enrichment.gold")

Item = dict[str, JsonValue]
Outputs = dict[str, dict[str, JsonValue]]

SANDBOX_CONSUMER: Final = "enrichment-sandbox"
VULNERABILITIES_CONSUMER: Final = "enrichment-vulnerabilities"
VERDICTS: Final = "gold.sandbox.sample_verdicts"
FINDINGS: Final = "gold.ticketing.vulnerabilities"
INVENTORY: Final = "silver.inventory"
SANDBOX_SOURCE: Final = "anyrun"
SCANNER_SOURCE: Final = "tenable"
MAX_INVENTORY: Final = 30_000
"""At most this many items of the scanner's inventory per read (the inventory sync's
bound, NB-043); more fails the part."""
KEYS_PER_LOOKUP: Final = 1_000
"""Gold keys per lookup statement."""
ASSET_ID: Final = "uuid"
"""The asset attribute today's ``asset_vulnerabilities`` answer repeats on every finding
(``assetUuid``)."""

SANDBOX_READER: Final = DatasetReader(Capability.SANDBOX, [DatasetInput(dataset=VERDICTS)])
SCANNER_READER: Final = DatasetReader(
    Capability.TICKETING,
    [DatasetInput(dataset=FINDINGS), DatasetInput(dataset=INVENTORY, source=SCANNER_SOURCE)],
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


async def evidenced(sessions: Sessions, capability: Capability, consumer: str) -> bool:
    """Whether ``consumer`` reads Gold now: the capability's latest switch is ``gold`` and
    the passing equivalence run it names compared this consumer."""
    async with sessions() as session, session.begin():
        row = await session.scalar(
            select(db.CapabilitySwitchRow)
            .where(db.CapabilitySwitchRow.capability == capability)
            .order_by(db.CapabilitySwitchRow.switched_at.desc(), db.CapabilitySwitchRow.id.desc())
            .limit(1)
        )
        if row is None or row.mode is not CapabilitySwitchMode.GOLD:
            return False
        if row.equivalence_run_id is None:
            return False
        run = await session.get(db.GoldEquivalenceRunRow, row.equivalence_run_id)
        return (
            run is not None
            and run.status is EquivalenceRunStatus.PASSED
            and consumer in run.consumers
        )


async def _gold_sessions(capability: Capability, consumer: str) -> Sessions | None:
    """The system scope sessions of this process's Gold runtime while ``consumer`` reads
    Gold, else ``None`` (today's read). An unreadable switch is the rollback: today's read."""
    from vibesoar_worker.capability_data.runtime import consumer_sessions

    sessions = consumer_sessions()
    if sessions is None:
        return None
    try:
        if not await evidenced(sessions, capability, consumer):
            return None
    except (SQLAlchemyError, OSError) as error:
        log.warning(
            "enrichment.gold_switch_unreadable", consumer=consumer, error=type(error).__name__
        )
        return None
    return sessions


async def _healthy(sessions: Sessions, source: str, now: datetime) -> None:
    """``ConnectorUnavailableError`` when Gold's consumers treat ``source`` as degraded."""
    if await source_degraded(sessions, source, now):
        msg = f"{source}: Gold not current (scheduled read failed, late or rejected)"
        raise ConnectorUnavailableError(msg)


def _unavailable(source: str, error: Exception) -> ConnectorUnavailableError:
    return ConnectorUnavailableError(f"{source}: Gold unavailable ({type(error).__name__})")


def _chunks[T](values: Sequence[T]) -> Iterable[Sequence[T]]:
    for start in range(0, len(values), KEYS_PER_LOOKUP):
        yield values[start : start + KEYS_PER_LOOKUP]


Verdicts = Callable[[str, Sequence[str]], Awaitable[Mapping[str, SampleVerdictRecord] | None]]
"""``(connector id, sha256s)``: Sandbox's Gold verdict of each file it has one of, by
SHA-256, or ``None`` for today's read."""

_REPORT_LEFT_OUT: Final = frozenset({"sourceId", "fileId", "techniques", "contactedIds"})
"""What Gold derives (the key, the normalised techniques, the contacted entities): not part
of the report the product answers."""


def report_item(record: SampleVerdictRecord) -> Item:
    """A Gold verdict as the section holds a report: the product's names, ``None`` left
    out."""
    dumped = record.model_dump(mode="json", by_alias=True, exclude_none=True)
    return {k: v for k, v in dumped.items() if k not in _REPORT_LEFT_OUT}


def sha_of(file_id: str) -> str:
    return file_id.partition(":")[2]


async def stored_verdicts(
    source: str, shas: Sequence[str], *, now: Callable[[], datetime] = _utcnow
) -> dict[str, SampleVerdictRecord] | None:
    """The default :data:`Verdicts`: Sandbox's stored Gold, by key, for each file."""
    sessions = await _gold_sessions(Capability.SANDBOX, SANDBOX_CONSUMER)
    if sessions is None:
        return None
    keys: list[Mapping[str, JsonValue]] = [
        {"sourceId": source, "fileId": f"file:{sha}"} for sha in dict.fromkeys(shas)
    ]
    found: dict[str, SampleVerdictRecord] = {}
    try:
        await _healthy(sessions, source, now())
        async with sessions() as session, session.begin():
            for chunk in _chunks(keys):
                for stored in await SANDBOX_READER.get_gold(session, VERDICTS, chunk):
                    if stored is not None and isinstance(stored.record, SampleVerdictRecord):
                        found[sha_of(stored.record.file_id)] = stored.record
    except (SQLAlchemyError, OSError, DatasetRefusedError) as error:
        raise _unavailable(source, error) from None
    log.info("enrichment.gold_read", consumer=SANDBOX_CONSUMER, asked=len(keys), found=len(found))
    return found


@dataclass(frozen=True)
class ScannerGold:
    """What Gold and the scanner's newest inventory read say about some devices."""

    assets: Mapping[str, str | None] = field(default_factory=dict)
    """Device id -> its asset id, for each device the newest read lists."""
    findings: Mapping[str, Sequence[VulnerabilityRecord]] = field(default_factory=dict)
    """Device id -> its Gold findings still listed, in plugin order."""


Findings = Callable[[str, Sequence[str]], Awaitable[ScannerGold | None]]
"""``(connector id, device ids)``: the scanner's Gold for these devices, or ``None`` for
today's read."""

_FINDING_NAMES: Final = {
    "vulnerabilityId": "entityId",
    "name": "pluginName",
    "cves": "cve",
    "cvssV3": "cvssV3BaseScore",
}
"""Gold's names that today's ``asset_vulnerabilities`` answer spells otherwise."""
_FINDING_LEFT_OUT: Final = frozenset({"sourceId", "deviceId"})


def finding_item(record: VulnerabilityRecord, asset: str | None) -> Item:
    """A Gold finding as the section holds a finding: the product's names, ``None`` left
    out, the asset id as today's answer repeats it."""
    dumped = record.model_dump(mode="json", by_alias=True, exclude_none=True)
    item: Item = {
        _FINDING_NAMES.get(k, k): v for k, v in dumped.items() if k not in _FINDING_LEFT_OUT
    }
    if asset is not None:
        item["assetUuid"] = asset
    return item


@dataclass(frozen=True)
class NewestRead:
    """The scanner's newest inventory read in Silver: its devices with their asset ids, and
    the findings it lists."""

    assets: Mapping[str, str | None]
    listed: frozenset[str]


def newest_read(items: Iterable[InventoryObservation]) -> NewestRead:
    """The items observed at the newest read time (an empty read without any)."""
    every = list(items)
    if not every:
        return NewestRead({}, frozenset())
    at = max(i.observed_at for i in every)
    assets: dict[str, str | None] = {}
    listed: set[str] = set()
    for item in every:
        if item.observed_at != at:
            continue
        if item.kind is EntityKind.DEVICE:
            asset = item.attributes.get(ASSET_ID)
            assets[item.entity_id] = asset if isinstance(asset, str) else None
        elif item.kind is EntityKind.VULNERABILITY:
            listed.add(item.entity_id)
    return NewestRead(assets, frozenset(listed))


def scanner_gold(
    read: NewestRead, records: Iterable[VulnerabilityRecord], devices: Iterable[str]
) -> ScannerGold:
    """The asked devices the read lists, with their Gold findings the read still lists."""
    wanted = {d for d in devices if d in read.assets}
    findings: dict[str, list[VulnerabilityRecord]] = {d: [] for d in sorted(wanted)}
    for record in records:
        if record.device_id in wanted and record.vulnerability_id in read.listed:
            findings[record.device_id].append(record)
    return ScannerGold(
        assets={d: read.assets[d] for d in sorted(wanted)},
        findings={
            d: sorted(found, key=lambda r: (r.plugin_id, r.vulnerability_id))
            for d, found in findings.items()
        },
    )


async def read_inventory(sessions: Sessions, source: str) -> list[InventoryObservation]:
    """Every Silver inventory item of the scanner (system scope), bounded."""
    found: list[InventoryObservation] = []
    after: PageCursor | None = None
    async with sessions() as session, session.begin():
        while True:
            page = await SCANNER_READER.read_as(
                session, INVENTORY, InventoryObservation, source=source, after=after, limit=MAX_PAGE
            )
            found.extend(r.record for r in page.records)
            if len(found) > MAX_INVENTORY:
                msg = f"{source}: more than {MAX_INVENTORY} inventory items"
                raise ConnectorUnavailableError(msg)
            if page.next is None:
                return found
            after = page.next


async def stored_findings(
    source: str, devices: Sequence[str], *, now: Callable[[], datetime] = _utcnow
) -> ScannerGold | None:
    """The default :data:`Findings`: the newest read from Silver, then each listed device's
    findings from Ticketing's stored Gold, by key."""
    sessions = await _gold_sessions(Capability.TICKETING, VULNERABILITIES_CONSUMER)
    if sessions is None:
        return None
    try:
        await _healthy(sessions, source, now())
        read = newest_read(await read_inventory(sessions, source))
        asked = [d for d in dict.fromkeys(devices) if d in read.assets]
        keys: list[Mapping[str, JsonValue]] = [
            {"sourceId": source, "deviceId": d, "vulnerabilityId": v}
            for d in asked
            for v in sorted(read.listed)
        ]
        records: list[VulnerabilityRecord] = []
        async with sessions() as session, session.begin():
            for chunk in _chunks(keys):
                for stored in await SCANNER_READER.get_gold(session, FINDINGS, chunk):
                    if stored is not None and isinstance(stored.record, VulnerabilityRecord):
                        records.append(stored.record)
    except (SQLAlchemyError, OSError, DatasetRefusedError) as error:
        raise _unavailable(source, error) from None
    found = scanner_gold(read, records, asked)
    log.info(
        "enrichment.gold_read",
        consumer=VULNERABILITIES_CONSUMER,
        asked=len(devices),
        listed=len(found.assets),
        findings=sum(len(f) for f in found.findings.values()),
    )
    return found


def _without_none(value: JsonValue) -> JsonValue:
    """``value`` with every ``None`` field of an object left out, recursively: a field the
    product sends as ``null`` and one it leaves out read the same."""
    if isinstance(value, dict):
        return {k: _without_none(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_without_none(v) for v in value]
    return value


def _dicts(value: JsonValue | None) -> list[Item]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _object(value: JsonValue) -> dict[str, JsonValue]:
    return value if isinstance(value, dict) else {}


def sandbox_outputs(section: Item) -> Outputs:
    """The sandbox section as its readers read it: the worst verdict, and per file its
    report (``None`` fields left out) or that it was not analysed."""
    found: Outputs = {"verdict": {"verdict": section.get("verdict")}}
    for entry in _dicts(section.get("reports")):
        found[str(entry.get("fileId"))] = {"report": _without_none(entry.get("report"))}
    not_analysed = section.get("notAnalysed")
    for sha in not_analysed if isinstance(not_analysed, list) else []:
        found[f"file:{sha}"] = {"notAnalysed": True}
    return found


def _plugin(finding: Item) -> str:
    plugin = finding.get("pluginId")
    return json.dumps([plugin if isinstance(plugin, int) else 0, str(finding.get("entityId"))])


def vulnerability_outputs(section: Item) -> Outputs:
    """The vulnerabilities section as its readers read it: the severity summary and the
    exploitable count, per device its findings (``None`` fields left out, in plugin order:
    Gold records carry no product order) or that the scanner does not list it."""
    found: Outputs = {
        "summary": {
            "summary": section.get("summary"),
            "exploitable": section.get("exploitable"),
        }
    }
    for device in _dicts(section.get("devices")):
        findings = sorted(_dicts(device.get("findings")), key=_plugin)
        found[str(device.get("deviceId"))] = {"findings": [_without_none(f) for f in findings]}
    not_found = section.get("notFound")
    for device_id in not_found if isinstance(not_found, list) else []:
        found[str(device_id)] = {"notFound": True}
    return found


async def _runner(connector_id: str) -> ConnectorRunner:
    from vibesoar_worker.enrichment import runtime

    return (await runtime.get_service()).registry.runner(connector_id)


async def _sandbox_files(context: "EquivalenceContext") -> list[str]:
    """Every file Gold has a verdict of: the run's subjects."""
    records = await context.gold.records("sample_verdicts")
    return sorted(
        {
            r.file_id
            for r in records
            if isinstance(r, SampleVerdictRecord) and r.source_id == SANDBOX_SOURCE
        }
    )


async def _sandbox(context: "EquivalenceContext", verdicts: Verdicts) -> Outputs:
    from vibesoar_worker.enrichment.sections import fetch_sandbox
    from vibesoar_worker.enrichment.subjects import Subjects

    files = await _sandbox_files(context)
    section = await fetch_sandbox(await _runner(SANDBOX_SOURCE), Subjects(files), verdicts)
    return sandbox_outputs(section)


async def _today_verdicts(_source: str, _shas: Sequence[str]) -> None:
    return None


async def legacy_sandbox(context: "EquivalenceContext") -> Outputs:
    """Today's ``analysis`` query for every file Gold has a verdict of."""
    return await _sandbox(context, _today_verdicts)


async def gold_sandbox(context: "EquivalenceContext") -> Outputs:
    """The run's Gold verdicts (stored, or the candidate's) for the same files."""
    await _healthy(context.sessions, SANDBOX_SOURCE, context.now)
    records = [
        r
        for r in await context.gold.records("sample_verdicts")
        if isinstance(r, SampleVerdictRecord)
    ]

    async def verdicts(source: str, shas: Sequence[str]) -> dict[str, SampleVerdictRecord]:
        wanted = set(shas)
        return {
            sha_of(r.file_id): r
            for r in records
            if r.source_id == source and sha_of(r.file_id) in wanted
        }

    return await _sandbox(context, verdicts)


async def _scanner_read(context: "EquivalenceContext") -> NewestRead:
    return newest_read(await read_inventory(context.sessions, SCANNER_SOURCE))


async def _vulnerabilities(context: "EquivalenceContext", findings: Findings) -> Outputs:
    from vibesoar_worker.enrichment.sections import fetch_vulnerabilities
    from vibesoar_worker.enrichment.subjects import Subjects

    devices = sorted((await _scanner_read(context)).assets)
    section = await fetch_vulnerabilities(
        await _runner(SCANNER_SOURCE), Subjects(devices), findings
    )
    return vulnerability_outputs(section)


async def _today_findings(_source: str, _devices: Sequence[str]) -> None:
    return None


async def legacy_vulnerabilities(context: "EquivalenceContext") -> Outputs:
    """Today's ``asset_vulnerabilities`` query for every device of the newest read."""
    return await _vulnerabilities(context, _today_findings)


async def gold_vulnerabilities(context: "EquivalenceContext") -> Outputs:
    """The run's Gold findings (stored, or the candidate's) for the same devices."""
    await _healthy(context.sessions, SCANNER_SOURCE, context.now)
    read = await _scanner_read(context)
    records = [
        r
        for r in await context.gold.records("vulnerabilities")
        if isinstance(r, VulnerabilityRecord) and r.source_id == SCANNER_SOURCE
    ]

    async def findings(_source: str, devices: Sequence[str]) -> ScannerGold:
        return scanner_gold(read, records, devices)

    return await _vulnerabilities(context, findings)


def register_consumers() -> None:
    """Register both consumers with the equivalence shadow (idempotent by name). Called by
    ``capability_data.tasks.REGISTRATIONS`` before a run, never at import."""
    from vibesoar_worker.capability_data import Consumer, register

    register(Consumer(SANDBOX_CONSUMER, Capability.SANDBOX, legacy_sandbox, gold_sandbox))
    register(
        Consumer(
            VULNERABILITIES_CONSUMER,
            Capability.TICKETING,
            legacy_vulnerabilities,
            gold_vulnerabilities,
        )
    )


__all__ = [
    "SANDBOX_CONSUMER",
    "VULNERABILITIES_CONSUMER",
    "Findings",
    "NewestRead",
    "ScannerGold",
    "Verdicts",
    "evidenced",
    "finding_item",
    "newest_read",
    "register_consumers",
    "report_item",
    "sandbox_outputs",
    "scanner_gold",
    "stored_findings",
    "stored_verdicts",
    "vulnerability_outputs",
]
