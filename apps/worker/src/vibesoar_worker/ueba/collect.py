"""Collect what the built-in scorer needs, through the SDK runners (NFR-12).

| Input | Connector (default id) | Call |
|---|---|---|
| Users, department, office | `active-directory` | `fetch_inventory()`, user items |
| Sign-ins | `entra-id` | `fetch_inventory()`, then `query("sign_ins", {"userId", "limit"})` |
| Malware on own device | `defender-endpoint` | `fetch_inventory()` and `query("alerts", {})` |
| File activity | any connector answering `file_activity` | `query("file_activity", {"since"})` |
| HR signals | any connector answering `hr_signals` | `query("hr_signals", {})` |
| Peer baselines (optional) | `UebaSources.peer_baseline` | `query("peer_baseline", {...})` |

A source that is not registered is ``None`` (factor ``unavailable``). A source that fails
or sends an invalid payload is ``None`` too and its connector id goes into ``degraded``:
one outage never stops the other factors. Only the directory is required, because
without it there are no users and no peer groups.

Sign-ins are asked only for the directory users that Entra ID holds an account for (its
inventory, matched by UPN). An on-premises account that is not synced to Entra ID (a
privileged admin account) has no cloud sign-ins: Entra ID answers "not found" for it,
which is the truth about that account, not an outage of Entra ID. Such a user gets
``unavailable`` sign-in factors (``Observations.sign_in_accounts``); a "not found" for an
account Entra ID listed still degrades the source.

**Peer baselines from a lakehouse (LY-032, optional).** With ``UebaSources.peer_baseline``
naming a connector that answers ``ueba.peer_baseline`` (``databricks-lakehouse``), the
collector reads, per peer group, months of the peers' daily counts as counts and
percentiles (:meth:`Collector.peer_baselines`, :class:`PeerBaselines`, ``source`` the
connector id), so KNOTS Simple UEBA gets history it does not keep. Without it (the
default) nothing is asked and nothing changes; a failing or invalid answer is ``None``
and the connector is degraded, like every other source.

**Gold (NB-041).** With the UEBA switch on ``gold`` (``capability_switches``, read only where
this process runs a Gold runtime: ``VIBESOAR_CONNECTOR_SOURCE=notebooks*``), the directory
users, the Entra ID accounts, the sign-ins and the malware alerts come from Gold instead of
the products: Identity's ``identities`` (directory and cloud accounts) and UEBA's own
``user_activity`` (``capabilities/ueba/gold.ipynb``), read in system scope. The rules stay
the same: a sign-in belongs to the directory user of its UPN, and only users Entra ID holds
an account for are judged (at most :data:`SIGN_IN_LIMIT` per user, the newest); a source
that is not registered is ``None`` (``unavailable``), and a source that Gold knows is
degraded (its latest scheduled read failed, its Silver is stale, or its latest read had a
schema rejection: ``capability_data.runtime.source_degraded``) is ``None`` and goes into
``degraded``, the directory raising :class:`DirectoryUnavailableError` as today. File
activity, HR signals and lakehouse baselines have no Silver source and are still asked of
their products. With ``legacy`` (the default and the rollback) nothing here changes.
"""

import json
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Final, Protocol

import structlog
from pydantic import BaseModel, JsonValue, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from vibesoar_connector_sdk import ConnectorError, ConnectorRegistry, ConnectorRunner, SdkError
from vibesoar_connector_sdk.kinds.lakehouse import PEER_BASELINE, PeerBaseline
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.capability_data import (
    ActivityReadRecord,
    GoldAccountRecord,
    UserActivityKind,
    UserActivityRecord,
)
from vibesoar_contracts.enums import Capability, EntityKind
from vibesoar_contracts.notebooks import CapabilitySwitchMode, DatasetInput
from vibesoar_contracts.silver import AccountKind
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.models import (
    DailyFileActivity,
    DirectoryUser,
    HrSignal,
    MalwareAlert,
    Observations,
    SignIn,
)
from vibesoar_worker.ueba.payloads import (
    FILE_ACTIVITY_QUERY,
    HR_SIGNALS_QUERY,
    AdUser,
    DefenderAlert,
    DefenderMachine,
    EntraSignIn,
    EntraUser,
    FileActivityItem,
    HrSignalItem,
)

if TYPE_CHECKING:
    from vibesoar_worker.capability_data.equivalence import EquivalenceContext, GoldView
    from vibesoar_worker.capability_data.settings import Sessions

log = structlog.get_logger("vibesoar.ueba")

SIGN_IN_LIMIT = 500
PEER_BASELINE_QUERY = PEER_BASELINE.name
"""``ueba.peer_baseline`` as a connector answers it."""
PEER_BASELINE_DAYS = 180
"""The window of a lakehouse peer baseline: months the built-in scorer does not keep."""
MAX_PEER_GROUPS = 200


class DirectoryUnavailableError(Exception):
    """The directory could not be read; nothing can be scored."""


class _SourceFailedError(Exception):
    pass


@dataclass(frozen=True)
class UebaSources:
    directory: str = "active-directory"
    sign_ins: str = "entra-id"
    endpoint: str = "defender-endpoint"
    file_activity: str | None = None
    """``None``: the first registered connector that answers ``file_activity``."""
    hr: str | None = None
    """``None``: the first registered connector that answers ``hr_signals``."""
    peer_baseline: str | None = None
    """The connector the UEBA step provider names for ``ueba.peer_baseline`` (a
    lakehouse, LY-032). ``None``: no lakehouse baselines; nothing changes."""


@dataclass(frozen=True)
class PeerBaselines:
    """Per peer group (``group:<id>``), the lakehouse's counts and percentiles per metric,
    and the connector they came from. Counts only, never a person's own values."""

    source: str
    since: str
    until: str
    groups: dict[str, list[PeerBaseline]] = field(default_factory=dict)

    def metric(self, group_id: str, metric: str) -> PeerBaseline | None:
        return next((b for b in self.groups.get(group_id, []) if b.metric == metric), None)


IDENTITIES: Final = "gold.identity.identities"
USER_ACTIVITY: Final = "gold.ueba.user_activity"
ACTIVITY_READS: Final = "gold.ueba.activity_reads"


class UebaGold(Protocol):
    """What the collector reads with the UEBA switch on ``gold`` (NB-041)."""

    async def identities(self) -> Sequence[GoldAccountRecord]:
        """Identity's ``identities``: directory and cloud accounts."""
        ...

    async def user_activity(self) -> Sequence[UserActivityRecord]:
        """UEBA's ``user_activity``."""
        ...

    async def activity_reads(self) -> Sequence[ActivityReadRecord]:
        """UEBA's ``activity_reads``: per source, the read the latest activity comes from."""
        ...

    async def degraded(self, source: str, now: datetime) -> bool:
        """Whether Gold knows ``source`` is degraded now."""
        ...


@dataclass(frozen=True)
class StoredUebaGold:
    """The stored Gold records (system scope sessions) and ``scheduled_reads``."""

    sessions: "Sessions"

    async def _records[M: ContractModel](self, ref: str, model: type[M]) -> list[M]:
        from vibesoar_layers.datasets import DatasetReader, PageCursor
        from vibesoar_layers.datasets.reader import MAX_PAGE

        reader = DatasetReader(Capability.UEBA, [DatasetInput(dataset=ref)])
        found: list[M] = []
        after: PageCursor | None = None
        async with self.sessions() as session, session.begin():
            while True:
                page = await reader.read_as(session, ref, model, after=after, limit=MAX_PAGE)
                found.extend(r.record for r in page.records)
                if page.next is None:
                    return found
                after = page.next

    async def identities(self) -> list[GoldAccountRecord]:
        return await self._records(IDENTITIES, GoldAccountRecord)

    async def user_activity(self) -> list[UserActivityRecord]:
        return await self._records(USER_ACTIVITY, UserActivityRecord)

    async def activity_reads(self) -> list[ActivityReadRecord]:
        return await self._records(ACTIVITY_READS, ActivityReadRecord)

    async def degraded(self, source: str, now: datetime) -> bool:
        from vibesoar_worker.capability_data.runtime import source_degraded

        return await source_degraded(self.sessions, source, now)


async def gold_source() -> UebaGold | None:
    """The Gold the collector reads, or ``None`` for today's reads: no Gold runtime in this
    process, the switch on ``legacy``, or the switch unreadable (``legacy`` is the
    rollback)."""
    from vibesoar_worker.capability_data.runtime import consumer_sessions, switch_mode

    sessions = consumer_sessions()
    if sessions is None:
        return None
    try:
        mode = await switch_mode(sessions, Capability.UEBA)
    except (SQLAlchemyError, OSError) as error:
        log.warning("ueba.switch_unreadable", error_type=type(error).__name__)
        return None
    return StoredUebaGold(sessions) if mode is CapabilitySwitchMode.GOLD else None


def _parse[M: BaseModel](model: type[M], raw: object) -> M:
    """The payload as ``model``. The error names only the model: the payload may hold
    personal data (NFR-07, NFR-15)."""
    try:
        return model.model_validate(raw)
    except ValidationError:
        msg = f"invalid {model.__name__} payload"
        raise _SourceFailedError(msg) from None


GoldSource = Callable[[], Awaitable[UebaGold | None]]


class Collector:
    def __init__(
        self,
        registry: ConnectorRegistry,
        sources: UebaSources | None = None,
        *,
        gold: GoldSource = gold_source,
    ) -> None:
        self._registry = registry
        self._sources = sources if sources is not None else UebaSources()
        self._gold = gold

    def _runner(
        self, connector_id: str | None, query_kind: str | None = None
    ) -> ConnectorRunner | None:
        runners = self._registry.runners()
        if connector_id is not None:
            found = next((r for r in runners if r.connector_id == connector_id), None)
            if found is None or (query_kind and query_kind not in found.description.query_kinds):
                return None
            return found
        if query_kind is None:
            return None
        return next((r for r in runners if query_kind in r.description.query_kinds), None)

    async def collect(self, now: datetime) -> Observations:
        gold = await self._gold()
        if gold is not None:
            return await self._collect_gold(gold, now)
        degraded: list[str] = []
        users = await self._directory()
        upn_to_login = {u.upn.lower(): u.user_id for u in users if u.upn}

        sign_in_answer = await self._guarded(
            degraded,
            self._runner(self._sources.sign_ins, "sign_ins"),
            lambda r: self._sign_ins(r, upn_to_login),
        )
        sign_ins, accounts = sign_in_answer if sign_in_answer is not None else (None, None)
        logins = [u.user_id for u in users]
        alerts = await self._guarded(
            degraded,
            self._runner(self._sources.endpoint, "alerts"),
            lambda r: self._malware(r, set(logins)),
        )
        since = (now - timedelta(days=weights.WINDOW_DAYS)).date()
        files = await self._guarded(
            degraded,
            self._runner(self._sources.file_activity, FILE_ACTIVITY_QUERY),
            lambda r: self._file_activity(r, since.isoformat()),
        )
        hr = await self._guarded(
            degraded, self._runner(self._sources.hr, HR_SIGNALS_QUERY), self._hr
        )
        return Observations(
            collected_at=now,
            users=users,
            sign_ins=sign_ins,
            file_activity=files,
            hr_signals=hr,
            malware_alerts=alerts,
            sign_in_accounts=accounts,
            degraded=sorted(set(degraded)),
        )

    async def _guarded[T](
        self,
        degraded: list[str],
        runner: ConnectorRunner | None,
        read: Callable[[ConnectorRunner], Awaitable[T]],
    ) -> T | None:
        if runner is None:
            return None
        try:
            return await read(runner)
        except (ConnectorError, SdkError, _SourceFailedError) as error:
            degraded.append(runner.connector_id)
            log.warning(
                "ueba.source_degraded",
                connector_id=runner.connector_id,
                error_type=type(error).__name__,
            )
            return None

    async def peer_baselines(
        self, group_ids: Iterable[str], now: datetime, degraded: list[str] | None = None
    ) -> PeerBaselines | None:
        """The lakehouse baselines of ``group_ids`` (entity ids ``group:<id>``) over the last
        :data:`PEER_BASELINE_DAYS` days, or ``None`` without a configured source, when the
        source does not answer ``peer_baseline``, or when it fails (then its id goes into
        ``degraded``)."""
        if self._sources.peer_baseline is None:
            return None
        runner = self._runner(self._sources.peer_baseline, PEER_BASELINE_QUERY)
        until = now.date()
        since = until - timedelta(days=PEER_BASELINE_DAYS)
        ids = sorted(set(group_ids))[:MAX_PEER_GROUPS]
        return await self._guarded(
            degraded if degraded is not None else [],
            runner,
            lambda r: self._peer_baselines(r, ids, since.isoformat(), until.isoformat()),
        )

    async def _peer_baselines(
        self, runner: ConnectorRunner, group_ids: list[str], since: str, until: str
    ) -> PeerBaselines:
        found = PeerBaselines(source=runner.connector_id, since=since, until=until)
        for group_id in group_ids:
            params: dict[str, JsonValue] = {"peerGroupId": group_id, "since": since, "until": until}
            answer = await runner.query(PEER_BASELINE_QUERY, params)
            rows = [_parse(PeerBaseline, raw) for raw in answer.items]
            if any(row.peer_group_id != group_id for row in rows):
                msg = "a peer baseline of another group"
                raise _SourceFailedError(msg)
            found.groups[group_id] = rows
        return found

    async def directory_users(self) -> list[DirectoryUser]:
        """Users with department and office. Raises ``DirectoryUnavailableError``."""
        gold = await self._gold()
        if gold is not None:
            from datetime import UTC

            return await self._gold_directory(gold, datetime.now(UTC))
        return await self._directory()

    async def _collect_gold(self, gold: UebaGold, now: datetime) -> Observations:
        """The observations from Gold records (NB-041)."""
        degraded: list[str] = []
        users = await self._gold_directory(gold, now)
        upn_to_login = {u.upn.lower(): u.user_id for u in users if u.upn}
        logins = {u.user_id for u in users}
        activity: list[UserActivityRecord] | None = None

        async def records() -> list[UserActivityRecord]:
            nonlocal activity
            if activity is None:
                activity = list(await gold.user_activity())
            return activity

        sign_ins: list[SignIn] | None = None
        accounts: list[str] | None = None
        runner = self._runner(self._sources.sign_ins, "sign_ins")
        if runner is not None:
            if await gold.degraded(runner.connector_id, now):
                degraded.append(runner.connector_id)
            else:
                identities = await gold.identities()
                accounts = _gold_accounts(identities, runner.connector_id, upn_to_login)
                sign_ins = _gold_sign_ins(
                    await records(), runner.connector_id, upn_to_login, accounts
                )
        alerts: list[MalwareAlert] | None = None
        runner = self._runner(self._sources.endpoint, "alerts")
        if runner is not None:
            if await gold.degraded(runner.connector_id, now):
                degraded.append(runner.connector_id)
            else:
                alerts = _gold_malware(
                    await records(), await gold.activity_reads(), runner.connector_id, logins
                )
        since = (now - timedelta(days=weights.WINDOW_DAYS)).date()
        files = await self._guarded(
            degraded,
            self._runner(self._sources.file_activity, FILE_ACTIVITY_QUERY),
            lambda r: self._file_activity(r, since.isoformat()),
        )
        hr = await self._guarded(
            degraded, self._runner(self._sources.hr, HR_SIGNALS_QUERY), self._hr
        )
        for source in sorted(set(degraded)):
            log.warning("ueba.source_degraded", connector_id=source, error_type="GoldDegraded")
        return Observations(
            collected_at=now,
            users=users,
            sign_ins=sign_ins,
            file_activity=files,
            hr_signals=hr,
            malware_alerts=alerts,
            sign_in_accounts=accounts,
            degraded=sorted(set(degraded)),
        )

    async def _gold_directory(self, gold: UebaGold, now: datetime) -> list[DirectoryUser]:
        runner = self._runner(self._sources.directory)
        if runner is None:
            msg = f"directory connector {self._sources.directory} is not registered"
            raise DirectoryUnavailableError(msg)
        try:
            if await gold.degraded(runner.connector_id, now):
                msg = f"directory {runner.connector_id} unavailable (GoldDegraded)"
                raise DirectoryUnavailableError(msg)
            identities = await gold.identities()
        except (SQLAlchemyError, OSError) as error:
            msg = f"directory {runner.connector_id} unavailable ({type(error).__name__})"
            raise DirectoryUnavailableError(msg) from None
        found = sorted(
            (
                a
                for a in _latest(identities, runner.connector_id)
                if a.account_kind is AccountKind.DIRECTORY and a.login is not None
            ),
            key=lambda a: (a.position is None, a.position or 0, a.login or ""),
        )
        return [
            DirectoryUser(
                user_id=a.login or "",
                display_name=a.display_name,
                upn=a.user_principal_name,
                department=a.department,
                office=a.office,
            )
            for a in found
        ]

    async def _directory(self) -> list[DirectoryUser]:
        runner = self._runner(self._sources.directory)
        if runner is None:
            msg = f"directory connector {self._sources.directory} is not registered"
            raise DirectoryUnavailableError(msg)
        try:
            items = await runner.fetch_inventory()
            users = [
                _parse(AdUser, item.attributes) for item in items if item.kind is EntityKind.USER
            ]
        except (ConnectorError, SdkError, _SourceFailedError) as error:
            msg = f"directory {runner.connector_id} unavailable ({type(error).__name__})"
            raise DirectoryUnavailableError(msg) from None
        return [
            DirectoryUser(
                user_id=u.sam_account_name,
                display_name=u.display_name,
                upn=u.user_principal_name,
                department=u.department,
                office=u.office,
            )
            for u in users
        ]

    async def _sign_ins(
        self, runner: ConnectorRunner, upn_to_login: dict[str, str]
    ) -> tuple[list[SignIn], list[str]]:
        """The sign-ins of the directory users Entra ID holds, and those users' logins. A
        sign-in whose UPN maps to another login is skipped: never attribute a sign-in to
        the wrong person."""
        logins = await self._sign_in_accounts(runner, upn_to_login)
        result: list[SignIn] = []
        for login in logins:
            params: dict[str, JsonValue] = {"userId": login, "limit": SIGN_IN_LIMIT}
            answer = await runner.query("sign_ins", params)
            for raw in answer.items:
                item = _parse(EntraSignIn, raw)
                owner = upn_to_login.get(item.user_principal_name.lower())
                if owner != login:
                    continue
                result.append(
                    SignIn(
                        user_id=login,
                        at=item.created_date_time,
                        city=item.location.city,
                        success=item.status.error_code == 0,
                    )
                )
        return result, logins

    async def _sign_in_accounts(
        self, runner: ConnectorRunner, upn_to_login: dict[str, str]
    ) -> list[str]:
        """Directory logins with an account in the sign-in source, matched by UPN (the key
        sign-ins are attributed by), sorted."""
        accounts = [
            _parse(EntraUser, item.attributes)
            for item in await runner.fetch_inventory()
            if item.kind is EntityKind.USER
        ]
        found = (upn_to_login.get(a.user_principal_name.lower()) for a in accounts)
        return sorted({login for login in found if login is not None})

    async def _malware(self, runner: ConnectorRunner, logins: set[str]) -> list[MalwareAlert]:
        """Malware alerts on machines exactly one directory user logs on to: a shared
        machine is nobody's own device."""
        machines = [
            _parse(DefenderMachine, item.attributes)
            for item in await runner.fetch_inventory()
            if item.kind is EntityKind.DEVICE
        ]
        owner: dict[str, tuple[str, str]] = {}
        for machine in machines:
            users = {u.account_name.lower() for u in machine.logged_on_users} & logins
            if len(users) == 1:
                owner[machine.id] = (users.pop(), machine.computer_dns_name.split(".")[0].upper())
        answer = await runner.query("alerts", {})
        result: list[MalwareAlert] = []
        for raw in answer.items:
            alert = _parse(DefenderAlert, raw)
            if alert.classification == "FalsePositive" or alert.machine_id not in owner:
                continue
            if not alert.threat_family_name and alert.category not in weights.MALWARE_CATEGORIES:
                continue
            login, device = owner[alert.machine_id]
            result.append(
                MalwareAlert(
                    user_id=login,
                    alert_id=alert.id,
                    device_name=device,
                    threat=alert.threat_family_name,
                    at=alert.alert_creation_time,
                )
            )
        return result

    async def _file_activity(self, runner: ConnectorRunner, since: str) -> list[DailyFileActivity]:
        answer = await runner.query(FILE_ACTIVITY_QUERY, {"since": since})
        return [
            DailyFileActivity(user_id=i.user_id, day=i.day, files_read=i.files_read)
            for i in (_parse(FileActivityItem, raw) for raw in answer.items)
        ]

    async def _hr(self, runner: ConnectorRunner) -> list[HrSignal]:
        answer = await runner.query(HR_SIGNALS_QUERY, {})
        return [
            HrSignal(
                user_id=i.user_id,
                kind=i.kind,
                effective_from=i.effective_from,
                effective_to=i.effective_to,
            )
            for i in (_parse(HrSignalItem, raw) for raw in answer.items)
        ]


def _latest(identities: Iterable[GoldAccountRecord], source: str) -> list[GoldAccountRecord]:
    """The source's accounts of its latest inventory read (Gold keeps every account it
    ever saw; today's readers see only what the product holds now), in Gold's order."""
    mine = [a for a in identities if a.source_id == source]
    newest = max((a.seen_at for a in mine), default=None)
    return [a for a in mine if a.seen_at == newest]


def _gold_accounts(
    identities: Iterable[GoldAccountRecord], source: str, upn_to_login: dict[str, str]
) -> list[str]:
    """As ``_sign_in_accounts``: directory logins with a cloud account of the latest read,
    matched by UPN."""
    found = (
        upn_to_login.get(a.user_principal_name.lower())
        for a in _latest(identities, source)
        if a.account_kind is AccountKind.CLOUD and a.user_principal_name is not None
    )
    return sorted({login for login in found if login is not None})


def _gold_sign_ins(
    records: Iterable[UserActivityRecord],
    source: str,
    upn_to_login: dict[str, str],
    accounts: list[str],
) -> list[SignIn]:
    """As ``_sign_ins``: per account (sorted), its sign-ins by UPN, at most
    :data:`SIGN_IN_LIMIT`, the newest, oldest first."""
    mine: dict[str, list[UserActivityRecord]] = {login: [] for login in accounts}
    for record in records:
        if record.source_id != source or record.kind is not UserActivityKind.SIGN_IN:
            continue
        if record.user_principal_name is None or record.at is None or record.success is None:
            continue
        owner = upn_to_login.get(record.user_principal_name.lower())
        if owner in mine:
            mine[owner].append(record)
    result: list[SignIn] = []
    for login in accounts:
        kept = sorted(mine[login], key=lambda r: (r.at, r.activity_id))[-SIGN_IN_LIMIT:]
        result.extend(
            SignIn(user_id=login, at=r.at, city=r.city, success=bool(r.success))
            for r in kept
            if r.at is not None
        )
    return result


def _gold_malware(
    records: Iterable[UserActivityRecord],
    reads: Iterable[ActivityReadRecord],
    source: str,
    logins: set[str],
) -> list[MalwareAlert]:
    """As ``_malware``: the alerts on a directory user's own device, in the product's order
    (by the alerts read each was last listed in, then its place there); every alert the
    source sent, of any age, as the product's ``alerts`` answer holds them. Only
    what the source's latest machine read decided (``activity_reads``: an alert whose
    machine became shared or whose owner left is not there any more), and only users of the
    directory now."""
    read = next((r.observed_at for r in reads if r.source_id == source), None)
    found: list[tuple[tuple[datetime, int, datetime, str], MalwareAlert]] = []
    for record in records:
        if record.source_id != source or record.kind is not UserActivityKind.MALWARE_ALERT:
            continue
        login = record.user_id.partition(":")[2]
        if login not in logins or record.at is None or record.alert_id is None:
            continue
        if read is None or record.seen_at != read:
            continue
        listed = record.listed_at or record.at
        place = (listed, record.position if record.position is not None else 0, record.at)
        alert = MalwareAlert(
            user_id=login,
            alert_id=record.alert_id,
            device_name=record.device_name or "",
            threat=record.threat,
            at=record.at,
        )
        found.append(((*place, record.alert_id), alert))
    return [alert for _, alert in sorted(found, key=lambda f: f[0])]


CONSUMER: Final = "ueba-observations"
"""The consumer the equivalence shadow compares (NB-034's hook, NB-041)."""


def observation_outputs(observations: Observations) -> dict[str, dict[str, JsonValue]]:
    """The consumer's outputs: per directory user (``user:<login>``) their observations,
    factors and scores, and the run's sources (``sources``). Lists in one order: Gold
    records carry no product order."""
    from vibesoar_worker.ueba.scoring import score_all

    def ordered(values: Iterable[BaseModel]) -> list[JsonValue]:
        dumped = [v.model_dump(mode="json", by_alias=True) for v in values]
        return sorted(dumped, key=lambda v: json.dumps(v, sort_keys=True))

    accounts: JsonValue = (
        None
        if observations.sign_in_accounts is None
        else list[JsonValue](sorted(observations.sign_in_accounts))
    )
    degraded: list[JsonValue] = list(observations.degraded)
    outputs: dict[str, dict[str, JsonValue]] = {
        "sources": {
            "degraded": degraded,
            "signInAccounts": accounts,
            "signIns": observations.sign_ins is not None,
            "fileActivity": observations.file_activity is not None,
            "hrSignals": observations.hr_signals is not None,
            "malwareAlerts": observations.malware_alerts is not None,
        }
    }
    for user in observations.users:
        login = user.user_id
        outputs[f"user:{login}"] = {
            "user": user.model_dump(mode="json", by_alias=True),
            "signIns": ordered(s for s in observations.sign_ins or [] if s.user_id == login),
            "fileActivity": ordered(
                f for f in observations.file_activity or [] if f.user_id == login
            ),
            "hrSignals": ordered(h for h in observations.hr_signals or [] if h.user_id == login),
            "malwareAlerts": ordered(
                a for a in observations.malware_alerts or [] if a.user_id == login
            ),
        }
    now = observations.collected_at
    for scored in score_all(observations, now):
        found = outputs.setdefault(f"user:{scored.user_id}", {})
        found["public"] = scored.public.model_dump(mode="json", by_alias=True)
        found["restricted"] = scored.restricted.model_dump(mode="json", by_alias=True)
    return outputs


@dataclass(frozen=True)
class _EquivalenceGold:
    """UEBA's Gold of an equivalence run (stored, or the candidate's), Identity's stored
    Gold and the sources' health on PROD."""

    view: "GoldView"
    stored: StoredUebaGold

    async def identities(self) -> list[GoldAccountRecord]:
        return await self.stored.identities()

    async def user_activity(self) -> list[UserActivityRecord]:
        found = await self.view.records("user_activity")
        return [UserActivityRecord.model_validate(r.model_dump()) for r in found]

    async def activity_reads(self) -> list[ActivityReadRecord]:
        found = await self.view.records("activity_reads")
        return [ActivityReadRecord.model_validate(r.model_dump()) for r in found]

    async def degraded(self, source: str, now: datetime) -> bool:
        return await self.stored.degraded(source, now)


async def _registry() -> ConnectorRegistry:
    from vibesoar_worker.ueba.runtime import get_service

    return (await get_service()).registry


async def _legacy_outputs(context: "EquivalenceContext") -> dict[str, dict[str, JsonValue]]:
    async def none() -> UebaGold | None:
        return None

    found = await Collector(await _registry(), gold=none).collect(context.now)
    return observation_outputs(found)


async def _gold_outputs(context: "EquivalenceContext") -> dict[str, dict[str, JsonValue]]:
    gold = _EquivalenceGold(context.gold, StoredUebaGold(context.sessions))

    async def mine() -> UebaGold | None:
        return gold

    found = await Collector(await _registry(), gold=mine).collect(context.now)
    return observation_outputs(found)


SHARES_CONSUMER: Final = "identity-access-shares"
SHARE_FIELDS: Final = ("resourceId", "name", "acl", "requestTicketId", "dataOwnerId")
"""What ``fetch_access`` reads of a share."""


def share_outputs(shares: Iterable[dict[str, JsonValue]]) -> dict[str, dict[str, JsonValue]]:
    """The access section's shares by resource id, the fields ``fetch_access`` reads; the
    ACEs in one order (Gold records carry no product order)."""
    found: dict[str, dict[str, JsonValue]] = {}
    for share in shares:
        kept = {k: share.get(k) for k in SHARE_FIELDS}
        acl = kept.get("acl")
        if isinstance(acl, list):
            kept["acl"] = sorted(acl, key=lambda a: json.dumps(a, sort_keys=True))
        found[str(share.get("resourceId"))] = kept
    return found


async def _directory_runner() -> ConnectorRunner:
    return (await _registry()).runner(UebaSources().directory)


async def _legacy_shares(context: "EquivalenceContext") -> dict[str, dict[str, JsonValue]]:
    from vibesoar_worker.enrichment.sections import _shares

    async def none() -> None:
        return None

    del context
    return share_outputs(await _shares(await _directory_runner(), memberships=none))


async def _gold_shares(context: "EquivalenceContext") -> dict[str, dict[str, JsonValue]]:
    from vibesoar_contracts.capability_data import MembershipRecord
    from vibesoar_worker.capability_data.runtime import last_read, read_degraded
    from vibesoar_worker.enrichment.sections import _shares

    runner = await _directory_runner()
    if read_degraded(await last_read(context.sessions, runner.connector_id), False, context.now):
        msg = "the directory has no current scheduled read"
        raise DirectoryUnavailableError(msg)
    records = [
        MembershipRecord.model_validate(r.model_dump())
        for r in await context.gold.records("memberships")
    ]

    async def memberships() -> list[MembershipRecord]:
        return records

    return share_outputs(await _shares(runner, memberships=memberships))


def register_consumer() -> None:
    """Register the consumers of this issue's Gold for their equivalence runs (idempotent):
    UEBA's observations and the access section's shares (Identity; its module may change
    only ``_shares``, so it is registered here). Their Gold side needs the sources'
    scheduled reads: while a capability is ``legacy`` they run only when it is opted in
    (``VIBESOAR_SILVER_SCHEDULE_SHADOW``); without them Gold says the sources are degraded
    and the run fails."""
    from vibesoar_worker.capability_data import Consumer, register

    register(Consumer(CONSUMER, Capability.UEBA, _legacy_outputs, _gold_outputs))
    register(Consumer(SHARES_CONSUMER, Capability.IDENTITY, _legacy_shares, _gold_shares))


register_consumer()
