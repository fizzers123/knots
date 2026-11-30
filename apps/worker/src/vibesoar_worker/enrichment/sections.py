"""The seven context sections and the product adapters that fill them.

A section is one or more *parts*; each part reads one connector through its SDK runner
(timeouts, circuit breaker, validation, redaction). A part that fails makes its section
``degraded``; the other sections never notice (NFR-12).

Per-subject refusals (``HTTP 404`` for a device the product does not know) do not degrade
the section: the product answered, so the subject is listed under ``notFound`` instead.
Malformed answers (``InvalidConnectorResponseError``) still degrade it.
"""

import asyncio
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorRunner,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    SdkError,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind, EntityKind
from vibesoar_contracts.ids import TICKET_ID_PATTERN
from vibesoar_worker.enrichment.graph import AddressBook, rule_snapshot
from vibesoar_worker.enrichment.subjects import Subjects

if TYPE_CHECKING:
    from vibesoar_contracts.capability_data import MembershipRecord
    from vibesoar_worker.enrichment.gold import Findings, Verdicts

Item = dict[str, JsonValue]
PartFetch = Callable[[ConnectorRunner, Subjects], Awaitable[Item]]

TIMELINE_LIMIT = 50
TRAFFIC_LIMIT = 200
SIGN_IN_LIMIT = 20
CAMPAIGN_LIMIT = 50
ITEM_LIMIT = 50
"""Lists in section data are capped; the full record stays in the product."""

_TICKET_ID = re.compile(TICKET_ID_PATTERN)


@dataclass(frozen=True)
class Part:
    connector_id: str
    fetch: PartFetch


@dataclass(frozen=True)
class SectionSpec:
    kind: ContextSectionKind
    parts: tuple[Part, ...]
    needs: EntityKind
    """Without a subject of this kind there is nothing to look up (``unavailable``)."""
    nothing_message: str
    after: tuple[ContextSectionKind, ...] = ()
    """Sections whose discoveries this one waits for (bounded by the pivot wait)."""


def _text(value: JsonValue | None) -> str | None:
    return value if isinstance(value, str) and value else None


def _int(value: JsonValue | None) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _dict(value: JsonValue | None) -> Item:
    return value if isinstance(value, dict) else {}


def _dicts(value: JsonValue | None) -> list[Item]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _names(value: JsonValue | None) -> list[JsonValue]:
    """FortiOS lists such as ``[{"name": "SMB"}]`` as plain names."""
    return [name for item in _dicts(value) if (name := _text(item.get("name"))) is not None]


def _json(items: list[Item]) -> list[JsonValue]:
    return list(items[:ITEM_LIMIT])


def ticket_link(object_id: str, request_id: str | None) -> JsonValue:
    """A provenance link: the object and the request ticket that created or granted it."""
    if request_id is None or not _TICKET_ID.match(request_id):
        return None
    return {"objectId": object_id, "requestTicketId": request_id}


async def _items(
    runner: ConnectorRunner, kind: str, params: Mapping[str, JsonValue]
) -> list[Item] | None:
    """Query items, or ``None`` if the product refused this subject (404, 400)."""
    try:
        result = await runner.query(kind, params)
    except InvalidConnectorResponseError:
        raise
    except PermanentConnectorError:
        return None
    return list(result.items)


async def _list(runner: ConnectorRunner, kind: str, params: Mapping[str, JsonValue]) -> list[Item]:
    return await _items(runner, kind, params) or []


async def _first(
    runner: ConnectorRunner, kind: str, params: Mapping[str, JsonValue]
) -> Item | None:
    items = await _items(runner, kind, params)
    return items[0] if items else None


async def _all[T](*calls: Awaitable[T]) -> list[T]:
    """Run calls concurrently and wait for all of them, then raise the first failure."""
    results = await asyncio.gather(*calls, return_exceptions=True)
    values: list[T] = []
    for result in results:
        if isinstance(result, BaseException):
            raise result
        values.append(result)
    return values


def _pivot_machine(subjects: Subjects, device: str, machine: Item) -> None:
    for user in _dicts(machine.get("loggedOnUsers")):
        if (name := _text(user.get("accountName"))) is not None:
            subjects.add(f"user:{name}")
    if (ip := _text(machine.get("lastIpAddress"))) is not None:
        subjects.set_device_ip(device, ip, prefer=False)


def _pivot_alert(subjects: Subjects, alert: Item) -> None:
    if (name := _text(_dict(alert.get("relatedUser")).get("userName"))) is not None:
        subjects.add(f"user:{name}")
    for evidence in _dicts(alert.get("evidence")):
        match evidence.get("entityType"):
            case "User":
                if (name := _text(evidence.get("accountName"))) is not None:
                    subjects.add(f"user:{name}")
            case "File":
                if (sha := _text(evidence.get("sha256"))) is not None:
                    subjects.add(f"file:{sha}")
            case "MailMessage":
                if (mail := _text(evidence.get("networkMessageId"))) is not None:
                    subjects.add(f"mail:{mail}")
            case "Ip":
                if (ip := _text(evidence.get("ipAddress"))) is not None:
                    subjects.add(f"ip:{ip}")
            case _:
                pass


async def fetch_endpoint(runner: ConnectorRunner, subjects: Subjects) -> Item:
    devices: list[JsonValue] = []
    not_found: list[JsonValue] = []
    for device in subjects.ids(EntityKind.DEVICE):
        machine = await _first(runner, "device", {"deviceId": device})
        if machine is None:
            not_found.append(device)
            continue
        alerts, actions, timeline = await _all(
            _list(runner, "alerts", {"deviceId": device}),
            _list(runner, "machine_actions", {"deviceId": device}),
            _list(runner, "device_timeline", {"deviceId": device, "limit": TIMELINE_LIMIT}),
        )
        _pivot_machine(subjects, device, machine)
        for alert in alerts:
            _pivot_alert(subjects, alert)
        devices.append(
            {
                "deviceId": device,
                "isolated": machine.get("isolationState") == "Isolated",
                "riskScore": machine.get("riskScore"),
                "machine": machine,
                "alerts": _json(alerts),
                "machineActions": _json(actions),
                "timeline": _json(timeline),
            }
        )
    return {"devices": devices, "notFound": not_found}


async def fetch_nac(runner: ConnectorRunner, subjects: Subjects) -> Item:
    hosts: list[JsonValue] = []
    not_found: list[JsonValue] = []
    for device in subjects.ids(EntityKind.DEVICE):
        host = await _first(runner, "host", {"deviceId": device})
        if host is None:
            not_found.append(device)
            continue
        if (ip := _text(host.get("ipAddress"))) is not None:
            subjects.set_device_ip(device, ip, prefer=True)
        hosts.append(
            {
                "deviceId": device,
                "zoneId": host.get("zoneId"),
                "vlan": host.get("vlan"),
                "quarantined": host.get("quarantined"),
                "ipAddress": host.get("ipAddress"),
                "switch": host.get("switch"),
                "port": host.get("port"),
                "posture": host.get("posture"),
                "host": host,
            }
        )
    return {"nac": hosts, "nacNotFound": not_found}


def _rule(match: Item, rule_id: str) -> Item:
    provenance = _dict(match.get("provenance"))
    request = _text(provenance.get("requestTicketId"))
    link = ticket_link(rule_id, request)
    return {
        "entityId": rule_id,
        "policyId": match.get("policyid"),
        "name": match.get("name"),
        "firewall": match.get("firewall"),
        "srcZones": _names(match.get("srcintf")),
        "dstZones": _names(match.get("dstintf")),
        "sources": _names(match.get("srcaddr")),
        "destinations": _names(match.get("dstaddr")),
        "services": _names(match.get("service")),
        "action": match.get("action"),
        "status": match.get("status"),
        "hitCount": match.get("hitCount"),
        "lastHit": match.get("lastHit"),
        "comments": match.get("comments"),
        "provenance": provenance,
        "provenanceLink": link,
        "orphaned": link is None,
    }


async def fetch_firewall(runner: ConnectorRunner, subjects: Subjects) -> Item:
    paths: dict[tuple[str, str, int | None, int | None], Item] = {}
    without_ip: list[JsonValue] = []
    for device in subjects.ids(EntityKind.DEVICE):
        ip = subjects.device_ips.get(device)
        if ip is None:
            without_ip.append(device)
            continue
        for row in await _list(runner, "traffic_log", {"srcIp": ip, "limit": TRAFFIC_LIMIT}):
            dst = _text(row.get("dstip"))
            if dst is None:
                continue
            port, policy = _int(row.get("dstport")), _int(row.get("policyid"))
            seen = f"{_text(row.get('date')) or ''}T{_text(row.get('time')) or ''}"
            key = (device, dst, port, policy)
            path = paths.get(key)
            if path is None:
                paths[key] = {
                    "deviceId": device,
                    "srcIp": ip,
                    "dstIp": dst,
                    "dstPort": port,
                    "app": row.get("app"),
                    "policyId": policy,
                    "action": row.get("action"),
                    "sessions": 1,
                    "lastSeen": seen,
                    "ruleId": None,
                }
                continue
            path["sessions"] = (_int(path.get("sessions")) or 0) + 1
            if seen > (_text(path.get("lastSeen")) or ""):
                path["lastSeen"] = seen

    rules: dict[str, Item] = {}
    rule_paths: dict[str, list[JsonValue]] = {}
    ordered = list(paths.values())
    for index, path in enumerate(ordered):
        params: Item = {"srcIp": path["srcIp"], "dstIp": path["dstIp"]}
        if path["dstPort"] is not None:
            params["port"] = path["dstPort"]
        for match in await _list(runner, "policies_matching", params):
            rule_id = _text(match.get("entityId"))
            if rule_id is None:
                continue
            if rule_id not in rules:
                rules[rule_id] = _rule(match, rule_id)
                rule_paths[rule_id] = []
            rule_paths[rule_id].append(index)
            effective = _int(match.get("policyid")) == path["policyId"]
            if effective or path["ruleId"] is None:
                path["ruleId"] = rule_id
    if rules:
        book = await _address_book(runner)
        for rule in rules.values():
            snapshot = rule_snapshot(rule, book) if book is not None else None
            if snapshot is not None:
                rule["policy"] = snapshot
    rule_items: list[JsonValue] = [
        {**rule, "paths": rule_paths[rule_id]}
        for rule_id, rule in sorted(rules.items(), key=lambda kv: _int(kv[1]["policyId"]) or 0)
    ]
    return {
        "paths": list(ordered[:ITEM_LIMIT]),
        "rules": rule_items,
        "devicesWithoutIp": without_ip,
        "indicatorTraffic": await _indicator_traffic(runner, subjects),
    }


async def _address_book(runner: ConnectorRunner) -> AddressBook | None:
    """The firewall's address objects, so each rule carries its normalized ``policy``
    (BD-006: the snapshot the entity graph gets for a rule it does not know yet). Best
    effort: without them the rules are shown as before and the section is not degraded."""
    try:
        result = await runner.query("address_objects", {})
    except (ConnectorError, SdkError):
        return None
    return AddressBook(result.items)


async def _indicator_traffic(runner: ConnectorRunner, subjects: Subjects) -> list[JsonValue]:
    """Sessions towards the ticket's IP indicators (for example the C2 reached through the
    proxy), grouped per source, destination, port and rule. Kept apart from ``paths`` and
    ``rules``: those are the device's own paths; a relay such as the proxy is not. The IP
    of a device of the ticket is left out: it is already in that device's paths."""
    device_of = {ip: device for device, ip in subjects.device_ips.items()}
    grouped: dict[tuple[str, str, int | None, int | None], Item] = {}
    for ip in subjects.keys(EntityKind.IP):
        if ip in device_of:
            continue
        for row in await _list(runner, "traffic_log", {"dstIp": ip, "limit": TRAFFIC_LIMIT}):
            src = _text(row.get("srcip"))
            if src is None:
                continue
            port, policy = _int(row.get("dstport")), _int(row.get("policyid"))
            seen = f"{_text(row.get('date')) or ''}T{_text(row.get('time')) or ''}"
            key = (src, ip, port, policy)
            item = grouped.get(key)
            if item is None:
                grouped[key] = {
                    "srcIp": src,
                    "srcDeviceId": device_of.get(src),
                    "dstIp": ip,
                    "indicatorId": f"ip:{ip}",
                    "dstPort": port,
                    "app": row.get("app"),
                    "policyId": policy,
                    "action": row.get("action"),
                    "sessions": 1,
                    "lastSeen": seen,
                }
                continue
            item["sessions"] = (_int(item.get("sessions")) or 0) + 1
            if seen > (_text(item.get("lastSeen")) or ""):
                item["lastSeen"] = seen
    return list(list(grouped.values())[:ITEM_LIMIT])


async def fetch_email(runner: ConnectorRunner, subjects: Subjects) -> Item:
    mails = subjects.ids(EntityKind.MAIL)
    messages: list[JsonValue] = []
    not_found: list[JsonValue] = []
    senders: dict[str, None] = {}
    for mail in mails:
        message = await _first(runner, "message", {"messageId": mail})
        if message is None:
            not_found.append(mail)
            continue
        for attachment in _dicts(message.get("attachments")):
            if (sha := _text(attachment.get("sha256"))) is not None:
                subjects.add(f"file:{sha}")
        if (sender := _text(message.get("senderFromAddress"))) is not None:
            senders[sender] = None
        messages.append({"mailId": mail, "message": message})

    campaign: list[JsonValue] = []
    for sender in senders:
        for other in await _list(runner, "messages_by_sender", {"sender": sender}):
            network_id = _text(other.get("networkMessageId"))
            mail_id = f"mail:{network_id}" if network_id is not None else None
            campaign.append(
                {
                    "mailId": mail_id,
                    "sender": sender,
                    "recipient": other.get("recipientEmailAddress"),
                    "subject": other.get("subject"),
                    "receivedDateTime": other.get("receivedDateTime"),
                    "deliveryAction": other.get("deliveryAction"),
                    "latestDeliveryLocation": other.get("latestDeliveryLocation"),
                    "onThisTicket": mail_id in mails,
                }
            )
    return {
        "messages": messages,
        "campaign": campaign[:CAMPAIGN_LIMIT],
        "notFound": not_found,
    }


_VERDICT_RANK = {"malicious": 3, "suspicious": 2, "no_threats": 1}


async def fetch_sandbox(
    runner: ConnectorRunner, subjects: Subjects, verdicts: "Verdicts | None" = None
) -> Item:
    """**Gold (NB-092).** With the Sandbox switch on ``gold`` and its evidence naming this
    consumer (``enrichment.gold``), a file's report is its Gold verdict
    (``sample_verdicts``); a file Gold has no verdict of is asked as today. ``verdicts``
    replaces the lookup (the equivalence shadow, tests); ``None`` from it is today's read."""
    from vibesoar_worker.enrichment import gold

    shas = subjects.keys(EntityKind.FILE)
    known = await (verdicts or gold.stored_verdicts)(runner.connector_id, shas)
    reports: list[JsonValue] = []
    not_analysed: list[JsonValue] = []
    worst: str | None = None
    for sha in shas:
        record = known.get(sha) if known is not None else None
        report = (
            gold.report_item(record)
            if record is not None
            else await _first(runner, "analysis", {"sha256": sha})
        )
        if report is None:
            not_analysed.append(sha)
            continue
        verdict = _text(report.get("verdict"))
        if verdict is not None and _VERDICT_RANK.get(verdict, 0) > _VERDICT_RANK.get(
            worst or "", 0
        ):
            worst = verdict
        reports.append({"fileId": f"file:{sha}", "sha256": sha, "report": report})
    return {"verdict": worst, "reports": reports, "notAnalysed": not_analysed}


_RISK_RANK = {"high": 3, "medium": 2, "low": 1, "none": 0}


async def fetch_identity(runner: ConnectorRunner, subjects: Subjects) -> Item:
    users: list[JsonValue] = []
    not_found: list[JsonValue] = []
    highest = "none"
    for login in subjects.keys(EntityKind.USER):
        user = await _first(runner, "user", {"userId": login})
        if user is None:
            not_found.append(f"user:{login}")
            continue
        risky, sign_ins = await _all(
            _list(runner, "risky_user", {"userId": login}),
            _list(runner, "sign_ins", {"userId": login, "limit": SIGN_IN_LIMIT}),
        )
        level = _text(user.get("riskLevel")) or "none"
        if _RISK_RANK.get(level, 0) > _RISK_RANK[highest]:
            highest = level
        risky_sign_ins = [
            s for s in sign_ins if _text(s.get("riskLevelDuringSignIn")) not in (None, "none")
        ]
        users.append(
            {
                "userId": f"user:{login}",
                "riskLevel": level,
                "riskState": user.get("riskState"),
                "user": user,
                "risk": risky[0] if risky else None,
                "signIns": _json(sign_ins),
                "riskySignIns": len(risky_sign_ins),
            }
        )
    return {"riskLevel": highest, "users": users, "notFound": not_found}


SEVERITIES = ("critical", "high", "medium", "low", "info")


async def fetch_vulnerabilities(
    runner: ConnectorRunner, subjects: Subjects, scanner: "Findings | None" = None
) -> Item:
    """**Gold (NB-092).** With the Ticketing switch on ``gold`` and its evidence naming this
    consumer (``enrichment.gold``), a device the scanner's newest read lists gets its Gold
    findings (``vulnerabilities``) that read still lists; any other device is asked as
    today. ``scanner`` replaces the lookup (the equivalence shadow, tests); ``None`` from
    it is today's read."""
    from vibesoar_worker.enrichment import gold

    asked = subjects.ids(EntityKind.DEVICE)
    known = await (scanner or gold.stored_findings)(runner.connector_id, asked)
    devices: list[JsonValue] = []
    not_found: list[JsonValue] = []
    summary: dict[str, int] = dict.fromkeys(SEVERITIES, 0)
    exploitable = 0
    for device in asked:
        findings: list[Item] | None
        if known is not None and device in known.assets:
            asset = known.assets[device]
            findings = [gold.finding_item(r, asset) for r in known.findings.get(device, ())]
        else:
            findings = await _items(runner, "asset_vulnerabilities", {"deviceId": device})
        if findings is None:
            not_found.append(device)
            continue
        for finding in findings:
            severity = _text(finding.get("severity"))
            if severity in summary:
                summary[severity] += 1
            if finding.get("exploitAvailable") is True:
                exploitable += 1
        devices.append({"deviceId": device, "findings": _json(findings)})
    summary_json: Item = dict(summary)
    return {
        "summary": summary_json,
        "exploitable": exploitable,
        "devices": devices,
        "notFound": not_found,
    }


_ACCOUNT_FIELDS = (
    "displayName",
    "userPrincipalName",
    "department",
    "title",
    "company",
    "enabled",
    "pwdLastSet",
    "mustChangePasswordAtNextLogon",
)
"""The directory account's fields the access section keeps. ``company`` is the legal entity
of an insider case's subject (AN-026, ADR 0029 IRG8)."""


Memberships = Callable[[], Awaitable["Sequence[MembershipRecord] | None"]]
"""Identity's Gold ``share_access`` memberships of the directory, or ``None`` for today's
read (NB-041)."""


async def _shares(runner: ConnectorRunner, memberships: Memberships | None = None) -> list[Item]:
    """Resources and their ACLs. The AD mock offers them through its inventory.

    **Gold (NB-041).** With the Identity switch on ``gold`` (read only where this process
    runs a Gold runtime) they come from Identity's Gold ``memberships`` (``share_access``
    of this directory, ``capabilities/identity/gold.ipynb``) instead: one item per share
    with its ACEs (the group as the ACE names it, the product's rights), its request and
    its data owner, which is all ``fetch_access`` reads of it: only what the directory's
    latest inventory read holds (``seenAt``), shares in its order and ACEs in the ACL's
    order (``position``), each ACE's rights as the product sent them. A directory whose
    latest scheduled read failed or is older than three intervals fails the part as today's
    failed read does (the section is ``degraded``); the switch unreadable is today's read.
    ``memberships`` replaces the lookup (the equivalence shadow, tests)."""
    from datetime import UTC, datetime

    from sqlalchemy.exc import SQLAlchemyError

    from vibesoar_connector_sdk import ConnectorUnavailableError

    async def from_gold() -> "Sequence[MembershipRecord] | None":
        from vibesoar_contracts.capability_data import MembershipRecord
        from vibesoar_contracts.enums import Capability
        from vibesoar_contracts.notebooks import CapabilitySwitchMode, DatasetInput
        from vibesoar_layers.datasets import DatasetReader, PageCursor
        from vibesoar_layers.datasets.reader import MAX_PAGE
        from vibesoar_worker.capability_data.runtime import (
            consumer_sessions,
            last_read,
            read_degraded,
            switch_mode,
        )

        sessions = consumer_sessions()
        if sessions is None:
            return None
        try:
            if await switch_mode(sessions, Capability.IDENTITY) is not CapabilitySwitchMode.GOLD:
                return None
        except (SQLAlchemyError, OSError):
            return None
        ref = "gold.identity.memberships"
        reader = DatasetReader(Capability.IDENTITY, [DatasetInput(dataset=ref)])
        found: list[MembershipRecord] = []
        try:
            row = await last_read(sessions, runner.connector_id)
            if read_degraded(row, False, datetime.now(UTC)):
                msg = f"{runner.connector_id}: shares not current (scheduled read failed or late)"
                raise ConnectorUnavailableError(msg)
            after: PageCursor | None = None
            async with sessions() as session, session.begin():
                while True:
                    page = await reader.read_as(
                        session, ref, MembershipRecord, after=after, limit=MAX_PAGE
                    )
                    found.extend(r.record for r in page.records)
                    if page.next is None:
                        break
                    after = page.next
        except (SQLAlchemyError, OSError) as error:
            msg = f"{runner.connector_id}: shares unavailable ({type(error).__name__})"
            raise ConnectorUnavailableError(msg) from None
        return found

    records = await (memberships or from_gold)()
    if records is None:
        return [
            {"resourceId": item.entity_id, "name": item.display_name, **item.attributes}
            for item in await runner.fetch_inventory()
            if item.kind is EntityKind.SHARE
        ]
    mine = [r for r in records if r.source_id == runner.connector_id and r.kind == "share_access"]
    latest_read = max((r.seen_at for r in mine if r.seen_at is not None), default=None)
    current = [r for r in mine if r.seen_at == latest_read]
    shares: dict[str, Item] = {}
    aces: dict[str, list[tuple[int, Item]]] = {}
    places: dict[str, tuple[bool, int, str]] = {}
    for record in current:
        owner = record.data_owner_id
        shares.setdefault(
            record.target_id,
            {
                "resourceId": record.target_id,
                "name": record.target_name,
                "requestTicketId": record.granted_by_request_id,
                "dataOwnerId": None if owner is None else owner.partition(":")[2],
            },
        )
        places[record.target_id] = (
            record.position is None,
            record.position or 0,
            record.target_id,
        )
        group = record.member_name or record.member_id.partition(":")[2]
        for grant in record.grants:
            rights: JsonValue = (
                grant.rights if isinstance(grant.rights, str) else list[JsonValue](grant.rights)
            )
            aces.setdefault(record.target_id, []).append(
                (grant.position, {"group": group, "rights": rights})
            )
    return [
        {**shares[key], "acl": [ace for _, ace in sorted(aces.get(key, []), key=lambda a: a[0])]}
        for key in sorted(shares, key=lambda k: places[k])
    ]


async def fetch_access(runner: ConnectorRunner, subjects: Subjects) -> Item:
    users: list[JsonValue] = []
    not_found: list[JsonValue] = []
    shares: list[Item] | None = None
    for login in subjects.keys(EntityKind.USER):
        account = await _first(runner, "user", {"userId": login})
        if account is None:
            not_found.append(f"user:{login}")
            continue
        memberships = await _list(runner, "user_groups", {"userId": login})
        groups: list[JsonValue] = []
        by_name: dict[str, Item] = {}
        for membership in memberships:
            group = _text(membership.get("groupId"))
            if group is None:
                continue
            group_id = f"group:{group}"
            request = _text(membership.get("grantedByRequestId"))
            link = ticket_link(group_id, request)
            entry: Item = {
                "groupId": group_id,
                "groupName": membership.get("groupName"),
                "grantedByRequestId": request,
                "provenanceLink": link,
                "orphaned": link is None,
            }
            groups.append(entry)
            if (name := _text(membership.get("groupName"))) is not None:
                by_name[name.lower()] = entry
        resources: list[JsonValue] = []
        if by_name:
            if shares is None:
                shares = await _shares(runner)
            for share in shares:
                for ace in _dicts(share.get("acl")):
                    granted = by_name.get((_text(ace.get("group")) or "").lower())
                    if granted is None:
                        continue
                    resource_id = _text(share.get("resourceId")) or ""
                    resource_request = _text(share.get("requestTicketId"))
                    resources.append(
                        {
                            "resourceId": resource_id,
                            "name": share.get("name"),
                            "rights": ace.get("rights"),
                            "viaGroupId": granted["groupId"],
                            "grantedByRequestId": granted["grantedByRequestId"],
                            "provenanceLink": granted["provenanceLink"],
                            "resourceProvenanceLink": ticket_link(resource_id, resource_request),
                            "dataOwnerId": share.get("dataOwnerId"),
                        }
                    )
        account_summary: Item = {key: account.get(key) for key in _ACCOUNT_FIELDS}
        users.append(
            {
                "userId": f"user:{login}",
                "account": account_summary,
                "groups": groups,
                "resources": resources,
            }
        )
    return {"users": users, "notFound": not_found}


E = ContextSectionKind

SECTIONS: tuple[SectionSpec, ...] = (
    SectionSpec(
        E.ENDPOINT,
        (Part("defender-endpoint", fetch_endpoint),),
        EntityKind.DEVICE,
        "No device on this ticket.",
    ),
    SectionSpec(
        E.NETWORK,
        (Part("fortinac", fetch_nac), Part("fortigate", fetch_firewall)),
        EntityKind.DEVICE,
        "No device on this ticket.",
        after=(E.ENDPOINT,),
    ),
    SectionSpec(
        E.EMAIL,
        (Part("defender-office", fetch_email),),
        EntityKind.MAIL,
        "No mail on this ticket.",
        after=(E.ENDPOINT,),
    ),
    SectionSpec(
        E.SANDBOX,
        (Part("anyrun", fetch_sandbox),),
        EntityKind.FILE,
        "No file on this ticket.",
        after=(E.ENDPOINT, E.EMAIL),
    ),
    SectionSpec(
        E.IDENTITY_RISK,
        (Part("entra-id", fetch_identity),),
        EntityKind.USER,
        "No user on this ticket.",
        after=(E.ENDPOINT,),
    ),
    SectionSpec(
        E.VULNERABILITIES,
        (Part("tenable", fetch_vulnerabilities),),
        EntityKind.DEVICE,
        "No device on this ticket.",
    ),
    SectionSpec(
        E.ACCESS,
        (Part("active-directory", fetch_access),),
        EntityKind.USER,
        "No user on this ticket.",
        after=(E.ENDPOINT,),
    ),
)
"""One spec per ``ContextSectionKind``, in display order. Another product (CrowdStrike
instead of Defender, say) is a different adapter in a different spec set."""
