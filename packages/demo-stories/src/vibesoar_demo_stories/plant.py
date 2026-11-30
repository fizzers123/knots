"""Planting: write a story into the in-process mock world (``MockSuite`` + ``SourceSuite``).

``plant(story, start, suite, sources)`` adds the story's world (directory accounts, groups,
shares, hosts in Defender, FortiNAC and Tenable, firewall objects) and then every timeline
event at ``start + offset``, in the product's own shape: the source items are published
``delay`` after the product saw them, so an intake reading the sources with a cursor picks
them up when they appear. Hosts, people and objects shared by several stories are added
once (the hooks are idempotent); an event is planted once (a second plant of the same
story into the same suite is refused, like a scenario replay).

External ids are deterministic and carry the story key: ``<prefix>-story-<story id>-<key>``
(for reported mails the Message-ID does, because the "Report phishing" id is a hash).
"""

import hashlib
import json
import uuid
from collections.abc import Callable, MutableMapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal, Protocol

from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import Payload, iso
from vibesoar_connectors_mock.scenario import SCENARIOS, apply_scenario
from vibesoar_connectors_mock.sources import SourceSuite
from vibesoar_connectors_mock.sources.rhythm import zurich_offset
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.base import JsonValue
from vibesoar_demo_stories.model import (
    SIGNAL_SOURCES,
    DlpEvent,
    EndpointAlertEvent,
    EndpointEvent,
    EntraRiskEvent,
    Event,
    FortiLogEvent,
    HostSpec,
    IsolationEvent,
    MailEvent,
    OfficeAlertEvent,
    ReportedMailEvent,
    SandboxEvent,
    ScenarioEvent,
    SentinelAlertEvent,
    SignalEvent,
    SignInEvent,
    Story,
    TrafficEvent,
    XdrAlertEvent,
)

NAMESPACE = uuid.UUID("0b8f6c1e-2d4a-4e7b-9c3f-5a1d7e9b2c40")
"""Namespace of the stories' deterministic UUIDs (uuid5)."""

Planter = Callable[[MockSuite, SourceSuite, datetime], None]
"""What LV-010's planter registry calls: ``fn(suite, sources, start)``."""


class PlanterRegistry(Protocol):
    def register(self, story_id: str, planter: Planter) -> None: ...


@dataclass
class PlantReport:
    """What a plant wrote: counts and ids only, never record values."""

    story_id: str
    ticket_id: str
    start: datetime
    end: datetime
    """``start + story.duration``: the last item is published then."""
    events: dict[str, int] = field(default_factory=dict)
    """Connector id -> product events written."""
    source_items: list[tuple[str, str]] = field(default_factory=list)
    """(source id, event id) of every published source item, in timeline order."""

    def count(self, connector_id: str, n: int = 1) -> None:
        self.events[connector_id] = self.events.get(connector_id, 0) + n


def story_uuid(*parts: str) -> str:
    return str(uuid.uuid5(NAMESPACE, "/".join(parts)))


def external_id(story: Story, prefix: str, key: str) -> str:
    """``<prefix>-story-<story id>-<key>``: deterministic and carrying the story key."""
    return f"{prefix}-story-{story.id}-{key}"


def machine_id(host_name: str) -> str:
    """Defender's 40 hex digit machine id of a story host (stable)."""
    return hashlib.sha256(f"mde:{host_name.lower()}".encode()).hexdigest()[:40]


class World:
    """Lookups the planter needs: the CMDB's hosts (names, IPs, domains)."""

    def __init__(self, suite: MockSuite) -> None:
        self.hosts: dict[str, Payload] = {
            str(host["name"]): host for host in suite.servicenow_cmdb.hosts
        }

    def host(self, name: str) -> Payload:
        found = self.hosts.get(name)
        if found is None:
            msg = f"host {name} is not in the CMDB"
            raise KeyError(msg)
        return found

    def ip(self, name: str) -> str:
        return str(self.host(name)["ip_address"])

    def fqdn(self, name: str) -> str:
        return str(self.host(name)["fqdn"])

    def domain(self, name: str) -> str:
        return self.fqdn(name).split(".", 1)[1]

    def site(self, name: str) -> str:
        return name.split("-")[1][:2]

    def address(self, value: str) -> tuple[str, str]:
        """(entity id, IP) of a CMDB host name or an IP address."""
        if value in self.hosts:
            return f"device:{value.lower()}", self.ip(value)
        return f"ip:{value}", value


def _plant_world(story: Story, suite: MockSuite, world: World) -> None:
    ad, entra = suite.active_directory, suite.entra_id
    for group in story.groups:
        ad.add_group(group.id, group.name, group.description)
    for person in story.people:
        ad.add_user(
            person.login, person.display_name, person.department, person.title, office=person.office
        )
        if person.entra:
            entra.add_user(person.login, person.display_name, person.department, person.title)
        for membership in person.groups:
            ad.add_membership(person.login, membership.group, membership.request)
    for share in story.shares:
        ad.add_share(
            share.id,
            share.name,
            server=share.server,
            path=share.path,
            acl=[(ace.group, ace.rights) for ace in share.acl],
            data_owner_id=share.data_owner,
            request_ticket_id=share.request,
        )
    for host in story.hosts:
        _plant_host(host, suite, world)
    for address in story.addresses:
        suite.fortigate.add_address(address.name, address.subnet, address.comment)
    for policy in story.policies:
        provenance: Payload = {
            "requestTicketId": policy.provenance.request_ticket_id,
            "businessOwnerId": policy.provenance.business_owner_id,
            "technicalOwnerGroupId": policy.provenance.technical_owner_group_id,
            "reason": policy.provenance.reason,
        }
        suite.fortigate.add_policy(
            policy.id,
            name=policy.name,
            src_zone=policy.src_zone,
            dst_zone=policy.dst_zone,
            sources=list(policy.sources),
            destinations=list(policy.destinations),
            services=list(policy.services),
            action=policy.action,
            comments=policy.comments,
            provenance=provenance,
            zone_id=policy.zone,
            status=policy.status,
            hit_count=policy.hits,
        )


def _plant_host(host: HostSpec, suite: MockSuite, world: World) -> None:
    ip = world.ip(host.name)
    if host.defender is not None:
        suite.defender_endpoint.add_machine(
            host.device,
            machine_id=machine_id(host.name),
            name=host.name,
            ip=ip,
            os_platform=host.defender.os_platform,
            group=host.defender.group,
            user=host.defender.user,
            domain=world.domain(host.name),
            tags=(world.site(host.name),),
            exposure=host.defender.exposure,
        )
    if host.nac is not None:
        suite.fortinac.add_host(
            host.device,
            name=host.name,
            ip=ip,
            mac=host.nac.mac,
            switch=host.nac.switch,
            port=host.nac.port,
            vlan=host.nac.vlan,
            user=host.nac.user,
            zone_id=host.nac.zone,
            connection_type=host.nac.connection,
            posture=host.nac.posture,
        )
    if host.tenable is not None:
        spec = host.tenable
        suite.tenable.add_asset(
            host.device,
            {
                "uuid": story_uuid("tenable", host.name),
                "hostname": host.name,
                "fqdn": world.fqdn(host.name),
                "ipv4": ip,
                "operatingSystem": spec.operating_system,
                "lastScanTime": spec.last_scan,
                "acr": spec.acr,
                "aes": spec.aes,
            },
        )
        for finding in spec.findings:
            cves: list[JsonValue] = list(finding.cves)
            suite.tenable.add_finding(
                host.device,
                {
                    "pluginId": finding.plugin_id,
                    "pluginName": finding.plugin_name,
                    "cve": cves,
                    "entityId": finding.entity_id,
                    "applicationId": None,
                    "installedVersion": finding.installed_version,
                    "fixedVersion": finding.fixed_version,
                    "severity": finding.severity,
                    "cvssV3BaseScore": finding.cvss,
                    "vpr": finding.vpr,
                    "exploitAvailable": finding.exploit_available,
                    "cisaKnownExploited": finding.kev,
                    "state": "ACTIVE",
                    "firstFound": finding.first_found,
                    "lastFound": spec.last_scan,
                    "path": finding.path,
                },
            )


def _upn(login: str) -> str:
    return demo.upn(login)


def _entities(*groups: list[str]) -> list[str]:
    return list(dict.fromkeys(e for group in groups for e in group))


def _product_event(story: Story, event: Event, at: datetime, suite: MockSuite, world: World) -> str:
    """Write one product event; returns the connector id that holds it."""
    event_id = external_id(story, "evt", event.key)
    match event:
        case EndpointEvent():
            details: Payload = {"actionType": event.action_type, **event.details}
            suite.defender_endpoint.record_device_event(
                event_id, f"device:{event.device.lower()}", at, list(event.entities), details
            )
            return "defender-endpoint"
        case EndpointAlertEvent():
            alert: Payload = {
                "id": event.alert_id,
                "title": event.title,
                "severity": event.severity,
                "status": "New",
                "category": event.category,
                "detectionSource": "WindowsDefenderAtp",
                "threatFamilyName": event.threat_family,
                "firstEventTime": iso(at),
                "lastEventTime": iso(at),
                "mitreTechniques": list(event.techniques),
                "evidence": list(event.evidence),
            }
            suite.defender_endpoint.raise_alert(
                event_id,
                f"device:{event.device.lower()}",
                at,
                list(event.entities),
                alert,
                publish=event.publish,
            )
            return "defender-endpoint"
        case IsolationEvent():
            suite.defender_endpoint.auto_isolate(
                f"device:{event.device.lower()}", at, event.comment, event_id=event_id
            )
            return "defender-endpoint"
        case TrafficEvent():
            src, dst = world.address(event.src), world.address(event.dst)
            for n in range(event.repeat):
                suite.fortigate.log_traffic(
                    f"{event_id}-{n:02d}",
                    at + event.every * n,
                    f"firewall_rule:fw-zh-01-{event.policy}",
                    src,
                    dst,
                    event.port,
                    event.app,
                    event.sent_bytes,
                )
            return "fortigate"
        case SignInEvent():
            suite.entra_id.record_sign_in(
                event_id,
                event.login,
                at,
                event.ip,
                success=event.success,
                risk=event.risk,
                location=event.location,
            )
            return "entra-id"
        case MailEvent():
            _plant_mail(story, event, at, suite)
            return "defender-office"
        case SandboxEvent():
            iocs: list[JsonValue] = list(event.iocs)
            tags: list[JsonValue] = list(event.tags)
            report: Payload = {
                "taskId": story_uuid("anyrun", story.id, event.key),
                "environment": "win11-x64",
                "mainObject": {
                    "filename": event.file_name,
                    "sha256": event.sha256,
                    "type": event.file_type,
                },
                "verdict": event.verdict,
                "score": event.score,
                "threatName": event.threat_name,
                "tags": tags,
                "mitre": [],
                "iocs": iocs,
                "reportRef": f"anyrun-report-{story.id}-{event.key}",
            }
            suite.anyrun.add_report(event_id, event.sha256, at, report, list(event.entities))
            return "anyrun"
        case ScenarioEvent():
            apply_scenario(suite, SCENARIOS[event.name], at)
            return "scenario"
        case _:
            msg = f"{story.id}: {event.kind} is not a product event"
            raise TypeError(msg)


def _plant_mail(story: Story, event: MailEvent, at: datetime, suite: MockSuite) -> None:
    sender_domain = event.sender.rsplit("@", 1)[1]
    attachments: list[JsonValue] = [
        {
            "fileName": a.file_name,
            "fileType": a.file_type,
            "sha256": a.sha256,
            "fileSize": a.file_size,
        }
        for a in event.attachments
    ]
    files = [f"file:{a.sha256}" for a in event.attachments]
    for index, delivery in enumerate(event.deliveries):
        auth: dict[str, JsonValue] = dict(event.auth)
        urls: list[JsonValue] = list(event.urls)
        threats: list[JsonValue] = list(event.threat_types)
        message: Payload = {
            "networkMessageId": delivery.network_id,
            "internetMessageId": event.internet_message_id,
            "senderFromAddress": event.sender,
            "senderIPv4": event.sender_ip,
            "recipientEmailAddress": _upn(delivery.login),
            "subject": event.subject,
            "deliveryAction": event.delivery_action,
            "originalDeliveryLocation": "Inbox" if event.delivery_action == "Delivered" else "",
            "directionality": "Inbound",
            "authentication": auth,
            "attachments": attachments,
            "urls": urls,
            "threatTypes": threats,
            "detectionMethods": [],
        }
        suite.defender_office.add_message(
            f"{external_id(story, 'evt', event.key)}-{index:02d}",
            f"mail:{delivery.network_id}",
            at + timedelta(seconds=index * 7),
            message,
            location=delivery.location,
            entity_ids=[f"domain:{sender_domain}", *files],
        )


def _iso_naive(value: datetime) -> str:
    return value.astimezone(UTC).replace(tzinfo=None).isoformat(timespec="seconds")


def source_payload(
    story: Story, event: SignalEvent, at: datetime, world: World
) -> tuple[Payload, list[str]]:
    """The raw item as the source publishes it, and its transport entity ids."""
    published = at + event.delay
    match event:
        case XdrAlertEvent():
            ext = external_id(story, "da", event.key)
            evidence: list[JsonValue] = []
            for host in event.devices:
                evidence.append(
                    {
                        "@odata.type": "#microsoft.graph.security.deviceEvidence",
                        "deviceDnsName": world.fqdn(host),
                        "mdeDeviceId": machine_id(host),
                    }
                )
            for login in event.users:
                evidence.append(
                    {
                        "@odata.type": "#microsoft.graph.security.userEvidence",
                        "userAccount": {
                            "accountName": login,
                            "domainName": demo.NETBIOS,
                            "userPrincipalName": _upn(login),
                        },
                    }
                )
            for address in event.ips:
                evidence.append(
                    {"@odata.type": "#microsoft.graph.security.ipEvidence", "ipAddress": address}
                )
            techniques: list[JsonValue] = list(event.techniques)
            payload: Payload = {
                "id": ext,
                "providerAlertId": hashlib.sha256(ext.encode()).hexdigest()[:32],
                "incidentId": str(story.ticket.number),
                "status": "new",
                "severity": event.severity,
                "classification": None,
                "title": event.title,
                "category": event.category,
                "serviceSource": event.service_source,
                "detectionSource": event.detection_source,
                "createdDateTime": iso(published),
                "firstActivityDateTime": iso(at),
                "lastUpdateDateTime": iso(published),
                "mitreTechniques": techniques,
                "evidence": evidence,
            }
            ids = _entities(
                [f"device:{h.lower()}" for h in event.devices],
                [demo.user_id(u) for u in event.users],
                [f"ip:{a}" for a in event.ips],
            )
            return payload, ids
        case SentinelAlertEvent():
            entities: list[JsonValue] = []
            for login in event.accounts:
                entities.append(
                    {
                        "$id": str(len(entities) + 2),
                        "Type": "account",
                        "Name": login,
                        "UPNSuffix": demo.MAIL_DOMAIN,
                    }
                )
            for host in event.hosts:
                entities.append(
                    {
                        "$id": str(len(entities) + 2),
                        "Type": "host",
                        "HostName": host,
                        "DnsDomain": world.domain(host),
                    }
                )
            for address in event.ips:
                entities.append({"$id": str(len(entities) + 2), "Type": "ip", "Address": address})
            payload = {
                "TenantId": demo.TENANT_ID,
                "TimeGenerated": iso(published),
                "StartTime": iso(at),
                "EndTime": iso(at + timedelta(minutes=5)),
                "SystemAlertId": external_id(story, "sentinel", event.key),
                "AlertName": event.alert_name,
                "AlertSeverity": event.severity,
                "ProviderName": "ASI Scheduled Alerts",
                "ProductName": "Azure Sentinel",
                "AlertType": story_uuid("sentinel-rule", story.id, event.key),
                "Tactics": event.tactic,
                "Techniques": json.dumps(list(event.techniques)),
                "CompromisedEntity": event.compromised_entity or "",
                "Entities": json.dumps(entities),
                "Status": "New",
            }
            ids = _entities(
                [demo.user_id(u) for u in event.accounts],
                [f"device:{h.lower()}" for h in event.hosts],
                [f"ip:{a}" for a in event.ips],
            )
            return payload, ids
        case OfficeAlertEvent():
            payload = {
                "Id": story_uuid("mdo", story.id, event.key),
                "RecordType": 40,
                "CreationTime": _iso_naive(published),
                "Operation": "AlertTriggered",
                "Workload": "SecurityComplianceCenter",
                "AlertId": external_id(story, "mdo", event.key),
                "AlertTime": _iso_naive(at),
                "Name": event.name,
                "Severity": event.severity,
                "Category": "ThreatManagement",
                "Source": "Office 365 Security and Compliance",
                "Status": "Active",
                "Data": {
                    "recipient": _upn(event.recipient),
                    "sender": event.sender,
                    "networkMessageId": event.network_message_id,
                    "deliveryAction": event.delivery_action,
                },
            }
            domain = event.sender.rsplit("@", 1)[1]
            ids = [
                demo.user_id(event.recipient),
                f"mail:{event.network_message_id}",
                f"domain:{domain}",
            ]
            return payload, ids
        case EntraRiskEvent():
            payload = {
                "id": external_id(story, "risk", event.key),
                "requestId": story_uuid("entra-request", story.id, event.key),
                "correlationId": story_uuid("entra-correlation", story.id, event.key),
                "riskEventType": event.risk_event_type,
                "riskState": "atRisk",
                "riskLevel": event.risk_level,
                "riskDetail": "none",
                "source": "IdentityProtection",
                "detectionTimingType": event.timing,
                "activity": event.activity,
                "ipAddress": event.ip,
                "location": {"city": event.city, "countryOrRegion": event.country},
                "activityDateTime": iso(at),
                "detectedDateTime": iso(at),
                "lastUpdatedDateTime": iso(published),
                "userId": story_uuid("entra-user", event.login),
                "userPrincipalName": _upn(event.login),
            }
            return payload, [demo.user_id(event.login), f"ip:{event.ip}"]
        case FortiLogEvent():
            src_id, src_ip = world.address(event.src)
            dst_id, dst_ip = world.address(event.dst)
            payload = {
                "alertid": external_id(story, "faz", event.key),
                "alerttime": int(at.timestamp()),
                "itime": int(published.timestamp()),
                "devid": "FGVM00EXAMPLE001",
                "devname": event.devname,
                "vd": "root",
                "logtype": event.logtype,
                "severity": event.severity,
                "attack": event.attack,
                "action": event.action,
                "srcip": src_ip,
                "dstip": dst_ip,
                "dstport": event.dstport,
                "proto": 6 if event.dstport else 17,
                "policyid": event.policyid,
                "user": event.user or "",
            }
            users = [demo.user_id(event.user)] if event.user else []
            return payload, _entities([src_id, dst_id], users)
        case DlpEvent():
            offset = zurich_offset(at)
            hours, minutes = divmod(int(offset.total_seconds()) // 60, 60)
            wall = (at.astimezone(UTC) + offset).replace(tzinfo=None)
            payload = {
                "incident_id": external_id(story, "DLP", event.key),
                "detected_at": f"{wall:%Y-%m-%d %H:%M:%S} +{hours:02d}{minutes:02d}",
                "published_at": iso(published),
                "policy_name": event.policy_name,
                "rule_name": event.rule_name,
                "classification_tag": event.tag,
                "channel": event.channel,
                "action": event.action,
                "severity": event.severity,
                "user": {
                    "login": f"{demo.NETBIOS}\\{event.login}",
                    "department_code": event.department_code,
                },
                "device": event.device,
                "destination": event.destination,
                "match_count": event.match_count,
            }
            return payload, [demo.user_id(event.login), f"device:{event.device.lower()}"]
        case ReportedMailEvent():
            domain = event.sender.rsplit("@", 1)[1]
            message_id = f"<story-{story.id}-{event.key}@{domain}>"
            attachments: list[JsonValue] = [
                {"name": a.file_name, "sha256": a.sha256} for a in event.attachments
            ]
            urls: list[JsonValue] = list(event.urls)
            auth: dict[str, JsonValue] = dict(event.auth)
            payload = {
                "messageId": message_id,
                "reportedBy": _upn(event.reporter),
                "reportedAt": iso(at),
                "forwardedAt": iso(published),
                "original": {
                    "from": event.sender,
                    "subject": event.subject,
                    "receivedAt": iso(at - event.received_before),
                    "urls": urls,
                    "attachments": attachments,
                    "authResults": auth,
                },
                "verdictHint": event.verdict_hint,
            }
            return payload, [demo.user_id(event.reporter), f"domain:{domain}"]


SOURCE_KINDS: dict[str, str] = {
    "xdr_alert": "alert",
    "sentinel_alert": "alert",
    "mdo_alert": "alert",
    "entra_risk": "alert",
    "dlp_incident": "alert",
    "reported_mail": "reported_mail",
}
"""Transport event kind per source event (FortiAnalyzer: traffic logs are events)."""


def _transport_kind(event: SignalEvent) -> str:
    if isinstance(event, FortiLogEvent):
        return "event" if event.logtype == "traffic" else "alert"
    return SOURCE_KINDS[event.kind]


def source_event_id(story: Story, key: str) -> str:
    """The transport id of a source item (``ConnectorEvent.id``)."""
    return external_id(story, "src", key)


SignalEvents = (
    XdrAlertEvent,
    SentinelAlertEvent,
    OfficeAlertEvent,
    EntraRiskEvent,
    FortiLogEvent,
    DlpEvent,
    ReportedMailEvent,
)


def plant(
    story: Story,
    start: datetime,
    suite: MockSuite,
    sources: SourceSuite,
    *,
    include_signals: bool = True,
    include_products: bool = True,
) -> PlantReport:
    """Write ``story`` into the suites as if it began at ``start`` (aware).

    ``include_signals=False`` plants the product data only, for a work item that stays
    seeded (enrichment then finds the context without correlation opening a second case).
    ``include_products=False`` publishes the source items only, for a story whose world
    was planted before with ``include_signals=False`` (the live reset does this for a
    detection-created case, so its signals are read after the case exists).
    """
    if start.tzinfo is None or start.utcoffset() is None:
        msg = "start must carry a time zone"
        raise ValueError(msg)
    world = World(suite)
    report = PlantReport(
        story_id=story.id, ticket_id=story.ticket_id, start=start, end=start + story.duration
    )
    if include_products:
        _plant_world(story, suite, world)
    for event in sorted(story.timeline, key=lambda e: e.at):
        at = start + event.at
        if isinstance(event, SignalEvents):
            if not include_signals:
                continue
            source_id = SIGNAL_SOURCES[event.kind]
            payload, entity_ids = source_payload(story, event, at, world)
            item_id = source_event_id(story, event.key)
            sources.get(source_id).publish(
                _transport_kind(event),
                payload,
                entity_ids=entity_ids,
                at=at + event.delay,
                event_id=item_id,
            )
            report.source_items.append((source_id, item_id))
            report.count(source_id)
            continue
        if not include_products:
            continue
        connector = _product_event(story, event, at, suite, world)
        report.count(connector, event.repeat if isinstance(event, TrafficEvent) else 1)
    return report


PlantPart = Literal["all", "world", "signals"]
PART_SUFFIX: dict[PlantPart, str] = {"all": "", "world": ".world", "signals": ".signals"}
"""Planter names per part: ``<story id>`` (everything), ``<story id>.world`` (products
only, ``include_signals=False``) and ``<story id>.signals`` (source items only)."""


def planter_name(story_id: str, part: PlantPart = "all") -> str:
    return story_id + PART_SUFFIX[part]


def planter(story: Story, part: PlantPart = "all") -> Planter:
    """The registry entry of a story (or of one part of it): ``fn(suite, sources, start)``."""

    def run(suite: MockSuite, sources: SourceSuite, start: datetime) -> None:
        plant(
            story,
            start,
            suite,
            sources,
            include_signals=part != "world",
            include_products=part != "signals",
        )

    run.__name__ = f"plant_{story.id.replace('-', '_')}{PART_SUFFIX[part].replace('.', '_')}"
    return run


def register_all(
    registry: PlanterRegistry | MutableMapping[str, Planter],
    stories: list[Story] | None = None,
) -> list[str]:
    """Register every story's planter under its id, in planting order. Returns the ids."""
    from vibesoar_demo_stories.catalog import load_stories

    chosen = stories if stories is not None else load_stories()
    for story in chosen:
        if isinstance(registry, MutableMapping):
            registry[story.id] = planter(story)
        else:
            registry.register(story.id, planter(story))
    return [story.id for story in chosen]
