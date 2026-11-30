"""Raw items in the shape each product publishes them (fictional data only).

Every builder takes a seeded generator, the time the product saw the item and when it
published it, and returns the product's own JSON: Sentinel's ``SecurityAlert`` rows (with
``Entities`` as a JSON string, as Log Analytics returns it), Graph ``alerts_v2`` for
Defender XDR, Office 365 management activity records for Defender for Office 365, Graph
``riskDetection`` for Entra ID Protection, FortiAnalyzer log records (epoch seconds), a
DLP gateway's incident export (local time with offset, numeric severity) and the
"Report phishing" mailbox reader. ``corrupt`` breaks an item the way a product or a
collector does (missing field, wrong type, truncation).

Names: logins ``u10001`` to ``u10400`` plus the demo people, laptops in Zurich and at the
EU subsidiary in Luxembourg, documentation IP ranges and ``.example`` domains only.
"""

import json
import random
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import Payload, iso
from vibesoar_connectors_mock.sources.rhythm import zurich_offset
from vibesoar_contracts.base import JsonValue

ALERT = "alert"
EVENT = "event"
REPORTED_MAIL = "reported_mail"
PORTAL_REPORT = "portal_report"


@dataclass(frozen=True)
class RawItem:
    """One item as a product publishes it: the event kind, its payload, the entities."""

    kind: str
    payload: Payload
    entity_ids: list[str]


Builder = Callable[[random.Random, datetime, datetime], RawItem]

STAFF: tuple[str, ...] = (*demo.USERS, *(f"u{10001 + i}" for i in range(400)))
LAPTOPS: tuple[str, ...] = (
    *(f"laptop-zh-{i:04d}" for i in range(1, 451)),
    *(f"laptop-lu-{i:04d}" for i in range(1, 81)),
)
SERVERS: tuple[tuple[str, str], ...] = (
    ("srv-zh-app01", "198.51.100.31"),
    ("srv-zh-app02", "198.51.100.32"),
    ("srv-zh-db01", "198.51.100.41"),
    ("fs-zh01", demo.FILE_SERVER_IP),
    ("srv-zh-web01", "198.51.100.71"),
    ("srv-lu-app01", "198.51.100.131"),
    ("ctx-zh-vda-07", demo.VDA_IP),
)
EXTERNAL_DOMAINS: tuple[str, ...] = (
    "invoices-portal.example",
    "parcel-notice.example",
    "secure-login.example",
    "cloud-share.example",
    "newsletter.example",
    "webinar-events.example",
    "update-check.example",
    "examp1e-privatbank.example",
)
CLIENT_DOMAINS: tuple[str, ...] = ("client-mail.example", "family-office.example")
FIREWALLS: tuple[str, ...] = ("fw-zh-01", "fw-zh-02", "fw-lu-01")


def _pick[T](g: random.Random, values: Sequence[T]) -> T:
    return values[g.randrange(len(values))]


def _weighted[T](g: random.Random, values: Sequence[tuple[T, float]]) -> T:
    return g.choices([v for v, _ in values], weights=[w for _, w in values], k=1)[0]


def _laptop_ip(name: str) -> str:
    return f"192.0.2.{10 + sum(map(ord, name)) % 240}"


def _internet_ip(g: random.Random) -> str:
    return f"203.0.113.{g.randrange(1, 255)}"


def _uuid(g: random.Random) -> str:
    return str(uuid.UUID(int=g.getrandbits(128), version=4))


def _hex(g: random.Random, digits: int) -> str:
    return f"{g.getrandbits(digits * 4):0{digits}x}"


def _upn(login: str) -> str:
    return f"{login}@{demo.MAIL_DOMAIN}"


def _fqdn(host: str) -> str:
    return f"{host}.{demo.AD_DOMAIN}"


def _people(g: random.Random) -> tuple[str, str]:
    """A login and their laptop."""
    return _pick(g, STAFF), _pick(g, LAPTOPS)


SENTINEL_RULES: tuple[tuple[tuple[str, str, str, str], float], ...] = (
    (("Multiple failed sign-ins followed by a success", "Medium", "CredentialAccess", "T1110"), 14),
    (("Sign-in from a country the bank does not operate in", "Low", "InitialAccess", "T1078"), 20),
    (("Mass download from a file share", "Medium", "Exfiltration", "T1039"), 8),
    (("Rare process launched by an Office application", "Low", "Execution", "T1204.002"), 16),
    (
        (
            "Service account used for an interactive logon",
            "Medium",
            "PrivilegeEscalation",
            "T1078.002",
        ),
        6,
    ),
    (
        (
            "Scheduled task created by a non-administrator",
            "Informational",
            "Persistence",
            "T1053.005",
        ),
        22,
    ),
    (
        (
            "Outbound connection to a newly registered domain",
            "Low",
            "CommandAndControl",
            "T1071.001",
        ),
        12,
    ),
    (("Security event log cleared on a server", "High", "DefenseEvasion", "T1070.001"), 0.15),
    (("Password spray against the VPN gateway", "High", "CredentialAccess", "T1110.003"), 0.15),
)


def sentinel(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    name, severity, tactic, technique = _weighted(g, SENTINEL_RULES)
    login, laptop = _people(g)
    entities: list[JsonValue] = [
        {"$id": "2", "Type": "account", "Name": login, "UPNSuffix": demo.MAIL_DOMAIN},
        {"$id": "3", "Type": "host", "HostName": laptop.upper(), "DnsDomain": demo.AD_DOMAIN},
    ]
    entity_ids = [demo.user_id(login), f"device:{laptop}"]
    if tactic in ("CommandAndControl", "InitialAccess", "CredentialAccess"):
        address = _internet_ip(g)
        entities.append({"$id": "4", "Type": "ip", "Address": address})
        entity_ids.append(f"ip:{address}")
    payload: Payload = {
        "TenantId": demo.TENANT_ID,
        "TimeGenerated": iso(published),
        "StartTime": iso(observed),
        "EndTime": iso(observed + timedelta(minutes=g.randrange(0, 15))),
        "SystemAlertId": _uuid(g),
        "AlertName": name,
        "AlertSeverity": severity,
        "ProviderName": "ASI Scheduled Alerts",
        "ProductName": "Azure Sentinel",
        "AlertType": f"{_uuid(g)}_{_uuid(g)[:8]}",
        "Tactics": tactic,
        "Techniques": json.dumps([technique]),
        "CompromisedEntity": _fqdn(laptop),
        "Entities": json.dumps(entities),
        "Status": "New",
    }
    return RawItem(ALERT, payload, entity_ids)


XDR_ALERTS: tuple[tuple[tuple[str, str, str, str, str], float], ...] = (
    (
        (
            "Suspicious PowerShell command line",
            "medium",
            "Execution",
            "T1059.001",
            "microsoftDefenderForEndpoint",
        ),
        14,
    ),
    (
        (
            "Potentially unwanted application detected",
            "low",
            "Malware",
            "",
            "microsoftDefenderForEndpoint",
        ),
        22,
    ),
    (
        (
            "Antivirus detected and removed a threat",
            "informational",
            "Malware",
            "",
            "microsoftDefenderForEndpoint",
        ),
        30,
    ),
    (
        (
            "Suspicious Office macro activity",
            "medium",
            "Execution",
            "T1204.002",
            "microsoftDefenderForEndpoint",
        ),
        8,
    ),
    (
        (
            "Anomalous LDAP query volume",
            "low",
            "Discovery",
            "T1087.002",
            "microsoftDefenderForIdentity",
        ),
        10,
    ),
    (
        (
            "Unusual sign-in to a privileged account",
            "medium",
            "InitialAccess",
            "T1078",
            "microsoftDefenderForIdentity",
        ),
        6,
    ),
    (
        (
            "Credential stealer activity detected",
            "high",
            "CredentialAccess",
            "T1555.003",
            "microsoftDefenderForEndpoint",
        ),
        0.25,
    ),
    (
        (
            "Ransomware behaviour detected",
            "critical",
            "Impact",
            "T1486",
            "microsoftDefenderForEndpoint",
        ),
        0.03,
    ),
)


def defender_xdr(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    title, severity, category, technique, service = _weighted(g, XDR_ALERTS)
    login, laptop = _people(g)
    if service == "microsoftDefenderForIdentity" and g.random() < 0.5:
        laptop = _pick(g, SERVERS)[0]
    evidence: list[JsonValue] = [
        {
            "@odata.type": "#microsoft.graph.security.deviceEvidence",
            "deviceDnsName": _fqdn(laptop),
            "mdeDeviceId": _hex(g, 40),
        },
        {
            "@odata.type": "#microsoft.graph.security.userEvidence",
            "userAccount": {
                "accountName": login,
                "domainName": demo.NETBIOS,
                "userPrincipalName": _upn(login),
            },
        },
    ]
    entity_ids = [f"device:{laptop}", demo.user_id(login)]
    if category in ("CredentialAccess", "Impact"):
        address = _internet_ip(g)
        evidence.append(
            {"@odata.type": "#microsoft.graph.security.ipEvidence", "ipAddress": address}
        )
        entity_ids.append(f"ip:{address}")
    payload: Payload = {
        "id": f"da{g.getrandbits(60):018d}_{g.getrandbits(32):010d}"[:40],
        "providerAlertId": _hex(g, 32),
        "incidentId": str(g.randrange(10_000, 99_999)),
        "status": "new",
        "severity": severity,
        "classification": None,
        "title": title,
        "category": category,
        "serviceSource": service,
        "detectionSource": "antivirus" if category == "Malware" else "customTi",
        "createdDateTime": iso(published),
        "firstActivityDateTime": iso(observed),
        "lastUpdateDateTime": iso(published),
        "mitreTechniques": [technique] if technique else [],
        "evidence": evidence,
    }
    return RawItem(ALERT, payload, entity_ids)


MDO_ALERTS: tuple[tuple[tuple[str, str], float], ...] = (
    (("Email messages containing malicious URL removed after delivery", "Medium"), 18),
    (("Email reported by user as malware or phish", "Low"), 22),
    (("Suspicious email sending patterns detected", "Medium"), 6),
    (("Malicious attachment blocked before delivery", "Informational"), 40),
    (("Phish delivered because of an ETR override", "High"), 0.1),
    (("User restricted from sending email", "High"), 0.05),
)


def _management_activity_time(at: datetime) -> str:
    """The management activity API writes UTC without a zone designator."""
    return at.replace(tzinfo=None).isoformat(timespec="seconds")


def defender_office(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    name, severity = _weighted(g, MDO_ALERTS)
    login = _pick(g, STAFF)
    sender_domain = _pick(g, EXTERNAL_DOMAINS)
    message = _uuid(g)
    payload: Payload = {
        "Id": _uuid(g),
        "RecordType": 40,
        "CreationTime": _management_activity_time(published),
        "Operation": "AlertTriggered",
        "Workload": "SecurityComplianceCenter",
        "AlertId": _uuid(g),
        "AlertTime": _management_activity_time(observed),
        "Name": name,
        "Severity": severity,
        "Category": "ThreatManagement",
        "Source": "Office 365 Security and Compliance",
        "Status": "Active",
        "Data": {
            "recipient": _upn(login),
            "sender": f"no-reply@{sender_domain}",
            "networkMessageId": message,
            "deliveryAction": "Blocked" if severity == "Informational" else "Delivered",
        },
    }
    return RawItem(
        ALERT, payload, [demo.user_id(login), f"mail:{message}", f"domain:{sender_domain}"]
    )


RISK_EVENTS: tuple[tuple[tuple[str, str], float], ...] = (
    (("unfamiliarFeatures", "low"), 34),
    (("unfamiliarFeatures", "medium"), 10),
    (("anonymizedIPAddress", "medium"), 12),
    (("atypicalTravel", "medium"), 8),
    (("unlikelyTravel", "low"), 14),
    (("maliciousIPAddress", "medium"), 4),
    (("riskyIPAddress", "none"), 16),
    (("passwordSpray", "high"), 0.15),
    (("leakedCredentials", "high"), 0.1),
)
LOCATIONS: tuple[tuple[str, str], ...] = (
    ("Zurich", "CH"),
    ("Geneva", "CH"),
    ("Luxembourg", "LU"),
    ("Frankfurt", "DE"),
    ("Lisbon", "PT"),
    ("Unknown", "XX"),
)


def entra_protection(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    event_type, level = _weighted(g, RISK_EVENTS)
    login = _pick(g, STAFF)
    address = _internet_ip(g)
    city, country = _pick(g, LOCATIONS)
    offline = event_type == "leakedCredentials" or g.random() < 0.05
    payload: Payload = {
        "id": _hex(g, 64),
        "requestId": _uuid(g),
        "correlationId": _uuid(g),
        "riskEventType": event_type,
        "riskState": "atRisk",
        "riskLevel": level,
        "riskDetail": "none",
        "source": "IdentityProtection",
        "detectionTimingType": "offline" if offline else "realtime",
        "activity": "user" if event_type == "leakedCredentials" else "signin",
        "ipAddress": address,
        "location": {"city": city, "countryOrRegion": country},
        "activityDateTime": iso(observed),
        "detectedDateTime": iso(observed),
        "lastUpdatedDateTime": iso(published),
        "userId": _uuid(g),
        "userPrincipalName": _upn(login),
    }
    return RawItem(ALERT, payload, [demo.user_id(login), f"ip:{address}"])


def entra_delay(g: random.Random, low: int, high: int) -> int:
    """Offline detections arrive hours later; realtime ones within minutes."""
    if g.random() < 0.05:
        return g.randrange(3600, 4 * 3600)
    return g.randrange(low, high + 1)


FAZ_LOGS: tuple[tuple[tuple[str, str, str, int], float], ...] = (
    (("traffic", "info", "Denied outbound connection", 443), 46),
    (("traffic", "low", "Denied inbound connection from the internet", 22), 20),
    (("ips", "medium", "MS.SMB.Server.Trans.Peeking.Data.Information.Disclosure", 445), 8),
    (("ips", "low", "SSL.Anonymous.Ciphers.Negotiation", 443), 10),
    (("virus", "low", "EICAR_TEST_FILE", 80), 4),
    (("anomaly", "medium", "tcp_port_scan", 0), 6),
    (("ips", "high", "Botnet.CnC.Traffic", 443), 0.12),
)


def fortianalyzer(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    logtype, severity, attack, port = _weighted(g, FAZ_LOGS)
    login, laptop = _people(g)
    inbound = attack.startswith("Denied inbound") or logtype == "anomaly"
    source_ip = _internet_ip(g) if inbound else _laptop_ip(laptop)
    destination_ip = _pick(g, SERVERS)[1] if inbound else _internet_ip(g)
    payload: Payload = {
        "alertid": f"{observed:%Y%m%d}-{g.randrange(0, 999_999):06d}",
        "alerttime": int(observed.timestamp()),
        "itime": int(published.timestamp()),
        "devid": f"FGVM00EXAMPLE{g.randrange(1, 4):03d}",
        "devname": _pick(g, FIREWALLS),
        "vd": "root",
        "logtype": logtype,
        "severity": severity,
        "attack": attack,
        "action": "deny" if logtype == "traffic" else _pick(g, ("dropped", "detected", "blocked")),
        "srcip": source_ip,
        "dstip": destination_ip,
        "dstport": port or g.randrange(1, 1024),
        "proto": 6,
        "policyid": g.randrange(1, 120),
        "user": "" if inbound else login,
    }
    entity_ids = [f"ip:{source_ip}", f"ip:{destination_ip}"]
    if not inbound:
        entity_ids.append(demo.user_id(login))
    return RawItem(EVENT if logtype == "traffic" else ALERT, payload, entity_ids)


PRINTER_IP = "198.51.100.110"
"""``PRT-ZH-01`` (Print Services ``AA-1580``, tier 3): its printer discovery sweeps the
client network every hour, which FortiAnalyzer reports as a port scan. The noise the SOC
suppresses in the demo (FT-030, ADR 0025 S9)."""


def printer_discovery(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    """The hourly sweep of the print server, as a FortiAnalyzer anomaly log (medium)."""
    target = f"192.0.2.{g.randrange(10, 250)}"
    payload: Payload = {
        "alertid": f"{observed:%Y%m%d}-prt{observed:%H}",
        "alerttime": int(observed.timestamp()),
        "itime": int(published.timestamp()),
        "devid": "FGVM00EXAMPLE001",
        "devname": FIREWALLS[0],
        "vd": "root",
        "logtype": "anomaly",
        "severity": "medium",
        "attack": "tcp_port_scan",
        "action": "detected",
        "srcip": PRINTER_IP,
        "dstip": target,
        "dstport": _pick(g, (515, 631, 9100)),
        "proto": 6,
        "policyid": 17,
        "user": "",
    }
    return RawItem(ALERT, payload, [f"ip:{PRINTER_IP}", f"ip:{target}"])


DLP_POLICIES: tuple[tuple[tuple[str, str, str, str], float], ...] = (
    (("Client data - external mail", "IBAN pattern (CH)", "client_data", "smtp"), 22),
    (("Client data - removable media", "Client number list", "client_data", "usb"), 6),
    (("Confidential documents - cloud upload", "Label: confidential", "confidential", "web"), 30),
    (("Source code - web upload", "Source code fingerprint", "internal", "web"), 8),
    (("Bulk export of personal data", "More than 500 records", "client_data", "endpoint"), 2),
)
DLP_ACTIONS: tuple[tuple[tuple[str, int], float], ...] = (
    (("logged", 1), 44),
    (("justified", 2), 30),
    (("quarantined", 2), 14),
    (("blocked", 3), 12),
    (("blocked", 4), 0.2),
)


def dlp_gateway(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    policy, rule, tag, channel = _weighted(g, DLP_POLICIES)
    action, severity = _weighted(g, DLP_ACTIONS)
    login, laptop = _people(g)
    offset = zurich_offset(observed)
    hours, minutes = divmod(int(offset.total_seconds()) // 60, 60)
    wall = (observed + offset).replace(tzinfo=None)
    destination = _pick(g, CLIENT_DOMAINS + EXTERNAL_DOMAINS[3:4])
    payload: Payload = {
        "incident_id": f"DLP-{observed:%Y}-{g.randrange(0, 9_999_999):07d}",
        "detected_at": f"{wall:%Y-%m-%d %H:%M:%S} +{hours:02d}{minutes:02d}",
        "published_at": iso(published),
        "policy_name": policy,
        "rule_name": rule,
        "classification_tag": tag,
        "channel": channel,
        "action": action,
        "severity": severity,
        "user": {"login": f"{demo.NETBIOS}\\{login}", "department_code": "WM-ZH"},
        "device": laptop,
        "destination": destination if channel in ("smtp", "web") else "",
        "match_count": g.randrange(1, 40),
    }
    return RawItem(ALERT, payload, [demo.user_id(login), f"device:{laptop}"])


REPORTED: tuple[tuple[tuple[str, str, str], float], ...] = (
    ((demo.MAIL_SUBJECT, "invoices-portal.example", "phish"), 6),
    (("Ihr Paket konnte nicht zugestellt werden", "parcel-notice.example", "phish"), 10),
    (("Password expires today - confirm now", "secure-login.example", "phish"), 8),
    (("Shared document: Q4 planning", "cloud-share.example", "unknown"), 10),
    (("Newsletter November", "newsletter.example", "clean"), 30),
    (("Webinar invitation: markets outlook", "webinar-events.example", "spam"), 30),
)


def report_phishing(g: random.Random, observed: datetime, published: datetime) -> RawItem:
    subject, domain, hint = _weighted(g, REPORTED)
    login = _pick(g, STAFF)
    received = observed - timedelta(minutes=g.randrange(1, 240))
    attachments: list[JsonValue] = []
    if hint == "phish" and g.random() < 0.4:
        attachments.append({"name": "document.zip", "sha256": _hex(g, 64)})
    failing = hint in ("phish", "spam")
    payload: Payload = {
        "messageId": f"<{_hex(g, 16)}.{g.randrange(1000, 9999)}@{domain}>",
        "reportedBy": _upn(login),
        "reportedAt": iso(observed),
        "forwardedAt": iso(published),
        "original": {
            "from": f"service@{domain}",
            "subject": subject,
            "receivedAt": iso(received),
            "urls": [f"https://{domain}/{_hex(g, 8)}"] if hint != "clean" else [],
            "attachments": attachments,
            "authResults": {
                "spf": "fail" if failing else "pass",
                "dkim": "none" if failing else "pass",
                "dmarc": "fail" if failing else "pass",
            },
        },
        "verdictHint": hint,
    }
    return RawItem(REPORTED_MAIL, payload, [demo.user_id(login), f"domain:{domain}"])


def corrupt(g: random.Random, payload: Payload, required: Sequence[str]) -> Payload:
    """A broken copy: a required field dropped, of the wrong type, or a truncated record."""
    target = _pick(g, required)
    match g.randrange(3):
        case 0:
            return {key: value for key, value in payload.items() if key != target}
        case 1:
            return {**payload, target: ["unexpected"]}
        case _:
            return truncate(payload, required)


def truncate(payload: Payload, required: Sequence[str]) -> Payload:
    """What a collector forwards when its buffer overflowed: the first few fields, and
    never all the required ones."""
    kept = {key: payload[key] for key in list(payload)[:3]}
    missing = next((key for key in reversed(required) if key in kept), None)
    if missing is not None and all(key in kept for key in required):
        kept.pop(missing)
    return kept
