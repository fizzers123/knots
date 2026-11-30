"""Entity graph of section 1: the SEC-INC-48213 story, rule #88 and Jana Meier's access.

Ids, names and network data match ``vibesoar_connectors_mock.demo`` so enrichment and
detection resolve to these nodes. Storage follows the owning modules:

- Firewall rules (``vibesoar_api.firewall.store``): ``attributes.policy`` is the
  normalized ``RuleSnapshot``; ``firewall``, ``service``, ``hitCount``, ``hits90d``,
  ``lastHit`` and ``comments`` sit next to it. Edges: rule ``located_in`` source zone, rule
  ``allowed_by`` destination zone. Orphaned rules (no request ticket) each have one
  ``rule_recertification`` record entity ``<rule id>~<ticket id>``.
- Groups and memberships (``vibesoar_api.identity.store``): group ``group:<id>`` with
  ``identityDirectory`` and its owner in ``provenance``; membership
  ``group:<id>:member:<user>`` (kind ``group``, ``objectType = membership``) whose
  provenance names the access request that granted it, plus the ``member_of`` edge.

Only documentation IP ranges (192.0.2.0/24 office, 198.51.100.0/24 servers,
203.0.113.0/24 internet) and ``.example`` domains appear.
"""

from datetime import datetime

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import EdgeKind, EntityKind
from vibesoar_db.seed.demo.model import SeedEdge, SeedEntity, SeedProvenance, at
from vibesoar_db.seed.demo.org import AD_DOMAIN, MAIL_DOMAIN

FIREWALL = "fw-zh-01"
LAPTOP = "device:laptop-zh-0412"
FILE_SERVER = "device:fs-zh01"
C2_IP = "ip:203.0.113.47"
C2_DOMAIN = "domain:update-check.example"
PHISH_DOMAIN = "domain:invoices-portal.example"
PROXY_IP = "ip:198.51.100.10"
ATTACKER_SIGNIN_IP = "ip:203.0.113.88"
MAIL_JMEIER = "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13"
MAIL_MSTEINER = "mail:c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30"
ZIP_SHA256 = "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"
EXE_SHA256 = "e4a92c7f1b5d3086a2e4c9f71b5d3a08e6c2a4f9d1b7e305c8a2e6f4d0b9c713"
FILE_ZIP = f"file:{ZIP_SHA256}"
FILE_EXE = f"file:{EXE_SHA256}"
PROCESS_7ZIP = "process:laptop-zh-0412-7zfm-5124"
PROCESS_STEALER = "process:laptop-zh-0412-stealer-6420"
APP_7ZIP = "application:7-zip"
CVE_7ZIP = "vulnerability:cve-2025-0411"
SMB_SIGNING = "vulnerability:tenable-57608"
RULE_12 = "firewall_rule:fw-zh-01-12"
RULE_40 = "firewall_rule:fw-zh-01-40"
RULE_88 = "firewall_rule:fw-zh-01-88"
ZONE_OFFICE = "zone:office-clients"
ZONE_FINANCE = "zone:srv-finance"
ZONE_DMZ = "zone:dmz-proxy"
ZONE_INTERNET = "zone:internet"
SHARE_FINANCE = "share:fs-zh01-finance"
FIREWALL_REQUEST = "FW-REQ-31402"
ALERT_ID = "da638662145103912345_1827364591"

RULE_88_REASON = (
    "Finance staff need SMB access to FS-ZH01. Temporarily opened to all office clients "
    "until FSSO is live."
)
RULE_88_APPROVAL_NOTE = "Finance staff only, until FSSO is live."

INTERNAL: dict[str, JsonValue] = {"classification": "internal"}


def _upn(login: str) -> str:
    return f"{login}@{MAIL_DOMAIN}"


def _person(
    login: str, name: str, department: str, title: str, extra: dict[str, JsonValue] | None = None
) -> SeedEntity:
    attributes: dict[str, JsonValue] = {
        **INTERNAL,
        "sAMAccountName": login,
        "userPrincipalName": _upn(login),
        "mail": _upn(login),
        "department": department,
        "title": title,
        "office": "Zurich",
        "company": "Example Privatbank AG",
    }
    return SeedEntity(
        id=f"user:{login}",
        kind=EntityKind.USER,
        display_name=name,
        attributes={**attributes, **(extra or {})},
        sources=("active-directory", "entra-id"),
        aliases=(_upn(login),),
    )


PEOPLE: tuple[SeedEntity, ...] = (
    _person(
        "jmeier",
        "Jana Meier",
        "Finance ZH",
        "Accountant",
        {"identity": {"templateId": "finance-accountant"}},
    ),
    _person("rkeller", "R. Keller", "Security Operations", "SOC Analyst L2"),
    _person("avogel", "A. Vogel", "Security Operations", "SOC Analyst L1"),
    _person("msteiner", "M. Steiner", "Network Security", "Head of Network Security"),
    _person("rhuber", "R. Huber", "Finance ZH", "Head of Finance Operations"),
)


def _addr(name: str, network: str) -> dict[str, JsonValue]:
    return {"name": name, "network": network}


def _rule(
    *,
    policy_id: int,
    name: str,
    display_name: str,
    source_zone: str,
    destination_zone: str,
    sources: list[JsonValue],
    destinations: list[JsonValue],
    services: list[JsonValue],
    ports: list[JsonValue],
    hit_count: int,
    hits_90d: int,
    last_hit: str,
    comments: str,
) -> SeedEntity:
    policy: dict[str, JsonValue] = {
        "policyId": policy_id,
        "name": name,
        "sourceZoneId": source_zone,
        "destinationZoneId": destination_zone,
        "sourceAddresses": sources,
        "destinationAddresses": destinations,
        "services": services,
        "ports": ports,
        "action": "accept",
        "enabled": True,
    }
    return SeedEntity(
        id=f"firewall_rule:{FIREWALL}-{policy_id}",
        kind=EntityKind.FIREWALL_RULE,
        display_name=display_name,
        attributes={
            **INTERNAL,
            "policy": policy,
            "firewall": FIREWALL,
            "service": ", ".join(str(s) for s in services),
            "hitCount": hit_count,
            "hits90d": hits_90d,
            "lastHit": last_hit,
            "comments": comments,
        },
        sources=("fortigate",),
    )


OFFICE_NET = _addr("Office-Clients-Net", "192.0.2.0/24")
PROXY_NET = _addr("Proxy-ZH", "198.51.100.10/32")
FS_NET = _addr("FS-ZH01", "198.51.100.20/32")
ANY_NET = _addr("all", "0.0.0.0/0")

RULES: tuple[SeedEntity, ...] = (
    _rule(
        policy_id=12,
        name="Office-Clients-to-Proxy",
        display_name="Rule #12 Office-Clients to Proxy",
        source_zone=ZONE_OFFICE,
        destination_zone=ZONE_DMZ,
        sources=[OFFICE_NET],
        destinations=[PROXY_NET],
        services=["PROXY"],
        ports=[8080],
        hit_count=1_284_331,
        hits_90d=402_118,
        last_hit="2026-10-27T07:36:05Z",
        comments="Web access only through the proxy",
    ),
    _rule(
        policy_id=40,
        name="Proxy-to-Internet",
        display_name="Rule #40 Proxy to Internet",
        source_zone=ZONE_DMZ,
        destination_zone=ZONE_INTERNET,
        sources=[PROXY_NET],
        destinations=[ANY_NET],
        services=["HTTP", "HTTPS"],
        ports=[80, 443],
        hit_count=9_874_102,
        hits_90d=3_109_877,
        last_hit="2026-10-27T07:37:06Z",
        comments="Proxy egress",
    ),
    _rule(
        policy_id=88,
        name="Office-Clients-to-Srv-Finance-SMB",
        display_name="Rule #88 Office-Clients to Srv-Finance SMB",
        source_zone=ZONE_OFFICE,
        destination_zone=ZONE_FINANCE,
        sources=[OFFICE_NET],
        destinations=[FS_NET],
        services=["SMB"],
        ports=[445],
        hit_count=48_917,
        hits_90d=18_233,
        last_hit="2026-10-27T07:31:30Z",
        comments=f"{FIREWALL_REQUEST}: Finance only. Opened to all clients until FSSO is live.",
    ),
)


def _zone(zone_id: str, name: str, network: str) -> SeedEntity:
    return SeedEntity(
        id=zone_id,
        kind=EntityKind.ZONE,
        display_name=name,
        attributes={**INTERNAL, "network": network, "firewall": FIREWALL},
        sources=("fortigate",),
    )


ZONES: tuple[SeedEntity, ...] = (
    _zone(ZONE_OFFICE, "Office-Clients", "192.0.2.0/24"),
    _zone(ZONE_FINANCE, "Srv-Finance", "198.51.100.16/28"),
    _zone(ZONE_DMZ, "DMZ-Proxy", "198.51.100.0/28"),
    _zone(ZONE_INTERNET, "Internet", "0.0.0.0/0"),
)

_VAULTLEECH: dict[str, JsonValue] = {"malwareFamily": "VaultLeech", "tlp": "amber"}

ASSETS: tuple[SeedEntity, ...] = (
    SeedEntity(
        id=LAPTOP,
        kind=EntityKind.DEVICE,
        display_name="LAPTOP-ZH-0412",
        attributes={
            **INTERNAL,
            "os": "Windows 11",
            "osVersion": "10.0.22631",
            "fqdn": f"laptop-zh-0412.{AD_DOMAIN}",
            "ipAddress": "192.0.2.45",
            "zone": "office-clients",
            "isolated": True,
            "riskScore": "high",
            "loggedOnUser": "jmeier",
            "rbacGroupName": "ZH-Clients",
        },
        sources=("defender-endpoint", "fortigate", "fortinac", "tenable"),
        aliases=(f"laptop-zh-0412.{AD_DOMAIN}",),
    ),
    SeedEntity(
        id=FILE_SERVER,
        kind=EntityKind.DEVICE,
        display_name="FS-ZH01",
        attributes={
            **INTERNAL,
            "os": "Windows Server 2022",
            "osVersion": "10.0.20348",
            "fqdn": f"fs-zh01.{AD_DOMAIN}",
            "ipAddress": "198.51.100.20",
            "zone": "srv-finance",
            "role": "Finance file server",
            "dataOwnerId": "rhuber",
            "rbacGroupName": "ZH-Servers",
        },
        sources=("defender-endpoint", "fortigate", "fortinac", "tenable"),
        aliases=(f"fs-zh01.{AD_DOMAIN}",),
    ),
    SeedEntity(
        id=SHARE_FINANCE,
        kind=EntityKind.SHARE,
        display_name="\\\\FS-ZH01\\Finance$",
        attributes={
            **INTERNAL,
            "server": "FS-ZH01",
            "path": "D:\\Shares\\Finance",
            "acl": [{"group": "GG-FS-ZH01-Finance-RW", "rights": "Modify"}],
            "dataOwnerId": "rhuber",
        },
        sources=("active-directory",),
    ),
    SeedEntity(
        id=C2_IP,
        kind=EntityKind.IP,
        display_name="203.0.113.47",
        attributes={
            **INTERNAL,
            **_VAULTLEECH,
            "labels": ["c2", "stealer"],
            "confidence": 90,
            "description": "VaultLeech command and control",
        },
        sources=("anyrun", "defender-endpoint", "fortigate", "threat-intel"),
    ),
    SeedEntity(
        id=ATTACKER_SIGNIN_IP,
        kind=EntityKind.IP,
        display_name="203.0.113.88",
        attributes={**INTERNAL, "labels": ["risky-sign-in"]},
        sources=("entra-id",),
    ),
    SeedEntity(
        id=PROXY_IP,
        kind=EntityKind.IP,
        display_name="198.51.100.10",
        attributes={**INTERNAL, "hostName": "PRX-ZH-01", "role": "Web proxy"},
        sources=("fortigate",),
    ),
    SeedEntity(
        id=C2_DOMAIN,
        kind=EntityKind.DOMAIN,
        display_name="update-check.example",
        attributes={**INTERNAL, **_VAULTLEECH, "labels": ["c2"], "confidence": 85},
        sources=("anyrun", "defender-endpoint", "threat-intel"),
    ),
    SeedEntity(
        id=PHISH_DOMAIN,
        kind=EntityKind.DOMAIN,
        display_name="invoices-portal.example",
        attributes={**INTERNAL, **_VAULTLEECH, "labels": ["phishing"], "confidence": 75},
        sources=("defender-office", "threat-intel"),
    ),
    SeedEntity(
        id=MAIL_JMEIER,
        kind=EntityKind.MAIL,
        display_name="Offene Rechnung 2026-10 / Outstanding invoice",
        attributes={
            **INTERNAL,
            "networkMessageId": "7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13",
            "internetMessageId": "<20261027.0731.48213@invoices-portal.example>",
            "senderFromAddress": "billing@invoices-portal.example",
            "senderIPv4": "203.0.113.25",
            "recipientEmailAddress": _upn("jmeier"),
            "attachments": ["Rechnung_2026-10.zip"],
            "deliveryLocation": "Inbox",
            "receivedAt": "2026-10-27T07:31:00Z",
        },
        sources=("defender-endpoint", "defender-office"),
    ),
    SeedEntity(
        id=MAIL_MSTEINER,
        kind=EntityKind.MAIL,
        display_name="Offene Rechnung 2026-10 / Outstanding invoice",
        attributes={
            **INTERNAL,
            "networkMessageId": "c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30",
            "internetMessageId": "<20261027.0731.48213@invoices-portal.example>",
            "senderFromAddress": "billing@invoices-portal.example",
            "senderIPv4": "203.0.113.25",
            "recipientEmailAddress": _upn("msteiner"),
            "attachments": ["Rechnung_2026-10.zip"],
            "deliveryLocation": "Inbox",
            "receivedAt": "2026-10-27T07:31:40Z",
        },
        sources=("defender-office",),
    ),
    SeedEntity(
        id=FILE_ZIP,
        kind=EntityKind.FILE,
        display_name="Rechnung_2026-10.zip",
        attributes={
            **INTERNAL,
            "sha256": ZIP_SHA256,
            "verdict": "malicious",
            "threatName": "VaultLeech Stealer",
        },
        sources=("anyrun", "defender-endpoint", "defender-office"),
    ),
    SeedEntity(
        id=FILE_EXE,
        kind=EntityKind.FILE,
        display_name="Rechnung_2026-10.pdf.exe",
        attributes={**INTERNAL, **_VAULTLEECH, "sha256": EXE_SHA256, "labels": ["stealer"]},
        sources=("anyrun", "defender-endpoint", "threat-intel"),
    ),
    SeedEntity(
        id=PROCESS_7ZIP,
        kind=EntityKind.PROCESS,
        display_name="7zFM.exe (5124)",
        attributes={**INTERNAL, "fileName": "7zFM.exe", "processId": 5124},
        sources=("defender-endpoint",),
    ),
    SeedEntity(
        id=PROCESS_STEALER,
        kind=EntityKind.PROCESS,
        display_name="Rechnung_2026-10.pdf.exe (6420)",
        attributes={**INTERNAL, "fileName": "Rechnung_2026-10.pdf.exe", "processId": 6420},
        sources=("defender-endpoint",),
    ),
    SeedEntity(
        id=APP_7ZIP,
        kind=EntityKind.APPLICATION,
        display_name="7-Zip",
        attributes={**INTERNAL, "installedVersions": ["24.07"], "fixedIn": "24.09"},
        sources=("defender-endpoint", "tenable"),
    ),
    SeedEntity(
        id=CVE_7ZIP,
        kind=EntityKind.VULNERABILITY,
        display_name="7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
        attributes={
            **INTERNAL,
            "cve": ["CVE-2025-0411"],
            "severity": "high",
            "cvssV3BaseScore": 7.0,
            "exploitAvailable": True,
            "fixedVersion": "24.09",
        },
        sources=("tenable",),
    ),
    SeedEntity(
        id=SMB_SIGNING,
        kind=EntityKind.VULNERABILITY,
        display_name="SMB Signing not required",
        attributes={**INTERNAL, "cve": [], "severity": "medium", "cvssV3BaseScore": 5.3},
        sources=("tenable",),
    ),
)


IDENTITY_TEAM = "iam"

DIRECTORY_GROUPS: dict[str, tuple[str, str, str]] = {
    "gg-zh-office-users": ("GG-ZH-Office-Users", "All Zurich office users", "sbrunner"),
    "gg-zh-client-advisory": ("GG-ZH-Client-Advisory", "Client advisors Zurich", "sbrunner"),
    "gg-zh-finance": ("GG-ZH-Finance", "Finance department Zurich", "rhuber"),
    "gg-fs-zh01-finance-rw": (
        "GG-FS-ZH01-Finance-RW",
        "Write access to \\\\FS-ZH01\\Finance$",
        "rhuber",
    ),
    "gg-zh-soc": ("GG-ZH-SOC", "Security operations", "pfrei"),
    "gg-zh-network-security": ("GG-ZH-Network-Security", "Firewall engineering", "msteiner"),
}
"""Directory groups by id: (name, description, owner)."""

GROUP_ENTITIES: tuple[SeedEntity, ...] = tuple(
    SeedEntity(
        id=f"group:{group_id}",
        kind=EntityKind.GROUP,
        display_name=name,
        attributes={
            "identityDirectory": "active-directory",
            **INTERNAL,
            "sAMAccountName": name,
            "description": description,
            "groupScope": "Global",
            "groupCategory": "Security",
        },
        sources=("active-directory",),
    )
    for group_id, (name, description, _owner) in DIRECTORY_GROUPS.items()
)

JANA_MEMBERSHIPS: dict[str, tuple[str, datetime, str]] = {
    "gg-zh-office-users": (
        "ACC-REQ-27760",
        at(2024, 2, 5, 11, 5),
        "Joiner Finance ZH: standard office access.",
    ),
    "gg-zh-finance": (
        "ACC-REQ-29815",
        at(2024, 6, 3, 14, 5),
        "Member of the Finance department Zurich.",
    ),
    "gg-fs-zh01-finance-rw": (
        "ACC-REQ-30551",
        at(2024, 8, 19, 15, 5),
        "Month-end closing needs write access to the Finance share on FS-ZH01.",
    ),
}
"""Jana Meier's memberships by group: (request ticket that granted it, provisioned at,
reason)."""
MEMBERSHIP_NEXT_REVIEW = at(2026, 12, 15)
"""One year after the last annual access review (December 2025)."""


def membership_id(user_id: str, group_id: str) -> str:
    return f"group:{group_id}:member:{user_id}"


MEMBERSHIPS: tuple[SeedEntity, ...] = tuple(
    SeedEntity(
        id=membership_id("jmeier", group_id),
        kind=EntityKind.GROUP,
        display_name=f"jmeier in {DIRECTORY_GROUPS[group_id][0]}",
        attributes={
            "objectType": "membership",
            "classification": "internal",
            "userId": "jmeier",
            "groupId": group_id,
            "groupName": DIRECTORY_GROUPS[group_id][0],
            "directory": "active-directory",
            "state": "active",
            "requestTicketId": request,
            "pending": None,
            "temporaryRemoval": None,
            "review": None,
            "scheduledRemoval": None,
            "updatedAt": provisioned.isoformat().replace("+00:00", "Z"),
        },
        sources=("active-directory",),
    )
    for group_id, (request, provisioned, _reason) in JANA_MEMBERSHIPS.items()
)


ORPHAN_RECERTIFICATIONS: dict[str, str] = {RULE_12: "FW-RCT-41207", RULE_40: "FW-RCT-41208"}
RECERTIFICATION_OPENED = at(2026, 10, 1, 6, 0)


def record_id(rule_id: str, ticket_id: str) -> str:
    return f"{rule_id}~{ticket_id.lower()}"


RECORDS: tuple[SeedEntity, ...] = tuple(
    SeedEntity(
        id=record_id(rule_id, ticket_id),
        kind=EntityKind.FIREWALL_RULE,
        display_name=f"Rule #{rule_id.rsplit('-', 1)[1]} recertification {ticket_id}",
        attributes={
            "record": "rule_recertification",
            "classification": "internal",
            "ticketId": ticket_id,
            "ruleId": rule_id,
            "businessOwnerId": None,
            "orphaned": True,
            "createdAt": RECERTIFICATION_OPENED.isoformat().replace("+00:00", "Z"),
            "appliedAt": None,
        },
    )
    for rule_id, ticket_id in ORPHAN_RECERTIFICATIONS.items()
)

ENTITIES: tuple[SeedEntity, ...] = (
    PEOPLE + ASSETS + ZONES + RULES + GROUP_ENTITIES + MEMBERSHIPS + RECORDS
)


EDGES: tuple[SeedEdge, ...] = (
    SeedEdge("user:jmeier", LAPTOP, EdgeKind.LOGGED_ON_TO, ("defender-endpoint",)),
    SeedEdge("user:jmeier", MAIL_JMEIER, EdgeKind.RECEIVED, ("defender-office",)),
    SeedEdge("user:msteiner", MAIL_MSTEINER, EdgeKind.RECEIVED, ("defender-office",)),
    SeedEdge(PROCESS_7ZIP, LAPTOP, EdgeKind.RUNS_ON, ("defender-endpoint",)),
    SeedEdge(PROCESS_7ZIP, FILE_ZIP, EdgeKind.EXECUTED, ("defender-endpoint",)),
    SeedEdge(PROCESS_STEALER, LAPTOP, EdgeKind.RUNS_ON, ("defender-endpoint",)),
    SeedEdge(PROCESS_STEALER, FILE_EXE, EdgeKind.EXECUTED, ("defender-endpoint",)),
    SeedEdge(
        PROCESS_STEALER, C2_IP, EdgeKind.COMMUNICATES_WITH, ("defender-endpoint", "fortigate")
    ),
    SeedEdge(C2_DOMAIN, C2_IP, EdgeKind.RESOLVES_TO, ("anyrun", "threat-intel")),
    SeedEdge(APP_7ZIP, LAPTOP, EdgeKind.RUNS_ON, ("tenable",)),
    SeedEdge(LAPTOP, CVE_7ZIP, EdgeKind.HAS_VULNERABILITY, ("tenable",)),
    SeedEdge(FILE_SERVER, SMB_SIGNING, EdgeKind.HAS_VULNERABILITY, ("tenable",)),
    SeedEdge(LAPTOP, ZONE_OFFICE, EdgeKind.LOCATED_IN, ("fortinac",)),
    SeedEdge(FILE_SERVER, ZONE_FINANCE, EdgeKind.LOCATED_IN, ("fortinac",)),
    SeedEdge(LAPTOP, RULE_88, EdgeKind.ALLOWED_BY, ("fortigate",)),
    SeedEdge(RULE_12, ZONE_OFFICE, EdgeKind.LOCATED_IN, ("fortigate",)),
    SeedEdge(RULE_12, ZONE_DMZ, EdgeKind.ALLOWED_BY, ("fortigate",)),
    SeedEdge(RULE_40, ZONE_DMZ, EdgeKind.LOCATED_IN, ("fortigate",)),
    SeedEdge(RULE_40, ZONE_INTERNET, EdgeKind.ALLOWED_BY, ("fortigate",)),
    SeedEdge(RULE_88, ZONE_OFFICE, EdgeKind.LOCATED_IN, ("fortigate",)),
    SeedEdge(RULE_88, ZONE_FINANCE, EdgeKind.ALLOWED_BY, ("fortigate",)),
    SeedEdge(SHARE_FINANCE, FILE_SERVER, EdgeKind.RUNS_ON, ("active-directory",)),
    SeedEdge(
        "group:gg-fs-zh01-finance-rw",
        SHARE_FINANCE,
        EdgeKind.GRANTS_ACCESS_TO,
        ("active-directory",),
    ),
    SeedEdge("user:rhuber", SHARE_FINANCE, EdgeKind.OWNS, ("active-directory",)),
    *(
        SeedEdge("user:jmeier", f"group:{group_id}", EdgeKind.MEMBER_OF, ("active-directory",))
        for group_id in JANA_MEMBERSHIPS
    ),
)


PROVENANCE: tuple[SeedProvenance, ...] = (
    SeedProvenance(
        object_id=RULE_88,
        request_ticket_id=FIREWALL_REQUEST,
        business_owner_id="rhuber",
        technical_owner_group_id="network-security",
        reason=RULE_88_REASON,
        next_review_at=at(2026, 12, 31),
    ),
    *(
        SeedProvenance(
            object_id=rule_id,
            request_ticket_id=None,
            business_owner_id=None,
            technical_owner_group_id="network-security",
            reason="Baseline policy",
        )
        for rule_id in ORPHAN_RECERTIFICATIONS
    ),
    *(
        SeedProvenance(
            object_id=record_id(rule_id, ticket_id),
            request_ticket_id=ticket_id,
            business_owner_id=None,
            technical_owner_group_id="network-security",
            reason="Orphaned rule: no request ticket recorded.",
        )
        for rule_id, ticket_id in ORPHAN_RECERTIFICATIONS.items()
    ),
    *(
        SeedProvenance(
            object_id=f"group:{group_id}",
            request_ticket_id=None,
            business_owner_id=owner,
            technical_owner_group_id=IDENTITY_TEAM,
            reason="",
        )
        for group_id, (_name, _description, owner) in DIRECTORY_GROUPS.items()
    ),
    *(
        SeedProvenance(
            object_id=membership_id("jmeier", group_id),
            request_ticket_id=request,
            business_owner_id=DIRECTORY_GROUPS[group_id][2],
            technical_owner_group_id=IDENTITY_TEAM,
            reason=reason,
            next_review_at=MEMBERSHIP_NEXT_REVIEW,
        )
        for group_id, (request, _provisioned, reason) in JANA_MEMBERSHIPS.items()
    ),
)
