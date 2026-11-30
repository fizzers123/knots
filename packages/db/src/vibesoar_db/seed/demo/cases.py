"""Cases of the bank in motion (KN-030): open incidents in every stage and ~25 closed ones.

The open cases follow the KN-030 scenario list. Reporting decisions and submissions are
data in ``reporting.py``; their activity notes are merged into these histories by
``tickets.py``. Times are UTC; "now" is ``model.DEMO_DAY``.
"""

from datetime import datetime, timedelta

from vibesoar_contracts.enums import Classification, EntityKind, Priority, TicketType
from vibesoar_db.seed.demo import inventory as inv
from vibesoar_db.seed.demo.model import (
    SYSTEM_ACTOR,
    Assign,
    Comment,
    Created,
    Event,
    SeedEntity,
    SeedTicket,
    SeedWrite,
    Transition,
    at,
)

INTERNAL = Classification.INTERNAL
CONFIDENTIAL = Classification.CONFIDENTIAL
CID = Classification.CID

SOURCE_LABELS = {
    "sentinel": "Microsoft Sentinel",
    "defender-xdr": "Microsoft Defender XDR",
    "defender-office": "Microsoft Defender for Office 365",
    "entra-id-protection": "Microsoft Entra ID Protection",
    "fortianalyzer": "FortiAnalyzer",
    "dlp-gateway": "DLP Gateway",
    "report-phishing": "Report phishing mailbox",
    "threat-intel": "Threat Intelligence",
}
"""The signal sources of KN-013 (``vibesoar_connectors_mock.sources``)."""

LOOKALIKE = "domain:examp1e-privatbank.example"
BEACON_C2 = "ip:203.0.113.150"
BEACON_DOMAIN = "domain:cdn-telemetry.example"

DEPARTING_RM_USER = "user:u10227"
DEPARTING_RM_LAPTOP = "device:laptop-zh-0322"
LOST_LAPTOP_USER = "user:u10318"
STORY_ENTITY_REFS: frozenset[str] = frozenset(
    {DEPARTING_RM_USER, DEPARTING_RM_LAPTOP, LOST_LAPTOP_USER}
)
"""Entity ids the history incidents name that the reset's stories plant (``sec-inc-48198``,
``sec-inc-48180`` in ``vibesoar_demo_stories``), checked there against the stories.

They are the people and hosts of the history stories below the live start (``live.py``).
They are not seeded: the live reset plants each story's world into the mock world and the
worker resolves them into the entity graph (FT-091). The seeded incidents still name them,
so the work item links the entity it is about once the graph has it (FT-094:
SEC-INC-48198's activity names user:u10227; the UEBA risk page lists it to readers cleared
for `cid`)."""

CASE_ENTITIES: tuple[SeedEntity, ...] = (
    SeedEntity(
        LOOKALIKE,
        EntityKind.DOMAIN,
        "examp1e-privatbank.example",
        {
            "classification": "internal",
            "registeredAt": "2026-10-29",
            "lookalikeOf": "privatbank.example",
            "resolvesTo": "203.0.113.214",
            "takedown": "requested",
        },
        ("threat-intel",),
    ),
    SeedEntity(
        BEACON_C2,
        EntityKind.IP,
        "203.0.113.150",
        {"classification": "internal", "reputation": "malicious", "firstSeen": "2026-10-28"},
        ("threat-intel", "fortigate"),
    ),
    SeedEntity(
        BEACON_DOMAIN,
        EntityKind.DOMAIN,
        "cdn-telemetry.example",
        {"classification": "internal", "resolvesTo": "203.0.113.150"},
        ("threat-intel",),
    ),
)


def from_alert(
    when: datetime, source: str, alert_id: str, entity_ref: str | None = None
) -> Created:
    """Creation by detection, worded like the detection module's note."""
    return Created(
        when,
        SYSTEM_ACTOR,
        verb="created this ticket from alert",
        write=SeedWrite.ALERT_INCIDENT,
        object=alert_id,
        via=source,
        via_label=SOURCE_LABELS[source],
        entity_ref=entity_ref,
    )


def _incident(
    number: int,
    title: str,
    *,
    priority: Priority,
    group: str,
    discovered: datetime,
    events: tuple[Event, ...],
    description: str = "",
    classification: Classification = CONFIDENTIAL,
    created_by: str = SYSTEM_ACTOR,
    requester: str | None = None,
    source: str | None = None,
    watchers: tuple[str, ...] = (),
    services: tuple[str, ...] = (),
    cid_fields: tuple[str, ...] = (),
    parent: str | None = None,
) -> SeedTicket:
    return SeedTicket(
        id=f"SEC-INC-{number}",
        type=TicketType.INCIDENT,
        title=title,
        description_md=description,
        priority=priority,
        classification=classification,
        cid_fields=cid_fields,
        group=group,
        sla_policy_id=f"incident-{priority.value}",
        created_by=created_by,
        requester=requester,
        discovered_at=discovered,
        events=events,
        source=source,
        watchers=watchers,
        service_ids=services,
        parent=parent,
    )


EBANKING_PHISHING = _incident(
    48263,
    "E-banking credential phishing against clients: lookalike domain examp1e-privatbank.example",
    priority=Priority.HIGH,
    group="soc-l2",
    discovered=at(2026, 10, 30, 6, 40),
    source="sentinel",
    services=(inv.E_BANKING,),
    watchers=("kzimmermann", "cbaumann"),
    description=(
        "Clients of the bank received SMS and mails with a link to "
        "`examp1e-privatbank.example` (a digit 1 instead of the letter l), a copy of the "
        "e-banking login that asks for the contract number, the password and the SMS code.\n\n"
        "- **Registered:** 2026-10-29, hosted on `203.0.113.214`\n"
        "- **Reports:** 6 clients through the client advisors, 2 through the hotline\n"
        "- **Same kit as** the sector advisory SEC-ADV-48232\n"
        "- **Affected service:** E-Banking Portal (AA-1160)"
    ),
    events=(
        from_alert(at(2026, 10, 30, 6, 52), "sentinel", "sentinel-inc-90417", LOOKALIKE),
        Assign(at(2026, 10, 30, 6, 58), "pfrei", "pfrei"),
        Transition(at(2026, 10, 30, 7, 0), "pfrei", "in_progress"),
        Comment(
            at(2026, 10, 30, 7, 25),
            "pfrei",
            "The kit matches SEC-ADV-48232: same page layout and the same SMS-code "
            "relay to `203.0.113.214`. Takedown requested with the registrar and the "
            "hosting provider through the takedown service (ticket TD-2026-1182).",
            entity_ref=LOOKALIKE,
        ),
        Comment(
            at(2026, 10, 30, 7, 50),
            "pfrei",
            "Digital Banking (C. Baumann) put a warning banner on the e-banking login and "
            "the app. The proxy and the mail gateway block the domain. Client advisors "
            "get a call script; affected clients are blocked and called back by the "
            "e-banking support desk (list kept by Digital Banking, not in this ticket).",
        ),
        Comment(
            at(2026, 10, 30, 8, 30),
            "kzimmermann",
            "FINMA assessment is due: the 24 h clock started at discovery (06:40). "
            "@pfrei please decide FINMA and BACS once we know whether logins were misused. "
            "DORA is not applicable.",
        ),
    ),
)

DDOS = _incident(
    48243,
    "DDoS on the e-banking portal: login unavailable for 47 minutes",
    priority=Priority.CRITICAL,
    group="soc-l1",
    discovered=at(2026, 10, 28, 6, 20),
    source="fortianalyzer",
    services=(inv.E_BANKING,),
    watchers=("kzimmermann", "msteiner", "cbaumann"),
    description=(
        "Volumetric attack (UDP reflection, then HTTPS floods on `/login`) against "
        "`EBK-ZH-WEB01` and `EBK-ZH-WEB02`, peaking at 38 Gbit/s. The e-banking login was "
        "unavailable from 06:20 to 07:07 for clients of the bank and of the EU subsidiary.\n\n"
        "- **Mitigation:** upstream scrubbing activated, emergency change FW-CHG-48245\n"
        "- **Reporting:** DORA major ICT-related incident, FINMA and BACS reports"
    ),
    events=(
        from_alert(
            at(2026, 10, 28, 6, 28), "fortianalyzer", "faz-ddos-20261028-01", "device:ebk-zh-web01"
        ),
        Assign(at(2026, 10, 28, 6, 30), "avogel", "rkeller", group="soc-l2"),
        Transition(at(2026, 10, 28, 6, 31), "rkeller", "in_progress"),
        Comment(
            at(2026, 10, 28, 6, 40),
            "rkeller",
            "Scrubbing with the upstream provider requested. Emergency change FW-CHG-48245 "
            "to allow only the scrubbing ranges to EBK-ZH-WEB01/02. @msteiner approve "
            "please.",
            entity_ref="device:ebk-zh-web01",
        ),
        Transition(at(2026, 10, 28, 7, 10), "rkeller", "contained"),
        Comment(
            at(2026, 10, 28, 7, 12),
            "rkeller",
            "Traffic through scrubbing since 07:07, login works again. Classified as a "
            "major ICT-related incident for DORA (the EU subsidiary's clients use the same "
            "portal).",
        ),
        Transition(at(2026, 10, 28, 15, 0), "rkeller", "eradication"),
        Comment(
            at(2026, 10, 28, 15, 5),
            "rkeller",
            "Attack ended at 14:40. WAF rate limits on `/login` tightened; ransom demand "
            "mail to the info address handed to the police (no payment).",
        ),
        Transition(at(2026, 10, 29, 9, 0), "rkeller", "recovery"),
        Comment(
            at(2026, 10, 29, 9, 5),
            "rkeller",
            "Monitoring for 72 h, scrubbing stays on standby. Next: DORA intermediate "
            "report (72 h after the initial notification), BACS completion within 14 days.",
        ),
    ),
)

CEO_FRAUD = _incident(
    48252,
    "CEO fraud: spoofed CFO mail asks Treasury for an urgent EUR 480,000 payment",
    priority=Priority.HIGH,
    group="soc-l2",
    discovered=at(2026, 10, 29, 9, 10),
    created_by="avogel",
    services=(inv.TREASURY, inv.PAYMENTS_HUB),
    watchers=("fwidmer",),
    description=(
        "A Treasury dealer received a mail in the CFO's name from "
        "`cfo@privatbank-group.example` asking for an urgent, confidential payment of "
        'EUR 480,000 to a new beneficiary abroad for a "takeover". The dealer entered '
        "the payment; the second signature in Payments Hub refused it and called the CFO."
    ),
    events=(
        Created(at(2026, 10, 29, 9, 25), "avogel", entity_ref="device:trs-zh-app01"),
        Assign(at(2026, 10, 29, 9, 30), "avogel", "pfrei", group="soc-l2"),
        Transition(at(2026, 10, 29, 9, 32), "pfrei", "in_progress"),
        Comment(
            at(2026, 10, 29, 9, 50),
            "pfrei",
            "Payment stopped in Payments Hub before release (four-eyes worked). The "
            "sender domain is registered since 10-27, SPF passes for it, the display name "
            "was copied. No compromise of the CFO's mailbox in the sign-in logs.",
        ),
        Transition(at(2026, 10, 29, 10, 30), "pfrei", "contained"),
        Transition(at(2026, 10, 29, 14, 0), "pfrei", "eradication"),
        Comment(
            at(2026, 10, 29, 14, 10),
            "pfrei",
            "Domain blocked, 3 similar mails to Treasury purged. Not reportable to FINMA, "
            "BACS or DORA (decisions recorded): no attack on our systems and no funds "
            "left the bank. Awareness session for Treasury in SVC-REQ-48257.",
        ),
    ),
)

LOST_LAPTOP = _incident(
    48180,
    "Client advisor's laptop LAPTOP-ZH-0359 lost on the train",
    priority=Priority.MEDIUM,
    group="soc-l1",
    discovered=at(2026, 10, 24, 18, 30),
    created_by="avogel",
    services=(inv.CLIENT_WORKPLACE,),
    description=(
        "A client advisor left `LAPTOP-ZH-0359` on the train on Saturday evening and "
        "called the service desk at 18:30. The device holds a local copy of client "
        "meeting notes (CID). BitLocker with PIN is on."
    ),
    events=(
        Created(at(2026, 10, 24, 18, 45), "avogel", entity_ref="device:laptop-zh-0359"),
        Assign(at(2026, 10, 24, 18, 46), "avogel", "avogel"),
        Transition(at(2026, 10, 24, 18, 47), "avogel", "in_progress"),
        Comment(
            at(2026, 10, 24, 19, 5),
            "avogel",
            "Remote wipe sent through Intune, the user's sessions and tokens revoked, "
            "the lost-property office of the railway informed.",
            entity_ref="device:laptop-zh-0359",
        ),
        Transition(at(2026, 10, 25, 7, 40), "avogel", "contained"),
        Comment(
            at(2026, 10, 25, 7, 45),
            "avogel",
            "Remote wipe confirmed at 07:31 when the device came online. BitLocker "
            "recovery key never requested.",
        ),
        Transition(at(2026, 10, 26, 8, 0), "avogel", "eradication"),
        Transition(at(2026, 10, 26, 8, 30), "avogel", "recovery"),
        Comment(
            at(2026, 10, 26, 9, 5),
            "avogel",
            "CID assessment: encrypted, wiped, no sign of access, so not reportable "
            "(decisions recorded). Replacement laptop handed out.",
            entity_ref=LOST_LAPTOP_USER,
        ),
        Transition(at(2026, 10, 26, 9, 10), "avogel", "resolved"),
    ),
)

INSIDER_RISK_CID_INVESTIGATOR = "esutter"
"""AN-047: the cid-cleared investigator of Insider Risk follows the departing RM incident,
masked: her cid counts on the insider cases only."""

DEPARTING_RM = _incident(
    48198,
    "DLP and UEBA: departing relationship manager exported a client list",
    priority=Priority.HIGH,
    group="insider-risk",
    discovered=at(2026, 10, 26, 14, 10),
    classification=CID,
    cid_fields=("descriptionMd",),
    source="dlp-gateway",
    services=(inv.CORE_BANKING,),
    watchers=(INSIDER_RISK_CID_INVESTIGATOR,),
    description=(
        "A relationship manager of Client Advisory ZH who resigned on 10-23 exported "
        "**Demo Client List B** (fictional, 212 entries with names, portfolio values and "
        "phone numbers) from Core Banking and copied it to a private USB device. UEBA "
        "score 88. The employee is named only in the DLP alert's entity references; the "
        "insider risk case is Insider Risk's (ADR 0029 IR9)."
    ),
    events=(
        from_alert(at(2026, 10, 26, 14, 20), "dlp-gateway", "dlp-20261026-0871", DEPARTING_RM_USER),
        Assign(at(2026, 10, 26, 14, 25), "pfrei", "pfrei"),
        Transition(at(2026, 10, 26, 14, 30), "pfrei", "in_progress"),
        Comment(
            at(2026, 10, 26, 15, 30),
            "pfrei",
            "Legal ordered a legal hold (Legal's reference LH-2026-019): see the hold record "
            "on this incident. HR and Legal informed; the employee is not told yet. Access to "
            "Core Banking reduced to read only for the notice period.",
        ),
        Comment(
            at(2026, 10, 27, 10, 0),
            "pfrei",
            "Insider risk team: forensic image of the laptop taken, the USB device is "
            "requested back through HR. Need-to-know only: CID stays in the restricted "
            "fields.",
            entity_ref=DEPARTING_RM_LAPTOP,
        ),
    ),
)

TOKEN_LEAK = _incident(
    48235,
    "API token of the payments integration found on a public code site",
    priority=Priority.HIGH,
    group="soc-l2",
    discovered=at(2026, 10, 28, 13, 5),
    source="threat-intel",
    services=(inv.PAYMENTS_HUB,),
    watchers=("sbrunner",),
    description=(
        "Code leak monitoring found a configuration file with a token of the Payments "
        "Hub integration API (`svc-pay-integration`, TEST and PROD scope) in a public "
        "repository of a contractor's developer at `code-share.example`."
    ),
    events=(
        from_alert(at(2026, 10, 28, 13, 20), "threat-intel", "ti-leak-55120"),
        Assign(at(2026, 10, 28, 13, 22), "rkeller", "rkeller"),
        Transition(at(2026, 10, 28, 13, 23), "rkeller", "in_progress"),
        Comment(
            at(2026, 10, 28, 13, 40),
            "rkeller",
            "Token valid. Payments Operations (S. Brunner) agreed to rotate immediately; "
            "the repository owner was asked to remove the file.",
        ),
        Transition(at(2026, 10, 28, 13, 50), "rkeller", "contained"),
        Comment(
            at(2026, 10, 28, 13, 52),
            "rkeller",
            "Token rotated at 13:50, the old one is revoked. API gateway logs of 30 days: "
            "no call with the token from outside the bank's ranges.",
            entity_ref="device:pay-zh-app01",
        ),
    ),
)

PRINT_PROVIDER = _incident(
    48226,
    "Managed print provider reports a breach of its print servers",
    priority=Priority.HIGH,
    group="soc-leads",
    discovered=at(2026, 10, 27, 12, 30),
    created_by="kzimmermann",
    requester="kzimmermann",
    services=(inv.PRINT,),
    watchers=("msteiner", "nammann"),
    description=(
        "The managed print provider of the EU subsidiary reported ransomware on two of "
        "its print servers on 10-27. Print jobs of the "
        "subsidiary, including client correspondence, were stored there for up to 7 days. "
        "`PRT-LU-01` forwards to the provider; the Swiss sites print on premises."
    ),
    events=(
        Created(at(2026, 10, 27, 13, 0), "kzimmermann", entity_ref="device:prt-lu-01"),
        Assign(at(2026, 10, 27, 13, 1), "kzimmermann", "kzimmermann"),
        Transition(at(2026, 10, 27, 13, 5), "kzimmermann", "in_progress"),
        Comment(
            at(2026, 10, 27, 13, 30),
            "kzimmermann",
            "Forwarding from PRT-LU-01 to the provider stopped, the vendor maintenance "
            "rule of FW-REQ-48185 suspended. Third-party notification under DORA: the "
            "provider is an ICT third-party service provider of the subsidiary.",
            entity_ref="device:prt-lu-01",
        ),
        Comment(
            at(2026, 10, 29, 16, 0),
            "kzimmermann",
            "The provider confirmed exfiltration of print spool files. List of affected "
            "jobs requested; the subsidiary's DPO is involved for GDPR notifications.",
        ),
    ),
)

DOMAIN_ADMIN = _incident(
    48267,
    "Domain admin logon on PAY-ZH-APP01 outside any JIT session",
    priority=Priority.HIGH,
    group="soc-l1",
    discovered=at(2026, 10, 30, 7, 50),
    source="sentinel",
    services=(inv.PAYMENTS_HUB, inv.DIRECTORY),
    description=(
        "The domain admin account `da-ops-07` logged on interactively to `PAY-ZH-APP01` "
        "(Payments Hub PROD) at 07:46 from `DC-ZH-01`. CyberArk shows no checkout and no "
        "JIT session for the account, and there is no change in the window."
    ),
    events=(
        from_alert(
            at(2026, 10, 30, 7, 58), "sentinel", "sentinel-inc-90433", "device:pay-zh-app01"
        ),
    ),
)

BEACON = _incident(
    48240,
    "Beacon to cdn-telemetry.example from PAY-ZH-T-APP01 (Payments Hub TEST)",
    priority=Priority.HIGH,
    group="soc-l1",
    discovered=at(2026, 10, 28, 9, 40),
    source="defender-xdr",
    services=(inv.PAYMENTS_HUB,),
    description=(
        "Defender XDR: periodic HTTPS beacon every 60 s from `PAY-ZH-T-APP01` to "
        "`cdn-telemetry.example` (`203.0.113.150`). The loader came with a test tool "
        "installed by a contractor on 10-21. Lateral movement to `PAY-ZH-T-LEG01` "
        "(Windows Server 2012 R2) was attempted and blocked."
    ),
    events=(
        from_alert(
            at(2026, 10, 28, 9, 52), "defender-xdr", "dx-alert-77310", "device:pay-zh-t-app01"
        ),
        Assign(at(2026, 10, 28, 9, 55), "avogel", "pfrei", group="soc-l2"),
        Transition(at(2026, 10, 28, 9, 57), "pfrei", "in_progress"),
        Comment(
            at(2026, 10, 28, 10, 20),
            "pfrei",
            "Device isolated through Defender. C2 `203.0.113.150` blocked on the "
            "firewalls. The beacon started 10-27 23:12; the test tool package is the "
            "loader.",
            entity_ref=BEACON_C2,
        ),
        Transition(at(2026, 10, 28, 10, 25), "pfrei", "contained"),
        Comment(
            at(2026, 10, 28, 11, 0),
            "pfrei",
            "Attempt to reach SMB on `PAY-ZH-T-LEG01` (exception SEC-EXC-46512) was blocked "
            "by the host firewall. Hunting the other TEST hosts in SEC-HUN-48242.",
            entity_ref="device:pay-zh-t-leg01",
        ),
        Transition(at(2026, 10, 29, 13, 0), "pfrei", "eradication"),
        Comment(
            at(2026, 10, 29, 13, 10),
            "pfrei",
            "Rebuilding PAY-ZH-T-APP01 from the golden image; the contractor's test tool "
            "is banned in the software catalog.",
            entity_ref="device:pay-zh-t-app01",
        ),
    ),
)

BEACON_HUNT = SeedTicket(
    id="SEC-HUN-48242",
    type=TicketType.THREAT_HUNT,
    title="Hunt: cdn-telemetry.example beacon on other Payments Hub TEST and DEV hosts",
    priority=Priority.HIGH,
    classification=CONFIDENTIAL,
    group="soc-l2",
    sla_policy_id="request-high",
    requester="pfrei",
    created_by="pfrei",
    parent=BEACON.id,
    service_ids=(inv.PAYMENTS_HUB,),
    events=(
        Created(at(2026, 10, 28, 11, 5), "pfrei", entity_ref=BEACON_DOMAIN),
        Assign(at(2026, 10, 28, 11, 6), "pfrei", "rkeller"),
        Transition(at(2026, 10, 28, 13, 0), "rkeller", "in_progress"),
        Comment(
            at(2026, 10, 29, 8, 0),
            "rkeller",
            "No other host resolved `cdn-telemetry.example` in 30 days of DNS logs. "
            "Checking the contractor's other installations next.",
            entity_ref=BEACON_DOMAIN,
        ),
    ),
)

PAYROLL_PHISHING = _incident(
    48249,
    "Credential phishing: fake payroll portal mails to Finance ZH",
    priority=Priority.MEDIUM,
    group="soc-l1",
    discovered=at(2026, 10, 28, 15, 40),
    created_by="avogel",
    requester="avogel",
    services=(inv.MAIL,),
    description=(
        "Converted from the security report SEC-RPT-48248 (Jana Meier). Mails *Your "
        "October salary statement* link to `payroll-statement.example`, a fake sign-in "
        "page. 14 recipients in Finance ZH."
    ),
    events=(
        Created(at(2026, 10, 28, 16, 5), "avogel"),
        Assign(at(2026, 10, 28, 16, 6), "avogel", "avogel"),
        Transition(at(2026, 10, 28, 16, 7), "avogel", "in_progress"),
        Comment(
            at(2026, 10, 28, 16, 40),
            "avogel",
            "Campaign purged from 14 mailboxes, the domain blocked on the proxy. Two "
            "users opened the link; neither entered a password (no sign-in from new IPs).",
        ),
        Transition(at(2026, 10, 29, 8, 30), "avogel", "resolved"),
    ),
)

OPEN_CASES: tuple[SeedTicket, ...] = (
    EBANKING_PHISHING,
    DDOS,
    CEO_FRAUD,
    LOST_LAPTOP,
    DEPARTING_RM,
    TOKEN_LEAK,
    PRINT_PROVIDER,
    DOMAIN_ADMIN,
    BEACON,
    BEACON_HUNT,
    PAYROLL_PHISHING,
)


def _closed_incident(
    number: int,
    title: str,
    *,
    when: datetime,
    group: str,
    analyst: str,
    priority: Priority,
    source: str | None,
    triage: str,
    closing: str,
    hours: float,
    contained: bool = False,
    entity_ref: str | None = None,
    services: tuple[str, ...] = (),
    triage_by: str | None = None,
) -> SeedTicket:
    """A resolved incident: created (from an alert, or by the analyst), triaged, worked
    through containment when ``contained``, and resolved ``hours`` after its creation."""
    created = (
        from_alert(when, source, f"{source}-{number}", entity_ref)
        if source is not None
        else Created(when, analyst, entity_ref=entity_ref)
    )
    first = triage_by or analyst
    events: list[Event] = [created]
    if first != analyst:
        events.append(Assign(when + timedelta(minutes=4), first, analyst, group=group))
    else:
        events.append(Assign(when + timedelta(minutes=4), analyst, analyst))
    events += [
        Transition(when + timedelta(minutes=6), analyst, "in_progress"),
        Comment(when + timedelta(minutes=35), analyst, triage, entity_ref=entity_ref),
    ]
    end = when + timedelta(hours=hours)
    if contained:
        step = (end - when - timedelta(minutes=40)) / 4
        start = when + timedelta(minutes=40)
        for index, state in enumerate(("contained", "eradication", "recovery"), start=1):
            events.append(Transition(start + step * index, analyst, state))
    events += [
        Comment(end - timedelta(minutes=5), analyst, closing),
        Transition(end, analyst, "resolved"),
    ]
    return _incident(
        number,
        title,
        priority=priority,
        group=group if first == analyst else "soc-l1",
        discovered=when - timedelta(minutes=8),
        created_by=SYSTEM_ACTOR if source is not None else analyst,
        source=source,
        services=services,
        events=tuple(events),
    )


def _closed_task(
    ticket_id: str,
    ticket_type: TicketType,
    title: str,
    *,
    when: datetime,
    group: str,
    analyst: str,
    finding: str,
    days: int,
    parent: str | None = None,
    requester: str | None = None,
    closed: bool = True,
) -> SeedTicket:
    """A hunt or problem: worked, resolved after ``days`` and closed a day later."""
    end = when + timedelta(days=days)
    events: list[Event] = [
        Created(when, requester or analyst),
        Assign(when + timedelta(minutes=5), requester or analyst, analyst),
        Transition(when + timedelta(hours=1), analyst, "in_progress"),
        Comment(end - timedelta(hours=1), analyst, finding),
        Transition(end, analyst, "resolved"),
    ]
    if closed:
        events.append(Transition(end + timedelta(days=1), requester or analyst, "closed"))
    return SeedTicket(
        id=ticket_id,
        type=ticket_type,
        title=title,
        priority=Priority.MEDIUM,
        classification=CONFIDENTIAL,
        group=group,
        sla_policy_id="request-medium",
        requester=requester or analyst,
        created_by=requester or analyst,
        parent=parent,
        events=tuple(events),
    )


L = Priority.LOW
M = Priority.MEDIUM
H = Priority.HIGH

CLOSED_CASES: tuple[SeedTicket, ...] = (
    _closed_incident(
        46850,
        "Phishing: fake parcel notification to Geneva staff",
        when=at(2026, 8, 3, 7, 20),
        group="soc-l1",
        analyst="avogel",
        priority=L,
        source="report-phishing",
        triage="Nine reports of the same mail, link to `parcel-track.example`. No clicks "
        "in the proxy logs.",
        closing="Campaign purged, sender blocked.",
        hours=3,
    ),
    _closed_incident(
        46905,
        "Brute force on the Citrix gateway from 203.0.113.0/24",
        when=at(2026, 8, 7, 22, 10),
        group="soc-l1",
        analyst="avogel",
        priority=M,
        source="sentinel",
        triage="4,800 failed logons against 12 accounts in an hour. Smart lockout held, "
        "no success.",
        closing="Range blocked on the gateway for 30 days; accounts checked, none compromised.",
        hours=11,
    ),
    _closed_incident(
        46980,
        "Malicious macro document blocked by Defender (Treasury)",
        when=at(2026, 8, 13, 9, 30),
        group="soc-l1",
        analyst="avogel",
        priority=L,
        source="defender-xdr",
        triage="Attack surface reduction blocked the macro at start. Mail from an "
        "external sender, attachment *Q2_rates.docm*.",
        closing="Mail purged, hash on the blocklist.",
        hours=2,
        entity_ref="device:trs-zh-app01",
    ),
    _closed_incident(
        47010,
        "USB stick with an unknown executable on LAPTOP-GE-0124",
        when=at(2026, 8, 18, 13, 15),
        group="soc-l1",
        analyst="avogel",
        priority=M,
        source="defender-xdr",
        triage="A stick found in the Geneva lobby was plugged in. Defender quarantined "
        "*setup.exe* before it ran.",
        closing="Full scan clean, stick handed to Physical Security, awareness reminder "
        "to the Geneva office.",
        hours=6,
        entity_ref="device:laptop-ge-0124",
        services=(inv.CLIENT_WORKPLACE,),
    ),
    _closed_incident(
        47065,
        "Impossible travel sign-in, MFA denied by the user",
        when=at(2026, 8, 21, 5, 50),
        group="soc-l1",
        analyst="avogel",
        priority=L,
        source="entra-id-protection",
        triage="Sign-in from `203.0.113.61` while the user was in Zurich; the user denied "
        "the MFA prompt and called the service desk.",
        closing="Password reset, sessions revoked, number matching already on.",
        hours=4,
    ),
    _closed_incident(
        47130,
        "Credential stuffing against e-banking logins",
        when=at(2026, 8, 27, 19, 0),
        group="soc-l2",
        analyst="rkeller",
        priority=M,
        source="fortianalyzer",
        triage="31,000 login attempts with leaked password lists from `203.0.113.0/24`; "
        "SMS step-up stopped every attempt.",
        closing="Bot protection rule added on the WAF; 4 clients with reused passwords "
        "asked to change them by Digital Banking.",
        hours=20,
        triage_by="avogel",
        services=(inv.E_BANKING,),
    ),
    _closed_incident(
        47180,
        "Beacon blocked on the virtual desktop CTX-ZH-VDA-07",
        when=at(2026, 8, 29, 11, 0),
        group="soc-l2",
        analyst="rkeller",
        priority=H,
        source="defender-xdr",
        triage="A browser extension loaded a beacon; the proxy blocked the C2. One user "
        "session affected.",
        closing="Extension removed from the allow list, the VDA rebuilt, user's credentials reset.",
        hours=30,
        contained=True,
        triage_by="avogel",
        entity_ref="device:ctx-zh-vda-07",
        services=(inv.CLIENT_WORKPLACE,),
    ),
    _closed_incident(
        47290,
        "Suspicious inbox rule forwards mails to an external address (Client Advisory)",
        when=at(2026, 9, 4, 8, 15),
        group="soc-l2",
        analyst="pfrei",
        priority=M,
        source="defender-office",
        triage="Rule created after an AiTM sign-in on 09-03; 6 mails forwarded to "
        "`archive-box.example`, none with client data (checked by Compliance).",
        closing="Rule removed, sessions revoked, token protection enabled for Client Advisory.",
        hours=26,
        triage_by="avogel",
        services=(inv.MAIL,),
    ),
    _closed_incident(
        47350,
        "DLP: payroll file uploaded to a private cloud storage",
        when=at(2026, 9, 8, 10, 0),
        group="insider-risk",
        analyst="pfrei",
        priority=M,
        source="dlp-gateway",
        triage="An HR clerk uploaded the payroll export to a private storage to work "
        "from home. No malicious intent found.",
        closing="File deleted with the user's cooperation, HR informed, warning issued.",
        hours=50,
    ),
    _closed_incident(
        47460,
        "Hacktool detected on PAM-ZH-PSM01 (authorised penetration test)",
        when=at(2026, 9, 12, 13, 30),
        group="soc-l1",
        analyst="avogel",
        priority=M,
        source="defender-xdr",
        triage="Mimikatz-like tool started by the pentest account of PT-2026-07, inside "
        "the agreed window.",
        closing="Confirmed with the test lead: authorised. Closed as false positive.",
        hours=2,
        entity_ref="device:pam-zh-psm01",
        services=(inv.PAM,),
    ),
    _closed_incident(
        47520,
        "Lookalike domain privatbank-login.example registered",
        when=at(2026, 9, 16, 7, 30),
        group="soc-l1",
        analyst="avogel",
        priority=M,
        source="threat-intel",
        triage="Registered on 09-15 with a copy of our login page, not yet used in mails.",
        closing="Taken down by the registrar on 09-17, blocked on proxy and mail.",
        hours=30,
        services=(inv.E_BANKING,),
    ),
    _closed_incident(
        47580,
        "Vishing: caller impersonating IT asked a Geneva employee for an MFA code",
        when=at(2026, 9, 19, 14, 0),
        group="soc-l1",
        analyst="avogel",
        priority=M,
        source=None,
        triage="The employee did not give the code and reported the call. Caller ID "
        "spoofed to the service desk number.",
        closing="Warning on the intranet, service desk reminded never to ask for codes.",
        hours=5,
    ),
    _closed_incident(
        47650,
        "Malware attachment detonated in the sandbox, not delivered",
        when=at(2026, 9, 23, 8, 45),
        group="soc-l1",
        analyst="avogel",
        priority=L,
        source="defender-office",
        triage="Safe attachments detonated an ISO with a loader; 17 recipients, none received it.",
        closing="Sender and hash blocked; sandbox report in SEC-HUN-47660.",
        hours=3,
    ),
    _closed_incident(
        47805,
        "EU subsidiary online banking unavailable for 3 hours after a faulty WAF rule",
        when=at(2026, 9, 24, 8, 13),
        group="soc-l2",
        analyst="rkeller",
        priority=H,
        source="sentinel",
        triage="A WAF rule of the 07:30 change blocked every login of the EU portal. Not "
        "an attack. Change rolled back at 11:05.",
        closing="Root cause in the change review; DORA reports filed, final report due "
        "one month after the last intermediate report.",
        hours=30,
        contained=True,
        triage_by="avogel",
        services=(inv.E_BANKING,),
    ),
    _closed_incident(
        47860,
        "DNS tunnelling attempt from a developer laptop blocked by the proxy",
        when=at(2026, 10, 2, 16, 20),
        group="soc-l2",
        analyst="rkeller",
        priority=M,
        source="fortianalyzer",
        triage="High-entropy subdomains of `tun.example` from a laptop; a developer "
        "tested a tool from a public repository.",
        closing="Tool removed, developer briefed, detection tuned.",
        hours=20,
        triage_by="avogel",
    ),
    _closed_incident(
        47920,
        "Compromised supplier mailbox sends fake bank details (invoice fraud)",
        when=at(2026, 10, 7, 10, 30),
        group="soc-l2",
        analyst="pfrei",
        priority=H,
        source="defender-office",
        triage="A real supplier's mailbox asked Accounts Payable to change its bank "
        "details. The call-back procedure caught it.",
        closing="Supplier informed, master data unchanged, payment run checked.",
        hours=28,
        triage_by="avogel",
        services=(inv.PAYMENTS_HUB,),
    ),
    _closed_incident(
        47990,
        "Unauthorised scanning from a guest Wi-Fi device (NAC quarantined)",
        when=at(2026, 10, 12, 15, 0),
        group="soc-l1",
        analyst="avogel",
        priority=L,
        source="fortianalyzer",
        triage="A visitor's laptop scanned the guest network; FortiNAC moved it to "
        "quarantine within a minute.",
        closing="Guest network is isolated from the bank's networks; nothing reached.",
        hours=2,
    ),
    _closed_incident(
        48050,
        "Privileged account used outside the change window",
        when=at(2026, 10, 16, 21, 40),
        group="soc-l1",
        analyst="avogel",
        priority=L,
        source="sentinel",
        triage="Admin logon to DC-ZH-01 at 21:30 through a recorded CyberArk session.",
        closing="Emergency change approved at 21:20 (missing link in the change tool). "
        "False positive.",
        hours=10,
        entity_ref="device:dc-zh-01",
    ),
    _closed_incident(
        48090,
        "Phishing: fake FINMA letter to Compliance",
        when=at(2026, 10, 20, 9, 10),
        group="soc-l1",
        analyst="avogel",
        priority=L,
        source="report-phishing",
        triage="Mail in FINMA's name from `finma-portal.example` with a link to a "
        '"survey". Two reports from Compliance.',
        closing="Purged and blocked; FINMA's real channel is the survey platform only.",
        hours=3,
    ),
    _closed_incident(
        48130,
        "Session token theft attempt (AiTM) against a Treasury user",
        when=at(2026, 10, 22, 11, 45),
        group="soc-l2",
        analyst="rkeller",
        priority=M,
        source="entra-id-protection",
        triage="Token replay from `203.0.113.99` blocked by the compliant-device policy.",
        closing="Sessions revoked, password reset, user's device clean.",
        hours=24,
        triage_by="avogel",
        services=(inv.TREASURY,),
    ),
    _closed_task(
        "SEC-HUN-47100",
        TicketType.THREAT_HUNT,
        "Hunt: AiTM phishing kit indicators from the sector alert",
        when=at(2026, 8, 25, 8, 0),
        group="soc-l2",
        analyst="rkeller",
        finding="No sign-in from the kit's proxy ranges in 60 days; detections added.",
        days=2,
    ),
    _closed_task(
        "SEC-HUN-47555",
        TicketType.THREAT_HUNT,
        "Hunt: living-off-the-land binaries on Payments Hub servers",
        when=at(2026, 9, 17, 9, 0),
        group="soc-l2",
        analyst="rkeller",
        finding="Only expected admin use of `certutil` and `bitsadmin`, all in change windows.",
        days=3,
        closed=False,
    ),
    _closed_task(
        "SEC-HUN-47660",
        TicketType.THREAT_HUNT,
        "Sandbox analysis of the ISO attachment of SEC-INC-47650",
        when=at(2026, 9, 23, 9, 30),
        group="malware-analysis",
        analyst="rkeller",
        finding="Loader of a commodity stealer; indicators shared with the sector "
        "intelligence group.",
        days=1,
        parent="SEC-INC-47650",
    ),
    _closed_task(
        "SEC-HUN-47720",
        TicketType.THREAT_HUNT,
        "UEBA: review a score of 71 for a Treasury user",
        when=at(2026, 9, 29, 7, 30),
        group="insider-risk",
        analyst="pfrei",
        finding="Month-end closing explains the volume; no data left the bank.",
        days=1,
    ),
    _closed_task(
        "SEC-PRB-47400",
        TicketType.PROBLEM,
        "Recurring false positives of the impossible-travel rule for EU staff",
        when=at(2026, 9, 10, 8, 0),
        group="soc-leads",
        analyst="kzimmermann",
        finding="Named locations for the Luxembourg office added; false positives down by 90 %.",
        days=6,
    ),
    _closed_task(
        "SEC-PRB-47890",
        TicketType.PROBLEM,
        "Phishing reports reach the SOC with a 4 hour delay",
        when=at(2026, 10, 5, 8, 0),
        group="soc-leads",
        analyst="pfrei",
        finding="The report mailbox was polled hourly and triaged by hand. Fixed with "
        "the report-phishing source and the phishing triage automation.",
        days=4,
    ),
)

CASES: tuple[SeedTicket, ...] = (*OPEN_CASES, *CLOSED_CASES)
