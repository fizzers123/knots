"""Tasks (KN-030): vulnerabilities with inventory SLAs, findings and security exceptions.

Details rows are contract objects (``FindingDetails``, ``ExceptionDetails``), so the
seed is checked against the KN-016 rules when it is imported: the 12 month limit, the
reminder 30 days before expiry, the authority of regulator findings. The ticket's
``dueAt`` is the finding's due date, the exception's expiry and the vulnerability's SLA
(``vibesoar_policy.sla``: PROD tier 0 in 7 days, DEV in 90 days).
"""

from datetime import datetime, timedelta

from vibesoar_contracts.compliance import EvidenceLink
from vibesoar_contracts.enums import ApprovalDecision, Classification, Priority, TicketType
from vibesoar_contracts.ticket_details import (
    REMINDER_BEFORE,
    CompensatingControl,
    ExceptionDetails,
    FindingDetails,
    FindingSource,
)
from vibesoar_db.seed.demo import inventory as inv
from vibesoar_db.seed.demo.model import (
    SYSTEM_ACTOR,
    Assign,
    Comment,
    Created,
    Decision,
    Event,
    SeedTicket,
    Transition,
    at,
)

APPROVE = ApprovalDecision.APPROVE
REJECT = ApprovalDecision.REJECT
INTERNAL = Classification.INTERNAL
CONFIDENTIAL = Classification.CONFIDENTIAL

KEV_CVE = "CVE-2026-27481"
VPN_CVE = "CVE-2026-31940"


def _task(
    ticket_id: str,
    ticket_type: TicketType,
    title: str,
    *,
    priority: Priority,
    group: str,
    requester: str,
    events: tuple[Event, ...],
    description: str = "",
    due_at: datetime | None = None,
    services: tuple[str, ...] = (),
    parent: str | None = None,
    classification: Classification = INTERNAL,
    watchers: tuple[str, ...] = (),
) -> SeedTicket:
    return SeedTicket(
        id=ticket_id,
        type=ticket_type,
        title=title,
        description_md=description,
        priority=priority,
        classification=classification,
        group=group,
        sla_policy_id=(
            "request-high" if priority in {Priority.HIGH, Priority.CRITICAL} else "request-medium"
        ),
        requester=requester,
        created_by=requester,
        parent=parent,
        due_at=due_at,
        service_ids=services,
        watchers=watchers,
        events=events,
    )


KEV_OPENED = at(2026, 10, 29, 8, 0)
DEV_OPENED = at(2026, 10, 29, 8, 5)
VPN_OPENED = at(2026, 10, 29, 10, 0)

VULNERABILITIES: tuple[SeedTicket, ...] = (
    _task(
        "SEC-VUL-48260",
        TicketType.VULNERABILITY,
        f"{KEV_CVE}: request smuggling in the e-banking reverse proxy (KEV) on EBK-ZH-WEB01/02",
        priority=Priority.CRITICAL,
        group="vulnerability-management",
        requester="bfrei",
        services=(inv.E_BANKING,),
        due_at=KEV_OPENED + timedelta(days=7),
        watchers=("cbaumann",),
        description=(
            f"`{KEV_CVE}` is on the known exploited vulnerabilities list since 10-28. "
            "Internet-facing hosts of the E-Banking Portal PROD (tier 0): SLA 7 days.\n\n"
            "- `EBK-ZH-WEB01`, `EBK-ZH-WEB02`, `EBK-GE-WEB01`\n"
            "- Fixed version from the vendor since 10-27; WAF signature as a stopgap"
        ),
        events=(
            Created(KEV_OPENED, "bfrei", entity_ref="device:ebk-zh-web01"),
            Assign(KEV_OPENED + timedelta(minutes=2), "bfrei", "bfrei"),
            Transition(KEV_OPENED + timedelta(minutes=30), "bfrei", "in_progress"),
            Comment(
                at(2026, 10, 29, 16, 0),
                "bfrei",
                "WAF virtual patch active on all three hosts. Patch window agreed with "
                "Digital Banking for 11-01 02:00 (rolling, no downtime).",
            ),
        ),
    ),
    _task(
        "SEC-VUL-48261",
        TicketType.VULNERABILITY,
        f"{KEV_CVE}: request smuggling in the reverse proxy on EBK-ZH-D-APP01 (DEV)",
        priority=Priority.MEDIUM,
        group="vulnerability-management",
        requester="bfrei",
        services=(inv.E_BANKING,),
        due_at=DEV_OPENED + timedelta(days=90),
        description="Same CVE as SEC-VUL-48260 on the DEV instance: SLA 90 days.",
        events=(Created(DEV_OPENED, "bfrei", entity_ref="device:ebk-zh-d-app01"),),
    ),
    _task(
        "SEC-VUL-48254",
        TicketType.VULNERABILITY,
        f"{VPN_CVE}: pre-auth overflow in the SSL-VPN of the VPN appliances",
        priority=Priority.CRITICAL,
        group="vulnerability-management",
        requester="rkeller",
        parent="SEC-ADV-48251",
        services=(inv.REMOTE_ACCESS,),
        due_at=VPN_OPENED + timedelta(days=14),
        description=(
            "From the BACS advisory SEC-ADV-48251. Remote Access VPN PROD (tier 1): SLA "
            "14 days, 4 appliances; TEST and DEV follow."
        ),
        events=(
            Created(VPN_OPENED, "rkeller", entity_ref="device:vpn-zh-01"),
            Assign(VPN_OPENED + timedelta(minutes=5), "bfrei", "bfrei"),
            Transition(VPN_OPENED + timedelta(hours=1), "bfrei", "in_progress"),
            Comment(
                at(2026, 10, 29, 18, 0),
                "bfrei",
                "VPN-ZH-02 and VPN-GE-01 updated tonight; VPN-ZH-01 and VPN-LU-01 on 10-31 "
                "when the traffic is moved over.",
                entity_ref="device:vpn-zh-02",
            ),
        ),
    ),
    _task(
        "SEC-VUL-46510",
        TicketType.VULNERABILITY,
        "Windows Server 2012 R2 out of support on PAY-ZH-T-LEG01 (Payments Hub TEST)",
        priority=Priority.HIGH,
        group="vulnerability-management",
        requester="bfrei",
        services=(inv.PAYMENTS_HUB,),
        description=(
            "The legacy SIC test simulator only runs on Windows Server 2012 R2. Accepted "
            "under SEC-EXC-46512 until 2027-03-31."
        ),
        events=(
            Created(at(2026, 4, 2, 8, 0), "bfrei", entity_ref="device:pay-zh-t-leg01"),
            Assign(at(2026, 4, 2, 8, 1), "bfrei", "bfrei"),
            Transition(at(2026, 4, 2, 9, 0), "bfrei", "in_progress"),
            Comment(
                at(2026, 4, 14, 10, 10),
                "bfrei",
                "Risk accepted in SEC-EXC-46512 (isolated VLAN, no PROD data, monthly "
                "scan). Resolved until the exception expires.",
            ),
            Transition(at(2026, 4, 14, 10, 15), "bfrei", "resolved"),
        ),
    ),
    _task(
        "SEC-VUL-47018",
        TicketType.VULNERABILITY,
        "Weak SFTP ciphers on TRS-ZH-APP01 (counterparty interface)",
        priority=Priority.MEDIUM,
        group="vulnerability-management",
        requester="bfrei",
        services=(inv.TREASURY,),
        description="The counterparty bank supports only CBC ciphers until its migration.",
        events=(
            Created(at(2026, 5, 11, 8, 0), "bfrei", entity_ref="device:trs-zh-app01"),
            Assign(at(2026, 5, 11, 8, 1), "bfrei", "bfrei"),
            Transition(at(2026, 5, 11, 9, 0), "bfrei", "in_progress"),
            Transition(at(2026, 5, 20, 11, 10), "bfrei", "resolved"),
        ),
    ),
    _task(
        "SEC-VUL-47120",
        TicketType.VULNERABILITY,
        "OpenSSL update on MKD-ZH-FEED01",
        priority=Priority.MEDIUM,
        group="vulnerability-management",
        requester="bfrei",
        services=(inv.MARKET_DATA,),
        events=(
            Created(at(2026, 8, 25, 8, 0), "bfrei", entity_ref="device:mkd-zh-feed01"),
            Assign(at(2026, 8, 25, 8, 1), "bfrei", "bfrei"),
            Transition(at(2026, 8, 26, 9, 0), "bfrei", "in_progress"),
            Transition(at(2026, 9, 1, 20, 0), "bfrei", "resolved"),
            Transition(at(2026, 9, 2, 8, 0), "bfrei", "closed"),
        ),
    ),
)


def _exception_details(
    ticket_id: str,
    *,
    risk_owner: str,
    statement: str,
    controls: tuple[str, ...],
    requested_at: datetime,
    approved_at: datetime | None,
    expires_at: datetime,
    covered: tuple[str, ...] = (),
) -> ExceptionDetails:
    return ExceptionDetails(
        ticket_id=ticket_id,
        risk_owner_id=risk_owner,
        risk_statement=statement,
        compensating_controls=[CompensatingControl(description=c) for c in controls],
        requested_at=requested_at,
        approved_at=approved_at,
        expires_at=expires_at,
        reminder_at=expires_at - REMINDER_BEFORE,
        covered_ticket_ids=list(covered),
    )


def _exception(
    number: int,
    title: str,
    *,
    requester: str,
    requested_at: datetime,
    description: str,
    after: tuple[Event, ...],
    services: tuple[str, ...] = (),
    due_at: datetime,
    assessed: bool = True,
) -> SeedTicket:
    """Requested, then (``assessed``) assessed from 30 minutes later; ``after`` continues
    the history."""
    events: tuple[Event, ...] = (Created(requested_at, requester),)
    if assessed:
        events += (
            Assign(requested_at + timedelta(minutes=20), "bfrei", "bfrei"),
            Transition(requested_at + timedelta(minutes=30), "bfrei", "assessing"),
            *after,
        )
    return _task(
        f"SEC-EXC-{number}",
        TicketType.SECURITY_EXCEPTION,
        title,
        priority=Priority.MEDIUM,
        group="vulnerability-management",
        requester=requester,
        description=description,
        services=services,
        due_at=due_at,
        events=events,
    )


LEGACY_REQUESTED = at(2026, 4, 8, 9, 0)
LEGACY_APPROVED = at(2026, 4, 14, 10, 0)
LEGACY_EXPIRES = at(2027, 3, 31, 16, 0)
SFTP_REQUESTED = at(2026, 5, 12, 8, 0)
SFTP_APPROVED = at(2026, 5, 20, 11, 0)
SFTP_EXPIRES = at(2026, 11, 19, 11, 0)
"""20 days after the scenario's "now": the reminder went out on 10-20."""
FEED_REQUESTED = at(2026, 10, 28, 14, 0)
USB_REQUESTED = at(2026, 10, 30, 8, 30)
KIOSK_REQUESTED = at(2026, 9, 7, 9, 0)
PRINT_REQUESTED = at(2025, 9, 25, 9, 0)
PRINT_APPROVED = at(2025, 10, 1, 9, 0)
PRINT_EXPIRES = at(2026, 9, 30, 9, 0)
DESK_REQUESTED = at(2026, 9, 28, 9, 0)
DESK_APPROVED = at(2026, 9, 30, 14, 0)
BATCH_REQUESTED = at(2026, 10, 26, 9, 0)
BATCH_APPROVED = at(2026, 10, 27, 14, 0)

EXCEPTIONS: tuple[SeedTicket, ...] = (
    _exception(
        46512,
        "Legacy Windows Server 2012 R2 on Payments Hub TEST (PAY-ZH-T-LEG01) until 2027-03",
        requester="bfrei",
        requested_at=LEGACY_REQUESTED,
        services=(inv.PAYMENTS_HUB,),
        due_at=LEGACY_EXPIRES,
        description=(
            "The SIC test simulator runs only on Windows Server 2012 R2 until the vendor's "
            "new version (planned Q1 2027). Covers SEC-VUL-46510 and SEC-FND-47330."
        ),
        after=(
            Decision(at(2026, 4, 13, 15, 0), "sbrunner", 1, 2, APPROVE, "Business need."),
            Decision(LEGACY_APPROVED, "msteiner", 2, 2, APPROVE, "Isolated VLAN confirmed."),
            Transition(LEGACY_APPROVED + timedelta(minutes=5), "bfrei", "active"),
        ),
    ),
    _exception(
        47020,
        "Weak SFTP ciphers for the counterparty interface on TRS-ZH-APP01",
        requester="bfrei",
        requested_at=SFTP_REQUESTED,
        services=(inv.TREASURY,),
        due_at=SFTP_EXPIRES,
        description="Until the counterparty bank migrates its SFTP server. Covers SEC-VUL-47018.",
        after=(
            Decision(at(2026, 5, 19, 9, 0), "rhuber", 1, 2, APPROVE),
            Decision(SFTP_APPROVED, "msteiner", 2, 2, APPROVE, "Source restricted to one IP."),
            Transition(SFTP_APPROVED + timedelta(minutes=5), "bfrei", "active"),
            Comment(
                at(2026, 10, 20, 11, 5),
                "bfrei",
                "Reminder: expires on 2026-11-19. The counterparty confirmed its migration "
                "for 11-14; no extension planned.",
            ),
        ),
    ),
    _exception(
        48238,
        "Local admin rights for the market data feed handler on MKD-ZH-FEED01",
        requester="bfrei",
        requested_at=FEED_REQUESTED,
        services=(inv.MARKET_DATA,),
        due_at=at(2027, 4, 30, 16, 0),
        description="The vendor's feed handler needs local admin for its auto-update.",
        after=(),
    ),
    _exception(
        48269,
        "USB mass storage for the offline submission of the regulatory reports",
        requester="droth",
        requested_at=USB_REQUESTED,
        services=(inv.REGULATORY_REPORTING,),
        due_at=at(2027, 1, 31, 16, 0),
        description=(
            "Two Regulatory Reporting PCs need encrypted USB sticks for the authority's "
            "offline channel until the SFTP channel (FW-REQ-48265) is live."
        ),
        after=(),
        assessed=False,
    ),
    _exception(
        47300,
        "MFA exemption for the trading floor kiosk accounts",
        requester="bfrei",
        requested_at=KIOSK_REQUESTED,
        due_at=at(2027, 3, 7, 16, 0),
        description="Requested by Trading and Markets for shared kiosk sign-ins.",
        after=(
            Decision(
                at(2026, 9, 9, 10, 0),
                "msteiner",
                1,
                2,
                REJECT,
                "No MFA exemptions for interactive accounts; use FIDO2 keys on the kiosks.",
            ),
        ),
    ),
    _exception(
        46700,
        "TLS 1.0 on the old print server PRT-ZH-01 until the migration",
        requester="bfrei",
        requested_at=PRINT_REQUESTED,
        services=(inv.PRINT,),
        due_at=PRINT_EXPIRES,
        description="Old label printers of the mail room speak TLS 1.0 only.",
        after=(
            Decision(PRINT_APPROVED, "msteiner", 1, 1, APPROVE),
            Transition(PRINT_APPROVED + timedelta(minutes=5), "bfrei", "active"),
            Transition(PRINT_EXPIRES, SYSTEM_ACTOR, "expired"),
        ),
    ),
    _exception(
        47750,
        "Shared admin account on the Treasury dealing desk",
        requester="bfrei",
        requested_at=DESK_REQUESTED,
        services=(inv.TREASURY,),
        due_at=at(2026, 12, 31, 16, 0),
        description="Until the dealing desk servers are onboarded to CyberArk.",
        after=(
            Decision(DESK_APPROVED, "rhuber", 1, 1, APPROVE),
            Transition(DESK_APPROVED + timedelta(minutes=5), "bfrei", "active"),
            Comment(
                at(2026, 10, 15, 9, 0),
                "bfrei",
                "CyberArk onboarding finished early; the shared account is disabled.",
            ),
            Transition(at(2026, 10, 15, 9, 5), "bfrei", "revoked"),
        ),
    ),
    _exception(
        48200,
        "Legacy cipher on the Core Banking batch interface during the migration weekend",
        requester="bfrei",
        requested_at=BATCH_REQUESTED,
        services=(inv.CORE_BANKING,),
        due_at=at(2026, 12, 15, 16, 0),
        description="Old and new batch servers run in parallel until 12-15.",
        after=(
            Decision(at(2026, 10, 27, 10, 0), "rhuber", 1, 2, APPROVE),
            Decision(BATCH_APPROVED, "msteiner", 2, 2, APPROVE, "Starts with the cut-over."),
        ),
    ),
)

EXCEPTION_DETAILS: tuple[ExceptionDetails, ...] = (
    _exception_details(
        "SEC-EXC-46512",
        risk_owner="sbrunner",
        statement="An unsupported operating system without security updates runs the SIC "
        "test simulator. A compromise could reach other Payments Hub TEST hosts.",
        controls=(
            "Isolated TEST VLAN; only the Payments Hub TEST application server may connect.",
            "No PROD data; synthetic test data only.",
            "Monthly authenticated vulnerability scan and Defender for Servers.",
        ),
        requested_at=LEGACY_REQUESTED,
        approved_at=LEGACY_APPROVED,
        expires_at=LEGACY_EXPIRES,
        covered=("SEC-VUL-46510", "SEC-FND-47330"),
    ),
    _exception_details(
        "SEC-EXC-47020",
        risk_owner="fwidmer",
        statement="CBC ciphers on the SFTP interface weaken the confidentiality of money "
        "market confirmations.",
        controls=("Firewall allows only the counterparty's single address.",),
        requested_at=SFTP_REQUESTED,
        approved_at=SFTP_APPROVED,
        expires_at=SFTP_EXPIRES,
        covered=("SEC-VUL-47018",),
    ),
    _exception_details(
        "SEC-EXC-48238",
        risk_owner="sgraf",
        statement="A vendor service with local admin rights could be abused to take over "
        "the feed handler host.",
        controls=("Application allow-listing on MKD-ZH-FEED01.",),
        requested_at=FEED_REQUESTED,
        approved_at=None,
        expires_at=at(2027, 4, 30, 16, 0),
    ),
    _exception_details(
        "SEC-EXC-48269",
        risk_owner="droth",
        statement="Reports with confidential figures leave the bank on removable media.",
        controls=(
            "Hardware-encrypted sticks from IT only, registered by serial number.",
            "USB allowed on two named PCs only.",
        ),
        requested_at=USB_REQUESTED,
        approved_at=None,
        expires_at=at(2027, 1, 31, 16, 0),
    ),
    _exception_details(
        "SEC-EXC-47300",
        risk_owner="lmoser",
        statement="Shared kiosk accounts without MFA could be used from anywhere.",
        controls=("Conditional access limited to the trading floor network.",),
        requested_at=KIOSK_REQUESTED,
        approved_at=None,
        expires_at=at(2027, 3, 7, 16, 0),
    ),
    _exception_details(
        "SEC-EXC-46700",
        risk_owner="nammann",
        statement="TLS 1.0 between the print server and the label printers can be downgraded.",
        controls=("Printers in a separate VLAN of the mail room.",),
        requested_at=PRINT_REQUESTED,
        approved_at=PRINT_APPROVED,
        expires_at=PRINT_EXPIRES,
    ),
    _exception_details(
        "SEC-EXC-47750",
        risk_owner="fwidmer",
        statement="A shared admin account makes actions on the dealing desk servers "
        "untraceable to a person.",
        controls=("Password in the vault, checked out with a ticket number.",),
        requested_at=DESK_REQUESTED,
        approved_at=DESK_APPROVED,
        expires_at=at(2026, 12, 31, 16, 0),
    ),
    _exception_details(
        "SEC-EXC-48200",
        risk_owner="tschmid",
        statement="During the migration the batch interface accepts a deprecated cipher.",
        controls=("Interface reachable only from the two batch servers.",),
        requested_at=BATCH_REQUESTED,
        approved_at=BATCH_APPROVED,
        expires_at=at(2026, 12, 15, 16, 0),
    ),
)


FINDINGS: tuple[SeedTicket, ...] = (
    _task(
        "SEC-FND-47200",
        TicketType.FINDING,
        "Internal audit IA-2026-14: PAM sessions not reviewed within 30 days",
        priority=Priority.HIGH,
        group="soc-leads",
        requester="auditor1",
        services=(inv.PAM,),
        due_at=at(2026, 12, 31, 16, 0),
        description=(
            "Recorded privileged sessions on Tier 0 and Tier 1 systems were reviewed after "
            "41 days on average (policy: 30 days). 12 % were never reviewed."
        ),
        events=(
            Created(at(2026, 9, 1, 8, 0), "auditor1"),
            Assign(at(2026, 9, 1, 9, 0), "kzimmermann", "kzimmermann"),
            Transition(at(2026, 9, 3, 10, 0), "kzimmermann", "remediation"),
            Comment(
                at(2026, 9, 3, 10, 5),
                "kzimmermann",
                "Plan: session review in the JIT access panel of each ticket, weekly "
                "sample by the SOC leads, PAM owner M. Gerber reports the backlog monthly.",
            ),
        ),
    ),
    _task(
        "SEC-FND-47640",
        TicketType.FINDING,
        "FINMA: asset inventory incomplete",
        priority=Priority.HIGH,
        group="soc-leads",
        requester="kzimmermann",
        due_at=at(2027, 3, 31, 16, 0),
        description=(
            "Supervisory review 2026: not every host has a service, an owner and a "
            "criticality in the inventory, so the bank cannot show which critical "
            "functions an incident affects."
        ),
        events=(
            Created(at(2026, 9, 22, 8, 0), "kzimmermann"),
            Assign(at(2026, 9, 22, 8, 1), "kzimmermann", "kzimmermann"),
            Transition(at(2026, 9, 25, 9, 0), "kzimmermann", "remediation"),
            Comment(
                at(2026, 10, 26, 15, 0),
                "kzimmermann",
                "CMDB sync to KNOTS live: 121 hosts with service and owner. Open: 9 hosts "
                "in Defender without a CMDB record, shadow IT review with the business "
                "units in November.",
            ),
        ),
    ),
    _task(
        "SEC-FND-48192",
        TicketType.FINDING,
        "Penetration test PT-2026-09: stored XSS in the e-banking secure messaging",
        priority=Priority.HIGH,
        group="vulnerability-management",
        requester="bfrei",
        services=(inv.E_BANKING,),
        due_at=at(2026, 11, 22, 16, 0),
        classification=CONFIDENTIAL,
        description="Rated high by the testers; exploitable by an authenticated client.",
        events=(
            Created(at(2026, 10, 23, 8, 0), "bfrei"),
            Assign(at(2026, 10, 23, 8, 1), "bfrei", "bfrei"),
        ),
    ),
    _task(
        "SEC-FND-46900",
        TicketType.FINDING,
        "External audit EA-2026-07: firewall rule review evidence missing for Q1",
        priority=Priority.MEDIUM,
        group="network-security",
        requester="bfrei",
        due_at=at(2026, 9, 30, 16, 0),
        events=(
            Created(at(2026, 8, 5, 8, 0), "bfrei"),
            Assign(at(2026, 8, 5, 8, 1), "bfrei", "bfrei"),
            Transition(at(2026, 8, 5, 9, 0), "bfrei", "remediation"),
            Comment(
                at(2026, 9, 15, 9, 0),
                "bfrei",
                "Recertification campaigns now run in KNOTS (FW-RCT-46860) with the "
                "decisions as evidence.",
            ),
            Transition(at(2026, 9, 15, 9, 5), "bfrei", "verified"),
            Transition(at(2026, 9, 20, 8, 0), "bfrei", "closed"),
        ),
    ),
    _task(
        "SEC-FND-47330",
        TicketType.FINDING,
        "Penetration test PT-2026-07: TLS 1.0 and SMBv1 on PAY-ZH-T-LEG01",
        priority=Priority.MEDIUM,
        group="vulnerability-management",
        requester="bfrei",
        services=(inv.PAYMENTS_HUB,),
        due_at=LEGACY_EXPIRES,
        events=(
            Created(at(2026, 9, 14, 8, 0), "bfrei", entity_ref="device:pay-zh-t-leg01"),
            Assign(at(2026, 9, 14, 8, 1), "bfrei", "bfrei"),
            Comment(
                at(2026, 9, 14, 8, 30),
                "bfrei",
                "Same host as SEC-EXC-46512; added to the exception's covered items.",
            ),
            Transition(at(2026, 9, 14, 8, 35), "bfrei", "risk_accepted"),
        ),
    ),
    _task(
        "SEC-FND-47560",
        TicketType.FINDING,
        "Internal audit IA-2026-11: leaver accounts disabled late",
        priority=Priority.MEDIUM,
        group="iam",
        requester="auditor1",
        due_at=at(2026, 10, 31, 16, 0),
        events=(
            Created(at(2026, 9, 17, 8, 0), "auditor1"),
            Assign(at(2026, 9, 17, 9, 0), "lhofer", "lhofer"),
            Transition(at(2026, 9, 18, 9, 0), "lhofer", "remediation"),
            Comment(
                at(2026, 10, 27, 10, 0),
                "lhofer",
                "Leavers are disabled from the HR feed at 18:00 of the last day; sample "
                "of October all on time. Waiting for audit to close.",
            ),
            Transition(at(2026, 10, 27, 10, 5), "lhofer", "verified"),
        ),
    ),
)


def _evidence(label: str, ref: str) -> EvidenceLink:
    return EvidenceLink(label=label, ref=ref)


FINDING_DETAILS: tuple[FindingDetails, ...] = (
    FindingDetails(
        ticket_id="SEC-FND-47200",
        source=FindingSource.INTERNAL_AUDIT,
        reference="IA-2026-14",
        remediation_owner_id="mgerber",
        due_at=at(2026, 12, 31, 16, 0),
        evidence_refs=[
            _evidence("Recorded sessions on the PAM session manager", "device:pam-zh-psm01")
        ],
    ),
    FindingDetails(
        ticket_id="SEC-FND-47640",
        source=FindingSource.REGULATOR,
        authority="FINMA",
        reference="FINMA supervisory review 2026, item 4",
        remediation_owner_id="kzimmermann",
        due_at=at(2027, 3, 31, 16, 0),
    ),
    FindingDetails(
        ticket_id="SEC-FND-48192",
        source=FindingSource.PENTEST,
        reference="PT-2026-09-03",
        remediation_owner_id="cbaumann",
        due_at=at(2026, 11, 22, 16, 0),
    ),
    FindingDetails(
        ticket_id="SEC-FND-46900",
        source=FindingSource.EXTERNAL_AUDIT,
        reference="EA-2026-07",
        remediation_owner_id="msteiner",
        due_at=at(2026, 9, 30, 16, 0),
        evidence_refs=[_evidence("H1 2026 recertification of fw-ge-01", "FW-RCT-46860")],
    ),
    FindingDetails(
        ticket_id="SEC-FND-47330",
        source=FindingSource.PENTEST,
        reference="PT-2026-07-11",
        remediation_owner_id="sbrunner",
        due_at=LEGACY_EXPIRES,
        evidence_refs=[_evidence("Risk acceptance", "SEC-EXC-46512")],
    ),
    FindingDetails(
        ticket_id="SEC-FND-47560",
        source=FindingSource.INTERNAL_AUDIT,
        reference="IA-2026-11",
        remediation_owner_id="lhofer",
        due_at=at(2026, 10, 31, 16, 0),
        evidence_refs=[_evidence("Leaver of September", "ACC-LVR-47480")],
    ),
)

TASKS: tuple[SeedTicket, ...] = (*VULNERABILITIES, *EXCEPTIONS, *FINDINGS)
