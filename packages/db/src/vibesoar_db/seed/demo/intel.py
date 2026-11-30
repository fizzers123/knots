"""Advisories and security reports (KN-030).

Advisories (``SEC-ADV``) come from BACS, a sector feed and vendors; their applicability
checks match the seeded inventory (``inventory.py``) with the criteria of
``vibesoar_api.advisories.matching`` (``service:AA-<n>``, CVE ids, products).

Security reports (``SEC-RPT``) are raised by employees in the staff portal, in the shape
the portal creates them (KN-015): ``source = portal``, ``internal``, team SOC L1,
requester and creator the employee. Triage converts a report into a case (the report
becomes the incident's child) or closes it with a reason and a plain-language outcome.
"""

from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_contracts.portal import SecurityReportOutcome
from vibesoar_contracts.ticket_details import AdvisoryApplicability, ApplicabilityStatus
from vibesoar_db.seed.demo import inventory as inv
from vibesoar_db.seed.demo.cases import PAYROLL_PHISHING
from vibesoar_db.seed.demo.model import (
    PORTAL_SOURCE,
    SYSTEM_ACTOR,
    Assign,
    Comment,
    Created,
    Note,
    SeedTicket,
    SeedWrite,
    Transition,
    at,
)
from vibesoar_db.seed.demo.remediation import VPN_CVE

INTERNAL = Classification.INTERNAL
CONFIDENTIAL = Classification.CONFIDENTIAL
THREAT_INTEL = "threat-intel"


def _advisory_created(year: int, month: int, day: int, hour: int, minute: int, ref: str) -> Created:
    return Created(
        at(year, month, day, hour, minute),
        SYSTEM_ACTOR,
        verb="created this ticket from advisory",
        object=ref,
        via=THREAT_INTEL,
        via_label="Threat Intelligence",
    )


def _advisory(
    number: int,
    title: str,
    description: str,
    events: tuple[Created | Assign | Transition | Comment | Note, ...],
    priority: Priority = Priority.HIGH,
    services: tuple[str, ...] = (),
) -> SeedTicket:
    return SeedTicket(
        id=f"SEC-ADV-{number}",
        type=TicketType.THREAT_ADVISORY,
        title=title,
        description_md=description,
        priority=priority,
        classification=INTERNAL,
        group="soc-l2",
        sla_policy_id="request-high" if priority is Priority.HIGH else "request-medium",
        created_by=SYSTEM_ACTOR,
        source=THREAT_INTEL,
        service_ids=services,
        events=events,
    )


VPN_CHECKED = at(2026, 10, 29, 7, 45)
KIT_CHECKED = at(2026, 10, 20, 8, 30)
VENDOR_CHECKED = at(2026, 10, 17, 9, 15)

ADVISORIES: tuple[SeedTicket, ...] = (
    _advisory(
        48251,
        f"BACS: SSL-VPN pre-auth vulnerability in VPN appliances exploited ({VPN_CVE})",
        (
            f"BACS warns of active exploitation of `{VPN_CVE}` in the SSL-VPN of a widely "
            "used VPN appliance (versions before 7.4.6). Operators of critical "
            "infrastructure should patch immediately and hunt for signs of compromise."
        ),
        (
            _advisory_created(2026, 10, 29, 7, 30, "BACS-ADV-2026-114"),
            Assign(at(2026, 10, 29, 7, 35), "rkeller", "rkeller"),
            Transition(at(2026, 10, 29, 7, 36), "rkeller", "assessing"),
            Note(
                VPN_CHECKED,
                "rkeller",
                SeedWrite.ADVISORY_CHECKED,
                "checked the advisory against the inventory:",
                "applicable, 1 service and 6 hosts",
            ),
            Transition(at(2026, 10, 29, 7, 50), "rkeller", "applicable"),
            Comment(
                at(2026, 10, 29, 10, 5),
                "rkeller",
                "Remote Access VPN (AA-1520) runs the affected version on all six "
                "appliances. Patching in SEC-VUL-48254, hunting in SEC-HUN-48256.",
                entity_ref="device:vpn-zh-01",
            ),
        ),
        services=(inv.REMOTE_ACCESS,),
    ),
    _advisory(
        48232,
        "Sector alert: phishing kit aimed at e-banking clients of Swiss private banks",
        (
            "The sector's intelligence sharing group reports a phishing kit that copies "
            "the e-banking login of Swiss private banks, relays the SMS code in real time "
            "and uses lookalike domains registered a day before the campaign."
        ),
        (
            _advisory_created(2026, 10, 20, 8, 0, "SECTOR-2026-0412"),
            Assign(at(2026, 10, 20, 8, 10), "rkeller", "rkeller"),
            Transition(at(2026, 10, 20, 8, 12), "rkeller", "assessing"),
            Note(
                KIT_CHECKED,
                "rkeller",
                SeedWrite.ADVISORY_CHECKED,
                "checked the advisory against the inventory:",
                "applicable, 1 service and 4 hosts",
            ),
            Transition(at(2026, 10, 20, 8, 35), "rkeller", "applicable"),
            Comment(
                at(2026, 10, 23, 9, 30),
                "rkeller",
                "Detection for newly registered lookalike domains live (SVC-REQ-48195), "
                "takedown service briefed. Closing.",
            ),
            Transition(at(2026, 10, 23, 9, 35), "rkeller", "closed"),
        ),
        services=(inv.E_BANKING,),
    ),
    _advisory(
        48105,
        "Vendor advisory: authentication bypass in the Lyra Core banking suite (fictional)",
        "The vendor of a core banking suite reports an authentication bypass in its "
        "web console before version 5.2.",
        (
            _advisory_created(2026, 10, 17, 9, 0, "VENDOR-MC-2026-07"),
            Assign(at(2026, 10, 17, 9, 5), "rkeller", "rkeller"),
            Transition(at(2026, 10, 17, 9, 6), "rkeller", "assessing"),
            Note(
                VENDOR_CHECKED,
                "rkeller",
                SeedWrite.ADVISORY_CHECKED,
                "checked the advisory against the inventory:",
                "not applicable",
            ),
            Comment(
                at(2026, 10, 17, 9, 20),
                "rkeller",
                "We run the Corvus Core suite, not Lyra Core. Not applicable.",
            ),
            Transition(at(2026, 10, 17, 9, 25), "rkeller", "not_applicable"),
        ),
        priority=Priority.MEDIUM,
    ),
    _advisory(
        48264,
        "BACS: fake FINMA letters sent to bank clients by post and mail",
        "BACS reports letters and mails in FINMA's name that ask bank clients to "
        '"confirm" their e-banking credentials on a website.',
        (
            _advisory_created(2026, 10, 30, 7, 5, "BACS-ADV-2026-117"),
            Assign(at(2026, 10, 30, 7, 20), "pfrei", "pfrei"),
            Transition(at(2026, 10, 30, 7, 21), "pfrei", "assessing"),
            Comment(
                at(2026, 10, 30, 7, 40),
                "pfrei",
                "Possibly the same group as SEC-INC-48263. Comparing the landing pages.",
            ),
        ),
        services=(inv.E_BANKING,),
    ),
    _advisory(
        48270,
        "Vendor: security update for the mail servers (cumulative update, November)",
        "The mail server vendor released a cumulative update with fixes for three "
        "vulnerabilities rated important.",
        (_advisory_created(2026, 10, 30, 8, 40, "VENDOR-MX-2026-11"),),
        priority=Priority.MEDIUM,
    ),
)

E_BANKING_HOSTS = tuple(h.entity_id for h in inv.HOSTS if h.service_id == inv.E_BANKING)

APPLICABILITY: tuple[AdvisoryApplicability, ...] = (
    AdvisoryApplicability(
        ticket_id="SEC-ADV-48251",
        status=ApplicabilityStatus.APPLICABLE,
        checked_at=VPN_CHECKED,
        criteria=[f"service:{inv.REMOTE_ACCESS}", VPN_CVE],
        matched_service_ids=[inv.REMOTE_ACCESS],
        matched_host_ids=list(inv.VPN_HOSTS),
    ),
    AdvisoryApplicability(
        ticket_id="SEC-ADV-48232",
        status=ApplicabilityStatus.APPLICABLE,
        checked_at=KIT_CHECKED,
        criteria=[f"service:{inv.E_BANKING}"],
        matched_service_ids=[inv.E_BANKING],
        matched_host_ids=list(E_BANKING_HOSTS),
    ),
    AdvisoryApplicability(
        ticket_id="SEC-ADV-48105",
        status=ApplicabilityStatus.NOT_APPLICABLE,
        checked_at=VENDOR_CHECKED,
        criteria=["product:lyra-core < 5.2"],
        message="No host runs the product.",
    ),
)

ADVISORY_HUNT = SeedTicket(
    id="SEC-HUN-48256",
    type=TicketType.THREAT_HUNT,
    title=f"Hunt: exploitation of {VPN_CVE} on the VPN appliances",
    description_md=(
        "Check the appliances' crash logs, new admin accounts and outbound connections "
        "since 10-01, as the BACS advisory SEC-ADV-48251 describes."
    ),
    priority=Priority.HIGH,
    classification=CONFIDENTIAL,
    group="soc-l2",
    sla_policy_id="request-high",
    requester="rkeller",
    created_by="rkeller",
    parent="SEC-ADV-48251",
    service_ids=(inv.REMOTE_ACCESS,),
    events=(
        Created(at(2026, 10, 29, 10, 0), "rkeller", entity_ref="device:vpn-zh-01"),
        Assign(at(2026, 10, 29, 10, 1), "rkeller", "rkeller"),
        Transition(at(2026, 10, 29, 10, 30), "rkeller", "in_progress"),
        Comment(
            at(2026, 10, 29, 17, 0),
            "rkeller",
            "VPN-ZH-02 and VPN-GE-01 clean. VPN-ZH-01 shows two crashes of the SSL-VPN "
            "daemon on 10-26; forensic export requested from the vendor.",
            entity_ref="device:vpn-zh-01",
        ),
    ),
)


def _report_created(year: int, month: int, day: int, hour: int, minute: int, who: str) -> Created:
    return Created(
        at(year, month, day, hour, minute),
        who,
        verb="reported a security issue",
        write=SeedWrite.PORTAL_ITEM_CREATED,
        via=PORTAL_SOURCE,
        via_label="Staff portal",
    )


def _report(
    number: int,
    title: str,
    requester: str,
    description: str,
    events: tuple[Created | Assign | Transition | Comment, ...],
    *,
    priority: Priority = Priority.MEDIUM,
    outcome: SecurityReportOutcome | None = None,
    outcome_text: str | None = None,
    parent: str | None = None,
) -> SeedTicket:
    return SeedTicket(
        id=f"SEC-RPT-{number}",
        type=TicketType.SECURITY_REPORT,
        title=title,
        description_md=f"Reported in the staff portal.\n\n> {description}",
        priority=priority,
        classification=INTERNAL,
        group="soc-l1",
        sla_policy_id=f"request-{priority.value}",
        requester=requester,
        created_by=requester,
        source=PORTAL_SOURCE,
        report_outcome=outcome,
        outcome_text=outcome_text,
        parent=parent,
        events=events,
    )


REPORTS: tuple[SeedTicket, ...] = (
    _report(
        48248,
        "Phishing mail: salary statement asks me to sign in",
        "jmeier",
        'A mail "Your October salary statement" asks me to sign in on a page that '
        "looks like ours. I did not enter anything.",
        (
            _report_created(2026, 10, 28, 15, 45, "jmeier"),
            Assign(at(2026, 10, 28, 15, 50), "avogel", "avogel"),
            Transition(at(2026, 10, 28, 15, 55), "avogel", "triage"),
            Transition(at(2026, 10, 28, 16, 5), "avogel", "converted"),
        ),
        outcome=SecurityReportOutcome.CONVERTED_TO_CASE,
        outcome_text=(
            "Thank you, Jana. It was a phishing campaign; we removed the mails from all "
            "mailboxes. You do not need to do anything else."
        ),
        parent=PAYROLL_PHISHING.id,
    ),
    _report(
        48216,
        "Lost badge",
        "nammann",
        "I lost my badge on the way to the office this morning.",
        (
            _report_created(2026, 10, 27, 7, 15, "nammann"),
            Assign(at(2026, 10, 27, 7, 25), "avogel", "avogel"),
            Transition(at(2026, 10, 27, 7, 30), "avogel", "triage"),
            Transition(at(2026, 10, 27, 7, 40), "avogel", "closed"),
        ),
        priority=Priority.LOW,
        outcome=SecurityReportOutcome.ALREADY_HANDLED,
        outcome_text=(
            "Facility Security blocked your badge at 07:20. A replacement is ready at the "
            "reception."
        ),
    ),
    _report(
        48266,
        'Suspicious phone call: "IT onboarding" asked for my MFA setup code',
        "tmeyer",
        "Someone called my private phone, said he is from IT onboarding and asked for "
        "the code to set up my authenticator before my first day. I did not give it.",
        (
            _report_created(2026, 10, 30, 7, 30, "tmeyer"),
            Assign(at(2026, 10, 30, 7, 40), "avogel", "avogel"),
            Transition(at(2026, 10, 30, 7, 45), "avogel", "triage"),
            Comment(
                at(2026, 10, 30, 8, 0),
                "avogel",
                "Same pattern as SEC-INC-47580 (vishing). Checking the MFA registration "
                "of the account and other joiners starting on 11-02.",
            ),
        ),
        priority=Priority.MEDIUM,
    ),
    _report(
        48170,
        "Mail from an unknown sender with an offer",
        "droth",
        "I got a mail with an offer for a conference and a link. Is it safe?",
        (
            _report_created(2026, 10, 21, 13, 0, "droth"),
            Assign(at(2026, 10, 21, 13, 15), "avogel", "avogel"),
            Transition(at(2026, 10, 21, 13, 20), "avogel", "closed"),
        ),
        priority=Priority.LOW,
        outcome=SecurityReportOutcome.MARKETING_OR_SPAM,
        outcome_text="This was a marketing mail, not a threat. You can delete it.",
    ),
    _report(
        48268,
        "USB stick found in a meeting room",
        "droth",
        "There is a USB stick without a label in meeting room ZH-3.12. I did not plug it in.",
        (_report_created(2026, 10, 30, 8, 20, "droth"),),
        priority=Priority.LOW,
    ),
)

INTEL: tuple[SeedTicket, ...] = (*ADVISORIES, ADVISORY_HUNT, *REPORTS)
