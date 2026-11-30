"""SEC-INC-48213 with its timeline, and the other tickets of the demo across every queue.

Each ticket is a history of events (see ``model.replay``); its state, assignee, group,
approvals, SLA clocks and activity feed are derived from it. Times are UTC.

The 25 tickets of VS-041 are written out here; KN-030 adds the bank in motion from
``cases``, ``requests``, ``remediation`` and ``intel``. ``TICKETS`` merges the activity
notes of the reporting decisions and submissions (``reporting.notes_for``) into each
history.
"""

from dataclasses import replace

from vibesoar_contracts.enums import ApprovalDecision, Classification, Priority, TicketType
from vibesoar_db.seed.demo import (
    breaches,
    cases,
    insider,
    intel,
    remediation,
    reporting,
    requests,
)
from vibesoar_db.seed.demo.graph import ALERT_ID, RULE_88_APPROVAL_NOTE
from vibesoar_db.seed.demo.model import (
    SYSTEM_ACTOR,
    Assign,
    Comment,
    Created,
    Decision,
    Note,
    SeedTicket,
    SeedWrite,
    Transition,
    at,
)

APPROVE = ApprovalDecision.APPROVE
REJECT = ApprovalDecision.REJECT
INTERNAL = Classification.INTERNAL
CONFIDENTIAL = Classification.CONFIDENTIAL

DEFENDER = "defender-endpoint"
DEFENDER_LABEL = "Microsoft Defender for Endpoint"


INCIDENT_48213 = SeedTicket(
    id="SEC-INC-48213",
    type=TicketType.INCIDENT,
    title="Malware contained on LAPTOP-ZH-0412",
    description_md=(
        f"Microsoft Defender for Endpoint alert `{ALERT_ID}` (high): information stealing "
        "malware communicating with a known C2 server.\n\n"
        "- **Device:** `device:laptop-zh-0412` (LAPTOP-ZH-0412), user `user:jmeier`\n"
        "- **Initial access:** phishing mail *Offene Rechnung 2026-10* from "
        "`billing@invoices-portal.example` with `Rechnung_2026-10.zip`\n"
        "- **Execution:** ZIP opened with vulnerable 7-Zip 24.07 (CVE-2025-0411), the EXE "
        "was extracted without Mark-of-the-Web\n"
        "- **C2:** `203.0.113.47` (`update-check.example`) through the proxy\n"
        "- **Containment:** Defender isolated the device automatically\n"
        "- **Techniques:** T1566.001, T1553.005, T1555.003, T1071.001"
    ),
    priority=Priority.HIGH,
    classification=CONFIDENTIAL,
    group="soc-l1",
    sla_policy_id="incident-high",
    created_by=SYSTEM_ACTOR,
    discovered_at=at(2026, 10, 27, 7, 39),
    events=(
        Created(
            at(2026, 10, 27, 7, 42),
            SYSTEM_ACTOR,
            verb="created this ticket from alert",
            write=SeedWrite.ALERT_INCIDENT,
            object=ALERT_ID,
            via=DEFENDER,
            via_label=DEFENDER_LABEL,
            entity_ref="device:laptop-zh-0412",
        ),
        Assign(at(2026, 10, 27, 7, 46), "avogel", "avogel"),
        Transition(at(2026, 10, 27, 7, 46, 30), "avogel", "in_progress"),
        Comment(
            at(2026, 10, 27, 7, 52),
            "avogel",
            "Triage: phishing mail *Offene Rechnung 2026-10* from "
            "`billing@invoices-portal.example` was delivered at 07:31. The ZIP was opened "
            "with **7-Zip 24.07** (CVE-2025-0411), so Mark-of-the-Web was lost and the EXE "
            "ran. The stealer read the browser credential store and reached C2 "
            "`203.0.113.47` through the proxy (rules #12 and #40). Defender isolated "
            "`LAPTOP-ZH-0412` automatically at 07:39.",
            entity_ref="device:laptop-zh-0412",
        ),
        Comment(
            at(2026, 10, 27, 7, 58),
            "avogel",
            "Rule #88 is wider than FW-REQ-31402 asked for. @rkeller please check.",
            entity_ref="firewall_rule:fw-zh-01-88",
        ),
        Assign(at(2026, 10, 27, 8, 1), "avogel", "rkeller", group="soc-l2"),
        Comment(
            at(2026, 10, 27, 8, 9),
            "rkeller",
            "Confirmed: at 07:30 the laptop opened SMB to `FS-ZH01`, allowed by rule #88. "
            "FW-REQ-31402 approved SMB for **Finance staff only**, *until FSSO is live*, "
            "but the rule still allows all of `Office-Clients-Net`. No reads from the "
            "Finance share in the Defender timeline. I will narrow #88 with Network "
            "Security.\n\nNext: reset Jana Meier's password and revoke her sessions, the "
            "stealer read her browser credential store.",
            entity_ref="firewall_rule:fw-zh-01-88",
        ),
        Transition(at(2026, 10, 27, 8, 12), "rkeller", "contained"),
        Comment(
            at(2026, 10, 27, 9, 40),
            "rkeller",
            "Sandbox verdict for `Rechnung_2026-10.zip`: malicious (VaultLeech), see "
            "SEC-HUN-48228. Hunting for the indicators in SEC-HUN-48230, 7-Zip patching in "
            "SEC-VUL-48236.",
            entity_ref="file:3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261",
        ),
    ),
)


SECURITY: tuple[SeedTicket, ...] = (
    SeedTicket(
        id="SEC-INC-47702",
        type=TicketType.INCIDENT,
        title="Mail with client statement sent to wrong recipient",
        description_md=(
            "A portfolio statement was sent to an external recipient at "
            "`partner-bank.example` by mistake. The client is identified only in this "
            "restricted field: **Demo Client A** (fictional, no real data). The recipient "
            "confirmed deletion in writing."
        ),
        priority=Priority.MEDIUM,
        classification=Classification.CID,
        cid_fields=("descriptionMd",),
        group="soc-l2",
        sla_policy_id="incident-medium",
        created_by="avogel",
        discovered_at=at(2026, 9, 2, 12, 55),
        events=(
            Created(at(2026, 9, 2, 13, 10), "avogel"),
            Assign(at(2026, 9, 2, 13, 12), "avogel", "rkeller"),
            Transition(at(2026, 9, 2, 13, 20), "rkeller", "in_progress"),
            Comment(
                at(2026, 9, 2, 13, 45),
                "rkeller",
                "Recall failed, the mail was delivered at 12:41. The recipient's security "
                "desk confirmed deletion at 14:30. Client details stay in the restricted "
                "description.",
            ),
            Note(
                at(2026, 9, 2, 15, 0),
                "rkeller",
                SeedWrite.REGIME_ASSESSED,
                "assessed",
                "FINMA Guidance 05/2020 cyber attack report as reportable",
            ),
            Note(
                at(2026, 9, 2, 15, 2),
                "rkeller",
                SeedWrite.REGIME_ASSESSED,
                "assessed",
                "Swiss ISG cyber attack report to BACS as not reportable",
            ),
            Note(
                at(2026, 9, 2, 15, 3),
                "rkeller",
                SeedWrite.REGIME_ASSESSED,
                "assessed",
                "DORA major ICT-related incident as not reportable",
            ),
            Transition(at(2026, 9, 2, 16, 0), "rkeller", "resolved"),
            Note(
                at(2026, 9, 3, 9, 30),
                "rkeller",
                SeedWrite.SUBMISSION_RECORDED,
                "recorded",
                "the Initial report to FINMA as submitted (reference FINMA-2026-09-0117)",
            ),
            Note(
                at(2026, 9, 4, 16, 0),
                "rkeller",
                SeedWrite.SUBMISSION_RECORDED,
                "recorded",
                "the Full report to FINMA as submitted (reference FINMA-2026-09-0117-F)",
            ),
        ),
    ),
    SeedTicket(
        id="SEC-INC-48219",
        type=TicketType.INCIDENT,
        title="Reported phishing: invoice mail to M. Steiner (same campaign as SEC-INC-48213)",
        description_md=(
            "M. Steiner reported *Offene Rechnung 2026-10* from "
            "`billing@invoices-portal.example`. The attachment was not opened."
        ),
        priority=Priority.LOW,
        classification=CONFIDENTIAL,
        group="soc-l1",
        sla_policy_id="incident-low",
        requester="msteiner",
        created_by="msteiner",
        discovered_at=at(2026, 10, 27, 8, 15),
        events=(
            Created(
                at(2026, 10, 27, 8, 20),
                "msteiner",
                entity_ref="mail:c2e95b17-8d3a-4f60-b1e4-7a9d2c5f8e30",
            ),
            Assign(at(2026, 10, 27, 8, 25), "avogel", "avogel"),
            Transition(at(2026, 10, 27, 8, 26), "avogel", "in_progress"),
            Comment(
                at(2026, 10, 27, 8, 40),
                "avogel",
                "Same sender and attachment hash as SEC-INC-48213. No click, no process "
                "start on M. Steiner's device. Waiting for the campaign purge.",
            ),
        ),
    ),
    SeedTicket(
        id="SEC-INC-48262",
        type=TicketType.INCIDENT,
        title="Password spray against the VPN portal from 203.0.113.0/24",
        description_md=(
            "Entra ID reported 214 failed sign-ins against 61 accounts from `203.0.113.0/24` "
            "within 20 minutes. No successful sign-in so far."
        ),
        priority=Priority.MEDIUM,
        classification=CONFIDENTIAL,
        group="soc-l1",
        sla_policy_id="incident-medium",
        created_by=SYSTEM_ACTOR,
        discovered_at=at(2026, 10, 30, 6, 5),
        events=(
            Created(
                at(2026, 10, 30, 6, 12),
                SYSTEM_ACTOR,
                verb="created this ticket from alert",
                write=SeedWrite.ALERT_INCIDENT,
                object="vs-builtin-0003",
                via="detection",
                via_label="Detection",
            ),
        ),
    ),
    SeedTicket(
        id="SEC-INC-46931",
        type=TicketType.INCIDENT,
        title="Adware browser extension on LAPTOP-ZH-0388",
        priority=Priority.LOW,
        classification=INTERNAL,
        group="soc-l1",
        sla_policy_id="incident-low",
        created_by=SYSTEM_ACTOR,
        discovered_at=at(2026, 8, 11, 8, 58),
        events=(
            Created(
                at(2026, 8, 11, 9, 5),
                SYSTEM_ACTOR,
                verb="created this ticket from alert",
                write=SeedWrite.ALERT_INCIDENT,
                object="da-demo-46931",
                via=DEFENDER,
                via_label=DEFENDER_LABEL,
            ),
            Assign(at(2026, 8, 11, 9, 20), "avogel", "avogel"),
            Transition(at(2026, 8, 11, 9, 21), "avogel", "in_progress"),
            Comment(
                at(2026, 8, 11, 10, 5),
                "avogel",
                "Removed the extension through Live Response. It injected ads only; no "
                "credential or file access.",
            ),
            Transition(at(2026, 8, 11, 10, 10), "avogel", "resolved"),
        ),
    ),
    SeedTicket(
        id="SEC-HUN-48228",
        type=TicketType.THREAT_HUNT,
        title="Sandbox analysis of Rechnung_2026-10.zip",
        priority=Priority.MEDIUM,
        classification=CONFIDENTIAL,
        group="malware-analysis",
        sla_policy_id="request-medium",
        requester="rkeller",
        created_by="rkeller",
        parent="SEC-INC-48213",
        events=(
            Created(at(2026, 10, 27, 8, 50), "rkeller"),
            Assign(at(2026, 10, 27, 8, 50, 30), "rkeller", "rkeller"),
            Transition(at(2026, 10, 27, 8, 51), "rkeller", "in_progress"),
            Comment(
                at(2026, 10, 27, 9, 32),
                "rkeller",
                "ANY.RUN verdict: **malicious**, VaultLeech Stealer. Drops "
                "`Rechnung_2026-10.pdf.exe`, reads browser credential stores and beacons to "
                "`update-check.example` (`203.0.113.47`).",
                entity_ref="file:3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261",
            ),
            Transition(at(2026, 10, 27, 9, 35), "rkeller", "resolved"),
        ),
    ),
    SeedTicket(
        id="SEC-HUN-48230",
        type=TicketType.THREAT_HUNT,
        title="Hunt: VaultLeech indicators on Zurich clients",
        description_md=(
            "Indicators from SEC-INC-48213: `203.0.113.47`, `update-check.example`, "
            "`invoices-portal.example` and the SHA-256 of `Rechnung_2026-10.pdf.exe`."
        ),
        priority=Priority.MEDIUM,
        classification=CONFIDENTIAL,
        group="soc-l2",
        sla_policy_id="request-medium",
        requester="rkeller",
        created_by="rkeller",
        parent="SEC-INC-48213",
        events=(
            Created(at(2026, 10, 27, 9, 0), "rkeller"),
            Assign(at(2026, 10, 27, 9, 0, 30), "rkeller", "rkeller"),
            Transition(at(2026, 10, 27, 9, 10), "rkeller", "in_progress"),
            Comment(
                at(2026, 10, 28, 10, 0),
                "rkeller",
                "No hits for `203.0.113.47` or `update-check.example` outside "
                "LAPTOP-ZH-0412 in 30 days of proxy logs. Checking the EXE hash next.",
            ),
        ),
    ),
    SeedTicket(
        id="SEC-HUN-48222",
        type=TicketType.THREAT_HUNT,
        title="Detonate the attachment reported in SEC-INC-48219",
        priority=Priority.LOW,
        classification=CONFIDENTIAL,
        group="malware-analysis",
        sla_policy_id="request-low",
        requester="avogel",
        created_by="avogel",
        parent="SEC-INC-48219",
        events=(Created(at(2026, 10, 27, 8, 45), "avogel"),),
    ),
    SeedTicket(
        id="SEC-HUN-48255",
        type=TicketType.THREAT_HUNT,
        title="UEBA: review a score of 64 for a Client Advisory user",
        description_md=(
            "The UEBA score is above the review threshold of 60. One factor is restricted "
            "(HR need-to-know); open the user only with that grant."
        ),
        priority=Priority.MEDIUM,
        classification=CONFIDENTIAL,
        group="insider-risk",
        sla_policy_id="request-medium",
        created_by=SYSTEM_ACTOR,
        events=(Created(at(2026, 10, 29, 7, 17), SYSTEM_ACTOR, via="ueba", via_label="UEBA"),),
    ),
    SeedTicket(
        id="SEC-VUL-48236",
        type=TicketType.VULNERABILITY,
        title="CVE-2025-0411: update 7-Zip to 24.09 on Zurich clients",
        description_md=(
            "7-Zip before 24.09 drops Mark-of-the-Web when extracting nested archives. "
            "Exploited in SEC-INC-48213. Tenable lists 38 affected clients."
        ),
        priority=Priority.HIGH,
        classification=INTERNAL,
        group="vulnerability-management",
        sla_policy_id="request-high",
        requester="rkeller",
        created_by="rkeller",
        parent="SEC-INC-48213",
        events=(
            Created(at(2026, 10, 27, 9, 2), "rkeller", entity_ref="vulnerability:cve-2025-0411"),
        ),
    ),
    SeedTicket(
        id="SEC-VUL-45518",
        type=TicketType.VULNERABILITY,
        title="SMB signing not required on FS-ZH01",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="vulnerability-management",
        sla_policy_id="request-medium",
        requester="bfrei",
        created_by="bfrei",
        events=(
            Created(at(2025, 11, 4, 8, 0), "bfrei", entity_ref="vulnerability:tenable-57608"),
            Assign(at(2025, 11, 4, 8, 5), "bfrei", "bfrei"),
            Transition(at(2025, 11, 10, 9, 0), "bfrei", "in_progress"),
            Comment(
                at(2026, 10, 20, 14, 0),
                "bfrei",
                "Change window agreed with Finance for the weekend of 2026-11-14.",
            ),
        ),
    ),
    SeedTicket(
        id="SEC-PRB-48241",
        type=TicketType.PROBLEM,
        title="Rule #88 still open to all office clients: FSSO never went live",
        description_md=(
            "FW-REQ-31402 approved SMB to FS-ZH01 for Finance staff only. The rule was "
            "opened to `Office-Clients-Net` *until FSSO is live* (FW-CHG-18877). The "
            "narrowing in FW-CHG-20231 was rejected in 2023 because FSSO was postponed, "
            "and nobody reopened it. Find every rule with the same pattern."
        ),
        priority=Priority.HIGH,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-high",
        requester="rkeller",
        created_by="rkeller",
        parent="SEC-INC-48213",
        events=(
            Created(at(2026, 10, 28, 9, 0), "rkeller", entity_ref="firewall_rule:fw-zh-01-88"),
        ),
    ),
    SeedTicket(
        id="SEC-PRB-48247",
        type=TicketType.PROBLEM,
        title="Purge the whole phishing campaign in the credential-stealer playbook",
        priority=Priority.LOW,
        classification=INTERNAL,
        group="soc-leads",
        sla_policy_id="request-low",
        requester="pfrei",
        created_by="pfrei",
        events=(
            Created(at(2026, 10, 28, 11, 30), "pfrei"),
            Assign(at(2026, 10, 28, 11, 31), "pfrei", "pfrei"),
        ),
    ),
)


FIREWALL: tuple[SeedTicket, ...] = (
    SeedTicket(
        id="FW-REQ-31402",
        type=TicketType.FIREWALL_REQUEST,
        title="Finance clients to Srv-Finance SMB",
        description_md=(
            "Finance staff in Zurich need SMB (445) to `FS-ZH01` for month-end closing.\n\n"
            "- **Source:** Finance clients only (GG-ZH-Finance, through FSSO)\n"
            "- **Destination:** FS-ZH01 in Srv-Finance\n"
            "- **Business owner:** R. Huber"
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="rhuber",
        created_by="rhuber",
        events=(
            Created(at(2022, 3, 14, 10, 0), "rhuber"),
            Transition(at(2022, 3, 14, 10, 5), "rhuber", "waiting_for_approval"),
            Decision(
                at(2022, 3, 15, 9, 0),
                "msteiner",
                1,
                1,
                APPROVE,
                RULE_88_APPROVAL_NOTE,
                approver_group="network-security",
            ),
            Comment(
                at(2022, 3, 15, 9, 1),
                "msteiner",
                "Approved: **Finance staff only, until FSSO is live.** Until then the rule "
                "has to allow `Office-Clients-Net`; narrow it to GG-ZH-Finance as soon as "
                "FSSO is live.",
            ),
            Assign(at(2022, 3, 15, 9, 20), "msteiner", "bfrei"),
            Transition(at(2022, 3, 15, 11, 5), "bfrei", "implemented"),
            Transition(at(2022, 3, 16, 8, 0), "bfrei", "closed"),
        ),
    ),
    SeedTicket(
        id="FW-CHG-18877",
        type=TicketType.FIREWALL_CHANGE,
        title="Implement FW-REQ-31402: rule #88 Office-Clients to FS-ZH01 SMB",
        description_md=(
            "Create rule #88 on `fw-zh-01`: `Office-Clients-Net` to `FS-ZH01`, service SMB. "
            "Temporary source scope: all office clients until FSSO is live (FW-REQ-31402)."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="bfrei",
        created_by="bfrei",
        parent="FW-REQ-31402",
        events=(
            Created(at(2022, 3, 15, 9, 30), "bfrei"),
            Assign(at(2022, 3, 15, 9, 31), "bfrei", "bfrei"),
            Transition(at(2022, 3, 15, 9, 35), "bfrei", "waiting_for_approval"),
            Decision(
                at(2022, 3, 15, 10, 10),
                "rhuber",
                1,
                2,
                APPROVE,
                "Business need confirmed for Finance.",
            ),
            Decision(
                at(2022, 3, 15, 10, 30),
                "msteiner",
                2,
                2,
                APPROVE,
                "Temporary scope accepted until FSSO is live.",
                approver_group="network-security",
            ),
            Transition(at(2022, 3, 15, 11, 0), "bfrei", "implemented"),
            Transition(at(2022, 3, 16, 8, 0), "bfrei", "closed"),
        ),
    ),
    SeedTicket(
        id="FW-CHG-20231",
        type=TicketType.FIREWALL_CHANGE,
        title="Narrow rule #88 to GG-ZH-Finance after FSSO go-live",
        description_md=(
            "Replace the source `Office-Clients-Net` of rule #88 with the FSSO group "
            "GG-ZH-Finance, as FW-REQ-31402 asked for."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="bfrei",
        created_by="bfrei",
        parent="FW-REQ-31402",
        events=(
            Created(at(2023, 5, 8, 8, 30), "bfrei"),
            Assign(at(2023, 5, 8, 8, 31), "bfrei", "bfrei"),
            Transition(at(2023, 5, 8, 8, 40), "bfrei", "waiting_for_approval"),
            Decision(
                at(2023, 5, 10, 14, 0),
                "rhuber",
                1,
                2,
                REJECT,
                "FSSO rollout is postponed to 2024. Narrowing now would cut off Finance; "
                "keep rule #88 until FSSO is live.",
            ),
            Comment(
                at(2023, 5, 10, 14, 20),
                "bfrei",
                "Rejected by the business owner. Reopen when FSSO is live.",
            ),
            Transition(at(2023, 5, 11, 8, 0), "bfrei", "closed"),
        ),
    ),
    SeedTicket(
        id="FW-REQ-48120",
        type=TicketType.FIREWALL_REQUEST,
        title="Srv-Finance to the payment provider's SFTP server",
        description_md=(
            "SFTP (22) from `FS-ZH01` to `203.0.113.120` (`sftp.payments.example`) for the "
            "new payment file upload from 2026-11-15."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="rhuber",
        created_by="rhuber",
        events=(Created(at(2026, 10, 26, 15, 0), "rhuber"),),
    ),
    *(
        SeedTicket(
            id=ticket_id,
            type=TicketType.RULE_RECERTIFICATION,
            title=f"Recertify orphaned rule #{policy_id} on fw-zh-01",
            description_md=(
                f"Rule `firewall_rule:fw-zh-01-{policy_id}` has no request ticket. Find its "
                "business owner, confirm the business need or remove the rule."
            ),
            priority=Priority.MEDIUM,
            classification=INTERNAL,
            group="network-security",
            sla_policy_id="request-medium",
            requester="bfrei",
            created_by="bfrei",
            events=(Created(at(2026, 10, 1, 6, 0), "bfrei"),),
        )
        for ticket_id, policy_id in (("FW-RCT-41207", 12), ("FW-RCT-41208", 40))
    ),
)


def _access_request(
    ticket_id: str, group_name: str, owner: str, opened_day: tuple[int, int, int], reason: str
) -> SeedTicket:
    year, month, day = opened_day
    return SeedTicket(
        id=ticket_id,
        type=TicketType.ACCESS_REQUEST,
        title=f"Access to {group_name} for Jana Meier",
        description_md=reason,
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="jmeier",
        created_by="jmeier",
        events=(
            Created(at(year, month, day, 8, 0), "jmeier", entity_ref="user:jmeier"),
            Transition(at(year, month, day, 8, 5), "jmeier", "waiting_for_approval"),
            Assign(at(year, month, day, 8, 30), "lhofer", "lhofer"),
            Decision(at(year, month, day, 10, 0), owner, 1, 2, APPROVE, "Owner approval."),
            Decision(at(year, month, day, 11, 0), "msteiner", 2, 2, APPROVE),
            Transition(at(year, month, day, 11, 5), SYSTEM_ACTOR, "implemented"),
        ),
    )


IDENTITY: tuple[SeedTicket, ...] = (
    _access_request(
        "ACC-REQ-27760",
        "GG-ZH-Office-Users",
        "sbrunner",
        (2024, 2, 5),
        "Joiner Finance ZH: standard office access.",
    ),
    _access_request(
        "ACC-REQ-29815",
        "GG-ZH-Finance",
        "rhuber",
        (2024, 6, 3),
        "Member of the Finance department Zurich.",
    ),
    _access_request(
        "ACC-REQ-30551",
        "GG-FS-ZH01-Finance-RW",
        "rhuber",
        (2024, 8, 19),
        "Month-end closing needs write access to the Finance share on FS-ZH01.",
    ),
    SeedTicket(
        id="ACC-JNR-48160",
        type=TicketType.JOINER,
        title="Joiner: T. Meyer, Finance Accountant, starts 2026-11-02",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="rhuber",
        created_by="rhuber",
        events=(
            Created(at(2026, 10, 26, 9, 0), "rhuber"),
            Assign(at(2026, 10, 26, 9, 30), "lhofer", "lhofer"),
            Comment(
                at(2026, 10, 26, 9, 35),
                "lhofer",
                "Role template *Finance Accountant*. Waiting for the HR record before "
                "planning the joiner.",
            ),
        ),
    ),
    SeedTicket(
        id="ACC-REV-48100",
        type=TicketType.ACCESS_REVIEW,
        title="Q4 2026 access review: GG-FS-ZH01-Finance-RW",
        description_md="The owner R. Huber confirms or revokes every member of the group.",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="lhofer",
        created_by="lhofer",
        events=(Created(at(2026, 10, 15, 7, 0), "lhofer"),),
    ),
)


SERVICE: tuple[SeedTicket, ...] = (
    SeedTicket(
        id="SVC-REQ-48150",
        type=TicketType.SERVICE_REQUEST,
        title="New Defender device group for the EU subsidiary clients",
        priority=Priority.LOW,
        classification=INTERNAL,
        group="service-desk",
        sla_policy_id="request-low",
        requester="avogel",
        created_by="avogel",
        events=(
            Created(at(2026, 10, 26, 10, 0), "avogel"),
            Assign(at(2026, 10, 26, 10, 5), "lhofer", "lhofer"),
            Transition(at(2026, 10, 26, 10, 10), "avogel", "waiting_for_approval"),
        ),
    ),
)

VS041_TICKETS: tuple[SeedTicket, ...] = (
    INCIDENT_48213,
    *SECURITY,
    *FIREWALL,
    *IDENTITY,
    *SERVICE,
)


def _with_reporting_notes(ticket: SeedTicket) -> SeedTicket:
    notes = reporting.notes_for(ticket.id)
    if not notes:
        return ticket
    return replace(ticket, events=tuple(sorted((*ticket.events, *notes), key=lambda e: e.at)))


TICKETS: tuple[SeedTicket, ...] = tuple(
    _with_reporting_notes(t)
    for t in (
        *VS041_TICKETS,
        *cases.CASES,
        *requests.REQUESTS,
        *remediation.TASKS,
        *intel.INTEL,
        *breaches.TICKETS,
        *insider.TICKETS,
    )
)
