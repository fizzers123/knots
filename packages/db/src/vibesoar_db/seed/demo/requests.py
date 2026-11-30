"""Requests and reviews of the bank in motion (KN-030), open and closed in every state.

Portal items (``source = portal``) look as the staff portal creates them (KN-015):
``internal``, requester and creator the employee, the activity notes the requester
reads marked ``requester``. Access requests are routed: step 1 the line manager of the
person the access is for (up the chain when a manager asks for a team member), step 2
the entitlement's owner, each an ``approvals`` row with ``assigned_to``.
"""

from vibesoar_contracts.enums import ApprovalDecision, Classification, Priority, TicketType
from vibesoar_db.seed.demo import inventory as inv
from vibesoar_db.seed.demo.model import (
    PORTAL_SOURCE,
    SYSTEM_ACTOR,
    Assign,
    Comment,
    Created,
    Decision,
    SeedTicket,
    SeedWrite,
    Transition,
    at,
)

APPROVE = ApprovalDecision.APPROVE
REJECT = ApprovalDecision.REJECT
INTERNAL = Classification.INTERNAL
PORTAL_LABEL = "Staff portal"


def _portal_created(when_args: tuple[int, int, int, int, int], actor: str, verb: str) -> Created:
    return Created(
        at(*when_args),
        actor,
        verb=verb,
        via=PORTAL_SOURCE,
        via_label=PORTAL_LABEL,
        write=SeedWrite.PORTAL_ITEM_CREATED,
    )


def _access_description(entitlement: str, person: str, period: str, reason: str) -> str:
    return (
        f"Requested in the staff portal.\n\n- **Entitlement:** {entitlement}\n"
        f"- **For:** {person}\n- **Period:** {period}\n\n> {reason}"
    )


SOD_NOTICE = (
    "\n\n**Segregation of duties:** a conflict was found at submission. The approvers see "
    "it in the request."
)

ACCESS: tuple[SeedTicket, ...] = (
    SeedTicket(
        id="ACC-REQ-48258",
        type=TicketType.ACCESS_REQUEST,
        title="Payments Hub: release payments for Jana Meier",
        description_md=_access_description(
            "Payments Hub: release payments (AA-1301)",
            "Jana Meier",
            "from 2026-11-02, until 2027-10-31",
            "Month-end: second signature for Finance payments while a colleague is on "
            "parental leave.",
        )
        + SOD_NOTICE,
        priority=Priority.HIGH,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-high",
        requester="jmeier",
        created_by="jmeier",
        requested_for="jmeier",
        source=PORTAL_SOURCE,
        service_ids=(inv.PAYMENTS_HUB,),
        step_assignees=("droth", "sbrunner"),
        events=(
            _portal_created((2026, 10, 29, 14, 10), "jmeier", "requested access from the catalog"),
            Transition(at(2026, 10, 29, 14, 10), "jmeier", "waiting_for_approval"),
            Assign(at(2026, 10, 29, 14, 40), "lhofer", "lhofer"),
            Comment(
                at(2026, 10, 29, 14, 45),
                "lhofer",
                "SoD conflict: Jana Meier holds *Payments Hub: enter payments* since "
                "2025-03. With release she could enter and release the same payment. "
                "Recommendation for the approvers: reject, or approve only with a "
                "compensating control (release limit and daily review by Payments "
                "Operations).",
            ),
        ),
    ),
    SeedTicket(
        id="ACC-REQ-48246",
        type=TicketType.ACCESS_REQUEST,
        title="GG-ZH-Finance for Tim Meyer",
        description_md=_access_description(
            "GG-ZH-Finance (directory group)",
            "Tim Meyer",
            "from 2026-11-02",
            "New Finance accountant in my team, starts on 2026-11-02.",
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="droth",
        created_by="droth",
        requested_for="tmeyer",
        source=PORTAL_SOURCE,
        step_assignees=("ulehmann", "rhuber"),
        events=(
            _portal_created((2026, 10, 28, 10, 0), "droth", "requested access from the catalog"),
            Transition(at(2026, 10, 28, 10, 0), "droth", "waiting_for_approval"),
            Decision(
                at(2026, 10, 28, 15, 30),
                "ulehmann",
                1,
                2,
                APPROVE,
                "Approved for the new team member (asked by his manager, so it came to me).",
            ),
            Assign(at(2026, 10, 28, 15, 45), "lhofer", "lhofer"),
        ),
    ),
    SeedTicket(
        id="ACC-REQ-47410",
        type=TicketType.ACCESS_REQUEST,
        title="Payments Hub: read only for Daniel Roth",
        description_md=_access_description(
            "Payments Hub: read only (AA-1301)",
            "Daniel Roth",
            "from 2026-09-14",
            "Follow up the status of Finance payments for the regulatory reports.",
        ),
        priority=Priority.LOW,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-low",
        requester="droth",
        created_by="droth",
        requested_for="droth",
        source=PORTAL_SOURCE,
        service_ids=(inv.PAYMENTS_HUB,),
        step_assignees=("ulehmann", "sbrunner"),
        events=(
            _portal_created((2026, 9, 11, 9, 0), "droth", "requested access from the catalog"),
            Transition(at(2026, 9, 11, 9, 0), "droth", "waiting_for_approval"),
            Decision(at(2026, 9, 11, 13, 0), "ulehmann", 1, 2, APPROVE),
            Decision(at(2026, 9, 12, 8, 30), "sbrunner", 2, 2, APPROVE, "Read only is fine."),
            Assign(at(2026, 9, 12, 8, 40), "lhofer", "lhofer"),
            Transition(at(2026, 9, 12, 8, 45), SYSTEM_ACTOR, "implemented"),
            Comment(
                at(2026, 9, 12, 8, 50),
                "lhofer",
                "The role is active. You see it in Payments Hub after your next sign-in.",
                to_requester=True,
            ),
            Transition(at(2026, 9, 15, 7, 0), "lhofer", "closed"),
        ),
    ),
    SeedTicket(
        id="ACC-REQ-48010",
        type=TicketType.ACCESS_REQUEST,
        title="Payments Hub: release payments for L. Fischer",
        description_md=_access_description(
            "Payments Hub: release payments (AA-1301)",
            "L. Fischer",
            "from 2026-10-19",
            "I move to Payments Operations on 2026-10-19.",
        )
        + SOD_NOTICE,
        priority=Priority.HIGH,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-high",
        requester="lfischer",
        created_by="lfischer",
        requested_for="lfischer",
        source=PORTAL_SOURCE,
        service_ids=(inv.PAYMENTS_HUB,),
        step_assignees=("ulehmann", "sbrunner"),
        events=(
            _portal_created((2026, 10, 13, 8, 20), "lfischer", "requested access from the catalog"),
            Transition(at(2026, 10, 13, 8, 20), "lfischer", "waiting_for_approval"),
            Decision(at(2026, 10, 13, 11, 0), "ulehmann", 1, 2, APPROVE),
            Decision(
                at(2026, 10, 14, 9, 15),
                "sbrunner",
                2,
                2,
                REJECT,
                "SoD: still holds GG-ZH-Client-Advisory. Request again once the move "
                "(ACC-MVR-48190) has removed it.",
            ),
            Comment(
                at(2026, 10, 14, 9, 20),
                "sbrunner",
                "Please request again after your move: client advisory and payment "
                "release cannot be held together.",
                to_requester=True,
            ),
        ),
    ),
    SeedTicket(
        id="ACC-MVR-48190",
        type=TicketType.MOVER,
        title="Mover: L. Fischer, Client Advisory ZH to Payments Operations, 2026-10-19",
        description_md=(
            "HR record: move on 2026-10-19. Remove GG-ZH-Client-Advisory and the client "
            "advisory applications before any Payments Hub role is granted (SoD)."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="lhofer",
        created_by="lhofer",
        requested_for="lfischer",
        events=(
            Created(at(2026, 10, 15, 7, 0), "lhofer"),
            Assign(at(2026, 10, 15, 7, 1), "lhofer", "lhofer"),
            Transition(at(2026, 10, 15, 7, 5), "lhofer", "waiting_for_approval"),
            Decision(at(2026, 10, 16, 10, 0), "sbrunner", 1, 1, APPROVE, "Target role confirmed."),
            Transition(at(2026, 10, 19, 6, 30), SYSTEM_ACTOR, "implemented"),
            Comment(
                at(2026, 10, 19, 7, 0),
                "lhofer",
                "GG-ZH-Client-Advisory removed, Payments Operations template applied. "
                "Payment release to be requested again (ACC-REQ-48010 was rejected).",
            ),
            Transition(at(2026, 10, 23, 8, 0), "lhofer", "closed"),
        ),
    ),
    SeedTicket(
        id="ACC-JNR-48140",
        type=TicketType.JOINER,
        title="Joiner: D. Weber, Finance Analyst, EU subsidiary Luxembourg, starts 2026-10-26",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="lhofer",
        created_by="lhofer",
        requested_for="dweber",
        events=(
            Created(at(2026, 10, 20, 8, 0), "lhofer"),
            Assign(at(2026, 10, 20, 8, 1), "lhofer", "lhofer"),
            Transition(at(2026, 10, 20, 8, 10), "lhofer", "waiting_for_approval"),
            Decision(
                at(2026, 10, 21, 9, 0),
                "rhuber",
                1,
                1,
                APPROVE,
                "Role template *EU Finance Analyst*.",
            ),
            Transition(at(2026, 10, 23, 16, 0), SYSTEM_ACTOR, "implemented"),
            Comment(
                at(2026, 10, 26, 8, 30),
                "lhofer",
                "Account and groups active in `corp.privatbank-europe.example`. Hardware "
                "handed out on the first day; closing after the first-week check.",
            ),
        ),
    ),
    SeedTicket(
        id="ACC-LVR-48244",
        type=TicketType.LEAVER,
        title="Leaver: R. Bachmann, IT Operations, last day 2026-10-30",
        description_md=(
            "HR record: last working day 2026-10-30. Disable the account at 18:00, remove "
            "all groups, and remove or reassign privileged accounts in CyberArk."
        ),
        priority=Priority.HIGH,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-high",
        requester="lhofer",
        created_by="lhofer",
        requested_for="rbachmann",
        watchers=("kzimmermann",),
        due_at=at(2026, 10, 30, 17, 0),
        service_ids=(inv.PAM,),
        events=(
            Created(at(2026, 10, 28, 8, 0), "lhofer"),
            Assign(at(2026, 10, 28, 8, 1), "lhofer", "lhofer"),
            Transition(at(2026, 10, 28, 8, 5), "lhofer", "waiting_for_approval"),
            Decision(
                at(2026, 10, 28, 11, 0),
                "msteiner",
                1,
                1,
                APPROVE,
                "Line management confirms the last day.",
            ),
            Comment(
                at(2026, 10, 29, 16, 30),
                "lhofer",
                "AD disable is scheduled for 10-30 18:00. **CyberArk still lists two "
                "active privileged accounts** owned by R. Bachmann: `adm-rbachmann` "
                "(Tier 1 servers) and the local admin of `fw-zh-01` in the Network safe. "
                "The PAM team must rotate them and move ownership before we close. "
                "@kzimmermann for awareness.",
            ),
        ),
    ),
    SeedTicket(
        id="ACC-LVR-47480",
        type=TicketType.LEAVER,
        title="Leaver: external consultant of the Treasury project (account ext-trs-014)",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="lhofer",
        created_by="lhofer",
        events=(
            Created(at(2026, 9, 14, 8, 0), "lhofer"),
            Assign(at(2026, 9, 14, 8, 1), "lhofer", "lhofer"),
            Transition(at(2026, 9, 14, 8, 2), "lhofer", "waiting_for_approval"),
            Decision(at(2026, 9, 14, 10, 0), "sbrunner", 1, 1, APPROVE),
            Transition(at(2026, 9, 15, 17, 0), SYSTEM_ACTOR, "implemented"),
            Comment(at(2026, 9, 16, 8, 0), "lhofer", "Account disabled, no privileged accounts."),
            Transition(at(2026, 9, 16, 8, 5), "lhofer", "closed"),
        ),
    ),
)

REVIEWS: tuple[SeedTicket, ...] = (
    SeedTicket(
        id="ACC-REV-48099",
        type=TicketType.ACCESS_REVIEW,
        title="Q4 2026 access review campaign: 14 groups and application roles",
        description_md=(
            "Quarterly campaign. Every owner confirms or revokes each member of their "
            "groups and roles by 2026-12-15. Items: ACC-REV-48100, ACC-REV-48101, "
            "ACC-REV-48102 and 11 more."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="lhofer",
        created_by="lhofer",
        due_at=at(2026, 12, 15, 17, 0),
        events=(
            Created(at(2026, 10, 15, 6, 50), "lhofer"),
            Assign(at(2026, 10, 15, 6, 51), "lhofer", "lhofer"),
        ),
    ),
    SeedTicket(
        id="ACC-REV-48101",
        type=TicketType.ACCESS_REVIEW,
        title="Q4 2026 access review: Payments Hub roles (AA-1301)",
        description_md="The owner S. Brunner confirms or revokes 37 role assignments.",
        priority=Priority.HIGH,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-high",
        requester="lhofer",
        created_by="lhofer",
        parent="ACC-REV-48099",
        due_at=at(2026, 12, 15, 17, 0),
        service_ids=(inv.PAYMENTS_HUB,),
        events=(
            Created(at(2026, 10, 15, 7, 0), "lhofer"),
            Comment(
                at(2026, 10, 22, 14, 0),
                "lhofer",
                "35 of 37 confirmed. Open: two holders of entry *and* release (SoD), "
                "waiting for the owner's decision.",
            ),
            Transition(at(2026, 10, 22, 14, 5), "lhofer", "waiting_for_approval"),
        ),
    ),
    SeedTicket(
        id="ACC-REV-48102",
        type=TicketType.ACCESS_REVIEW,
        title="Q4 2026 access review: GG-ZH-Client-Advisory",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="lhofer",
        created_by="lhofer",
        parent="ACC-REV-48099",
        due_at=at(2026, 12, 15, 17, 0),
        events=(Created(at(2026, 10, 15, 7, 1), "lhofer"),),
    ),
    SeedTicket(
        id="ACC-REV-46990",
        type=TicketType.ACCESS_REVIEW,
        title="Q3 2026 access review: GG-ZH-Finance",
        description_md="The owner R. Huber confirmed 41 members and revoked 3.",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="iam",
        sla_policy_id="request-medium",
        requester="lhofer",
        created_by="lhofer",
        events=(
            Created(at(2026, 8, 3, 7, 0), "lhofer"),
            Transition(at(2026, 8, 3, 7, 5), "lhofer", "waiting_for_approval"),
            Decision(
                at(2026, 8, 12, 15, 0),
                "rhuber",
                1,
                1,
                APPROVE,
                "Confirmed 41, revoke 3 (left Finance).",
            ),
            Transition(at(2026, 8, 13, 9, 0), SYSTEM_ACTOR, "implemented"),
            Transition(at(2026, 8, 14, 8, 0), "lhofer", "closed"),
        ),
    ),
    SeedTicket(
        id="FW-RCT-48110",
        type=TicketType.RULE_RECERTIFICATION,
        title="H2 2026 rule recertification campaign: fw-zh-01 (42 rules, 2 without owner)",
        description_md=(
            "Every business owner confirms the rules behind their requests. Rules without "
            "a request ticket have their own items (FW-RCT-41207, FW-RCT-41208)."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="bfrei",
        created_by="bfrei",
        due_at=at(2026, 12, 31, 17, 0),
        events=(
            Created(at(2026, 10, 1, 5, 55), "bfrei"),
            Assign(at(2026, 10, 1, 5, 56), "bfrei", "bfrei"),
            Comment(
                at(2026, 10, 27, 16, 0),
                "bfrei",
                "38 of 42 confirmed. Rule #88 is excluded until SEC-PRB-48241 is solved.",
            ),
            Transition(at(2026, 10, 27, 16, 5), "bfrei", "waiting_for_approval"),
        ),
    ),
    SeedTicket(
        id="FW-RCT-46860",
        type=TicketType.RULE_RECERTIFICATION,
        title="H1 2026 rule recertification campaign: fw-ge-01",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="bfrei",
        created_by="bfrei",
        events=(
            Created(at(2026, 8, 4, 6, 0), "bfrei"),
            Assign(at(2026, 8, 4, 6, 1), "bfrei", "bfrei"),
            Transition(at(2026, 8, 20, 9, 0), "bfrei", "waiting_for_approval"),
            Decision(
                at(2026, 8, 21, 14, 0),
                "msteiner",
                1,
                1,
                APPROVE,
                "29 rules confirmed, 4 removed as unused.",
                approver_group="network-security",
            ),
            Transition(at(2026, 8, 24, 20, 0), "bfrei", "implemented"),
            Transition(at(2026, 8, 25, 8, 0), "bfrei", "closed"),
        ),
    ),
)

FIREWALL: tuple[SeedTicket, ...] = (
    SeedTicket(
        id="FW-REQ-48185",
        type=TicketType.FIREWALL_REQUEST,
        title="Temporary: print provider remote maintenance to PRT-LU-01 until 2026-11-06",
        description_md=(
            "Requested in the staff portal.\n\n- **Source:** the provider's maintenance "
            "range `203.0.113.32/28`\n- **Destination:** PRT-LU-01 (Print Services PROD)\n"
            "- **Service:** HTTPS\n- **Temporary until:** 2026-11-06 18:00\n\n> Quarterly "
            "firmware update of the EU subsidiary's print fleet by the managed print "
            "provider."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="nammann",
        created_by="nammann",
        source=PORTAL_SOURCE,
        due_at=at(2026, 11, 6, 17, 0),
        service_ids=(inv.PRINT,),
        events=(
            _portal_created(
                (2026, 10, 19, 9, 30), "nammann", "requested a firewall rule from the catalog"
            ),
            Assign(at(2026, 10, 19, 10, 0), "bfrei", "bfrei"),
            Transition(at(2026, 10, 19, 10, 5), "bfrei", "waiting_for_approval"),
            Decision(
                at(2026, 10, 20, 8, 30),
                "msteiner",
                1,
                1,
                APPROVE,
                "Temporary, from the provider's range only, expires 2026-11-06.",
                approver_group="network-security",
            ),
            Transition(at(2026, 10, 20, 16, 0), "bfrei", "implemented"),
            Comment(
                at(2026, 10, 20, 16, 5),
                "bfrei",
                "The rule is live until 2026-11-06 18:00 and is removed automatically.",
                to_requester=True,
            ),
            Comment(
                at(2026, 10, 27, 13, 35),
                "kzimmermann",
                "Rule suspended while SEC-INC-48226 (breach at the provider) is open. It "
                "expires on 2026-11-06 and will not be renewed without a new risk review.",
            ),
        ),
    ),
    SeedTicket(
        id="FW-CHG-48186",
        type=TicketType.FIREWALL_CHANGE,
        title="Implement FW-REQ-48185: temporary rule to PRT-LU-01 on fw-lu-01",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="bfrei",
        created_by="bfrei",
        parent="FW-REQ-48185",
        events=(
            Created(at(2026, 10, 20, 9, 0), "bfrei"),
            Assign(at(2026, 10, 20, 9, 1), "bfrei", "bfrei"),
            Transition(at(2026, 10, 20, 9, 5), "bfrei", "waiting_for_approval"),
            Decision(
                at(2026, 10, 20, 11, 0),
                "msteiner",
                1,
                1,
                APPROVE,
                "Expiry set on the rule object.",
                approver_group="network-security",
            ),
            Transition(at(2026, 10, 20, 15, 55), "bfrei", "implemented"),
            Transition(at(2026, 10, 21, 8, 0), "bfrei", "closed"),
        ),
    ),
    SeedTicket(
        id="FW-CHG-48245",
        type=TicketType.FIREWALL_CHANGE,
        title="Emergency: allow only the scrubbing provider's ranges to EBK-ZH-WEB01/02",
        description_md=(
            "Emergency change during the DDoS of SEC-INC-48243. Post-implementation review "
            "in the next change advisory board."
        ),
        priority=Priority.CRITICAL,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-high",
        requester="rkeller",
        created_by="rkeller",
        parent="SEC-INC-48243",
        service_ids=(inv.E_BANKING,),
        events=(
            Created(at(2026, 10, 28, 6, 42), "rkeller", entity_ref="device:ebk-zh-web01"),
            Transition(at(2026, 10, 28, 6, 43), "rkeller", "waiting_for_approval"),
            Decision(
                at(2026, 10, 28, 6, 50),
                "msteiner",
                1,
                1,
                APPROVE,
                "Emergency approval by phone, documented here.",
                approver_group="network-security",
            ),
            Assign(at(2026, 10, 28, 6, 51), "msteiner", "bfrei"),
            Transition(at(2026, 10, 28, 6, 58), "bfrei", "implemented"),
            Comment(
                at(2026, 10, 29, 9, 30),
                "bfrei",
                "Post-implementation review done; the rule stays until the scrubbing is "
                "switched to standby.",
            ),
            Transition(at(2026, 10, 29, 10, 0), "bfrei", "closed"),
        ),
    ),
    SeedTicket(
        id="FW-REQ-47950",
        type=TicketType.FIREWALL_REQUEST,
        title="Vendor VPN pool to Srv-Finance, all services",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="rhuber",
        created_by="rhuber",
        events=(
            Created(at(2026, 9, 29, 13, 0), "rhuber"),
            Transition(at(2026, 9, 29, 13, 2), "rhuber", "waiting_for_approval"),
            Decision(
                at(2026, 9, 30, 9, 0),
                "msteiner",
                1,
                1,
                REJECT,
                "Too wide. Request each host and port the vendor needs, time-limited.",
                approver_group="network-security",
            ),
            Transition(at(2026, 9, 30, 9, 30), "bfrei", "closed"),
        ),
    ),
    SeedTicket(
        id="FW-REQ-48265",
        type=TicketType.FIREWALL_REQUEST,
        title="Regulatory Reporting to the reporting gateway of the authority (SFTP)",
        description_md=(
            "Requested in the staff portal.\n\n- **Source:** Regulatory Reporting PROD "
            "(AT-1441)\n- **Destination:** `sftp.reporting-gateway.example` "
            "(`203.0.113.140`)\n- **Service:** SFTP\n\n> New submission channel for the "
            "quarterly reports from 2026-12."
        ),
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="network-security",
        sla_policy_id="request-medium",
        requester="droth",
        created_by="droth",
        source=PORTAL_SOURCE,
        service_ids=(inv.REGULATORY_REPORTING,),
        events=(
            _portal_created(
                (2026, 10, 30, 7, 10), "droth", "requested a firewall rule from the catalog"
            ),
        ),
    ),
)

SERVICE: tuple[SeedTicket, ...] = (
    SeedTicket(
        id="SVC-REQ-48195",
        type=TicketType.SERVICE_REQUEST,
        title="Sentinel analytics rule for newly registered lookalike domains",
        description_md="Follow-up of the sector advisory SEC-ADV-48232.",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="service-desk",
        sla_policy_id="request-medium",
        requester="rkeller",
        created_by="rkeller",
        events=(
            Created(at(2026, 10, 22, 10, 0), "rkeller"),
            Assign(at(2026, 10, 22, 10, 30), "lhofer", "lhofer"),
            Transition(at(2026, 10, 22, 10, 35), "lhofer", "waiting_for_approval"),
            Decision(at(2026, 10, 22, 14, 0), "msteiner", 1, 1, APPROVE),
            Transition(at(2026, 10, 23, 9, 0), "lhofer", "implemented"),
            Comment(
                at(2026, 10, 23, 9, 5),
                "lhofer",
                "Rule *Lookalike domain of privatbank.example registered* is live. It "
                "raised SEC-INC-48263 on 10-30.",
            ),
        ),
    ),
    SeedTicket(
        id="SVC-REQ-48175",
        type=TicketType.SERVICE_REQUEST,
        title="Release a quarantined mail for Treasury (false positive)",
        priority=Priority.LOW,
        classification=INTERNAL,
        group="service-desk",
        sla_policy_id="request-low",
        requester="avogel",
        created_by="avogel",
        events=(
            Created(at(2026, 10, 21, 8, 0), "avogel"),
            Assign(at(2026, 10, 21, 8, 10), "lhofer", "lhofer"),
            Transition(at(2026, 10, 21, 8, 15), "lhofer", "closed"),
        ),
    ),
    SeedTicket(
        id="SVC-REQ-48257",
        type=TicketType.SERVICE_REQUEST,
        title="Phishing simulation and CEO fraud awareness session for Treasury",
        description_md="Follow-up of SEC-INC-48252.",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="service-desk",
        sla_policy_id="request-medium",
        requester="pfrei",
        created_by="pfrei",
        events=(Created(at(2026, 10, 29, 15, 0), "pfrei"),),
    ),
    SeedTicket(
        id="SVC-REQ-47600",
        type=TicketType.SERVICE_REQUEST,
        title="Allow USB mass storage for the Marketing team",
        priority=Priority.LOW,
        classification=INTERNAL,
        group="service-desk",
        sla_policy_id="request-low",
        requester="avogel",
        created_by="avogel",
        events=(
            Created(at(2026, 9, 21, 9, 0), "avogel"),
            Assign(at(2026, 9, 21, 9, 5), "lhofer", "lhofer"),
            Transition(at(2026, 9, 21, 9, 10), "lhofer", "waiting_for_approval"),
            Decision(
                at(2026, 9, 22, 10, 0),
                "msteiner",
                1,
                1,
                REJECT,
                "Use the managed file transfer instead; no USB exceptions for a whole team.",
            ),
            Transition(at(2026, 9, 22, 10, 30), "lhofer", "closed"),
        ),
    ),
    SeedTicket(
        id="SVC-REQ-48205",
        type=TicketType.SERVICE_REQUEST,
        title="Priority account protection for the CFO and the Treasury dealers",
        priority=Priority.MEDIUM,
        classification=INTERNAL,
        group="service-desk",
        sla_policy_id="request-medium",
        requester="kzimmermann",
        created_by="kzimmermann",
        events=(
            Created(at(2026, 10, 23, 9, 0), "kzimmermann"),
            Assign(at(2026, 10, 23, 9, 30), "lhofer", "lhofer"),
            Transition(at(2026, 10, 23, 9, 35), "lhofer", "waiting_for_approval"),
            Decision(at(2026, 10, 23, 13, 0), "msteiner", 1, 1, APPROVE),
            Transition(at(2026, 10, 24, 8, 0), "lhofer", "implemented"),
            Transition(at(2026, 10, 26, 8, 0), "lhofer", "closed"),
        ),
    ),
)

REQUESTS: tuple[SeedTicket, ...] = (*ACCESS, *REVIEWS, *FIREWALL, *SERVICE)
