"""Example Privatbank AG, Zurich: people, assignment groups, SLA policies, step providers.

The login users match the Keycloak realm (``infra/keycloak/import``): same ids, display
names and roles. The others are directory entries without a login: the system actor and
a few colleagues who appear in tickets. All names are invented.
"""

from vibesoar_contracts.enums import Capability, Priority, Role, Step, Topic
from vibesoar_db.seed.demo.model import (
    SYSTEM_ACTOR,
    SeedGroup,
    SeedSlaPolicy,
    SeedStepProvider,
    SeedUser,
    SlaTargetSpec,
)

ORGANISATION = "Example Privatbank AG"
MAIL_DOMAIN = "privatbank.example"
AD_DOMAIN = "corp.privatbank.example"

LINE_MANAGERS: tuple[SeedUser, ...] = ()
"""Line managers without a login, listed before the people they manage. U. Lehmann, Head
of Finance and Daniel Roth's line manager, has a login since LV-022 and leads
``REALM_USERS``: a portal request that Daniel Roth raises for his team goes up the chain
to him (ADR 0012), and the operators approve it as him."""

REALM_USERS: tuple[SeedUser, ...] = (
    SeedUser("ulehmann", "U. Lehmann", (Role.EMPLOYEE,)),
    SeedUser(
        "rkeller",
        "R. Keller",
        (Role.EMPLOYEE, Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER),
    ),
    SeedUser("avogel", "A. Vogel", (Role.ANALYST_L1,)),
    SeedUser("msteiner", "M. Steiner", (Role.APPROVER, Role.AUDITOR)),
    SeedUser("rhuber", "R. Huber", (Role.APPROVER,)),
    SeedUser("auditor1", "Internal Auditor", (Role.AUDITOR,)),
    SeedUser("admin1", "Platform Admin", (Role.PLATFORM_ADMIN,)),
    SeedUser("pfrei", "P. Frei", (Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD)),
    SeedUser("kzimmermann", "K. Zimmermann", (Role.SOC_LEAD,)),
    SeedUser("admin2", "Second Platform Admin", (Role.PLATFORM_ADMIN,)),
    SeedUser("droth", "Daniel Roth", (Role.EMPLOYEE,), manager="ulehmann"),
    SeedUser("jmeier", "Jana Meier", (Role.EMPLOYEE,), manager="droth"),
    SeedUser("tmeyer", "Tim Meyer", (Role.EMPLOYEE,), manager="droth"),
    SeedUser("nammann", "Nadia Ammann", (Role.EMPLOYEE,)),
    SeedUser("sbrunner", "S. Brunner", (Role.APPROVER,)),
    SeedUser("lhofer", "L. Hofer", (Role.ANALYST_L1,)),
    SeedUser("bfrei", "B. Frei", (Role.ANALYST_L2,)),
    SeedUser("nmarti", "N. Marti", (Role.APPROVER,)),
    SeedUser("abrunold", "A. Brunold", (Role.APPROVER,)),
    SeedUser("lschmit", "L. Schmit", (Role.APPROVER,)),
    SeedUser("pwagner", "P. Wagner", (Role.APPROVER,)),
    SeedUser("hbaer", "H. Baer", (Role.HR_CASE_OFFICER,)),
    SeedUser("ylang", "Y. Lang", (Role.LEGAL_COUNSEL,)),
    SeedUser("mkessler", "M. Kessler", (Role.LEGAL_COUNSEL,)),
    SeedUser("esutter", "E. Sutter", (Role.ANALYST_L2,)),
)
"""Login users of the demo realm. msteiner approves for Network Security, rhuber is the
Finance business owner (data owner of FS-ZH01 and of rule #88).

KNOTS: pfrei is the SOC lead (and stays incident responder); kzimmermann is the second
SOC lead, so an automation that needs four-eyes can be switched on; admin2 is the second
platform admin, so a flow version is promoted by someone other than its author. The
employees use only the staff portal: Jana Meier (Finance ZH, the victim of SEC-INC-48213),
Tim Meyer (a new Finance joiner), Daniel Roth (their line manager) and Nadia Ammann (a
service owner). ``droth`` is listed before the people he manages (``users.manager_id``),
and ``ulehmann``, droth's line manager with a login since LV-022, comes first of all.
S. Brunner owns the payments entitlements (KN-032: the SoD request can be approved end to
end). L. Hofer and B. Frei are the people the Playwright operators act as (LV-022:
vulnerability management, IAM).

Roles here are **eligibility** (LV-040 R8), as in the realm: rkeller can work as SOC L1,
L2 or incident responder, msteiner as approver or auditor, pfrei as SOC L2, incident
responder or SOC lead. A session starts with the default role only and the person
activates the others; background rules (routing, enablers) read this eligibility (R5).

AN-015: N. Marti is the DPO of the bank (``dpo-ch``, controller Example Privatbank AG) and
A. Brunold her deputy; L. Schmit is the DPO of the EU subsidiary (``dpo-eu``) and
P. Wagner his deputy. Each is an ``approver`` in their DPO team and in no other team
(ADR 0028 PD7, PD9: four-eyes), so the demo shows the group-bound guard on its own: it keeps
them out of every other decision.

AN-026: H. Baer (HR Employee Relations, IdP group ``hr-er``) decides the HR step of an
insider case reveal; Y. Lang (Legal, ``legal``) the Legal step, collections, extensions
and legal holds; M. Kessler, the second counsel, decides the release of a hold Y. Lang
asks for (four-eyes, ADR 0029 IR7). The case roles do only this (IR3): each has one case
role and is in no SOC team (their teams are ``hr-er`` and ``legal``, IR5).

AN-047 (ADR 0029 IR1, IR3): E. Sutter (``analyst_l2``, ``insider-risk`` only, clearance
``cid`` in the realm) investigates the ``cid`` cases: in no other team, so her ``cid``
counts on the insider cases only. A case is never below its trigger, so a case from the
``cid`` incident SEC-INC-48198 is ``cid`` and P. Frei reads it masked."""

DIRECTORY_USERS: tuple[SeedUser, ...] = (
    SeedUser(SYSTEM_ACTOR, "KNOTS", (), active=False),
    SeedUser("rbachmann", "R. Bachmann", (Role.EMPLOYEE,), manager="ulehmann"),
    SeedUser("lfischer", "L. Fischer", (Role.EMPLOYEE,), manager="ulehmann"),
    SeedUser("dweber", "D. Weber", (Role.EMPLOYEE,), manager="ulehmann"),
)
"""``vibesoar`` is the system actor of detection and the reconcilers: inactive and without
roles, so it can never be assigned, mentioned or log in. The others are staff who appear in
requests (KN-030): a leaver, a mover and an EU joiner."""

SERVICE_OWNERS: tuple[SeedUser, ...] = (
    SeedUser("cbaumann", "C. Baumann"),
    SeedUser("tschmid", "T. Schmid"),
    SeedUser("fwidmer", "F. Widmer"),
    SeedUser("lmoser", "L. Moser"),
    SeedUser("sgraf", "S. Graf"),
    SeedUser("ekunz", "E. Kunz"),
    SeedUser("bwyss", "B. Wyss"),
    SeedUser("parnold", "P. Arnold"),
    SeedUser("mgerber", "M. Gerber"),
)
"""Service owners that only the CMDB knows (``vibesoar_connectors_mock.servicenow_cmdb``
``OWNERS``), with the same logins and names and no roles, exactly as the inventory sync
adds them. Seeded so services and work items can name them before the first sync."""

USERS: tuple[SeedUser, ...] = LINE_MANAGERS + REALM_USERS + DIRECTORY_USERS + SERVICE_OWNERS

GROUPS: tuple[SeedGroup, ...] = (
    SeedGroup("soc-l1", "SOC L1", Capability.DETECTION, Topic.DETECTION_RESPONSE, ("avogel",)),
    SeedGroup(
        "soc-l2", "SOC L2", Capability.DETECTION, Topic.DETECTION_RESPONSE, ("rkeller", "pfrei")
    ),
    SeedGroup(
        "soc-leads",
        "SOC Leads",
        Capability.ORCHESTRATION,
        Topic.DETECTION_RESPONSE,
        ("pfrei", "kzimmermann"),
    ),
    SeedGroup(
        "network-security",
        "Network Security",
        Capability.FIREWALL_POLICY,
        Topic.NETWORK_FIREWALL,
        ("msteiner", "bfrei"),
    ),
    SeedGroup(
        "iam", "Identity & Access Management", Capability.IDENTITY, Topic.IDENTITY, ("lhofer",)
    ),
    SeedGroup(
        "insider-risk",
        "Insider Risk",
        Capability.UEBA,
        Topic.DETECTION_RESPONSE,
        ("pfrei", "esutter"),
    ),
    SeedGroup(
        "malware-analysis",
        "Malware Analysis",
        Capability.SANDBOX,
        Topic.DETECTION_RESPONSE,
        ("rkeller",),
    ),
    SeedGroup(
        "vulnerability-management",
        "Vulnerability Management",
        Capability.TICKETING,
        Topic.EXPOSURE,
        ("bfrei",),
    ),
    SeedGroup("service-desk", "IT Service Desk", Capability.TICKETING, Topic.IDENTITY, ("lhofer",)),
    SeedGroup(
        "dpo-ch",
        "DPO Switzerland",
        Capability.TICKETING,
        Topic.DATA_PROTECTION,
        ("nmarti", "abrunold"),
    ),
    SeedGroup(
        "dpo-eu",
        "DPO EU subsidiary",
        Capability.TICKETING,
        Topic.DATA_PROTECTION,
        ("lschmit", "pwagner"),
    ),
    SeedGroup(
        "hr-er",
        "HR Employee Relations",
        Capability.TICKETING,
        Topic.HR_LEGAL,
        ("hbaer",),
    ),
    SeedGroup("legal", "Legal", Capability.TICKETING, Topic.HR_LEGAL, ("ylang", "mkessler")),
)
"""Every capability owns at least one group, and every team carries its topic (ADR 0020
U4, the table of ``docs/history/redesign/REDESIGN_BACKLOG.md`` section 2): the sidebar
groups the team queues by it. The topic is data, never derived: the IT Service Desk and
Vulnerability Management both carry ``ticketing``, but belong to Identity and Exposure. Ids
match the detection routing table
(``soc-l1``, ``soc-l2``), the firewall module (``network-security``), the playbooks
(``vulnerability-management``) and the realm's group claims.

Membership comes from the IdP only (ADR 0017, C12): every member here is in the realm group
of the same id, and every realm member of a seeded team is here
(``tests/seed_demo/test_realm_memberships.py``). The realm's ``ciso-office`` (the owner
team of RBAC changes, C1) is an IdP group without a queue, so it is not seeded.

AN-026 (ADR 0029 IR3, IR5, IR7): ``hr-er`` and ``legal`` are teams whose queues stay empty.
HR and Legal own no work item (an insider case belongs to ``insider-risk``) and read no
ticket but the cases they decide on; the team is who the steps name and who is told that
a case needs their decision (``insider_cases.events.people`` reads ``group_members``).
Legal's two counsels are there for the four-eyes release of a hold. AN-063: both carry
their own topic, so no sidebar shows them under "Detection and response".

AN-015 (ADR 0028 PD7): ``dpo-ch`` and ``dpo-eu`` are the DPO teams of the two controllers
of ``config/privacy``."""

_RESOLUTION_3D = SlaTargetSpec("resolution", 1440 * 3, business_hours=True)
_RESOLUTION_5D = SlaTargetSpec("resolution", 1440 * 5, business_hours=True)
_RESOLUTION_10D = SlaTargetSpec("resolution", 1440 * 10, business_hours=True)

SLA_POLICIES: tuple[SeedSlaPolicy, ...] = (
    SeedSlaPolicy(
        "incident-critical",
        "Incident critical",
        Priority.CRITICAL,
        (
            SlaTargetSpec("containment", 30),
            SlaTargetSpec("analyst-review", 60),
            SlaTargetSpec("resolution", 1440),
        ),
    ),
    SeedSlaPolicy(
        "incident-high",
        "Incident high",
        Priority.HIGH,
        (SlaTargetSpec("containment", 60), SlaTargetSpec("analyst-review", 240), _RESOLUTION_3D),
    ),
    SeedSlaPolicy(
        "incident-medium",
        "Incident medium",
        Priority.MEDIUM,
        (SlaTargetSpec("containment", 240), SlaTargetSpec("analyst-review", 480), _RESOLUTION_5D),
    ),
    SeedSlaPolicy(
        "incident-low",
        "Incident low",
        Priority.LOW,
        (SlaTargetSpec("containment", 1440), _RESOLUTION_10D),
    ),
    SeedSlaPolicy(
        "request-high",
        "Requests and tasks high",
        Priority.HIGH,
        (SlaTargetSpec("resolution", 1440 * 2, business_hours=True),),
    ),
    SeedSlaPolicy(
        "request-medium", "Requests and tasks medium", Priority.MEDIUM, (_RESOLUTION_5D,)
    ),
    SeedSlaPolicy("request-low", "Requests and tasks low", Priority.LOW, (_RESOLUTION_10D,)),
)
"""Stored in the list shape ``{"targets": [{"name", "minutes", "businessHours"}]}``."""

STEP_PROVIDERS: tuple[SeedStepProvider, ...] = (
    SeedStepProvider(Capability.DETECTION, Step.DETECT, "defender-endpoint"),
    SeedStepProvider(Capability.DETECTION, Step.INVESTIGATE, "builtin"),
    SeedStepProvider(Capability.DETECTION, Step.ACT, "defender-endpoint"),
    SeedStepProvider(Capability.ORCHESTRATION, Step.DETECT, "builtin"),
    SeedStepProvider(Capability.ORCHESTRATION, Step.INVESTIGATE, "builtin"),
    SeedStepProvider(Capability.ORCHESTRATION, Step.ACT, "builtin"),
    SeedStepProvider(Capability.FIREWALL_POLICY, Step.DETECT, "fortigate"),
    SeedStepProvider(Capability.FIREWALL_POLICY, Step.INVESTIGATE, "builtin"),
    SeedStepProvider(Capability.FIREWALL_POLICY, Step.ACT, "builtin"),
    SeedStepProvider(Capability.IDENTITY, Step.DETECT, "entra-id"),
    SeedStepProvider(Capability.IDENTITY, Step.INVESTIGATE, "builtin"),
    SeedStepProvider(Capability.IDENTITY, Step.ACT, "builtin"),
    SeedStepProvider(Capability.UEBA, Step.DETECT, "builtin"),
    SeedStepProvider(Capability.UEBA, Step.INVESTIGATE, "builtin"),
    SeedStepProvider(Capability.UEBA, Step.ACT, "builtin"),
    SeedStepProvider(Capability.SANDBOX, Step.DETECT, "builtin"),
    SeedStepProvider(Capability.SANDBOX, Step.INVESTIGATE, "anyrun"),
    SeedStepProvider(Capability.SANDBOX, Step.ACT, "builtin"),
    SeedStepProvider(Capability.TICKETING, Step.DETECT, "builtin"),
    SeedStepProvider(Capability.TICKETING, Step.INVESTIGATE, "builtin"),
    SeedStepProvider(Capability.TICKETING, Step.ACT, "builtin"),
)
"""Detection reads (detection, detect); UEBA runs built in. Track is always KNOTS and
has no row."""
