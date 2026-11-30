"""Operations (KN-030): shift handovers, automations and the signals behind seeded cases.

- **Shift handovers** for the last five days, SOC L1 and SOC L2, written at the end of the
  day shift and acknowledged by someone else (never the author), except the latest
  SOC L2 handover, which still waits.
- **Automations** (``automation_rules``): phishing triage is on (asked by K. Zimmermann,
  switched on by P. Frei: four-eyes), auto-isolation for critical EDR alerts is off and
  waits for the second person (asked by P. Frei), IOC blocking is off. Each rule has
  explicit ``input_bindings`` (playbook input to entity kind, as the worker's built-in
  rules), so a rule that is switched on can start its playbook instead of skipping with
  ``inputs_missing``.
- **Signals** (``signals``): the alerts, events and reports that became or joined the
  seeded cases (``correlated``), a duplicate, a false positive and two untriaged ones.
  Sentinel's "Privileged account used outside the change window" on ``DC-ZH-01`` behind
  the false positive ``SEC-INC-48050`` is the tier-0 refusal of the suppressions demo
  (FT-030, ADR 0025 S9).
  External ids start with ``seed-`` so the 30-day history that ``backfill`` (KN-013)
  generates after seeding never collides with them.
- **Flows** are not seeded here: KN-014 adds the notebook flows and their versions. Hook:
  a ``flows.py`` module in this package whose rows ``rows.build()`` appends after the
  automations (tables ``flows``, ``flow_versions``, ``flow_runs``).
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from vibesoar_contracts.automations import (
    AutomationCondition,
    AutomationConditionField,
    AutomationConditionOperator,
    AutomationTrigger,
    AutomationTriggerKind,
)
from vibesoar_contracts.enums import Classification, RiskClass, TicketType
from vibesoar_contracts.shifts import HandoverItem, HandoverItemKind
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.seed.demo.cases import (
    BEACON_C2,
    DEPARTING_RM_LAPTOP,
    DEPARTING_RM_USER,
    LOOKALIKE,
)
from vibesoar_db.seed.demo.model import at


@dataclass(frozen=True)
class SeedHandover:
    team: str
    shift_start: datetime
    author: str
    notes_md: str
    items: tuple[HandoverItem, ...]
    acknowledged_by: str | None = None
    acknowledged_at: datetime | None = None
    hours: int = 12

    @property
    def shift_end(self) -> datetime:
        return self.shift_start + timedelta(hours=self.hours)


def _item(ticket_id: str, kind: HandoverItemKind, note: str = "") -> HandoverItem:
    return HandoverItem(ticket_id=ticket_id, kind=kind, note=note)


OPEN = HandoverItemKind.OPEN_CASE
WATCH = HandoverItemKind.WATCH_ITEM
DECIDED = HandoverItemKind.DECISION


def _day(day: int) -> datetime:
    """Day shift start, 06:00 in Zurich (05:00 UTC after the clock change on 10-25)."""
    return at(2026, 10, day, 5, 0)


HANDOVERS: tuple[SeedHandover, ...] = (
    SeedHandover(
        "soc-l1",
        _day(25),
        "avogel",
        "Quiet Sunday. Lost laptop of a client advisor: remote wipe confirmed at 07:31, "
        "CID assessment tomorrow.",
        (_item("SEC-INC-48180", OPEN, "Wipe confirmed, assessment on Monday"),),
        "pfrei",
        at(2026, 10, 25, 17, 20),
    ),
    SeedHandover(
        "soc-l2",
        _day(25),
        "rkeller",
        "No L2 escalations. UEBA backlog reviewed.",
        (),
        "pfrei",
        at(2026, 10, 25, 17, 25),
    ),
    SeedHandover(
        "soc-l1",
        _day(26),
        "avogel",
        "Lost laptop resolved (not reportable). DLP alert on a departing relationship "
        "manager handed to Insider Risk (restricted, need-to-know).",
        (
            _item("SEC-INC-48198", WATCH, "Insider Risk owns it; do not discuss outside"),
            _item("SEC-INC-48180", DECIDED, "Not reportable, CID assessment recorded"),
        ),
        "kzimmermann",
        at(2026, 10, 26, 17, 15),
    ),
    SeedHandover(
        "soc-l2",
        _day(26),
        "pfrei",
        "Legal hold on the departing RM case, FINMA initial report due tomorrow 14:10.",
        (_item("SEC-INC-48198", OPEN, "FINMA initial report due 10-27 14:10"),),
        "rkeller",
        at(2026, 10, 26, 17, 30),
    ),
    SeedHandover(
        "soc-l1",
        _day(27),
        "avogel",
        "**SEC-INC-48213**: VaultLeech on LAPTOP-ZH-0412, isolated by Defender, with L2. "
        "Same campaign reported by M. Steiner (SEC-INC-48219). Print provider breach "
        "notification taken over by the SOC leads.",
        (
            _item("SEC-INC-48213", OPEN, "Contained, L2 R. Keller"),
            _item("SEC-INC-48219", OPEN, "Waiting for the campaign purge"),
            _item("SEC-INC-48226", WATCH, "DORA third-party, SOC leads"),
        ),
        "pfrei",
        at(2026, 10, 27, 17, 10),
    ),
    SeedHandover(
        "soc-l2",
        _day(27),
        "rkeller",
        "SEC-INC-48213 contained; rule #88 wider than FW-REQ-31402 (SEC-PRB-48241 "
        "tomorrow). Hunts SEC-HUN-48228 done, SEC-HUN-48230 running.",
        (
            _item("SEC-INC-48213", OPEN, "Password reset of Jana Meier pending"),
            _item("SEC-HUN-48230", OPEN),
        ),
        "pfrei",
        at(2026, 10, 27, 17, 40),
    ),
    SeedHandover(
        "soc-l1",
        _day(28),
        "avogel",
        "Busy day: DDoS on e-banking from 06:20 (with L2, scrubbing on), beacon on "
        "Payments Hub TEST (with L2), payroll phishing purged.",
        (
            _item("SEC-INC-48243", WATCH, "With L2, in eradication"),
            _item("SEC-INC-48240", WATCH, "With L2, isolated"),
            _item("SEC-INC-48249", OPEN, "Purged, two clicks, no password entered"),
        ),
        "kzimmermann",
        at(2026, 10, 28, 17, 5),
    ),
    SeedHandover(
        "soc-l2",
        _day(28),
        "rkeller",
        "DDoS: attack ended 14:40, DORA initial, FINMA and BACS reports in. Token of the "
        "payments integration leaked and rotated. Beacon contained, hunt running.",
        (
            _item("SEC-INC-48243", OPEN, "FINMA full report due 10-31 06:20"),
            _item("SEC-INC-48235", OPEN, "Contained, token rotated"),
            _item("SEC-INC-48240", OPEN, "FINMA initial report due 10-29 09:40"),
            _item("SEC-INC-48243", DECIDED, "DORA major ICT incident"),
        ),
        "pfrei",
        at(2026, 10, 28, 17, 45),
    ),
    SeedHandover(
        "soc-l1",
        _day(29),
        "avogel",
        "CEO fraud attempt on Treasury (payment stopped by the second signature), with L2. "
        "BACS VPN advisory applicable, patching started.",
        (
            _item("SEC-INC-48252", WATCH, "With L2, not reportable"),
            _item("SEC-ADV-48251", WATCH, "VPN patching in SEC-VUL-48254"),
        ),
        "kzimmermann",
        at(2026, 10, 29, 17, 15),
    ),
    SeedHandover(
        "soc-l2",
        _day(29),
        "pfrei",
        "CEO fraud in eradication, not reportable. VPN hunt: two SSL-VPN crashes on "
        "VPN-ZH-01, vendor export requested. DDoS in recovery; DORA intermediate report "
        "due Monday. Beacon host being rebuilt.",
        (
            _item("SEC-INC-48252", OPEN),
            _item("SEC-HUN-48256", OPEN, "Crashes on VPN-ZH-01 on 10-26"),
            _item("SEC-INC-48243", OPEN, "DORA intermediate report due Monday"),
            _item("SEC-INC-48240", OPEN, "FINMA full report due 10-31 09:40"),
        ),
    ),
)


@dataclass(frozen=True)
class SeedAutomation:
    id: str
    name: str
    description: str
    trigger: AutomationTrigger
    conditions: tuple[AutomationCondition, ...]
    playbook_id: str
    max_risk_class: RiskClass | None
    created_at: datetime
    requested_by: str | None = None
    requested_at: datetime | None = None
    enabled_by: str | None = None
    enabled_at: datetime | None = None
    requires_approval: bool = True
    input_bindings: tuple[tuple[str, str], ...] = ()
    """Playbook input to the entity kind that fills it (``automation_rules.input_bindings``):
    without them every firing is skipped with ``inputs_missing``."""

    @property
    def updated_at(self) -> datetime:
        return self.enabled_at or self.requested_at or self.created_at


def _condition(name: AutomationConditionField, value: str | list[str]) -> AutomationCondition:
    op = (
        AutomationConditionOperator.IN
        if isinstance(value, list)
        else AutomationConditionOperator.EQUALS
    )
    return AutomationCondition(field=name, op=op, value=value)


AUTOMATIONS: tuple[SeedAutomation, ...] = (
    SeedAutomation(
        "phishing-triage",
        "Phishing triage",
        "A reported mail rated high or critical starts the phishing purge: block the "
        "sender, purge the mails, revoke the sessions of recipients who opened it. The "
        "playbook's actions still pass the action engine and its approvals.",
        AutomationTrigger(
            kind=AutomationTriggerKind.SIGNAL_RECEIVED, signal_kind=SignalKind.REPORTED_MAIL
        ),
        (
            _condition(AutomationConditionField.SOURCE_ID, "report-phishing"),
            _condition(AutomationConditionField.SEVERITY, ["high", "critical"]),
        ),
        "phishing-purge",
        RiskClass.HIGH,
        created_at=at(2026, 10, 9, 8, 0),
        requested_by="kzimmermann",
        requested_at=at(2026, 10, 9, 8, 5),
        enabled_by="pfrei",
        enabled_at=at(2026, 10, 9, 11, 30),
        input_bindings=(("sender", "domain"), ("messageIds", "mail")),
    ),
    SeedAutomation(
        "auto-isolate-critical-edr",
        "Auto-isolation for critical EDR alerts",
        "A critical Defender XDR alert on a workstation starts the credential stealer "
        "response (isolate the device, collect evidence). Waits for a second SOC lead.",
        AutomationTrigger(kind=AutomationTriggerKind.SIGNAL_RECEIVED, signal_kind=SignalKind.ALERT),
        (
            _condition(AutomationConditionField.SOURCE_ID, "defender-xdr"),
            _condition(AutomationConditionField.SEVERITY, "critical"),
            _condition(AutomationConditionField.ENTITY_KIND, "device"),
        ),
        "credential-stealer-response",
        RiskClass.HIGH,
        created_at=at(2026, 10, 29, 15, 30),
        requested_by="pfrei",
        requested_at=at(2026, 10, 29, 16, 0),
        input_bindings=(("deviceId", "device"), ("userId", "user"), ("c2Ip", "ip")),
    ),
    SeedAutomation(
        "ioc-block-confirmed-c2",
        "Block C2 indicators of confirmed incidents",
        "When an incident is contained, block its C2 addresses and domains on the "
        "firewalls. Off: blocking stays a manual decision for now.",
        AutomationTrigger(
            kind=AutomationTriggerKind.STATE_CHANGED,
            ticket_types=[TicketType.INCIDENT],
            to_state="contained",
        ),
        (_condition(AutomationConditionField.PRIORITY, ["high", "critical"]),),
        "ioc-block",
        RiskClass.HIGH,
        created_at=at(2026, 10, 12, 9, 0),
        input_bindings=(("ipAddresses", "ip"), ("domain", "domain")),
    ),
)


@dataclass(frozen=True)
class SeedSignal:
    source_id: str
    external_id: str
    kind: SignalKind
    severity: SignalSeverity
    title: str
    observed_at: datetime
    disposition: SignalDisposition
    ticket_id: str | None = None
    entity_refs: tuple[str, ...] = field(default=())
    classification: Classification = Classification.CONFIDENTIAL
    lag_seconds: int = 40

    @property
    def received_at(self) -> datetime:
        return self.observed_at + timedelta(seconds=self.lag_seconds)


A, E, R, P = (
    SignalKind.ALERT,
    SignalKind.EVENT,
    SignalKind.REPORTED_MAIL,
    SignalKind.PORTAL_REPORT,
)
LOW, MED, HIGH, CRIT = (
    SignalSeverity.LOW,
    SignalSeverity.MEDIUM,
    SignalSeverity.HIGH,
    SignalSeverity.CRITICAL,
)
LINKED, DUPLICATE, FALSE_POSITIVE, NEW = (
    SignalDisposition.CORRELATED,
    SignalDisposition.SUPPRESSED,
    SignalDisposition.FALSE_POSITIVE,
    SignalDisposition.NEW,
)
INTERNAL = Classification.INTERNAL

SIGNALS: tuple[SeedSignal, ...] = (
    SeedSignal(
        "sentinel", "seed-sentinel-inc-90417", A, HIGH,
        "Newly registered lookalike domain with a copy of the e-banking login",
        at(2026, 10, 30, 6, 40), LINKED, "SEC-INC-48263", (LOOKALIKE,),
    ),
    SeedSignal(
        "fortianalyzer", "seed-faz-ddos-20261028-01", A, CRIT,
        "Volumetric DDoS against the e-banking portal",
        at(2026, 10, 28, 6, 20), LINKED, "SEC-INC-48243", ("device:ebk-zh-web01",),
    ),
    SeedSignal(
        "fortianalyzer", "seed-faz-ddos-20261028-02", A, CRIT,
        "HTTPS flood on /login of EBK-ZH-WEB02",
        at(2026, 10, 28, 6, 26), DUPLICATE, None, ("device:ebk-zh-web02",),
    ),
    SeedSignal(
        "defender-xdr", "seed-dx-alert-77310", A, HIGH,
        "Periodic beacon to a rare domain from a server",
        at(2026, 10, 28, 9, 40), LINKED, "SEC-INC-48240",
        ("device:pay-zh-t-app01", BEACON_C2),
    ),
    SeedSignal(
        "defender-xdr", "seed-dx-event-77322", E, MED,
        "SMB connection attempt blocked by the host firewall",
        at(2026, 10, 28, 10, 2), LINKED, "SEC-INC-48240",
        ("device:pay-zh-t-app01", "device:pay-zh-t-leg01"),
    ),
    SeedSignal(
        "dlp-gateway", "seed-dlp-20261026-0871", A, HIGH,
        "Client list copied to removable media",
        at(2026, 10, 26, 14, 10), LINKED, "SEC-INC-48198",
        (DEPARTING_RM_USER, DEPARTING_RM_LAPTOP), classification=Classification.CID,
    ),
    SeedSignal(
        "sentinel", "seed-sentinel-inc-90433", A, HIGH,
        "Privileged logon without a PAM session",
        at(2026, 10, 30, 7, 50), LINKED, "SEC-INC-48267",
        ("device:pay-zh-app01", "device:dc-zh-01"),
    ),
    SeedSignal(
        "entra-id-protection", "seed-idp-spray-1030", A, HIGH,
        "Password spray against the VPN portal",
        at(2026, 10, 30, 6, 5), LINKED, "SEC-INC-48262",
    ),
    SeedSignal(
        "report-phishing", "seed-rp-20261028-0141", R, MED,
        "Reported mail: Your October salary statement",
        at(2026, 10, 28, 15, 31), LINKED, "SEC-INC-48249", classification=INTERNAL,
    ),
    SeedSignal(
        "report-phishing", "seed-rp-20261028-0144", R, MED,
        "Reported mail: Your October salary statement",
        at(2026, 10, 28, 15, 38), LINKED, "SEC-INC-48249", classification=INTERNAL,
    ),
    SeedSignal(
        "portal", "seed-portal-rpt-48248", P, MED,
        "Security report: phishing mail",
        at(2026, 10, 28, 15, 45), LINKED, "SEC-RPT-48248", classification=INTERNAL,
        lag_seconds=1,
    ),
    SeedSignal(
        "portal", "seed-portal-rpt-48266", P, MED,
        "Security report: suspicious phone call",
        at(2026, 10, 30, 7, 30), LINKED, "SEC-RPT-48266", classification=INTERNAL,
        lag_seconds=1,
    ),
    SeedSignal(
        "defender-xdr", "seed-dx-alert-70211", A, HIGH,
        "Beacon from a browser extension on a virtual desktop",
        at(2026, 8, 29, 10, 52), LINKED, "SEC-INC-47180", ("device:ctx-zh-vda-07",),
    ),
    SeedSignal(
        "entra-id-protection", "seed-idp-aitm-1022", A, MED,
        "Anomalous token replay",
        at(2026, 10, 22, 11, 37), LINKED, "SEC-INC-48130",
    ),
    SeedSignal(
        "report-phishing", "seed-rp-20261020-0090", R, LOW,
        "Reported mail: FINMA survey",
        at(2026, 10, 20, 9, 2), LINKED, "SEC-INC-48090", classification=INTERNAL,
    ),
    SeedSignal(
        "sentinel", "seed-sentinel-inc-90212", A, LOW,
        "Privileged account used outside the change window",
        at(2026, 10, 16, 21, 32), LINKED, "SEC-INC-48050", ("device:dc-zh-01",),
        classification=INTERNAL,
    ),
    SeedSignal(
        "fortianalyzer", "seed-faz-stuffing-0827", A, MED,
        "Credential stuffing against the e-banking login",
        at(2026, 8, 27, 18, 52), LINKED, "SEC-INC-47130",
    ),
    SeedSignal(
        "defender-office", "seed-mdo-20261029-0031", A, LOW,
        "Mail with a newly registered sender domain",
        at(2026, 10, 29, 6, 15), FALSE_POSITIVE, None, classification=INTERNAL,
    ),
    SeedSignal(
        "sentinel", "seed-sentinel-inc-90440", A, MED,
        "Sign-in outside the usual hours",
        at(2026, 10, 30, 8, 35), NEW, None,
    ),
    SeedSignal(
        "report-phishing", "seed-rp-20261030-0008", R, LOW,
        "Reported mail: newsletter",
        at(2026, 10, 30, 8, 44), NEW, None, classification=INTERNAL,
    ),
)  # fmt: skip  # one signal per row group, aligned for reading
