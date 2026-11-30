"""Reporting obligations: FINMA, Swiss ISG (BACS) and DORA in different stages (KN-030).

The assessments use the contract model ``Assessment`` (camelCase JSON), as
``vibesoar_api.compliance`` stores them. ``classified_at`` is set exactly for decisions
that a regime applies (the ``classified`` anchor of DORA's initial notification).

So that the reporting view shows several cases at different deadlines:

- Open (no decision, clocks run from discovery): SEC-INC-48213 (assessed live in the
  demo), SEC-INC-48262 password spray, SEC-INC-48267 domain admin outside JIT, and FINMA
  and BACS of SEC-INC-48263 e-banking phishing (DORA not reportable).
- SEC-INC-48240 beacon on Payments Hub TEST: FINMA initial report in, full report due.
- SEC-INC-48243 DDoS on e-banking: FINMA both reports in; BACS report in, completion
  due; DORA major incident, initial notification in, intermediate report due.
- SEC-INC-48226 print provider breach: DORA major (third party), intermediate report in,
  final report due; FINMA and BACS not reportable.
- SEC-INC-47805 EU online banking outage (resolved): DORA two intermediate reports in,
  final report due; FINMA and BACS not reportable.
- SEC-INC-48198 departing RM (CID): FINMA both reports in; BACS and DORA not reportable.
- Not reportable anywhere: SEC-INC-48252 CEO fraud, SEC-INC-48235 token leak,
  SEC-INC-48180 lost laptop, SEC-INC-48219 reported phishing.
- SEC-INC-47702 misaddressed client mail (CID, VS-041): FINMA both reports in.

Open means no decision yet: the clocks run from discovery while the ticket is open.

The activity notes of the decisions and submissions are derived from this data
(``notes_for``), so the feed and the obligations agree. SEC-INC-47702 keeps its notes
written out in ``tickets.py`` (VS-041).
"""

from dataclasses import dataclass
from datetime import datetime

from vibesoar_contracts.base import JsonValue
from vibesoar_db.seed.demo.model import Note, SeedWrite, at

CID_TICKET = "SEC-INC-47702"

FINMA, BACS, DORA = "finma", "ch-isg", "dora"
REGIME_NAMES = {
    FINMA: "FINMA Guidance 05/2020 cyber attack report",
    BACS: "Swiss ISG cyber attack report to BACS",
    DORA: "DORA major ICT-related incident",
}
AUTHORITIES = {FINMA: "FINMA", BACS: "BACS", DORA: "the competent authority"}
RULE_NAMES = {
    (FINMA, "initial"): "Initial report",
    (FINMA, "full"): "Full report",
    (BACS, "initial"): "Report",
    (BACS, "completion"): "Completion",
    (DORA, "initial"): "Initial notification",
    (DORA, "intermediate"): "Intermediate report",
    (DORA, "final"): "Final report",
}


@dataclass(frozen=True)
class SeedObligation:
    ticket_id: str
    regime_id: str
    assessment: dict[str, JsonValue]
    classified_at: datetime | None


@dataclass(frozen=True)
class SeedSubmission:
    ticket_id: str
    regime_id: str
    rule_id: str
    submitted_at: datetime
    submitted_by: str
    authority_reference: str


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _decision(
    ticket_id: str,
    regime_id: str,
    decided_by: str,
    decided_at: datetime,
    rationale: str,
    criteria: tuple[str, ...] = (),
    evidence: tuple[tuple[str, str], ...] = (),
) -> SeedObligation:
    """``criteria`` empty: not applicable. Otherwise the regime applies (classified)."""
    applies = bool(criteria)
    return SeedObligation(
        ticket_id=ticket_id,
        regime_id=regime_id,
        assessment={
            "status": "applies" if applies else "not_applicable",
            "criteriaMet": list(criteria),
            "suggestion": {
                "applies": applies,
                "criteriaMet": list(criteria),
                "evidence": [{"label": label, "ref": ref} for label, ref in evidence],
            },
            "decidedBy": decided_by,
            "decidedAt": _iso(decided_at),
            "rationale": rationale,
        },
        classified_at=decided_at if applies else None,
    )


def _not_reportable(
    ticket_id: str, decided_by: str, decided_at: datetime, rationales: dict[str, str]
) -> tuple[SeedObligation, ...]:
    """One "not applicable" decision per regime, a minute apart."""
    return tuple(
        _decision(ticket_id, regime, decided_by, decided_at.replace(minute=minute), text)
        for minute, (regime, text) in zip(
            range(decided_at.minute, decided_at.minute + 3), rationales.items(), strict=False
        )
    )


DECIDED = at(2026, 9, 2, 15, 0)

_VS041: tuple[SeedObligation, ...] = (
    SeedObligation(
        ticket_id=CID_TICKET,
        regime_id=FINMA,
        assessment={
            "status": "applies",
            "criteriaMet": ["critical-assets"],
            "suggestion": {
                "applies": True,
                "criteriaMet": ["critical-assets"],
                "evidence": [{"label": "Client identifying data affected", "ref": CID_TICKET}],
            },
            "decidedBy": "rkeller",
            "decidedAt": _iso(DECIDED),
            "rationale": (
                "Client identifying data left the bank. Reported as a precaution under "
                "FINMA Guidance 05/2020."
            ),
        },
        classified_at=DECIDED,
    ),
    SeedObligation(
        ticket_id=CID_TICKET,
        regime_id=BACS,
        assessment={
            "status": "not_applicable",
            "criteriaMet": [],
            "suggestion": {"applies": False, "criteriaMet": [], "evidence": []},
            "decidedBy": "rkeller",
            "decidedAt": _iso(at(2026, 9, 2, 15, 2)),
            "rationale": "No cyber attack: a misaddressed mail.",
        },
        classified_at=None,
    ),
    SeedObligation(
        ticket_id=CID_TICKET,
        regime_id=DORA,
        assessment={
            "status": "not_applicable",
            "criteriaMet": [],
            "suggestion": {"applies": False, "criteriaMet": [], "evidence": []},
            "decidedBy": "rkeller",
            "decidedAt": _iso(at(2026, 9, 2, 15, 3)),
            "rationale": "The EU subsidiary is not affected.",
        },
        classified_at=None,
    ),
)

_EU_NOT_AFFECTED = "The EU subsidiary, its clients and its ICT services are not affected."

_EBANKING_PHISHING_DECISIONS: tuple[SeedObligation, ...] = (
    _decision(
        "SEC-INC-48263",
        DORA,
        "pfrei",
        at(2026, 10, 30, 8, 25),
        "Only the Swiss e-banking login is imitated; the EU subsidiary's portal and "
        "clients are not targeted.",
    ),
)
"""E-banking credential phishing: FINMA and BACS still open (assessment due)."""

_DDOS_DECISIONS: tuple[SeedObligation, ...] = (
    _decision(
        "SEC-INC-48243",
        DORA,
        "rkeller",
        at(2026, 10, 28, 7, 30),
        "Major ICT-related incident: the e-banking portal (critical function) was "
        "unavailable for 47 minutes for clients of the bank and of the EU subsidiary.",
        ("critical-services", "duration", "geographical-spread"),
        (("E-Banking Portal (tier 0) unavailable", "SEC-INC-48243"),),
    ),
    _decision(
        "SEC-INC-48243",
        FINMA,
        "rkeller",
        at(2026, 10, 28, 7, 35),
        "Partly successful attack on a critical function (e-banking availability).",
        ("successful-attack", "critical-assets"),
        (("Critical asset affected: E-Banking Portal", "SEC-INC-48243"),),
    ),
    _decision(
        "SEC-INC-48243",
        BACS,
        "rkeller",
        at(2026, 10, 28, 7, 40),
        "The attack endangered the functioning of a critical service (e-banking).",
        ("functioning-endangered",),
    ),
)
"""DDoS on the e-banking portal: reportable everywhere."""

_BEACON_DECISIONS: tuple[SeedObligation, ...] = (
    _decision(
        "SEC-INC-48240",
        FINMA,
        "pfrei",
        at(2026, 10, 28, 16, 10),
        "Malware executed and communicated with a C2 server on a Payments Hub server. "
        "TEST environment with synthetic data only, reported as a successful attack.",
        ("successful-attack",),
        (("C2 communication from PAY-ZH-T-APP01", "device:pay-zh-t-app01"),),
    ),
    _decision(
        "SEC-INC-48240",
        BACS,
        "pfrei",
        at(2026, 10, 28, 16, 12),
        "TEST environment only: no critical function endangered, no data manipulated "
        "or leaked (synthetic test data).",
    ),
    _decision("SEC-INC-48240", DORA, "pfrei", at(2026, 10, 28, 16, 13), _EU_NOT_AFFECTED),
)
"""Beacon on Payments Hub TEST: FINMA applies, full report due."""

_PRINT_PROVIDER_DECISIONS: tuple[SeedObligation, ...] = (
    _decision(
        "SEC-INC-48226",
        DORA,
        "kzimmermann",
        at(2026, 10, 27, 15, 0),
        "Major incident at an ICT third-party provider: print jobs of the EU subsidiary, "
        "including client correspondence, were on the provider's compromised servers.",
        ("critical-services", "data-losses", "clients-affected"),
        (("Third-party provider of Print Services (AA-1580)", "SEC-INC-48226"),),
    ),
    _decision(
        "SEC-INC-48226",
        FINMA,
        "kzimmermann",
        at(2026, 10, 27, 15, 5),
        "The Swiss sites print on premises (PRT-ZH-01, PRT-GE-01); no Swiss system or "
        "Swiss client data is affected.",
    ),
    _decision(
        "SEC-INC-48226",
        BACS,
        "kzimmermann",
        at(2026, 10, 27, 15, 6),
        "No attack on the bank's own infrastructure in Switzerland.",
    ),
)
"""Managed print provider breach: DORA third-party, final report due."""

_DEPARTING_RM_DECISIONS: tuple[SeedObligation, ...] = (
    _decision(
        "SEC-INC-48198",
        FINMA,
        "pfrei",
        at(2026, 10, 26, 18, 0),
        "Client identifying data left the bank's control (export to a private device). "
        "Reported under FINMA Guidance 05/2020 although it is an insider case.",
        ("critical-assets",),
        (("Client identifying data affected", "SEC-INC-48198"),),
    ),
    _decision(
        "SEC-INC-48198",
        BACS,
        "pfrei",
        at(2026, 10, 26, 18, 2),
        "No cyber attack: an employee misused legitimate access.",
    ),
    _decision("SEC-INC-48198", DORA, "pfrei", at(2026, 10, 26, 18, 3), _EU_NOT_AFFECTED),
)
"""Departing relationship manager (CID): FINMA applies, both reports in."""

_EU_OUTAGE_DECISIONS: tuple[SeedObligation, ...] = (
    _decision(
        "SEC-INC-47805",
        DORA,
        "rkeller",
        at(2026, 9, 24, 9, 30),
        "Major ICT-related incident (not malicious): online banking of the EU "
        "subsidiary unavailable for 3 hours after a faulty WAF rule.",
        ("critical-services", "duration", "clients-affected"),
    ),
    _decision(
        "SEC-INC-47805",
        FINMA,
        "rkeller",
        at(2026, 9, 24, 9, 35),
        "No cyber attack: an operational error in a change.",
    ),
    _decision(
        "SEC-INC-47805",
        BACS,
        "rkeller",
        at(2026, 9, 24, 9, 36),
        "No cyber attack: an operational error in a change.",
    ),
)
"""Historic: EU online banking outage, DORA final report due."""

_NOT_REPORTABLE_DECISIONS: tuple[SeedObligation, ...] = (
    *_not_reportable(
        "SEC-INC-48252",
        "pfrei",
        at(2026, 10, 29, 15, 0),
        {
            FINMA: "No cyber attack on the bank's systems: a spoofed external mail. The "
            "payment was stopped before release and no funds left the bank. Recorded as "
            "a fraud attempt for Compliance.",
            BACS: "No attack on the bank's infrastructure; social engineering only.",
            DORA: _EU_NOT_AFFECTED,
        },
    ),
    *_not_reportable(
        "SEC-INC-48235",
        "rkeller",
        at(2026, 10, 28, 17, 0),
        {
            FINMA: "The leaked token was rotated 45 minutes after publication. The API "
            "gateway logs show no use of it from outside the bank.",
            BACS: "No successful attack; no data manipulated or leaked.",
            DORA: _EU_NOT_AFFECTED,
        },
    ),
    *_not_reportable(
        "SEC-INC-48180",
        "avogel",
        at(2026, 10, 26, 9, 0),
        {
            FINMA: "Lost device with full-disk encryption (BitLocker with PIN), remote wipe "
            "confirmed. Client data on the device was not accessible: not reportable.",
            BACS: "No cyber attack: a lost device.",
            DORA: _EU_NOT_AFFECTED,
        },
    ),
    *_not_reportable(
        "SEC-INC-48219",
        "avogel",
        at(2026, 10, 27, 9, 0),
        {
            FINMA: "Reported mail, attachment not opened: no successful attack.",
            BACS: "No successful attack.",
            DORA: _EU_NOT_AFFECTED,
        },
    ),
)
"""Not reportable: recorded decisions."""

KNOTS_OBLIGATIONS: tuple[SeedObligation, ...] = (
    *_EBANKING_PHISHING_DECISIONS,
    *_DDOS_DECISIONS,
    *_BEACON_DECISIONS,
    *_PRINT_PROVIDER_DECISIONS,
    *_DEPARTING_RM_DECISIONS,
    *_EU_OUTAGE_DECISIONS,
    *_NOT_REPORTABLE_DECISIONS,
)

OBLIGATIONS: tuple[SeedObligation, ...] = (*_VS041, *KNOTS_OBLIGATIONS)


def _submission(
    ticket_id: str, regime: str, rule: str, when: datetime, by: str, reference: str
) -> SeedSubmission:
    return SeedSubmission(ticket_id, regime, rule, when, by, reference)


_VS041_SUBMISSIONS: tuple[SeedSubmission, ...] = (
    _submission(
        CID_TICKET, FINMA, "initial", at(2026, 9, 3, 9, 30), "rkeller", "FINMA-2026-09-0117"
    ),
    _submission(
        CID_TICKET, FINMA, "full", at(2026, 9, 4, 16, 0), "rkeller", "FINMA-2026-09-0117-F"
    ),
)
"""Discovered 2026-09-02 12:55 UTC: the initial report was due 24 h later (09-03 12:55),
the full report 72 h later (09-05 12:55). Both were submitted before."""

_DDOS_SUBMISSIONS: tuple[SeedSubmission, ...] = (
    _submission(
        "SEC-INC-48243", DORA, "initial", at(2026, 10, 28, 10, 15), "rkeller", "LU-ICT-2026-0311"
    ),
    _submission(
        "SEC-INC-48243", FINMA, "initial", at(2026, 10, 28, 13, 30), "rkeller", "FINMA-2026-10-0412"
    ),
    _submission(
        "SEC-INC-48243", BACS, "initial", at(2026, 10, 28, 14, 10), "rkeller", "BACS-2026-10-7781"
    ),
    _submission(
        "SEC-INC-48243",
        FINMA,
        "full",
        at(2026, 10, 30, 7, 45),
        "rkeller",
        "FINMA-2026-10-0412-F",
    ),
)
"""DDoS: discovered 10-28 06:20, DORA classified 07:30."""

_BEACON_SUBMISSIONS: tuple[SeedSubmission, ...] = (
    _submission(
        "SEC-INC-48240", FINMA, "initial", at(2026, 10, 29, 8, 30), "pfrei", "FINMA-2026-10-0419"
    ),
)
"""Beacon: discovered 10-28 09:40; full report due 10-31 09:40."""

_PRINT_PROVIDER_SUBMISSIONS: tuple[SeedSubmission, ...] = (
    _submission(
        "SEC-INC-48226",
        DORA,
        "initial",
        at(2026, 10, 27, 17, 40),
        "kzimmermann",
        "LU-ICT-2026-0307",
    ),
    _submission(
        "SEC-INC-48226",
        DORA,
        "intermediate",
        at(2026, 10, 30, 8, 10),
        "kzimmermann",
        "LU-ICT-2026-0307-I1",
    ),
)
"""Print provider: discovered 10-27 12:30, classified 15:00."""

_DEPARTING_RM_SUBMISSIONS: tuple[SeedSubmission, ...] = (
    _submission(
        "SEC-INC-48198", FINMA, "initial", at(2026, 10, 27, 11, 0), "pfrei", "FINMA-2026-10-0398"
    ),
    _submission(
        "SEC-INC-48198", FINMA, "full", at(2026, 10, 29, 10, 30), "pfrei", "FINMA-2026-10-0398-F"
    ),
)
"""Departing RM: discovered 10-26 14:10."""

_EU_OUTAGE_SUBMISSIONS: tuple[SeedSubmission, ...] = (
    _submission(
        "SEC-INC-47805", DORA, "initial", at(2026, 9, 24, 11, 0), "rkeller", "LU-ICT-2026-0244"
    ),
    _submission(
        "SEC-INC-47805",
        DORA,
        "intermediate",
        at(2026, 9, 26, 15, 0),
        "rkeller",
        "LU-ICT-2026-0244-I1",
    ),
    _submission(
        "SEC-INC-47805",
        DORA,
        "intermediate",
        at(2026, 10, 6, 10, 0),
        "rkeller",
        "LU-ICT-2026-0244-I2",
    ),
)
"""EU online banking outage: discovered 09-24 08:05, classified 09:30."""

KNOTS_SUBMISSIONS: tuple[SeedSubmission, ...] = (
    *_DDOS_SUBMISSIONS,
    *_BEACON_SUBMISSIONS,
    *_PRINT_PROVIDER_SUBMISSIONS,
    *_DEPARTING_RM_SUBMISSIONS,
    *_EU_OUTAGE_SUBMISSIONS,
)

SUBMISSIONS: tuple[SeedSubmission, ...] = (*_VS041_SUBMISSIONS, *KNOTS_SUBMISSIONS)


def notes_for(ticket_id: str) -> tuple[Note, ...]:
    """The activity notes of the decisions and submissions of one ticket, as the
    compliance module words them. SEC-INC-47702 has its notes in ``tickets.py``."""
    if ticket_id == CID_TICKET:
        return ()
    notes: list[Note] = []
    for obligation in OBLIGATIONS:
        if obligation.ticket_id != ticket_id:
            continue
        assessment = obligation.assessment
        verdict = "reportable" if assessment["status"] == "applies" else "not reportable"
        decided_at = datetime.fromisoformat(str(assessment["decidedAt"]))
        notes.append(
            Note(
                decided_at,
                str(assessment["decidedBy"]),
                SeedWrite.REGIME_ASSESSED,
                "assessed",
                f"{REGIME_NAMES[obligation.regime_id]} as {verdict}",
            )
        )
    for submission in SUBMISSIONS:
        if submission.ticket_id != ticket_id:
            continue
        rule = RULE_NAMES[(submission.regime_id, submission.rule_id)]
        notes.append(
            Note(
                submission.submitted_at,
                submission.submitted_by,
                SeedWrite.SUBMISSION_RECORDED,
                "recorded",
                f"the {rule} to {AUTHORITIES[submission.regime_id]} as submitted "
                f"(reference {submission.authority_reference})",
            )
        )
    return tuple(sorted(notes, key=lambda n: n.at))
