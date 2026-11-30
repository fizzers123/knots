"""Personal-data breaches of the demo bank (AN-015, ADR 0028 PD9).

> Decision support, not legal advice. The regimes, the risk method and the notice
> templates are demo data (``validated: false``).

Two parts:

- **History** (``HISTORY``): six breaches below the live start, numbered 48207 to 48212,
  with fixed dates before ``model.DEMO_DAY``. The seed writes them with their assessment
  revisions, sign-offs, decisions on the three privacy regimes, drafts, notices and
  submissions, so every state of the workflow ``breach`` and both DPO queues (open and
  closed) are in the register. The misdirected account statement is PD9's third story;
  the other five are invented for the same purpose. None of them carries
  client-identifying data.
- **Live stories** (``LIVE_STORIES``): PD9's first two stories, the breaches of
  SEC-INC-48213 and SEC-INC-48226. Their parents are live work items (created by the
  reset and its operators at the time of the reset), so a child can neither be seeded
  before its parent exists (``tickets.parent_id``) nor be aware before its parent's
  ``discoveredAt`` (PD1). ``scripts/demo_config.py --breach-stories`` plays them through
  the API's service layer, as the people named here, once the ``rbac`` version with the
  breach rules runs in PROD. Their clocks run from the live awareness, as every live
  story's reporting clocks do.

Everything is fictional: the demo people, categories and counts, never names, account
numbers or CID in any text (PD3), and references of the form ``FDPIC-DEMO-...`` and
``CNPD-DEMO-...``.

The hashes are AN-013's (``vibesoar_api.breaches.records``): SHA-256 of the canonical JSON
(keys sorted, no spaces, ASCII) of the assessment content, of ``{regimeId, ruleId, textMd}``
for a draft and of ``{templateId, sections}`` for a notice. A test compares them.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.breaches import (
    BreachAssessmentContent,
    BreachNoticeSectionText,
    breach_subject_id,
)
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    Priority,
    TicketType,
)
from vibesoar_db.seed.demo.model import (
    Assign,
    Created,
    Note,
    SeedTicket,
    SeedWrite,
    Transition,
    at,
    demo_uuid,
)
from vibesoar_db.seed.demo.reporting import SeedObligation, SeedSubmission

type Row = dict[str, object]

CH: Final = "example-privatbank-ag"
EU: Final = "eu-subsidiary"
CONTROLLERS: Final = {
    CH: ("Example Privatbank AG", "dpo-ch"),
    EU: ("Example Privatbank (Europe) S.A.", "dpo-eu"),
}
"""``config/privacy/breach.yaml`` version 1: the controller's name and DPO team."""

FADP, GDPR33, GDPR34 = "fadp-art24", "gdpr-art33", "gdpr-art34"
PRIVACY_REGIMES: Final = (FADP, GDPR33, GDPR34)
"""The privacy regimes of the ``compliance`` demo version 2 (``ticketTypes: [data_breach]``)."""
REGIME_NAMES: Final = {
    FADP: "FADP Art. 24 report of a data security breach",
    GDPR33: "GDPR Art. 33 notification of a personal data breach",
    GDPR34: "GDPR Art. 34 communication to the data subjects",
}
AUTHORITIES: Final = {
    FADP: "FDPIC",
    GDPR33: "the subsidiary's lead supervisory authority (CNPD in the demo)",
    GDPR34: "the data subjects (no authority)",
}
RULE_NAMES: Final = {
    (FADP, "report"): "Report to the FDPIC",
    (FADP, "follow_up"): "Follow-up report to the FDPIC",
    (FADP, "subjects"): "Information of the data subjects",
    (GDPR33, "notification"): "Notification to the supervisory authority",
    (GDPR34, "communication"): "Communication to the data subjects",
}

CID_ASSESSORS: Final = frozenset({"lschmit", "pwagner"})
"""**The dpo-eu people hold ``cid`` (AN-046, the user's decision of 2026-11-20).** The
breach of SEC-INC-48226 names client-identifying data (client correspondence), which makes
it ``cid`` (PD1), and only a person cleared for ``cid`` on the breach may save such an
assessment (``403 classification_above_clearance``). The realm gives the two DPOs of
``dpo-eu`` ``clearance: cid``, and the analyst ``rbac`` version gives their team
``cid.reveal`` on its own breaches (``revealByTicketType``), so the story runs to its end:
L. Schmit's assessment, P. Wagner's sign-off, the GDPR Art. 33 notification, the Art. 34
letter, closing. Their ``cid`` counts on their team's breaches only; the parent incident
and every other ``cid`` item stay masked for them. ``dpo-ch`` stays ``confidential``: no
Swiss breach of the demo holds CID."""


def _digest(value: JsonValue) -> str:
    """The SHA-256 of the value's canonical JSON (AN-013 hashes)."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode()).hexdigest()


def content_json(content: BreachAssessmentContent) -> dict[str, JsonValue]:
    dumped: dict[str, JsonValue] = content.model_dump(mode="json", by_alias=True)
    return dumped


def content_sha256(content: BreachAssessmentContent) -> str:
    return _digest(content_json(content))


def draft_sha256(regime_id: str, rule_id: str, text_md: str) -> str:
    return _digest({"regimeId": regime_id, "ruleId": rule_id, "textMd": text_md})


def sections_json(sections: tuple[BreachNoticeSectionText, ...]) -> list[JsonValue]:
    return [s.model_dump(mode="json", by_alias=True) for s in sections]


def notice_sha256(template_id: str, sections: tuple[BreachNoticeSectionText, ...]) -> str:
    return _digest({"templateId": template_id, "sections": sections_json(sections)})


@dataclass(frozen=True)
class SeedDecision:
    """One decided approval step (``approvals``): who decided, when, how."""

    approver: str
    decided_at: datetime
    decision: ApprovalDecision = ApprovalDecision.APPROVE
    note: str = ""


@dataclass(frozen=True)
class SeedRevision:
    number: int
    by: str
    at: datetime
    content: BreachAssessmentContent


@dataclass(frozen=True)
class SeedSignOff:
    """The sign-off of one revision, asked by ``requested_by``; ``decision`` ``None``:
    waiting for the DPO team."""

    revision: int
    requested_by: str
    requested_at: datetime
    decision: SeedDecision | None


@dataclass(frozen=True)
class SeedDraft:
    key: str
    regime_id: str
    rule_id: str
    text_md: str
    revision: int
    author: str
    created_at: datetime
    decision: SeedDecision | None


@dataclass(frozen=True)
class SeedSending:
    channel: str
    recipient_count: int
    sent_at: datetime
    mailing_reference: str
    confirmed_by: str
    recorded_at: datetime


@dataclass(frozen=True)
class SeedNotice:
    key: str
    template_id: str
    sections: tuple[BreachNoticeSectionText, ...]
    revision: int
    author: str
    created_at: datetime
    decision: SeedDecision | None
    sent: SeedSending | None = None


@dataclass(frozen=True)
class SeedBreach:
    ticket: SeedTicket
    controller_id: str
    discovered_rationale: str
    revisions: tuple[SeedRevision, ...] = ()
    sign_off: SeedSignOff | None = None
    obligations: tuple[SeedObligation, ...] = ()
    submissions: tuple[SeedSubmission, ...] = ()
    drafts: tuple[SeedDraft, ...] = ()
    notices: tuple[SeedNotice, ...] = ()

    @property
    def id(self) -> str:
        return self.ticket.id

    @property
    def team(self) -> str:
        return CONTROLLERS[self.controller_id][1]


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def decided(
    ticket_id: str,
    regime_id: str,
    by: str,
    when: datetime,
    rationale: str,
    criteria: tuple[str, ...] = (),
) -> SeedObligation:
    """A regime decision (``decideReportingAssessment``); ``criteria`` empty: not
    applicable. ``classified`` is the decision that it applies (CMP2)."""
    applies = bool(criteria)
    return SeedObligation(
        ticket_id=ticket_id,
        regime_id=regime_id,
        assessment={
            "status": "applies" if applies else "not_applicable",
            "criteriaMet": list(criteria),
            "suggestion": {"applies": applies, "criteriaMet": list(criteria), "evidence": []},
            "decidedBy": by,
            "decidedAt": _iso(when),
            "rationale": rationale,
        },
        classified_at=when if applies else None,
    )


def _sections(
    breach_type: str, consequences: str, measures: str, contact: str
) -> tuple[BreachNoticeSectionText, ...]:
    return tuple(
        BreachNoticeSectionText.model_validate({"section": section, "textMd": text})
        for section, text in (
            ("breach_type", breach_type),
            ("consequences", consequences),
            ("measures", measures),
            ("contact", contact),
        )
    )


def _content(**values: JsonValue) -> BreachAssessmentContent:
    return BreachAssessmentContent.model_validate(values)


def _opened(when: datetime, actor: str, controller_id: str) -> Created:
    """``createBreach``'s activity sentence (``breach.created``)."""
    return Created(
        when,
        actor,
        verb="opened",
        write=SeedWrite.BREACH_OPENED,
        object=f"a possible personal-data breach of {CONTROLLERS[controller_id][0]}",
    )


def _assessed(when: datetime, actor: str, number: int) -> Note:
    return Note(
        when, actor, SeedWrite.BREACH_ASSESSED, "assessed", f"the breach (revision {number})"
    )


def _asked(when: datetime, actor: str, number: int) -> Note:
    return Note(
        when,
        actor,
        SeedWrite.SIGN_OFF_ASKED,
        "asked",
        f"the DPO to sign off the assessment (revision {number})",
    )


def _signed(when: datetime, actor: str, number: int) -> Note:
    return Note(
        when,
        actor,
        SeedWrite.SIGNED_OFF,
        "signed off",
        f"the breach assessment (revision {number})",
    )


def _regime(when: datetime, actor: str, regime_id: str, applies: bool) -> Note:
    verdict = "reportable" if applies else "not reportable"
    return Note(
        when,
        actor,
        SeedWrite.REGIME_ASSESSED,
        "assessed",
        f"{REGIME_NAMES[regime_id]} as {verdict}",
    )


def _ticket(
    number: int,
    title: str,
    controller_id: str,
    events: tuple[Created | Transition | Assign | Note, ...],
    *,
    discovered: datetime,
    creator: str,
    priority: Priority = Priority.MEDIUM,
    parent: str | None = None,
    watchers: tuple[str, ...] = (),
) -> SeedTicket:
    return SeedTicket(
        id=f"SEC-PDB-{number}",
        type=TicketType.DATA_BREACH,
        title=title,
        priority=priority,
        classification=Classification.CONFIDENTIAL,
        group=CONTROLLERS[controller_id][1],
        sla_policy_id=None,
        events=events,
        requester=creator,
        created_by=creator,
        parent=parent,
        discovered_at=discovered,
        watchers=watchers,
    )


_CONTACT = "The data protection officer of the bank, through the contact form or by letter."


def _misdirected_statement() -> SeedBreach:
    """PD9 #3: a statement mailed to the wrong client. One person, account data, the
    recipient confirmed the deletion. Unlikely to result in a risk: documented, no FDPIC
    report, in the register (GDPR Art. 33(5), DSV Art. 15(4) as the bank's policy)."""
    tid = "SEC-PDB-48207"
    found, opened = at(2026, 10, 20, 14, 10), at(2026, 10, 20, 14, 40)
    rev1 = SeedRevision(
        1,
        "nmarti",
        at(2026, 10, 21, 9, 30),
        _content(
            breachTypes=["confidentiality"],
            occurredFrom=_iso(at(2026, 10, 19, 6, 0)),
            occurredTo=_iso(at(2026, 10, 20, 14, 10)),
            dataCategories=["account_financial"],
            subjectCategories=["clients"],
            subjectsApprox={"min": 1, "max": 1, "estimate": False},
            recordsApprox={"min": 1, "max": 1, "estimate": False},
            subjectJurisdictions=["CH"],
            dataProtected="none",
            consequencesMd=(
                "One account statement reached another client of the bank. That person "
                "returned it and confirmed in writing that no copy was kept."
            ),
            likelyHarms=["loss_of_confidentiality_professional_secrecy"],
            measuresMd=(
                "The returned statement was destroyed. The envelope insertion line was "
                "checked; the cause was a manual re-print. Re-prints now need a second check."
            ),
            likelihood="low",
            severity="medium",
            riskRating="unlikely",
            subjectInformationNeeded="no",
            rationaleMd=(
                "A single statement, returned unopened beyond the first page, deletion "
                "confirmed by the recipient. Unlikely to result in a risk: documented in the "
                "register, no report to the FDPIC."
            ),
        ),
    )
    signed = at(2026, 10, 21, 15, 5)
    decided_at = at(2026, 10, 21, 15, 30)
    events = (
        _opened(opened, "nmarti", CH),
        Assign(at(2026, 10, 20, 14, 41), "nmarti", "nmarti"),
        Transition(at(2026, 10, 20, 14, 42), "nmarti", "assessing"),
        _assessed(rev1.at, "nmarti", 1),
        _asked(at(2026, 10, 21, 9, 31), "nmarti", 1),
        Transition(signed, "abrunold", "signed_off"),
        _signed(signed, "abrunold", 1),
        _regime(decided_at, "nmarti", FADP, applies=False),
        _regime(decided_at.replace(minute=31), "nmarti", GDPR33, applies=False),
        _regime(decided_at.replace(minute=32), "nmarti", GDPR34, applies=False),
        Transition(at(2026, 10, 21, 15, 40), "nmarti", "closed"),
    )
    return SeedBreach(
        ticket=_ticket(
            48207,
            "Account statement mailed to the wrong client",
            CH,
            events,
            discovered=found,
            creator="nmarti",
            priority=Priority.LOW,
            watchers=("abrunold",),
        ),
        controller_id=CH,
        discovered_rationale="The recipient called the branch and returned the statement.",
        revisions=(rev1,),
        sign_off=SeedSignOff(
            1, "nmarti", at(2026, 10, 21, 9, 31), SeedDecision("abrunold", signed)
        ),
        obligations=(
            decided(
                tid,
                FADP,
                "nmarti",
                decided_at,
                "Unlikely to result in a high risk: one "
                "statement, returned, deletion confirmed (FADP Art. 24(1)).",
            ),
            decided(
                tid,
                GDPR33,
                "nmarti",
                decided_at.replace(minute=31),
                "The controller is Swiss: GDPR does not apply to it.",
            ),
            decided(
                tid,
                GDPR34,
                "nmarti",
                decided_at.replace(minute=32),
                "The controller is Swiss: GDPR does not apply to it.",
            ),
        ),
    )


def _newsletter_in_cc() -> SeedBreach:
    """The subsidiary's newsletter sent with every recipient in CC: e-mail addresses of
    about 60 prospects. Unlikely to result in a risk: documented, no notification."""
    tid = "SEC-PDB-48208"
    found, opened = at(2026, 10, 13, 10, 5), at(2026, 10, 13, 10, 30)
    rev1 = SeedRevision(
        1,
        "lschmit",
        at(2026, 10, 13, 16, 0),
        _content(
            breachTypes=["confidentiality"],
            occurredFrom=_iso(at(2026, 10, 13, 8, 0)),
            occurredTo=_iso(at(2026, 10, 13, 8, 0)),
            dataCategories=["contact"],
            subjectCategories=["prospects"],
            subjectsApprox={"min": 55, "max": 65, "estimate": False},
            recordsApprox={"min": 55, "max": 65, "estimate": False},
            subjectJurisdictions=["LU", "FR", "BE"],
            dataProtected="none",
            consequencesMd=(
                "Every recipient saw the e-mail addresses of the others. No other data was "
                "in the message."
            ),
            likelyHarms=["phishing_follow_up"],
            measuresMd=(
                "A recall was sent, the recipients were asked to delete the message, and "
                "newsletters now go out through the mailing tool only."
            ),
            likelihood="low",
            severity="low",
            riskRating="unlikely",
            subjectInformationNeeded="no",
            rationaleMd=(
                "E-mail addresses only, of persons who asked for the newsletter. Unlikely to "
                "result in a risk (GDPR Art. 33(1)): documented under Art. 33(5)."
            ),
        ),
    )
    signed = at(2026, 10, 14, 9, 10)
    decided_at = at(2026, 10, 14, 9, 30)
    events = (
        _opened(opened, "lschmit", EU),
        Assign(at(2026, 10, 13, 10, 31), "lschmit", "lschmit"),
        Transition(at(2026, 10, 13, 10, 32), "lschmit", "assessing"),
        _assessed(rev1.at, "lschmit", 1),
        _asked(at(2026, 10, 13, 16, 1), "lschmit", 1),
        Transition(signed, "pwagner", "signed_off"),
        _signed(signed, "pwagner", 1),
        _regime(decided_at, "lschmit", FADP, applies=False),
        _regime(decided_at.replace(minute=31), "lschmit", GDPR33, applies=False),
        _regime(decided_at.replace(minute=32), "lschmit", GDPR34, applies=False),
        Transition(at(2026, 10, 14, 9, 40), "lschmit", "closed"),
    )
    return SeedBreach(
        ticket=_ticket(
            48208,
            "Newsletter of the subsidiary sent with all recipients in CC",
            EU,
            events,
            discovered=found,
            creator="lschmit",
            priority=Priority.LOW,
            watchers=("pwagner",),
        ),
        controller_id=EU,
        discovered_rationale="A recipient replied to all and pointed out the open list.",
        revisions=(rev1,),
        sign_off=SeedSignOff(
            1, "lschmit", at(2026, 10, 13, 16, 1), SeedDecision("pwagner", signed)
        ),
        obligations=(
            decided(
                tid,
                FADP,
                "lschmit",
                decided_at,
                "The controller is the EU subsidiary: the FADP report is the Swiss bank's.",
            ),
            decided(
                tid,
                GDPR33,
                "lschmit",
                decided_at.replace(minute=31),
                "Unlikely to result in a risk (GDPR Art. 33(1)): addresses only.",
            ),
            decided(
                tid,
                GDPR34,
                "lschmit",
                decided_at.replace(minute=32),
                "No high risk (GDPR Art. 34(1)).",
            ),
        ),
    )


def _personnel_scan() -> SeedBreach:
    """A scanned personnel document of one employee sent to the wrong internal team
    mailbox. Signed off; the regime decisions are still open (``signed_off``)."""
    found, opened = at(2026, 10, 28, 11, 0), at(2026, 10, 28, 11, 20)
    rev1 = SeedRevision(
        1,
        "abrunold",
        at(2026, 10, 28, 15, 0),
        _content(
            breachTypes=["confidentiality"],
            occurredFrom=_iso(at(2026, 10, 28, 9, 40)),
            occurredTo=_iso(at(2026, 10, 28, 10, 55)),
            dataCategories=["employee_hr"],
            subjectCategories=["employees"],
            subjectsApprox={"min": 1, "max": 1, "estimate": False},
            recordsApprox={"min": 1, "max": 1, "estimate": False},
            subjectJurisdictions=["CH"],
            dataProtected="none",
            consequencesMd=(
                "One salary adjustment letter was readable for about an hour in a shared "
                "mailbox of another internal team."
            ),
            likelyHarms=["reputational"],
            measuresMd=(
                "The message was deleted from the shared mailbox and its deleted items. The "
                "scanner's address book entry was corrected."
            ),
            likelihood="low",
            severity="medium",
            riskRating="unlikely",
            subjectInformationNeeded="no",
            rationaleMd=(
                "Internal recipients bound by confidentiality, deleted within the hour. "
                "Unlikely to result in a risk."
            ),
        ),
    )
    signed = at(2026, 10, 29, 10, 15)
    events = (
        _opened(opened, "abrunold", CH),
        Assign(at(2026, 10, 28, 11, 21), "abrunold", "abrunold"),
        Transition(at(2026, 10, 28, 11, 22), "abrunold", "assessing"),
        _assessed(rev1.at, "abrunold", 1),
        _asked(at(2026, 10, 28, 15, 1), "abrunold", 1),
        Transition(signed, "nmarti", "signed_off"),
        _signed(signed, "nmarti", 1),
    )
    return SeedBreach(
        ticket=_ticket(
            48209,
            "Personnel document scanned to the wrong team mailbox",
            CH,
            events,
            discovered=found,
            creator="abrunold",
            watchers=("nmarti",),
        ),
        controller_id=CH,
        discovered_rationale="A member of the receiving team reported the message to HR.",
        revisions=(rev1,),
        sign_off=SeedSignOff(
            1, "abrunold", at(2026, 10, 28, 15, 1), SeedDecision("nmarti", signed)
        ),
    )


def _applicant_files() -> SeedBreach:
    """Applicant files readable in an over-shared HR folder: about 40 applicants, high risk.
    The FADP report is in (draft approved four-eyes); the e-mail to the applicants is
    approved and not sent yet (``notifying``, its bank target still running)."""
    tid = "SEC-PDB-48210"
    found, opened = at(2026, 10, 27, 8, 50), at(2026, 10, 27, 9, 15)
    facts: dict[str, JsonValue] = {
        "breachTypes": ["confidentiality"],
        "occurredFrom": _iso(at(2026, 10, 22, 7, 0)),
        "occurredTo": _iso(at(2026, 10, 27, 8, 40)),
        "dataCategories": ["contact", "identification", "employee_hr"],
        "subjectCategories": ["applicants"],
        "subjectJurisdictions": ["CH"],
        "dataProtected": "none",
        "consequencesMd": (
            "Application files (CV, references, salary expectation) were readable by about "
            "300 staff for five days. Access logs show 12 openings outside HR."
        ),
        "likelyHarms": ["identity_theft", "reputational", "discrimination"],
        "measuresMd": (
            "The folder's permissions were reset to HR Recruiting, the 12 readers were asked "
            "to confirm they kept no copies, and the folder template was fixed."
        ),
        "likelihood": "medium",
        "severity": "high",
        "riskRating": "high",
        "subjectInformationNeeded": "yes",
    }
    rev1 = SeedRevision(
        1,
        "nmarti",
        at(2026, 10, 27, 13, 0),
        _content(
            **facts,
            subjectsApprox={"min": 30, "max": 50, "estimate": True},
            recordsApprox={"min": 60, "max": 120, "estimate": True},
            rationaleMd="First estimate from the folder listing; the count is being confirmed.",
        ),
    )
    rev2 = SeedRevision(
        2,
        "nmarti",
        at(2026, 10, 27, 17, 30),
        _content(
            **facts,
            subjectsApprox={"min": 41, "max": 41, "estimate": False},
            recordsApprox={"min": 96, "max": 96, "estimate": False},
            rationaleMd=(
                "Identification and HR data of 41 applicants, readable by staff outside HR "
                "for five days, with 12 openings: likely high risk to their personality "
                "(FADP Art. 24(1)). The applicants are informed for their protection."
            ),
        ),
    )
    signed = at(2026, 10, 28, 8, 30)
    decided_at = at(2026, 10, 28, 9, 0)
    draft_text = (
        "Breach of confidentiality at Example Privatbank AG: application files of 41 "
        "applicants (contact, identification and HR data) were readable by staff outside HR "
        "from 22 to 27 October 2026. Permissions reset on 27 October; the readers confirm "
        "that they kept no copies. The applicants are informed by e-mail."
    )
    drafted, draft_ok = at(2026, 10, 28, 10, 0), at(2026, 10, 28, 11, 0)
    submitted = at(2026, 10, 28, 14, 20)
    notice_at, notice_ok = at(2026, 10, 29, 9, 0), at(2026, 10, 29, 13, 30)
    notice = SeedNotice(
        key="applicants",
        template_id="letter",
        sections=_sections(
            "Your application file was readable by bank staff outside HR from 22 to 27 "
            "October 2026.",
            "Your application could become known to colleagues at the bank.",
            "We restricted the folder on 27 October and the readers confirmed they kept no "
            "copies. You do not need to do anything.",
            _CONTACT,
        ),
        revision=2,
        author="nmarti",
        created_at=notice_at,
        decision=SeedDecision("abrunold", notice_ok),
    )
    events = (
        _opened(opened, "nmarti", CH),
        Assign(at(2026, 10, 27, 9, 16), "nmarti", "nmarti"),
        Transition(at(2026, 10, 27, 9, 17), "nmarti", "assessing"),
        _assessed(rev1.at, "nmarti", 1),
        _assessed(rev2.at, "nmarti", 2),
        _asked(at(2026, 10, 27, 17, 31), "nmarti", 2),
        Transition(signed, "abrunold", "signed_off"),
        _signed(signed, "abrunold", 2),
        _regime(decided_at, "nmarti", FADP, applies=True),
        _regime(decided_at.replace(minute=1), "nmarti", GDPR33, applies=False),
        _regime(decided_at.replace(minute=2), "nmarti", GDPR34, applies=False),
        Transition(at(2026, 10, 28, 9, 5), "nmarti", "notifying"),
        Note(
            drafted,
            "nmarti",
            SeedWrite.DRAFT_CREATED,
            "drafted",
            f"the {RULE_NAMES[(FADP, 'report')]} for FDPIC",
        ),
        Note(
            draft_ok,
            "abrunold",
            SeedWrite.DRAFT_APPROVED,
            "approved",
            "an authority notification draft",
        ),
        Note(
            submitted,
            "nmarti",
            SeedWrite.SUBMISSION_RECORDED,
            "recorded",
            "the Report to the FDPIC to FDPIC as submitted (reference FDPIC-DEMO-2026-0114)",
        ),
        Note(
            notice_at,
            "nmarti",
            SeedWrite.NOTICE_CREATED,
            "drafted",
            "a notice to the persons concerned",
        ),
        Note(
            notice_ok,
            "abrunold",
            SeedWrite.NOTICE_APPROVED,
            "approved",
            "a notice to the persons concerned",
        ),
    )
    return SeedBreach(
        ticket=_ticket(
            48210,
            "Applicant files readable in an over-shared HR folder",
            CH,
            events,
            discovered=found,
            creator="nmarti",
            priority=Priority.HIGH,
            watchers=("abrunold",),
        ),
        controller_id=CH,
        discovered_rationale="HR Recruiting noticed the folder's permissions in a review.",
        revisions=(rev1, rev2),
        sign_off=SeedSignOff(
            2, "nmarti", at(2026, 10, 27, 17, 31), SeedDecision("abrunold", signed)
        ),
        obligations=(
            decided(
                tid,
                FADP,
                "nmarti",
                decided_at,
                "Likely high risk for 41 applicants "
                "(FADP Art. 24(1)); they are informed (Art. 24(4)).",
                ("controller-ch", "high-risk", "subject-information-needed"),
            ),
            decided(
                tid,
                GDPR33,
                "nmarti",
                decided_at.replace(minute=1),
                "The controller is Swiss: GDPR does not apply to it.",
            ),
            decided(
                tid,
                GDPR34,
                "nmarti",
                decided_at.replace(minute=2),
                "The controller is Swiss: GDPR does not apply to it.",
            ),
        ),
        submissions=(
            SeedSubmission(tid, FADP, "report", submitted, "nmarti", "FDPIC-DEMO-2026-0114"),
        ),
        drafts=(
            SeedDraft(
                key="fdpic-report",
                regime_id=FADP,
                rule_id="report",
                text_md=draft_text,
                revision=2,
                author="nmarti",
                created_at=drafted,
                decision=SeedDecision("abrunold", draft_ok),
            ),
        ),
        notices=(notice,),
    )


def _visitor_list_stick() -> SeedBreach:
    """A USB stick with a branch's visitor list lost at the subsidiary: about 25 visitors'
    contact data. Revision 1 saved, the sign-off waits for P. Wagner (``assessing``)."""
    found, opened = at(2026, 10, 29, 13, 0), at(2026, 10, 29, 13, 25)
    rev1 = SeedRevision(
        1,
        "lschmit",
        at(2026, 10, 29, 16, 40),
        _content(
            breachTypes=["confidentiality", "availability"],
            occurredFrom=_iso(at(2026, 10, 28, 17, 0)),
            dataCategories=["contact"],
            subjectCategories=["other"],
            subjectsApprox={"min": 20, "max": 30, "estimate": True},
            recordsApprox={"min": 20, "max": 30, "estimate": True},
            subjectJurisdictions=["LU"],
            dataProtected="none",
            consequencesMd="Names and company addresses of visitors of one week.",
            likelyHarms=["phishing_follow_up"],
            measuresMd=(
                "The visitor list is now kept on the reception's managed tablet only; USB "
                "sticks are blocked on the reception PC."
            ),
            likelihood="medium",
            severity="low",
            riskRating="unlikely",
            subjectInformationNeeded="no",
            rationaleMd=(
                "Business contact data of visitors, no other categories. Unlikely to result "
                "in a risk; the sign-off decides."
            ),
        ),
    )
    events = (
        _opened(opened, "lschmit", EU),
        Assign(at(2026, 10, 29, 13, 26), "lschmit", "lschmit"),
        Transition(at(2026, 10, 29, 13, 27), "lschmit", "assessing"),
        _assessed(rev1.at, "lschmit", 1),
        _asked(at(2026, 10, 29, 16, 41), "lschmit", 1),
    )
    return SeedBreach(
        ticket=_ticket(
            48211,
            "USB stick with a branch's visitor list lost at the subsidiary",
            EU,
            events,
            discovered=found,
            creator="lschmit",
            watchers=("pwagner",),
        ),
        controller_id=EU,
        discovered_rationale="The reception reported the stick missing after a search.",
        revisions=(rev1,),
        sign_off=SeedSignOff(1, "lschmit", at(2026, 10, 29, 16, 41), None),
    )


def _payslip_to_colleague() -> SeedBreach:
    """A payslip e-mailed to a colleague, reported on the morning of the demo day: opened
    by N. Marti, not assessed yet (``new``)."""
    found, opened = at(2026, 10, 30, 7, 50), at(2026, 10, 30, 8, 10)
    return SeedBreach(
        ticket=_ticket(
            48212,
            "Payslip e-mailed to a colleague by mistake",
            CH,
            (_opened(opened, "nmarti", CH),),
            discovered=found,
            creator="nmarti",
            priority=Priority.LOW,
            watchers=("abrunold",),
        ),
        controller_id=CH,
        discovered_rationale="The colleague who received it reported it to the DPO.",
    )


HISTORY: tuple[SeedBreach, ...] = (
    _misdirected_statement(),
    _newsletter_in_cc(),
    _personnel_scan(),
    _applicant_files(),
    _visitor_list_stick(),
    _payslip_to_colleague(),
)
"""The seeded breaches, in number order."""

TICKETS: tuple[SeedTicket, ...] = tuple(b.ticket for b in HISTORY)
"""Their tickets, for ``tickets.TICKETS`` (the catalogue)."""
OBLIGATIONS: tuple[SeedObligation, ...] = tuple(o for b in HISTORY for o in b.obligations)
SUBMISSIONS: tuple[SeedSubmission, ...] = tuple(s for b in HISTORY for s in b.submissions)


def _approval(
    subject_type: ApprovalSubjectType,
    subject_id: str,
    team: str,
    requested_by: str,
    requested_at: datetime,
    decision: SeedDecision | None,
) -> Row:
    return {
        "id": demo_uuid("breach-approval", subject_type.value, subject_id),
        "subject_type": subject_type,
        "subject_id": subject_id,
        "step": 1,
        "requested_by": requested_by,
        "approver_group_id": team,
        "approver_id": None if decision is None else decision.approver,
        "assigned_to": None,
        "decision": None if decision is None else decision.decision,
        "note": "" if decision is None else decision.note,
        "created_at": requested_at,
        "decided_at": None if decision is None else decision.decided_at,
    }


def draft_id(breach_id: str, key: str) -> str:
    return str(demo_uuid(breach_id, "draft", key))


def notice_id(breach_id: str, key: str) -> str:
    return str(demo_uuid(breach_id, "notice", key))


@dataclass(frozen=True)
class BreachRows:
    """The rows of the breach tables for the seeded breaches (``rows.build``)."""

    breaches: list[Row] = field(default_factory=list)
    revisions: list[Row] = field(default_factory=list)
    drafts: list[Row] = field(default_factory=list)
    notices: list[Row] = field(default_factory=list)
    approvals: list[Row] = field(default_factory=list)


def rows(kept: set[str]) -> BreachRows:
    """The rows of every seeded breach in ``kept`` (the work items the seed writes)."""
    found = BreachRows()
    for breach in HISTORY:
        if breach.id not in kept:
            continue
        found.breaches.append(
            {
                "ticket_id": breach.id,
                "controller_id": breach.controller_id,
                "discovered_rationale": breach.discovered_rationale,
                "created_at": breach.ticket.created_at,
            }
        )
        for revision in breach.revisions:
            found.revisions.append(
                {
                    "id": demo_uuid(breach.id, "revision", str(revision.number)),
                    "ticket_id": breach.id,
                    "revision": revision.number,
                    "content": content_json(revision.content),
                    "sha256": content_sha256(revision.content),
                    "assessed_by": revision.by,
                    "assessed_at": revision.at,
                    "created_at": revision.at,
                }
            )
        if breach.sign_off is not None:
            s = breach.sign_off
            found.approvals.append(
                _approval(
                    ApprovalSubjectType.BREACH_ASSESSMENT,
                    breach_subject_id(breach.id, s.revision),
                    breach.team,
                    s.requested_by,
                    s.requested_at,
                    s.decision,
                )
            )
        for draft in breach.drafts:
            key = draft_id(breach.id, draft.key)
            found.drafts.append(
                {
                    "id": key,
                    "ticket_id": breach.id,
                    "regime_id": draft.regime_id,
                    "rule_id": draft.rule_id,
                    "text_md": draft.text_md,
                    "sha256": draft_sha256(draft.regime_id, draft.rule_id, draft.text_md),
                    "cid_removed": False,
                    "assessment_revision": draft.revision,
                    "author_id": draft.author,
                    "created_at": draft.created_at,
                }
            )
            found.approvals.append(
                _approval(
                    ApprovalSubjectType.BREACH_DRAFT,
                    key,
                    breach.team,
                    draft.author,
                    draft.created_at,
                    draft.decision,
                )
            )
        for notice in breach.notices:
            key = notice_id(breach.id, notice.key)
            sent = notice.sent
            found.notices.append(
                {
                    "id": key,
                    "ticket_id": breach.id,
                    "template_id": notice.template_id,
                    "sections": sections_json(notice.sections),
                    "sha256": notice_sha256(notice.template_id, notice.sections),
                    "assessment_revision": notice.revision,
                    "author_id": notice.author,
                    "created_at": notice.created_at,
                    "sent_channel": None if sent is None else sent.channel,
                    "sent_recipient_count": None if sent is None else sent.recipient_count,
                    "sent_at": None if sent is None else sent.sent_at,
                    "sent_mailing_reference": None if sent is None else sent.mailing_reference,
                    "sent_confirmed_by": None if sent is None else sent.confirmed_by,
                    "sent_recorded_at": None if sent is None else sent.recorded_at,
                }
            )
            found.approvals.append(
                _approval(
                    ApprovalSubjectType.BREACH_NOTICE,
                    key,
                    breach.team,
                    notice.author,
                    notice.created_at,
                    notice.decision,
                )
            )
    return found


@dataclass(frozen=True)
class LiveDraft:
    """A draft submission of a live story; ``scripts/demo_config.py --breach-stories`` plays
    the live stories."""

    regime_id: str
    rule_id: str
    text_md: str
    reference: str
    """The authority's reference the person records after submitting on its portal."""


@dataclass(frozen=True)
class LiveNotice:
    template_id: str
    sections: tuple[BreachNoticeSectionText, ...]
    channel: str
    recipient_count: int
    mailing_reference: str


@dataclass(frozen=True)
class LiveStory:
    """One breach a live incident reveals (PD9 #1 and #2), and who does what. Times are
    the time of playing: the parent is a live work item."""

    key: str
    title: str
    parent_id: str
    controller_id: str
    opener: str
    """Who works the parent and opens "Possible personal-data breach"."""
    awareness_rationale: str
    assessor: str
    signer: str
    content: BreachAssessmentContent
    decisions: tuple[tuple[str, bool, tuple[str, ...], str], ...]
    """Per privacy regime: applies, the criteria met, the rationale."""
    draft: LiveDraft
    notice: LiveNotice
    needs_cid_clearance: bool = False
    """The assessment names client-identifying data: the assessor and the signer need
    ``cid`` clearance (:data:`CID_ASSESSORS`)."""

    @property
    def team(self) -> str:
        return CONTROLLERS[self.controller_id][1]


MAILBOX_48213: Final = LiveStory(
    key="sec-inc-48213-mailbox",
    title="Mailbox of a Finance employee reachable with stolen session cookies",
    parent_id="SEC-INC-48213",
    controller_id=CH,
    opener="rkeller",
    awareness_rationale=(
        "The stealer's log shows the browser sessions, the mailbox among them, were taken."
    ),
    assessor="nmarti",
    signer="abrunold",
    content=_content(
        breachTypes=["confidentiality"],
        dataCategories=["contact", "account_financial", "credentials"],
        subjectCategories=["counterparties", "employees"],
        subjectsApprox={"min": 350, "max": 350, "estimate": True},
        recordsApprox={"min": 1200, "max": 1500, "estimate": True},
        subjectJurisdictions=["CH"],
        dataProtected="none",
        consequencesMd=(
            "The credential stealer took the employee's browser credentials and session "
            "cookies; the mailbox was reachable with them until the sessions were revoked. "
            "It holds contact data and invoices with bank details of about 350 persons "
            "(suppliers' contacts, colleagues). No client-identifying data."
        ),
        likelyHarms=["phishing_follow_up", "fraud"],
        measuresMd=(
            "Sessions revoked and the password reset, the device isolated, the C2 address "
            "blocked. Suppliers are warned against changed bank details in mails."
        ),
        likelihood="high",
        severity="medium",
        riskRating="high",
        subjectInformationNeeded="yes",
        rationaleMd=(
            "Invoices with bank details of suppliers' contacts were readable: likely high risk "
            "of follow-up phishing and invoice fraud (FADP Art. 24(1)). The persons are "
            "informed for their protection (Art. 24(4))."
        ),
    ),
    decisions=(
        (
            FADP,
            True,
            ("controller-ch", "high-risk", "subject-information-needed"),
            "Likely high risk for about 350 persons (FADP Art. 24(1)); they are informed.",
        ),
        (GDPR33, False, (), "The controller is Swiss: GDPR does not apply to it."),
        (GDPR34, False, (), "The controller is Swiss: GDPR does not apply to it."),
    ),
    draft=LiveDraft(
        regime_id=FADP,
        rule_id="report",
        text_md=(
            "Breach of confidentiality at Example Privatbank AG: a credential stealer on one "
            "laptop took the browser sessions of a Finance employee, and the mailbox was "
            "reachable with them. Contact and account data of about 350 persons (suppliers' "
            "contacts, colleagues). Sessions revoked, password reset, device isolated; the "
            "persons are informed by letter."
        ),
        reference="FDPIC-DEMO-2026-0131",
    ),
    notice=LiveNotice(
        template_id="letter",
        sections=_sections(
            "Your contact data, and for suppliers invoices with bank details, were in a "
            "mailbox that an attacker could reach for a short time.",
            "You may receive phishing mails, or mails asking you to change bank details for "
            "payments to or from the bank.",
            "We revoked the attacker's access and reset the password. Never change payment "
            "details because of a mail: call your usual contact at the bank.",
            _CONTACT,
        ),
        channel="letter",
        recipient_count=350,
        mailing_reference="MAIL-DEMO-2026-0412",
    ),
)
"""PD9 #1. ``MailItemsAccessed`` is not in the SEC-INC-48213 story (the story model has no
mailbox audit event): the fact lives only in this breach."""

PRINT_SPOOL_48226: Final = LiveStory(
    key="sec-inc-48226-print-spool",
    title="Client correspondence in the print provider's exfiltrated spool files",
    parent_id="SEC-INC-48226",
    controller_id=EU,
    opener="kzimmermann",
    awareness_rationale=(
        "The processor confirmed the exfiltration of the print spool files (GDPR Art. 33(2))."
    ),
    assessor="lschmit",
    signer="pwagner",
    content=_content(
        breachTypes=["confidentiality"],
        dataCategories=["contact", "client_identifying", "account_financial"],
        subjectCategories=["clients"],
        subjectsApprox={"min": 140, "max": 140, "estimate": True},
        recordsApprox={"min": 300, "max": 450, "estimate": True},
        subjectJurisdictions=["LU", "FR", "BE"],
        dataProtected="none",
        consequencesMd=(
            "Print jobs of the subsidiary (client correspondence) were on the processor's "
            "compromised print servers for up to seven days and were exfiltrated."
        ),
        likelyHarms=["phishing_follow_up", "fraud", "loss_of_confidentiality_professional_secrecy"],
        measuresMd=(
            "Forwarding to the processor stopped and its maintenance rule suspended; the "
            "processor deleted the spool and is investigated under the outsourcing contract."
        ),
        likelihood="medium",
        severity="high",
        riskRating="high",
        subjectInformationNeeded="yes",
        rationaleMd=(
            "Client correspondence of about 140 clients of the subsidiary was exfiltrated: a "
            "risk (Art. 33(1)) and likely a high risk (Art. 34(1)) to them."
        ),
    ),
    decisions=(
        (
            FADP,
            False,
            (),
            "The controller is the EU subsidiary: the FADP report is the Swiss bank's.",
        ),
        (
            GDPR33,
            True,
            ("controller-eu", "risk"),
            "Client correspondence exfiltrated: a risk (Art. 33(1)).",
        ),
        (
            GDPR34,
            True,
            ("controller-eu", "high-risk", "subject-information-needed"),
            "Likely high risk to about 140 clients (Art. 34(1)); no exception of Art. 34(3).",
        ),
    ),
    draft=LiveDraft(
        regime_id=GDPR33,
        rule_id="notification",
        text_md=(
            "Personal data breach at a processor of Example Privatbank (Europe) S.A.: "
            "ransomware on the managed print provider's print servers; print spool files "
            "with client correspondence of about 140 clients were exfiltrated. Forwarding "
            "stopped; the clients are informed by letter (Art. 34)."
        ),
        reference="CNPD-DEMO-2026-0457",
    ),
    notice=LiveNotice(
        template_id="letter",
        sections=_sections(
            "A print service provider of the bank was attacked; letters the bank printed "
            "for you through it may have been copied.",
            "Someone could use what they read to send you convincing fake mails or letters.",
            "We stopped all printing through the provider. Never confirm account details "
            "because of a letter or mail: call your client advisor.",
            "The data protection officer of Example Privatbank (Europe) S.A.",
        ),
        channel="letter",
        recipient_count=140,
        mailing_reference="MAIL-DEMO-2026-0457",
    ),
    needs_cid_clearance=True,
)
"""PD9 #2. Awareness is when the processor confirmed the exfiltration (its report on
SEC-INC-48226); the GDPR Art. 33 notification is recorded within the 72 hours."""

LIVE_STORIES: tuple[LiveStory, ...] = (MAILBOX_48213, PRINT_SPOOL_48226)
