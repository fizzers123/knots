"""Report drafts from a ticket and its entity graph, with client identifying data removed.

The draft is a starting point for the reporting officer, never a submission. CID is
removed in three layers:

1. Only allow-listed facts are written: indicator values, system names, vulnerabilities,
   firewall rules and measures. People appear as a count with their department.
2. Entities classified ``cid`` (or with an unknown classification) are skipped, and the
   ticket's title and the rationale are left out when the ticket is ``cid`` or lists
   them in ``cidFields``.
3. The finished text is scrubbed: every name, login and address of a user or CID entity
   in the graph is replaced, and every e-mail address that is not an indicator is removed.
"""

import re
from collections.abc import Iterable
from datetime import datetime

from vibesoar_compliance.documents import RegimeDocument
from vibesoar_compliance.facts import TicketFacts
from vibesoar_compliance.signals import (
    PHISHING_LABELS,
    compromised_devices,
    is_cid,
    is_contained,
    is_ioc,
    labels,
    shareable,
    strings,
    text_attribute,
)
from vibesoar_contracts.compliance import Assessment, ComputedDeadline, ReportDraft
from vibesoar_contracts.entities import Entity
from vibesoar_contracts.enums import (
    ActionRunStatus,
    AssessmentStatus,
    Classification,
    EdgeKind,
    EntityKind,
)
from vibesoar_contracts.tickets import MAX_MARKDOWN

REMOVED = "[removed]"
CID_REMOVED = "[CID removed]"
MAX_ROWS = 25
MIN_SCRUB_LENGTH = 3
DISCLAIMER = "Draft for review. Decision support, not legal advice."
_MD_SPECIAL = re.compile(r"([\\`*\[\]<>|])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
DONE = frozenset({ActionRunStatus.SUCCEEDED})
PLANNED = frozenset(
    {
        ActionRunStatus.PENDING,
        ActionRunStatus.WAITING_FOR_APPROVAL,
        ActionRunStatus.QUEUED,
        ActionRunStatus.RUNNING,
    }
)
IOC_TYPE = {EntityKind.IP: "IP address", EntityKind.DOMAIN: "Domain", EntityKind.FILE: "File"}
USER_IDENTIFIERS = (
    "sAMAccountName",
    "userPrincipalName",
    "displayName",
    "mail",
    "email",
    "givenName",
    "surname",
    "distinguishedName",
    "objectSid",
)
MAIL_PERSONAL = ("recipientEmailAddress", "recipient", "recipients", "to", "cc")


class DraftError(ValueError):
    """The rule does not exist in the regime."""


def escape(text: str) -> str:
    return _MD_SPECIAL.sub(r"\\\1", " ".join(text.split()))


def when(moment: datetime | None, missing: str = "not yet known") -> str:
    return missing if moment is None else moment.strftime("%Y-%m-%d %H:%M UTC")


def key_of(entity_id: str) -> str:
    return entity_id.partition(":")[2]


def _bullets(lines: Iterable[str], empty: str) -> list[str]:
    items = list(dict.fromkeys(lines))
    if not items:
        return [f"- {empty}"]
    shown = [f"- {line}" for line in items[:MAX_ROWS]]
    if len(items) > MAX_ROWS:
        shown.append(f"- and {len(items) - MAX_ROWS} more in KNOTS")
    return shown


def _context(entity: Entity) -> str:
    parts = sorted(labels(entity))
    family = text_attribute(entity, "malwareFamily") or text_attribute(entity, "threatName")
    if family:
        parts.append(family)
    verdict = text_attribute(entity, "verdict")
    if verdict:
        parts.append(f"verdict {verdict}")
    return ", ".join(dict.fromkeys(parts))


def _phishing_domains(entities: dict[str, Entity]) -> set[str]:
    return {
        e.display_name.lower()
        for e in entities.values()
        if e.kind is EntityKind.DOMAIN and labels(e) & PHISHING_LABELS
    }


def _phishing_mails(entities: dict[str, Entity]) -> list[Entity]:
    domains = _phishing_domains(entities)
    mails = []
    for entity in sorted(entities.values(), key=lambda e: e.id):
        if entity.kind is not EntityKind.MAIL:
            continue
        sender = (text_attribute(entity, "senderFromAddress") or "").lower()
        if labels(entity) & PHISHING_LABELS or sender.rpartition("@")[2] in domains:
            mails.append(entity)
    return mails


def _ioc_rows(entities: dict[str, Entity]) -> tuple[list[str], set[str]]:
    """Table rows and the e-mail addresses that are indicators (kept by the scrubber)."""
    rows: list[str] = []
    addresses: set[str] = set()
    for entity in sorted(entities.values(), key=lambda e: (e.kind.value, e.id)):
        if not is_ioc(entity):
            continue
        value = key_of(entity.id) if entity.kind is EntityKind.FILE else entity.display_name
        if entity.kind is EntityKind.FILE and entity.display_name != value:
            value = f"{value} ({entity.display_name})"
        rows.append(f"| {IOC_TYPE[entity.kind]} | {escape(value)} | {escape(_context(entity))} |")
    seen: set[str] = set()
    for mail in _phishing_mails(entities):
        for key, label in (("senderFromAddress", "Sender address"), ("senderIPv4", "Sender IP")):
            sender = text_attribute(mail, key)
            if sender and sender not in seen:
                seen.add(sender)
                if key == "senderFromAddress":
                    addresses.add(sender.lower())
                rows.append(f"| {label} | {escape(sender)} | phishing mail |")
    return rows, addresses


def _affected(facts: TicketFacts, entities: dict[str, Entity]) -> list[str]:
    compromised = compromised_devices(facts)
    lines: list[str] = []
    for device_id in sorted(compromised):
        device = entities[device_id]
        platform = text_attribute(device, "osPlatform")
        suffix = f" ({escape(platform)})" if platform else ""
        lines.append(f"Device {escape(device.display_name)}{suffix}, compromised")
    for entity in sorted(entities.values(), key=lambda e: e.id):
        if entity.kind is EntityKind.APPLICATION and any(
            edge.kind is EdgeKind.RUNS_ON and edge.from_ == entity.id and edge.to in compromised
            for edge in facts.edges
        ):
            versions = ", ".join(strings(entity.attributes.get("installedVersions")))
            suffix = f" {escape(versions)}" if versions else ""
            lines.append(f"Application {escape(entity.display_name)}{suffix}")
    mails = {m.id for m in _phishing_mails(entities)}
    users = sorted(
        {
            edge.from_
            for edge in facts.edges
            if edge.from_ in entities
            and entities[edge.from_].kind is EntityKind.USER
            and (
                (edge.kind is EdgeKind.LOGGED_ON_TO and edge.to in compromised)
                or (edge.kind is EdgeKind.RECEIVED and edge.to in mails)
            )
        }
    )
    if users:
        departments = sorted(
            {d for u in users if (d := text_attribute(entities[u], "department")) is not None}
        )
        where = f" ({escape(', '.join(departments))})" if departments else ""
        lines.append(f"User accounts: {len(users)}{where}. Names withheld.")
    return lines


def _root_cause(facts: TicketFacts, entities: dict[str, Entity]) -> list[str]:
    lines: list[str] = []
    for mail in _phishing_mails(entities):
        sender = text_attribute(mail, "senderFromAddress")
        lines.append(f"Initial access: phishing mail from {escape(sender or 'a phishing sender')}")
    compromised = compromised_devices(facts)
    for edge in sorted(facts.edges, key=lambda e: (e.from_, e.to)):
        target = entities.get(edge.to)
        if target is None:
            continue
        if edge.kind is EdgeKind.EXECUTED and target.kind is EntityKind.FILE and is_ioc(target):
            lines.append(f"Malicious file executed: {escape(target.display_name)}")
        if edge.kind is EdgeKind.HAS_VULNERABILITY and edge.from_ in compromised:
            fixed = text_attribute(target, "fixedVersion")
            fix = f", fixed in version {escape(fixed)}" if fixed else ""
            device = entities[edge.from_].display_name
            lines.append(
                f"Exploited vulnerability: {escape(target.display_name)} on {escape(device)}{fix}"
            )
    families = sorted(
        {
            family
            for e in entities.values()
            if is_ioc(e) and (family := text_attribute(e, "malwareFamily")) is not None
        }
    )
    if families:
        lines.append(f"Malware family: {escape(', '.join(families))}")
    for edge in facts.edges:
        rule = entities.get(edge.to)
        if edge.kind is EdgeKind.ALLOWED_BY and edge.from_ in compromised and rule is not None:
            name = text_attribute(rule, "name")
            detail = f" ({escape(name)})" if name else ""
            lines.append(
                f"Contributing factor: network path allowed by firewall rule "
                f"{escape(rule.display_name)}{detail}"
            )
    return lines


def _action_label(action_id: str) -> str:
    return action_id.replace(".", " ").replace("_", " ").capitalize()


def _target_names(targets: Iterable[str], entities: dict[str, Entity]) -> str:
    """System names; people and anything hidden are only counted."""
    targets = list(targets)
    named = [
        entities[t].display_name
        for t in targets
        if t in entities and entities[t].kind is not EntityKind.USER
    ]
    users = sum(1 for t in targets if t in entities and entities[t].kind is EntityKind.USER)
    hidden = len(targets) - len(named) - users
    parts = [escape(n) for n in named]
    if users:
        parts.append(f"{users} user account(s)")
    if hidden:
        parts.append(f"{hidden} further target(s)")
    return ", ".join(parts)


def _measures(facts: TicketFacts, entities: dict[str, Entity]) -> tuple[list[str], list[str]]:
    taken: list[str] = []
    planned: list[str] = []
    endpoint = facts.context.get("endpoint", {})
    if endpoint.get("isolated") is True:
        devices = ", ".join(
            escape(entities[d].display_name) for d in sorted(compromised_devices(facts))
        )
        taken.append(f"Device isolated by EDR: {devices}" if devices else "Device isolated by EDR")
    for measure in facts.measures:
        targets = _target_names(measure.targets, entities)
        on = f" on {targets}" if targets else ""
        if measure.status in DONE:
            taken.append(f"{_action_label(measure.action_id)}{on} ({when(measure.finished_at)})")
        elif measure.status in PLANNED:
            status = measure.status.value.replace("_", " ")
            planned.append(f"{_action_label(measure.action_id)}{on} ({status})")
    if is_contained(facts):
        taken.append(f"Incident state: {escape(facts.state.replace('_', ' '))}")
    compromised = compromised_devices(facts)
    for edge in facts.edges:
        vulnerability = entities.get(edge.to)
        if (
            edge.kind is EdgeKind.HAS_VULNERABILITY
            and edge.from_ in compromised
            and vulnerability is not None
        ):
            fixed = text_attribute(vulnerability, "fixedVersion")
            target = f" to version {escape(fixed)}" if fixed else ""
            planned.append(f"Remediate {escape(vulnerability.display_name)}{target}")
    if any(is_ioc(e) for e in entities.values()):
        planned.append("Block the listed indicators at mail, proxy and firewall, if not done")
    return taken, planned


def _sensitive_values(facts: TicketFacts) -> set[str]:
    values: set[str] = set()
    for entity in facts.entities:
        personal = entity.kind is EntityKind.USER or is_cid(entity)
        if personal:
            values.update({entity.display_name, key_of(entity.id)})
            for key in USER_IDENTIFIERS:
                values.update(strings(entity.attributes.get(key)))
            if is_cid(entity):
                for key, value in entity.attributes.items():
                    if key != "classification":
                        values.update(strings(value))
        if entity.kind is EntityKind.MAIL:
            for key in MAIL_PERSONAL:
                values.update(strings(entity.attributes.get(key)))
    return {v.strip() for v in values if len(v.strip()) >= MIN_SCRUB_LENGTH}


def scrub(text: str, sensitive: Iterable[str], keep_addresses: set[str]) -> str:
    """Replace every sensitive value (longest first, any case) and foreign e-mail address."""
    text = _EMAIL.sub(
        lambda m: m.group(0) if m.group(0).lower() in keep_addresses else REMOVED, text
    )
    for value in sorted(set(sensitive), key=len, reverse=True):
        for variant in {value, escape(value)}:
            pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(variant)}(?![A-Za-z0-9])", re.I)
            text = pattern.sub(REMOVED, text)
    return text


def _assessment_lines(doc: RegimeDocument, assessment: Assessment, show_text: bool) -> list[str]:
    criteria = {c.id: c.description for c in doc.regime.criteria}
    status = {
        AssessmentStatus.PENDING: "pending, no decision recorded yet",
        AssessmentStatus.APPLIES: "the reporting obligation applies",
        AssessmentStatus.NOT_APPLICABLE: "the reporting obligation does not apply",
    }[assessment.status]
    met = assessment.criteria_met
    if assessment.status is AssessmentStatus.PENDING and assessment.suggestion is not None:
        met = assessment.suggestion.criteria_met
        status += " (criteria below are KNOTS' suggestion)"
    lines = [f"Assessment: {status}."]
    lines += [f"- {escape(criteria.get(c, c))}" for c in met]
    if show_text and assessment.rationale:
        lines.append(f"\nRationale: {escape(assessment.rationale)}")
    return lines


def build_draft(
    doc: RegimeDocument,
    rule_id: str,
    facts: TicketFacts,
    assessment: Assessment,
    deadline: ComputedDeadline | None,
    *,
    classified_at: datetime | None,
) -> ReportDraft:
    rules = {r.id: r for r in doc.regime.deadlines}
    if rule_id not in rules:
        msg = f"regime {doc.id} has no deadline rule {rule_id}"
        raise DraftError(msg)
    rule = rules[rule_id]
    entities = shareable(facts)
    cid_ticket = facts.classification is Classification.CID
    show_title = not cid_ticket and "title" not in facts.cid_fields
    ioc_rows, keep = _ioc_rows(entities)
    taken, planned = _measures(facts, entities)
    channel = doc.channel or doc.regime.authority

    out: list[str] = [
        f"# {escape(doc.regime.name)}: {escape(rule.name)} (draft)",
        "",
        f"> **{DISCLAIMER}** KNOTS never submits reports. A person submits this report "
        f"through {escape(channel)} and then records the authority reference in KNOTS.",
        "> Client identifying data (CID) has been removed.",
        "",
        "## Report details",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Authority | {escape(doc.regime.authority)} |",
        f"| Report | {escape(rule.name)} |",
        f"| Due | {when(deadline.due_at if deadline else None)} |",
        f"| Internal reference | {facts.ticket_id} |",
        f"| Discovered | {when(facts.discovered)} |",
        f"| Classified as reportable | {when(classified_at, 'not yet decided')} |",
        f"| Current state | {escape(facts.state.replace('_', ' '))} |",
        f"| Priority | {facts.priority.value} |",
        "",
        "## Summary",
        "",
        escape(facts.title) if show_title else CID_REMOVED,
        "",
        *_assessment_lines(doc, assessment, show_text=not cid_ticket),
        "",
        "## Indicators of compromise",
        "",
    ]
    if ioc_rows:
        out += ["| Type | Indicator | Context |", "|---|---|---|", *ioc_rows[:MAX_ROWS]]
    else:
        out.append("- None identified yet.")
    out += [
        "",
        "## Affected systems",
        "",
        *_bullets(_affected(facts, entities), "To be completed."),
        "",
        "## Root cause",
        "",
        *_bullets(_root_cause(facts, entities), "Not yet established. To be completed."),
        "",
        "## Measures taken",
        "",
        *_bullets(taken, "None recorded yet."),
        "",
        "## Measures planned",
        "",
        *_bullets(planned, "None recorded yet."),
        "",
        "## To be completed by the reporting officer",
        "",
        "- Business impact and affected services",
        "- Number of affected clients, without client identifying data",
        "- Check every statement above against the ticket before submission",
    ]
    text = scrub("\n".join(out) + "\n", _sensitive_values(facts), keep)
    if len(text) > MAX_MARKDOWN:
        note = "\n\n(Draft shortened. See the ticket for the full details.)\n"
        text = text[: MAX_MARKDOWN - len(note)] + note
    return ReportDraft(rule_id=rule_id, text_md=text, cid_removed=True)
